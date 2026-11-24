<#
.SYNOPSIS
    生成校验清单并将 NebulaTerm 发行产物发布到 Gitea Release。

.DESCRIPTION
    1. 通过 `git credential fill` 动态获取 Gitea 凭据（严禁硬编码或输出任何凭据/Authorization 头）。
    2. 扫描 -DistDir 中的所有安装与发行包（*.exe、*.zip、*.deb、*.tar.gz），生成标准 SHA256SUMS.txt。
    3. 查询 GET /api/v1/repos/{owner}/{repo}/releases/tags/{tag}：不存在则 POST 创建，已存在则复用并在提供说明时 PATCH 更新。
    4. 上传每个安装包及 SHA256SUMS.txt 前先删除同名旧附件，再通过 multipart/form-data (field="attachment") 上传。
    5. 输出已上传附件的文件名、体积与下载地址汇总表。

.PARAMETER Tag
    目标 Release Tag（例如 "v0.2.0"）。

.PARAMETER RepoUrl
    Gitea 仓库地址，默认 "http://192.168.3.100:3300/lqy/Qshell"。

.PARAMETER DistDir
    包含发行产物的目录，默认为 <repo>\dist。

.PARAMETER NotesFile
    可选 Release Notes 文件路径（UTF-8 编码）。与 -Notes 同时提供时优先使用 -NotesFile。

.PARAMETER Notes
    可选内联 Release Notes 文本。

.PARAMETER ReleaseName
    可选 Release 标题，默认为 "NebulaTerm <Tag>"。

.PARAMETER TargetCommitish
    创建新 Release 时可选指定的目标分支或提交哈希。

.PARAMETER Draft
    是否将 Release 标记为草稿。

.PARAMETER Prerelease
    是否将 Release 标记为预发布版本。
#>
[CmdletBinding(SupportsShouldProcess = $true)]
param(
    [Parameter(Mandatory = $true)]
    [string]$Tag,

    [string]$RepoUrl = 'http://192.168.3.100:3300/lqy/Qshell',

    [string]$DistDir = '',

    [string]$NotesFile = '',

    [string]$Notes = '',

    [string]$ReleaseName = '',

    [string]$TargetCommitish = '',

    [switch]$Draft,

    [switch]$Prerelease
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'

Add-Type -AssemblyName System.Net.Http

$repoRoot = (Resolve-Path -LiteralPath (Join-Path $PSScriptRoot '..')).Path

function Resolve-FullPath {
    param([Parameter(Mandatory = $true)][string]$PathValue)

    if ([System.IO.Path]::IsPathRooted($PathValue)) {
        return [System.IO.Path]::GetFullPath($PathValue)
    }
    return [System.IO.Path]::GetFullPath((Join-Path (Get-Location).ProviderPath $PathValue))
}

function Get-FileSha256Hex {
    param([Parameter(Mandatory = $true)][string]$FilePath)

    $sha = [System.Security.Cryptography.SHA256]::Create()
    $stream = [System.IO.File]::OpenRead($FilePath)
    try {
        $hashBytes = $sha.ComputeHash($stream)
        return ([BitConverter]::ToString($hashBytes) -replace '-', '').ToLowerInvariant()
    } finally {
        $stream.Dispose()
        $sha.Dispose()
    }
}

function Get-OptionalProperty {
    param(
        [object]$Object,
        [Parameter(Mandatory = $true)][string]$Name,
        [object]$Default = $null
    )

    if ($null -eq $Object) {
        return $Default
    }
    $prop = $Object.PSObject.Properties[$Name]
    if ($null -eq $prop -or $null -eq $prop.Value) {
        return $Default
    }
    return $prop.Value
}

function Parse-GiteaRepoUrl {
    param([Parameter(Mandatory = $true)][string]$RawUrl)

    $trimmed = $RawUrl.Trim().TrimEnd('/')
    if ([string]::IsNullOrWhiteSpace($trimmed) -or $trimmed -match '[\s\p{Cc}]') {
        throw "仓库地址格式无效: $RawUrl"
    }
    $uri = [Uri]$trimmed
    if ($uri.Scheme -ne 'http' -and $uri.Scheme -ne 'https') {
        throw "仓库地址必须以 http:// 或 https:// 开头: $RawUrl"
    }
    $segments = @($uri.AbsolutePath.Trim('/').Split('/') | Where-Object { -not [string]::IsNullOrWhiteSpace($_) })
    if ($segments.Count -lt 2) {
        throw "仓库地址缺少 owner/repo 路径段: $RawUrl"
    }
    $owner = $segments[0]
    $repo = $segments[1] -replace '\.git$', ''
    if ([string]::IsNullOrWhiteSpace($owner) -or [string]::IsNullOrWhiteSpace($repo)) {
        throw "无法解析仓库 owner 或 repo 名称: $RawUrl"
    }
    return [pscustomobject]@{
        Scheme    = $uri.Scheme
        Authority = $uri.Authority
        BaseUrl   = "$($uri.Scheme)://$($uri.Authority)"
        Owner     = $owner
        Repo      = $repo
        CredPath  = "$owner/$repo"
    }
}

function Get-GiteaBasicAuthHeader {
    param([Parameter(Mandatory = $true)]$RepoInfo)

    $stdinPayload = "protocol=$($RepoInfo.Scheme)`nhost=$($RepoInfo.Authority)`npath=$($RepoInfo.CredPath)`n`n"

    $psi = [System.Diagnostics.ProcessStartInfo]::new('git', 'credential fill')
    $psi.RedirectStandardInput = $true
    $psi.RedirectStandardOutput = $true
    $psi.RedirectStandardError = $true
    $psi.UseShellExecute = $false
    $psi.CreateNoWindow = $true
    $psi.EnvironmentVariables['GIT_TERMINAL_PROMPT'] = '0'

    $proc = [System.Diagnostics.Process]::Start($psi)
    if ($null -eq $proc) {
        throw '无法启动 git credential fill。'
    }
    try {
        $proc.StandardInput.Write($stdinPayload)
        $proc.StandardInput.Close()
        $stdout = $proc.StandardOutput.ReadToEnd()
        $null = $proc.StandardError.ReadToEnd()
        $proc.WaitForExit()
        $exitCode = $proc.ExitCode
    } finally {
        $proc.Dispose()
    }

    if ($exitCode -ne 0) {
        throw "git credential fill 获取凭据失败（退出码 $exitCode），请确认 Git Credential Manager 已配置 $($RepoInfo.BaseUrl) 的凭据。"
    }

    $username = $null
    $password = $null
    foreach ($line in ($stdout -split "`r?`n")) {
        if ($line -match '^username=(.*)$') {
            $username = $matches[1]
        } elseif ($line -match '^password=(.*)$') {
            $password = $matches[1]
        }
    }
    $stdout = $null

    if ([string]::IsNullOrWhiteSpace($username) -or [string]::IsNullOrEmpty($password)) {
        throw "未从 Git Credential Manager 获取到 $($RepoInfo.BaseUrl) 的完整用户名或密码。"
    }

    $pairBytes = [System.Text.Encoding]::UTF8.GetBytes("${username}:${password}")
    $encoded = [Convert]::ToBase64String($pairBytes)
    [Array]::Clear($pairBytes, 0, $pairBytes.Length)
    $username = $null
    $password = $null

    return "Basic $encoded"
}

function Invoke-GiteaJsonRequest {
    param(
        [Parameter(Mandatory = $true)][System.Net.Http.HttpClient]$Client,
        [Parameter(Mandatory = $true)][string]$Method,
        [Parameter(Mandatory = $true)][string]$Url,
        [object]$Body = $null
    )

    $httpMethod = [System.Net.Http.HttpMethod]::new($Method.ToUpperInvariant())
    $request = [System.Net.Http.HttpRequestMessage]::new($httpMethod, $Url)
    try {
        $request.Headers.Accept.Clear()
        $request.Headers.Accept.Add([System.Net.Http.Headers.MediaTypeWithQualityHeaderValue]::new('application/json'))
        if ($null -ne $Body) {
            $jsonText = $Body | ConvertTo-Json -Depth 6
            $request.Content = [System.Net.Http.StringContent]::new($jsonText, [System.Text.Encoding]::UTF8, 'application/json')
        }
        $response = $Client.SendAsync($request).GetAwaiter().GetResult()
        try {
            $statusCode = [int]$response.StatusCode
            $respBytes = $response.Content.ReadAsByteArrayAsync().GetAwaiter().GetResult()
            $respText = if ($respBytes.Length -gt 0) { [System.Text.Encoding]::UTF8.GetString($respBytes) } else { '' }
            $parsed = $null
            if (-not [string]::IsNullOrWhiteSpace($respText)) {
                try {
                    $parsed = $respText | ConvertFrom-Json
                } catch {
                    $parsed = $null
                }
            }
            return [pscustomobject]@{
                StatusCode = $statusCode
                IsSuccess  = $response.IsSuccessStatusCode
                RawText    = $respText
                Data       = $parsed
            }
        } finally {
            $response.Dispose()
        }
    } finally {
        $request.Dispose()
    }
}

function Upload-GiteaReleaseAsset {
    param(
        [Parameter(Mandatory = $true)][System.Net.Http.HttpClient]$Client,
        [Parameter(Mandatory = $true)][string]$UploadUrl,
        [Parameter(Mandatory = $true)][System.IO.FileInfo]$FileInfo
    )

    $multipart = [System.Net.Http.MultipartFormDataContent]::new()
    $stream = [System.IO.File]::OpenRead($FileInfo.FullName)
    $fileContent = [System.Net.Http.StreamContent]::new($stream)
    try {
        $fileContent.Headers.ContentType = [System.Net.Http.Headers.MediaTypeHeaderValue]::new('application/octet-stream')
        $disposition = [System.Net.Http.Headers.ContentDispositionHeaderValue]::new('form-data')
        $disposition.Name = '"attachment"'
        $disposition.FileName = '"' + ($FileInfo.Name -replace '"', '') + '"'
        $fileContent.Headers.ContentDisposition = $disposition
        $multipart.Add($fileContent)

        $request = [System.Net.Http.HttpRequestMessage]::new([System.Net.Http.HttpMethod]::Post, $UploadUrl)
        try {
            $request.Headers.Accept.Clear()
            $request.Headers.Accept.Add([System.Net.Http.Headers.MediaTypeWithQualityHeaderValue]::new('application/json'))
            $request.Content = $multipart

            $response = $Client.SendAsync($request).GetAwaiter().GetResult()
            try {
                $statusCode = [int]$response.StatusCode
                $respBytes = $response.Content.ReadAsByteArrayAsync().GetAwaiter().GetResult()
                $respText = if ($respBytes.Length -gt 0) { [System.Text.Encoding]::UTF8.GetString($respBytes) } else { '' }
                if (-not $response.IsSuccessStatusCode) {
                    $preview = if ($respText.Length -gt 300) { $respText.Substring(0, 300) } else { $respText }
                    throw "上传附件 '$($FileInfo.Name)' 失败（HTTP $statusCode）: $preview"
                }
                return ($respText | ConvertFrom-Json)
            } finally {
                $response.Dispose()
            }
        } finally {
            $request.Dispose()
        }
    } finally {
        $fileContent.Dispose()
        $stream.Dispose()
        $multipart.Dispose()
    }
}

$cleanTag = $Tag.Trim()
if ([string]::IsNullOrWhiteSpace($cleanTag) -or $cleanTag -match '[\s\p{Cc}]') {
    throw "无效的 Release Tag: '$Tag'"
}

$repoInfo = Parse-GiteaRepoUrl -RawUrl $RepoUrl
$resolvedDistDir = if ([string]::IsNullOrWhiteSpace($DistDir)) {
    Join-Path $repoRoot 'dist'
} else {
    Resolve-FullPath -PathValue $DistDir
}

if (-not (Test-Path -LiteralPath $resolvedDistDir -PathType Container)) {
    throw "发行目录不存在: $resolvedDistDir"
}

$resolvedReleaseName = if ([string]::IsNullOrWhiteSpace($ReleaseName)) {
    "NebulaTerm $cleanTag"
} else {
    $ReleaseName.Trim()
}

$hasExplicitNotes = $false
$resolvedNotes = ''
if (-not [string]::IsNullOrWhiteSpace($NotesFile)) {
    $resolvedNotesPath = Resolve-FullPath -PathValue $NotesFile
    if (-not (Test-Path -LiteralPath $resolvedNotesPath -PathType Leaf)) {
        throw "找不到指定的 Release Notes 文件: $resolvedNotesPath"
    }
    $resolvedNotes = [System.IO.File]::ReadAllText($resolvedNotesPath, [System.Text.Encoding]::UTF8)
    $hasExplicitNotes = $true
} elseif (-not [string]::IsNullOrWhiteSpace($Notes)) {
    $resolvedNotes = $Notes
    $hasExplicitNotes = $true
}

# 1. 收集所有安装包产物并生成标准 SHA256SUMS.txt（LF + UTF-8 无 BOM，兼容 Linux sha256sum -c）。
$installerFiles = @(
    Get-ChildItem -LiteralPath $resolvedDistDir -File | Where-Object {
        $_.Name -match '\.(exe|zip|deb)$' -or $_.Name -match '\.tar\.gz$'
    } | Sort-Object Name
)

if ($installerFiles.Count -eq 0) {
    throw "在 $resolvedDistDir 中未找到任何可发布的安装包产物（*.exe, *.zip, *.deb, *.tar.gz）。"
}

$shaLines = New-Object System.Collections.Generic.List[string]
foreach ($assetFile in $installerFiles) {
    $hash = Get-FileSha256Hex -FilePath $assetFile.FullName
    $shaLines.Add("$hash  $($assetFile.Name)")
}

$shaSumsPath = Join-Path $resolvedDistDir 'SHA256SUMS.txt'
$shaSumsContent = ($shaLines -join "`n") + "`n"
$utf8NoBom = [System.Text.UTF8Encoding]::new($false)
if ($PSCmdlet.ShouldProcess($shaSumsPath, 'Generate SHA256SUMS.txt')) {
    [System.IO.File]::WriteAllText($shaSumsPath, $shaSumsContent, $utf8NoBom)
    Write-Output "已生成校验清单: $shaSumsPath ($($installerFiles.Count) 个安装包)"
}

if (-not $hasExplicitNotes) {
    $assetBullets = ($installerFiles | ForEach-Object { "- $($_.Name)" }) -join "`n"
    $resolvedNotes = "NebulaTerm $cleanTag release packages:`n`n$assetBullets`n- SHA256SUMS.txt"
}

$filesToUpload = New-Object System.Collections.Generic.List[System.IO.FileInfo]
foreach ($f in $installerFiles) {
    $filesToUpload.Add($f)
}
if (Test-Path -LiteralPath $shaSumsPath -PathType Leaf) {
    $filesToUpload.Add((Get-Item -LiteralPath $shaSumsPath))
}

$apiRepoBase = "$($repoInfo.BaseUrl)/api/v1/repos/$($repoInfo.Owner)/$($repoInfo.Repo)"
$escapedTag = [Uri]::EscapeDataString($cleanTag)

Write-Output "=== NebulaTerm Gitea Release 发布 ==="
Write-Output "目标仓库 : $($repoInfo.BaseUrl)/$($repoInfo.Owner)/$($repoInfo.Repo)"
Write-Output "目标标签 : $cleanTag"
Write-Output "发行目录 : $resolvedDistDir"
Write-Output "待传文件 : $($installerFiles.Count + 1) 个（含 SHA256SUMS.txt）"

$authHeaderValue = Get-GiteaBasicAuthHeader -RepoInfo $repoInfo
$httpClient = [System.Net.Http.HttpClient]::new()
try {
    $httpClient.Timeout = [TimeSpan]::FromMinutes(10)
    $httpClient.DefaultRequestHeaders.TryAddWithoutValidation('Authorization', $authHeaderValue) | Out-Null
    $httpClient.DefaultRequestHeaders.TryAddWithoutValidation('User-Agent', 'NebulaTerm-Release-Publisher') | Out-Null
    $authHeaderValue = $null

    # 2. 检查指定 Tag 的 Release 是否已存在。
    $tagReleaseUrl = "$apiRepoBase/releases/tags/$escapedTag"
    $getResp = Invoke-GiteaJsonRequest -Client $httpClient -Method 'GET' -Url $tagReleaseUrl

    $releaseObj = $null
    if ($getResp.StatusCode -eq 200 -and $null -ne $getResp.Data) {
        $releaseObj = $getResp.Data
        Write-Output "检测到已存在的 Release (ID=$($releaseObj.id), Tag=$($releaseObj.tag_name))。"
        if ($hasExplicitNotes -or -not [string]::IsNullOrWhiteSpace($ReleaseName) -or $Draft.IsPresent -or $Prerelease.IsPresent) {
            $patchUrl = "$apiRepoBase/releases/$($releaseObj.id)"
            $patchBody = [ordered]@{
                name       = $resolvedReleaseName
                body       = $resolvedNotes
                draft      = [bool]$Draft
                prerelease = [bool]$Prerelease
            }
            if ($PSCmdlet.ShouldProcess($patchUrl, "Update existing release $cleanTag")) {
                $patchResp = Invoke-GiteaJsonRequest -Client $httpClient -Method 'PATCH' -Url $patchUrl -Body $patchBody
                if (-not $patchResp.IsSuccess) {
                    $preview = if ($patchResp.RawText.Length -gt 300) { $patchResp.RawText.Substring(0, 300) } else { $patchResp.RawText }
                    throw "更新 Release 失败（HTTP $($patchResp.StatusCode)）: $preview"
                }
                $releaseObj = $patchResp.Data
                Write-Output "已更新 Release 说明与元数据 (ID=$($releaseObj.id))。"
            }
        }
    } elseif ($getResp.StatusCode -eq 404) {
        $createUrl = "$apiRepoBase/releases"
        $createBody = [ordered]@{
            tag_name   = $cleanTag
            name       = $resolvedReleaseName
            body       = $resolvedNotes
            draft      = [bool]$Draft
            prerelease = [bool]$Prerelease
        }
        if (-not [string]::IsNullOrWhiteSpace($TargetCommitish)) {
            $createBody['target_commitish'] = $TargetCommitish.Trim()
        }
        if ($PSCmdlet.ShouldProcess($createUrl, "Create release $cleanTag")) {
            $createResp = Invoke-GiteaJsonRequest -Client $httpClient -Method 'POST' -Url $createUrl -Body $createBody
            if (-not $createResp.IsSuccess -or $null -eq $createResp.Data) {
                $preview = if ($createResp.RawText.Length -gt 300) { $createResp.RawText.Substring(0, 300) } else { $createResp.RawText }
                throw "创建 Release '$cleanTag' 失败（HTTP $($createResp.StatusCode)）: $preview"
            }
            $releaseObj = $createResp.Data
            $createdHtmlUrl = Get-OptionalProperty -Object $releaseObj -Name 'html_url' -Default "$($repoInfo.BaseUrl)/$($repoInfo.Owner)/$($repoInfo.Repo)/releases/tag/$cleanTag"
            Write-Output "已创建新 Release (ID=$($releaseObj.id), URL=$createdHtmlUrl)。"
        } else {
            Write-Output "[WhatIf] 将创建新 Release '$cleanTag' 并上传 $($installerFiles.Count + 1) 个附件（含 SHA256SUMS.txt）。"
            return
        }
    } else {
        $preview = if ($getResp.RawText.Length -gt 300) { $getResp.RawText.Substring(0, 300) } else { $getResp.RawText }
        throw "查询 Release '$cleanTag' 失败（HTTP $($getResp.StatusCode)）: $preview"
    }

    if ($WhatIfPreference) {
        Write-Output "[WhatIf] 将同步 Release (ID=$($releaseObj.id)) 附件，共 $($installerFiles.Count + 1) 个文件（含 SHA256SUMS.txt）。"
        return
    }

    # 3. 获取现有附件列表，便于删除同名重复附件。
    $assetsListUrl = "$apiRepoBase/releases/$($releaseObj.id)/assets"
    $assetsResp = Invoke-GiteaJsonRequest -Client $httpClient -Method 'GET' -Url $assetsListUrl
    $releaseAssetsFallback = Get-OptionalProperty -Object $releaseObj -Name 'assets' -Default $null
    $existingAssets = if ($assetsResp.IsSuccess -and $null -ne $assetsResp.Data) {
        @($assetsResp.Data)
    } elseif ($null -ne $releaseAssetsFallback) {
        @($releaseAssetsFallback)
    } else {
        @()
    }

    # 4. 逐一清理重复附件并上传新附件。
    $uploadedSummary = New-Object System.Collections.Generic.List[object]
    foreach ($file in $filesToUpload) {
        $duplicates = @($existingAssets | Where-Object { (Get-OptionalProperty -Object $_ -Name 'name' -Default '') -ieq $file.Name })
        foreach ($dup in $duplicates) {
            $deleteUrl = "$apiRepoBase/releases/$($releaseObj.id)/assets/$($dup.id)"
            if ($PSCmdlet.ShouldProcess($deleteUrl, "Delete duplicate asset $($dup.name) (ID=$($dup.id))")) {
                $delResp = Invoke-GiteaJsonRequest -Client $httpClient -Method 'DELETE' -Url $deleteUrl
                if (-not $delResp.IsSuccess -and $delResp.StatusCode -ne 404) {
                    $preview = if ($delResp.RawText.Length -gt 300) { $delResp.RawText.Substring(0, 300) } else { $delResp.RawText }
                    throw "删除重复附件 '$($dup.name)' (ID=$($dup.id)) 失败（HTTP $($delResp.StatusCode)）: $preview"
                }
                Write-Output "已删除旧同名附件: $($dup.name) (ID=$($dup.id))"
            }
        }

        $uploadUrl = "$apiRepoBase/releases/$($releaseObj.id)/assets?name=$([Uri]::EscapeDataString($file.Name))"
        if ($PSCmdlet.ShouldProcess($uploadUrl, "Upload asset $($file.Name)")) {
            Write-Output ("正在上传: {0} ({1:N0} 字节)..." -f $file.Name, $file.Length)
            $uploaded = Upload-GiteaReleaseAsset -Client $httpClient -UploadUrl $uploadUrl -FileInfo $file
            $uploadedSize = [long](Get-OptionalProperty -Object $uploaded -Name 'size' -Default $file.Length)
            $uploadedName = [string](Get-OptionalProperty -Object $uploaded -Name 'name' -Default $file.Name)
            $uploadedUrl = [string](Get-OptionalProperty -Object $uploaded -Name 'browser_download_url' -Default '')
            $uploadedSummary.Add([pscustomobject]@{
                Asset       = $uploadedName
                Bytes       = $uploadedSize
                MB          = [Math]::Round($uploadedSize / 1MB, 2)
                DownloadUrl = $uploadedUrl
            })
        }
    }

    Write-Output ''
    Write-Output '=== Release 附件发布完成 ==='
    $finalReleaseUrl = Get-OptionalProperty -Object $releaseObj -Name 'html_url' -Default "$($repoInfo.BaseUrl)/$($repoInfo.Owner)/$($repoInfo.Repo)/releases/tag/$cleanTag"
    Write-Output "Release 页面: $finalReleaseUrl"
    $uploadedSummary | Format-Table -AutoSize
} finally {
    $authHeaderValue = $null
    $httpClient.Dispose()
}
