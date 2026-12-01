<#
.SYNOPSIS
    生成校验清单并将 NebulaTerm 发行产物发布到 GitHub 或 Gitea Release。

.DESCRIPTION
    1. 自动识别目标仓库类型：
       - GitHub（github.com / www.github.com）：优先读取 GITHUB_TOKEN / GH_TOKEN，
         未设置时回退到 `git credential fill` 动态获取令牌，通过 GitHub Releases API 发布。
       - Gitea（自建域名/IP）：通过 `git credential fill` 获取 Basic 凭据，通过 Gitea Releases API 发布。
       严禁硬编码或输出任何凭据/Authorization 头。
    2. 扫描 -DistDir 中的所有安装与发行包（*.exe、*.zip、*.deb、*.tar.gz），生成标准 SHA256SUMS.txt。
    3. 查询指定 Tag 的 Release：不存在则创建，已存在则复用并在提供说明时 PATCH 更新。
    4. 上传每个安装包及 SHA256SUMS.txt 前先删除同名旧附件，再上传新附件。
    5. 输出已上传附件的文件名、体积与下载地址汇总表。

.PARAMETER Tag
    目标 Release Tag（例如 "v0.4.2"）。

.PARAMETER RepoUrl
    GitHub 或 Gitea 仓库地址，默认 "https://github.com/shxtmaker/NebulaTerm"。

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

    [string]$RepoUrl = 'https://github.com/shxtmaker/NebulaTerm',

    [string]$DistDir = '',

    [string]$NotesFile = '',

    [string]$Notes = '',

    [string]$ReleaseName = '',

    [string]$TargetCommitish = '',

    [string]$SigningKeyPath = '',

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

function Parse-RepoUrl {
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
    $isGitHub = $uri.Host.Equals('github.com', [System.StringComparison]::OrdinalIgnoreCase) -or
        $uri.Host.Equals('www.github.com', [System.StringComparison]::OrdinalIgnoreCase)

    return [pscustomobject]@{
        Provider  = if ($isGitHub) { 'GitHub' } else { 'Gitea' }
        IsGitHub  = $isGitHub
        Scheme    = $uri.Scheme
        Host      = if ($isGitHub) { 'github.com' } else { $uri.Host }
        Authority = if ($isGitHub) { 'github.com' } else { $uri.Authority }
        BaseUrl   = if ($isGitHub) { 'https://github.com' } else { "$($uri.Scheme)://$($uri.Authority)" }
        Owner     = $owner
        Repo      = $repo
        CredPath  = "$owner/$repo"
    }
}

function Get-GitCredential {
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

    return [pscustomobject]@{
        Username = $username
        Password = $password
    }
}

function Get-AuthHeader {
    param([Parameter(Mandatory = $true)]$RepoInfo)

    if ($RepoInfo.IsGitHub) {
        $token = if (-not [string]::IsNullOrWhiteSpace($env:GITHUB_TOKEN)) {
            $env:GITHUB_TOKEN.Trim()
        } elseif (-not [string]::IsNullOrWhiteSpace($env:GH_TOKEN)) {
            $env:GH_TOKEN.Trim()
        } else {
            $cred = Get-GitCredential -RepoInfo $RepoInfo
            $pwd = $cred.Password
            $cred = $null
            if ([string]::IsNullOrWhiteSpace($pwd)) {
                throw '未检测到 GITHUB_TOKEN / GH_TOKEN，且未从 Git Credential Manager 获取到 GitHub 访问令牌。'
            }
            $pwd.Trim()
        }
        return "Bearer $token"
    }

    $cred = Get-GitCredential -RepoInfo $RepoInfo
    if ([string]::IsNullOrWhiteSpace($cred.Username) -or [string]::IsNullOrEmpty($cred.Password)) {
        throw "未从 Git Credential Manager 获取到 $($RepoInfo.BaseUrl) 的完整用户名或密码。"
    }
    $pairBytes = [System.Text.Encoding]::UTF8.GetBytes("$($cred.Username):$($cred.Password)")
    $encoded = [Convert]::ToBase64String($pairBytes)
    [Array]::Clear($pairBytes, 0, $pairBytes.Length)
    $cred = $null

    return "Basic $encoded"
}

function Invoke-ApiJsonRequest {
    param(
        [Parameter(Mandatory = $true)][System.Net.Http.HttpClient]$Client,
        [Parameter(Mandatory = $true)][string]$Method,
        [Parameter(Mandatory = $true)][string]$Url,
        [Parameter(Mandatory = $true)][bool]$IsGitHub,
        [object]$Body = $null
    )

    $httpMethod = [System.Net.Http.HttpMethod]::new($Method.ToUpperInvariant())
    $request = [System.Net.Http.HttpRequestMessage]::new($httpMethod, $Url)
    try {
        $request.Headers.Accept.Clear()
        $acceptType = if ($IsGitHub) { 'application/vnd.github+json' } else { 'application/json' }
        $request.Headers.Accept.Add([System.Net.Http.Headers.MediaTypeWithQualityHeaderValue]::new($acceptType))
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

function Upload-GitHubReleaseAsset {
    param(
        [Parameter(Mandatory = $true)][System.Net.Http.HttpClient]$Client,
        [Parameter(Mandatory = $true)][string]$UploadUrl,
        [Parameter(Mandatory = $true)][System.IO.FileInfo]$FileInfo
    )

    $stream = [System.IO.File]::OpenRead($FileInfo.FullName)
    $fileContent = [System.Net.Http.StreamContent]::new($stream)
    try {
        $fileContent.Headers.ContentType = [System.Net.Http.Headers.MediaTypeHeaderValue]::new('application/octet-stream')
        $request = [System.Net.Http.HttpRequestMessage]::new([System.Net.Http.HttpMethod]::Post, $UploadUrl)
        try {
            $request.Headers.Accept.Clear()
            $request.Headers.Accept.Add([System.Net.Http.Headers.MediaTypeWithQualityHeaderValue]::new('application/vnd.github+json'))
            $request.Content = $fileContent

            $response = $Client.SendAsync($request).GetAwaiter().GetResult()
            try {
                $statusCode = [int]$response.StatusCode
                $respBytes = $response.Content.ReadAsByteArrayAsync().GetAwaiter().GetResult()
                $respText = if ($respBytes.Length -gt 0) { [System.Text.Encoding]::UTF8.GetString($respBytes) } else { '' }
                if (-not $response.IsSuccessStatusCode) {
                    $preview = if ($respText.Length -gt 300) { $respText.Substring(0, 300) } else { $respText }
                    throw "上传 GitHub 附件 '$($FileInfo.Name)' 失败（HTTP $statusCode）: $preview"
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
                    throw "上传 Gitea 附件 '$($FileInfo.Name)' 失败（HTTP $statusCode）: $preview"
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

$repoInfo = Parse-RepoUrl -RawUrl $RepoUrl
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
$shaSumsSigPath = Join-Path $resolvedDistDir 'SHA256SUMS.txt.sig'
$shaSumsContent = ($shaLines -join "`n") + "`n"
$utf8NoBom = [System.Text.UTF8Encoding]::new($false)
if ($PSCmdlet.ShouldProcess($shaSumsPath, 'Generate SHA256SUMS.txt')) {
    [System.IO.File]::WriteAllText($shaSumsPath, $shaSumsContent, $utf8NoBom)
    Write-Output "已生成校验清单: $shaSumsPath ($($installerFiles.Count) 个安装包)"
}

# 1b. R06: 使用离线 Ed25519 私钥签发 SHA256SUMS.txt.sig（无有效签名禁止发布正式 Release）。
$resolvedSigningKey = if (-not [string]::IsNullOrWhiteSpace($SigningKeyPath)) {
    Resolve-FullPath -PathValue $SigningKeyPath
} elseif (-not [string]::IsNullOrWhiteSpace($env:NEBULATERM_RELEASE_SIGNING_KEY)) {
    Resolve-FullPath -PathValue $env:NEBULATERM_RELEASE_SIGNING_KEY
} else {
    Join-Path $env:USERPROFILE '.nebulaterm-release-keys\release-signing.key'
}

if (-not (Test-Path -LiteralPath $resolvedSigningKey -PathType Leaf)) {
    throw "未找到离线 Ed25519 发布签名私钥: $resolvedSigningKey（请通过 -SigningKeyPath 或环境变量 NEBULATERM_RELEASE_SIGNING_KEY 指定，绝不可提交进 Git）。无有效签名禁止发布正式 Release。"
}

if ($PSCmdlet.ShouldProcess($shaSumsSigPath, 'Sign SHA256SUMS.txt with offline Ed25519 key')) {
    $releaseSignBin = Join-Path $repoRoot 'target\release\nebulaterm-sign.exe'
    $debugSignBin = Join-Path $repoRoot 'target\debug\nebulaterm-sign.exe'
    if (Test-Path -LiteralPath $releaseSignBin -PathType Leaf) {
        & $releaseSignBin sign --key $resolvedSigningKey --input $shaSumsPath --output $shaSumsSigPath
    } elseif (Test-Path -LiteralPath $debugSignBin -PathType Leaf) {
        & $debugSignBin sign --key $resolvedSigningKey --input $shaSumsPath --output $shaSumsSigPath
    } else {
        $cargoScript = Join-Path $repoRoot 'scripts\cargo.ps1'
        & $cargoScript run --quiet -p nebulaterm --bin nebulaterm-sign --locked '--' sign --key $resolvedSigningKey --input $shaSumsPath --output $shaSumsSigPath
    }
    if ($LASTEXITCODE -ne 0 -or -not (Test-Path -LiteralPath $shaSumsSigPath -PathType Leaf)) {
        throw "使用离线 Ed25519 密钥签发 SHA256SUMS.txt.sig 失败（退出码 $LASTEXITCODE），已中止发布。"
    }
    $sigText = ([System.IO.File]::ReadAllText($shaSumsSigPath, $utf8NoBom)).Trim()
    try {
        $sigRawBytes = [Convert]::FromBase64String($sigText)
    } catch {
        throw "生成的 SHA256SUMS.txt.sig 不是有效的 Base64 Ed25519 签名。"
    }
    if ($sigRawBytes.Length -ne 64) {
        throw "生成的 SHA256SUMS.txt.sig 长度无效（期望 64 字节，实际 $($sigRawBytes.Length) 字节）。"
    }
    Write-Output "已签发 Ed25519 签名文件: $shaSumsSigPath"
}

if (-not $hasExplicitNotes) {
    $assetBullets = ($installerFiles | ForEach-Object { "- $($_.Name)" }) -join "`n"
    $resolvedNotes = "NebulaTerm $cleanTag release packages:`n`n$assetBullets`n- SHA256SUMS.txt`n- SHA256SUMS.txt.sig"
}

$filesToUpload = New-Object System.Collections.Generic.List[System.IO.FileInfo]
foreach ($f in $installerFiles) {
    $filesToUpload.Add($f)
}
if (Test-Path -LiteralPath $shaSumsPath -PathType Leaf) {
    $filesToUpload.Add((Get-Item -LiteralPath $shaSumsPath))
}
if (Test-Path -LiteralPath $shaSumsSigPath -PathType Leaf) {
    $filesToUpload.Add((Get-Item -LiteralPath $shaSumsSigPath))
} elseif (-not $WhatIfPreference) {
    throw "缺少有效的 SHA256SUMS.txt.sig 签名文件，禁止发布正式 Release。"
}

$apiRepoBase = if ($repoInfo.IsGitHub) {
    "https://api.github.com/repos/$($repoInfo.Owner)/$($repoInfo.Repo)"
} else {
    "$($repoInfo.BaseUrl)/api/v1/repos/$($repoInfo.Owner)/$($repoInfo.Repo)"
}
$escapedTag = [Uri]::EscapeDataString($cleanTag)

Write-Output "=== NebulaTerm $($repoInfo.Provider) Release 发布 ==="
Write-Output "目标仓库 : $($repoInfo.BaseUrl)/$($repoInfo.Owner)/$($repoInfo.Repo)"
Write-Output "目标标签 : $cleanTag"
Write-Output "发行目录 : $resolvedDistDir"
Write-Output "待传文件 : $($installerFiles.Count + 2) 个（含 SHA256SUMS.txt 与 SHA256SUMS.txt.sig）"

$authHeaderValue = Get-AuthHeader -RepoInfo $repoInfo
$httpClient = [System.Net.Http.HttpClient]::new()
try {
    $httpClient.Timeout = [TimeSpan]::FromMinutes(10)
    $httpClient.DefaultRequestHeaders.TryAddWithoutValidation('Authorization', $authHeaderValue) | Out-Null
    $httpClient.DefaultRequestHeaders.TryAddWithoutValidation('User-Agent', 'NebulaTerm-Release-Publisher') | Out-Null
    if ($repoInfo.IsGitHub) {
        $httpClient.DefaultRequestHeaders.TryAddWithoutValidation('X-GitHub-Api-Version', '2022-11-28') | Out-Null
    }
    $authHeaderValue = $null

    # 2. 检查指定 Tag 的 Release 是否已存在。
    $tagReleaseUrl = "$apiRepoBase/releases/tags/$escapedTag"
    $getResp = Invoke-ApiJsonRequest -Client $httpClient -Method 'GET' -Url $tagReleaseUrl -IsGitHub $repoInfo.IsGitHub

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
                $patchResp = Invoke-ApiJsonRequest -Client $httpClient -Method 'PATCH' -Url $patchUrl -IsGitHub $repoInfo.IsGitHub -Body $patchBody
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
            $createResp = Invoke-ApiJsonRequest -Client $httpClient -Method 'POST' -Url $createUrl -IsGitHub $repoInfo.IsGitHub -Body $createBody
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
    $assetsResp = Invoke-ApiJsonRequest -Client $httpClient -Method 'GET' -Url $assetsListUrl -IsGitHub $repoInfo.IsGitHub
    $releaseAssetsFallback = Get-OptionalProperty -Object $releaseObj -Name 'assets' -Default $null
    $existingAssets = if ($assetsResp.IsSuccess -and $null -ne $assetsResp.Data) {
        @($assetsResp.Data)
    } elseif ($null -ne $releaseAssetsFallback) {
        @($releaseAssetsFallback)
    } else {
        @()
    }

    # 4. 逐一清理重复附件并上传新附件。
    $githubUploadBase = if ($repoInfo.IsGitHub) {
        $rawTemplate = [string](Get-OptionalProperty -Object $releaseObj -Name 'upload_url' -Default '')
        if (-not [string]::IsNullOrWhiteSpace($rawTemplate)) {
            $rawTemplate -replace '\{.*$', ''
        } else {
            "https://uploads.github.com/repos/$($repoInfo.Owner)/$($repoInfo.Repo)/releases/$($releaseObj.id)/assets"
        }
    } else {
        ''
    }

    $uploadedSummary = New-Object System.Collections.Generic.List[object]
    foreach ($file in $filesToUpload) {
        $duplicates = @($existingAssets | Where-Object { (Get-OptionalProperty -Object $_ -Name 'name' -Default '') -ieq $file.Name })
        foreach ($dup in $duplicates) {
            $deleteUrl = if ($repoInfo.IsGitHub) {
                "$apiRepoBase/releases/assets/$($dup.id)"
            } else {
                "$apiRepoBase/releases/$($releaseObj.id)/assets/$($dup.id)"
            }
            if ($PSCmdlet.ShouldProcess($deleteUrl, "Delete duplicate asset $($dup.name) (ID=$($dup.id))")) {
                $delResp = Invoke-ApiJsonRequest -Client $httpClient -Method 'DELETE' -Url $deleteUrl -IsGitHub $repoInfo.IsGitHub
                if (-not $delResp.IsSuccess -and $delResp.StatusCode -ne 404) {
                    $preview = if ($delResp.RawText.Length -gt 300) { $delResp.RawText.Substring(0, 300) } else { $delResp.RawText }
                    throw "删除重复附件 '$($dup.name)' (ID=$($dup.id)) 失败（HTTP $($delResp.StatusCode)）: $preview"
                }
                Write-Output "已删除旧同名附件: $($dup.name) (ID=$($dup.id))"
            }
        }

        $encodedName = [Uri]::EscapeDataString($file.Name)
        $uploadUrl = if ($repoInfo.IsGitHub) {
            "${githubUploadBase}?name=${encodedName}"
        } else {
            "$apiRepoBase/releases/$($releaseObj.id)/assets?name=${encodedName}"
        }
        if ($PSCmdlet.ShouldProcess($uploadUrl, "Upload asset $($file.Name)")) {
            Write-Output ("正在上传: {0} ({1:N0} 字节)..." -f $file.Name, $file.Length)
            $uploaded = if ($repoInfo.IsGitHub) {
                Upload-GitHubReleaseAsset -Client $httpClient -UploadUrl $uploadUrl -FileInfo $file
            } else {
                Upload-GiteaReleaseAsset -Client $httpClient -UploadUrl $uploadUrl -FileInfo $file
            }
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
