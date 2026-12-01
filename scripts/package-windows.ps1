<#
.SYNOPSIS
    构建并打包 NebulaTerm Windows 发行包（图形化向导安装程序 .exe 与便携压缩包 .zip）。

.DESCRIPTION
    从 target\release\nebulaterm.exe 生成两个与内置更新器（crates/app/src/updater.rs）
    命名规范对齐的 Windows x86_64 发行产物：
      1. NebulaTerm-<Version>-windows-x86_64-setup.exe     （原生 WPF 图形化安装向导，支持自定义安装位置、安装范围、快捷方式、PATH 及独立图形化卸载程序）
      2. NebulaTerm-<Version>-windows-x86_64-portable.zip  （绿色便携包，含 nebulaterm.exe、README.txt、支持自定义目录的 install.ps1）

.PARAMETER Version
    发行版本号（例如 "0.4.2" 或 "v0.4.2"）。留空时自动从 Cargo.toml 的 [workspace.package] 读取。

.PARAMETER OutDir
    输出目录路径，默认为 <repo>\dist。

.PARAMETER SkipBuild
    跳过 Cargo Release 编译，直接复用已存在的二进制文件。

.PARAMETER BinaryPath
    可选源可执行文件路径，默认为 <repo>\target\release\nebulaterm.exe。
#>
[CmdletBinding()]
param(
    [string]$Version = '',
    [string]$OutDir = '',
    [switch]$SkipBuild,
    [string]$BinaryPath = ''
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'

$repoRoot = (Resolve-Path -LiteralPath (Join-Path $PSScriptRoot '..')).Path
$repoUrl = 'https://github.com/shxtmaker/NebulaTerm'

function Resolve-FullPath {
    param([Parameter(Mandatory = $true)][string]$PathValue)

    if ([System.IO.Path]::IsPathRooted($PathValue)) {
        return [System.IO.Path]::GetFullPath($PathValue)
    }
    return [System.IO.Path]::GetFullPath((Join-Path (Get-Location).ProviderPath $PathValue))
}

function Resolve-PackageVersion {
    param([string]$InputVersion, [string]$RootPath)

    $raw = $InputVersion
    if ([string]::IsNullOrWhiteSpace($raw)) {
        $cargoTomlPath = Join-Path $RootPath 'Cargo.toml'
        if (-not (Test-Path -LiteralPath $cargoTomlPath -PathType Leaf)) {
            throw "未提供 -Version 且找不到 $cargoTomlPath。"
        }
        $cargoContent = [System.IO.File]::ReadAllText($cargoTomlPath, [System.Text.Encoding]::UTF8)
        $sectionMatch = [regex]::Match($cargoContent, '(?ms)^\[workspace\.package\]\s*(.*?)(?=^\[|\z)')
        if (-not $sectionMatch.Success) {
            throw '无法在 Cargo.toml 中定位 [workspace.package] 段落。'
        }
        $verMatch = [regex]::Match($sectionMatch.Groups[1].Value, '(?m)^\s*version\s*=\s*"([^"]+)"')
        if (-not $verMatch.Success) {
            throw '无法从 Cargo.toml 的 [workspace.package] 读取 version。'
        }
        $raw = $verMatch.Groups[1].Value
    }

    $clean = $raw.Trim().TrimStart('v', 'V')
    if ($clean -notmatch '^\d+\.\d+\.\d+([-.+][0-9A-Za-z.-]+)?$') {
        throw "非法语义化版本号: '$InputVersion'"
    }
    return $clean
}

function Get-NumericAssemblyVersion {
    param([Parameter(Mandatory = $true)][string]$SemVer)

    $core = ($SemVer -split '[-+]')[0]
    $parts = @($core.Split('.'))
    $major = if ($parts.Count -ge 1) { [int]$parts[0] } else { 0 }
    $minor = if ($parts.Count -ge 2) { [int]$parts[1] } else { 0 }
    $patch = if ($parts.Count -ge 3) { [int]$parts[2] } else { 0 }
    return "$major.$minor.$patch.0"
}

function Assert-ValidPeExecutable {
    param(
        [Parameter(Mandatory = $true)][string]$Path,
        [long]$MinBytes = 0,
        [switch]$RequireAmd64
    )

    if (-not (Test-Path -LiteralPath $Path -PathType Leaf)) {
        throw "找不到可执行文件: $Path"
    }
    $item = Get-Item -LiteralPath $Path
    if ($MinBytes -gt 0 -and $item.Length -le $MinBytes) {
        throw "可执行文件体积异常（$($item.Length) 字节，要求大于 $MinBytes 字节）: $Path"
    }

    $stream = [System.IO.File]::OpenRead($Path)
    try {
        if ($stream.Length -lt 0x40) {
            throw "文件过小，不是有效的 PE 可执行文件: $Path"
        }
        $dosHeader = New-Object byte[] 0x40
        $null = $stream.Read($dosHeader, 0, 0x40)
        if ($dosHeader[0] -ne 0x4D -or $dosHeader[1] -ne 0x5A) {
            throw "缺少 MZ DOS 文件头，不是有效的 PE 可执行文件: $Path"
        }
        $peOffset = [BitConverter]::ToInt32($dosHeader, 0x3C)
        if ($peOffset -lt 0x40 -or ($peOffset + 6) -gt $stream.Length) {
            throw "无效的 PE 文件头偏移量 ($peOffset): $Path"
        }
        $null = $stream.Seek($peOffset, [System.IO.SeekOrigin]::Begin)
        $peHeader = New-Object byte[] 6
        $null = $stream.Read($peHeader, 0, 6)
        if ($peHeader[0] -ne 0x50 -or $peHeader[1] -ne 0x45 -or $peHeader[2] -ne 0x00 -or $peHeader[3] -ne 0x00) {
            throw "缺少 PE\0\0 签名，不是有效的 PE 可执行文件: $Path"
        }
        $machine = [BitConverter]::ToUInt16($peHeader, 4)
        if ($RequireAmd64 -and $machine -ne 0x8664) {
            throw ("PE 架构不匹配，期望 AMD64 (0x8664)，实际为 0x{0:X4}: {1}" -f $machine, $Path)
        }
        return [pscustomobject]@{
            Path    = $Path
            Size    = $item.Length
            Machine = ('0x{0:X4}' -f $machine)
        }
    } finally {
        $stream.Dispose()
    }
}

function Invoke-CscBuild {
    param(
        [Parameter(Mandatory = $true)][string]$CscPath,
        [Parameter(Mandatory = $true)][string]$FrameworkDir,
        [Parameter(Mandatory = $true)][string]$OutputPath,
        [Parameter(Mandatory = $true)][string[]]$SourceFiles,
        [Parameter(Mandatory = $true)][string]$IconPath,
        [Parameter(Mandatory = $true)][string]$ManifestPath,
        [string[]]$EmbeddedResources = @()
    )

    $wpfDir = Join-Path $FrameworkDir 'WPF'
    $refs = @(
        (Join-Path $FrameworkDir 'System.dll'),
        (Join-Path $FrameworkDir 'System.Core.dll'),
        (Join-Path $FrameworkDir 'System.Drawing.dll'),
        (Join-Path $FrameworkDir 'System.Windows.Forms.dll'),
        (Join-Path $FrameworkDir 'System.Xaml.dll'),
        (Join-Path $FrameworkDir 'System.IO.Compression.dll'),
        (Join-Path $FrameworkDir 'System.IO.Compression.FileSystem.dll'),
        (Join-Path $wpfDir 'WindowsBase.dll'),
        (Join-Path $wpfDir 'PresentationCore.dll'),
        (Join-Path $wpfDir 'PresentationFramework.dll')
    )
    foreach ($r in $refs) {
        if (-not (Test-Path -LiteralPath $r -PathType Leaf)) {
            throw "缺少 .NET Framework 编译引用: $r"
        }
    }

    $rspPath = "$OutputPath.rsp"
    $rspLines = New-Object System.Collections.Generic.List[string]
    $rspLines.Add('/nologo')
    $rspLines.Add('/target:winexe')
    $rspLines.Add('/platform:x64')
    $rspLines.Add('/optimize+')
    $rspLines.Add('/utf8output')
    $rspLines.Add("/out:`"$OutputPath`"")
    $rspLines.Add("/win32icon:`"$IconPath`"")
    $rspLines.Add("/win32manifest:`"$ManifestPath`"")
    foreach ($r in $refs) {
        $rspLines.Add("/reference:`"$r`"")
    }
    foreach ($res in $EmbeddedResources) {
        $rspLines.Add("/resource:$res")
    }
    foreach ($src in $SourceFiles) {
        $rspLines.Add("`"$src`"")
    }

    [System.IO.File]::WriteAllText($rspPath, ($rspLines -join "`r`n"), [System.Text.UTF8Encoding]::new($false))
    try {
        $output = & $CscPath "@$rspPath" 2>&1
        if ($LASTEXITCODE -ne 0) {
            throw "csc.exe 编译 '$OutputPath' 失败（退出码 $LASTEXITCODE）：`n$($output -join "`n")"
        }
    } finally {
        if (Test-Path -LiteralPath $rspPath) {
            Remove-Item -LiteralPath $rspPath -Force -ErrorAction SilentlyContinue
        }
    }
}

function New-AssemblyInfoContent {
    param(
        [string]$Title,
        [string]$Description,
        [string]$NumericVersion,
        [string]$InformationalVersion
    )

    return @"
using System.Reflection;
using System.Runtime.InteropServices;

[assembly: AssemblyTitle("$Title")]
[assembly: AssemblyDescription("$Description")]
[assembly: AssemblyCompany("NebulaTerm Contributors")]
[assembly: AssemblyProduct("NebulaTerm")]
[assembly: AssemblyCopyright("Copyright (c) NebulaTerm Contributors (MIT)")]
[assembly: ComVisible(false)]
[assembly: AssemblyVersion("$NumericVersion")]
[assembly: AssemblyFileVersion("$NumericVersion")]
[assembly: AssemblyInformationalVersion("$InformationalVersion")]
"@
}

function New-UninstallScriptContent {
    param([string]$AppVersion)

    $template = @'
<#
.SYNOPSIS
    卸载当前用户通过便携包脚本安装的 NebulaTerm（__APP_VERSION__）。
#>
[CmdletBinding()]
param(
    [string]$InstallDir = '',
    [string]$StartMenuDir = '',
    [string]$DesktopDir = '',
    [string]$RegistryPath = 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Uninstall\NebulaTerm',
    [switch]$Quiet,
    [switch]$DryRun
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

if ([string]::IsNullOrWhiteSpace($InstallDir)) {
    if (-not [string]::IsNullOrWhiteSpace($PSScriptRoot) -and (Test-Path -LiteralPath (Join-Path $PSScriptRoot 'nebulaterm.exe') -PathType Leaf)) {
        $InstallDir = $PSScriptRoot
    } elseif (-not [string]::IsNullOrWhiteSpace($env:LOCALAPPDATA)) {
        $InstallDir = Join-Path $env:LOCALAPPDATA 'Programs\NebulaTerm'
    } else {
        throw '环境变量 LOCALAPPDATA 未设置，请显式指定 -InstallDir。'
    }
}
if ([string]::IsNullOrWhiteSpace($StartMenuDir) -and -not [string]::IsNullOrWhiteSpace($env:APPDATA)) {
    $StartMenuDir = Join-Path $env:APPDATA 'Microsoft\Windows\Start Menu\Programs\NebulaTerm'
}
if ([string]::IsNullOrWhiteSpace($DesktopDir)) {
    $DesktopDir = [Environment]::GetFolderPath('Desktop')
}

function Resolve-LocalFullPath {
    param([Parameter(Mandatory = $true)][string]$PathValue)

    if ([System.IO.Path]::IsPathRooted($PathValue)) {
        return [System.IO.Path]::GetFullPath($PathValue)
    }
    return [System.IO.Path]::GetFullPath((Join-Path (Get-Location).ProviderPath $PathValue))
}

function Assert-SafeTargetDirectory {
    param([string]$PathToCheck)

    $full = (Resolve-LocalFullPath -PathValue $PathToCheck).TrimEnd('\', '/')
    $root = [System.IO.Path]::GetPathRoot($full).TrimEnd('\', '/')
    if ([string]::IsNullOrWhiteSpace($full) -or $full.Equals($root, [System.StringComparison]::OrdinalIgnoreCase)) {
        throw "拒绝操作根目录或空目录: $PathToCheck"
    }
    $protected = @(
        $env:USERPROFILE,
        $env:LOCALAPPDATA,
        $env:APPDATA,
        $env:SystemRoot,
        $env:ProgramFiles,
        ${env:ProgramFiles(x86)}
    ) | Where-Object { -not [string]::IsNullOrWhiteSpace($_) } | ForEach-Object {
        [System.IO.Path]::GetFullPath($_).TrimEnd('\', '/')
    }
    foreach ($p in $protected) {
        if ($full.Equals($p, [System.StringComparison]::OrdinalIgnoreCase)) {
            throw "拒绝删除受保护的系统或用户目录: $full"
        }
    }
    return $full
}

function Test-IsInteractiveConsole {
    try {
        return [Environment]::UserInteractive -and (-not [Console]::IsInputRedirected)
    } catch {
        return $false
    }
}

$resolvedInstallDir = Assert-SafeTargetDirectory -PathToCheck $InstallDir
$targetExe = Join-Path $resolvedInstallDir 'nebulaterm.exe'

if (-not $Quiet -and -not $DryRun -and (Test-IsInteractiveConsole)) {
    $reply = Read-Host "确认从 `"$resolvedInstallDir`" 卸载 NebulaTerm __APP_VERSION__？[Y/n]"
    if (-not [string]::IsNullOrWhiteSpace($reply) -and $reply.Trim() -notmatch '^(?i:y|yes)$') {
        Write-Output '已取消卸载。'
        exit 0
    }
}

if (-not [string]::IsNullOrWhiteSpace($env:TEMP) -and (Test-Path -LiteralPath $env:TEMP -PathType Container)) {
    Set-Location -LiteralPath $env:TEMP
    [System.IO.Directory]::SetCurrentDirectory($env:TEMP)
}

$runningProcs = @(Get-Process -Name 'nebulaterm' -ErrorAction SilentlyContinue)
foreach ($proc in $runningProcs) {
    $procPath = $null
    try { $procPath = $proc.MainModule.FileName } catch { $procPath = $null }
    if ($procPath -and $procPath.Equals($targetExe, [System.StringComparison]::OrdinalIgnoreCase)) {
        if ($DryRun) {
            Write-Output "[DryRun] 将停止正在运行的进程: $($proc.Id) ($procPath)"
        } else {
            Write-Output "正在关闭运行中的 NebulaTerm (PID $($proc.Id))..."
            Stop-Process -Id $proc.Id -Force -ErrorAction SilentlyContinue
            Start-Sleep -Milliseconds 300
        }
    }
}

# 从用户 PATH 移除安装目录（如曾添加）。
$userPath = [Environment]::GetEnvironmentVariable('Path', 'User')
if (-not [string]::IsNullOrWhiteSpace($userPath)) {
    $parts = @($userPath.Split(';') | Where-Object { -not [string]::IsNullOrWhiteSpace($_) })
    $kept = @($parts | Where-Object {
        try {
            -not ([System.IO.Path]::GetFullPath($_.Trim()).TrimEnd('\', '/').Equals($resolvedInstallDir, [System.StringComparison]::OrdinalIgnoreCase))
        } catch { $true }
    })
    if ($kept.Count -ne $parts.Count) {
        if ($DryRun) {
            Write-Output "[DryRun] 将从用户 PATH 移除: $resolvedInstallDir"
        } else {
            [Environment]::SetEnvironmentVariable('Path', ($kept -join ';'), 'User')
            Write-Output "已从用户 PATH 移除: $resolvedInstallDir"
        }
    }
}

if (-not [string]::IsNullOrWhiteSpace($DesktopDir)) {
    $desktopShortcut = Join-Path (Resolve-LocalFullPath -PathValue $DesktopDir) 'NebulaTerm.lnk'
    if (Test-Path -LiteralPath $desktopShortcut -PathType Leaf) {
        $shouldRemoveShortcut = $true
        try {
            $wsh = New-Object -ComObject WScript.Shell
            $lnk = $wsh.CreateShortcut($desktopShortcut)
            if (-not [string]::IsNullOrWhiteSpace($lnk.TargetPath)) {
                $lnkTarget = [System.IO.Path]::GetFullPath($lnk.TargetPath)
                $installPrefix = $resolvedInstallDir + [System.IO.Path]::DirectorySeparatorChar
                $shouldRemoveShortcut = $lnkTarget.StartsWith($installPrefix, [System.StringComparison]::OrdinalIgnoreCase)
            }
        } catch {
            $shouldRemoveShortcut = $true
        }
        if ($shouldRemoveShortcut) {
            if ($DryRun) {
                Write-Output "[DryRun] 将删除桌面快捷方式: $desktopShortcut"
            } else {
                Remove-Item -LiteralPath $desktopShortcut -Force -ErrorAction SilentlyContinue
                Write-Output "已移除桌面快捷方式: $desktopShortcut"
            }
        }
    }
}

if (-not [string]::IsNullOrWhiteSpace($StartMenuDir) -and (Test-Path -LiteralPath $StartMenuDir)) {
    $safeStartMenu = Assert-SafeTargetDirectory -PathToCheck $StartMenuDir
    if ($DryRun) {
        Write-Output "[DryRun] 将删除开始菜单目录: $safeStartMenu"
    } else {
        Remove-Item -LiteralPath $safeStartMenu -Recurse -Force -ErrorAction SilentlyContinue
        Write-Output "已移除开始菜单快捷方式: $safeStartMenu"
    }
}

if (-not [string]::IsNullOrWhiteSpace($RegistryPath) -and (Test-Path -LiteralPath $RegistryPath)) {
    if ($DryRun) {
        Write-Output "[DryRun] 将删除卸载注册表项: $RegistryPath"
    } else {
        Remove-Item -LiteralPath $RegistryPath -Recurse -Force
        Write-Output "已注销卸载信息: $RegistryPath"
    }
}

if (Test-Path -LiteralPath $resolvedInstallDir) {
    $dirItem = Get-Item -LiteralPath $resolvedInstallDir -Force
    if ($dirItem.Attributes -band [System.IO.FileAttributes]::ReparsePoint) {
        throw "拒绝删除符号链接/重解析点目录: $resolvedInstallDir"
    }
    if ($DryRun) {
        Write-Output "[DryRun] 将按清单清理应用产物: $resolvedInstallDir"
    } else {
        $manifestName = '.nebulaterm-install-manifest.json'
        $manifestPath = Join-Path $resolvedInstallDir $manifestName
        $filesToRemove = @('nebulaterm.exe', 'uninstall.ps1', 'uninstall.exe', $manifestName)
        if (Test-Path -LiteralPath $manifestPath -PathType Leaf) {
            try {
                $parsed = Get-Content -LiteralPath $manifestPath -Raw -Encoding UTF8 | ConvertFrom-Json
                if ($parsed -and $parsed.files) {
                    $filesToRemove = @($parsed.files) + @($manifestName)
                }
            } catch {
                # 清单损坏时回退至内置产物白名单，绝不枚举删除未知用户文件。
            }
        }
        $prefix = $resolvedInstallDir.TrimEnd('\', '/') + '\'
        foreach ($rel in ($filesToRemove | Select-Object -Unique)) {
            if ([string]::IsNullOrWhiteSpace($rel) -or [System.IO.Path]::IsPathRooted($rel) -or $rel.Contains('..') -or $rel.Contains(':')) {
                continue
            }
            $candidate = [System.IO.Path]::GetFullPath((Join-Path $resolvedInstallDir $rel))
            if (-not $candidate.StartsWith($prefix, [System.StringComparison]::OrdinalIgnoreCase)) {
                continue
            }
            if (Test-Path -LiteralPath $candidate -PathType Leaf) {
                $item = Get-Item -LiteralPath $candidate -Force
                if (-not ($item.Attributes -band [System.IO.FileAttributes]::ReparsePoint)) {
                    Remove-Item -LiteralPath $candidate -Force -ErrorAction SilentlyContinue
                }
            }
        }
        $remaining = @(Get-ChildItem -LiteralPath $resolvedInstallDir -Force -ErrorAction SilentlyContinue)
        if ($remaining.Count -eq 0) {
            try {
                Remove-Item -LiteralPath $resolvedInstallDir -Force
                Write-Output "已移除空安装目录: $resolvedInstallDir"
            } catch [System.IO.IOException] {
                Write-Warning "所有程序文件已删除，但空目录仍被外部终端或资源管理器占用，关闭占用窗口后可手动删除: $resolvedInstallDir"
            }
        } else {
            Write-Output "安装目录中存在其他用户文件，已按清单仅清理应用产物并保留目录: $resolvedInstallDir"
        }
    }
}

Write-Output 'NebulaTerm 卸载完成（用户数据目录 %LOCALAPPDATA%\NebulaTerm 已保留）。'
'@
    return $template.Replace('__APP_VERSION__', $AppVersion)
}

function New-InstallScriptContent {
    param(
        [string]$AppVersion,
        [string]$RepoHomeUrl,
        [string]$UninstallScriptText
    )

    $utf8Bom = [System.Text.UTF8Encoding]::new($true)
    [byte[]]$uninstallBytes = $utf8Bom.GetPreamble() + $utf8Bom.GetBytes($UninstallScriptText)
    $uninstallBase64 = [Convert]::ToBase64String($uninstallBytes)

    $template = @'
<#
.SYNOPSIS
    将便携版 NebulaTerm __APP_VERSION__ 安装到自定义或默认目录，支持快捷方式、PATH 与卸载注册。
#>
[CmdletBinding()]
param(
    [string]$InstallDir = '',
    [string]$StartMenuDir = '',
    [string]$DesktopDir = '',
    [string]$RegistryPath = 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Uninstall\NebulaTerm',
    [switch]$AddToPath,
    [switch]$NoDesktopShortcut,
    [switch]$NoStartMenuShortcut,
    [switch]$NoRegistry,
    [switch]$NoLaunch,
    [switch]$Quiet,
    [switch]$DryRun
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

$appName = 'NebulaTerm'
$appVersion = '__APP_VERSION__'
$repoUrl = '__REPO_URL__'
$embeddedUninstallBase64 = '__UNINSTALL_BASE64__'

function Resolve-LocalFullPath {
    param([Parameter(Mandatory = $true)][string]$PathValue)

    if ([System.IO.Path]::IsPathRooted($PathValue)) {
        return [System.IO.Path]::GetFullPath($PathValue)
    }
    return [System.IO.Path]::GetFullPath((Join-Path (Get-Location).ProviderPath $PathValue))
}

function Test-IsInteractiveConsole {
    try {
        return [Environment]::UserInteractive -and (-not [Console]::IsInputRedirected)
    } catch {
        return $false
    }
}

function Assert-NotReparsePoint {
    param([string]$PathToCheck)

    if (Test-Path -LiteralPath $PathToCheck) {
        $item = Get-Item -LiteralPath $PathToCheck -Force
        if ($item.Attributes -band [System.IO.FileAttributes]::ReparsePoint) {
            throw "拒绝写入符号链接或重解析点目录: $PathToCheck"
        }
    }
}

function New-ShortcutFile {
    param(
        [Parameter(Mandatory = $true)][string]$ShortcutPath,
        [Parameter(Mandatory = $true)][string]$TargetPath,
        [string]$Arguments = '',
        [string]$WorkingDirectory = '',
        [string]$IconLocation = '',
        [string]$Description = ''
    )

    $wsh = New-Object -ComObject WScript.Shell
    $shortcut = $wsh.CreateShortcut($ShortcutPath)
    $shortcut.TargetPath = $TargetPath
    if (-not [string]::IsNullOrWhiteSpace($Arguments)) { $shortcut.Arguments = $Arguments }
    if (-not [string]::IsNullOrWhiteSpace($WorkingDirectory)) { $shortcut.WorkingDirectory = $WorkingDirectory }
    if (-not [string]::IsNullOrWhiteSpace($IconLocation)) { $shortcut.IconLocation = $IconLocation }
    if (-not [string]::IsNullOrWhiteSpace($Description)) { $shortcut.Description = $Description }
    $shortcut.Save()
}

$defaultInstallDir = if (-not [string]::IsNullOrWhiteSpace($env:LOCALAPPDATA)) {
    Join-Path $env:LOCALAPPDATA 'Programs\NebulaTerm'
} else {
    ''
}

# 交互式引导自定义安装目录与可选组件（当未显式传入 -InstallDir 且未开启 -Quiet/-DryRun 时）。
if ([string]::IsNullOrWhiteSpace($InstallDir) -and -not $Quiet -and -not $DryRun -and (Test-IsInteractiveConsole)) {
    Write-Output "=== NebulaTerm $appVersion 自定义安装 ==="
    $inputDir = Read-Host "请输入安装位置（直接回车使用默认路径: $defaultInstallDir）"
    $InstallDir = if ([string]::IsNullOrWhiteSpace($inputDir)) { $defaultInstallDir } else { $inputDir.Trim().Trim('"') }

    if (-not $NoDesktopShortcut) {
        $ansDesktop = Read-Host '是否创建桌面快捷方式？[Y/n]'
        if (-not [string]::IsNullOrWhiteSpace($ansDesktop) -and $ansDesktop.Trim() -match '^(?i:n|no)$') {
            $NoDesktopShortcut = $true
        }
    }
    if (-not $NoStartMenuShortcut) {
        $ansMenu = Read-Host '是否创建开始菜单快捷方式？[Y/n]'
        if (-not [string]::IsNullOrWhiteSpace($ansMenu) -and $ansMenu.Trim() -match '^(?i:n|no)$') {
            $NoStartMenuShortcut = $true
        }
    }
    if (-not $AddToPath) {
        $ansPath = Read-Host '是否将安装目录添加到用户 PATH 环境变量？[y/N]'
        if (-not [string]::IsNullOrWhiteSpace($ansPath) -and $ansPath.Trim() -match '^(?i:y|yes)$') {
            $AddToPath = $true
        }
    }
}

if ([string]::IsNullOrWhiteSpace($InstallDir)) {
    if ([string]::IsNullOrWhiteSpace($defaultInstallDir)) {
        throw '环境变量 LOCALAPPDATA 未设置，请显式指定 -InstallDir。'
    }
    $InstallDir = $defaultInstallDir
}
if ([string]::IsNullOrWhiteSpace($StartMenuDir) -and -not [string]::IsNullOrWhiteSpace($env:APPDATA)) {
    $StartMenuDir = Join-Path $env:APPDATA 'Microsoft\Windows\Start Menu\Programs\NebulaTerm'
}
if ([string]::IsNullOrWhiteSpace($DesktopDir)) {
    $DesktopDir = [Environment]::GetFolderPath('Desktop')
}

try {
    $sourceDir = $PSScriptRoot
    $sourceExe = Join-Path $sourceDir 'nebulaterm.exe'
    $sourceUninstall = Join-Path $sourceDir 'uninstall.ps1'

    if (-not (Test-Path -LiteralPath $sourceExe -PathType Leaf)) {
        throw "安装源文件缺失: $sourceExe"
    }

    $resolvedInstallDir = (Resolve-LocalFullPath -PathValue $InstallDir).TrimEnd('\', '/')
    $targetExe = Join-Path $resolvedInstallDir 'nebulaterm.exe'
    $targetUninstall = Join-Path $resolvedInstallDir 'uninstall.ps1'

    Write-Output "正在安装 $appName $appVersion 到: $resolvedInstallDir"

    $running = @(Get-Process -Name 'nebulaterm' -ErrorAction SilentlyContinue)
    foreach ($proc in $running) {
        $procPath = $null
        try { $procPath = $proc.MainModule.FileName } catch { $procPath = $null }
        if ($procPath -and $procPath.Equals($targetExe, [System.StringComparison]::OrdinalIgnoreCase)) {
            if ($DryRun) {
                Write-Output "[DryRun] 检测到运行中的 NebulaTerm 进程 (PID $($proc.Id))。"
            } else {
                throw "检测到 NebulaTerm 正在从 $targetExe 运行（PID $($proc.Id)），请先关闭 NebulaTerm 后重试安装。"
            }
        }
    }

    if (Test-Path -LiteralPath $resolvedInstallDir -PathType Container) {
        Assert-NotReparsePoint -PathToCheck $resolvedInstallDir
        $existingEntries = @(Get-ChildItem -LiteralPath $resolvedInstallDir -Force -ErrorAction SilentlyContinue)
        $hasManifest = Test-Path -LiteralPath (Join-Path $resolvedInstallDir '.nebulaterm-install-manifest.json') -PathType Leaf
        $isLegacyInstall = (Test-Path -LiteralPath $targetExe -PathType Leaf) -and (
            (Test-Path -LiteralPath $targetUninstall -PathType Leaf) -or
            (Test-Path -LiteralPath (Join-Path $resolvedInstallDir 'uninstall.exe') -PathType Leaf)
        )
        if ($existingEntries.Count -gt 0 -and -not $hasManifest -and -not $isLegacyInstall) {
            throw "目标目录非空，请选择空目录或在末尾追加 \NebulaTerm: $resolvedInstallDir"
        }
    }

    if ($DryRun) {
        Write-Output "[DryRun] 将创建安装目录: $resolvedInstallDir"
        Write-Output "[DryRun] 将复制 $sourceExe -> $targetExe"
        Write-Output "[DryRun] 将部署卸载脚本 -> $targetUninstall"
    } else {
        New-Item -ItemType Directory -Path $resolvedInstallDir -Force | Out-Null
        Assert-NotReparsePoint -PathToCheck $resolvedInstallDir
        Copy-Item -LiteralPath $sourceExe -Destination $targetExe -Force
        if (Test-Path -LiteralPath $sourceUninstall -PathType Leaf) {
            Copy-Item -LiteralPath $sourceUninstall -Destination $targetUninstall -Force
        } else {
            [System.IO.File]::WriteAllBytes($targetUninstall, [Convert]::FromBase64String($embeddedUninstallBase64))
        }
        $manifestObj = @{
            schema_version = 1
            app_version = $appVersion
            installed_at_utc = [DateTime]::UtcNow.ToString('yyyy-MM-ddTHH:mm:ssZ')
            files = @('nebulaterm.exe', 'uninstall.ps1', '.nebulaterm-install-manifest.json')
        }
        $manifestJson = $manifestObj | ConvertTo-Json -Depth 4
        [System.IO.File]::WriteAllText((Join-Path $resolvedInstallDir '.nebulaterm-install-manifest.json'), $manifestJson, [System.Text.UTF8Encoding]::new($false))
    }

    if (-not $NoStartMenuShortcut -and -not [string]::IsNullOrWhiteSpace($StartMenuDir)) {
        $resolvedStartMenu = Resolve-LocalFullPath -PathValue $StartMenuDir
        $startMenuAppLnk = Join-Path $resolvedStartMenu 'NebulaTerm.lnk'
        $startMenuUninstallLnk = Join-Path $resolvedStartMenu 'Uninstall NebulaTerm.lnk'
        $uninstallWorkDir = if (-not [string]::IsNullOrWhiteSpace($env:TEMP)) { $env:TEMP } else { $env:LOCALAPPDATA }

        if ($DryRun) {
            Write-Output "[DryRun] 将创建开始菜单快捷方式: $startMenuAppLnk"
            Write-Output "[DryRun] 将创建开始菜单卸载快捷方式: $startMenuUninstallLnk"
        } else {
            New-Item -ItemType Directory -Path $resolvedStartMenu -Force | Out-Null
            Assert-NotReparsePoint -PathToCheck $resolvedStartMenu
            New-ShortcutFile -ShortcutPath $startMenuAppLnk -TargetPath $targetExe -WorkingDirectory $resolvedInstallDir -IconLocation "$targetExe,0" -Description 'NebulaTerm - SSH & AI Terminal Workspace'
            New-ShortcutFile -ShortcutPath $startMenuUninstallLnk -TargetPath 'powershell.exe' -Arguments "-NoProfile -ExecutionPolicy Bypass -File `"$targetUninstall`" -InstallDir `"$resolvedInstallDir`"" -WorkingDirectory $uninstallWorkDir -Description 'Uninstall NebulaTerm'
            Write-Output "已创建开始菜单快捷方式: $resolvedStartMenu"
        }
    }

    if (-not $NoDesktopShortcut -and -not [string]::IsNullOrWhiteSpace($DesktopDir)) {
        $resolvedDesktop = Resolve-LocalFullPath -PathValue $DesktopDir
        $desktopAppLnk = Join-Path $resolvedDesktop 'NebulaTerm.lnk'
        if ($DryRun) {
            Write-Output "[DryRun] 将创建桌面快捷方式: $desktopAppLnk"
        } else {
            if (-not (Test-Path -LiteralPath $resolvedDesktop)) {
                New-Item -ItemType Directory -Path $resolvedDesktop -Force | Out-Null
            }
            New-ShortcutFile -ShortcutPath $desktopAppLnk -TargetPath $targetExe -WorkingDirectory $resolvedInstallDir -IconLocation "$targetExe,0" -Description 'NebulaTerm - SSH & AI Terminal Workspace'
            Write-Output "已创建桌面快捷方式: $desktopAppLnk"
        }
    }

    if ($AddToPath) {
        if ($DryRun) {
            Write-Output "[DryRun] 将添加到用户 PATH: $resolvedInstallDir"
        } else {
            $currentPath = [Environment]::GetEnvironmentVariable('Path', 'User')
            $entries = @()
            if (-not [string]::IsNullOrWhiteSpace($currentPath)) {
                $entries = @($currentPath.Split(';') | Where-Object { -not [string]::IsNullOrWhiteSpace($_) })
            }
            $alreadyExists = $false
            foreach ($e in $entries) {
                try {
                    if ([System.IO.Path]::GetFullPath($e.Trim()).TrimEnd('\', '/').Equals($resolvedInstallDir, [System.StringComparison]::OrdinalIgnoreCase)) {
                        $alreadyExists = $true
                        break
                    }
                } catch {}
            }
            if (-not $alreadyExists) {
                $entries += $resolvedInstallDir
                [Environment]::SetEnvironmentVariable('Path', ($entries -join ';'), 'User')
            }
            Write-Output "已添加到用户 PATH 环境变量: $resolvedInstallDir"
        }
    }

    if (-not $NoRegistry -and -not [string]::IsNullOrWhiteSpace($RegistryPath)) {
        $uninstallCmd = "powershell.exe -NoProfile -ExecutionPolicy Bypass -File `"$targetUninstall`" -InstallDir `"$resolvedInstallDir`""
        $quietUninstallCmd = "powershell.exe -NoProfile -ExecutionPolicy Bypass -File `"$targetUninstall`" -InstallDir `"$resolvedInstallDir`" -Quiet"
        $sizeSource = if (Test-Path -LiteralPath $targetExe -PathType Leaf) { $targetExe } else { $sourceExe }
        $estimatedSizeKb = [int][Math]::Ceiling((Get-Item -LiteralPath $sizeSource).Length / 1KB)

        if ($DryRun) {
            Write-Output "[DryRun] 将注册卸载表项: $RegistryPath (DisplayVersion=$appVersion)"
        } else {
            New-Item -Path $RegistryPath -Force | Out-Null
            New-ItemProperty -Path $RegistryPath -Name 'DisplayName' -Value $appName -PropertyType String -Force | Out-Null
            New-ItemProperty -Path $RegistryPath -Name 'DisplayVersion' -Value $appVersion -PropertyType String -Force | Out-Null
            New-ItemProperty -Path $RegistryPath -Name 'Publisher' -Value 'NebulaTerm Contributors' -PropertyType String -Force | Out-Null
            New-ItemProperty -Path $RegistryPath -Name 'InstallLocation' -Value $resolvedInstallDir -PropertyType String -Force | Out-Null
            New-ItemProperty -Path $RegistryPath -Name 'DisplayIcon' -Value "$targetExe,0" -PropertyType String -Force | Out-Null
            New-ItemProperty -Path $RegistryPath -Name 'UninstallString' -Value $uninstallCmd -PropertyType String -Force | Out-Null
            New-ItemProperty -Path $RegistryPath -Name 'QuietUninstallString' -Value $quietUninstallCmd -PropertyType String -Force | Out-Null
            New-ItemProperty -Path $RegistryPath -Name 'InstallDate' -Value (Get-Date -Format 'yyyyMMdd') -PropertyType String -Force | Out-Null
            New-ItemProperty -Path $RegistryPath -Name 'EstimatedSize' -Value $estimatedSizeKb -PropertyType DWord -Force | Out-Null
            New-ItemProperty -Path $RegistryPath -Name 'NoModify' -Value 1 -PropertyType DWord -Force | Out-Null
            New-ItemProperty -Path $RegistryPath -Name 'NoRepair' -Value 1 -PropertyType DWord -Force | Out-Null
            New-ItemProperty -Path $RegistryPath -Name 'URLInfoAbout' -Value $repoUrl -PropertyType String -Force | Out-Null
            Write-Output "已注册 Windows 应用与功能信息: $RegistryPath"
        }
    }

    Write-Output "$appName $appVersion 安装完成。"

    if (-not $DryRun -and -not $Quiet -and -not $NoLaunch -and (Test-IsInteractiveConsole)) {
        $answer = Read-Host "是否立即启动 $appName？[Y/n]"
        if ([string]::IsNullOrWhiteSpace($answer) -or $answer.Trim() -match '^(?i:y|yes)$') {
            Start-Process -FilePath $targetExe -WorkingDirectory $resolvedInstallDir | Out-Null
        }
    }
} catch {
    Write-Error $_
    if (-not $Quiet -and (Test-IsInteractiveConsole)) {
        $null = Read-Host '安装失败，按回车键退出'
    }
    exit 1
}
'@

    return $template.
        Replace('__APP_VERSION__', $AppVersion).
        Replace('__REPO_URL__', $RepoHomeUrl).
        Replace('__UNINSTALL_BASE64__', $uninstallBase64)
}

function New-PortableReadmeContent {
    param([string]$AppVersion, [string]$RepoHomeUrl)

    $content = @"
NebulaTerm $AppVersion (Windows x86_64 Portable)
================================================

快速开始 / Quick Start:
1. 绿色便携运行：直接双击本目录中的 nebulaterm.exe 即可运行，无需安装。
2. 图形化向导安装（推荐）：从 GitHub Releases 下载 NebulaTerm-$AppVersion-windows-x86_64-setup.exe，
   双击运行即可在可视化向导中自定义安装位置、安装范围（当前用户/所有用户）、快捷方式与 PATH 环境变量。
3. 便携包脚本安装（可选）：右键或通过 PowerShell 运行 install.ps1：
     powershell -NoProfile -ExecutionPolicy Bypass -File .\install.ps1
   交互模式可自定义安装目录、快捷方式及 PATH，也可通过命令行参数静默部署：
     powershell -NoProfile -ExecutionPolicy Bypass -File .\install.ps1 -InstallDir "D:\Apps\NebulaTerm" -AddToPath -Quiet

数据目录 / Data Directory:
- 默认用户数据目录：%LOCALAPPDATA%\NebulaTerm
- 首次升级时自动无损迁移旧版 %LOCALAPPDATA%\AI-SSH 中的配置与连接数据。
- 可通过环境变量 NEBULATERM_DATA_DIR（兼容 AI_SSH_DATA_DIR）自定义数据目录。

项目与更新地址 / Repository & Releases:
- $RepoHomeUrl
"@
    return ($content -replace "`r?`n", "`r`n")
}

$resolvedVersion = Resolve-PackageVersion -InputVersion $Version -RootPath $repoRoot
$numericVersion = Get-NumericAssemblyVersion -SemVer $resolvedVersion
$resolvedOutDir = if ([string]::IsNullOrWhiteSpace($OutDir)) {
    Join-Path $repoRoot 'dist'
} else {
    Resolve-FullPath -PathValue $OutDir
}
$resolvedBinaryPath = if ([string]::IsNullOrWhiteSpace($BinaryPath)) {
    Join-Path $repoRoot 'target\release\nebulaterm.exe'
} else {
    Resolve-FullPath -PathValue $BinaryPath
}

Write-Output "=== NebulaTerm Windows 打包开始 ==="
Write-Output "版本号   : $resolvedVersion (Assembly=$numericVersion)"
Write-Output "仓库地址 : $repoUrl"
Write-Output "输出目录 : $resolvedOutDir"

if (-not $SkipBuild) {
    $cargoScript = Join-Path $repoRoot 'scripts\cargo.ps1'
    if (-not (Test-Path -LiteralPath $cargoScript -PathType Leaf)) {
        throw "找不到 Cargo 构建脚本: $cargoScript"
    }
    $pwshCmd = Get-Command 'pwsh' -ErrorAction SilentlyContinue
    $shellExe = if ($pwshCmd) { $pwshCmd.Source } else { 'powershell.exe' }

    Write-Output "正在执行 Release 构建: $shellExe -NoProfile -ExecutionPolicy Bypass -File scripts\cargo.ps1 build --release -p nebulaterm"
    Push-Location -LiteralPath $repoRoot
    try {
        & $shellExe -NoProfile -ExecutionPolicy Bypass -File $cargoScript build --release -p nebulaterm
        if ($LASTEXITCODE -ne 0) {
            throw "Cargo release 构建失败，退出码: $LASTEXITCODE"
        }
    } finally {
        Pop-Location
    }
}

$srcPe = Assert-ValidPeExecutable -Path $resolvedBinaryPath -MinBytes 1048576 -RequireAmd64
Write-Output ("源二进制验证通过: {0} ({1:N0} 字节, 架构 {2})" -f $srcPe.Path, $srcPe.Size, $srcPe.Machine)

$frameworkDir = Join-Path $env:SystemRoot 'Microsoft.NET\Framework64\v4.0.30319'
$cscPath = Join-Path $frameworkDir 'csc.exe'
if (-not (Test-Path -LiteralPath $cscPath -PathType Leaf)) {
    throw "未找到 Windows 内置 .NET Framework 64 位编译器: $cscPath"
}

$installerSrcDir = Join-Path $repoRoot 'scripts\windows-installer'
$coreCs = Join-Path $installerSrcDir 'InstallerCore.cs'
$setupCs = Join-Path $installerSrcDir 'SetupWizard.cs'
$uninstallCs = Join-Path $installerSrcDir 'Uninstaller.cs'
$manifestPath = Join-Path $installerSrcDir 'app.manifest'
$iconPath = Join-Path $repoRoot 'crates\app\assets\branding\nebulaterm.ico'
$logoPngPath = Join-Path $repoRoot 'crates\app\assets\branding\nebulaterm-128.png'

foreach ($required in @($coreCs, $setupCs, $uninstallCs, $manifestPath, $iconPath, $logoPngPath)) {
    if (-not (Test-Path -LiteralPath $required -PathType Leaf)) {
        throw "缺少安装向导构建所需文件: $required"
    }
}

New-Item -ItemType Directory -Path $resolvedOutDir -Force | Out-Null

$setupFileName = "NebulaTerm-$resolvedVersion-windows-x86_64-setup.exe"
$portableFileName = "NebulaTerm-$resolvedVersion-windows-x86_64-portable.zip"
$finalSetupPath = Join-Path $resolvedOutDir $setupFileName
$finalPortablePath = Join-Path $resolvedOutDir $portableFileName

$tempRoot = Join-Path $env:TEMP ("nebulaterm-win-pkg-" + [guid]::NewGuid().ToString('N'))
$payloadStageDir = Join-Path $tempRoot 'payload'
$portableStageDir = Join-Path $tempRoot 'portable'
$buildOutDir = Join-Path $tempRoot 'out'

New-Item -ItemType Directory -Path $payloadStageDir, $portableStageDir, $buildOutDir -Force | Out-Null

try {
    Add-Type -AssemblyName System.IO.Compression.FileSystem
    $utf8Bom = [System.Text.UTF8Encoding]::new($true)
    $utf8NoBom = [System.Text.UTF8Encoding]::new($false)

    # 1. 编译独立图形化卸载程序 uninstall.exe
    $uninstallAsmInfoPath = Join-Path $tempRoot 'UninstallAssemblyInfo.cs'
    [System.IO.File]::WriteAllText(
        $uninstallAsmInfoPath,
        (New-AssemblyInfoContent -Title 'NebulaTerm Uninstaller' -Description 'NebulaTerm Uninstaller' -NumericVersion $numericVersion -InformationalVersion $resolvedVersion),
        $utf8NoBom
    )
    $stagedUninstallExe = Join-Path $payloadStageDir 'uninstall.exe'
    Write-Output '正在编译图形化卸载程序: uninstall.exe ...'
    Invoke-CscBuild `
        -CscPath $cscPath `
        -FrameworkDir $frameworkDir `
        -OutputPath $stagedUninstallExe `
        -SourceFiles @($coreCs, $uninstallCs, $uninstallAsmInfoPath) `
        -IconPath $iconPath `
        -ManifestPath $manifestPath `
        -EmbeddedResources @("`"$logoPngPath`",NebulaTerm.Logo.png")

    $uninstallPe = Assert-ValidPeExecutable -Path $stagedUninstallExe -MinBytes 8192 -RequireAmd64
    Write-Output ("卸载程序编译通过: {0} ({1:N0} 字节, 架构 {2})" -f $uninstallPe.Path, $uninstallPe.Size, $uninstallPe.Machine)

    # 2. 打包内嵌压缩载荷 payload.zip（nebulaterm.exe + uninstall.exe）
    Copy-Item -LiteralPath $resolvedBinaryPath -Destination (Join-Path $payloadStageDir 'nebulaterm.exe') -Force
    $payloadZipPath = Join-Path $tempRoot 'payload.zip'
    Write-Output '正在压缩安装程序内嵌载荷: payload.zip ...'
    [System.IO.Compression.ZipFile]::CreateFromDirectory(
        $payloadStageDir,
        $payloadZipPath,
        [System.IO.Compression.CompressionLevel]::Optimal,
        $false
    )

    # 3. 编译单文件图形化安装向导 NebulaTerm-<Version>-windows-x86_64-setup.exe
    $setupAsmInfoPath = Join-Path $tempRoot 'SetupAssemblyInfo.cs'
    [System.IO.File]::WriteAllText(
        $setupAsmInfoPath,
        (New-AssemblyInfoContent -Title "NebulaTerm $resolvedVersion Setup" -Description 'NebulaTerm Setup Wizard' -NumericVersion $numericVersion -InformationalVersion $resolvedVersion),
        $utf8NoBom
    )
    $stagedSetupExe = Join-Path $buildOutDir $setupFileName
    Write-Output "正在编译图形化安装向导: $setupFileName ..."
    Invoke-CscBuild `
        -CscPath $cscPath `
        -FrameworkDir $frameworkDir `
        -OutputPath $stagedSetupExe `
        -SourceFiles @($coreCs, $setupCs, $setupAsmInfoPath) `
        -IconPath $iconPath `
        -ManifestPath $manifestPath `
        -EmbeddedResources @(
            "`"$payloadZipPath`",NebulaTerm.Payload.zip",
            "`"$logoPngPath`",NebulaTerm.Logo.png"
        )

    $setupPe = Assert-ValidPeExecutable -Path $stagedSetupExe -MinBytes 1048576 -RequireAmd64
    Copy-Item -LiteralPath $stagedSetupExe -Destination $finalSetupPath -Force
    Write-Output ("安装程序验证通过: {0} ({1:N0} 字节, 架构 {2})" -f $finalSetupPath, $setupPe.Size, $setupPe.Machine)

    # 4. 准备并打包便携版 ZIP（nebulaterm.exe + README.txt + install.ps1）
    $uninstallContent = (New-UninstallScriptContent -AppVersion $resolvedVersion) -replace "`r?`n", "`r`n"
    $installContent = (New-InstallScriptContent -AppVersion $resolvedVersion -RepoHomeUrl $repoUrl -UninstallScriptText $uninstallContent) -replace "`r?`n", "`r`n"
    $readmeContent = New-PortableReadmeContent -AppVersion $resolvedVersion -RepoHomeUrl $repoUrl

    Copy-Item -LiteralPath $resolvedBinaryPath -Destination (Join-Path $portableStageDir 'nebulaterm.exe') -Force
    [System.IO.File]::WriteAllText((Join-Path $portableStageDir 'README.txt'), $readmeContent, $utf8NoBom)
    [System.IO.File]::WriteAllText((Join-Path $portableStageDir 'install.ps1'), $installContent, $utf8Bom)

    if (Test-Path -LiteralPath $finalPortablePath) {
        Remove-Item -LiteralPath $finalPortablePath -Force
    }

    Write-Output "正在构建便携压缩包: $portableFileName ..."
    [System.IO.Compression.ZipFile]::CreateFromDirectory(
        $portableStageDir,
        $finalPortablePath,
        [System.IO.Compression.CompressionLevel]::Optimal,
        $false
    )

    if (-not (Test-Path -LiteralPath $finalPortablePath -PathType Leaf)) {
        throw "未能生成便携压缩包: $finalPortablePath"
    }

    $zipArchive = [System.IO.Compression.ZipFile]::OpenRead($finalPortablePath)
    try {
        $entryNames = @($zipArchive.Entries | ForEach-Object { $_.FullName })
        foreach ($requiredEntry in @('nebulaterm.exe', 'README.txt', 'install.ps1')) {
            if ($entryNames -notcontains $requiredEntry) {
                throw "便携压缩包缺少必要文件 '$requiredEntry'，当前条目: $($entryNames -join ', ')"
            }
        }
    } finally {
        $zipArchive.Dispose()
    }

    $setupInfo = Get-Item -LiteralPath $finalSetupPath
    $portableInfo = Get-Item -LiteralPath $finalPortablePath
    if ($portableInfo.Length -le 1048576) {
        throw "便携压缩包体积异常（$($portableInfo.Length) 字节）: $finalPortablePath"
    }

    $setupHash = (Get-FileHash -LiteralPath $finalSetupPath -Algorithm SHA256).Hash.ToLowerInvariant()
    $portableHash = (Get-FileHash -LiteralPath $finalPortablePath -Algorithm SHA256).Hash.ToLowerInvariant()

    Write-Output ''
    Write-Output '=== Windows 发行包构建完成 ==='
    @(
        [pscustomobject]@{
            File   = $setupInfo.Name
            Bytes  = $setupInfo.Length
            MB     = [Math]::Round($setupInfo.Length / 1MB, 2)
            SHA256 = $setupHash
            Path   = $setupInfo.FullName
        },
        [pscustomobject]@{
            File   = $portableInfo.Name
            Bytes  = $portableInfo.Length
            MB     = [Math]::Round($portableInfo.Length / 1MB, 2)
            SHA256 = $portableHash
            Path   = $portableInfo.FullName
        }
    ) | Format-Table -AutoSize
} finally {
    if (Test-Path -LiteralPath $tempRoot) {
        Remove-Item -LiteralPath $tempRoot -Recurse -Force -ErrorAction SilentlyContinue
    }
}
