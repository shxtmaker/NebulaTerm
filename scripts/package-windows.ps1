<#
.SYNOPSIS
    构建并打包 NebulaTerm Windows 发行包（IExpress 安装程序 .exe 与便携压缩包 .zip）。

.DESCRIPTION
    从 target\release\nebulaterm.exe 生成两个与内置更新器（crates/app/src/updater.rs）
    命名规范对齐的 Windows x86_64 发行产物：
      1. NebulaTerm-<Version>-windows-x86_64-setup.exe     （原生 iexpress.exe 自解压安装程序）
      2. NebulaTerm-<Version>-windows-x86_64-portable.zip  （绿色便携包，含 nebulaterm.exe、README.txt、install.ps1）

.PARAMETER Version
    发行版本号（例如 "0.2.0" 或 "v0.2.0"）。留空时自动从 Cargo.toml 的 [workspace.package] 读取。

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
$repoUrl = 'http://192.168.3.100:3300/lqy/Qshell'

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

function New-UninstallScriptContent {
    param([string]$AppVersion)

    $template = @'
<#
.SYNOPSIS
    卸载当前用户安装的 NebulaTerm（__APP_VERSION__）。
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
    if ([string]::IsNullOrWhiteSpace($env:LOCALAPPDATA)) {
        throw '环境变量 LOCALAPPDATA 未设置，请显式指定 -InstallDir。'
    }
    $InstallDir = Join-Path $env:LOCALAPPDATA 'Programs\NebulaTerm'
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

# 同时切换 PowerShell 与 Win32 进程工作目录（Windows PowerShell 5.1 中 Set-Location 不会更新进程 CWD）。
if (-not [string]::IsNullOrWhiteSpace($env:TEMP) -and (Test-Path -LiteralPath $env:TEMP -PathType Container)) {
    Set-Location -LiteralPath $env:TEMP
    [System.IO.Directory]::SetCurrentDirectory($env:TEMP)
}

# 仅停止路径位于当前安装目录内的 nebulaterm 进程。
$runningProcs = @(Get-Process -Name 'nebulaterm' -ErrorAction SilentlyContinue)
foreach ($proc in $runningProcs) {
    $procPath = $null
    try {
        $procPath = $proc.MainModule.FileName
    } catch {
        $procPath = $null
    }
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

# 删除指向当前安装目录的桌面快捷方式。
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

# 删除开始菜单快捷方式目录。
if (-not [string]::IsNullOrWhiteSpace($StartMenuDir) -and (Test-Path -LiteralPath $StartMenuDir)) {
    $safeStartMenu = Assert-SafeTargetDirectory -PathToCheck $StartMenuDir
    if ($DryRun) {
        Write-Output "[DryRun] 将删除开始菜单目录: $safeStartMenu"
    } else {
        Remove-Item -LiteralPath $safeStartMenu -Recurse -Force -ErrorAction SilentlyContinue
        Write-Output "已移除开始菜单快捷方式: $safeStartMenu"
    }
}

# 删除 Windows 添加/删除程序注册表项。
if (-not [string]::IsNullOrWhiteSpace($RegistryPath) -and (Test-Path -LiteralPath $RegistryPath)) {
    if ($DryRun) {
        Write-Output "[DryRun] 将删除卸载注册表项: $RegistryPath"
    } else {
        Remove-Item -LiteralPath $RegistryPath -Recurse -Force
        Write-Output "已注销卸载信息: $RegistryPath"
    }
}

# 删除安装目录文件（保留 %LOCALAPPDATA%\NebulaTerm 用户配置与会话数据）。
if (Test-Path -LiteralPath $resolvedInstallDir) {
    $dirItem = Get-Item -LiteralPath $resolvedInstallDir -Force
    if ($dirItem.Attributes -band [System.IO.FileAttributes]::ReparsePoint) {
        throw "拒绝删除符号链接/重解析点目录: $resolvedInstallDir"
    }
    if ($DryRun) {
        Write-Output "[DryRun] 将删除安装目录: $resolvedInstallDir"
    } else {
        Get-ChildItem -LiteralPath $resolvedInstallDir -Force -ErrorAction SilentlyContinue | ForEach-Object {
            Remove-Item -LiteralPath $_.FullName -Recurse -Force
        }
        try {
            Remove-Item -LiteralPath $resolvedInstallDir -Recurse -Force
            Write-Output "已移除安装目录: $resolvedInstallDir"
        } catch [System.IO.IOException] {
            Write-Warning "所有程序文件已删除，但空目录仍被外部终端或资源管理器占用，关闭占用窗口后可手动删除: $resolvedInstallDir"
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

    # 将 uninstall.ps1 编码为 Base64 内嵌，以便从便携包运行 install.ps1 时也能生成有效的卸载脚本。
    $utf8Bom = [System.Text.UTF8Encoding]::new($true)
    [byte[]]$uninstallBytes = $utf8Bom.GetPreamble() + $utf8Bom.GetBytes($UninstallScriptText)
    $uninstallBase64 = [Convert]::ToBase64String($uninstallBytes)

    $template = @'
<#
.SYNOPSIS
    将 NebulaTerm __APP_VERSION__ 安装到当前用户目录，创建快捷方式并注册卸载信息。
#>
[CmdletBinding()]
param(
    [string]$InstallDir = '',
    [string]$StartMenuDir = '',
    [string]$DesktopDir = '',
    [string]$RegistryPath = 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Uninstall\NebulaTerm',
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

if ([string]::IsNullOrWhiteSpace($InstallDir)) {
    if ([string]::IsNullOrWhiteSpace($env:LOCALAPPDATA)) {
        throw '环境变量 LOCALAPPDATA 未设置，请显式指定 -InstallDir。'
    }
    $InstallDir = Join-Path $env:LOCALAPPDATA 'Programs\NebulaTerm'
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
    if (-not [string]::IsNullOrWhiteSpace($Arguments)) {
        $shortcut.Arguments = $Arguments
    }
    if (-not [string]::IsNullOrWhiteSpace($WorkingDirectory)) {
        $shortcut.WorkingDirectory = $WorkingDirectory
    }
    if (-not [string]::IsNullOrWhiteSpace($IconLocation)) {
        $shortcut.IconLocation = $IconLocation
    }
    if (-not [string]::IsNullOrWhiteSpace($Description)) {
        $shortcut.Description = $Description
    }
    $shortcut.Save()
}

try {
    $sourceDir = $PSScriptRoot
    $sourceExe = Join-Path $sourceDir 'nebulaterm.exe'
    $sourceUninstall = Join-Path $sourceDir 'uninstall.ps1'

    if (-not (Test-Path -LiteralPath $sourceExe -PathType Leaf)) {
        throw "安装源文件缺失: $sourceExe"
    }

    $resolvedInstallDir = Resolve-LocalFullPath -PathValue $InstallDir
    $targetExe = Join-Path $resolvedInstallDir 'nebulaterm.exe'
    $targetUninstall = Join-Path $resolvedInstallDir 'uninstall.ps1'

    Write-Output "正在安装 $appName $appVersion 到: $resolvedInstallDir"

    # 检查目标路径是否有运行中的 NebulaTerm 实例，避免覆盖时文件被锁。
    $running = @(Get-Process -Name 'nebulaterm' -ErrorAction SilentlyContinue)
    foreach ($proc in $running) {
        $procPath = $null
        try {
            $procPath = $proc.MainModule.FileName
        } catch {
            $procPath = $null
        }
        if ($procPath -and $procPath.Equals($targetExe, [System.StringComparison]::OrdinalIgnoreCase)) {
            if ($DryRun) {
                Write-Output "[DryRun] 检测到运行中的 NebulaTerm 进程 (PID $($proc.Id))。"
            } else {
                throw "检测到 NebulaTerm 正在从 $targetExe 运行（PID $($proc.Id)），请先关闭 NebulaTerm 后重试安装。"
            }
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
    }

    # 创建开始菜单快捷方式。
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
            New-ShortcutFile `
                -ShortcutPath $startMenuAppLnk `
                -TargetPath $targetExe `
                -WorkingDirectory $resolvedInstallDir `
                -IconLocation "$targetExe,0" `
                -Description 'NebulaTerm - SSH & AI Terminal Workspace'
            New-ShortcutFile `
                -ShortcutPath $startMenuUninstallLnk `
                -TargetPath 'powershell.exe' `
                -Arguments "-NoProfile -ExecutionPolicy Bypass -File `"$targetUninstall`"" `
                -WorkingDirectory $uninstallWorkDir `
                -Description 'Uninstall NebulaTerm'
            Write-Output "已创建开始菜单快捷方式: $resolvedStartMenu"
        }
    }

    # 创建桌面快捷方式。
    if (-not $NoDesktopShortcut -and -not [string]::IsNullOrWhiteSpace($DesktopDir)) {
        $resolvedDesktop = Resolve-LocalFullPath -PathValue $DesktopDir
        $desktopAppLnk = Join-Path $resolvedDesktop 'NebulaTerm.lnk'
        if ($DryRun) {
            Write-Output "[DryRun] 将创建桌面快捷方式: $desktopAppLnk"
        } else {
            if (-not (Test-Path -LiteralPath $resolvedDesktop)) {
                New-Item -ItemType Directory -Path $resolvedDesktop -Force | Out-Null
            }
            New-ShortcutFile `
                -ShortcutPath $desktopAppLnk `
                -TargetPath $targetExe `
                -WorkingDirectory $resolvedInstallDir `
                -IconLocation "$targetExe,0" `
                -Description 'NebulaTerm - SSH & AI Terminal Workspace'
            Write-Output "已创建桌面快捷方式: $desktopAppLnk"
        }
    }

    # 注册 Windows 添加/删除程序（当前用户 HKCU）。
    if (-not $NoRegistry -and -not [string]::IsNullOrWhiteSpace($RegistryPath)) {
        $uninstallCmd = "powershell.exe -NoProfile -ExecutionPolicy Bypass -File `"$targetUninstall`""
        $quietUninstallCmd = "powershell.exe -NoProfile -ExecutionPolicy Bypass -File `"$targetUninstall`" -Quiet"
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

    # 交互式模式下询问是否立即启动 NebulaTerm（从安装目录启动，避免锁定 IExpress 临时解压目录）。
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
1. 绿色便携运行：直接双击本目录中的 nebulaterm.exe 即可运行，无需管理员权限。
2. 本地标准安装（可选）：右键或通过 PowerShell 运行 install.ps1：
     powershell -NoProfile -ExecutionPolicy Bypass -File .\install.ps1
   安装脚本会将 NebulaTerm 复制到 %LOCALAPPDATA%\Programs\NebulaTerm\，
   创建开始菜单与桌面快捷方式，并注册到 Windows「应用与功能」以便随时卸载。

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
Write-Output "版本号   : $resolvedVersion"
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

$iexpressPath = Join-Path $env:SystemRoot 'System32\iexpress.exe'
if (-not (Test-Path -LiteralPath $iexpressPath -PathType Leaf)) {
    throw "未找到 Windows 原生打包工具 iexpress.exe: $iexpressPath"
}

New-Item -ItemType Directory -Path $resolvedOutDir -Force | Out-Null

$setupFileName = "NebulaTerm-$resolvedVersion-windows-x86_64-setup.exe"
$portableFileName = "NebulaTerm-$resolvedVersion-windows-x86_64-portable.zip"
$finalSetupPath = Join-Path $resolvedOutDir $setupFileName
$finalPortablePath = Join-Path $resolvedOutDir $portableFileName

# 在纯 ASCII 临时目录中构建 IExpress（避免 SED 使用 ANSI 读取非 ASCII 输出路径时出错）。
$tempRoot = Join-Path $env:TEMP ("nebulaterm-win-pkg-" + [guid]::NewGuid().ToString('N'))
$setupStageDir = Join-Path $tempRoot 'setup'
$portableStageDir = Join-Path $tempRoot 'portable'
$iexpressOutDir = Join-Path $tempRoot 'out'

New-Item -ItemType Directory -Path $setupStageDir, $portableStageDir, $iexpressOutDir -Force | Out-Null

try {
    $utf8Bom = [System.Text.UTF8Encoding]::new($true)
    $utf8NoBom = [System.Text.UTF8Encoding]::new($false)

    $uninstallContent = (New-UninstallScriptContent -AppVersion $resolvedVersion) -replace "`r?`n", "`r`n"
    $installContent = (New-InstallScriptContent -AppVersion $resolvedVersion -RepoHomeUrl $repoUrl -UninstallScriptText $uninstallContent) -replace "`r?`n", "`r`n"
    $readmeContent = New-PortableReadmeContent -AppVersion $resolvedVersion -RepoHomeUrl $repoUrl

    # 1. 准备 IExpress 安装包暂存文件（nebulaterm.exe + install.ps1 + uninstall.ps1）
    Copy-Item -LiteralPath $resolvedBinaryPath -Destination (Join-Path $setupStageDir 'nebulaterm.exe') -Force
    [System.IO.File]::WriteAllText((Join-Path $setupStageDir 'install.ps1'), $installContent, $utf8Bom)
    [System.IO.File]::WriteAllText((Join-Path $setupStageDir 'uninstall.ps1'), $uninstallContent, $utf8Bom)

    $stagedSetupExe = Join-Path $iexpressOutDir $setupFileName
    $sedPath = Join-Path $tempRoot 'nebulaterm-setup.sed'

    $sedContent = @"
[Version]
Class=IEXPRESS
SEDVersion=3
[Options]
PackagePurpose=InstallApp
ShowInstallProgramWindow=0
HideExtractAnimation=0
UseLongFileName=1
InsideCompressed=0
CAB_FixedSize=0
CAB_ResvCodeSigning=0
RebootMode=N
InstallPrompt=
DisplayLicense=
FinishMessage=
TargetName=$stagedSetupExe
FriendlyName=NebulaTerm $resolvedVersion Setup
AppLaunched=powershell.exe -NoProfile -ExecutionPolicy Bypass -File install.ps1
PostInstallCmd=<None>
AdminQuietInstCmd=powershell.exe -NoProfile -ExecutionPolicy Bypass -File install.ps1 -Quiet -NoLaunch
UserQuietInstCmd=powershell.exe -NoProfile -ExecutionPolicy Bypass -File install.ps1 -Quiet -NoLaunch
SourceFiles=SourceFiles
CompressionType=LZX
CompressionMemory=21
[Strings]
FILE0="nebulaterm.exe"
FILE1="install.ps1"
FILE2="uninstall.ps1"
[SourceFiles]
SourceFiles0=$setupStageDir\
[SourceFiles0]
%FILE0%=
%FILE1%=
%FILE2%=
"@ -replace "`r?`n", "`r`n"

    # SED 文件必须采用无 BOM ASCII/ANSI 编码供 GetPrivateProfileStringA 解析。
    [System.IO.File]::WriteAllText($sedPath, $sedContent, [System.Text.Encoding]::ASCII)

    Write-Output "正在使用 iexpress.exe 构建安装程序: $setupFileName ..."
    $iexpressProc = Start-Process -FilePath $iexpressPath -ArgumentList @('/N', '/Q', $sedPath) -Wait -PassThru
    if ($iexpressProc.ExitCode -ne 0) {
        throw "iexpress.exe 构建失败，退出码: $($iexpressProc.ExitCode)"
    }
    if (-not (Test-Path -LiteralPath $stagedSetupExe -PathType Leaf)) {
        throw "iexpress.exe 未生成预期的安装程序: $stagedSetupExe"
    }

    $setupPe = Assert-ValidPeExecutable -Path $stagedSetupExe -MinBytes 1048576 -RequireAmd64
    Copy-Item -LiteralPath $stagedSetupExe -Destination $finalSetupPath -Force
    Write-Output ("安装程序验证通过: {0} ({1:N0} 字节, 架构 {2})" -f $finalSetupPath, $setupPe.Size, $setupPe.Machine)

    # 2. 准备并打包便携版 ZIP（nebulaterm.exe + README.txt + install.ps1）
    Copy-Item -LiteralPath $resolvedBinaryPath -Destination (Join-Path $portableStageDir 'nebulaterm.exe') -Force
    [System.IO.File]::WriteAllText((Join-Path $portableStageDir 'README.txt'), $readmeContent, $utf8NoBom)
    [System.IO.File]::WriteAllText((Join-Path $portableStageDir 'install.ps1'), $installContent, $utf8Bom)

    if (Test-Path -LiteralPath $finalPortablePath) {
        Remove-Item -LiteralPath $finalPortablePath -Force
    }

    Write-Output "正在构建便携压缩包: $portableFileName ..."
    Add-Type -AssemblyName System.IO.Compression.FileSystem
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
