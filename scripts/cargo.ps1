$CargoArgs = $args
$ErrorActionPreference = 'Stop'
$env:RUSTUP_HOME = 'H:\DevTools\Rust\rustup'
$env:CARGO_HOME = 'H:\DevTools\Rust\cargo'
$env:PATH = "$env:CARGO_HOME\bin;$env:PATH"
$vswhere = 'C:\Program Files (x86)\Microsoft Visual Studio\Installer\vswhere.exe'
$visualStudio = & $vswhere -latest -products '*' -property installationPath
if (-not $visualStudio) { throw 'Visual Studio with Desktop development with C++ is required.' }
Import-Module (Join-Path $visualStudio 'Common7\Tools\Microsoft.VisualStudio.DevShell.dll')
Enter-VsDevShell -VsInstallPath $visualStudio -SkipAutomaticLocation -DevCmdArguments '-arch=x64 -host_arch=x64' | Out-Null
$linker = Get-Command link.exe -ErrorAction Stop
if ($linker.Source -notlike '*\VC\Tools\MSVC\*') { throw "Microsoft linker unavailable; resolved to $($linker.Source). Finish installing the C++ workload first." }
if ($env:WindowsSdkDir -and $env:WindowsSDKVersion) {
    $fxc = Join-Path $env:WindowsSdkDir "bin\$($env:WindowsSDKVersion.TrimEnd('\'))\x64\fxc.exe"
    if (Test-Path $fxc) { $env:GPUI_FXC_PATH = $fxc }
}
& "$env:CARGO_HOME\bin\cargo.exe" @CargoArgs
exit $LASTEXITCODE
