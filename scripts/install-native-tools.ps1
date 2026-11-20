$ErrorActionPreference = 'Stop'
$installer = 'C:\Program Files (x86)\Microsoft Visual Studio\Installer\setup.exe'
$arguments = 'modify --installPath "D:\Microsoft Visual Studio\18\Community" --add Microsoft.VisualStudio.Workload.NativeDesktop --includeRecommended --passive --norestart'
$process = Start-Process -FilePath $installer -ArgumentList $arguments -Verb RunAs -Wait -PassThru
if ($process.ExitCode -notin @(0, 3010)) {
    throw "Visual Studio Installer exited with code $($process.ExitCode)"
}
Write-Output "Visual Studio Installer exit code: $($process.ExitCode)"
