$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'
$project = Split-Path $PSScriptRoot -Parent
$destination = Join-Path $project '.tools\qoder'
New-Item -ItemType Directory -Path $destination -Force | Out-Null
$archive = Join-Path $destination 'qodercli-1.1.94.zip'
$binary = Join-Path $destination 'qodercli.exe'
if (Test-Path $binary) { throw "Qoder CLI already exists at $binary. Refusing to overwrite it." }
Invoke-WebRequest -UseBasicParsing -Uri 'https://qoder-ide.oss-accelerate.aliyuncs.com/qodercli/releases/1.1.94/qodercli-windows-x64.zip' -OutFile $archive
$expected = '1c9f12cf0c57d44d87d8bc60a2a34dfc439fefb4b5884fe509c91f3e0ed0f121'
$actual = (Get-FileHash -LiteralPath $archive -Algorithm SHA256).Hash.ToLowerInvariant()
if ($actual -ne $expected) { throw 'Qoder CLI archive checksum mismatch.' }
Expand-Archive -LiteralPath $archive -DestinationPath $destination
if (-not (Test-Path $binary -PathType Leaf)) { throw 'Qoder CLI executable missing from the official archive.' }
& $binary --version
if ($LASTEXITCODE -ne 0) { throw "CLI version check failed: $LASTEXITCODE" }
Write-Output "Qoder CLI installed at $binary; archive SHA256 verified. System PATH unchanged."
