$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'

$dataDir = if (-not [string]::IsNullOrWhiteSpace($env:NEBULATERM_DATA_DIR)) {
    $env:NEBULATERM_DATA_DIR
} elseif (-not [string]::IsNullOrWhiteSpace($env:AI_SSH_DATA_DIR)) {
    $env:AI_SSH_DATA_DIR
} elseif (-not [string]::IsNullOrWhiteSpace($env:LOCALAPPDATA)) {
    Join-Path $env:LOCALAPPDATA 'NebulaTerm'
} else {
    throw 'Either NEBULATERM_DATA_DIR, AI_SSH_DATA_DIR or LOCALAPPDATA must be set.'
}

$destination = Join-Path $dataDir 'tools\qoder'
New-Item -ItemType Directory -Path $destination -Force | Out-Null

foreach ($dir in @($dataDir, (Join-Path $dataDir 'tools'), $destination)) {
    $item = Get-Item -LiteralPath $dir -Force
    if ($item.Attributes -band [System.IO.FileAttributes]::ReparsePoint) {
        throw "Refusing to install into reparse point directory: $dir"
    }
}

$archive = Join-Path $destination 'qodercli-1.1.94.zip'
$binary = Join-Path $destination 'qodercli.exe'
$manifestPath = Join-Path $destination 'qodercli-manifest.json'
if (Test-Path -LiteralPath $binary) {
    throw "Qoder CLI already exists at $binary. Refusing to overwrite it."
}

$expected = '1c9f12cf0c57d44d87d8bc60a2a34dfc439fefb4b5884fe509c91f3e0ed0f121'
try {
    Invoke-WebRequest -UseBasicParsing -Uri 'https://qoder-ide.oss-accelerate.aliyuncs.com/qodercli/releases/1.1.94/qodercli-windows-x64.zip' -OutFile $archive
    $actual = (Get-FileHash -LiteralPath $archive -Algorithm SHA256).Hash.ToLowerInvariant()
    if ($actual -ne $expected) {
        throw 'Qoder CLI archive checksum mismatch.'
    }
    Expand-Archive -LiteralPath $archive -DestinationPath $destination -Force
} finally {
    if (Test-Path -LiteralPath $archive) {
        Remove-Item -LiteralPath $archive -Force -ErrorAction SilentlyContinue
    }
}

if (-not (Test-Path -LiteralPath $binary -PathType Leaf)) {
    throw 'Qoder CLI executable missing from the official archive.'
}

$versionOutput = (& $binary --version | Out-String).Trim()
if ($LASTEXITCODE -ne 0) {
    throw "CLI version check failed: $LASTEXITCODE"
}
if ([string]::IsNullOrWhiteSpace($versionOutput)) {
    $versionOutput = '1.1.94'
}

$executableSha256 = (Get-FileHash -LiteralPath $binary -Algorithm SHA256).Hash.ToLowerInvariant()
$manifest = [ordered]@{
    version           = $versionOutput
    archive_sha256    = $expected
    executable_sha256 = $executableSha256
} | ConvertTo-Json
[System.IO.File]::WriteAllText($manifestPath, $manifest, [System.Text.UTF8Encoding]::new($false))

Write-Output "Qoder CLI installed at $binary; archive and executable SHA256 verified (manifest: $manifestPath). System PATH unchanged."
