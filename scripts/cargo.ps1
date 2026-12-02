$CargoArgs = @($args)
$ErrorActionPreference = 'Stop'

function Resolve-CargoExecutable {
    if ($env:NEBULATERM_RUSTUP_HOME -and -not $env:RUSTUP_HOME) {
        $env:RUSTUP_HOME = $env:NEBULATERM_RUSTUP_HOME
    }
    if ($env:NEBULATERM_CARGO_HOME -and -not $env:CARGO_HOME) {
        $env:CARGO_HOME = $env:NEBULATERM_CARGO_HOME
    }

    if ($env:NEBULATERM_CARGO_EXE) {
        if (-not (Test-Path -LiteralPath $env:NEBULATERM_CARGO_EXE -PathType Leaf)) {
            throw "NEBULATERM_CARGO_EXE points to a missing file: $($env:NEBULATERM_CARGO_EXE)"
        }
        $cargoBinDir = Split-Path -Parent $env:NEBULATERM_CARGO_EXE
        $env:PATH = "$cargoBinDir;$env:PATH"
        return $env:NEBULATERM_CARGO_EXE
    }

    # 1. Prefer user-configured CARGO_HOME when present.
    if ($env:CARGO_HOME) {
        $fromCargoHome = Join-Path $env:CARGO_HOME 'bin\cargo.exe'
        if (Test-Path -LiteralPath $fromCargoHome -PathType Leaf) {
            $env:PATH = "$($env:CARGO_HOME)\bin;$env:PATH"
            return $fromCargoHome
        }
    }

    # 2. Prefer cargo.exe already available on PATH.
    $onPath = Get-Command cargo.exe -ErrorAction SilentlyContinue
    if ($onPath -and (Test-Path -LiteralPath $onPath.Source -PathType Leaf)) {
        return $onPath.Source
    }

    # 3. Check standard rustup default location under USERPROFILE.
    if ($env:USERPROFILE) {
        $defaultCargoHome = Join-Path $env:USERPROFILE '.cargo'
        $defaultCargo = Join-Path $defaultCargoHome 'bin\cargo.exe'
        if (Test-Path -LiteralPath $defaultCargo -PathType Leaf) {
            if (-not $env:CARGO_HOME) { $env:CARGO_HOME = $defaultCargoHome }
            if (-not $env:RUSTUP_HOME) {
                $defaultRustup = Join-Path $env:USERPROFILE '.rustup'
                if (Test-Path -LiteralPath $defaultRustup -PathType Container) {
                    $env:RUSTUP_HOME = $defaultRustup
                }
            }
            $env:PATH = "$defaultCargoHome\bin;$env:PATH"
            return $defaultCargo
        }
    }

    # 4. Optional local fallback directories (only when standard PATH / USERPROFILE has no cargo).
    $fallbackRoots = @()
    if ($env:NEBULATERM_RUST_ROOT) { $fallbackRoots += $env:NEBULATERM_RUST_ROOT }
    $fallbackRoots += 'H:\DevTools\Rust'
    foreach ($root in $fallbackRoots) {
        $candidateCargoHome = Join-Path $root 'cargo'
        $candidateCargo = Join-Path $candidateCargoHome 'bin\cargo.exe'
        if (Test-Path -LiteralPath $candidateCargo -PathType Leaf) {
            if (-not $env:CARGO_HOME) { $env:CARGO_HOME = $candidateCargoHome }
            if (-not $env:RUSTUP_HOME) {
                $candidateRustup = Join-Path $root 'rustup'
                if (Test-Path -LiteralPath $candidateRustup -PathType Container) {
                    $env:RUSTUP_HOME = $candidateRustup
                }
            }
            $env:PATH = "$candidateCargoHome\bin;$env:PATH"
            return $candidateCargo
        }
    }

    throw 'cargo.exe not found. Install Rust via rustup or set CARGO_HOME / NEBULATERM_CARGO_EXE.'
}

function Normalize-PowerShellCargoArgs {
    param([string[]]$RawArgs)

    if ($RawArgs.Count -lt 2 -or ($RawArgs -contains '--')) {
        return $RawArgs
    }

    # PowerShell strips an unquoted `--` separator before populating `$args`.
    # Re-insert `--` ahead of well-known pass-through flags so standard Cargo
    # invocations work without extra quoting in PowerShell.
    $subcommand = $RawArgs[0]
    $passthroughIndex = -1
    switch ($subcommand) {
        'clippy' {
            for ($i = 1; $i -lt $RawArgs.Count; $i++) {
                if ($RawArgs[$i] -in @('-D', '-W', '-A', '-F')) {
                    $passthroughIndex = $i
                    break
                }
            }
        }
        'fmt' {
            for ($i = 1; $i -lt $RawArgs.Count; $i++) {
                if ($RawArgs[$i] -eq '--check') {
                    $passthroughIndex = $i
                    break
                }
            }
        }
        'test' {
            for ($i = 1; $i -lt $RawArgs.Count; $i++) {
                if ($RawArgs[$i] -in @('--ignored', '--include-ignored', '--nocapture', '--exact') -or
                    $RawArgs[$i] -like '--test-threads*') {
                    $passthroughIndex = $i
                    break
                }
            }
        }
    }

    if ($passthroughIndex -ge 1) {
        $before = if ($passthroughIndex -gt 0) { @($RawArgs[0..($passthroughIndex - 1)]) } else { @() }
        $after = @($RawArgs[$passthroughIndex..($RawArgs.Count - 1)])
        return @($before + @('--') + $after)
    }
    return $RawArgs
}

$cargoExe = Resolve-CargoExecutable
$CargoArgs = Normalize-PowerShellCargoArgs -RawArgs $CargoArgs

# Reuse an already-loaded MSVC DevShell if link.exe is on PATH; otherwise load Visual Studio via vswhere.
$existingLinker = Get-Command link.exe -ErrorAction SilentlyContinue
if (-not ($existingLinker -and $existingLinker.Source -like '*\VC\Tools\MSVC\*')) {
    $vswhereCandidates = @(
        (Join-Path ${env:ProgramFiles(x86)} 'Microsoft Visual Studio\Installer\vswhere.exe'),
        (Join-Path $env:ProgramFiles 'Microsoft Visual Studio\Installer\vswhere.exe')
    ) | Where-Object { $_ -and (Test-Path -LiteralPath $_ -PathType Leaf) }
    $vswhere = $vswhereCandidates | Select-Object -First 1
    if (-not $vswhere) {
        throw 'Visual Studio with Desktop development with C++ is required (vswhere.exe not found).'
    }
    $visualStudio = & $vswhere -latest -products '*' -property installationPath
    if (-not $visualStudio) {
        throw 'Visual Studio with Desktop development with C++ is required.'
    }
    Import-Module (Join-Path $visualStudio 'Common7\Tools\Microsoft.VisualStudio.DevShell.dll')
    Enter-VsDevShell -VsInstallPath $visualStudio -SkipAutomaticLocation -DevCmdArguments '-arch=x64 -host_arch=x64' | Out-Null
}

$linker = Get-Command link.exe -ErrorAction Stop
if ($linker.Source -notlike '*\VC\Tools\MSVC\*') {
    throw "Microsoft linker unavailable; resolved to $($linker.Source). Finish installing the C++ workload first."
}

if (-not $env:GPUI_FXC_PATH -and $env:WindowsSdkDir -and $env:WindowsSDKVersion) {
    $fxc = Join-Path $env:WindowsSdkDir "bin\$($env:WindowsSDKVersion.TrimEnd('\'))\x64\fxc.exe"
    if (Test-Path -LiteralPath $fxc -PathType Leaf) {
        $env:GPUI_FXC_PATH = $fxc
    }
}

& $cargoExe @CargoArgs
exit $LASTEXITCODE
