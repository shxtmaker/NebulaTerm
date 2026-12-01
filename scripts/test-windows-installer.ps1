#Requires -Version 5.1
<#
.SYNOPSIS
    Automated isolated test suite for NebulaTerm Windows InstallerCore (R05).
    Compiles InstallerCore.cs with a disposable dummy payload zip and tests
    install validation, manifest generation, manifest-only uninstall, legacy
    directory compatibility, and safe deferred cleanup without modifying host
    registry, PATH, Desktop, or Start Menu.
#>
[CmdletBinding()]
param()

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

$repoRoot = Split-Path -Parent $PSScriptRoot
$coreCs = Join-Path $repoRoot 'scripts\windows-installer\InstallerCore.cs'
$frameworkDir = Join-Path $env:WINDIR 'Microsoft.NET\Framework64\v4.0.30319'
$cscPath = Join-Path $frameworkDir 'csc.exe'

if (-not (Test-Path -LiteralPath $cscPath -PathType Leaf)) {
    throw "csc.exe not found at $cscPath"
}

$tempRoot = Join-Path ([System.IO.Path]::GetTempPath()) ("nebulaterm-r05-test-" + [Guid]::NewGuid().ToString('N'))
New-Item -ItemType Directory -Path $tempRoot -Force | Out-Null

try {
    Add-Type -AssemblyName System.IO.Compression.FileSystem
    $payloadDir = Join-Path $tempRoot 'payload'
    New-Item -ItemType Directory -Path $payloadDir -Force | Out-Null
    [System.IO.File]::WriteAllText((Join-Path $payloadDir 'nebulaterm.exe'), 'DUMMY-NEBULATERM-EXE')
    [System.IO.File]::WriteAllText((Join-Path $payloadDir 'uninstall.exe'), 'DUMMY-UNINSTALL-EXE')

    $payloadZip = Join-Path $tempRoot 'payload.zip'
    [System.IO.Compression.ZipFile]::CreateFromDirectory($payloadDir, $payloadZip)

    $harnessCs = Join-Path $tempRoot 'InstallerTestRunner.cs'
    $harnessCode = @'
using System;
using System.IO;
using System.Reflection;

namespace NebulaTerm.Installer
{
    internal static class InstallerTestRunner
    {
        private static int _failures = 0;

        private static void Check(bool condition, string message)
        {
            if (!condition)
            {
                Console.Error.WriteLine("FAIL: " + message);
                _failures++;
            }
            else
            {
                Console.WriteLine("PASS: " + message);
            }
        }

        private static UninstallOptions IsolatedUninstallOptions(string installDir, string scratchRoot)
        {
            return new UninstallOptions
            {
                InstallDir = installDir,
                DesktopDir = Path.Combine(scratchRoot, "fake-desktop"),
                StartMenuDir = Path.Combine(scratchRoot, "fake-startmenu"),
                RegistryPath = @"HKCU\Software\NebulaTerm-R05-Test-NonExistent-" + Guid.NewGuid().ToString("N"),
                Scope = InstallScope.CurrentUser,
                RemoveUserData = false,
                Quiet = true,
                DryRun = false
            };
        }

        public static int Main(string[] args)
        {
            string root = Path.Combine(Path.GetTempPath(), "nebulaterm-r05-cases-" + Guid.NewGuid().ToString("N"));
            Directory.CreateDirectory(root);
            try
            {
                // Case 1: Non-empty unrelated directory MUST be rejected by ValidateInstallPath.
                string nonEmpty = Path.Combine(root, "user-docs");
                Directory.CreateDirectory(nonEmpty);
                File.WriteAllText(Path.Combine(nonEmpty, "important.docx"), "DO-NOT-DELETE");
                InstallValidationResult v1 = InstallerCore.ValidateInstallPath(nonEmpty, InstallScope.CurrentUser, 1024);
                Check(!v1.IsValid, "Case 1: ValidateInstallPath rejects non-empty unrelated directory (got IsValid=" + v1.IsValid + ", msg=" + v1.Message + ")");

                // Case 2: Valid empty directory install writes manifest; uninstall preserves user sentinel file & subdir.
                string installDir2 = Path.Combine(root, "case2", "NebulaTerm");
                InstallOptions opts2 = new InstallOptions
                {
                    Scope = InstallScope.CurrentUser,
                    InstallDir = installDir2,
                    DesktopDir = Path.Combine(root, "c2-desktop"),
                    StartMenuDir = Path.Combine(root, "c2-startmenu"),
                    CreateDesktopShortcut = false,
                    CreateStartMenuShortcut = false,
                    AddToPath = false,
                    RegisterUninstall = false,
                    LaunchAfterInstall = false,
                    Quiet = true,
                    DryRun = false
                };
                InstallerCore.ExecuteInstall(opts2, null, null);
                string manifestPath2 = Path.Combine(installDir2, ".nebulaterm-install-manifest.json");
                Check(File.Exists(Path.Combine(installDir2, "nebulaterm.exe")), "Case 2: nebulaterm.exe installed");
                Check(File.Exists(Path.Combine(installDir2, "uninstall.exe")), "Case 2: uninstall.exe installed");
                Check(File.Exists(manifestPath2), "Case 2: .nebulaterm-install-manifest.json written on install");

                string sentinelFile = Path.Combine(installDir2, "user-sentinel.txt");
                string sentinelSubDir = Path.Combine(installDir2, "user-folder");
                string sentinelNested = Path.Combine(sentinelSubDir, "notes.txt");
                Directory.CreateDirectory(sentinelSubDir);
                File.WriteAllText(sentinelFile, "KEEP-ME-100-PERCENT");
                File.WriteAllText(sentinelNested, "KEEP-NESTED-100-PERCENT");

                string deferred2;
                InstallerCore.ExecuteUninstall(IsolatedUninstallOptions(installDir2, root), null, null, out deferred2);
                Check(!File.Exists(Path.Combine(installDir2, "nebulaterm.exe")), "Case 2: nebulaterm.exe removed on uninstall");
                Check(!File.Exists(Path.Combine(installDir2, "uninstall.exe")), "Case 2: uninstall.exe removed on uninstall");
                Check(!File.Exists(manifestPath2), "Case 2: manifest removed on uninstall");
                Check(File.Exists(sentinelFile) && File.ReadAllText(sentinelFile) == "KEEP-ME-100-PERCENT", "Case 2: user sentinel file preserved 100% intact");
                Check(File.Exists(sentinelNested) && File.ReadAllText(sentinelNested) == "KEEP-NESTED-100-PERCENT", "Case 2: user sentinel subdirectory preserved 100% intact");
                Check(Directory.Exists(installDir2), "Case 2: non-empty install dir preserved");

                // Case 3: Empty install directory (no extra user files) is removed cleanly on uninstall.
                string installDir3 = Path.Combine(root, "case3", "NebulaTerm");
                InstallOptions opts3 = new InstallOptions
                {
                    Scope = InstallScope.CurrentUser,
                    InstallDir = installDir3,
                    DesktopDir = Path.Combine(root, "c3-desktop"),
                    StartMenuDir = Path.Combine(root, "c3-startmenu"),
                    CreateDesktopShortcut = false,
                    CreateStartMenuShortcut = false,
                    AddToPath = false,
                    RegisterUninstall = false,
                    LaunchAfterInstall = false,
                    Quiet = true,
                    DryRun = false
                };
                InstallerCore.ExecuteInstall(opts3, null, null);
                string deferred3;
                InstallerCore.ExecuteUninstall(IsolatedUninstallOptions(installDir3, root), null, null, out deferred3);
                Check(!Directory.Exists(installDir3), "Case 3: empty install directory removed cleanly on uninstall");

                // Case 4: Legacy v0.4.x install directory (no manifest) containing user sentinels:
                //   4a. ValidateInstallPath allows upgrade on legacy install dir
                //   4b. Direct uninstall deletes ONLY built-in whitelist and preserves user sentinels
                string legacyDir = Path.Combine(root, "case4", "LegacyApp");
                Directory.CreateDirectory(legacyDir);
                File.WriteAllText(Path.Combine(legacyDir, "nebulaterm.exe"), "LEGACY-EXE");
                File.WriteAllText(Path.Combine(legacyDir, "uninstall.exe"), "LEGACY-UNINSTALL");
                string legacySentinel = Path.Combine(legacyDir, "my-configs.ini");
                string legacySub = Path.Combine(legacyDir, "my-scripts");
                Directory.CreateDirectory(legacySub);
                string legacySubFile = Path.Combine(legacySub, "deploy.sh");
                File.WriteAllText(legacySentinel, "LEGACY-USER-SENTINEL");
                File.WriteAllText(legacySubFile, "echo keep");

                InstallValidationResult vLegacy = InstallerCore.ValidateInstallPath(legacyDir, InstallScope.CurrentUser, 1024);
                Check(vLegacy.IsValid, "Case 4a: ValidateInstallPath allows upgrade over legacy v0.4.x directory");

                string deferred4;
                InstallerCore.ExecuteUninstall(IsolatedUninstallOptions(legacyDir, root), null, null, out deferred4);
                Check(!File.Exists(Path.Combine(legacyDir, "nebulaterm.exe")), "Case 4b: legacy nebulaterm.exe cleaned by whitelist");
                Check(!File.Exists(Path.Combine(legacyDir, "uninstall.exe")), "Case 4b: legacy uninstall.exe cleaned by whitelist");
                Check(File.Exists(legacySentinel) && File.ReadAllText(legacySentinel) == "LEGACY-USER-SENTINEL", "Case 4b: legacy user sentinel file preserved");
                Check(File.Exists(legacySubFile) && File.ReadAllText(legacySubFile) == "echo keep", "Case 4b: legacy user subdirectory preserved");
                Check(Directory.Exists(legacyDir), "Case 4b: non-empty legacy directory preserved");

                // Case 4c: Upgrading a legacy directory writes the new manifest.
                string legacyUpgradeDir = Path.Combine(root, "case4c", "LegacyUpgrade");
                Directory.CreateDirectory(legacyUpgradeDir);
                File.WriteAllText(Path.Combine(legacyUpgradeDir, "nebulaterm.exe"), "OLD");
                File.WriteAllText(Path.Combine(legacyUpgradeDir, "uninstall.exe"), "OLD");
                File.WriteAllText(Path.Combine(legacyUpgradeDir, "user-keep.txt"), "KEEP-ON-UPGRADE");
                InstallOptions optsUpgrade = new InstallOptions
                {
                    Scope = InstallScope.CurrentUser,
                    InstallDir = legacyUpgradeDir,
                    DesktopDir = Path.Combine(root, "c4c-desktop"),
                    StartMenuDir = Path.Combine(root, "c4c-startmenu"),
                    CreateDesktopShortcut = false,
                    CreateStartMenuShortcut = false,
                    AddToPath = false,
                    RegisterUninstall = false,
                    LaunchAfterInstall = false,
                    Quiet = true,
                    DryRun = false
                };
                InstallerCore.ExecuteInstall(optsUpgrade, null, null);
                Check(File.Exists(Path.Combine(legacyUpgradeDir, ".nebulaterm-install-manifest.json")), "Case 4c: upgrade over legacy directory writes manifest");
                Check(File.ReadAllText(Path.Combine(legacyUpgradeDir, "user-keep.txt")) == "KEEP-ON-UPGRADE", "Case 4c: user file preserved during upgrade");

                // Case 5: Tampered manifest entry with path traversal (..\escape.txt) must never delete outside files.
                string outsideVictim = Path.Combine(root, "case4c", "outside-victim.txt");
                File.WriteAllText(outsideVictim, "OUTSIDE-MUST-SURVIVE");
                File.WriteAllText(
                    Path.Combine(legacyUpgradeDir, ".nebulaterm-install-manifest.json"),
                    "{\"schema_version\":1,\"app_version\":\"0.4.4\",\"files\":[\"nebulaterm.exe\",\"uninstall.exe\",\"..\\\\outside-victim.txt\",\".nebulaterm-install-manifest.json\"]}"
                );
                string deferred5;
                InstallerCore.ExecuteUninstall(IsolatedUninstallOptions(legacyUpgradeDir, root), null, null, out deferred5);
                Check(File.Exists(outsideVictim) && File.ReadAllText(outsideVictim) == "OUTSIDE-MUST-SURVIVE", "Case 5: manifest traversal entry rejected and outside file untouched");
                Check(File.Exists(Path.Combine(legacyUpgradeDir, "user-keep.txt")), "Case 5: user file in dir still preserved");

                // Case 6: NormalizePickedInstallDir appends \NebulaTerm unless already named NebulaTerm or existing install;
                // BuildDeferredCleanupArguments NEVER uses recursive rmdir /S.
                string pickedPlain = Path.Combine(root, "MyTools");
                Directory.CreateDirectory(pickedPlain);
                string normalizedPlain = InstallerCore.NormalizePickedInstallDir(pickedPlain);
                Check(string.Equals(normalizedPlain, Path.Combine(pickedPlain, "NebulaTerm"), StringComparison.OrdinalIgnoreCase), "Case 6a: NormalizePickedInstallDir appends \\NebulaTerm for plain dir");

                string pickedNamed = Path.Combine(root, "NebulaTerm");
                string normalizedNamed = InstallerCore.NormalizePickedInstallDir(pickedNamed);
                Check(string.Equals(normalizedNamed, pickedNamed, StringComparison.OrdinalIgnoreCase), "Case 6b: NormalizePickedInstallDir keeps dir already ending with NebulaTerm");

                string deferredCmd = InstallerCore.BuildDeferredCleanupArguments(pickedNamed, Path.Combine(pickedNamed, "uninstall.exe"));
                Check(deferredCmd.IndexOf("/S", StringComparison.OrdinalIgnoreCase) < 0, "Case 6c: deferred cleanup NEVER uses /S recursive rmdir: " + deferredCmd);
                Check(deferredCmd.IndexOf("rmdir \"", StringComparison.OrdinalIgnoreCase) >= 0, "Case 6d: deferred cleanup uses non-recursive rmdir: " + deferredCmd);
            }
            finally
            {
                try { Directory.Delete(root, true); } catch { }
            }

            if (_failures > 0)
            {
                Console.Error.WriteLine(string.Format("TOTAL FAILURES: {0}", _failures));
                return 1;
            }
            Console.WriteLine("ALL WINDOWS INSTALLER R05 TESTS PASSED.");
            return 0;
        }
    }
}
'@
    [System.IO.File]::WriteAllText($harnessCs, $harnessCode, [System.Text.UTF8Encoding]::new($false))

    $testExe = Join-Path $tempRoot 'InstallerTestRunner.exe'
    $refs = @(
        (Join-Path $frameworkDir 'System.dll'),
        (Join-Path $frameworkDir 'System.Core.dll'),
        (Join-Path $frameworkDir 'System.Drawing.dll'),
        (Join-Path $frameworkDir 'System.Windows.Forms.dll'),
        (Join-Path $frameworkDir 'System.IO.Compression.dll'),
        (Join-Path $frameworkDir 'System.IO.Compression.FileSystem.dll')
    )
    $rsp = Join-Path $tempRoot 'build.rsp'
    $rspLines = New-Object System.Collections.Generic.List[string]
    $rspLines.Add('/nologo')
    $rspLines.Add('/target:exe')
    $rspLines.Add('/platform:x64')
    $rspLines.Add('/utf8output')
    $rspLines.Add("/out:`"$testExe`"")
    foreach ($r in $refs) { $rspLines.Add("/reference:`"$r`"") }
    $rspLines.Add("/resource:`"$payloadZip`",NebulaTerm.Payload.zip")
    $rspLines.Add("`"$coreCs`"")
    $rspLines.Add("`"$harnessCs`"")
    [System.IO.File]::WriteAllText($rsp, ($rspLines -join "`r`n"), [System.Text.UTF8Encoding]::new($false))

    $compileOut = & $cscPath "@$rsp" 2>&1
    if ($LASTEXITCODE -ne 0) {
        throw "Failed to compile installer test harness:`n$($compileOut -join "`n")"
    }

    & $testExe
    exit $LASTEXITCODE
}
finally {
    if (Test-Path -LiteralPath $tempRoot) {
        Remove-Item -LiteralPath $tempRoot -Recurse -Force -ErrorAction SilentlyContinue
    }
}
