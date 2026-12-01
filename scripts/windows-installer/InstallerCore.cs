// NebulaTerm Windows 安装与卸载核心引擎（兼容 Windows 内置 .NET Framework 4.x / C# 5.0 编译器）。
using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.IO.Compression;
using System.Reflection;
using System.Runtime.InteropServices;
using System.Security.AccessControl;
using System.Security.Principal;
using System.Text;
using System.Threading;
using Microsoft.Win32;

namespace NebulaTerm.Installer
{
    internal enum InstallScope
    {
        CurrentUser,
        AllUsers
    }

    internal sealed class InstallOptions
    {
        public InstallScope Scope = InstallScope.CurrentUser;
        public string InstallDir = string.Empty;
        public string StartMenuDir = string.Empty;
        public string DesktopDir = string.Empty;
        public string RegistryPath = string.Empty;
        public bool CreateDesktopShortcut = true;
        public bool CreateStartMenuShortcut = true;
        public bool AddToPath = false;
        public bool RegisterUninstall = true;
        public bool LaunchAfterInstall = true;
        public bool Quiet = false;
        public bool DryRun = false;
        public bool AutoStart = false;
        public bool CloseRunningProcess = false;
    }

    internal sealed class UninstallOptions
    {
        public string InstallDir = string.Empty;
        public string StartMenuDir = string.Empty;
        public string DesktopDir = string.Empty;
        public string RegistryPath = string.Empty;
        public InstallScope Scope = InstallScope.CurrentUser;
        public bool RemoveUserData = false;
        public bool Quiet = false;
        public bool DryRun = false;
    }

    internal sealed class InstallValidationResult
    {
        public bool IsValid;
        public bool NeedsElevation;
        public string NormalizedDir;
        public string Message;
        public long RequiredBytes;
        public long AvailableBytes;
    }

    internal sealed class ExistingInstallInfo
    {
        public InstallScope Scope;
        public string InstallDir;
        public string Version;
        public bool AddedToPath;
    }

    internal static class InstallerMetadata
    {
        public const string AppName = "NebulaTerm";
        public const string ExeName = "nebulaterm.exe";
        public const string UninstallerExeName = "uninstall.exe";
        public const string ManifestFileName = ".nebulaterm-install-manifest.json";
        public const string Publisher = "NebulaTerm Contributors";
        public const string RepoUrl = "https://github.com/shxtmaker/NebulaTerm";
        public const string UninstallSubKey = @"Software\Microsoft\Windows\CurrentVersion\Uninstall\NebulaTerm";
        public const string PayloadResourceName = "NebulaTerm.Payload.zip";
        public const string LogoResourceName = "NebulaTerm.Logo.png";
        public static readonly string[] LegacyBuiltinArtifactWhitelist = new string[]
        {
            ExeName,
            UninstallerExeName,
            "NebulaTerm-Uninstall.exe",
            "uninstall.ps1",
            ManifestFileName
        };

        public static string GetAppVersion()
        {
            var attrs = Assembly.GetExecutingAssembly().GetCustomAttributes(typeof(AssemblyInformationalVersionAttribute), false);
            if (attrs != null && attrs.Length > 0)
            {
                var info = attrs[0] as AssemblyInformationalVersionAttribute;
                if (info != null && !string.IsNullOrWhiteSpace(info.InformationalVersion))
                {
                    return info.InformationalVersion.Trim();
                }
            }
            Version v = Assembly.GetExecutingAssembly().GetName().Version;
            if (v != null)
            {
                return string.Format("{0}.{1}.{2}", v.Major, v.Minor, v.Build);
            }
            return "0.0.0";
        }
    }

    internal static class InstallerCore
    {
        public static string GetDefaultInstallDir(InstallScope scope)
        {
            if (scope == InstallScope.AllUsers)
            {
                string pf = Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles);
                if (string.IsNullOrWhiteSpace(pf))
                {
                    pf = Environment.GetEnvironmentVariable("ProgramFiles");
                }
                if (string.IsNullOrWhiteSpace(pf))
                {
                    pf = @"C:\Program Files";
                }
                return Path.Combine(pf, InstallerMetadata.AppName);
            }

            string localAppData = Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData);
            if (string.IsNullOrWhiteSpace(localAppData))
            {
                localAppData = Environment.GetEnvironmentVariable("LOCALAPPDATA");
            }
            if (string.IsNullOrWhiteSpace(localAppData))
            {
                localAppData = Environment.GetFolderPath(Environment.SpecialFolder.UserProfile);
            }
            return Path.Combine(localAppData, @"Programs\NebulaTerm");
        }

        public static string GetDefaultStartMenuDir(InstallScope scope)
        {
            string programs = scope == InstallScope.AllUsers
                ? Environment.GetFolderPath(Environment.SpecialFolder.CommonPrograms)
                : Environment.GetFolderPath(Environment.SpecialFolder.Programs);
            if (string.IsNullOrWhiteSpace(programs))
            {
                return string.Empty;
            }
            return Path.Combine(programs, InstallerMetadata.AppName);
        }

        public static string GetDefaultDesktopDir(InstallScope scope)
        {
            return scope == InstallScope.AllUsers
                ? Environment.GetFolderPath(Environment.SpecialFolder.CommonDesktopDirectory)
                : Environment.GetFolderPath(Environment.SpecialFolder.DesktopDirectory);
        }

        public static string GetDefaultDataDir()
        {
            string envDir = Environment.GetEnvironmentVariable("NEBULATERM_DATA_DIR");
            if (!string.IsNullOrWhiteSpace(envDir))
            {
                return envDir.Trim();
            }
            string localAppData = Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData);
            if (string.IsNullOrWhiteSpace(localAppData))
            {
                localAppData = Environment.GetEnvironmentVariable("LOCALAPPDATA") ?? ".";
            }
            return Path.Combine(localAppData, InstallerMetadata.AppName);
        }

        public static bool IsAdministrator()
        {
            try
            {
                using (WindowsIdentity identity = WindowsIdentity.GetCurrent())
                {
                    if (identity == null)
                    {
                        return false;
                    }
                    WindowsPrincipal principal = new WindowsPrincipal(identity);
                    return principal.IsInRole(WindowsBuiltInRole.Administrator);
                }
            }
            catch
            {
                return false;
            }
        }

        public static ExistingInstallInfo DetectExistingInstall()
        {
            ExistingInstallInfo hkcu = ReadExistingInstallFromHive(Registry.CurrentUser, InstallScope.CurrentUser);
            if (hkcu != null)
            {
                return hkcu;
            }
            return ReadExistingInstallFromHive(Registry.LocalMachine, InstallScope.AllUsers);
        }

        private static ExistingInstallInfo ReadExistingInstallFromHive(RegistryKey hive, InstallScope scope)
        {
            try
            {
                using (RegistryKey key = hive.OpenSubKey(InstallerMetadata.UninstallSubKey, false))
                {
                    if (key == null)
                    {
                        return null;
                    }
                    string loc = key.GetValue("InstallLocation") as string;
                    if (string.IsNullOrWhiteSpace(loc))
                    {
                        return null;
                    }
                    string ver = key.GetValue("DisplayVersion") as string ?? string.Empty;
                    object addedObj = key.GetValue("AddedToPath");
                    bool added = addedObj is int && ((int)addedObj) != 0;
                    return new ExistingInstallInfo
                    {
                        Scope = scope,
                        InstallDir = loc.Trim(),
                        Version = ver.Trim(),
                        AddedToPath = added
                    };
                }
            }
            catch
            {
                return null;
            }
        }

        public static long EstimatePayloadRequiredBytes()
        {
            try
            {
                using (Stream stream = Assembly.GetExecutingAssembly().GetManifestResourceStream(InstallerMetadata.PayloadResourceName))
                {
                    if (stream == null)
                    {
                        return 40L * 1024L * 1024L;
                    }
                    long total = 0;
                    using (ZipArchive archive = new ZipArchive(stream, ZipArchiveMode.Read, true))
                    {
                        foreach (ZipArchiveEntry entry in archive.Entries)
                        {
                            total += entry.Length;
                        }
                    }
                    return total > 0 ? total : 40L * 1024L * 1024L;
                }
            }
            catch
            {
                return 40L * 1024L * 1024L;
            }
        }

        public static string NormalizeFullPath(string rawPath)
        {
            if (string.IsNullOrWhiteSpace(rawPath))
            {
                return string.Empty;
            }
            string cleaned = rawPath.Trim().Trim('"');
            if (cleaned.Length == 0)
            {
                return string.Empty;
            }
            string full = Path.GetFullPath(cleaned);
            string root = Path.GetPathRoot(full);
            if (!string.Equals(full, root, StringComparison.OrdinalIgnoreCase))
            {
                full = full.TrimEnd('\\', '/');
            }
            return full;
        }

        public static bool IsProtectedDirectory(string fullPath)
        {
            if (string.IsNullOrWhiteSpace(fullPath))
            {
                return true;
            }
            string normalized = fullPath.TrimEnd('\\', '/');
            string root = (Path.GetPathRoot(fullPath) ?? string.Empty).TrimEnd('\\', '/');
            if (string.IsNullOrWhiteSpace(normalized) || string.Equals(normalized, root, StringComparison.OrdinalIgnoreCase))
            {
                return true;
            }

            string[] protectedCandidates = new string[]
            {
                Environment.GetFolderPath(Environment.SpecialFolder.UserProfile),
                Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData),
                Environment.GetFolderPath(Environment.SpecialFolder.ApplicationData),
                Environment.GetFolderPath(Environment.SpecialFolder.Windows),
                Environment.GetFolderPath(Environment.SpecialFolder.System),
                Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles),
                Environment.GetFolderPath(Environment.SpecialFolder.ProgramFilesX86),
                Environment.GetFolderPath(Environment.SpecialFolder.DesktopDirectory),
                Environment.GetFolderPath(Environment.SpecialFolder.MyDocuments),
                Environment.GetEnvironmentVariable("ProgramData")
            };

            foreach (string candidate in protectedCandidates)
            {
                if (string.IsNullOrWhiteSpace(candidate))
                {
                    continue;
                }
                try
                {
                    string cNorm = Path.GetFullPath(candidate).TrimEnd('\\', '/');
                    if (string.Equals(normalized, cNorm, StringComparison.OrdinalIgnoreCase))
                    {
                        return true;
                    }
                }
                catch
                {
                }
            }
            return false;
        }

        public static void AssertNotReparsePoint(string path)
        {
            if (Directory.Exists(path) || File.Exists(path))
            {
                FileAttributes attrs = File.GetAttributes(path);
                if ((attrs & FileAttributes.ReparsePoint) != 0)
                {
                    throw new IOException("拒绝操作符号链接或重解析点目录: " + path);
                }
            }
        }

        public static bool RequiresElevationForDirectory(string fullPath, InstallScope scope)
        {
            if (IsAdministrator())
            {
                return false;
            }
            if (scope == InstallScope.AllUsers)
            {
                return true;
            }

            // 检测目标路径（或其最近已存在祖先目录）是否具有写权限。
            try
            {
                string probe = fullPath;
                while (!string.IsNullOrWhiteSpace(probe) && !Directory.Exists(probe))
                {
                    string parent = Path.GetDirectoryName(probe);
                    if (string.IsNullOrWhiteSpace(parent) || string.Equals(parent, probe, StringComparison.OrdinalIgnoreCase))
                    {
                        break;
                    }
                    probe = parent;
                }
                if (string.IsNullOrWhiteSpace(probe) || !Directory.Exists(probe))
                {
                    return false;
                }

                string pf = Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles);
                string pfx86 = Environment.GetFolderPath(Environment.SpecialFolder.ProgramFilesX86);
                string winDir = Environment.GetFolderPath(Environment.SpecialFolder.Windows);
                string norm = fullPath.TrimEnd('\\') + "\\";
                if ((!string.IsNullOrEmpty(pf) && norm.StartsWith(pf.TrimEnd('\\') + "\\", StringComparison.OrdinalIgnoreCase)) ||
                    (!string.IsNullOrEmpty(pfx86) && norm.StartsWith(pfx86.TrimEnd('\\') + "\\", StringComparison.OrdinalIgnoreCase)) ||
                    (!string.IsNullOrEmpty(winDir) && norm.StartsWith(winDir.TrimEnd('\\') + "\\", StringComparison.OrdinalIgnoreCase)))
                {
                    return true;
                }

                return !CanWriteToDirectory(probe);
            }
            catch
            {
                return true;
            }
        }

        private static bool CanWriteToDirectory(string dirPath)
        {
            try
            {
                string testFile = Path.Combine(dirPath, ".nebulaterm-write-test-" + Guid.NewGuid().ToString("N"));
                using (FileStream fs = new FileStream(testFile, FileMode.CreateNew, FileAccess.Write, FileShare.None, 1, FileOptions.DeleteOnClose))
                {
                    fs.WriteByte(0);
                }
                return true;
            }
            catch (UnauthorizedAccessException)
            {
                return false;
            }
            catch
            {
                return true;
            }
        }

        public static InstallValidationResult ValidateInstallPath(string rawPath, InstallScope scope, long requiredBytes)
        {
            InstallValidationResult result = new InstallValidationResult
            {
                IsValid = false,
                NeedsElevation = false,
                NormalizedDir = string.Empty,
                Message = string.Empty,
                RequiredBytes = requiredBytes,
                AvailableBytes = -1
            };

            if (string.IsNullOrWhiteSpace(rawPath))
            {
                result.Message = "请输入或选择有效的安装目录路径。";
                return result;
            }

            string trimmed = rawPath.Trim().Trim('"');
            if (!Path.IsPathRooted(trimmed))
            {
                result.Message = "安装位置必须为完整的绝对路径（例如 D:\\Apps\\NebulaTerm）。";
                return result;
            }

            string full;
            try
            {
                full = NormalizeFullPath(trimmed);
            }
            catch (Exception ex)
            {
                result.Message = "路径格式无效：" + ex.Message;
                return result;
            }

            if (IsProtectedDirectory(full))
            {
                result.Message = "为避免误删系统或用户根目录文件，请选择独立的子目录（如在末尾追加 \\NebulaTerm）。";
                return result;
            }

            if (File.Exists(full))
            {
                result.Message = "目标路径已存在同名文件，无法作为安装目录。";
                return result;
            }

            if (Directory.Exists(full))
            {
                try
                {
                    FileAttributes attrs = File.GetAttributes(full);
                    if ((attrs & FileAttributes.ReparsePoint) != 0)
                    {
                        result.Message = "不支持安装到符号链接或重解析点目录。";
                        return result;
                    }
                }
                catch
                {
                }

                // R05: 首次安装拒绝无本应用标识的非空目录，防止误选已有用户目录。
                if (!IsDirectoryEmpty(full) && !HasExistingAppInstallation(full))
                {
                    result.Message = "目标目录非空，请选择空目录或在末尾追加 \\NebulaTerm。";
                    return result;
                }
            }

            try
            {
                string root = Path.GetPathRoot(full);
                if (!string.IsNullOrWhiteSpace(root) && !root.StartsWith(@"\\", StringComparison.Ordinal))
                {
                    DriveInfo drive = new DriveInfo(root);
                    if (!drive.IsReady)
                    {
                        result.Message = string.Format("目标磁盘 {0} 未就绪，请检查驱动器。", root);
                        return result;
                    }
                    result.AvailableBytes = drive.AvailableFreeSpace;
                    long minNeeded = requiredBytes + (10L * 1024L * 1024L);
                    if (drive.AvailableFreeSpace < minNeeded)
                    {
                        result.Message = string.Format(
                            "目标磁盘可用空间不足（需要至少 {0}，当前仅剩 {1}）。",
                            FormatSize(minNeeded),
                            FormatSize(drive.AvailableFreeSpace));
                        return result;
                    }
                }
            }
            catch (Exception ex)
            {
                result.Message = "无法访问目标磁盘：" + ex.Message;
                return result;
            }

            result.NormalizedDir = full;
            result.NeedsElevation = RequiresElevationForDirectory(full, scope);
            result.IsValid = true;
            if (result.AvailableBytes >= 0)
            {
                result.Message = string.Format(
                    "所需空间约 {0} · 目标磁盘可用空间 {1}{2}",
                    FormatSize(requiredBytes),
                    FormatSize(result.AvailableBytes),
                    result.NeedsElevation ? " · 需要管理员权限" : string.Empty);
            }
            else
            {
                result.Message = string.Format(
                    "所需空间约 {0}{1}",
                    FormatSize(requiredBytes),
                    result.NeedsElevation ? " · 需要管理员权限" : string.Empty);
            }
            return result;
        }

        public static string FormatSize(long bytes)
        {
            if (bytes < 0)
            {
                return "未知";
            }
            const double kb = 1024.0;
            const double mb = kb * 1024.0;
            const double gb = mb * 1024.0;
            if (bytes >= gb)
            {
                return string.Format("{0:F1} GB", bytes / gb);
            }
            if (bytes >= mb)
            {
                return string.Format("{0:F1} MB", bytes / mb);
            }
            if (bytes >= kb)
            {
                return string.Format("{0:F0} KB", bytes / kb);
            }
            return string.Format("{0} B", bytes);
        }

        public static List<Process> FindRunningProcessesInDir(string installDir)
        {
            List<Process> matches = new List<Process>();
            string targetExe = Path.Combine(NormalizeFullPath(installDir), InstallerMetadata.ExeName);
            Process[] procs = Process.GetProcessesByName("nebulaterm");
            foreach (Process p in procs)
            {
                try
                {
                    string file = p.MainModule != null ? p.MainModule.FileName : null;
                    if (!string.IsNullOrWhiteSpace(file) &&
                        string.Equals(Path.GetFullPath(file), targetExe, StringComparison.OrdinalIgnoreCase))
                    {
                        matches.Add(p);
                    }
                    else
                    {
                        p.Dispose();
                    }
                }
                catch
                {
                    p.Dispose();
                }
            }
            return matches;
        }

        public static void StopProcesses(List<Process> processes, Action<string> log)
        {
            foreach (Process p in processes)
            {
                try
                {
                    if (!p.HasExited)
                    {
                        if (log != null)
                        {
                            log(string.Format("正在关闭运行中的 NebulaTerm (PID {0})...", p.Id));
                        }
                        try
                        {
                            p.CloseMainWindow();
                        }
                        catch
                        {
                        }
                        if (!p.WaitForExit(1500))
                        {
                            p.Kill();
                            p.WaitForExit(3000);
                        }
                    }
                }
                catch
                {
                }
                finally
                {
                    p.Dispose();
                }
            }
            Thread.Sleep(250);
        }

        public static void ExecuteInstall(
            InstallOptions options,
            Action<int, string> onProgress,
            Action<string> onLog)
        {
            string version = InstallerMetadata.GetAppVersion();
            long requiredBytes = EstimatePayloadRequiredBytes();
            string rawInstallDir = string.IsNullOrWhiteSpace(options.InstallDir)
                ? GetDefaultInstallDir(options.Scope)
                : options.InstallDir;

            InstallValidationResult validation = ValidateInstallPath(rawInstallDir, options.Scope, requiredBytes);
            if (!validation.IsValid)
            {
                throw new InvalidOperationException(validation.Message);
            }

            string installDir = validation.NormalizedDir;
            string startMenuDir = string.IsNullOrWhiteSpace(options.StartMenuDir)
                ? GetDefaultStartMenuDir(options.Scope)
                : NormalizeFullPath(options.StartMenuDir);
            string desktopDir = string.IsNullOrWhiteSpace(options.DesktopDir)
                ? GetDefaultDesktopDir(options.Scope)
                : NormalizeFullPath(options.DesktopDir);
            string targetExe = Path.Combine(installDir, InstallerMetadata.ExeName);
            string targetUninstaller = Path.Combine(installDir, InstallerMetadata.UninstallerExeName);

            Report(onProgress, onLog, 5, string.Format("准备安装 {0} {1} 到 {2}", InstallerMetadata.AppName, version, installDir));

            // 1. 检查运行中实例
            List<Process> running = FindRunningProcessesInDir(installDir);
            if (running.Count > 0)
            {
                if (options.DryRun)
                {
                    Log(onLog, string.Format("[DryRun] 检测到 {0} 个运行中的 NebulaTerm 实例。", running.Count));
                    foreach (Process p in running) { p.Dispose(); }
                }
                else if (options.CloseRunningProcess || options.Quiet)
                {
                    StopProcesses(running, onLog);
                }
                else
                {
                    int pid = running[0].Id;
                    foreach (Process p in running) { p.Dispose(); }
                    throw new InvalidOperationException(
                        string.Format("检测到 NebulaTerm 正在从 {0} 运行（PID {1}），请先关闭后重试。", targetExe, pid));
                }
            }

            // 2. 创建安装目录并解压文件
            Report(onProgress, onLog, 15, "正在准备目标安装目录...");
            if (options.DryRun)
            {
                Log(onLog, "[DryRun] 将创建安装目录: " + installDir);
                Log(onLog, "[DryRun] 将解压主程序 -> " + targetExe);
                Log(onLog, "[DryRun] 将部署卸载程序 -> " + targetUninstaller);
            }
            else
            {
                Directory.CreateDirectory(installDir);
                AssertNotReparsePoint(installDir);

                List<string> installedFiles = new List<string>();
                using (Stream payloadStream = Assembly.GetExecutingAssembly().GetManifestResourceStream(InstallerMetadata.PayloadResourceName))
                {
                    if (payloadStream == null)
                    {
                        throw new InvalidOperationException("安装包内嵌载荷缺失，请重新下载完整安装包。");
                    }
                    using (ZipArchive archive = new ZipArchive(payloadStream, ZipArchiveMode.Read, false))
                    {
                        int totalEntries = Math.Max(1, archive.Entries.Count);
                        int extracted = 0;
                        foreach (ZipArchiveEntry entry in archive.Entries)
                        {
                            if (string.IsNullOrEmpty(entry.Name))
                            {
                                continue;
                            }
                            string safeFileName = Path.GetFileName(entry.FullName);
                            if (string.IsNullOrWhiteSpace(safeFileName) || safeFileName == "." || safeFileName == "..")
                            {
                                continue;
                            }
                            string destPath = Path.Combine(installDir, safeFileName);
                            AssertNotReparsePoint(destPath);
                            int pct = 20 + (int)((extracted * 45.0) / totalEntries);
                            Report(onProgress, onLog, pct, "正在提取文件: " + safeFileName);
                            using (Stream src = entry.Open())
                            using (FileStream dst = new FileStream(destPath, FileMode.Create, FileAccess.Write, FileShare.None))
                            {
                                src.CopyTo(dst);
                            }
                            installedFiles.Add(safeFileName);
                            extracted++;
                        }
                    }
                }

                if (!File.Exists(targetExe))
                {
                    throw new FileNotFoundException("解压完成后未找到主程序文件。", targetExe);
                }

                // R05: 写入精确安装产物清单（包含主程序、卸载程序与清单自身），覆盖升级旧版 v0.4.x 时也会自动补写。
                if (!ContainsIgnoreCase(installedFiles, InstallerMetadata.ManifestFileName))
                {
                    installedFiles.Add(InstallerMetadata.ManifestFileName);
                }
                WriteInstallManifest(installDir, version, installedFiles);
                Log(onLog, "已写入安装产物清单: " + Path.Combine(installDir, InstallerMetadata.ManifestFileName));
            }

            // 3. 创建开始菜单快捷方式
            Report(onProgress, onLog, 70, "正在配置开始菜单快捷方式...");
            if (options.CreateStartMenuShortcut && !string.IsNullOrWhiteSpace(startMenuDir))
            {
                string appLnk = Path.Combine(startMenuDir, InstallerMetadata.AppName + ".lnk");
                string uninstallLnk = Path.Combine(startMenuDir, "卸载 NebulaTerm.lnk");
                if (options.DryRun)
                {
                    Log(onLog, "[DryRun] 将创建开始菜单快捷方式: " + appLnk);
                    Log(onLog, "[DryRun] 将创建卸载快捷方式: " + uninstallLnk);
                }
                else
                {
                    Directory.CreateDirectory(startMenuDir);
                    AssertNotReparsePoint(startMenuDir);
                    ShellShortcut.Create(
                        appLnk,
                        targetExe,
                        string.Empty,
                        installDir,
                        targetExe + ",0",
                        "NebulaTerm - GPU 加速远程终端与 AI 运维工作台");
                    if (File.Exists(targetUninstaller))
                    {
                        string tempDir = Path.GetTempPath();
                        ShellShortcut.Create(
                            uninstallLnk,
                            targetUninstaller,
                            string.Empty,
                            tempDir,
                            targetUninstaller + ",0",
                            "卸载 NebulaTerm");
                    }
                    Log(onLog, "已创建开始菜单快捷方式: " + startMenuDir);
                }
            }

            // 4. 创建桌面快捷方式
            Report(onProgress, onLog, 80, "正在配置桌面快捷方式...");
            if (options.CreateDesktopShortcut && !string.IsNullOrWhiteSpace(desktopDir))
            {
                string desktopLnk = Path.Combine(desktopDir, InstallerMetadata.AppName + ".lnk");
                if (options.DryRun)
                {
                    Log(onLog, "[DryRun] 将创建桌面快捷方式: " + desktopLnk);
                }
                else
                {
                    Directory.CreateDirectory(desktopDir);
                    ShellShortcut.Create(
                        desktopLnk,
                        targetExe,
                        string.Empty,
                        installDir,
                        targetExe + ",0",
                        "NebulaTerm - GPU 加速远程终端与 AI 运维工作台");
                    Log(onLog, "已创建桌面快捷方式: " + desktopLnk);
                }
            }

            // 5. 可选配置 PATH 环境变量
            if (options.AddToPath)
            {
                Report(onProgress, onLog, 88, "正在添加到 PATH 环境变量...");
                EnvironmentVariableTarget target = options.Scope == InstallScope.AllUsers
                    ? EnvironmentVariableTarget.Machine
                    : EnvironmentVariableTarget.User;
                if (options.DryRun)
                {
                    Log(onLog, string.Format("[DryRun] 将向 {0} PATH 添加: {1}", target, installDir));
                }
                else
                {
                    AddDirectoryToPath(installDir, target);
                    Log(onLog, string.Format("已将安装目录添加到 {0} PATH 环境变量。", target));
                }
            }

            // 6. 注册 Windows「应用与功能」卸载信息
            Report(onProgress, onLog, 94, "正在注册 Windows 应用与功能信息...");
            if (options.RegisterUninstall)
            {
                RegistryKey rootHive;
                string subKeyPath;
                ResolveRegistryLocation(options.RegistryPath, options.Scope, out rootHive, out subKeyPath);
                string uninstallCmd = string.Format("\"{0}\"", targetUninstaller);
                string quietUninstallCmd = string.Format("\"{0}\" --quiet", targetUninstaller);
                int estimatedSizeKb = (int)Math.Ceiling((double)(File.Exists(targetExe) ? new FileInfo(targetExe).Length : requiredBytes) / 1024.0);

                if (options.DryRun)
                {
                    Log(onLog, string.Format("[DryRun] 将注册卸载项: {0}\\{1} (Version={2})", rootHive.Name, subKeyPath, version));
                }
                else
                {
                    using (RegistryKey key = rootHive.CreateSubKey(subKeyPath))
                    {
                        if (key != null)
                        {
                            key.SetValue("DisplayName", InstallerMetadata.AppName, RegistryValueKind.String);
                            key.SetValue("DisplayVersion", version, RegistryValueKind.String);
                            key.SetValue("Publisher", InstallerMetadata.Publisher, RegistryValueKind.String);
                            key.SetValue("InstallLocation", installDir, RegistryValueKind.String);
                            key.SetValue("DisplayIcon", targetExe + ",0", RegistryValueKind.String);
                            key.SetValue("UninstallString", uninstallCmd, RegistryValueKind.String);
                            key.SetValue("QuietUninstallString", quietUninstallCmd, RegistryValueKind.String);
                            key.SetValue("InstallDate", DateTime.Now.ToString("yyyyMMdd"), RegistryValueKind.String);
                            key.SetValue("EstimatedSize", estimatedSizeKb, RegistryValueKind.DWord);
                            key.SetValue("NoModify", 1, RegistryValueKind.DWord);
                            key.SetValue("NoRepair", 1, RegistryValueKind.DWord);
                            key.SetValue("URLInfoAbout", InstallerMetadata.RepoUrl, RegistryValueKind.String);
                            key.SetValue("HelpLink", InstallerMetadata.RepoUrl, RegistryValueKind.String);
                            key.SetValue("InstallScope", options.Scope == InstallScope.AllUsers ? "AllUsers" : "CurrentUser", RegistryValueKind.String);
                            key.SetValue("AddedToPath", options.AddToPath ? 1 : 0, RegistryValueKind.DWord);
                            key.SetValue("DesktopDir", desktopDir ?? string.Empty, RegistryValueKind.String);
                            key.SetValue("StartMenuDir", startMenuDir ?? string.Empty, RegistryValueKind.String);
                        }
                    }
                    Log(onLog, string.Format("已注册卸载信息: {0}\\{1}", rootHive.Name, subKeyPath));
                }
            }

            Report(onProgress, onLog, 100, string.Format("{0} {1} 安装完成。", InstallerMetadata.AppName, version));
        }

        public static void ExecuteUninstall(
            UninstallOptions options,
            Action<int, string> onProgress,
            Action<string> onLog,
            out string deferredSelfDeleteDir)
        {
            deferredSelfDeleteDir = null;

            string rawInstallDir = options.InstallDir;
            if (string.IsNullOrWhiteSpace(rawInstallDir))
            {
                rawInstallDir = GetDefaultInstallDir(options.Scope);
            }
            string installDir = NormalizeFullPath(rawInstallDir);
            if (IsProtectedDirectory(installDir))
            {
                throw new InvalidOperationException("拒绝卸载受保护的系统或用户根目录: " + installDir);
            }

            string startMenuDir = string.IsNullOrWhiteSpace(options.StartMenuDir)
                ? GetDefaultStartMenuDir(options.Scope)
                : NormalizeFullPath(options.StartMenuDir);
            string desktopDir = string.IsNullOrWhiteSpace(options.DesktopDir)
                ? GetDefaultDesktopDir(options.Scope)
                : NormalizeFullPath(options.DesktopDir);

            Report(onProgress, onLog, 10, "正在检查运行中的 NebulaTerm 进程...");
            List<Process> running = FindRunningProcessesInDir(installDir);
            if (running.Count > 0)
            {
                if (options.DryRun)
                {
                    Log(onLog, string.Format("[DryRun] 将关闭 {0} 个运行中的 NebulaTerm 实例。", running.Count));
                    foreach (Process p in running) { p.Dispose(); }
                }
                else
                {
                    StopProcesses(running, onLog);
                }
            }

            // 删除指向当前安装目录的桌面快捷方式
            Report(onProgress, onLog, 30, "正在清理桌面快捷方式...");
            if (!string.IsNullOrWhiteSpace(desktopDir))
            {
                string desktopLnk = Path.Combine(desktopDir, InstallerMetadata.AppName + ".lnk");
                if (File.Exists(desktopLnk))
                {
                    bool shouldDelete = true;
                    try
                    {
                        string lnkTarget = ShellShortcut.GetTargetPath(desktopLnk);
                        if (!string.IsNullOrWhiteSpace(lnkTarget))
                        {
                            string normTarget = Path.GetFullPath(lnkTarget);
                            string prefix = installDir.TrimEnd('\\') + "\\";
                            shouldDelete = normTarget.StartsWith(prefix, StringComparison.OrdinalIgnoreCase);
                        }
                    }
                    catch
                    {
                        shouldDelete = true;
                    }

                    if (shouldDelete)
                    {
                        if (options.DryRun)
                        {
                            Log(onLog, "[DryRun] 将删除桌面快捷方式: " + desktopLnk);
                        }
                        else
                        {
                            File.Delete(desktopLnk);
                            Log(onLog, "已移除桌面快捷方式: " + desktopLnk);
                        }
                    }
                }
            }

            // 删除开始菜单快捷方式（仅清理本应用创建的快捷方式，目录为空才删目录）
            Report(onProgress, onLog, 45, "正在清理开始菜单快捷方式...");
            if (!string.IsNullOrWhiteSpace(startMenuDir) && Directory.Exists(startMenuDir) && !IsProtectedDirectory(startMenuDir))
            {
                if (options.DryRun)
                {
                    Log(onLog, "[DryRun] 将清理开始菜单快捷方式: " + startMenuDir);
                }
                else
                {
                    AssertNotReparsePoint(startMenuDir);
                    string[] knownLinks = new string[]
                    {
                        InstallerMetadata.AppName + ".lnk",
                        "卸载 NebulaTerm.lnk",
                        "Uninstall NebulaTerm.lnk"
                    };
                    foreach (string linkName in knownLinks)
                    {
                        string linkPath = Path.Combine(startMenuDir, linkName);
                        if (File.Exists(linkPath))
                        {
                            try { File.Delete(linkPath); } catch { }
                        }
                    }
                    if (IsDirectoryEmpty(startMenuDir))
                    {
                        try { Directory.Delete(startMenuDir, false); } catch { }
                    }
                    Log(onLog, "已移除开始菜单快捷方式: " + startMenuDir);
                }
            }

            // 清理 PATH 环境变量
            Report(onProgress, onLog, 58, "正在清理 PATH 环境变量...");
            EnvironmentVariableTarget pathTarget = options.Scope == InstallScope.AllUsers
                ? EnvironmentVariableTarget.Machine
                : EnvironmentVariableTarget.User;
            if (options.DryRun)
            {
                Log(onLog, string.Format("[DryRun] 如存在将从 {0} PATH 移除: {1}", pathTarget, installDir));
            }
            else
            {
                if (RemoveDirectoryFromPath(installDir, pathTarget))
                {
                    Log(onLog, string.Format("已从 {0} PATH 移除安装目录。", pathTarget));
                }
            }

            // 删除注册表项
            Report(onProgress, onLog, 70, "正在注销 Windows 应用与功能信息...");
            RegistryKey rootHive;
            string subKeyPath;
            ResolveRegistryLocation(options.RegistryPath, options.Scope, out rootHive, out subKeyPath);
            if (options.DryRun)
            {
                Log(onLog, string.Format("[DryRun] 将删除卸载注册表项: {0}\\{1}", rootHive.Name, subKeyPath));
            }
            else
            {
                try
                {
                    rootHive.DeleteSubKeyTree(subKeyPath, false);
                    Log(onLog, string.Format("已注销卸载信息: {0}\\{1}", rootHive.Name, subKeyPath));
                }
                catch
                {
                }
            }

            // 删除程序文件（R05: 严格按安装清单或旧版内置产物白名单逐个删除，绝不整目录递归删除无关用户文件）
            Report(onProgress, onLog, 82, "正在按安装清单清理程序文件...");
            if (Directory.Exists(installDir))
            {
                AssertNotReparsePoint(installDir);
                if (options.DryRun)
                {
                    Log(onLog, "[DryRun] 将按安装清单清理程序产物: " + installDir);
                }
                else
                {
                    string currentExe = NormalizeFullPath(Assembly.GetExecutingAssembly().Location);
                    bool selfInsideInstallDir = !string.IsNullOrWhiteSpace(currentExe) &&
                        currentExe.StartsWith(installDir.TrimEnd('\\') + "\\", StringComparison.OrdinalIgnoreCase);

                    // 切离当前工作目录，避免自身锁定安装目录
                    try
                    {
                        Environment.CurrentDirectory = Path.GetTempPath();
                    }
                    catch
                    {
                    }

                    List<string> candidateRelPaths;
                    bool usedManifest = TryReadInstallManifestFiles(installDir, out candidateRelPaths);
                    if (!usedManifest)
                    {
                        // 兼容直接卸载无清单的旧版 v0.4.x：仅按硬编码已知内置产物白名单清理。
                        candidateRelPaths = new List<string>(InstallerMetadata.LegacyBuiltinArtifactWhitelist);
                    }
                    else if (!ContainsIgnoreCase(candidateRelPaths, InstallerMetadata.ManifestFileName))
                    {
                        candidateRelPaths.Add(InstallerMetadata.ManifestFileName);
                    }

                    HashSet<string> visited = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
                    foreach (string relPath in candidateRelPaths)
                    {
                        string resolvedFile;
                        if (!TryResolveSafeManifestFile(installDir, relPath, out resolvedFile))
                        {
                            Log(onLog, "已跳过非法的清单路径条目: " + relPath);
                            continue;
                        }
                        if (!visited.Add(resolvedFile))
                        {
                            continue;
                        }
                        if (selfInsideInstallDir && string.Equals(resolvedFile, currentExe, StringComparison.OrdinalIgnoreCase))
                        {
                            continue;
                        }
                        if (!File.Exists(resolvedFile))
                        {
                            continue;
                        }
                        try
                        {
                            FileAttributes attrs = File.GetAttributes(resolvedFile);
                            if ((attrs & FileAttributes.ReparsePoint) != 0 || (attrs & FileAttributes.Directory) != 0)
                            {
                                Log(onLog, "已跳过符号链接或目录条目: " + resolvedFile);
                                continue;
                            }
                            File.SetAttributes(resolvedFile, FileAttributes.Normal);
                            File.Delete(resolvedFile);
                        }
                        catch
                        {
                        }
                    }

                    if (selfInsideInstallDir)
                    {
                        deferredSelfDeleteDir = installDir;
                        Log(onLog, "已按清单清理主程序文件，卸载程序退出后将仅删除自身并在目录为空时移除目录。");
                    }
                    else if (IsDirectoryEmpty(installDir))
                    {
                        try
                        {
                            Directory.Delete(installDir, false);
                            Log(onLog, "已移除空安装目录: " + installDir);
                        }
                        catch
                        {
                            deferredSelfDeleteDir = installDir;
                        }
                    }
                    else
                    {
                        Log(onLog, "安装目录中存在其他用户文件，已按清单仅移除应用产物并保留目录: " + installDir);
                    }
                }
            }

            // 可选删除用户数据目录
            if (options.RemoveUserData)
            {
                Report(onProgress, onLog, 94, "正在清理用户配置与数据目录...");
                string dataDir = NormalizeFullPath(GetDefaultDataDir());
                if (!string.IsNullOrWhiteSpace(dataDir) && Directory.Exists(dataDir) && !IsProtectedDirectory(dataDir))
                {
                    if (options.DryRun)
                    {
                        Log(onLog, "[DryRun] 将删除用户数据目录: " + dataDir);
                    }
                    else
                    {
                        AssertNotReparsePoint(dataDir);
                        Directory.Delete(dataDir, true);
                        Log(onLog, "已移除用户数据目录: " + dataDir);
                    }
                }
            }

            Report(onProgress, onLog, 100, "NebulaTerm 卸载完成。");
        }

        public static string NormalizePickedInstallDir(string pickedPath)
        {
            if (string.IsNullOrWhiteSpace(pickedPath))
            {
                return string.Empty;
            }
            string normalized = NormalizeFullPath(pickedPath);
            string leaf = Path.GetFileName(normalized);
            bool alreadyAppFolder =
                string.Equals(leaf, InstallerMetadata.AppName, StringComparison.OrdinalIgnoreCase) ||
                HasExistingAppInstallation(normalized);
            return alreadyAppFolder
                ? normalized
                : Path.Combine(normalized, InstallerMetadata.AppName);
        }

        public static bool IsDirectoryEmpty(string dirPath)
        {
            if (string.IsNullOrWhiteSpace(dirPath) || !Directory.Exists(dirPath))
            {
                return true;
            }
            using (IEnumerator<string> enumerator = Directory.EnumerateFileSystemEntries(dirPath).GetEnumerator())
            {
                return !enumerator.MoveNext();
            }
        }

        public static bool HasInstallManifest(string dirPath)
        {
            if (string.IsNullOrWhiteSpace(dirPath) || !Directory.Exists(dirPath))
            {
                return false;
            }
            string manifestPath = Path.Combine(dirPath, InstallerMetadata.ManifestFileName);
            if (!File.Exists(manifestPath))
            {
                return false;
            }
            try
            {
                return (File.GetAttributes(manifestPath) & FileAttributes.ReparsePoint) == 0;
            }
            catch
            {
                return false;
            }
        }

        public static bool IsLegacyAppInstallDir(string dirPath)
        {
            if (string.IsNullOrWhiteSpace(dirPath) || !Directory.Exists(dirPath))
            {
                return false;
            }
            bool hasExe = File.Exists(Path.Combine(dirPath, InstallerMetadata.ExeName));
            if (!hasExe)
            {
                return false;
            }
            return File.Exists(Path.Combine(dirPath, InstallerMetadata.UninstallerExeName)) ||
                File.Exists(Path.Combine(dirPath, "NebulaTerm-Uninstall.exe")) ||
                File.Exists(Path.Combine(dirPath, "uninstall.ps1"));
        }

        public static bool HasExistingAppInstallation(string dirPath)
        {
            return HasInstallManifest(dirPath) || IsLegacyAppInstallDir(dirPath);
        }

        private static bool ContainsIgnoreCase(List<string> list, string value)
        {
            for (int i = 0; i < list.Count; i++)
            {
                if (string.Equals(list[i], value, StringComparison.OrdinalIgnoreCase))
                {
                    return true;
                }
            }
            return false;
        }

        private static string EscapeJsonString(string value)
        {
            StringBuilder sb = new StringBuilder();
            string input = value ?? string.Empty;
            for (int i = 0; i < input.Length; i++)
            {
                char ch = input[i];
                switch (ch)
                {
                    case '\\': sb.Append("\\\\"); break;
                    case '"': sb.Append("\\\""); break;
                    case '\r': sb.Append("\\r"); break;
                    case '\n': sb.Append("\\n"); break;
                    case '\t': sb.Append("\\t"); break;
                    default:
                        if (ch < 0x20)
                        {
                            sb.AppendFormat("\\u{0:x4}", (int)ch);
                        }
                        else
                        {
                            sb.Append(ch);
                        }
                        break;
                }
            }
            return sb.ToString();
        }

        private static void WriteInstallManifest(string installDir, string appVersion, List<string> files)
        {
            string manifestPath = Path.Combine(installDir, InstallerMetadata.ManifestFileName);
            AssertNotReparsePoint(manifestPath);
            StringBuilder sb = new StringBuilder();
            sb.AppendLine("{");
            sb.AppendLine("  \"schema_version\": 1,");
            sb.AppendFormat("  \"app_version\": \"{0}\",\r\n", EscapeJsonString(appVersion));
            sb.AppendFormat("  \"installed_at_utc\": \"{0}\",\r\n", DateTime.UtcNow.ToString("yyyy-MM-ddTHH:mm:ssZ"));
            sb.AppendLine("  \"files\": [");
            for (int i = 0; i < files.Count; i++)
            {
                sb.AppendFormat("    \"{0}\"{1}\r\n", EscapeJsonString(files[i]), (i + 1 < files.Count) ? "," : string.Empty);
            }
            sb.AppendLine("  ]");
            sb.AppendLine("}");
            File.WriteAllText(manifestPath, sb.ToString(), new UTF8Encoding(false));
        }

        private static bool TryReadInstallManifestFiles(string installDir, out List<string> files)
        {
            files = new List<string>();
            if (!HasInstallManifest(installDir))
            {
                return false;
            }
            try
            {
                string manifestPath = Path.Combine(installDir, InstallerMetadata.ManifestFileName);
                string json = File.ReadAllText(manifestPath, Encoding.UTF8);
                int keyIdx = json.IndexOf("\"files\"", StringComparison.Ordinal);
                if (keyIdx < 0)
                {
                    return false;
                }
                int arrayStart = json.IndexOf('[', keyIdx);
                if (arrayStart < 0)
                {
                    return false;
                }
                int i = arrayStart + 1;
                while (i < json.Length)
                {
                    while (i < json.Length && char.IsWhiteSpace(json[i]))
                    {
                        i++;
                    }
                    if (i >= json.Length)
                    {
                        return false;
                    }
                    if (json[i] == ']')
                    {
                        return files.Count > 0;
                    }
                    if (json[i] == ',')
                    {
                        i++;
                        continue;
                    }
                    if (json[i] != '"')
                    {
                        return false;
                    }
                    i++;
                    StringBuilder item = new StringBuilder();
                    bool closed = false;
                    while (i < json.Length)
                    {
                        char ch = json[i++];
                        if (ch == '"')
                        {
                            closed = true;
                            break;
                        }
                        if (ch == '\\')
                        {
                            if (i >= json.Length)
                            {
                                return false;
                            }
                            char esc = json[i++];
                            switch (esc)
                            {
                                case '"': item.Append('"'); break;
                                case '\\': item.Append('\\'); break;
                                case '/': item.Append('/'); break;
                                case 'r': item.Append('\r'); break;
                                case 'n': item.Append('\n'); break;
                                case 't': item.Append('\t'); break;
                                case 'u':
                                    if (i + 4 > json.Length)
                                    {
                                        return false;
                                    }
                                    int code;
                                    if (!int.TryParse(json.Substring(i, 4), System.Globalization.NumberStyles.HexNumber, null, out code))
                                    {
                                        return false;
                                    }
                                    item.Append((char)code);
                                    i += 4;
                                    break;
                                default:
                                    item.Append(esc);
                                    break;
                            }
                        }
                        else
                        {
                            item.Append(ch);
                        }
                    }
                    if (!closed)
                    {
                        return false;
                    }
                    files.Add(item.ToString());
                }
                return false;
            }
            catch
            {
                files.Clear();
                return false;
            }
        }

        public static bool TryResolveSafeManifestFile(string installDir, string relativePath, out string resolvedFullPath)
        {
            resolvedFullPath = null;
            if (string.IsNullOrWhiteSpace(installDir) || string.IsNullOrWhiteSpace(relativePath))
            {
                return false;
            }
            string trimmed = relativePath.Trim();
            if (trimmed.IndexOf(':') >= 0 ||
                trimmed.StartsWith("\\", StringComparison.Ordinal) ||
                trimmed.StartsWith("/", StringComparison.Ordinal) ||
                Path.IsPathRooted(trimmed))
            {
                return false;
            }
            string[] segments = trimmed.Split(new char[] { '\\', '/' });
            if (segments.Length == 0)
            {
                return false;
            }
            for (int i = 0; i < segments.Length; i++)
            {
                string seg = segments[i];
                if (string.IsNullOrWhiteSpace(seg) || seg == "." || seg == "..")
                {
                    return false;
                }
            }
            try
            {
                string normRoot = NormalizeFullPath(installDir);
                string prefix = normRoot.TrimEnd('\\') + "\\";
                string candidate = NormalizeFullPath(Path.Combine(normRoot, trimmed));
                if (!candidate.StartsWith(prefix, StringComparison.OrdinalIgnoreCase))
                {
                    return false;
                }
                resolvedFullPath = candidate;
                return true;
            }
            catch
            {
                return false;
            }
        }

        public static string BuildDeferredCleanupArguments(string dirPath, string selfExePath)
        {
            string escapedDir = (dirPath ?? string.Empty).Replace("\"", string.Empty);
            string escapedSelf = (selfExePath ?? string.Empty).Replace("\"", string.Empty);
            // R05: 延迟自删仅删除卸载程序自身，随后调用非递归 rmdir（仅在目录完全为空时删除，严禁 /S /Q）。
            if (!string.IsNullOrWhiteSpace(escapedSelf))
            {
                return string.Format(
                    "/C ping 127.0.0.1 -n 3 > nul & del /F /Q \"{0}\" > nul 2>&1 & rmdir \"{1}\" > nul 2>&1",
                    escapedSelf,
                    escapedDir);
            }
            return string.Format(
                "/C ping 127.0.0.1 -n 3 > nul & rmdir \"{0}\" > nul 2>&1",
                escapedDir);
        }

        public static void ScheduleDeferredDirectoryCleanup(string dirPath)
        {
            if (string.IsNullOrWhiteSpace(dirPath) || IsProtectedDirectory(dirPath))
            {
                return;
            }
            try
            {
                string normDir = NormalizeFullPath(dirPath);
                string currentExe = NormalizeFullPath(Assembly.GetExecutingAssembly().Location);
                string selfToDelete = (!string.IsNullOrWhiteSpace(currentExe) &&
                    currentExe.StartsWith(normDir.TrimEnd('\\') + "\\", StringComparison.OrdinalIgnoreCase))
                    ? currentExe
                    : string.Empty;
                ProcessStartInfo psi = new ProcessStartInfo
                {
                    FileName = "cmd.exe",
                    Arguments = BuildDeferredCleanupArguments(normDir, selfToDelete),
                    WorkingDirectory = Path.GetTempPath(),
                    CreateNoWindow = true,
                    WindowStyle = ProcessWindowStyle.Hidden,
                    UseShellExecute = false
                };
                Process.Start(psi);
            }
            catch
            {
            }
        }

        public static bool RelaunchElevated(InstallOptions options)
        {
            string exePath = Assembly.GetExecutingAssembly().Location;
            List<string> args = new List<string>();
            args.Add("--auto-start");
            args.Add(options.Scope == InstallScope.AllUsers ? "--all-users" : "--current-user");
            if (!string.IsNullOrWhiteSpace(options.InstallDir))
            {
                args.Add("--install-dir");
                args.Add(QuoteArg(options.InstallDir));
            }
            if (!options.CreateDesktopShortcut)
            {
                args.Add("--no-desktop-shortcut");
            }
            if (!options.CreateStartMenuShortcut)
            {
                args.Add("--no-start-menu-shortcut");
            }
            if (options.AddToPath)
            {
                args.Add("--add-to-path");
            }
            if (!options.RegisterUninstall)
            {
                args.Add("--no-registry");
            }
            if (!options.LaunchAfterInstall)
            {
                args.Add("--no-launch");
            }
            if (options.Quiet)
            {
                args.Add("--quiet");
            }
            if (options.DryRun)
            {
                args.Add("--dry-run");
            }
            if (options.CloseRunningProcess)
            {
                args.Add("--close-running");
            }

            ProcessStartInfo psi = new ProcessStartInfo
            {
                FileName = exePath,
                Arguments = string.Join(" ", args.ToArray()),
                UseShellExecute = true,
                Verb = "runas"
            };
            try
            {
                Process.Start(psi);
                return true;
            }
            catch
            {
                return false;
            }
        }

        private static string QuoteArg(string value)
        {
            return "\"" + value.Replace("\"", "\\\"") + "\"";
        }

        public static void ResolveRegistryLocation(string customPath, InstallScope scope, out RegistryKey hive, out string subKey)
        {
            if (string.IsNullOrWhiteSpace(customPath))
            {
                hive = scope == InstallScope.AllUsers ? Registry.LocalMachine : Registry.CurrentUser;
                subKey = InstallerMetadata.UninstallSubKey;
                return;
            }

            string trimmed = customPath.Trim();
            if (trimmed.StartsWith("HKCU:\\", StringComparison.OrdinalIgnoreCase))
            {
                hive = Registry.CurrentUser;
                subKey = trimmed.Substring(6);
            }
            else if (trimmed.StartsWith("HKEY_CURRENT_USER\\", StringComparison.OrdinalIgnoreCase))
            {
                hive = Registry.CurrentUser;
                subKey = trimmed.Substring(18);
            }
            else if (trimmed.StartsWith("HKLM:\\", StringComparison.OrdinalIgnoreCase))
            {
                hive = Registry.LocalMachine;
                subKey = trimmed.Substring(6);
            }
            else if (trimmed.StartsWith("HKEY_LOCAL_MACHINE\\", StringComparison.OrdinalIgnoreCase))
            {
                hive = Registry.LocalMachine;
                subKey = trimmed.Substring(19);
            }
            else
            {
                hive = scope == InstallScope.AllUsers ? Registry.LocalMachine : Registry.CurrentUser;
                subKey = trimmed.TrimStart('\\');
            }
        }

        private static void AddDirectoryToPath(string dir, EnvironmentVariableTarget target)
        {
            string normDir = NormalizeFullPath(dir);
            string current = Environment.GetEnvironmentVariable("Path", target) ?? string.Empty;
            string[] parts = current.Split(new char[] { ';' }, StringSplitOptions.RemoveEmptyEntries);
            List<string> entries = new List<string>();
            bool exists = false;
            foreach (string raw in parts)
            {
                string trimmed = raw.Trim();
                if (trimmed.Length == 0)
                {
                    continue;
                }
                entries.Add(trimmed);
                try
                {
                    if (string.Equals(NormalizeFullPath(trimmed), normDir, StringComparison.OrdinalIgnoreCase))
                    {
                        exists = true;
                    }
                }
                catch
                {
                }
            }
            if (!exists)
            {
                entries.Add(normDir);
                Environment.SetEnvironmentVariable("Path", string.Join(";", entries.ToArray()), target);
                BroadcastEnvironmentChange();
            }
        }

        private static bool RemoveDirectoryFromPath(string dir, EnvironmentVariableTarget target)
        {
            string normDir = NormalizeFullPath(dir);
            string current = Environment.GetEnvironmentVariable("Path", target) ?? string.Empty;
            string[] parts = current.Split(new char[] { ';' }, StringSplitOptions.RemoveEmptyEntries);
            List<string> kept = new List<string>();
            bool removed = false;
            foreach (string raw in parts)
            {
                string trimmed = raw.Trim();
                if (trimmed.Length == 0)
                {
                    continue;
                }
                bool match = false;
                try
                {
                    match = string.Equals(NormalizeFullPath(trimmed), normDir, StringComparison.OrdinalIgnoreCase);
                }
                catch
                {
                }
                if (match)
                {
                    removed = true;
                }
                else
                {
                    kept.Add(trimmed);
                }
            }
            if (removed)
            {
                Environment.SetEnvironmentVariable("Path", string.Join(";", kept.ToArray()), target);
                BroadcastEnvironmentChange();
            }
            return removed;
        }

        [DllImport("user32.dll", SetLastError = true, CharSet = CharSet.Auto)]
        private static extern IntPtr SendMessageTimeout(
            IntPtr hWnd,
            uint Msg,
            UIntPtr wParam,
            string lParam,
            uint fuFlags,
            uint uTimeout,
            out UIntPtr lpdwResult);

        private static void BroadcastEnvironmentChange()
        {
            try
            {
                UIntPtr result;
                SendMessageTimeout(new IntPtr(0xFFFF), 0x001A, UIntPtr.Zero, "Environment", 0x0002, 2000, out result);
            }
            catch
            {
            }
        }

        private static void Report(Action<int, string> onProgress, Action<string> onLog, int percent, string message)
        {
            if (onProgress != null)
            {
                onProgress(percent, message);
            }
            Log(onLog, message);
        }

        private static void Log(Action<string> onLog, string message)
        {
            if (onLog != null)
            {
                onLog(message);
            }
        }
    }

    // 原生 Shell32 IShellLinkW 快捷方式读写（不依赖 Windows Script Host）。
    internal static class ShellShortcut
    {
        [ComImport]
        [Guid("00021401-0000-0000-C000-000000000046")]
        private class ShellLinkCoClass
        {
        }

        [ComImport]
        [InterfaceType(ComInterfaceType.InterfaceIsIUnknown)]
        [Guid("000214F9-0000-0000-C000-000000000046")]
        private interface IShellLinkW
        {
            void GetPath([Out, MarshalAs(UnmanagedType.LPWStr)] StringBuilder pszFile, int cchMaxPath, IntPtr pfd, uint fFlags);
            void GetIDList(out IntPtr ppidl);
            void SetIDList(IntPtr pidl);
            void GetDescription([Out, MarshalAs(UnmanagedType.LPWStr)] StringBuilder pszName, int cchMaxName);
            void SetDescription([MarshalAs(UnmanagedType.LPWStr)] string pszName);
            void GetWorkingDirectory([Out, MarshalAs(UnmanagedType.LPWStr)] StringBuilder pszDir, int cchMaxPath);
            void SetWorkingDirectory([MarshalAs(UnmanagedType.LPWStr)] string pszDir);
            void GetArguments([Out, MarshalAs(UnmanagedType.LPWStr)] StringBuilder pszArgs, int cchMaxPath);
            void SetArguments([MarshalAs(UnmanagedType.LPWStr)] string pszArgs);
            void GetHotkey(out short pwHotkey);
            void SetHotkey(short wHotkey);
            void GetShowCmd(out int piShowCmd);
            void SetShowCmd(int iShowCmd);
            void GetIconLocation([Out, MarshalAs(UnmanagedType.LPWStr)] StringBuilder pszIconPath, int cchIconPath, out int piIcon);
            void SetIconLocation([MarshalAs(UnmanagedType.LPWStr)] string pszIconPath, int iIcon);
            void SetRelativePath([MarshalAs(UnmanagedType.LPWStr)] string pszPathRel, uint dwReserved);
            void Resolve(IntPtr hwnd, uint fFlags);
            void SetPath([MarshalAs(UnmanagedType.LPWStr)] string pszFile);
        }

        [ComImport]
        [InterfaceType(ComInterfaceType.InterfaceIsIUnknown)]
        [Guid("0000010b-0000-0000-C000-000000000046")]
        private interface IPersistFile
        {
            void GetClassID(out Guid pClassID);
            [PreserveSig]
            int IsDirty();
            void Load([MarshalAs(UnmanagedType.LPWStr)] string pszFileName, uint dwMode);
            void Save([MarshalAs(UnmanagedType.LPWStr)] string pszFileName, [MarshalAs(UnmanagedType.Bool)] bool fRemember);
            void SaveCompleted([MarshalAs(UnmanagedType.LPWStr)] string pszFileName);
            void GetCurFile([MarshalAs(UnmanagedType.LPWStr)] out string ppszFileName);
        }

        public static void Create(
            string shortcutPath,
            string targetPath,
            string arguments,
            string workingDirectory,
            string iconLocation,
            string description)
        {
            IShellLinkW link = (IShellLinkW)new ShellLinkCoClass();
            try
            {
                link.SetPath(targetPath);
                if (!string.IsNullOrEmpty(arguments))
                {
                    link.SetArguments(arguments);
                }
                if (!string.IsNullOrEmpty(workingDirectory))
                {
                    link.SetWorkingDirectory(workingDirectory);
                }
                if (!string.IsNullOrEmpty(description))
                {
                    link.SetDescription(description);
                }
                if (!string.IsNullOrEmpty(iconLocation))
                {
                    string iconPath = iconLocation;
                    int iconIdx = 0;
                    int comma = iconLocation.LastIndexOf(',');
                    if (comma > 0)
                    {
                        iconPath = iconLocation.Substring(0, comma);
                        int parsed;
                        if (int.TryParse(iconLocation.Substring(comma + 1), out parsed))
                        {
                            iconIdx = parsed;
                        }
                    }
                    link.SetIconLocation(iconPath, iconIdx);
                }
                IPersistFile file = (IPersistFile)link;
                file.Save(shortcutPath, false);
            }
            finally
            {
                Marshal.ReleaseComObject(link);
            }
        }

        public static string GetTargetPath(string shortcutPath)
        {
            IShellLinkW link = (IShellLinkW)new ShellLinkCoClass();
            try
            {
                IPersistFile file = (IPersistFile)link;
                file.Load(shortcutPath, 0);
                StringBuilder sb = new StringBuilder(1024);
                link.GetPath(sb, sb.Capacity, IntPtr.Zero, 0);
                return sb.ToString();
            }
            finally
            {
                Marshal.ReleaseComObject(link);
            }
        }
    }

    // 原生现代 Windows 文件夹选择器（IFileOpenDialog + FOS_PICKFOLDERS），失败时回退至 WinForms 对话框。
    internal static class ModernFolderPicker
    {
        private const uint FOS_PICKFOLDERS = 0x00000020;
        private const uint FOS_FORCEFILESYSTEM = 0x00000040;
        private const uint FOS_PATHMUSTEXIST = 0x00000800;
        private const uint SIGDN_FILESYSPATH = 0x80058000;
        private const int ERROR_CANCELLED = unchecked((int)0x800704C7);

        [ComImport]
        [Guid("DC1C5A9C-E88A-4dde-A5A1-60F82A20AEF7")]
        private class FileOpenDialogRCW
        {
        }

        [ComImport]
        [InterfaceType(ComInterfaceType.InterfaceIsIUnknown)]
        [Guid("42f85136-db7e-439c-85f1-e4075d135fc8")]
        private interface IFileDialog
        {
            [PreserveSig] int Show(IntPtr parent);
            void SetFileTypes(uint cFileTypes, IntPtr rgFilterSpec);
            void SetFileTypeIndex(uint iFileType);
            void GetFileTypeIndex(out uint piFileType);
            void Advise(IntPtr pfde, out uint pdwCookie);
            void Unadvise(uint dwCookie);
            void SetOptions(uint fos);
            void GetOptions(out uint pfos);
            void SetDefaultFolder(IShellItem psi);
            void SetFolder(IShellItem psi);
            void GetFolder(out IShellItem ppsi);
            void GetCurrentSelection(out IShellItem ppsi);
            void SetFileName([MarshalAs(UnmanagedType.LPWStr)] string pszName);
            void GetFileName([MarshalAs(UnmanagedType.LPWStr)] out string pszName);
            void SetTitle([MarshalAs(UnmanagedType.LPWStr)] string pszTitle);
            void SetOkButtonLabel([MarshalAs(UnmanagedType.LPWStr)] string pszText);
            void SetFileNameLabel([MarshalAs(UnmanagedType.LPWStr)] string pszLabel);
            void GetResult(out IShellItem ppsi);
            void AddPlace(IShellItem psi, int alignment);
            void SetDefaultExtension([MarshalAs(UnmanagedType.LPWStr)] string pszDefaultExtension);
            void Close(int hr);
            void SetClientGuid(ref Guid guid);
            void ClearClientData();
            void SetFilter(IntPtr pFilter);
        }

        [ComImport]
        [InterfaceType(ComInterfaceType.InterfaceIsIUnknown)]
        [Guid("43826D1E-E718-42EE-BC55-A1E261C37BFE")]
        private interface IShellItem
        {
            void BindToHandler(IntPtr pbc, ref Guid bhid, ref Guid riid, out IntPtr ppv);
            void GetParent(out IShellItem ppsi);
            void GetDisplayName(uint sigdnName, [MarshalAs(UnmanagedType.LPWStr)] out string ppszName);
            void GetAttributes(uint sfgaoMask, out uint psfgaoAttribs);
            void Compare(IShellItem psi, uint hint, out int piOrder);
        }

        [DllImport("shell32.dll", CharSet = CharSet.Unicode, PreserveSig = true)]
        private static extern int SHCreateItemFromParsingName(
            [MarshalAs(UnmanagedType.LPWStr)] string pszPath,
            IntPtr pbc,
            ref Guid riid,
            out IShellItem ppv);

        public static string PickFolder(IntPtr ownerHwnd, string title, string initialDir)
        {
            IFileDialog dialog = null;
            try
            {
                dialog = (IFileDialog)new FileOpenDialogRCW();
                uint opts;
                dialog.GetOptions(out opts);
                dialog.SetOptions(opts | FOS_PICKFOLDERS | FOS_FORCEFILESYSTEM | FOS_PATHMUSTEXIST);
                if (!string.IsNullOrWhiteSpace(title))
                {
                    dialog.SetTitle(title);
                }

                string folderToOpen = FindExistingAncestor(initialDir);
                if (!string.IsNullOrWhiteSpace(folderToOpen))
                {
                    Guid shellItemGuid = new Guid("43826D1E-E718-42EE-BC55-A1E261C37BFE");
                    IShellItem item;
                    if (SHCreateItemFromParsingName(folderToOpen, IntPtr.Zero, ref shellItemGuid, out item) == 0 && item != null)
                    {
                        try
                        {
                            dialog.SetFolder(item);
                        }
                        finally
                        {
                            Marshal.ReleaseComObject(item);
                        }
                    }
                }

                int hr = dialog.Show(ownerHwnd);
                if (hr == 0)
                {
                    IShellItem resultItem;
                    dialog.GetResult(out resultItem);
                    if (resultItem != null)
                    {
                        try
                        {
                            string path;
                            resultItem.GetDisplayName(SIGDN_FILESYSPATH, out path);
                            return path;
                        }
                        finally
                        {
                            Marshal.ReleaseComObject(resultItem);
                        }
                    }
                }
                if (hr == ERROR_CANCELLED)
                {
                    return null;
                }
            }
            catch
            {
                // 回退至标准 WinForms 文件夹浏览器。
                using (System.Windows.Forms.FolderBrowserDialog fb = new System.Windows.Forms.FolderBrowserDialog())
                {
                    fb.Description = title;
                    fb.ShowNewFolderButton = true;
                    string ancestor = FindExistingAncestor(initialDir);
                    if (!string.IsNullOrWhiteSpace(ancestor))
                    {
                        fb.SelectedPath = ancestor;
                    }
                    if (fb.ShowDialog() == System.Windows.Forms.DialogResult.OK)
                    {
                        return fb.SelectedPath;
                    }
                }
            }
            finally
            {
                if (dialog != null)
                {
                    Marshal.ReleaseComObject(dialog);
                }
            }
            return null;
        }

        private static string FindExistingAncestor(string path)
        {
            if (string.IsNullOrWhiteSpace(path))
            {
                return string.Empty;
            }
            try
            {
                string current = Path.GetFullPath(path.Trim().Trim('"'));
                while (!string.IsNullOrWhiteSpace(current) && !Directory.Exists(current))
                {
                    string parent = Path.GetDirectoryName(current);
                    if (string.IsNullOrWhiteSpace(parent) || string.Equals(parent, current, StringComparison.OrdinalIgnoreCase))
                    {
                        return string.Empty;
                    }
                    current = parent;
                }
                return Directory.Exists(current) ? current : string.Empty;
            }
            catch
            {
                return string.Empty;
            }
        }
    }
}
