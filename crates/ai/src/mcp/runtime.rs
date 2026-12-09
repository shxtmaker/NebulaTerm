//! MCP 本地私有运行目录与短期桥接凭据（`mcp-runtime.json`）管理。
//!
//! 安全边界：
//! - Unix 优先使用 `$XDG_RUNTIME_DIR/nebulaterm`，回退 `~/.local/state/nebulaterm/run`；
//!   严格核验目录权限为 `0700`（`mode & 0o077 == 0`）、文件权限为 `0600`、属主为当前 `geteuid()`
//!   且非符号链接；任何宽权限、跨属主或符号链接情况均 **fail-closed 直接拒绝**；
//! - Windows 使用 `%LOCALAPPDATA%\NebulaTerm\run`，拒绝网络共享 UNC 路径与符号链接/重解析点；
//! - 启动时检测已存在 `mcp-runtime.json` 的 PID 存活状态：若为其他仍存活进程则拒绝抢占覆盖，
//!   若为已退出进程的崩溃残留则安全清理后以私密权限原子写入；
//! - 仅校验并允许环回监听地址，`McpRuntimeInfo` 的 `Debug` 输出对 `bridge_token` 严格脱敏。

use anyhow::{Context, Result, anyhow, bail};
use chrono::Utc;
use core_model::CredentialEndpointScope;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::fmt;
use std::fs::{File, OpenOptions};
use std::io::{Read, Write};
use std::path::{Component, Path, PathBuf, Prefix};

/// 运行信息文件名。
pub const RUNTIME_FILE_NAME: &str = "mcp-runtime.json";

/// 短期桥接令牌随机字节数（32 字节 = 64 位小写十六进制）。
const BRIDGE_TOKEN_BYTES: usize = 32;
/// 防止异常大文件引发内存膨胀的读取上限。
const MAX_RUNTIME_FILE_BYTES: usize = 64 * 1024;

/// 写入用户私有运行目录的 MCP Server 运行元数据。
#[derive(Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct McpRuntimeInfo {
    pub url: String,
    pub pid: u32,
    pub started_at: String,
    pub bridge_token: String,
    pub data_dir_hash: String,
}

impl fmt::Debug for McpRuntimeInfo {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("McpRuntimeInfo")
            .field("url", &self.url)
            .field("pid", &self.pid)
            .field("started_at", &self.started_at)
            .field("bridge_token", &"[REDACTED]")
            .field("data_dir_hash", &self.data_dir_hash)
            .finish()
    }
}

/// MCP Server 运行文件租约；`Drop` 时仅当磁盘文件内的 `pid` 仍等于自身才执行清理。
#[derive(Debug)]
pub struct McpRuntimeLease {
    path: PathBuf,
    pid: u32,
    released: bool,
}

impl McpRuntimeLease {
    pub fn path(&self) -> &Path {
        &self.path
    }

    pub fn pid(&self) -> u32 {
        self.pid
    }

    /// 显式释放并清理运行文件（幂等）。
    pub fn release(&mut self) {
        if self.released {
            return;
        }
        self.released = true;
        cleanup_runtime_file_if_owned_pid(&self.path, self.pid);
    }
}

impl Drop for McpRuntimeLease {
    fn drop(&mut self) {
        self.release();
    }
}

/// 获取当前操作系统下的默认用户私有 MCP 运行目录（不主动创建）。
pub fn default_runtime_dir() -> Result<PathBuf> {
    #[cfg(unix)]
    {
        resolve_unix_runtime_dir(
            std::env::var_os("XDG_RUNTIME_DIR").as_deref(),
            std::env::var_os("HOME").as_deref(),
        )
    }
    #[cfg(windows)]
    {
        resolve_windows_runtime_dir(
            std::env::var_os("LOCALAPPDATA").as_deref(),
            std::env::var_os("USERPROFILE").as_deref(),
        )
    }
    #[cfg(not(any(unix, windows)))]
    {
        bail!("Unsupported platform for private MCP runtime directory")
    }
}

#[cfg(any(unix, test))]
fn is_unix_absolute(path: &Path) -> bool {
    #[cfg(unix)]
    {
        path.is_absolute()
    }
    #[cfg(not(unix))]
    {
        path.to_string_lossy().starts_with('/')
    }
}

#[cfg(any(unix, test))]
fn resolve_unix_runtime_dir(
    xdg_runtime_dir: Option<&std::ffi::OsStr>,
    home_dir: Option<&std::ffi::OsStr>,
) -> Result<PathBuf> {
    if let Some(xdg) = xdg_runtime_dir.filter(|v| !v.is_empty()) {
        let base = PathBuf::from(xdg);
        if !is_unix_absolute(&base) {
            bail!(
                "XDG_RUNTIME_DIR '{}' must be an absolute path",
                base.display()
            );
        }
        return Ok(base.join("nebulaterm"));
    }
    if let Some(home) = home_dir.filter(|v| !v.is_empty()) {
        let base = PathBuf::from(home);
        if !is_unix_absolute(&base) {
            bail!("HOME '{}' must be an absolute path", base.display());
        }
        return Ok(base
            .join(".local")
            .join("state")
            .join("nebulaterm")
            .join("run"));
    }
    bail!("Neither XDG_RUNTIME_DIR nor HOME is set to locate private MCP runtime directory")
}

#[cfg(any(windows, test))]
fn resolve_windows_runtime_dir(
    local_app_data: Option<&std::ffi::OsStr>,
    user_profile: Option<&std::ffi::OsStr>,
) -> Result<PathBuf> {
    if let Some(local) = local_app_data.filter(|v| !v.is_empty()) {
        return Ok(PathBuf::from(local).join("NebulaTerm").join("run"));
    }
    if let Some(profile) = user_profile.filter(|v| !v.is_empty()) {
        return Ok(PathBuf::from(profile)
            .join("AppData")
            .join("Local")
            .join("NebulaTerm")
            .join("run"));
    }
    bail!("Neither LOCALAPPDATA nor USERPROFILE is set to locate private MCP runtime directory")
}

/// 检测给定进程 PID 是否仍处于存活运行态（非僵尸/已退出态）。
pub fn is_pid_alive(pid: u32) -> bool {
    if pid == 0 {
        return false;
    }

    #[cfg(windows)]
    {
        use windows_sys::Win32::Foundation::CloseHandle;
        use windows_sys::Win32::System::Threading::{
            GetExitCodeProcess, OpenProcess, PROCESS_QUERY_LIMITED_INFORMATION,
        };

        const STILL_ACTIVE: u32 = 259;
        const ERROR_ACCESS_DENIED: i32 = 5;

        // SAFETY: 仅以最小只读查询权限探测目标 PID 存活状态，随后立即关闭句柄。
        let handle = unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid) };
        if handle.is_null() {
            return std::io::Error::last_os_error().raw_os_error() == Some(ERROR_ACCESS_DENIED);
        }
        let mut exit_code = 0u32;
        // SAFETY: `handle` 为刚打开且非空的有效进程句柄，`exit_code` 指向有效栈变量。
        let ok = unsafe { GetExitCodeProcess(handle, &mut exit_code) } != 0;
        // SAFETY: 当前作用域独占该进程句柄。
        unsafe { CloseHandle(handle) };
        ok && exit_code == STILL_ACTIVE
    }

    #[cfg(unix)]
    {
        let Ok(raw_pid) = libc::pid_t::try_from(pid) else {
            return false;
        };
        if raw_pid <= 0 {
            return false;
        }
        // SAFETY: `kill(pid, 0)` 仅做进程存在性探测，不发送任何信号。
        let res = unsafe { libc::kill(raw_pid, 0) };
        let exists =
            res == 0 || std::io::Error::last_os_error().raw_os_error() == Some(libc::EPERM);
        if !exists {
            return false;
        }
        #[cfg(target_os = "linux")]
        {
            match std::fs::read_to_string(format!("/proc/{pid}/stat")) {
                Ok(stat) => {
                    if let Some(after_comm) = stat.rsplit_once(") ").map(|(_, rest)| rest)
                        && (after_comm.starts_with('Z') || after_comm.starts_with('X'))
                    {
                        return false;
                    }
                }
                Err(err) if err.kind() == std::io::ErrorKind::NotFound => return false,
                Err(_) => {
                    // 二次探测避免读取 `/proc` 瞬间进程刚退出导致的竞态。
                    // SAFETY: 同上，`kill(pid, 0)` 仅探测 PID 是否仍存在。
                    if unsafe { libc::kill(raw_pid, 0) } != 0
                        && std::io::Error::last_os_error().raw_os_error() == Some(libc::ESRCH)
                    {
                        return false;
                    }
                }
            }
        }
        true
    }

    #[cfg(not(any(unix, windows)))]
    {
        false
    }
}

/// 校核运行目录私密性并在无存活实例冲突时写入新的 `mcp-runtime.json`。
pub fn acquire_runtime_file(
    dir: &Path,
    url: &str,
    data_dir: &Path,
) -> Result<(McpRuntimeInfo, McpRuntimeLease)> {
    validate_acquire_loopback_url(url)?;
    ensure_private_runtime_dir(dir)?;

    let file_path = dir.join(RUNTIME_FILE_NAME);
    handle_existing_runtime_file(&file_path)?;

    let bridge_token = generate_random_hex(BRIDGE_TOKEN_BYTES)?;
    let data_dir_hash = compute_data_dir_hash(data_dir);
    let pid = std::process::id();
    let info = McpRuntimeInfo {
        url: url.trim().to_string(),
        pid,
        started_at: Utc::now().to_rfc3339(),
        bridge_token,
        data_dir_hash,
    };

    write_private_runtime_file(dir, &file_path, &info)?;

    let lease = McpRuntimeLease {
        path: file_path,
        pid,
        released: false,
    };
    Ok((info, lease))
}

/// 严格校验目录与文件私密权限/属主/非符号链接、环回 URL 与 PID 存活后读取 `mcp-runtime.json`。
pub fn read_verified_runtime_file(dir: &Path) -> Result<McpRuntimeInfo> {
    verify_private_runtime_dir(dir)?;
    let file_path = dir.join(RUNTIME_FILE_NAME);
    let info = read_and_verify_runtime_file_strict(&file_path)?;
    validate_verified_loopback_url(&info.url)?;
    if info.bridge_token.trim().is_empty()
        || info.bridge_token.chars().any(char::is_control)
        || info.bridge_token.chars().any(char::is_whitespace)
    {
        bail!("MCP runtime file contains an invalid bridge_token");
    }
    if !is_pid_alive(info.pid) {
        bail!(
            "MCP runtime file '{}' refers to a non-running process (pid={})",
            file_path.display(),
            info.pid
        );
    }
    Ok(info)
}

fn validate_acquire_loopback_url(url: &str) -> Result<CredentialEndpointScope> {
    if url.contains(['?', '#']) {
        bail!("MCP runtime URL must not contain query or fragment components");
    }
    let scope =
        CredentialEndpointScope::from_url(url).map_err(|err| anyhow!("Invalid MCP URL: {err}"))?;
    if !matches!(scope.scheme.as_str(), "http" | "https") {
        bail!("MCP runtime URL must use http:// or https://");
    }
    if scope.host != "127.0.0.1" {
        bail!(
            "MCP runtime URL host must be 127.0.0.1 loopback, got '{}'",
            scope.host
        );
    }
    Ok(scope)
}

fn validate_verified_loopback_url(url: &str) -> Result<CredentialEndpointScope> {
    if url.contains(['?', '#']) {
        bail!("MCP runtime URL must not contain query or fragment components");
    }
    let scope =
        CredentialEndpointScope::from_url(url).map_err(|err| anyhow!("Invalid MCP URL: {err}"))?;
    if !scope.is_loopback() {
        bail!("MCP runtime URL '{}' must target a loopback host", url);
    }
    Ok(scope)
}

fn ensure_private_runtime_dir(dir: &Path) -> Result<()> {
    reject_unsafe_path_prefix(dir)?;

    match std::fs::symlink_metadata(dir) {
        Ok(_) => verify_private_runtime_dir(dir),
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
            // 若父目录已存在且为符号链接/重解析点，直接 fail-closed 拒绝在其下创建目录。
            if let Some(parent) = dir.parent()
                && let Ok(parent_meta) = std::fs::symlink_metadata(parent)
                && is_symlink_or_reparse(&parent_meta)
            {
                bail!(
                    "Refusing to create runtime directory under symbolic link or reparse point '{}'",
                    parent.display()
                );
            }
            create_private_dir_recursive(dir)?;
            verify_private_runtime_dir(dir)
        }
        Err(err) => Err(err).with_context(|| {
            format!(
                "Failed inspecting MCP runtime directory '{}'",
                dir.display()
            )
        }),
    }
}

fn create_private_dir_recursive(dir: &Path) -> Result<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        use std::os::unix::fs::PermissionsExt;

        let mut missing = Vec::new();
        let mut cursor = Some(dir);
        while let Some(cur) = cursor {
            match std::fs::symlink_metadata(cur) {
                Ok(meta) => {
                    if is_symlink_or_reparse(&meta) {
                        bail!(
                            "Refusing to traverse symbolic link ancestor '{}' while creating runtime directory",
                            cur.display()
                        );
                    }
                    break;
                }
                Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
                    missing.push(cur.to_path_buf());
                    cursor = cur.parent();
                }
                Err(err) => {
                    return Err(err).with_context(|| {
                        format!("Failed inspecting ancestor directory '{}'", cur.display())
                    });
                }
            }
        }

        for to_create in missing.into_iter().rev() {
            let mut builder = std::fs::DirBuilder::new();
            builder.mode(0o700);
            match builder.create(&to_create) {
                Ok(()) => {
                    std::fs::set_permissions(&to_create, std::fs::Permissions::from_mode(0o700))
                        .with_context(|| {
                            format!("Failed setting 0700 on '{}'", to_create.display())
                        })?;
                }
                Err(err) if err.kind() == std::io::ErrorKind::AlreadyExists => {}
                Err(err) => {
                    return Err(err).with_context(|| {
                        format!(
                            "Failed creating private runtime directory '{}'",
                            to_create.display()
                        )
                    });
                }
            }
        }
        Ok(())
    }

    #[cfg(not(unix))]
    {
        std::fs::create_dir_all(dir).with_context(|| {
            format!(
                "Failed creating private runtime directory '{}'",
                dir.display()
            )
        })
    }
}

/// 核验已存在的私有运行目录（非符号链接/重解析点、属主匹配、Unix 权限不宽于 `0700`）。
pub fn verify_private_runtime_dir(dir: &Path) -> Result<()> {
    reject_unsafe_path_prefix(dir)?;

    let meta = std::fs::symlink_metadata(dir).with_context(|| {
        format!(
            "MCP runtime directory '{}' does not exist or cannot be inspected",
            dir.display()
        )
    })?;
    if is_symlink_or_reparse(&meta) {
        bail!(
            "MCP runtime directory '{}' must not be a symbolic link or reparse point",
            dir.display()
        );
    }
    if !meta.is_dir() {
        bail!("MCP runtime path '{}' is not a directory", dir.display());
    }

    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        let expected_uid = current_euid();
        if meta.uid() != expected_uid {
            bail!(
                "MCP runtime directory '{}' is owned by uid {}, expected uid {}",
                dir.display(),
                meta.uid(),
                expected_uid
            );
        }
        let mode = meta.mode() & 0o777;
        if (mode & 0o077) != 0 {
            bail!(
                "MCP runtime directory '{}' has insecure permissions {:04o}; expected 0700 (group/other bits must be 0)",
                dir.display(),
                mode
            );
        }
    }

    Ok(())
}

fn handle_existing_runtime_file(file_path: &Path) -> Result<()> {
    let meta = match std::fs::symlink_metadata(file_path) {
        Ok(meta) => meta,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(err) => {
            return Err(err).with_context(|| {
                format!(
                    "Failed inspecting existing MCP runtime file '{}'",
                    file_path.display()
                )
            });
        }
    };

    if is_symlink_or_reparse(&meta) || !meta.is_file() {
        bail!(
            "Existing MCP runtime file '{}' is a symbolic link, reparse point, or non-regular file",
            file_path.display()
        );
    }

    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        let expected_uid = current_euid();
        if meta.uid() != expected_uid {
            bail!(
                "Existing MCP runtime file '{}' is owned by uid {}, expected uid {}",
                file_path.display(),
                meta.uid(),
                expected_uid
            );
        }
        let mode = meta.mode() & 0o777;
        if (mode & 0o077) != 0 {
            bail!(
                "Existing MCP runtime file '{}' has insecure permissions {:04o}; refusing to trust or overwrite",
                file_path.display(),
                mode
            );
        }
    }

    let existing_raw = read_bounded_nofollow(file_path, &meta);
    if let Ok(bytes) = existing_raw
        && let Ok(existing) = serde_json::from_slice::<McpRuntimeInfo>(&bytes)
    {
        let current_pid = std::process::id();
        if existing.pid != current_pid && is_pid_alive(existing.pid) {
            bail!(
                "Another NebulaTerm MCP server instance is already running (pid={}, url={})",
                existing.pid,
                existing.url
            );
        }
    }

    // 旧进程已退出（崩溃残留）、属同一进程重建或残留损坏文件：安全删除后再原子写入。
    match std::fs::remove_file(file_path) {
        Ok(()) => Ok(()),
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(err) => Err(err).with_context(|| {
            format!(
                "Failed removing stale MCP runtime file '{}'",
                file_path.display()
            )
        }),
    }
}

fn read_and_verify_runtime_file_strict(file_path: &Path) -> Result<McpRuntimeInfo> {
    let meta = std::fs::symlink_metadata(file_path).with_context(|| {
        format!(
            "MCP runtime file '{}' does not exist or cannot be inspected",
            file_path.display()
        )
    })?;
    if is_symlink_or_reparse(&meta) {
        bail!(
            "MCP runtime file '{}' must not be a symbolic link or reparse point",
            file_path.display()
        );
    }
    if !meta.is_file() {
        bail!(
            "MCP runtime path '{}' is not a regular file",
            file_path.display()
        );
    }

    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        let expected_uid = current_euid();
        if meta.uid() != expected_uid {
            bail!(
                "MCP runtime file '{}' is owned by uid {}, expected uid {}",
                file_path.display(),
                meta.uid(),
                expected_uid
            );
        }
        let mode = meta.mode() & 0o777;
        if (mode & 0o077) != 0 {
            bail!(
                "MCP runtime file '{}' has insecure permissions {:04o}; expected 0600",
                file_path.display(),
                mode
            );
        }
    }

    let bytes = read_bounded_nofollow(file_path, &meta)?;
    serde_json::from_slice::<McpRuntimeInfo>(&bytes).with_context(|| {
        format!(
            "Failed parsing MCP runtime metadata '{}'",
            file_path.display()
        )
    })
}

fn read_bounded_nofollow(file_path: &Path, expected_meta: &std::fs::Metadata) -> Result<Vec<u8>> {
    let mut opts = OpenOptions::new();
    opts.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.custom_flags(libc::O_NOFOLLOW);
    }
    let file = opts
        .open(file_path)
        .with_context(|| format!("Failed opening MCP runtime file '{}'", file_path.display()))?;

    let opened_meta = file.metadata().with_context(|| {
        format!(
            "Failed reading metadata for opened runtime file '{}'",
            file_path.display()
        )
    })?;
    if is_symlink_or_reparse(&opened_meta) || !opened_meta.is_file() {
        bail!(
            "Opened MCP runtime file '{}' is not a regular file",
            file_path.display()
        );
    }

    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        if opened_meta.dev() != expected_meta.dev() || opened_meta.ino() != expected_meta.ino() {
            bail!(
                "MCP runtime file '{}' changed concurrently during open",
                file_path.display()
            );
        }
        let expected_uid = current_euid();
        if opened_meta.uid() != expected_uid || (opened_meta.mode() & 0o077) != 0 {
            bail!(
                "MCP runtime file '{}' failed post-open owner/permission verification",
                file_path.display()
            );
        }
    }
    #[cfg(not(unix))]
    let _ = expected_meta;

    let mut buf = Vec::new();
    file.take(MAX_RUNTIME_FILE_BYTES as u64 + 1)
        .read_to_end(&mut buf)
        .with_context(|| format!("Failed reading MCP runtime file '{}'", file_path.display()))?;
    if buf.len() > MAX_RUNTIME_FILE_BYTES {
        bail!(
            "MCP runtime file '{}' exceeds {} byte limit",
            file_path.display(),
            MAX_RUNTIME_FILE_BYTES
        );
    }
    Ok(buf)
}

fn write_private_runtime_file(dir: &Path, file_path: &Path, info: &McpRuntimeInfo) -> Result<()> {
    let payload = serde_json::to_vec_pretty(info).context("Failed serializing MCP runtime info")?;
    let nonce = generate_random_hex(8)?;
    let tmp_path = dir.join(format!("{RUNTIME_FILE_NAME}.tmp.{}.{nonce}", info.pid));

    let write_res = (|| -> Result<()> {
        let mut opts = OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600).custom_flags(libc::O_NOFOLLOW);
        }
        let mut file: File = opts.open(&tmp_path).with_context(|| {
            format!(
                "Failed creating temporary MCP runtime file '{}'",
                tmp_path.display()
            )
        })?;
        file.write_all(&payload)?;
        file.flush()?;
        file.sync_all()?;

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&tmp_path, std::fs::Permissions::from_mode(0o600))
                .with_context(|| {
                    format!(
                        "Failed enforcing 0600 permissions on '{}'",
                        tmp_path.display()
                    )
                })?;
        }
        drop(file);

        // 防止并发竞态下覆盖后发实例文件：先校验目标仍不存在或由自己刚清理完再原子替换。
        std::fs::rename(&tmp_path, file_path).with_context(|| {
            format!(
                "Failed committing MCP runtime file '{}'",
                file_path.display()
            )
        })?;
        Ok(())
    })();

    if write_res.is_err() {
        let _ = std::fs::remove_file(&tmp_path);
    }
    write_res
}

fn cleanup_runtime_file_if_owned_pid(path: &Path, expected_pid: u32) {
    let Ok(meta) = std::fs::symlink_metadata(path) else {
        return;
    };
    if is_symlink_or_reparse(&meta) || !meta.is_file() {
        return;
    }
    let Ok(bytes) = read_bounded_nofollow(path, &meta) else {
        return;
    };
    let Ok(info) = serde_json::from_slice::<McpRuntimeInfo>(&bytes) else {
        return;
    };
    if info.pid == expected_pid {
        let _ = std::fs::remove_file(path);
    }
}

fn reject_unsafe_path_prefix(path: &Path) -> Result<()> {
    if path.as_os_str().is_empty() {
        bail!("MCP runtime directory path cannot be empty");
    }
    for component in path.components() {
        if let Component::Prefix(prefix) = component
            && matches!(prefix.kind(), Prefix::UNC(..) | Prefix::VerbatimUNC(..))
        {
            bail!(
                "Refusing to place MCP runtime file on network UNC path '{}'",
                path.display()
            );
        }
    }
    Ok(())
}

fn is_symlink_or_reparse(meta: &std::fs::Metadata) -> bool {
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0400;
        meta.file_type().is_symlink()
            || (meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT) != 0
    }
    #[cfg(not(windows))]
    {
        meta.file_type().is_symlink()
    }
}

#[cfg(unix)]
fn current_euid() -> libc::uid_t {
    // SAFETY: `geteuid()` 无副作用且始终返回有效调用线程有效用户 ID。
    unsafe { libc::geteuid() }
}

pub(crate) fn generate_random_hex(num_bytes: usize) -> Result<String> {
    let mut bytes = vec![0u8; num_bytes];
    getrandom::getrandom(&mut bytes)
        .map_err(|err| anyhow!("Failed generating CSPRNG random bytes: {err}"))?;
    Ok(bytes_to_hex(&bytes))
}

fn compute_data_dir_hash(data_dir: &Path) -> String {
    let normalized = std::fs::canonicalize(data_dir)
        .or_else(|_| std::path::absolute(data_dir))
        .unwrap_or_else(|_| data_dir.to_path_buf());
    let text = normalized.to_string_lossy();
    let stripped = text.strip_prefix(r"\\?\").unwrap_or(&text);
    let digest = Sha256::digest(stripped.as_bytes());
    bytes_to_hex(&digest)
}

fn bytes_to_hex(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        use std::fmt::Write as _;
        let _ = write!(&mut out, "{b:02x}");
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::process::{Child, Command, Stdio};

    fn unique_temp_dir(label: &str) -> PathBuf {
        let nonce = generate_random_hex(6).expect("random hex");
        let base = std::env::temp_dir().join(format!(
            "nebulaterm-mcp-runtime-test-{label}-{}-{nonce}",
            std::process::id()
        ));
        create_private_dir_recursive(&base).expect("create temp base dir");
        base
    }

    struct TempDirGuard(PathBuf);
    impl Drop for TempDirGuard {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    #[test]
    #[ignore = "native subprocess fixture kept alive until stdin EOF"]
    fn runtime_alive_pid_fixture() {
        let mut buf = [0u8; 1];
        let _ = std::io::stdin().read(&mut buf);
    }

    fn spawn_alive_fixture() -> Child {
        let exe = std::env::current_exe().expect("current test exe");
        Command::new(exe)
            .args([
                "--ignored",
                "--exact",
                "mcp::runtime::tests::runtime_alive_pid_fixture",
                "--nocapture",
            ])
            .stdin(Stdio::piped())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .expect("spawn alive pid fixture")
    }

    #[test]
    fn runtime_info_debug_redacts_bridge_token() {
        let info = McpRuntimeInfo {
            url: "http://127.0.0.1:38420/mcp".to_string(),
            pid: 4242,
            started_at: "2026-12-09T00:00:00Z".to_string(),
            bridge_token: "super-secret-bridge-token-abcdef".to_string(),
            data_dir_hash: "deadbeef".to_string(),
        };
        let dbg = format!("{info:?}");
        assert!(!dbg.contains("super-secret-bridge-token-abcdef"), "{dbg}");
        assert!(dbg.contains("[REDACTED]"), "{dbg}");
        assert!(dbg.contains("http://127.0.0.1:38420/mcp"), "{dbg}");
    }

    #[test]
    fn resolves_default_runtime_dir_paths_per_platform() {
        use std::ffi::OsStr;
        let unix_xdg = resolve_unix_runtime_dir(
            Some(OsStr::new("/run/user/1000")),
            Some(OsStr::new("/home/alice")),
        )
        .unwrap();
        assert_eq!(unix_xdg, PathBuf::from("/run/user/1000").join("nebulaterm"));

        let unix_fallback =
            resolve_unix_runtime_dir(None, Some(OsStr::new("/home/alice"))).unwrap();
        assert_eq!(
            unix_fallback,
            PathBuf::from("/home/alice")
                .join(".local")
                .join("state")
                .join("nebulaterm")
                .join("run")
        );
        assert!(
            resolve_unix_runtime_dir(
                Some(OsStr::new("relative/dir")),
                Some(OsStr::new("/home/a"))
            )
            .is_err()
        );
        assert!(resolve_unix_runtime_dir(None, None).is_err());

        let win_dir =
            resolve_windows_runtime_dir(Some(OsStr::new(r"C:\Users\alice\AppData\Local")), None)
                .unwrap();
        assert_eq!(
            win_dir,
            PathBuf::from(r"C:\Users\alice\AppData\Local")
                .join("NebulaTerm")
                .join("run")
        );
        assert!(resolve_windows_runtime_dir(None, None).is_err());
    }

    #[test]
    fn acquire_read_verify_and_lease_drop_ownership_guard() {
        let root = TempDirGuard(unique_temp_dir("acquire-drop"));
        let runtime_dir = root.0.join("run");
        let data_dir = root.0.join("data");
        std::fs::create_dir_all(&data_dir).unwrap();

        assert!(
            acquire_runtime_file(&runtime_dir, "http://192.168.1.10:38420/mcp", &data_dir).is_err()
        );
        assert!(acquire_runtime_file(&runtime_dir, "http://0.0.0.0:38420/mcp", &data_dir).is_err());
        assert!(
            !runtime_dir.exists(),
            "invalid URL must fail before creating dir"
        );

        let (info, mut lease) =
            acquire_runtime_file(&runtime_dir, "http://127.0.0.1:38420/mcp", &data_dir).unwrap();
        assert_eq!(info.pid, std::process::id());
        assert_eq!(info.bridge_token.len(), BRIDGE_TOKEN_BYTES * 2);
        assert!(info.bridge_token.bytes().all(|b| b.is_ascii_hexdigit()));
        assert_eq!(info.data_dir_hash.len(), 64);

        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt;
            let dir_mode = std::fs::symlink_metadata(&runtime_dir).unwrap().mode() & 0o777;
            let file_mode = std::fs::symlink_metadata(lease.path()).unwrap().mode() & 0o777;
            assert_eq!(dir_mode, 0o700);
            assert_eq!(file_mode, 0o600);
        }

        let loaded = read_verified_runtime_file(&runtime_dir).unwrap();
        assert_eq!(loaded, info);

        // 模拟另一 PID 写入了运行文件：当前租约 Drop 时绝不能误删别人的文件
        let foreign_info = McpRuntimeInfo {
            pid: std::process::id().saturating_add(1),
            ..info.clone()
        };
        std::fs::write(lease.path(), serde_json::to_vec(&foreign_info).unwrap()).unwrap();
        lease.release();
        assert!(runtime_dir.join(RUNTIME_FILE_NAME).exists());

        // 清理测试伪造的死文件后重获并验证自属 PID 会在 Drop 时自动删除
        let _ = std::fs::remove_file(runtime_dir.join(RUNTIME_FILE_NAME));
        let (_info2, lease2) =
            acquire_runtime_file(&runtime_dir, "http://127.0.0.1:38421/mcp", &data_dir).unwrap();
        let file_path = lease2.path().to_path_buf();
        assert!(file_path.exists());
        drop(lease2);
        assert!(!file_path.exists());
    }

    #[test]
    fn rejects_dual_instance_with_live_pid_and_cleans_dead_crash_residue() {
        let root = TempDirGuard(unique_temp_dir("dual-and-crash"));
        let runtime_dir = root.0.join("run");
        let data_dir = root.0.join("data");
        ensure_private_runtime_dir(&runtime_dir).unwrap();
        std::fs::create_dir_all(&data_dir).unwrap();

        let mut child = spawn_alive_fixture();
        let child_pid = child.id();
        assert!(is_pid_alive(child_pid));

        let existing = McpRuntimeInfo {
            url: "http://127.0.0.1:38420/mcp".to_string(),
            pid: child_pid,
            started_at: "2026-12-09T00:00:00Z".to_string(),
            bridge_token: "keep-intact-token-0123456789abcdef".to_string(),
            data_dir_hash: "abc".to_string(),
        };
        let file_path = runtime_dir.join(RUNTIME_FILE_NAME);
        write_private_runtime_file(&runtime_dir, &file_path, &existing).unwrap();

        // 双实例冲突：另一进程仍存活时严禁抢占覆盖
        let conflict = acquire_runtime_file(&runtime_dir, "http://127.0.0.1:38421/mcp", &data_dir)
            .expect_err("live foreign PID must trigger dual-instance conflict");
        assert!(
            conflict.to_string().contains("already running"),
            "{conflict}"
        );
        let still_existing = read_verified_runtime_file(&runtime_dir).unwrap();
        assert_eq!(still_existing.bridge_token, existing.bridge_token);
        assert_eq!(still_existing.pid, child_pid);

        // 结束子进程模拟崩溃残留后，再次启动应自动清理并接管
        drop(child.stdin.take());
        let _ = child.kill();
        let _ = child.wait();
        assert!(!is_pid_alive(child_pid));
        assert!(read_verified_runtime_file(&runtime_dir).is_err());

        let (recovered, _lease) =
            acquire_runtime_file(&runtime_dir, "http://127.0.0.1:38422/mcp", &data_dir)
                .expect("dead PID residue should be safely cleaned and replaced");
        assert_eq!(recovered.pid, std::process::id());
        assert_ne!(recovered.bridge_token, existing.bridge_token);
    }

    #[cfg(unix)]
    #[test]
    fn unix_fail_closed_on_wide_permissions_and_symlinks() {
        use std::os::unix::fs::{PermissionsExt, symlink};

        let root = TempDirGuard(unique_temp_dir("unix-perms"));
        let data_dir = root.0.join("data");
        std::fs::create_dir_all(&data_dir).unwrap();

        // 1) 宽权限目录（0755）必须 fail-closed 拒绝写入与读取
        let wide_dir = root.0.join("wide-run");
        std::fs::create_dir(&wide_dir).unwrap();
        std::fs::set_permissions(&wide_dir, std::fs::Permissions::from_mode(0o755)).unwrap();

        let err = acquire_runtime_file(&wide_dir, "http://127.0.0.1:38420/mcp", &data_dir)
            .expect_err("0755 directory must fail closed");
        assert!(err.to_string().contains("insecure permissions"), "{err}");
        assert!(!wide_dir.join(RUNTIME_FILE_NAME).exists());
        assert!(read_verified_runtime_file(&wide_dir).is_err());

        // 2) 宽权限文件（0644）必须 fail-closed 拒绝读取
        let strict_dir = root.0.join("strict-run");
        let (_info, _lease) =
            acquire_runtime_file(&strict_dir, "http://127.0.0.1:38420/mcp", &data_dir).unwrap();
        let runtime_file = strict_dir.join(RUNTIME_FILE_NAME);
        std::fs::set_permissions(&runtime_file, std::fs::Permissions::from_mode(0o644)).unwrap();
        assert!(read_verified_runtime_file(&strict_dir).is_err());

        // 3) 符号链接目录必须 fail-closed 拒绝
        let real_target = root.0.join("real-target");
        create_private_dir_recursive(&real_target).unwrap();
        let symlink_dir = root.0.join("link-run");
        symlink(&real_target, &symlink_dir).unwrap();
        assert!(
            acquire_runtime_file(&symlink_dir, "http://127.0.0.1:38420/mcp", &data_dir).is_err()
        );
        assert!(read_verified_runtime_file(&symlink_dir).is_err());

        // 4) 符号链接文件必须 fail-closed 拒绝
        let link_file_dir = root.0.join("link-file-dir");
        create_private_dir_recursive(&link_file_dir).unwrap();
        let fake_target = root.0.join("fake-runtime.json");
        std::fs::write(&fake_target, "{}").unwrap();
        symlink(&fake_target, link_file_dir.join(RUNTIME_FILE_NAME)).unwrap();
        assert!(
            acquire_runtime_file(&link_file_dir, "http://127.0.0.1:38420/mcp", &data_dir).is_err()
        );
        assert!(read_verified_runtime_file(&link_file_dir).is_err());
    }

    #[cfg(windows)]
    #[test]
    fn windows_rejects_unc_and_junction_reparse_point() {
        let root = TempDirGuard(unique_temp_dir("win-reparse"));
        let data_dir = root.0.join("data");
        std::fs::create_dir_all(&data_dir).unwrap();

        // 1) 拒绝网络共享 UNC 路径
        assert!(
            acquire_runtime_file(
                Path::new(r"\\fileserver\share\nebulaterm"),
                "http://127.0.0.1:38420/mcp",
                &data_dir
            )
            .is_err()
        );

        // 2) 拒绝目录联接点（重解析点）
        let real_target = root.0.join("real-target");
        std::fs::create_dir_all(&real_target).unwrap();
        let junction_dir = root.0.join("junction-run");
        let status = Command::new("cmd")
            .args([
                "/C",
                "mklink",
                "/J",
                &junction_dir.to_string_lossy(),
                &real_target.to_string_lossy(),
            ])
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()
            .expect("invoke cmd mklink /J");
        if status.success() {
            let err = acquire_runtime_file(&junction_dir, "http://127.0.0.1:38420/mcp", &data_dir)
                .expect_err("junction reparse point must fail closed");
            assert!(err.to_string().contains("reparse point"), "{err}");
            assert!(read_verified_runtime_file(&junction_dir).is_err());
        }
    }
}
