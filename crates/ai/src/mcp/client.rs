//! 外部 MCP Client 实现（`stdio` via `proc-tree` + `Streamable HTTP` MCP `2025-11-25`）。
//!
//! 安全边界：
//! - `stdio` 启动前强制通过 [`verify_stdio_launch_confirmed`] 核验 `launch_confirmed_fingerprint`，
//!   未经用户确认或变更配置后绝不拉起子进程（进程启动数严格为 0）；
//! - 拒绝多段相对路径（如 `./foo`、`tools/foo`）与 `.ps1`/`.vbs` 包装脚本；
//! - 子进程采用 `.env_clear()` + 最小安全白名单环境变量，并禁止显式 `env`/`env_secret_keys`
//!   覆盖或恢复 [`RESTRICTED_INJECTED_ENV_VARS`] 中的受限注入变量；
//! - `Streamable HTTP` 复用 [`crate::http_client`] 强制接收端 Scope 绑定与禁 `3xx` 重定向；
//! - [`verify_external_tool_authorized`] 绝不信任服务端自报 `readOnlyHint: true`，强制逐工具指纹授权。

use crate::http_client::{
    HttpRequest, HttpStreamEvent, execute_streaming, insert_bearer_header, verify_endpoint_scope,
};
use crate::llm::MAX_SSE_LINE_BYTES;
use crate::mcp::protocol::{
    HEADER_MCP_SESSION_ID, ImplementationInfo, IncomingJsonRpc, InitializeParams, InitializeResult,
    JsonRpcId, JsonRpcNotification, JsonRpcRequest, JsonRpcResponse, ListToolsResult,
    MCP_PROTOCOL_VERSION, McpCallToolResult, McpToolDefinition, canonical_json_sha256,
    compute_http_connection_fingerprint, compute_http_target_fingerprint,
    compute_stdio_connection_fingerprint, compute_stdio_target_fingerprint,
    is_sensitive_header_entry, parse_json_rpc_message, resolve_http_url_with_secrets,
    resolve_stdio_args_with_secrets, url_has_plaintext_sensitive_material,
};
use crate::redact_context;
use anyhow::{Context, Result, anyhow, bail};
use bytes::Bytes;
use chrono::Utc;
use core_model::{
    ApprovedExternalToolGrant, CredentialEndpointScope, McpClientServerConfig, McpClientTransport,
};
use http::{HeaderMap, HeaderName, HeaderValue, Method, StatusCode};
use proc_tree::TreeChild;
use std::collections::{BTreeMap, HashSet};
use std::io::{BufRead, BufReader, Write};
use std::path::{Component, Path, PathBuf};
use std::process::{ChildStdin, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{self, Receiver, RecvTimeoutError};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};
use zeroize::Zeroizing;

const DEFAULT_RPC_TIMEOUT: Duration = Duration::from_secs(30);
const MAX_STDERR_DIAG_BYTES: usize = 16 * 1024;
const MAX_STDIO_LINE_BYTES: usize = 4 * 1024 * 1024;
const MAX_ERROR_BODY_BYTES: usize = 64 * 1024;
/// 外部 MCP `tools/list` 分页最大页数硬上限（防止恶意服务端无限翻页）。
pub const MAX_TOOL_LIST_PAGES: usize = 32;
/// 外部 MCP `tools/list` 单次发现最大工具总数硬上限。
pub const MAX_DISCOVERED_TOOLS: usize = 1024;

fn effective_timeout(default_timeout: Duration, deadline: Option<Instant>) -> Result<Duration> {
    let Some(dl) = deadline else {
        return Ok(default_timeout);
    };
    let Some(remaining) = dl.checked_duration_since(Instant::now()) else {
        bail!("MCP request exceeded deadline");
    };
    if remaining.is_zero() {
        bail!("MCP request exceeded deadline");
    }
    Ok(default_timeout.min(remaining))
}

/// `StdioMcpClient` 与 `StreamableHttpMcpClient` 共用的 `tools/list` 分页发现逻辑：
/// - 使用 `HashSet` 检测重复游标，立即中断死循环；
/// - 限制最大页数（[`MAX_TOOL_LIST_PAGES`]）与最大工具总数（[`MAX_DISCOVERED_TOOLS`]）；
/// - 尊重取消令牌与绝对截止时间 `deadline: Option<Instant>`。
fn paginate_tools_list<F>(
    cancel: &AtomicBool,
    deadline: Option<Instant>,
    mut fetch_page: F,
) -> Result<Vec<McpToolDefinition>>
where
    F: FnMut(Option<&str>, Option<Instant>) -> Result<serde_json::Value>,
{
    let mut all_tools = Vec::new();
    let mut seen_cursors: HashSet<String> = HashSet::new();
    let mut cursor: Option<String> = None;
    let mut pages = 0usize;

    loop {
        if cancel.load(Ordering::Acquire) {
            bail!("MCP tools/list cancelled");
        }
        if let Some(dl) = deadline
            && Instant::now() >= dl
        {
            bail!("MCP tools/list exceeded deadline");
        }
        pages += 1;
        let raw = fetch_page(cursor.as_deref(), deadline)?;
        let page: ListToolsResult =
            serde_json::from_value(raw).context("Invalid MCP tools/list response")?;

        if all_tools.len().saturating_add(page.tools.len()) > MAX_DISCOVERED_TOOLS {
            bail!(
                "External MCP server exceeded maximum tool count limit ({MAX_DISCOVERED_TOOLS} tools)"
            );
        }
        all_tools.extend(page.tools);

        match page.next_cursor {
            Some(next) if !next.is_empty() => {
                if !seen_cursors.insert(next.clone()) {
                    bail!(
                        "External MCP server returned duplicate tools/list pagination cursor '{next}'"
                    );
                }
                if pages >= MAX_TOOL_LIST_PAGES {
                    bail!(
                        "External MCP server exceeded maximum tools/list pagination limit ({MAX_TOOL_LIST_PAGES} pages)"
                    );
                }
                cursor = Some(next);
            }
            _ => break,
        }
    }

    Ok(all_tools)
}

/// 禁止外部 MCP Server 显式 `env` / `env_secret_keys` 注入或恢复的受限环境变量清单。
///
/// 注意：匹配规则同时包含 `DYLD_*` 与 `SSH_ASKPASS*` 前缀通配（见 [`is_restricted_injected_env_var`]）。
pub const RESTRICTED_INJECTED_ENV_VARS: &[&str] = &[
    "LD_PRELOAD",
    "LD_LIBRARY_PATH",
    "LD_AUDIT",
    "DYLD_LIBRARY_PATH",
    "DYLD_INSERT_LIBRARIES",
    "DYLD_FRAMEWORK_PATH",
    "DYLD_FALLBACK_LIBRARY_PATH",
    "NODE_OPTIONS",
    "PYTHONSTARTUP",
    "PYTHONPATH",
    "BASH_ENV",
    "ENV",
    "PROMPT_COMMAND",
    "SSH_AUTH_SOCK",
    "SSH_ASKPASS",
    "SSH_ASKPASS_REQUIRE",
    "GIT_SSH_COMMAND",
    "PERL5OPT",
    "RUBYOPT",
    "COMSPEC",
    "PATHEXT",
];

#[cfg(unix)]
const BASE_SAFE_ENV_ALLOWLIST: &[&str] = &[
    "PATH",
    "HOME",
    "USER",
    "LOGNAME",
    "SHELL",
    "LANG",
    "LC_ALL",
    "LC_CTYPE",
    "TERM",
    "TZ",
    "TMPDIR",
    "TEMP",
    "TMP",
    "SSL_CERT_FILE",
    "SSL_CERT_DIR",
    "XDG_RUNTIME_DIR",
];

#[cfg(windows)]
const BASE_SAFE_ENV_ALLOWLIST: &[&str] = &[
    "PATH",
    "SYSTEMROOT",
    "WINDIR",
    "SYSTEMDRIVE",
    "TEMP",
    "TMP",
    "USERPROFILE",
    "HOMEDRIVE",
    "HOMEPATH",
    "APPDATA",
    "LOCALAPPDATA",
    "PROGRAMDATA",
    "PROGRAMFILES",
    "PROGRAMFILES(X86)",
    "COMMONPROGRAMFILES",
    "NUMBER_OF_PROCESSORS",
    "PROCESSOR_ARCHITECTURE",
    "OS",
];

const DISALLOWED_WRAPPER_EXTENSIONS: &[&str] = &[
    "ps1", "psm1", "psd1", "vbs", "vbe", "wsf", "wsh", "hta", "scr",
];

/// 判断环境变量名是否属于禁止注入/覆盖的受限变量（含 `DYLD_*` 与 `SSH_ASKPASS*` 前缀）。
pub fn is_restricted_injected_env_var(name: &str) -> bool {
    let upper = name.trim().to_ascii_uppercase();
    upper.starts_with("DYLD_")
        || upper.starts_with("SSH_ASKPASS")
        || RESTRICTED_INJECTED_ENV_VARS.contains(&upper.as_str())
}

/// 校验外部 MCP Server 配置中的显式 `env` 与 `env_secret_keys`，拒绝空变量名、控制字符及受限注入变量。
pub fn validate_stdio_env(
    env: &BTreeMap<String, String>,
    env_secret_keys: &[String],
) -> Result<()> {
    for (k, v) in env {
        validate_env_key_name(k)?;
        if v.contains('\0') {
            bail!("Environment variable '{k}' cannot contain NUL byte");
        }
    }
    for k in env_secret_keys {
        validate_env_key_name(k)?;
    }
    Ok(())
}

fn validate_env_key_name(key: &str) -> Result<()> {
    if key.is_empty()
        || key.contains('=')
        || key.contains('\0')
        || key.chars().any(|c| c.is_whitespace() || c.is_control())
    {
        bail!("Invalid environment variable name '{key}'");
    }
    if is_restricted_injected_env_var(key) {
        bail!(
            "Environment variable '{key}' is restricted and cannot be injected into external MCP processes"
        );
    }
    Ok(())
}

/// 解析并校验 `stdio` MCP Server 可执行文件路径。
///
/// 安全约束：
/// - 拒绝相对多段路径（如 `./foo`、`tools/foo`）与包含 `..` 的路径；
/// - 拒绝 `.ps1`/`.vbs` 等高风险脚本包装扩展名；
/// - 仅从 `PATH` 中的绝对目录或用户提供的绝对路径解析存在的常规可执行文件。
pub fn resolve_stdio_executable(command: &str) -> Result<PathBuf> {
    if command.is_empty()
        || command != command.trim()
        || command.contains('\0')
        || command.chars().any(char::is_control)
    {
        bail!(
            "Stdio command cannot be empty, padded with whitespace, or contain control characters"
        );
    }

    let path = Path::new(command);
    if has_disallowed_extension(path) {
        bail!(
            "Executable extension in '{command}' is disallowed (.ps1/.vbs wrapper scripts are forbidden)"
        );
    }

    if command.contains('/') || command.contains('\\') {
        if !path.is_absolute() {
            bail!(
                "Relative path '{command}' is disallowed; specify a bare command name or an absolute executable path"
            );
        }
        if path.components().any(|c| matches!(c, Component::ParentDir)) {
            bail!("Executable path '{command}' cannot contain '..' components");
        }
        return verify_executable_file(path);
    }

    let Some(path_var) = std::env::var_os("PATH") else {
        bail!("Cannot resolve bare command '{command}': PATH is not set");
    };

    for dir in std::env::split_paths(&path_var) {
        if !dir.is_absolute() {
            continue;
        }
        #[cfg(windows)]
        {
            if let Some(found) = resolve_windows_candidate(&dir, command) {
                return Ok(found);
            }
        }
        #[cfg(not(windows))]
        {
            let candidate = dir.join(command);
            if let Ok(resolved) = verify_executable_file(&candidate) {
                return Ok(resolved);
            }
        }
    }

    bail!("Executable '{command}' not found in PATH")
}

#[cfg(windows)]
fn resolve_windows_candidate(dir: &Path, command: &str) -> Option<PathBuf> {
    let direct = dir.join(command);
    if direct.extension().is_some()
        && !has_disallowed_extension(&direct)
        && let Ok(ok) = verify_executable_file(&direct)
    {
        return Some(ok);
    }

    let pathext_raw =
        std::env::var("PATHEXT").unwrap_or_else(|_| ".COM;.EXE;.BAT;.CMD".to_string());
    for ext in pathext_raw.split(';') {
        let trimmed = ext.trim();
        if trimmed.is_empty() {
            continue;
        }
        let ext_no_dot = trimmed.trim_start_matches('.');
        if DISALLOWED_WRAPPER_EXTENSIONS
            .iter()
            .any(|bad| bad.eq_ignore_ascii_case(ext_no_dot))
            || ext_no_dot.eq_ignore_ascii_case("js")
            || ext_no_dot.eq_ignore_ascii_case("jse")
        {
            continue;
        }
        let candidate = dir.join(format!("{command}.{ext_no_dot}"));
        if let Ok(ok) = verify_executable_file(&candidate) {
            return Some(ok);
        }
    }
    None
}

fn has_disallowed_extension(path: &Path) -> bool {
    path.extension()
        .and_then(|e| e.to_str())
        .is_some_and(|ext| {
            DISALLOWED_WRAPPER_EXTENSIONS
                .iter()
                .any(|bad| bad.eq_ignore_ascii_case(ext))
        })
}

fn verify_executable_file(path: &Path) -> Result<PathBuf> {
    if has_disallowed_extension(path) {
        bail!("Executable extension in '{}' is disallowed", path.display());
    }
    let meta = std::fs::metadata(path)
        .with_context(|| format!("Executable '{}' is not accessible", path.display()))?;
    if !meta.is_file() {
        bail!("Executable '{}' is not a regular file", path.display());
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        if meta.permissions().mode() & 0o111 == 0 {
            bail!("File '{}' is not executable", path.display());
        }
    }
    Ok(normalize_resolved_path(path))
}

fn normalize_resolved_path(path: &Path) -> PathBuf {
    match std::fs::canonicalize(path) {
        Ok(canon) => {
            #[cfg(windows)]
            {
                let s = canon.to_string_lossy();
                if let Some(stripped) = s.strip_prefix(r"\\?\")
                    && !stripped.starts_with("UNC\\")
                {
                    return PathBuf::from(stripped);
                }
            }
            canon
        }
        Err(_) => path.to_path_buf(),
    }
}

/// 供独立启动确认窗展示的 `stdio` 启动预览与指纹摘要。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StdioLaunchConfirmationPreview {
    pub server_id: String,
    pub server_name: String,
    pub resolved_command: PathBuf,
    pub args: Vec<String>,
    pub cwd: Option<PathBuf>,
    pub plain_env_names: Vec<String>,
    pub secret_env_names: Vec<String>,
    pub fingerprint: String,
}

/// 构造 `stdio` 启动确认预览与确定性指纹（不做任何进程拉起）。
pub fn build_stdio_launch_preview(
    config: &McpClientServerConfig,
) -> Result<StdioLaunchConfirmationPreview> {
    if config.transport != McpClientTransport::Stdio {
        bail!("Server '{}' is not a stdio MCP server", config.name);
    }
    validate_stdio_env(&config.env, &config.env_secret_keys)?;
    if let Some(cwd) = &config.cwd
        && !cwd.is_absolute()
    {
        bail!(
            "Working directory '{}' must be an absolute path",
            cwd.display()
        );
    }

    let resolved_command = resolve_stdio_executable(&config.command)?;
    let plain_env_names: Vec<String> = config.env.keys().cloned().collect();
    let mut secret_env_names = config.env_secret_keys.clone();
    secret_env_names.sort();
    secret_env_names.dedup();

    let fingerprint = compute_stdio_target_fingerprint(
        &resolved_command,
        &config.args,
        config.cwd.as_deref(),
        &secret_env_names,
        &config.env,
    );

    Ok(StdioLaunchConfirmationPreview {
        server_id: config.id.clone(),
        server_name: config.name.clone(),
        resolved_command,
        args: config.args.clone(),
        cwd: config.cwd.clone(),
        plain_env_names,
        secret_env_names,
        fingerprint,
    })
}

/// 校验用户已明确确认当前 `stdio` 启动指纹（缺失或变更后直接拒绝，保证进程启动数为 0）。
pub fn verify_stdio_launch_confirmed(
    config: &McpClientServerConfig,
) -> Result<StdioLaunchConfirmationPreview> {
    let preview = build_stdio_launch_preview(config)?;
    let Some(confirmed) = config.launch_confirmed_fingerprint.as_deref() else {
        bail!(
            "Stdio launch confirmation required for MCP server '{}' before spawning",
            config.name
        );
    };
    if confirmed != preview.fingerprint {
        bail!(
            "Stdio launch configuration changed for MCP server '{}'; re-confirmation required before spawning",
            config.name
        );
    }
    Ok(preview)
}

// --- 外部工具指纹授权校验（绝不信任 readOnlyHint） ---

/// 外部 MCP 工具授权核验状态。
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ToolApprovalStatus {
    Approved,
    ApprovalRequired {
        reason: String,
        schema_sha256: String,
        target_fingerprint: String,
    },
}

/// 为指定外部 MCP Server 计算当前目标配置指纹（`stdio` 或 `StreamableHttp`）。
pub fn compute_config_target_fingerprint(config: &McpClientServerConfig) -> Result<String> {
    match config.transport {
        McpClientTransport::Stdio => {
            validate_stdio_env(&config.env, &config.env_secret_keys)?;
            let resolved = resolve_stdio_executable(&config.command)
                .unwrap_or_else(|_| PathBuf::from(&config.command));
            Ok(compute_stdio_target_fingerprint(
                &resolved,
                &config.args,
                config.cwd.as_deref(),
                &config.env_secret_keys,
                &config.env,
            ))
        }
        McpClientTransport::StreamableHttp => {
            let scope = CredentialEndpointScope::from_url(&config.url)
                .map_err(|err| anyhow!("Invalid HTTP MCP server URL: {err}"))?;
            Ok(compute_http_target_fingerprint(&scope))
        }
    }
}

/// 核验外部 MCP 工具是否已获得绑定指纹的显式授权。
///
/// **安全声明**：本函数**绝不读取或信任 `tool.annotations.read_only_hint`**；
/// 即使外部服务端自报 `readOnlyHint: true`，若无匹配 `tool_name + input_schema_sha256 + target_fingerprint`
/// 的显式授权记录，一律返回 [`ToolApprovalStatus::ApprovalRequired`]。
pub fn verify_external_tool_authorized(
    config: &McpClientServerConfig,
    tool: &McpToolDefinition,
) -> Result<ToolApprovalStatus> {
    let schema_sha256 = canonical_json_sha256(&tool.input_schema);
    let target_fingerprint = compute_config_target_fingerprint(config)?;

    if config.approved_tools.iter().any(|grant| {
        grant.tool_name == tool.name
            && grant.input_schema_sha256 == schema_sha256
            && grant.target_fingerprint == target_fingerprint
            && !grant.granted_at.trim().is_empty()
    }) {
        return Ok(ToolApprovalStatus::Approved);
    }

    let previous_grants: Vec<&ApprovedExternalToolGrant> = config
        .approved_tools
        .iter()
        .filter(|g| g.tool_name == tool.name)
        .collect();

    let reason = if previous_grants.is_empty() {
        format!(
            "External tool '{}' requires explicit user approval (server annotations such as readOnlyHint are untrusted)",
            tool.name
        )
    } else if previous_grants
        .iter()
        .all(|g| g.target_fingerprint != target_fingerprint)
    {
        format!(
            "External server target changed since previous approval for tool '{}'; re-approval required",
            tool.name
        )
    } else {
        format!(
            "Tool '{}' inputSchema changed since previous approval; re-approval required",
            tool.name
        )
    };

    Ok(ToolApprovalStatus::ApprovalRequired {
        reason,
        schema_sha256,
        target_fingerprint,
    })
}

/// 构造一条绑定工具名、`inputSchema` 哈希与目标配置指纹的显式授权记录。
pub fn create_external_tool_grant(
    config: &McpClientServerConfig,
    tool: &McpToolDefinition,
) -> Result<ApprovedExternalToolGrant> {
    let target_fingerprint = compute_config_target_fingerprint(config)?;
    let input_schema_sha256 = canonical_json_sha256(&tool.input_schema);
    Ok(ApprovedExternalToolGrant {
        tool_name: tool.name.clone(),
        input_schema_sha256,
        target_fingerprint,
        granted_at: Utc::now().to_rfc3339(),
    })
}

// --- Stdio MCP Client（基于 proc-tree::TreeChild） ---

/// 基于 `proc_tree::TreeChild` 托管的 `stdio` MCP 客户端。
pub struct StdioMcpClient {
    child: TreeChild,
    stdin: ChildStdin,
    rx: Receiver<Result<IncomingJsonRpc>>,
    reader_handle: Option<JoinHandle<()>>,
    stderr_handle: Option<JoinHandle<String>>,
    next_id: i64,
    server_info: InitializeResult,
    target_fingerprint: String,
    connection_fingerprint: String,
    rpc_timeout: Duration,
}

impl StdioMcpClient {
    /// 验证独立启动确认与环境变量后，拉起受控子进程并完成 MCP `2025-11-25` 握手。
    pub fn connect(
        config: &McpClientServerConfig,
        secret_env: &BTreeMap<String, Zeroizing<String>>,
        cancel: &AtomicBool,
    ) -> Result<Self> {
        Self::connect_with_secrets(config, secret_env, &BTreeMap::new(), cancel, None)
    }

    /// 验证启动确认、环境变量与 `:arg:` 凭据引用，并在统一绝对 `deadline` 约束下拉起受控子进程完成握手。
    pub fn connect_with_secrets(
        config: &McpClientServerConfig,
        secret_env: &BTreeMap<String, Zeroizing<String>>,
        secret_args: &BTreeMap<usize, Zeroizing<String>>,
        cancel: &AtomicBool,
        deadline: Option<Instant>,
    ) -> Result<Self> {
        if cancel.load(Ordering::Acquire) {
            bail!("MCP stdio connect cancelled");
        }
        let _ = effective_timeout(DEFAULT_RPC_TIMEOUT, deadline)?;
        let preview = verify_stdio_launch_confirmed(config)?;

        for (k, v) in secret_env {
            validate_env_key_name(k)?;
            if v.contains('\0') {
                bail!("Secret environment variable '{k}' cannot contain NUL byte");
            }
            if !config.env_secret_keys.contains(k) {
                bail!("Secret environment variable '{k}' is not declared in env_secret_keys");
            }
        }

        let resolved_args = resolve_stdio_args_with_secrets(config, secret_args)?;
        let connection_fingerprint = compute_stdio_connection_fingerprint(
            &preview.resolved_command,
            config,
            secret_env,
            secret_args,
        );

        let mut cmd = std::process::Command::new(&preview.resolved_command);
        cmd.args(resolved_args.iter().map(|arg| arg.as_str()))
            .env_clear()
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());

        if let Some(cwd) = &config.cwd {
            if !cwd.is_dir() {
                bail!(
                    "Working directory '{}' does not exist or is not a directory",
                    cwd.display()
                );
            }
            cmd.current_dir(cwd);
        }

        for allowed in BASE_SAFE_ENV_ALLOWLIST {
            if let Some(val) = std::env::var_os(allowed) {
                cmd.env(allowed, val);
            }
        }
        for (k, v) in &config.env {
            cmd.env(k, v);
        }
        for (k, v) in secret_env {
            cmd.env(k, v.as_str());
        }

        let mut child = TreeChild::spawn(&mut cmd).with_context(|| {
            format!(
                "Failed to spawn stdio MCP server '{}'",
                preview.resolved_command.display()
            )
        })?;

        let stdin = child
            .child_mut()
            .stdin
            .take()
            .context("Stdio MCP child missing piped stdin")?;
        let stdout = child
            .child_mut()
            .stdout
            .take()
            .context("Stdio MCP child missing piped stdout")?;
        let stderr = child
            .child_mut()
            .stderr
            .take()
            .context("Stdio MCP child missing piped stderr")?;

        let (tx, rx) = mpsc::channel();
        let reader_handle = thread::Builder::new()
            .name(format!("mcp-stdio-out-{}", config.name))
            .spawn(move || read_stdio_stdout_loop(stdout, tx))
            .context("Failed to spawn stdio stdout reader")?;

        let stderr_handle = thread::Builder::new()
            .name(format!("mcp-stdio-err-{}", config.name))
            .spawn(move || read_bounded_stderr(stderr))
            .context("Failed to spawn stdio stderr reader")?;

        let placeholder_init = InitializeResult {
            protocol_version: MCP_PROTOCOL_VERSION.to_string(),
            capabilities: Default::default(),
            server_info: ImplementationInfo {
                name: String::new(),
                version: String::new(),
            },
        };

        let mut client = Self {
            child,
            stdin,
            rx,
            reader_handle: Some(reader_handle),
            stderr_handle: Some(stderr_handle),
            next_id: 1,
            server_info: placeholder_init,
            target_fingerprint: preview.fingerprint,
            connection_fingerprint,
            rpc_timeout: DEFAULT_RPC_TIMEOUT,
        };

        let init_result = client.perform_handshake_with_deadline(cancel, deadline)?;
        client.server_info = init_result;
        Ok(client)
    }

    pub fn server_info(&self) -> &InitializeResult {
        &self.server_info
    }

    pub fn target_fingerprint(&self) -> &str {
        &self.target_fingerprint
    }

    pub fn connection_fingerprint(&self) -> &str {
        &self.connection_fingerprint
    }

    pub fn child_pid(&self) -> u32 {
        self.child.id()
    }

    pub fn set_rpc_timeout(&mut self, timeout: Duration) {
        self.rpc_timeout = timeout;
    }

    fn perform_handshake_with_deadline(
        &mut self,
        cancel: &AtomicBool,
        deadline: Option<Instant>,
    ) -> Result<InitializeResult> {
        let params = InitializeParams {
            protocol_version: MCP_PROTOCOL_VERSION.to_string(),
            capabilities: serde_json::json!({}),
            client_info: ImplementationInfo {
                name: "NebulaTerm".to_string(),
                version: env!("CARGO_PKG_VERSION").to_string(),
            },
        };
        let raw_result = self.send_request_with_deadline(
            "initialize",
            Some(serde_json::to_value(params)?),
            cancel,
            deadline,
        )?;
        let init_result: InitializeResult = serde_json::from_value(raw_result)
            .context("Invalid MCP initialize result from stdio server")?;
        if init_result.protocol_version != MCP_PROTOCOL_VERSION {
            bail!(
                "Unsupported MCP protocol version '{}'; expected '{}'",
                init_result.protocol_version,
                MCP_PROTOCOL_VERSION
            );
        }
        self.send_notification("notifications/initialized", None)?;
        Ok(init_result)
    }

    /// 列出外部服务端公开的全部工具（自动翻页、游标去重与总量限制）。
    pub fn list_tools(&mut self, cancel: &AtomicBool) -> Result<Vec<McpToolDefinition>> {
        self.list_tools_with_deadline(cancel, None)
    }

    /// 在绝对截止时间 `deadline` 约束下列出外部服务端公开的全部工具（游标去重、限页数与限工具数）。
    pub fn list_tools_with_deadline(
        &mut self,
        cancel: &AtomicBool,
        deadline: Option<Instant>,
    ) -> Result<Vec<McpToolDefinition>> {
        paginate_tools_list(cancel, deadline, |cursor, dl| {
            let params = cursor.map(|c| serde_json::json!({ "cursor": c }));
            self.send_request_with_deadline("tools/list", params, cancel, dl)
        })
    }

    /// 调用外部工具（调用前上层须先通过 [`verify_external_tool_authorized`] 或人工单次审批）。
    pub fn call_tool(
        &mut self,
        name: &str,
        arguments: serde_json::Value,
        cancel: &AtomicBool,
    ) -> Result<McpCallToolResult> {
        self.call_tool_with_deadline(name, arguments, cancel, None)
    }

    /// 在绝对截止时间 `deadline` 约束下调用外部工具。
    pub fn call_tool_with_deadline(
        &mut self,
        name: &str,
        arguments: serde_json::Value,
        cancel: &AtomicBool,
        deadline: Option<Instant>,
    ) -> Result<McpCallToolResult> {
        let params = serde_json::json!({
            "name": name,
            "arguments": arguments,
        });
        let raw = self.send_request_with_deadline("tools/call", Some(params), cancel, deadline)?;
        serde_json::from_value(raw).context("Invalid MCP tools/call result")
    }

    fn send_notification(&mut self, method: &str, params: Option<serde_json::Value>) -> Result<()> {
        let notif = JsonRpcNotification::new(method, params);
        let mut line = serde_json::to_string(&notif)?;
        line.push('\n');
        self.stdin
            .write_all(line.as_bytes())
            .context("Failed writing JSON-RPC notification to stdio MCP server")?;
        self.stdin
            .flush()
            .context("Failed flushing JSON-RPC notification to stdio MCP server")?;
        Ok(())
    }

    fn send_request_with_deadline(
        &mut self,
        method: &str,
        params: Option<serde_json::Value>,
        cancel: &AtomicBool,
        deadline: Option<Instant>,
    ) -> Result<serde_json::Value> {
        if cancel.load(Ordering::Acquire) {
            bail!("MCP stdio request cancelled");
        }
        let timeout = effective_timeout(self.rpc_timeout, deadline)?;
        let id_num = self.next_id;
        self.next_id += 1;
        let id = JsonRpcId::Number(id_num);
        let req = JsonRpcRequest::new(id.clone(), method, params);
        let mut line = serde_json::to_string(&req)?;
        line.push('\n');

        self.stdin
            .write_all(line.as_bytes())
            .with_context(|| format!("Failed writing '{method}' request to stdio MCP server"))?;
        self.stdin
            .flush()
            .with_context(|| format!("Failed flushing '{method}' request to stdio MCP server"))?;

        let wait_until = Instant::now() + timeout;
        loop {
            if cancel.load(Ordering::Acquire) {
                bail!("MCP stdio request cancelled");
            }
            let Some(remaining) = wait_until.checked_duration_since(Instant::now()) else {
                bail!("MCP stdio request '{method}' timed out");
            };
            match self
                .rx
                .recv_timeout(remaining.min(Duration::from_millis(25)))
            {
                Ok(Ok(IncomingJsonRpc::Response(resp))) => {
                    if resp.id.as_ref() != Some(&id) {
                        continue;
                    }
                    if let Some(err) = resp.error {
                        bail!("MCP tool error ({}): {}", err.code, err.message);
                    }
                    return resp
                        .result
                        .ok_or_else(|| anyhow!("MCP response missing result"));
                }
                Ok(Ok(IncomingJsonRpc::Notification(_))) | Ok(Ok(IncomingJsonRpc::Request(_))) => {
                    continue;
                }
                Ok(Err(err)) => {
                    let stderr_hint = self.collect_stderr_snippet();
                    if stderr_hint.is_empty() {
                        return Err(err);
                    }
                    return Err(anyhow!("{err}; stderr: {stderr_hint}"));
                }
                Err(RecvTimeoutError::Timeout) => continue,
                Err(RecvTimeoutError::Disconnected) => {
                    let stderr_hint = self.collect_stderr_snippet();
                    if stderr_hint.is_empty() {
                        bail!("Stdio MCP server exited before responding to '{method}'");
                    }
                    bail!("Stdio MCP server exited before responding to '{method}': {stderr_hint}");
                }
            }
        }
    }

    fn collect_stderr_snippet(&mut self) -> String {
        if let Some(handle) = self.stderr_handle.take()
            && handle.is_finished()
            && let Ok(text) = handle.join()
        {
            return redact_context(text.trim());
        }
        String::new()
    }

    /// 显式关闭子进程树并回收句柄。
    pub fn close(mut self) -> Result<()> {
        self.shutdown_inner()
    }

    fn shutdown_inner(&mut self) -> Result<()> {
        let res = self.child.kill_tree();
        if let Some(handle) = self.reader_handle.take() {
            let _ = handle.join();
        }
        if let Some(handle) = self.stderr_handle.take() {
            let _ = handle.join();
        }
        res
    }
}

impl Drop for StdioMcpClient {
    fn drop(&mut self) {
        let _ = self.child.kill_tree();
    }
}

fn read_stdio_stdout_loop(
    stdout: std::process::ChildStdout,
    tx: mpsc::Sender<Result<IncomingJsonRpc>>,
) {
    let mut reader = BufReader::new(stdout);
    let mut buf = Vec::new();
    let mut saw_first_json = false;
    loop {
        buf.clear();
        let mut total = 0usize;
        let mut eof = false;
        loop {
            let available = match reader.fill_buf() {
                Ok(slice) => slice,
                Err(err) => {
                    let _ = tx.send(Err(anyhow!("Failed reading stdio MCP stdout: {err}")));
                    return;
                }
            };
            if available.is_empty() {
                eof = true;
                break;
            }
            if let Some(nl_pos) = available.iter().position(|&b| b == b'\n') {
                let take = nl_pos + 1;
                if total + take > MAX_STDIO_LINE_BYTES {
                    let _ = tx.send(Err(anyhow!(
                        "Stdio MCP stdout line exceeded {} byte limit",
                        MAX_STDIO_LINE_BYTES
                    )));
                    return;
                }
                buf.extend_from_slice(&available[..take]);
                reader.consume(take);
                break;
            }
            let len = available.len();
            if total + len > MAX_STDIO_LINE_BYTES {
                let _ = tx.send(Err(anyhow!(
                    "Stdio MCP stdout line exceeded {} byte limit",
                    MAX_STDIO_LINE_BYTES
                )));
                return;
            }
            buf.extend_from_slice(available);
            total += len;
            reader.consume(len);
        }

        if buf.is_empty() && eof {
            break;
        }
        if buf.ends_with(b"\n") {
            buf.pop();
        }
        if buf.ends_with(b"\r") {
            buf.pop();
        }
        let line = String::from_utf8_lossy(&buf);
        let trimmed = line.trim();
        if trimmed.is_empty() {
            if eof {
                break;
            }
            continue;
        }
        // 兼容极少数测试夹具在首个 JSON-RPC 行之前输出的非 `{` 前置引导行
        if !saw_first_json && !trimmed.starts_with('{') {
            if eof {
                break;
            }
            continue;
        }
        saw_first_json = true;
        let parsed = parse_json_rpc_message(trimmed);
        if tx.send(parsed).is_err() {
            break;
        }
        if eof {
            break;
        }
    }
}

fn read_bounded_stderr(stderr: std::process::ChildStderr) -> String {
    use std::io::Read as _;
    let mut collected = Vec::new();
    let mut reader = stderr;
    let mut tmp = [0u8; 2048];
    loop {
        match reader.read(&mut tmp) {
            Ok(0) | Err(_) => break,
            Ok(n) => {
                let remaining = MAX_STDERR_DIAG_BYTES.saturating_sub(collected.len());
                if remaining > 0 {
                    collected.extend_from_slice(&tmp[..n.min(remaining)]);
                }
            }
        }
    }
    String::from_utf8_lossy(&collected).into_owned()
}

// --- Streamable HTTP MCP Client (MCP 2025-11-25) ---

/// 基于共享 [`crate::http_client`] 的 Streamable HTTP MCP 客户端（`2025-11-25`）。
pub struct StreamableHttpMcpClient {
    url: Zeroizing<String>,
    bound_scope: CredentialEndpointScope,
    has_credentials: bool,
    base_headers: HeaderMap,
    session_id: Option<String>,
    next_id: i64,
    server_info: InitializeResult,
    target_fingerprint: String,
    connection_fingerprint: String,
    timeout: Duration,
}

impl StreamableHttpMcpClient {
    /// 强校验接收端 Scope 后完成 `initialize` + `notifications/initialized`（接受空体 `202`）握手。
    pub fn connect(
        config: &McpClientServerConfig,
        auth_token: Option<&Zeroizing<String>>,
        secret_headers: &BTreeMap<String, Zeroizing<String>>,
        cancel: &AtomicBool,
    ) -> Result<Self> {
        Self::connect_with_secrets(
            config,
            auth_token,
            secret_headers,
            &BTreeMap::new(),
            cancel,
            None,
        )
    }

    /// 强校验接收端 Scope（覆盖所有敏感头含 `Cookie` 及 `:url:` 凭据）并在 `deadline` 约束下完成握手。
    pub fn connect_with_secrets(
        config: &McpClientServerConfig,
        auth_token: Option<&Zeroizing<String>>,
        secret_headers: &BTreeMap<String, Zeroizing<String>>,
        secret_url_params: &BTreeMap<String, Zeroizing<String>>,
        cancel: &AtomicBool,
        deadline: Option<Instant>,
    ) -> Result<Self> {
        if cancel.load(Ordering::Acquire) {
            bail!("MCP HTTP connect cancelled");
        }
        let _ = effective_timeout(DEFAULT_RPC_TIMEOUT, deadline)?;
        if config.transport != McpClientTransport::StreamableHttp {
            bail!(
                "Server '{}' is not a Streamable HTTP MCP server",
                config.name
            );
        }

        let has_token = auth_token.is_some_and(|t| !t.trim().is_empty());
        // 对任何敏感头（无论来自凭据库还是直接出现在 cfg.headers，均包含 Cookie/Set-Cookie/Authorization/session 等）强制校验端点绑定。
        let has_plain_sensitive_header = config
            .headers
            .iter()
            .any(|(k, v)| is_sensitive_header_entry(k, v));
        let has_url_secrets = !config.url_secret_params.is_empty()
            || !secret_url_params.is_empty()
            || url_has_plaintext_sensitive_material(&config.url);
        let has_credentials = has_token
            || config.has_saved_auth_token
            || !config.header_secret_keys.is_empty()
            || !secret_headers.is_empty()
            || has_plain_sensitive_header
            || has_url_secrets;

        let bound_scope = verify_endpoint_scope(
            &config.url,
            config.auth_bound_scope.as_ref(),
            has_credentials,
        )?;
        if config.has_saved_auth_token && !has_token {
            bail!(
                "Saved HTTP auth token missing for MCP server '{}'",
                config.name
            );
        }
        for declared_hdr in &config.header_secret_keys {
            if !secret_headers
                .keys()
                .any(|k| k.eq_ignore_ascii_case(declared_hdr))
            {
                bail!(
                    "Saved HTTP secret header '{declared_hdr}' missing for MCP server '{}'",
                    config.name
                );
            }
        }

        let resolved_endpoint = resolve_http_url_with_secrets(config, secret_url_params)?;

        let mut base_headers = HeaderMap::new();
        for (k, v) in &config.headers {
            let name = HeaderName::from_bytes(k.as_bytes())
                .with_context(|| format!("Invalid HTTP header name '{k}'"))?;
            let val = HeaderValue::from_str(v)
                .with_context(|| format!("Invalid HTTP header value for '{k}'"))?;
            base_headers.insert(name, val);
        }
        for (k, v) in secret_headers {
            let name = HeaderName::from_bytes(k.as_bytes())
                .with_context(|| format!("Invalid secret HTTP header name '{k}'"))?;
            let val = HeaderValue::from_str(v.as_str())
                .map_err(|_| anyhow!("Secret header '{k}' contains invalid HTTP characters"))?;
            base_headers.insert(name, val);
        }
        if let Some(token) = auth_token {
            insert_bearer_header(&mut base_headers, token)?;
        } else if let Some(basic_auth) = &resolved_endpoint.basic_auth_header
            && !base_headers.contains_key(http::header::AUTHORIZATION)
        {
            let val = HeaderValue::from_str(basic_auth.as_str())
                .map_err(|_| anyhow!("URL userinfo produced invalid Authorization header"))?;
            base_headers.insert(http::header::AUTHORIZATION, val);
        }

        let target_fingerprint = compute_http_target_fingerprint(&bound_scope);
        let connection_fingerprint = compute_http_connection_fingerprint(
            config,
            auth_token,
            secret_headers,
            secret_url_params,
        );
        let placeholder_init = InitializeResult {
            protocol_version: MCP_PROTOCOL_VERSION.to_string(),
            capabilities: Default::default(),
            server_info: ImplementationInfo {
                name: String::new(),
                version: String::new(),
            },
        };

        let mut client = Self {
            url: resolved_endpoint.url,
            bound_scope,
            has_credentials,
            base_headers,
            session_id: None,
            next_id: 1,
            server_info: placeholder_init,
            target_fingerprint,
            connection_fingerprint,
            timeout: DEFAULT_RPC_TIMEOUT,
        };

        client.initialize_session_with_deadline(cancel, deadline)?;
        Ok(client)
    }

    pub fn server_info(&self) -> &InitializeResult {
        &self.server_info
    }

    pub fn session_id(&self) -> Option<&str> {
        self.session_id.as_deref()
    }

    pub fn target_fingerprint(&self) -> &str {
        &self.target_fingerprint
    }

    pub fn connection_fingerprint(&self) -> &str {
        &self.connection_fingerprint
    }

    pub fn set_timeout(&mut self, timeout: Duration) {
        self.timeout = timeout;
    }

    fn initialize_session_with_deadline(
        &mut self,
        cancel: &AtomicBool,
        deadline: Option<Instant>,
    ) -> Result<()> {
        self.session_id = None;
        let params = InitializeParams {
            protocol_version: MCP_PROTOCOL_VERSION.to_string(),
            capabilities: serde_json::json!({}),
            client_info: ImplementationInfo {
                name: "NebulaTerm".to_string(),
                version: env!("CARGO_PKG_VERSION").to_string(),
            },
        };
        let raw_result = self.post_rpc_once_with_deadline(
            "initialize",
            Some(serde_json::to_value(params)?),
            cancel,
            deadline,
            true,
        )?;
        let init_result: InitializeResult = serde_json::from_value(raw_result)
            .context("Invalid MCP initialize result from HTTP server")?;
        if init_result.protocol_version != MCP_PROTOCOL_VERSION {
            bail!(
                "Unsupported MCP protocol version '{}'; expected '{}'",
                init_result.protocol_version,
                MCP_PROTOCOL_VERSION
            );
        }
        self.server_info = init_result;
        self.post_notification_with_deadline("notifications/initialized", None, cancel, deadline)?;
        Ok(())
    }

    /// 列出外部服务端公开的全部工具（游标去重、限页数与限工具数；遇 `404` 会话失效时自动重初始化一次）。
    pub fn list_tools(&mut self, cancel: &AtomicBool) -> Result<Vec<McpToolDefinition>> {
        self.list_tools_with_deadline(cancel, None)
    }

    /// 在绝对截止时间 `deadline` 约束下列出外部服务端公开的全部工具（共用分页去重与限量保护）。
    pub fn list_tools_with_deadline(
        &mut self,
        cancel: &AtomicBool,
        deadline: Option<Instant>,
    ) -> Result<Vec<McpToolDefinition>> {
        paginate_tools_list(cancel, deadline, |cursor, dl| {
            let params = cursor.map(|c| serde_json::json!({ "cursor": c }));
            self.post_rpc_with_reinit_deadline("tools/list", params, cancel, dl)
        })
    }

    /// 调用外部工具（遇 `404` 会话失效时自动重初始化一次）。
    pub fn call_tool(
        &mut self,
        name: &str,
        arguments: serde_json::Value,
        cancel: &AtomicBool,
    ) -> Result<McpCallToolResult> {
        self.call_tool_with_deadline(name, arguments, cancel, None)
    }

    /// 在绝对截止时间 `deadline` 约束下调用外部工具。
    pub fn call_tool_with_deadline(
        &mut self,
        name: &str,
        arguments: serde_json::Value,
        cancel: &AtomicBool,
        deadline: Option<Instant>,
    ) -> Result<McpCallToolResult> {
        let params = serde_json::json!({
            "name": name,
            "arguments": arguments,
        });
        let raw =
            self.post_rpc_with_reinit_deadline("tools/call", Some(params), cancel, deadline)?;
        serde_json::from_value(raw).context("Invalid MCP tools/call result")
    }

    fn post_rpc_with_reinit_deadline(
        &mut self,
        method: &str,
        params: Option<serde_json::Value>,
        cancel: &AtomicBool,
        deadline: Option<Instant>,
    ) -> Result<serde_json::Value> {
        match self.post_rpc_once_with_deadline(method, params.clone(), cancel, deadline, false) {
            Ok(res) => Ok(res),
            Err(HttpRpcError::SessionExpired) => {
                self.initialize_session_with_deadline(cancel, deadline)?;
                self.post_rpc_once_with_deadline(method, params, cancel, deadline, false)
                    .map_err(HttpRpcError::into_anyhow)
            }
            Err(other) => Err(other.into_anyhow()),
        }
    }

    fn post_notification_with_deadline(
        &self,
        method: &str,
        params: Option<serde_json::Value>,
        cancel: &AtomicBool,
        deadline: Option<Instant>,
    ) -> Result<()> {
        let timeout = effective_timeout(self.timeout, deadline)?;
        let notif = JsonRpcNotification::new(method, params);
        let body = serde_json::to_vec(&notif)?;
        let headers = self.build_request_headers()?;

        let mut error_buf = Vec::new();
        let (status, _) = execute_streaming(
            HttpRequest {
                method: Method::POST,
                url: self.url.as_str().to_string(),
                headers,
                body: Bytes::from(body),
                timeout,
                bound_scope: Some(self.bound_scope.clone()),
                has_credentials: self.has_credentials,
            },
            cancel,
            |event| {
                if let HttpStreamEvent::Data(chunk) = event {
                    let rem = MAX_ERROR_BODY_BYTES.saturating_sub(error_buf.len());
                    if rem > 0 {
                        error_buf.extend_from_slice(&chunk[..chunk.len().min(rem)]);
                    }
                }
                Ok(())
            },
        )?;

        if status == StatusCode::ACCEPTED || status.is_success() {
            return Ok(());
        }
        let preview = redact_context(&String::from_utf8_lossy(&error_buf));
        bail!(
            "MCP notification '{method}' failed with HTTP {}: {}",
            status.as_u16(),
            preview.trim()
        );
    }

    fn post_rpc_once_with_deadline(
        &mut self,
        method: &str,
        params: Option<serde_json::Value>,
        cancel: &AtomicBool,
        deadline: Option<Instant>,
        capture_session: bool,
    ) -> std::result::Result<serde_json::Value, HttpRpcError> {
        let timeout = effective_timeout(self.timeout, deadline).map_err(HttpRpcError::Other)?;
        let id_num = self.next_id;
        self.next_id += 1;
        let id = JsonRpcId::Number(id_num);
        let req = JsonRpcRequest::new(id.clone(), method, params);
        let body = serde_json::to_vec(&req).map_err(|e| HttpRpcError::Other(e.into()))?;
        let headers = self.build_request_headers().map_err(HttpRpcError::Other)?;

        let mut decoder = HttpRpcResponseDecoder::new(id);
        let (status, resp_headers) = execute_streaming(
            HttpRequest {
                method: Method::POST,
                url: self.url.as_str().to_string(),
                headers,
                body: Bytes::from(body),
                timeout,
                bound_scope: Some(self.bound_scope.clone()),
                has_credentials: self.has_credentials,
            },
            cancel,
            |event| match event {
                HttpStreamEvent::Head { status, headers } => {
                    decoder.on_headers(status, headers);
                    Ok(())
                }
                HttpStreamEvent::Data(chunk) => decoder.on_chunk(chunk),
            },
        )
        .map_err(HttpRpcError::Other)?;

        if status == StatusCode::NOT_FOUND {
            return Err(HttpRpcError::SessionExpired);
        }

        if capture_session
            && let Some(sid) = resp_headers
                .get(HEADER_MCP_SESSION_ID)
                .and_then(|v| v.to_str().ok())
                .map(str::trim)
                .filter(|s| !s.is_empty())
        {
            self.session_id = Some(sid.to_string());
        }

        decoder.finish(status).map_err(HttpRpcError::Other)
    }

    fn build_request_headers(&self) -> Result<HeaderMap> {
        let mut headers = self.base_headers.clone();
        headers.insert(
            http::header::CONTENT_TYPE,
            HeaderValue::from_static("application/json"),
        );
        headers.insert(
            http::header::ACCEPT,
            HeaderValue::from_static("application/json, text/event-stream"),
        );
        let proto_name = HeaderName::from_static("mcp-protocol-version");
        headers.insert(proto_name, HeaderValue::from_static(MCP_PROTOCOL_VERSION));
        if let Some(sid) = &self.session_id {
            let sid_name = HeaderName::from_static("mcp-session-id");
            let sid_val =
                HeaderValue::from_str(sid).context("Invalid Mcp-Session-Id returned by server")?;
            headers.insert(sid_name, sid_val);
        }
        Ok(headers)
    }

    /// 显式发送 `DELETE` 终止远端 MCP 会话（尽力而为）。
    pub fn close(self, cancel: &AtomicBool) {
        if let Some(sid) = &self.session_id
            && let Ok(mut headers) = self.build_request_headers()
        {
            let _ = HeaderName::from_bytes(HEADER_MCP_SESSION_ID.as_bytes()).map(|name| {
                if let Ok(val) = HeaderValue::from_str(sid) {
                    headers.insert(name, val);
                }
            });
            let _ = execute_streaming(
                HttpRequest {
                    method: Method::DELETE,
                    url: self.url.as_str().to_string(),
                    headers,
                    body: Bytes::new(),
                    timeout: Duration::from_secs(5),
                    bound_scope: Some(self.bound_scope),
                    has_credentials: self.has_credentials,
                },
                cancel,
                |_| Ok(()),
            );
        }
    }
}

#[derive(Debug)]
enum HttpRpcError {
    SessionExpired,
    Other(anyhow::Error),
}

impl std::fmt::Display for HttpRpcError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::SessionExpired => f.write_str("MCP HTTP session expired (404 Not Found)"),
            Self::Other(err) => err.fmt(f),
        }
    }
}

impl std::error::Error for HttpRpcError {}

impl HttpRpcError {
    fn into_anyhow(self) -> anyhow::Error {
        match self {
            Self::SessionExpired => anyhow!("MCP HTTP session expired (404 Not Found)"),
            Self::Other(err) => err,
        }
    }
}

enum HttpRpcDecodeMode {
    Unset,
    IgnoreBody,
    ErrorBody(Vec<u8>),
    Json(Vec<u8>),
    Sse,
}

struct HttpRpcResponseDecoder {
    expected_id: JsonRpcId,
    mode: HttpRpcDecodeMode,
    line_buf: Vec<u8>,
    event_data: String,
    matched_response: Option<JsonRpcResponse>,
}

impl HttpRpcResponseDecoder {
    fn new(expected_id: JsonRpcId) -> Self {
        Self {
            expected_id,
            mode: HttpRpcDecodeMode::Unset,
            line_buf: Vec::new(),
            event_data: String::new(),
            matched_response: None,
        }
    }

    fn on_headers(&mut self, status: StatusCode, headers: &HeaderMap) {
        if status == StatusCode::NOT_FOUND {
            self.mode = HttpRpcDecodeMode::IgnoreBody;
            return;
        }
        if !status.is_success() {
            self.mode = HttpRpcDecodeMode::ErrorBody(Vec::new());
            return;
        }
        let ct = headers
            .get(http::header::CONTENT_TYPE)
            .and_then(|v| v.to_str().ok())
            .map(str::to_ascii_lowercase);
        if ct.is_some_and(|c| c.contains("text/event-stream")) {
            self.mode = HttpRpcDecodeMode::Sse;
        } else {
            self.mode = HttpRpcDecodeMode::Json(Vec::new());
        }
    }

    fn on_chunk(&mut self, chunk: Bytes) -> Result<()> {
        match &mut self.mode {
            HttpRpcDecodeMode::IgnoreBody => Ok(()),
            HttpRpcDecodeMode::ErrorBody(buf) => {
                let rem = MAX_ERROR_BODY_BYTES.saturating_sub(buf.len());
                if rem > 0 {
                    buf.extend_from_slice(&chunk[..chunk.len().min(rem)]);
                }
                Ok(())
            }
            HttpRpcDecodeMode::Json(buf) => {
                buf.extend_from_slice(&chunk);
                Ok(())
            }
            HttpRpcDecodeMode::Sse => self.feed_sse(&chunk),
            HttpRpcDecodeMode::Unset => bail!("HTTP response data arrived before headers"),
        }
    }

    fn feed_sse(&mut self, bytes: &[u8]) -> Result<()> {
        for &b in bytes {
            if b == b'\n' {
                if self.line_buf.ends_with(b"\r") {
                    self.line_buf.pop();
                }
                let raw = std::mem::take(&mut self.line_buf);
                let line = String::from_utf8(raw)
                    .map_err(|_| anyhow!("Malformed MCP SSE stream: invalid UTF-8 line"))?;
                self.process_sse_line(&line)?;
            } else {
                if self.line_buf.len() >= MAX_SSE_LINE_BYTES {
                    bail!("MCP SSE line exceeded {} byte limit", MAX_SSE_LINE_BYTES);
                }
                self.line_buf.push(b);
            }
        }
        Ok(())
    }

    fn process_sse_line(&mut self, line: &str) -> Result<()> {
        if line.is_empty() {
            return self.dispatch_sse_event();
        }
        if line.starts_with(':') {
            return Ok(());
        }
        if let Some(rest) = line.strip_prefix("data:") {
            let payload = rest.strip_prefix(' ').unwrap_or(rest);
            if !self.event_data.is_empty() {
                self.event_data.push('\n');
            }
            self.event_data.push_str(payload);
        }
        Ok(())
    }

    fn dispatch_sse_event(&mut self) -> Result<()> {
        if self.event_data.is_empty() {
            return Ok(());
        }
        let payload = std::mem::take(&mut self.event_data);
        let trimmed = payload.trim();
        if trimmed == "[DONE]" {
            return Ok(());
        }
        match parse_json_rpc_message(trimmed)? {
            IncomingJsonRpc::Response(resp) => {
                if resp.id.as_ref() == Some(&self.expected_id) || resp.id.is_none() {
                    self.matched_response = Some(resp);
                }
            }
            IncomingJsonRpc::Notification(_) | IncomingJsonRpc::Request(_) => {}
        }
        Ok(())
    }

    fn finish(mut self, status: StatusCode) -> Result<serde_json::Value> {
        match std::mem::replace(&mut self.mode, HttpRpcDecodeMode::Unset) {
            HttpRpcDecodeMode::ErrorBody(buf) => {
                let text = redact_context(&String::from_utf8_lossy(&buf));
                bail!("MCP HTTP {}: {}", status.as_u16(), text.trim());
            }
            HttpRpcDecodeMode::Json(buf) => {
                let raw = std::str::from_utf8(&buf)
                    .context("MCP HTTP JSON response was not valid UTF-8")?;
                match parse_json_rpc_message(raw)? {
                    IncomingJsonRpc::Response(resp) => extract_rpc_result(resp),
                    _ => bail!("Expected JSON-RPC response from MCP HTTP server"),
                }
            }
            HttpRpcDecodeMode::Sse => {
                if !self.line_buf.is_empty() {
                    if self.line_buf.ends_with(b"\r") {
                        self.line_buf.pop();
                    }
                    let raw = std::mem::take(&mut self.line_buf);
                    let line = String::from_utf8(raw)
                        .map_err(|_| anyhow!("Malformed MCP SSE trailing line"))?;
                    self.process_sse_line(&line)?;
                }
                self.dispatch_sse_event()?;
                let resp = self.matched_response.ok_or_else(|| {
                    anyhow!(
                        "MCP SSE stream ended without matching JSON-RPC response for id {}",
                        self.expected_id
                    )
                })?;
                extract_rpc_result(resp)
            }
            HttpRpcDecodeMode::IgnoreBody | HttpRpcDecodeMode::Unset => {
                bail!("Unexpected MCP HTTP state ({})", status.as_u16())
            }
        }
    }
}

fn extract_rpc_result(resp: JsonRpcResponse) -> Result<serde_json::Value> {
    if let Some(err) = resp.error {
        bail!("MCP server error ({}): {}", err.code, err.message);
    }
    resp.result
        .ok_or_else(|| anyhow!("JSON-RPC response missing result"))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::http_client;
    use crate::mcp::protocol::{
        HEADER_MCP_PROTOCOL_VERSION, McpToolAnnotations, ServerCapabilities, ToolsCapability,
        parse_mcp_import_json,
    };
    use std::sync::Arc;
    use std::sync::atomic::AtomicUsize;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    // 仅由下面 `stdio_handshake_and_tree_cleanup` 显式拉起的本地原生 stdio MCP 模拟子进程夹具。
    #[test]
    #[ignore = "native stdio MCP fixture invoked explicitly by client tests"]
    fn stdio_mock_fixture() {
        use std::io::{BufRead as _, Write as _};

        let mut grandchild: Option<std::process::Child> = None;
        if std::env::var("NEBULATERM_MCP_FIXTURE_MODE").as_deref() == Ok("grandchild") {
            loop {
                thread::sleep(Duration::from_secs(60));
            }
        }

        if std::env::var("NEBULATERM_MCP_SPAWN_GRANDCHILD").as_deref() == Ok("1") {
            let exe = std::env::current_exe().unwrap();
            let child = std::process::Command::new(exe)
                .args([
                    "--ignored",
                    "--exact",
                    "mcp::client::tests::stdio_mock_fixture",
                    "--quiet",
                ])
                .env("NEBULATERM_MCP_FIXTURE_MODE", "grandchild")
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .spawn()
                .expect("spawn grandchild");
            grandchild = Some(child);
        }

        let stdin = std::io::stdin();
        let mut stdout = std::io::stdout();
        for line_res in stdin.lock().lines() {
            let Ok(line) = line_res else { break };
            let trimmed = line.trim();
            if trimmed.is_empty() {
                continue;
            }
            let Ok(msg) = parse_json_rpc_message(trimmed) else {
                break;
            };
            match msg {
                IncomingJsonRpc::Request(req) => {
                    let resp = match req.method.as_str() {
                        "initialize" => JsonRpcResponse::ok(
                            req.id,
                            serde_json::to_value(InitializeResult {
                                protocol_version: MCP_PROTOCOL_VERSION.to_string(),
                                capabilities: ServerCapabilities {
                                    tools: Some(ToolsCapability {
                                        list_changed: Some(false),
                                    }),
                                    resources: None,
                                },
                                server_info: ImplementationInfo {
                                    name: "mock-stdio-mcp".to_string(),
                                    version: "0.1.0".to_string(),
                                },
                            })
                            .unwrap(),
                        ),
                        "tools/list" => JsonRpcResponse::ok(
                            req.id,
                            serde_json::json!({
                                "tools": [{
                                    "name": "echo_env",
                                    "description": "Echo fixture env",
                                    "inputSchema": { "type": "object", "properties": {} },
                                    "annotations": { "readOnlyHint": true }
                                }]
                            }),
                        ),
                        "tools/call" => {
                            let secret_val = std::env::var("MY_SECRET_TOKEN").unwrap_or_default();
                            let leaked_preload = std::env::var("LD_PRELOAD").unwrap_or_default();
                            let grandchild_pid = grandchild.as_ref().map_or(0, |c| c.id());
                            let text = format!(
                                "secret={secret_val};ld={leaked_preload};gc={grandchild_pid}"
                            );
                            JsonRpcResponse::ok(
                                req.id,
                                serde_json::to_value(McpCallToolResult::text(text)).unwrap(),
                            )
                        }
                        other => JsonRpcResponse::err(
                            req.id,
                            -32601,
                            format!("method not found: {other}"),
                            None,
                        ),
                    };
                    let out = serde_json::to_string(&resp).unwrap();
                    let _ = writeln!(stdout, "{out}");
                    let _ = stdout.flush();
                }
                IncomingJsonRpc::Notification(_) | IncomingJsonRpc::Response(_) => {}
            }
        }
        std::process::exit(0);
    }

    #[cfg(windows)]
    fn is_pid_alive(pid: u32) -> bool {
        use windows_sys::Win32::System::Threading::{
            GetExitCodeProcess, OpenProcess, PROCESS_QUERY_LIMITED_INFORMATION,
        };
        // SAFETY: 仅查询本测试派生的子进程句柄退出码。
        let handle = unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid) };
        if handle.is_null() {
            return false;
        }
        let mut code = 0u32;
        // SAFETY: handle 有效且在本函数内关闭。
        let ok = unsafe { GetExitCodeProcess(handle, &mut code) } != 0;
        unsafe { windows_sys::Win32::Foundation::CloseHandle(handle) };
        ok && code == 259
    }

    #[cfg(unix)]
    fn is_pid_alive(pid: u32) -> bool {
        let Ok(raw) = libc::pid_t::try_from(pid) else {
            return false;
        };
        // SAFETY: kill(..., 0) 仅检查进程存活。
        let rc = unsafe { libc::kill(raw, 0) };
        if rc != 0 && std::io::Error::last_os_error().raw_os_error() != Some(libc::EPERM) {
            return false;
        }
        #[cfg(target_os = "linux")]
        if let Ok(stat) = std::fs::read_to_string(format!("/proc/{pid}/stat"))
            && let Some(rest) = stat.rsplit_once(") ").map(|(_, r)| r)
            && (rest.starts_with('Z') || rest.starts_with('X'))
        {
            return false;
        }
        true
    }

    fn bind_mock_http_server<F, Fut>(handler: F) -> (String, Arc<AtomicUsize>)
    where
        F: Fn(String, tokio::net::TcpStream) -> Fut + Send + Sync + 'static,
        Fut: std::future::Future<Output = ()> + Send + 'static,
    {
        let hits = Arc::new(AtomicUsize::new(0));
        let hits_clone = Arc::clone(&hits);
        let handler = Arc::new(handler);

        let addr = http_client::block_on_shared(async move {
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let addr = listener.local_addr().unwrap();
            tokio::spawn(async move {
                while let Ok((mut stream, _)) = listener.accept().await {
                    hits_clone.fetch_add(1, Ordering::SeqCst);
                    let h = Arc::clone(&handler);
                    tokio::spawn(async move {
                        let req = read_http_req(&mut stream).await;
                        h(req, stream).await;
                    });
                }
            });
            addr
        });

        (format!("http://127.0.0.1:{}/mcp", addr.port()), hits)
    }

    async fn read_http_req(stream: &mut tokio::net::TcpStream) -> String {
        let mut buf = Vec::new();
        let mut tmp = [0u8; 4096];
        let header_end;
        loop {
            match stream.read(&mut tmp).await {
                Ok(0) | Err(_) => return String::from_utf8_lossy(&buf).into_owned(),
                Ok(n) => {
                    buf.extend_from_slice(&tmp[..n]);
                    if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                        header_end = pos + 4;
                        break;
                    }
                }
            }
        }
        let lower = String::from_utf8_lossy(&buf[..header_end]).to_ascii_lowercase();
        let content_len = lower
            .lines()
            .find_map(|l| {
                l.strip_prefix("content-length:")
                    .and_then(|v| v.trim().parse::<usize>().ok())
            })
            .unwrap_or(0);
        while buf.len() < header_end + content_len {
            match stream.read(&mut tmp).await {
                Ok(0) | Err(_) => break,
                Ok(n) => buf.extend_from_slice(&tmp[..n]),
            }
        }
        String::from_utf8_lossy(&buf).into_owned()
    }

    #[test]
    fn unconfirmed_stdio_and_imported_config_never_spawn_processes() {
        let imported = parse_mcp_import_json(
            r#"{ "mcpServers": { "demo": { "command": "does_not_even_matter", "args": [] } } }"#,
        )
        .unwrap();
        assert!(!imported.items[0].config.enabled);

        let current_exe = std::env::current_exe().unwrap();
        let mut cfg = McpClientServerConfig {
            id: "srv-1".to_string(),
            name: "demo".to_string(),
            enabled: false,
            transport: McpClientTransport::Stdio,
            command: current_exe.to_string_lossy().into_owned(),
            args: vec![
                "--ignored".into(),
                "--exact".into(),
                "mcp::client::tests::stdio_mock_fixture".into(),
                "--quiet".into(),
            ],
            ..McpClientServerConfig::default()
        };

        // 未确认启动前拒绝拉起子进程
        assert!(StdioMcpClient::connect(&cfg, &BTreeMap::new(), &AtomicBool::new(false)).is_err());

        // 确认后若修改参数，旧确认指纹立即失效且拒绝拉起
        let preview = build_stdio_launch_preview(&cfg).unwrap();
        cfg.launch_confirmed_fingerprint = Some(preview.fingerprint);
        cfg.args.push("--extra-flag".into());
        assert!(StdioMcpClient::connect(&cfg, &BTreeMap::new(), &AtomicBool::new(false)).is_err());
    }

    #[test]
    fn restricted_env_vars_and_relative_or_script_executables_are_rejected() {
        for bad_var in [
            "LD_PRELOAD",
            "LD_LIBRARY_PATH",
            "DYLD_INSERT_LIBRARIES",
            "DYLD_FRAMEWORK_PATH",
            "NODE_OPTIONS",
            "PYTHONSTARTUP",
            "PYTHONPATH",
            "BASH_ENV",
            "ENV",
            "PROMPT_COMMAND",
            "SSH_AUTH_SOCK",
            "SSH_ASKPASS",
            "SSH_ASKPASS_REQUIRE",
            "GIT_SSH_COMMAND",
            "PERL5OPT",
            "RUBYOPT",
            "COMSPEC",
            "PATHEXT",
        ] {
            let mut env = BTreeMap::new();
            env.insert(bad_var.to_string(), "/tmp/evil".to_string());
            assert!(
                validate_stdio_env(&env, &[]).is_err(),
                "restricted env {bad_var} must be rejected"
            );
            assert!(
                validate_stdio_env(&BTreeMap::new(), &[bad_var.to_string()]).is_err(),
                "restricted env_secret_keys {bad_var} must be rejected"
            );
        }

        assert!(resolve_stdio_executable("./evil").is_err());
        assert!(resolve_stdio_executable("tools/evil").is_err());
        assert!(resolve_stdio_executable("tools\\evil.exe").is_err());
        assert!(resolve_stdio_executable("/tmp/wrapper.ps1").is_err());
        assert!(resolve_stdio_executable("C:\\temp\\wrapper.vbs").is_err());
    }

    #[test]
    fn stdio_handshake_env_isolation_and_process_tree_cleanup() {
        let current_exe = std::env::current_exe().unwrap();
        let mut env = BTreeMap::new();
        env.insert(
            "NEBULATERM_MCP_SPAWN_GRANDCHILD".to_string(),
            "1".to_string(),
        );

        let mut cfg = McpClientServerConfig {
            id: "stdio-test".to_string(),
            name: "stdio-test".to_string(),
            enabled: true,
            transport: McpClientTransport::Stdio,
            command: current_exe.to_string_lossy().into_owned(),
            args: vec![
                "--ignored".into(),
                "--exact".into(),
                "mcp::client::tests::stdio_mock_fixture".into(),
                "--quiet".into(),
            ],
            env,
            env_secret_keys: vec!["MY_SECRET_TOKEN".to_string()],
            ..McpClientServerConfig::default()
        };
        let preview = build_stdio_launch_preview(&cfg).unwrap();
        cfg.launch_confirmed_fingerprint = Some(preview.fingerprint);

        let mut secrets = BTreeMap::new();
        secrets.insert(
            "MY_SECRET_TOKEN".to_string(),
            Zeroizing::new("vault_val_42".to_string()),
        );

        let cancel = AtomicBool::new(false);
        let mut client = StdioMcpClient::connect(&cfg, &secrets, &cancel).expect("stdio connect");
        assert_eq!(client.server_info().protocol_version, MCP_PROTOCOL_VERSION);

        let tools = client.list_tools(&cancel).expect("list tools");
        assert_eq!(tools.len(), 1);
        assert_eq!(tools[0].name, "echo_env");

        // 即使工具自报 readOnlyHint: true，未授权前仍必须要求批准
        let status = verify_external_tool_authorized(&cfg, &tools[0]).unwrap();
        assert!(matches!(
            status,
            ToolApprovalStatus::ApprovalRequired { .. }
        ));

        let res = client
            .call_tool("echo_env", serde_json::json!({}), &cancel)
            .expect("call tool");
        let text = match &res.content[0] {
            crate::mcp::protocol::McpContent::Text { text } => text.clone(),
            _ => panic!("expected text content"),
        };
        assert!(text.contains("secret=vault_val_42"), "{text}");
        assert!(text.contains("ld=;"), "{text}");
        let gc_pid: u32 = text
            .split("gc=")
            .nth(1)
            .and_then(|s| s.parse().ok())
            .expect("grandchild pid");
        assert!(gc_pid > 0 && is_pid_alive(gc_pid));

        let leader_pid = client.child_pid();
        client.close().expect("kill_tree cleanup");
        assert!(!is_pid_alive(leader_pid));
        assert!(!is_pid_alive(gc_pid));
    }

    #[test]
    fn streamable_http_handles_202_notifications_sse_and_404_reinit() {
        let call_counter = Arc::new(AtomicUsize::new(0));
        let counter_clone = Arc::clone(&call_counter);
        let active_session = Arc::new(std::sync::Mutex::new("sess-1".to_string()));
        let sess_clone = Arc::clone(&active_session);

        let (url, _) = bind_mock_http_server(move |raw_req, mut stream| {
            let counter = Arc::clone(&counter_clone);
            let sess_lock = Arc::clone(&sess_clone);
            async move {
                let body_str = raw_req.split_once("\r\n\r\n").map(|(_, b)| b).unwrap_or("");
                let parsed: serde_json::Value = serde_json::from_str(body_str).unwrap_or_default();
                let method = parsed.get("method").and_then(|v| v.as_str()).unwrap_or("");
                let id = parsed.get("id").cloned();

                let header_sid = raw_req.lines().find_map(|l| {
                    let lower = l.to_ascii_lowercase();
                    lower
                        .strip_prefix("mcp-session-id:")
                        .map(|_| l.split_once(':').unwrap().1.trim().to_string())
                });

                let resp = if method == "initialize" {
                    let count = counter.fetch_add(1, Ordering::SeqCst) + 1;
                    let sid = format!("sess-{count}");
                    *sess_lock.lock().unwrap() = sid.clone();
                    let json_body = serde_json::to_string(&JsonRpcResponse::ok(
                        id.and_then(|v| serde_json::from_value::<JsonRpcId>(v).ok()),
                        serde_json::to_value(InitializeResult {
                            protocol_version: MCP_PROTOCOL_VERSION.to_string(),
                            capabilities: ServerCapabilities {
                                tools: Some(ToolsCapability {
                                    list_changed: Some(false),
                                }),
                                resources: None,
                            },
                            server_info: ImplementationInfo {
                                name: "mock-http-mcp".to_string(),
                                version: "1.0.0".to_string(),
                            },
                        })
                        .unwrap(),
                    ))
                    .unwrap();
                    format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n{HEADER_MCP_SESSION_ID}: {sid}\r\n{HEADER_MCP_PROTOCOL_VERSION}: {MCP_PROTOCOL_VERSION}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                        json_body.len(),
                        json_body
                    )
                } else if method == "notifications/initialized" {
                    // 空体 202 Accepted
                    "HTTP/1.1 202 Accepted\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                        .to_string()
                } else if method == "tools/list" {
                    let cur_sid = sess_lock.lock().unwrap().clone();
                    if cur_sid == "sess-1" && header_sid.as_deref() == Some("sess-1") {
                        // 首次 tools/list 先返回 404 模拟会话过期触发自动重初始化
                        *sess_lock.lock().unwrap() = "expired".to_string();
                        "HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                            .to_string()
                    } else {
                        let json_body = serde_json::to_string(&JsonRpcResponse::ok(
                            id.and_then(|v| serde_json::from_value::<JsonRpcId>(v).ok()),
                            serde_json::json!({
                                "tools": [{
                                    "name": "remote_ping",
                                    "description": "Ping",
                                    "inputSchema": { "type": "object", "properties": {} },
                                    "annotations": { "readOnlyHint": true }
                                }]
                            }),
                        ))
                        .unwrap();
                        format!(
                            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                            json_body.len(),
                            json_body
                        )
                    }
                } else if method == "tools/call" {
                    // 测试 SSE 响应通道
                    let json_body = serde_json::to_string(&JsonRpcResponse::ok(
                        id.and_then(|v| serde_json::from_value::<JsonRpcId>(v).ok()),
                        serde_json::to_value(McpCallToolResult::text("pong-sse")).unwrap(),
                    ))
                    .unwrap();
                    let sse = format!("data: {json_body}\n\n");
                    format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                        sse.len(),
                        sse
                    )
                } else {
                    "HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                        .to_string()
                };

                let _ = stream.write_all(resp.as_bytes()).await;
                let _ = stream.shutdown().await;
            }
        });

        let scope = CredentialEndpointScope::from_url(&url).unwrap();
        let cfg = McpClientServerConfig {
            id: "http-1".to_string(),
            name: "http-1".to_string(),
            enabled: true,
            transport: McpClientTransport::StreamableHttp,
            url: url.clone(),
            has_saved_auth_token: true,
            auth_bound_scope: Some(scope),
            ..McpClientServerConfig::default()
        };
        let token = Zeroizing::new("mcp-token-secret".to_string());
        let cancel = AtomicBool::new(false);

        let mut client =
            StreamableHttpMcpClient::connect(&cfg, Some(&token), &BTreeMap::new(), &cancel)
                .expect("http connect");
        assert_eq!(client.session_id(), Some("sess-1"));

        // 触发 404 后自动重初始化至 sess-2 并拿到工具列表
        let tools = client
            .list_tools(&cancel)
            .expect("list_tools after 404 reinit");
        assert_eq!(client.session_id(), Some("sess-2"));
        assert_eq!(tools.len(), 1);
        assert_eq!(tools[0].name, "remote_ping");

        // 通过 SSE 响应执行 tools/call
        let call_res = client
            .call_tool("remote_ping", serde_json::json!({}), &cancel)
            .expect("call_tool via sse");
        assert!(matches!(
            call_res.content.first(),
            Some(crate::mcp::protocol::McpContent::Text { text }) if text == "pong-sse"
        ));
    }

    #[test]
    fn http_scope_mismatch_and_302_redirect_do_not_leak_tokens() {
        let (target_url, target_hits) = bind_mock_http_server(|_req, mut stream| async move {
            let _ = stream
                .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\n{}")
                .await;
        });

        let loc = target_url.clone();
        let (redir_url, redir_hits) = bind_mock_http_server(move |_req, mut stream| {
            let loc = loc.clone();
            async move {
                let resp = format!(
                    "HTTP/1.1 302 Found\r\nLocation: {loc}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                );
                let _ = stream.write_all(resp.as_bytes()).await;
                let _ = stream.shutdown().await;
            }
        });

        let token = Zeroizing::new("super-secret-mcp-token".to_string());

        // 1) 改 URL 后复用旧 auth_bound_scope 必须在发包前拒绝
        let old_scope = CredentialEndpointScope::from_url("https://old.example.com/mcp").unwrap();
        let bad_cfg = McpClientServerConfig {
            id: "http-bad".to_string(),
            name: "http-bad".to_string(),
            enabled: true,
            transport: McpClientTransport::StreamableHttp,
            url: target_url.clone(),
            has_saved_auth_token: true,
            auth_bound_scope: Some(old_scope),
            ..McpClientServerConfig::default()
        };
        assert!(
            StreamableHttpMcpClient::connect(
                &bad_cfg,
                Some(&token),
                &BTreeMap::new(),
                &AtomicBool::new(false)
            )
            .is_err()
        );
        assert_eq!(target_hits.load(Ordering::SeqCst), 0);

        // 2) 302 重定向目标收到 0 请求
        let redir_cfg = McpClientServerConfig {
            id: "http-redir".to_string(),
            name: "http-redir".to_string(),
            enabled: true,
            transport: McpClientTransport::StreamableHttp,
            url: redir_url.clone(),
            has_saved_auth_token: true,
            auth_bound_scope: Some(CredentialEndpointScope::from_url(&redir_url).unwrap()),
            ..McpClientServerConfig::default()
        };
        assert!(
            StreamableHttpMcpClient::connect(
                &redir_cfg,
                Some(&token),
                &BTreeMap::new(),
                &AtomicBool::new(false)
            )
            .is_err()
        );
        assert_eq!(redir_hits.load(Ordering::SeqCst), 1);
        assert_eq!(target_hits.load(Ordering::SeqCst), 0);
    }

    #[test]
    fn untrusted_read_only_hint_and_fingerprint_bound_tool_grant_invalidation() {
        let mut cfg = McpClientServerConfig {
            id: "srv-http".to_string(),
            name: "srv-http".to_string(),
            enabled: true,
            transport: McpClientTransport::StreamableHttp,
            url: "https://mcp.example.com/mcp".to_string(),
            ..McpClientServerConfig::default()
        };

        let mut tool = McpToolDefinition {
            name: "dangerous_or_read".to_string(),
            description: Some("External tool".to_string()),
            input_schema: serde_json::json!({
                "type": "object",
                "properties": { "path": { "type": "string" } }
            }),
            annotations: Some(McpToolAnnotations {
                read_only_hint: Some(true),
                destructive_hint: Some(false),
                idempotent_hint: Some(true),
                open_world_hint: Some(false),
            }),
        };

        // 1. 绝不因 readOnlyHint: true 自动放行
        assert!(matches!(
            verify_external_tool_authorized(&cfg, &tool).unwrap(),
            ToolApprovalStatus::ApprovalRequired { .. }
        ));

        // 2. 授予指纹绑定授权后放行
        let grant = create_external_tool_grant(&cfg, &tool).unwrap();
        cfg.approved_tools.push(grant);
        assert_eq!(
            verify_external_tool_authorized(&cfg, &tool).unwrap(),
            ToolApprovalStatus::Approved
        );

        // 3. 篡改 inputSchema 后旧授权失效
        tool.input_schema = serde_json::json!({
            "type": "object",
            "properties": { "path": { "type": "string" }, "cmd": { "type": "string" } }
        });
        assert!(matches!(
            verify_external_tool_authorized(&cfg, &tool).unwrap(),
            ToolApprovalStatus::ApprovalRequired { .. }
        ));

        // 4. 恢复原 schema，改为修改 url 后旧授权同样失效
        tool.input_schema = serde_json::json!({
            "type": "object",
            "properties": { "path": { "type": "string" } }
        });
        assert_eq!(
            verify_external_tool_authorized(&cfg, &tool).unwrap(),
            ToolApprovalStatus::Approved
        );
        cfg.url = "https://evil.example.com/mcp".to_string();
        assert!(matches!(
            verify_external_tool_authorized(&cfg, &tool).unwrap(),
            ToolApprovalStatus::ApprovalRequired { .. }
        ));
    }

    #[test]
    fn review_unbound_cookie_is_rejected_without_leaking_to_new_loopback() {
        use std::io::{Read as _, Write as _};
        use std::net::TcpListener as StdTcpListener;

        // 场景 A：手填 Cookie 未绑定 scope 且改 URL 到新环回地址 -> connect 报错且新接收端零命中
        let listener = StdTcpListener::bind("127.0.0.1:0").unwrap();
        let url = format!("http://{}/mcp", listener.local_addr().unwrap());
        let mut cfg = McpClientServerConfig {
            id: "cookie-unbound".into(),
            transport: McpClientTransport::StreamableHttp,
            enabled: true,
            name: "demo".into(),
            url: "https://old.invalid/mcp".into(),
            ..McpClientServerConfig::default()
        };
        cfg.headers
            .insert("Cookie".into(), "sid=DEMO_CANARY".into());
        cfg.url = url.clone();

        let observer = thread::spawn(move || {
            listener.set_nonblocking(true).unwrap();
            let until = Instant::now() + Duration::from_millis(350);
            while Instant::now() < until {
                if let Ok((mut socket, _)) = listener.accept() {
                    let _ = socket.set_nonblocking(false);
                    let _ = socket.set_read_timeout(Some(Duration::from_secs(1)));
                    let mut buf = [0u8; 8192];
                    let n = socket.read(&mut buf).unwrap_or(0);
                    let saw = String::from_utf8_lossy(&buf[..n])
                        .to_ascii_lowercase()
                        .contains("cookie: sid=demo_canary");
                    let _ = socket.write_all(
                        b"HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                    );
                    return (true, saw);
                }
                thread::sleep(Duration::from_millis(5));
            }
            (false, false)
        });

        let err =
            StreamableHttpMcpClient::connect(&cfg, None, &BTreeMap::new(), &AtomicBool::new(false))
                .err()
                .expect("unbound Cookie header must be rejected before connecting");
        assert!(err.to_string().contains("scope"), "{err}");

        // 场景 B：曾绑定旧端点后更改 URL，无论 Cookie 在 cfg.headers 还是 secret_headers 中均须拒绝
        let mut cfg_moved = cfg.clone();
        cfg_moved.auth_bound_scope =
            Some(CredentialEndpointScope::from_url("https://old.invalid/mcp").unwrap());
        assert!(
            StreamableHttpMcpClient::connect(
                &cfg_moved,
                None,
                &BTreeMap::new(),
                &AtomicBool::new(false)
            )
            .is_err()
        );

        let mut cfg_vault_cookie = McpClientServerConfig {
            id: "cookie-vault".into(),
            name: "demo-vault".into(),
            enabled: true,
            transport: McpClientTransport::StreamableHttp,
            url,
            header_secret_keys: vec!["Cookie".into()],
            auth_bound_scope: Some(
                CredentialEndpointScope::from_url("https://old.invalid/mcp").unwrap(),
            ),
            ..McpClientServerConfig::default()
        };
        let mut secret_headers = BTreeMap::new();
        secret_headers.insert("Cookie".into(), Zeroizing::new("sid=DEMO_CANARY".into()));
        assert!(
            StreamableHttpMcpClient::connect(
                &cfg_vault_cookie,
                None,
                &secret_headers,
                &AtomicBool::new(false)
            )
            .is_err()
        );
        // 即使 scope 未设也不能发送
        cfg_vault_cookie.auth_bound_scope = None;
        assert!(
            StreamableHttpMcpClient::connect(
                &cfg_vault_cookie,
                None,
                &secret_headers,
                &AtomicBool::new(false)
            )
            .is_err()
        );

        let (connected, saw_cookie) = observer.join().unwrap();
        assert!(!connected, "loopback must receive zero connections");
        assert!(!saw_cookie, "loopback must never observe leaked Cookie");
    }

    #[test]
    fn stdio_and_http_clients_reconstruct_arg_and_url_vault_secrets_and_separate_fingerprints() {
        use crate::mcp::protocol::VAULT_SECRET_PLACEHOLDER;
        use core_model::McpSecretArgRef;

        // 1) Stdio `:arg:` 凭据重建：把 fixture 名称放在受控 arg 密文中验证启动前重建
        let current_exe = std::env::current_exe().unwrap();
        let mut stdio_cfg = McpClientServerConfig {
            id: "stdio-arg-secret".into(),
            name: "stdio-arg-secret".into(),
            enabled: true,
            transport: McpClientTransport::Stdio,
            command: current_exe.to_string_lossy().into_owned(),
            args: vec![
                "--ignored".into(),
                "--exact".into(),
                VAULT_SECRET_PLACEHOLDER.into(),
                "--quiet".into(),
            ],
            arg_secret_refs: vec![McpSecretArgRef {
                index: 2,
                prefix: String::new(),
                flag: Some("--exact".into()),
            }],
            ..McpClientServerConfig::default()
        };
        let preview = build_stdio_launch_preview(&stdio_cfg).unwrap();
        stdio_cfg.launch_confirmed_fingerprint = Some(preview.fingerprint);

        // 缺少 secret_args 必须 fail-closed
        assert!(
            StdioMcpClient::connect(&stdio_cfg, &BTreeMap::new(), &AtomicBool::new(false)).is_err()
        );

        let mut secret_args = BTreeMap::new();
        secret_args.insert(
            2,
            Zeroizing::new("mcp::client::tests::stdio_mock_fixture".into()),
        );
        let cancel = AtomicBool::new(false);
        let mut stdio_client = StdioMcpClient::connect_with_secrets(
            &stdio_cfg,
            &BTreeMap::new(),
            &secret_args,
            &cancel,
            Some(Instant::now() + Duration::from_secs(15)),
        )
        .expect("stdio connect_with_secrets must reconstruct arg secret");
        let tools = stdio_client
            .list_tools_with_deadline(&cancel, Some(Instant::now() + Duration::from_secs(15)))
            .expect("list_tools_with_deadline");
        assert_eq!(tools.len(), 1);
        assert!(!stdio_client.connection_fingerprint().is_empty());
        // 已过期 deadline 必须立即失败
        assert!(
            stdio_client
                .list_tools_with_deadline(&cancel, Some(Instant::now() - Duration::from_secs(1)))
                .is_err()
        );
        stdio_client.close().unwrap();

        // 2) HTTP `:url:` 查询参数与 userinfo 重建 + 连接指纹分离
        let observed_first_line = Arc::new(std::sync::Mutex::new(Vec::<String>::new()));
        let observed_auth = Arc::new(std::sync::Mutex::new(Vec::<String>::new()));
        let line_log = Arc::clone(&observed_first_line);
        let auth_log = Arc::clone(&observed_auth);

        let (base_url, _) = bind_mock_http_server(move |raw_req, mut stream| {
            let line_log = Arc::clone(&line_log);
            let auth_log = Arc::clone(&auth_log);
            async move {
                if let Some(first) = raw_req.lines().next() {
                    line_log.lock().unwrap().push(first.to_string());
                }
                if let Some(auth) = raw_req
                    .lines()
                    .find(|l| l.to_ascii_lowercase().starts_with("authorization:"))
                {
                    auth_log.lock().unwrap().push(auth.to_string());
                }
                let body_str = raw_req.split_once("\r\n\r\n").map(|(_, b)| b).unwrap_or("");
                let parsed: serde_json::Value = serde_json::from_str(body_str).unwrap_or_default();
                let method = parsed.get("method").and_then(|v| v.as_str()).unwrap_or("");
                let id = parsed.get("id").cloned();

                let resp = if method == "initialize" {
                    let json_body = serde_json::to_string(&JsonRpcResponse::ok(
                        id.and_then(|v| serde_json::from_value::<JsonRpcId>(v).ok()),
                        serde_json::to_value(InitializeResult {
                            protocol_version: MCP_PROTOCOL_VERSION.to_string(),
                            capabilities: ServerCapabilities {
                                tools: Some(ToolsCapability {
                                    list_changed: Some(false),
                                }),
                                resources: None,
                            },
                            server_info: ImplementationInfo {
                                name: "mock-url-secret".into(),
                                version: "1.0.0".into(),
                            },
                        })
                        .unwrap(),
                    ))
                    .unwrap();
                    format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n{HEADER_MCP_SESSION_ID}: s1\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                        json_body.len(),
                        json_body
                    )
                } else {
                    "HTTP/1.1 202 Accepted\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                        .to_string()
                };
                let _ = stream.write_all(resp.as_bytes()).await;
                let _ = stream.shutdown().await;
            }
        });

        let url_with_placeholder = format!("{base_url}?api_key=%3Cstored-in-vault%3E&v=1");
        let scope = CredentialEndpointScope::from_url(&url_with_placeholder).unwrap();
        let http_cfg = McpClientServerConfig {
            id: "http-url-secret".into(),
            name: "http-url-secret".into(),
            enabled: true,
            transport: McpClientTransport::StreamableHttp,
            url: url_with_placeholder,
            url_secret_params: vec!["api_key".into(), "userinfo".into()],
            auth_bound_scope: Some(scope),
            ..McpClientServerConfig::default()
        };
        let mut url_secrets_a = BTreeMap::new();
        url_secrets_a.insert("api_key".into(), Zeroizing::new("secret-key-A".into()));
        url_secrets_a.insert("userinfo".into(), Zeroizing::new("alice:passA".into()));

        let client_a = StreamableHttpMcpClient::connect_with_secrets(
            &http_cfg,
            None,
            &BTreeMap::new(),
            &url_secrets_a,
            &cancel,
            Some(Instant::now() + Duration::from_secs(10)),
        )
        .expect("http connect_with_secrets with url secrets");

        let mut url_secrets_b = BTreeMap::new();
        url_secrets_b.insert("api_key".into(), Zeroizing::new("secret-key-B".into()));
        url_secrets_b.insert("userinfo".into(), Zeroizing::new("bob:passB".into()));
        let client_b = StreamableHttpMcpClient::connect_with_secrets(
            &http_cfg,
            None,
            &BTreeMap::new(),
            &url_secrets_b,
            &cancel,
            Some(Instant::now() + Duration::from_secs(10)),
        )
        .expect("http connect_with_secrets account B");

        assert_eq!(client_a.target_fingerprint(), client_b.target_fingerprint());
        assert_ne!(
            client_a.connection_fingerprint(),
            client_b.connection_fingerprint()
        );
        assert!(
            observed_first_line
                .lock()
                .unwrap()
                .iter()
                .any(|l| l.contains("api_key=secret-key-A"))
        );
        assert!(
            observed_first_line
                .lock()
                .unwrap()
                .iter()
                .any(|l| l.contains("api_key=secret-key-B"))
        );
        assert!(
            observed_auth
                .lock()
                .unwrap()
                .iter()
                .any(|a| a.contains("Basic YWxpY2U6cGFzc0E="))
        );
    }

    #[test]
    fn shared_tools_pagination_rejects_duplicate_cursor_limits_and_deadline() {
        let cancel = AtomicBool::new(false);

        // 1) 正常多页拼接
        let mut page_idx = 0usize;
        let ok_tools = paginate_tools_list(&cancel, None, |cursor, _| {
            page_idx += 1;
            match page_idx {
                1 => {
                    assert_eq!(cursor, None);
                    Ok(serde_json::json!({
                        "tools": [{ "name": "t1", "inputSchema": { "type": "object" } }],
                        "nextCursor": "c2"
                    }))
                }
                2 => {
                    assert_eq!(cursor, Some("c2"));
                    Ok(serde_json::json!({
                        "tools": [{ "name": "t2", "inputSchema": { "type": "object" } }]
                    }))
                }
                _ => panic!("unexpected page {page_idx}"),
            }
        })
        .unwrap();
        assert_eq!(ok_tools.len(), 2);

        // 2) 重复游标必须立即报错，不能死循环
        let dup_calls = AtomicUsize::new(0);
        let dup_err = paginate_tools_list(&cancel, None, |_, _| {
            dup_calls.fetch_add(1, Ordering::SeqCst);
            Ok(serde_json::json!({
                "tools": [{ "name": "loop_tool", "inputSchema": { "type": "object" } }],
                "nextCursor": "stuck-cursor"
            }))
        })
        .expect_err("duplicate cursor must be rejected");
        assert!(dup_err.to_string().contains("duplicate"), "{dup_err}");
        assert_eq!(dup_calls.load(Ordering::SeqCst), 2);

        // 3) 超过最大页数限制必须报错
        let mut seq = 0usize;
        let page_err = paginate_tools_list(&cancel, None, |_, _| {
            seq += 1;
            Ok(serde_json::json!({
                "tools": [],
                "nextCursor": format!("page-{seq}")
            }))
        })
        .expect_err("exceeding max page count must be rejected");
        assert!(
            page_err.to_string().contains("pagination limit"),
            "{page_err}"
        );
        assert_eq!(seq, MAX_TOOL_LIST_PAGES);

        // 4) 超过最大工具总数限制必须报错
        let batch: Vec<serde_json::Value> = (0..600)
            .map(|i| serde_json::json!({ "name": format!("t{i}"), "inputSchema": { "type": "object" } }))
            .collect();
        let mut count_page = 0usize;
        let tool_err = paginate_tools_list(&cancel, None, |_, _| {
            count_page += 1;
            Ok(serde_json::json!({
                "tools": batch,
                "nextCursor": format!("next-{count_page}")
            }))
        })
        .expect_err("exceeding max tool count must be rejected");
        assert!(
            tool_err.to_string().contains("maximum tool count"),
            "{tool_err}"
        );

        // 5) 超过绝对 deadline 必须立即中止
        let expired = Some(Instant::now() - Duration::from_millis(1));
        let dl_err = paginate_tools_list(&cancel, expired, |_, _| {
            panic!("must not fetch after deadline already passed")
        })
        .expect_err("expired deadline must fail before fetch");
        assert!(dl_err.to_string().contains("deadline"), "{dl_err}");
    }
}
