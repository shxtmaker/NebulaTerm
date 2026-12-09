//! M5 设置页模块：LLM API、本地 MCP Server、内外策略隔离、外部 MCP Client 与命令辅助配置。

use crate::{
    AppShellController,
    icons::{AppIcon, icon},
    shell::Workspace,
    theme,
    widgets::*,
};
use core_model::{
    CommandAssistSettings, CredentialEndpointScope, LlmConfig, McpClientServerConfig,
    McpClientTransport, McpServerSettings, Preferences,
    i18n::{Lang, tr},
};
use gpui::{prelude::*, *};
use gpui_component::input::InputState;
use nebulaterm_ai::{
    llm::{LlmProbeResult, probe_connection},
    mcp::{
        client::{
            StdioLaunchConfirmationPreview, StdioMcpClient, StreamableHttpMcpClient,
            build_stdio_launch_preview, validate_stdio_env, verify_stdio_launch_confirmed,
        },
        protocol::{
            McpConfigJsonFormat, McpImportItem, export_mcp_configs_json, finalize_import_item,
            parse_mcp_import_json,
        },
    },
};
use std::collections::{BTreeMap, HashMap, VecDeque};
use std::path::PathBuf;
use std::sync::{
    Arc,
    atomic::{AtomicBool, Ordering},
    mpsc::{self, Receiver},
};
use workspace_store::Store;
use zeroize::Zeroizing;

/// 持久化于 `secret_entries` 的 LLM API Key 凭据键名（严格绑定 `CredentialEndpointScope`）。
pub(crate) const LLM_API_KEY_SECRET_KEY: &str = "llm:api_key";

#[derive(Debug, Clone, PartialEq)]
pub(crate) struct LlmSaveOutcome {
    pub updated_llm: LlmConfig,
    pub clear_command_assist_egress: bool,
    pub scope_mismatch_unbound: bool,
    pub plaintext_http_warning: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum StdioLaunchFollowUp {
    EnableServer,
    TestConnection,
}

struct PendingStdioLaunchConfirm {
    server_id: String,
    preview: StdioLaunchConfirmationPreview,
    follow_up: StdioLaunchFollowUp,
}

struct McpClientEditorState {
    editing_id: Option<String>,
    name: Entity<InputState>,
    transport: McpClientTransport,
    command: Entity<InputState>,
    args: Entity<InputState>,
    cwd: Entity<InputState>,
    env: Entity<InputState>,
    url: Entity<InputState>,
    headers: Entity<InputState>,
    auth_token: Entity<InputState>,
    error: String,
}

/// M5 设置页独立状态机（挂载于 `Workspace`，避免膨胀 `shell.rs`）。
pub(crate) struct SettingsMcpState {
    // 1. LLM API 输入框与探测状态
    llm_base_url: Entity<InputState>,
    llm_model: Entity<InputState>,
    llm_fast_model: Entity<InputState>,
    llm_api_key: Entity<InputState>,
    llm_timeout_secs: Entity<InputState>,
    llm_max_tool_rounds: Entity<InputState>,
    llm_max_tools_per_round: Entity<InputState>,
    llm_max_total_tool_calls: Entity<InputState>,
    llm_max_tool_result_bytes: Entity<InputState>,
    llm_max_turn_duration_secs: Entity<InputState>,
    llm_probe_running: bool,
    llm_probe_cancel: Option<Arc<AtomicBool>>,
    llm_probe_rx: Option<Receiver<anyhow::Result<LlmProbeResult>>>,
    llm_probe_status: Option<(bool, String)>,

    // 2. 本地 MCP Server 数值输入框
    mcp_server_port: Entity<InputState>,
    mcp_server_max_lines: Entity<InputState>,
    mcp_server_max_sftp_bytes: Entity<InputState>,

    // 3. 外部 MCP Client 编辑器、安全导入队列、Stdio 启动确认与连接测试状态
    client_editor: Option<McpClientEditorState>,
    import_panel_open: bool,
    import_json_input: Entity<InputState>,
    import_error: String,
    pending_import_items: VecDeque<McpImportItem>,
    pending_stdio_launch: Option<PendingStdioLaunchConfirm>,
    client_test_running: Option<String>,
    client_test_cancel: Option<Arc<AtomicBool>>,
    client_test_rx: Option<Receiver<(String, anyhow::Result<usize>)>>,
    client_test_status: HashMap<String, (bool, String)>,

    // 4. 命令预测与描述转换数值输入框
    cmd_debounce_ms: Entity<InputState>,
    cmd_context_lines: Entity<InputState>,
    cmd_max_history: Entity<InputState>,
}

fn masked_input(placeholder: &str, window: &mut Window, cx: &mut App) -> Entity<InputState> {
    let placeholder = placeholder.to_owned();
    cx.new(|cx| {
        InputState::new(window, cx)
            .masked(true)
            .placeholder(placeholder)
    })
}

fn multiline_input(
    value: &str,
    placeholder: &str,
    window: &mut Window,
    cx: &mut App,
) -> Entity<InputState> {
    let value = value.to_owned();
    let placeholder = placeholder.to_owned();
    cx.new(|cx| {
        InputState::new(window, cx)
            .multi_line(true)
            .placeholder(placeholder)
            .default_value(value)
    })
}

fn settings_card() -> Div {
    div()
        .flex()
        .flex_col()
        .gap_3p5()
        .p_5()
        .w_full()
        .min_w_0()
        .rounded_xl()
        .bg(theme::panel())
        .border_1()
        .border_color(theme::border())
}

fn settings_hint(text: impl Into<SharedString>) -> Div {
    div()
        .text_xs()
        .text_color(theme::muted())
        .child(text.into())
}

fn api_key_placeholder(has_saved: bool, lang: Lang) -> &'static str {
    if has_saved {
        tr(lang, "settings.llm_api_key_saved_placeholder")
    } else {
        tr(lang, "settings.llm_api_key_placeholder")
    }
}

/// 判断给定 URL 是否为非环回明文 `http://`（用于明文发送凭据高危警示）。
pub(crate) fn is_non_loopback_plaintext_http(url: &str) -> bool {
    let trimmed = url.trim();
    if trimmed.is_empty() {
        return false;
    }
    CredentialEndpointScope::from_url(trimmed)
        .is_ok_and(|scope| scope.scheme == "http" && !scope.is_loopback())
}

/// 校验并应用 LLM 配置变更：
/// - 若填写了新 API Key，则按 `CredentialEndpointScope` 绑定保存至加密凭据库；
/// - 若 `base_url` 对应的接收端范围变更且未同时提供新 Key，立即解绑旧 `api_key_bound_scope` 防止凭据跨端复用；
/// - 只要端点范围或主/快速模型发生变更，即清空 `command_assist.online_egress_confirmed_scope` 强制重新外发确认。
#[allow(clippy::too_many_arguments)]
pub(crate) fn apply_llm_settings_save(
    store: &Store,
    prev: &LlmConfig,
    base_url: &str,
    model: &str,
    fast_model: &str,
    entered_api_key: &str,
    timeout_raw: &str,
    max_rounds_raw: &str,
    max_per_round_raw: &str,
    max_total_raw: &str,
    max_result_bytes_raw: &str,
    max_turn_secs_raw: &str,
) -> anyhow::Result<LlmSaveOutcome> {
    let timeout_secs: u64 = timeout_raw
        .trim()
        .parse()
        .map_err(|_| anyhow::anyhow!("LLM timeout must be an integer between 5 and 300"))?;
    let max_tool_rounds: u8 = max_rounds_raw
        .trim()
        .parse()
        .map_err(|_| anyhow::anyhow!("Max tool rounds must be an integer between 1 and 20"))?;
    let max_tools_per_round: u8 = max_per_round_raw
        .trim()
        .parse()
        .map_err(|_| anyhow::anyhow!("Max tools per round must be an integer between 1 and 10"))?;
    let max_total_tool_calls: u8 = max_total_raw
        .trim()
        .parse()
        .map_err(|_| anyhow::anyhow!("Max total tool calls must be an integer between 1 and 50"))?;
    let max_tool_result_bytes: usize = max_result_bytes_raw
        .trim()
        .parse()
        .map_err(|_| anyhow::anyhow!("Max tool result bytes must be an integer"))?;
    let max_turn_duration_secs: u64 = max_turn_secs_raw
        .trim()
        .parse()
        .map_err(|_| anyhow::anyhow!("Max turn duration must be an integer"))?;

    let mut updated = prev.clone();
    updated.base_url = base_url.trim().to_owned();
    updated.model = model.trim().to_owned();
    updated.fast_model = fast_model.trim().to_owned();
    updated.timeout_secs = timeout_secs;
    updated.max_tool_rounds = max_tool_rounds;
    updated.max_tools_per_round = max_tools_per_round;
    updated.max_total_tool_calls = max_total_tool_calls;
    updated.max_tool_result_bytes = max_tool_result_bytes;
    updated.max_turn_duration_secs = max_turn_duration_secs;
    updated.validate().map_err(|err| anyhow::anyhow!("{err}"))?;

    let prev_scope = prev.endpoint_scope().ok().flatten();
    let new_scope = updated
        .endpoint_scope()
        .map_err(|err| anyhow::anyhow!("{err}"))?;
    let scope_changed = prev_scope != new_scope
        || (updated.has_saved_api_key && updated.api_key_bound_scope != new_scope);

    let trimmed_key = entered_api_key.trim();
    let mut scope_mismatch_unbound = false;
    if !trimmed_key.is_empty() {
        let scope = new_scope.clone().ok_or_else(|| {
            anyhow::anyhow!("Enter a valid LLM Base URL before saving an API key")
        })?;
        store.save_scoped_secret(LLM_API_KEY_SECRET_KEY, Some(&scope), trimmed_key)?;
        updated.has_saved_api_key = true;
        updated.api_key_bound_scope = Some(scope);
    } else if scope_changed {
        // 修改 Base URL 后立即解绑旧 Scope，确保旧凭据在未重新授权前严格拒用。
        if updated.has_saved_api_key {
            scope_mismatch_unbound = true;
        }
        updated.api_key_bound_scope = None;
    }

    let clear_command_assist_egress = prev_scope != new_scope
        || updated.model != prev.model
        || updated.fast_model != prev.fast_model;
    let plaintext_http_warning = is_non_loopback_plaintext_http(&updated.base_url);

    Ok(LlmSaveOutcome {
        updated_llm: updated,
        clear_command_assist_egress,
        scope_mismatch_unbound,
        plaintext_http_warning,
    })
}

/// 清除已保存的 LLM API Key 并同步清空绑定 Scope。
pub(crate) fn clear_saved_llm_api_key(store: &Store, llm: &mut LlmConfig) -> anyhow::Result<()> {
    store.delete_scoped_secret(LLM_API_KEY_SECRET_KEY)?;
    llm.has_saved_api_key = false;
    llm.api_key_bound_scope = None;
    Ok(())
}

/// 校验并构建更新后的本地 MCP Server 数值配置。
pub(crate) fn apply_mcp_server_numeric_save(
    prev: &McpServerSettings,
    port_raw: &str,
    max_lines_raw: &str,
    max_sftp_bytes_raw: &str,
) -> anyhow::Result<McpServerSettings> {
    let port: u16 = port_raw
        .trim()
        .parse()
        .map_err(|_| anyhow::anyhow!("MCP server port must be between 1 and 65535"))?;
    let max_terminal_lines: usize = max_lines_raw
        .trim()
        .parse()
        .map_err(|_| anyhow::anyhow!("Max terminal lines must be between 1 and 1000"))?;
    let max_sftp_bytes: usize = max_sftp_bytes_raw
        .trim()
        .parse()
        .map_err(|_| anyhow::anyhow!("Max SFTP bytes must be between 1 and 4194304"))?;
    let mut updated = prev.clone();
    updated.port = port;
    updated.max_terminal_lines = max_terminal_lines;
    updated.max_sftp_bytes = max_sftp_bytes;
    updated.validate().map_err(|err| anyhow::anyhow!("{err}"))?;
    Ok(updated)
}

/// 校验并构建更新后的命令辅助数值配置。
pub(crate) fn apply_command_assist_numeric_save(
    prev: &CommandAssistSettings,
    debounce_raw: &str,
    context_lines_raw: &str,
    max_history_raw: &str,
) -> anyhow::Result<CommandAssistSettings> {
    let llm_prediction_debounce_ms: u64 = debounce_raw
        .trim()
        .parse()
        .map_err(|_| anyhow::anyhow!("Debounce must be between 250 and 2000 ms"))?;
    let nl_terminal_context_lines: usize = context_lines_raw
        .trim()
        .parse()
        .map_err(|_| anyhow::anyhow!("Terminal context lines must be between 5 and 60"))?;
    let max_history_entries: usize = max_history_raw
        .trim()
        .parse()
        .map_err(|_| anyhow::anyhow!("Max history entries must be between 1 and 50000"))?;
    let mut updated = prev.clone();
    updated.llm_prediction_debounce_ms = llm_prediction_debounce_ms;
    updated.nl_terminal_context_lines = nl_terminal_context_lines;
    updated.max_history_entries = max_history_entries;
    updated.validate().map_err(|err| anyhow::anyhow!("{err}"))?;
    Ok(updated)
}

/// 生成供 Claude Desktop / Cursor 直接粘贴的本地 MCP Server 配置片段（`mcpServers` 格式）。
pub(crate) fn build_claude_mcp_server_snippet(port: u16, token: &str) -> String {
    serde_json::to_string_pretty(&serde_json::json!({
        "mcpServers": {
            "nebulaterm": {
                "url": format!("http://127.0.0.1:{port}/mcp"),
                "headers": {
                    "Authorization": format!("Bearer {token}")
                }
            }
        }
    }))
    .unwrap_or_default()
}

/// 生成供 VS Code 直接粘贴的本地 MCP Server 配置片段（`servers` 格式）。
pub(crate) fn build_vscode_mcp_server_snippet(port: u16, token: &str) -> String {
    serde_json::to_string_pretty(&serde_json::json!({
        "servers": {
            "nebulaterm": {
                "type": "http",
                "url": format!("http://127.0.0.1:{port}/mcp"),
                "headers": {
                    "Authorization": format!("Bearer {token}")
                }
            }
        }
    }))
    .unwrap_or_default()
}

fn parse_args_input(raw: &str) -> anyhow::Result<Vec<String>> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Ok(Vec::new());
    }
    if trimmed.starts_with('[') {
        let parsed: Vec<String> = serde_json::from_str(trimmed)
            .map_err(|err| anyhow::anyhow!("Invalid JSON args array: {err}"))?;
        return Ok(parsed);
    }
    if trimmed.contains(['\n', '\r']) {
        return Ok(trimmed
            .lines()
            .map(str::trim)
            .filter(|line| !line.is_empty())
            .map(str::to_owned)
            .collect());
    }
    Ok(trimmed.split_whitespace().map(str::to_owned).collect())
}

fn parse_env_lines(raw: &str) -> anyhow::Result<BTreeMap<String, String>> {
    let mut map = BTreeMap::new();
    for line in raw.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let Some((k, v)) = trimmed.split_once('=') else {
            anyhow::bail!("Invalid env entry '{trimmed}': expected KEY=VALUE per line");
        };
        let key = k.trim();
        if key.is_empty() {
            anyhow::bail!("Environment variable name cannot be empty");
        }
        map.insert(key.to_owned(), v.trim().to_owned());
    }
    Ok(map)
}

fn parse_header_lines(raw: &str) -> anyhow::Result<BTreeMap<String, String>> {
    let mut map = BTreeMap::new();
    for line in raw.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let Some((k, v)) = trimmed.split_once(':') else {
            anyhow::bail!("Invalid header entry '{trimmed}': expected Name: value per line");
        };
        let key = k.trim();
        if key.is_empty() {
            anyhow::bail!("HTTP header name cannot be empty");
        }
        map.insert(key.to_owned(), v.trim().to_owned());
    }
    Ok(map)
}

fn format_env_lines(env: &BTreeMap<String, String>) -> String {
    env.iter()
        .map(|(k, v)| format!("{k}={v}"))
        .collect::<Vec<_>>()
        .join("\n")
}

fn format_header_lines(headers: &BTreeMap<String, String>) -> String {
    headers
        .iter()
        .map(|(k, v)| format!("{k}: {v}"))
        .collect::<Vec<_>>()
        .join("\n")
}

impl SettingsMcpState {
    pub(crate) fn new(prefs: &Preferences, lang: Lang, window: &mut Window, cx: &mut App) -> Self {
        let llm = &prefs.llm;
        let mcp = &prefs.mcp_server;
        let cmd = &prefs.command_assist;
        Self {
            llm_base_url: input(
                &llm.base_url,
                tr(lang, "settings.llm_base_url_placeholder"),
                window,
                cx,
            ),
            llm_model: input(
                &llm.model,
                tr(lang, "settings.llm_model_placeholder"),
                window,
                cx,
            ),
            llm_fast_model: input(
                &llm.fast_model,
                tr(lang, "settings.llm_fast_model_placeholder"),
                window,
                cx,
            ),
            llm_api_key: masked_input(api_key_placeholder(llm.has_saved_api_key, lang), window, cx),
            llm_timeout_secs: input(&llm.timeout_secs.to_string(), "60", window, cx),
            llm_max_tool_rounds: input(&llm.max_tool_rounds.to_string(), "8", window, cx),
            llm_max_tools_per_round: input(&llm.max_tools_per_round.to_string(), "4", window, cx),
            llm_max_total_tool_calls: input(
                &llm.max_total_tool_calls.to_string(),
                "16",
                window,
                cx,
            ),
            llm_max_tool_result_bytes: input(
                &llm.max_tool_result_bytes.to_string(),
                "65536",
                window,
                cx,
            ),
            llm_max_turn_duration_secs: input(
                &llm.max_turn_duration_secs.to_string(),
                "180",
                window,
                cx,
            ),
            llm_probe_running: false,
            llm_probe_cancel: None,
            llm_probe_rx: None,
            llm_probe_status: None,

            mcp_server_port: input(&mcp.port.to_string(), "38420", window, cx),
            mcp_server_max_lines: input(&mcp.max_terminal_lines.to_string(), "200", window, cx),
            mcp_server_max_sftp_bytes: input(&mcp.max_sftp_bytes.to_string(), "524288", window, cx),

            client_editor: None,
            import_panel_open: false,
            import_json_input: multiline_input(
                "",
                r#"{"mcpServers": {...}} / {"servers": {...}}"#,
                window,
                cx,
            ),
            import_error: String::new(),
            pending_import_items: VecDeque::new(),
            pending_stdio_launch: None,
            client_test_running: None,
            client_test_cancel: None,
            client_test_rx: None,
            client_test_status: HashMap::new(),

            cmd_debounce_ms: input(
                &cmd.llm_prediction_debounce_ms.to_string(),
                "600",
                window,
                cx,
            ),
            cmd_context_lines: input(&cmd.nl_terminal_context_lines.to_string(), "20", window, cx),
            cmd_max_history: input(&cmd.max_history_entries.to_string(), "2000", window, cx),
        }
    }

    pub(crate) fn set_language(
        &mut self,
        prefs: &Preferences,
        lang: Lang,
        window: &mut Window,
        cx: &mut App,
    ) {
        let base_ph = tr(lang, "settings.llm_base_url_placeholder").to_owned();
        let model_ph = tr(lang, "settings.llm_model_placeholder").to_owned();
        let fast_ph = tr(lang, "settings.llm_fast_model_placeholder").to_owned();
        let key_ph = api_key_placeholder(prefs.llm.has_saved_api_key, lang).to_owned();
        self.llm_base_url
            .update(cx, |s, cx| s.set_placeholder(base_ph, window, cx));
        self.llm_model
            .update(cx, |s, cx| s.set_placeholder(model_ph, window, cx));
        self.llm_fast_model
            .update(cx, |s, cx| s.set_placeholder(fast_ph, window, cx));
        self.llm_api_key
            .update(cx, |s, cx| s.set_placeholder(key_ph, window, cx));
    }

    /// 同步偏好设置到输入框；始终取消进行中的连接探测并清理跨目录失效的弹窗草稿。
    pub(crate) fn sync_from_preferences(
        &mut self,
        prefs: &Preferences,
        _store: &Store,
        window: Option<&mut Window>,
        cx: &mut App,
    ) {
        self.cancel_all();
        self.client_editor = None;
        self.pending_import_items.clear();
        self.pending_stdio_launch = None;
        self.import_error.clear();
        self.llm_probe_status = None;
        self.client_test_status.clear();

        let Some(window) = window else {
            return;
        };
        let lang = Lang::from_code(&prefs.language);
        let llm = &prefs.llm;
        self.llm_base_url
            .update(cx, |s, cx| s.set_value(llm.base_url.clone(), window, cx));
        self.llm_model
            .update(cx, |s, cx| s.set_value(llm.model.clone(), window, cx));
        self.llm_fast_model
            .update(cx, |s, cx| s.set_value(llm.fast_model.clone(), window, cx));
        self.llm_api_key.update(cx, |s, cx| {
            s.set_value("", window, cx);
            s.set_placeholder(
                api_key_placeholder(llm.has_saved_api_key, lang).to_owned(),
                window,
                cx,
            );
        });
        self.llm_timeout_secs.update(cx, |s, cx| {
            s.set_value(llm.timeout_secs.to_string(), window, cx)
        });
        self.llm_max_tool_rounds.update(cx, |s, cx| {
            s.set_value(llm.max_tool_rounds.to_string(), window, cx)
        });
        self.llm_max_tools_per_round.update(cx, |s, cx| {
            s.set_value(llm.max_tools_per_round.to_string(), window, cx)
        });
        self.llm_max_total_tool_calls.update(cx, |s, cx| {
            s.set_value(llm.max_total_tool_calls.to_string(), window, cx)
        });
        self.llm_max_tool_result_bytes.update(cx, |s, cx| {
            s.set_value(llm.max_tool_result_bytes.to_string(), window, cx)
        });
        self.llm_max_turn_duration_secs.update(cx, |s, cx| {
            s.set_value(llm.max_turn_duration_secs.to_string(), window, cx)
        });

        let mcp = &prefs.mcp_server;
        self.mcp_server_port
            .update(cx, |s, cx| s.set_value(mcp.port.to_string(), window, cx));
        self.mcp_server_max_lines.update(cx, |s, cx| {
            s.set_value(mcp.max_terminal_lines.to_string(), window, cx)
        });
        self.mcp_server_max_sftp_bytes.update(cx, |s, cx| {
            s.set_value(mcp.max_sftp_bytes.to_string(), window, cx)
        });

        let cmd = &prefs.command_assist;
        self.cmd_debounce_ms.update(cx, |s, cx| {
            s.set_value(cmd.llm_prediction_debounce_ms.to_string(), window, cx)
        });
        self.cmd_context_lines.update(cx, |s, cx| {
            s.set_value(cmd.nl_terminal_context_lines.to_string(), window, cx)
        });
        self.cmd_max_history.update(cx, |s, cx| {
            s.set_value(cmd.max_history_entries.to_string(), window, cx)
        });
    }

    pub(crate) fn cancel_all(&mut self) {
        if let Some(flag) = self.llm_probe_cancel.take() {
            flag.store(true, Ordering::Release);
        }
        self.llm_probe_rx = None;
        self.llm_probe_running = false;
        if let Some(flag) = self.client_test_cancel.take() {
            flag.store(true, Ordering::Release);
        }
        self.client_test_rx = None;
        self.client_test_running = None;
    }
}

impl Drop for SettingsMcpState {
    fn drop(&mut self) {
        self.cancel_all();
    }
}

impl Workspace {
    /// 轮询 LLM 连接探测与外部 MCP Client 测试结果。
    pub(crate) fn poll_settings_mcp(&mut self, cx: &mut Context<Self>) {
        let lang = self.lang();
        let mut changed = false;

        if let Some(rx) = &self.settings_mcp.llm_probe_rx {
            match rx.try_recv() {
                Ok(Ok(res)) => {
                    self.settings_mcp.llm_probe_running = false;
                    self.settings_mcp.llm_probe_rx = None;
                    self.settings_mcp.llm_probe_cancel = None;
                    let summary = match res.model_count {
                        Some(n) => format!(
                            "{} ({} ms · {} models)",
                            tr(lang, "settings.llm_test_ok"),
                            res.latency_ms,
                            n
                        ),
                        None => format!(
                            "{} ({} ms · HTTP {})",
                            tr(lang, "settings.llm_test_ok"),
                            res.latency_ms,
                            res.status_code
                        ),
                    };
                    self.settings_mcp.llm_probe_status = Some((false, summary.clone()));
                    self.message(summary, false, cx);
                    changed = true;
                }
                Ok(Err(err)) => {
                    self.settings_mcp.llm_probe_running = false;
                    self.settings_mcp.llm_probe_rx = None;
                    self.settings_mcp.llm_probe_cancel = None;
                    let msg = format!("{}: {err:#}", tr(lang, "settings.llm_test_failed"));
                    self.settings_mcp.llm_probe_status = Some((true, msg.clone()));
                    self.message(msg, true, cx);
                    changed = true;
                }
                Err(mpsc::TryRecvError::Empty) => {}
                Err(mpsc::TryRecvError::Disconnected) => {
                    self.settings_mcp.llm_probe_running = false;
                    self.settings_mcp.llm_probe_rx = None;
                    self.settings_mcp.llm_probe_cancel = None;
                    changed = true;
                }
            }
        }

        if let Some(rx) = &self.settings_mcp.client_test_rx {
            match rx.try_recv() {
                Ok((server_id, Ok(tool_count))) => {
                    self.settings_mcp.client_test_running = None;
                    self.settings_mcp.client_test_rx = None;
                    self.settings_mcp.client_test_cancel = None;
                    let msg = match lang {
                        Lang::Zh => format!("连接成功：发现 {tool_count} 个工具"),
                        Lang::En => format!("Connected: discovered {tool_count} tool(s)"),
                    };
                    self.settings_mcp
                        .client_test_status
                        .insert(server_id, (false, msg.clone()));
                    self.message(msg, false, cx);
                    changed = true;
                }
                Ok((server_id, Err(err))) => {
                    self.settings_mcp.client_test_running = None;
                    self.settings_mcp.client_test_rx = None;
                    self.settings_mcp.client_test_cancel = None;
                    let msg = match lang {
                        Lang::Zh => format!("外部 MCP 连接测试失败：{err:#}"),
                        Lang::En => format!("External MCP connection test failed: {err:#}"),
                    };
                    self.settings_mcp
                        .client_test_status
                        .insert(server_id, (true, msg.clone()));
                    self.message(msg, true, cx);
                    changed = true;
                }
                Err(mpsc::TryRecvError::Empty) => {}
                Err(mpsc::TryRecvError::Disconnected) => {
                    self.settings_mcp.client_test_running = None;
                    self.settings_mcp.client_test_rx = None;
                    self.settings_mcp.client_test_cancel = None;
                    changed = true;
                }
            }
        }

        if changed {
            cx.notify();
        }
    }

    fn save_llm_settings(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let lang = self.lang();
        let base_url = self.settings_mcp.llm_base_url.read(cx).value().to_string();
        let model = self.settings_mcp.llm_model.read(cx).value().to_string();
        let fast_model = self
            .settings_mcp
            .llm_fast_model
            .read(cx)
            .value()
            .to_string();
        let api_key = self.settings_mcp.llm_api_key.read(cx).value().to_string();
        let timeout = self
            .settings_mcp
            .llm_timeout_secs
            .read(cx)
            .value()
            .to_string();
        let max_rounds = self
            .settings_mcp
            .llm_max_tool_rounds
            .read(cx)
            .value()
            .to_string();
        let max_per_round = self
            .settings_mcp
            .llm_max_tools_per_round
            .read(cx)
            .value()
            .to_string();
        let max_total = self
            .settings_mcp
            .llm_max_total_tool_calls
            .read(cx)
            .value()
            .to_string();
        let max_bytes = self
            .settings_mcp
            .llm_max_tool_result_bytes
            .read(cx)
            .value()
            .to_string();
        let max_turn = self
            .settings_mcp
            .llm_max_turn_duration_secs
            .read(cx)
            .value()
            .to_string();

        let outcome = match apply_llm_settings_save(
            &self.store,
            &self.data.preferences.llm,
            &base_url,
            &model,
            &fast_model,
            &api_key,
            &timeout,
            &max_rounds,
            &max_per_round,
            &max_total,
            &max_bytes,
            &max_turn,
        ) {
            Ok(o) => o,
            Err(err) => {
                self.message(format!("{err:#}"), true, cx);
                return;
            }
        };

        let previous = self.data.preferences.clone();
        self.data.preferences.llm = outcome.updated_llm;
        if outcome.clear_command_assist_egress {
            self.data
                .preferences
                .command_assist
                .online_egress_confirmed_scope = None;
        }
        if self.persist(cx) {
            let has_saved = self.data.preferences.llm.has_saved_api_key;
            self.settings_mcp.llm_api_key.update(cx, |s, cx| {
                s.set_value("", window, cx);
                s.set_placeholder(api_key_placeholder(has_saved, lang).to_owned(), window, cx);
            });
            if outcome.scope_mismatch_unbound {
                self.message(tr(lang, "settings.llm_scope_mismatch"), true, cx);
            } else if outcome.plaintext_http_warning {
                self.message(tr(lang, "settings.llm_plaintext_http_warning"), true, cx);
            } else {
                self.message(tr(lang, "settings.saved_notice"), false, cx);
            }
            cx.notify();
        } else {
            self.data.preferences = previous;
        }
    }

    fn clear_llm_api_key_action(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let lang = self.lang();
        let previous = self.data.preferences.clone();
        if let Err(err) = clear_saved_llm_api_key(&self.store, &mut self.data.preferences.llm) {
            self.message(format!("{err:#}"), true, cx);
            return;
        }
        if self.persist(cx) {
            self.settings_mcp.llm_api_key.update(cx, |s, cx| {
                s.set_value("", window, cx);
                s.set_placeholder(
                    tr(lang, "settings.llm_api_key_placeholder").to_owned(),
                    window,
                    cx,
                );
            });
            self.message(tr(lang, "settings.saved_notice"), false, cx);
            cx.notify();
        } else {
            self.data.preferences = previous;
        }
    }

    fn start_llm_connection_probe(&mut self, cx: &mut Context<Self>) {
        let lang = self.lang();
        if self.settings_mcp.llm_probe_running {
            return;
        }
        let base_url = self
            .settings_mcp
            .llm_base_url
            .read(cx)
            .value()
            .trim()
            .to_owned();
        let model = self
            .settings_mcp
            .llm_model
            .read(cx)
            .value()
            .trim()
            .to_owned();
        let entered_key = self
            .settings_mcp
            .llm_api_key
            .read(cx)
            .value()
            .trim()
            .to_owned();

        let mut probe_cfg = self.data.preferences.llm.clone();
        probe_cfg.base_url = base_url;
        probe_cfg.model = model;
        let scope = match probe_cfg.endpoint_scope() {
            Ok(Some(s)) => s,
            Ok(None) => {
                self.message(
                    match lang {
                        Lang::Zh => "请先填写 LLM Base URL。",
                        Lang::En => "Enter an LLM Base URL first.",
                    },
                    true,
                    cx,
                );
                return;
            }
            Err(err) => {
                self.message(format!("{err}"), true, cx);
                return;
            }
        };

        let api_key: Option<Zeroizing<String>> = if !entered_key.is_empty() {
            probe_cfg.has_saved_api_key = true;
            probe_cfg.api_key_bound_scope = Some(scope.clone());
            Some(Zeroizing::new(entered_key))
        } else if probe_cfg.has_saved_api_key {
            if !probe_cfg.api_key_scope_matches() {
                self.message(tr(lang, "settings.llm_scope_mismatch"), true, cx);
                return;
            }
            match self
                .store
                .load_scoped_secret(LLM_API_KEY_SECRET_KEY, Some(&scope))
            {
                Ok(secret) => secret,
                Err(err) => {
                    self.message(
                        format!("{}: {err:#}", tr(lang, "settings.llm_scope_mismatch")),
                        true,
                        cx,
                    );
                    return;
                }
            }
        } else {
            None
        };

        let cancel = Arc::new(AtomicBool::new(false));
        let cancel_bg = Arc::clone(&cancel);
        let (tx, rx) = mpsc::channel();
        self.settings_mcp.llm_probe_running = true;
        self.settings_mcp.llm_probe_cancel = Some(cancel);
        self.settings_mcp.llm_probe_rx = Some(rx);
        self.settings_mcp.llm_probe_status =
            Some((false, tr(lang, "settings.llm_testing").to_owned()));
        std::thread::spawn(move || {
            let res = probe_connection(&probe_cfg, api_key.as_ref(), &cancel_bg);
            let _ = tx.send(res);
        });
        cx.notify();
    }

    fn save_mcp_server_numeric_settings(&mut self, cx: &mut Context<Self>) {
        let lang = self.lang();
        let port_raw = self
            .settings_mcp
            .mcp_server_port
            .read(cx)
            .value()
            .to_string();
        let max_lines_raw = self
            .settings_mcp
            .mcp_server_max_lines
            .read(cx)
            .value()
            .to_string();
        let max_bytes_raw = self
            .settings_mcp
            .mcp_server_max_sftp_bytes
            .read(cx)
            .value()
            .to_string();
        let updated = match apply_mcp_server_numeric_save(
            &self.data.preferences.mcp_server,
            &port_raw,
            &max_lines_raw,
            &max_bytes_raw,
        ) {
            Ok(v) => v,
            Err(err) => {
                self.message(format!("{err:#}"), true, cx);
                return;
            }
        };
        let previous = self.data.preferences.clone();
        self.data.preferences.mcp_server = updated;
        if self.persist(cx) {
            self.message(tr(lang, "settings.saved_notice"), false, cx);
            cx.notify();
        } else {
            self.data.preferences = previous;
        }
    }

    fn mutate_mcp_preferences<F>(&mut self, mutate: F, cx: &mut Context<Self>)
    where
        F: FnOnce(&mut Preferences),
    {
        let previous = self.data.preferences.clone();
        mutate(&mut self.data.preferences);
        if self.persist(cx) {
            cx.notify();
        } else {
            self.data.preferences = previous;
        }
    }

    fn resolve_mcp_bearer_token(&self, cx: &App) -> anyhow::Result<Zeroizing<String>> {
        if let Some(ctrl) = cx.try_global::<AppShellController>() {
            return ctrl.mcp_ensure_bearer_token(&self.store);
        }
        if let Some(existing) = self
            .store
            .load_scoped_secret(crate::mcp_bridge::MCP_SERVER_BEARER_SECRET_KEY, None)?
            && !existing.trim().is_empty()
        {
            return Ok(existing);
        }
        let generated = crate::mcp_bridge::generate_bearer_token_hex()?;
        self.store.save_scoped_secret(
            crate::mcp_bridge::MCP_SERVER_BEARER_SECRET_KEY,
            None,
            generated.as_str(),
        )?;
        Ok(generated)
    }

    fn copy_mcp_bearer_token(&mut self, cx: &mut Context<Self>) {
        let lang = self.lang();
        match self.resolve_mcp_bearer_token(cx) {
            Ok(token) => {
                cx.write_to_clipboard(ClipboardItem::new_string(token.as_str().to_owned()));
                self.message(tr(lang, "settings.mcp_server_config_copied"), false, cx);
            }
            Err(err) => self.message(format!("{err:#}"), true, cx),
        }
    }

    fn rotate_mcp_bearer_token_action(&mut self, cx: &mut Context<Self>) {
        let lang = self.lang();
        let res = if let Some(ctrl) = cx.try_global::<AppShellController>().cloned() {
            ctrl.rotate_mcp_bearer_token(&self.store)
        } else {
            crate::mcp_bridge::generate_bearer_token_hex().and_then(|tok| {
                self.store.save_scoped_secret(
                    crate::mcp_bridge::MCP_SERVER_BEARER_SECRET_KEY,
                    None,
                    tok.as_str(),
                )?;
                Ok(tok)
            })
        };
        match res {
            Ok(_new_tok) => {
                self.record(
                    None,
                    "mcp.rotate_token",
                    "Operator rotated local MCP Server bearer token",
                    "completed",
                );
                self.message(tr(lang, "settings.mcp_server_token_rotated"), false, cx);
                cx.notify();
            }
            Err(err) => self.message(format!("{err:#}"), true, cx),
        }
    }

    fn copy_mcp_client_snippet(&mut self, format: McpConfigJsonFormat, cx: &mut Context<Self>) {
        let lang = self.lang();
        let port = self.data.preferences.mcp_server.port;
        match self.resolve_mcp_bearer_token(cx) {
            Ok(token) => {
                let snippet = match format {
                    McpConfigJsonFormat::ClaudeMcpServers => {
                        build_claude_mcp_server_snippet(port, token.as_str())
                    }
                    McpConfigJsonFormat::VsCodeServers => {
                        build_vscode_mcp_server_snippet(port, token.as_str())
                    }
                };
                cx.write_to_clipboard(ClipboardItem::new_string(snippet));
                self.message(tr(lang, "settings.mcp_server_config_copied"), false, cx);
            }
            Err(err) => self.message(format!("{err:#}"), true, cx),
        }
    }

    fn open_mcp_client_editor(
        &mut self,
        existing: Option<&McpClientServerConfig>,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        let lang = self.lang();
        let cfg = existing.cloned().unwrap_or_default();
        let token_ph = if cfg.has_saved_auth_token {
            tr(lang, "settings.llm_api_key_saved_placeholder")
        } else {
            tr(lang, "settings.llm_api_key_placeholder")
        };
        self.settings_mcp.client_editor = Some(McpClientEditorState {
            editing_id: existing.map(|c| c.id.clone()),
            name: input(&cfg.name, "filesystem-mcp", window, cx),
            transport: cfg.transport,
            command: input(&cfg.command, "npx", window, cx),
            args: multiline_input(
                &cfg.args.join("\n"),
                "-y\n@modelcontextprotocol/server",
                window,
                cx,
            ),
            cwd: input(
                &cfg.cwd
                    .as_ref()
                    .map(|p| p.to_string_lossy().into_owned())
                    .unwrap_or_default(),
                "/path/to/workspace",
                window,
                cx,
            ),
            env: multiline_input(&format_env_lines(&cfg.env), "KEY=VALUE", window, cx),
            url: input(&cfg.url, "https://mcp.example.com/mcp", window, cx),
            headers: multiline_input(
                &format_header_lines(&cfg.headers),
                "X-Custom-Header: value",
                window,
                cx,
            ),
            auth_token: masked_input(token_ph, window, cx),
            error: String::new(),
        });
        cx.notify();
    }

    fn save_mcp_client_editor(&mut self, cx: &mut Context<Self>) {
        let lang = self.lang();
        let Some(ed) = &self.settings_mcp.client_editor else {
            return;
        };
        let editing_id = ed.editing_id.clone();
        let name = ed.name.read(cx).value().trim().to_owned();
        let transport = ed.transport;
        let command = ed.command.read(cx).value().trim().to_owned();
        let args_raw = ed.args.read(cx).value().to_string();
        let cwd_raw = ed.cwd.read(cx).value().trim().to_owned();
        let env_raw = ed.env.read(cx).value().to_string();
        let url = ed.url.read(cx).value().trim().to_owned();
        let headers_raw = ed.headers.read(cx).value().to_string();
        let auth_token = ed.auth_token.read(cx).value().trim().to_owned();

        if name.is_empty() {
            if let Some(ed) = &mut self.settings_mcp.client_editor {
                ed.error = match lang {
                    Lang::Zh => "请填写外部 MCP 服务名称。".into(),
                    Lang::En => "Server name is required.".into(),
                };
            }
            cx.notify();
            return;
        }

        let existing = editing_id
            .as_deref()
            .and_then(|id| {
                self.data
                    .preferences
                    .mcp_clients
                    .iter()
                    .find(|c| c.id == id)
            })
            .cloned();
        let mut cfg = existing.clone().unwrap_or_else(|| McpClientServerConfig {
            id: core_model::new_id(),
            enabled: false,
            ..McpClientServerConfig::default()
        });
        cfg.name = name;
        cfg.transport = transport;

        let mut token_to_save: Option<(String, CredentialEndpointScope, String)> = None;
        match transport {
            McpClientTransport::Stdio => {
                if command.is_empty() {
                    if let Some(ed) = &mut self.settings_mcp.client_editor {
                        ed.error = match lang {
                            Lang::Zh => "Stdio 服务必须填写可执行命令路径。".into(),
                            Lang::En => "Stdio server requires an executable command.".into(),
                        };
                    }
                    cx.notify();
                    return;
                }
                let args = match parse_args_input(&args_raw) {
                    Ok(a) => a,
                    Err(err) => {
                        if let Some(ed) = &mut self.settings_mcp.client_editor {
                            ed.error = format!("{err:#}");
                        }
                        cx.notify();
                        return;
                    }
                };
                let env = match parse_env_lines(&env_raw) {
                    Ok(e) => e,
                    Err(err) => {
                        if let Some(ed) = &mut self.settings_mcp.client_editor {
                            ed.error = format!("{err:#}");
                        }
                        cx.notify();
                        return;
                    }
                };
                if let Err(err) = validate_stdio_env(&env, &cfg.env_secret_keys) {
                    if let Some(ed) = &mut self.settings_mcp.client_editor {
                        ed.error = format!("{err:#}");
                    }
                    cx.notify();
                    return;
                }
                let cwd = (!cwd_raw.is_empty()).then(|| PathBuf::from(&cwd_raw));
                if let Some(ref dir) = cwd
                    && !dir.is_absolute()
                {
                    if let Some(ed) = &mut self.settings_mcp.client_editor {
                        ed.error = match lang {
                            Lang::Zh => "工作目录必须为绝对路径。".into(),
                            Lang::En => "Working directory must be an absolute path.".into(),
                        };
                    }
                    cx.notify();
                    return;
                }
                let launch_changed = existing.as_ref().is_none_or(|prev| {
                    prev.transport != McpClientTransport::Stdio
                        || prev.command != command
                        || prev.args != args
                        || prev.cwd != cwd
                        || prev.env != env
                });
                cfg.command = command;
                cfg.args = args;
                cfg.cwd = cwd;
                cfg.env = env;
                cfg.url.clear();
                cfg.headers.clear();
                if launch_changed {
                    // 修改命令/参数/cwd/env 后强制撤销旧启动指纹与旧工具授权，并暂停启用。
                    cfg.launch_confirmed_fingerprint = None;
                    cfg.approved_tools.clear();
                    cfg.enabled = false;
                }
            }
            McpClientTransport::StreamableHttp => {
                let scope = match CredentialEndpointScope::from_url(&url) {
                    Ok(s) => s,
                    Err(err) => {
                        if let Some(ed) = &mut self.settings_mcp.client_editor {
                            ed.error = format!("{err}");
                        }
                        cx.notify();
                        return;
                    }
                };
                let headers = match parse_header_lines(&headers_raw) {
                    Ok(h) => h,
                    Err(err) => {
                        if let Some(ed) = &mut self.settings_mcp.client_editor {
                            ed.error = format!("{err:#}");
                        }
                        cx.notify();
                        return;
                    }
                };
                let scope_changed = existing.as_ref().is_none_or(|prev| {
                    prev.transport != McpClientTransport::StreamableHttp
                        || prev.auth_bound_scope.as_ref() != Some(&scope)
                });
                cfg.url = url;
                cfg.headers = headers;
                cfg.command.clear();
                cfg.args.clear();
                cfg.cwd = None;
                cfg.env.clear();
                cfg.launch_confirmed_fingerprint = None;
                if !auth_token.is_empty() {
                    cfg.has_saved_auth_token = true;
                    cfg.auth_bound_scope = Some(scope.clone());
                    token_to_save = Some((
                        format!("mcp_client:{}:auth_token", cfg.id),
                        scope,
                        auth_token,
                    ));
                } else if scope_changed {
                    cfg.auth_bound_scope = None;
                    cfg.approved_tools.clear();
                }
            }
        }

        if let Some((secret_key, scope, secret)) = token_to_save
            && let Err(err) = self
                .store
                .save_scoped_secret(&secret_key, Some(&scope), &secret)
        {
            if let Some(ed) = &mut self.settings_mcp.client_editor {
                ed.error = format!("{err:#}");
            }
            cx.notify();
            return;
        }

        let previous = self.data.preferences.clone();
        if let Some(pos) = self
            .data
            .preferences
            .mcp_clients
            .iter()
            .position(|c| c.id == cfg.id)
        {
            self.data.preferences.mcp_clients[pos] = cfg;
        } else {
            self.data.preferences.mcp_clients.push(cfg);
        }
        if self.persist(cx) {
            self.settings_mcp.client_editor = None;
            self.message(tr(lang, "settings.saved_notice"), false, cx);
            cx.notify();
        } else {
            self.data.preferences = previous;
        }
    }

    fn import_mcp_clients_from_json(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let lang = self.lang();
        let raw = self
            .settings_mcp
            .import_json_input
            .read(cx)
            .value()
            .to_string();
        let report = match parse_mcp_import_json(&raw) {
            Ok(r) => r,
            Err(err) => {
                self.settings_mcp.import_error = format!("{err:#}");
                cx.notify();
                return;
            }
        };

        let mut clean_configs = Vec::new();
        let mut sensitive_items = Vec::new();
        for item in report.items {
            if item.has_sensitive_findings() {
                sensitive_items.push(item);
            } else {
                match finalize_import_item(&item, false) {
                    Ok(finalized) => clean_configs.push(finalized.config),
                    Err(err) => {
                        self.settings_mcp.import_error = format!("{err:#}");
                        cx.notify();
                        return;
                    }
                }
            }
        }

        let imported_clean = clean_configs.len();
        let rejected_count = report.rejected_entries.len();
        if !clean_configs.is_empty() {
            let previous = self.data.preferences.clone();
            for mut cfg in clean_configs {
                cfg.enabled = false;
                self.data.preferences.mcp_clients.push(cfg);
            }
            if self.persist(cx) {
                self.record(
                    None,
                    "mcp.client_import",
                    &format!(
                        "Imported {imported_clean} MCP client config(s) (disabled by default)"
                    ),
                    "completed",
                );
            } else {
                self.data.preferences = previous;
                return;
            }
        }

        for item in sensitive_items {
            self.settings_mcp.pending_import_items.push_back(item);
        }

        if rejected_count > 0 {
            let details: Vec<String> = report
                .rejected_entries
                .iter()
                .map(|r| format!("{}: {}", r.name, r.reason))
                .collect();
            self.settings_mcp.import_error = details.join("\n");
        } else {
            self.settings_mcp.import_error.clear();
            self.settings_mcp
                .import_json_input
                .update(cx, |s, cx| s.set_value("", window, cx));
            if self.settings_mcp.pending_import_items.is_empty() {
                self.settings_mcp.import_panel_open = false;
            }
        }

        if imported_clean > 0 && self.settings_mcp.pending_import_items.is_empty() {
            self.message(
                match lang {
                    Lang::Zh => format!("已安全导入 {imported_clean} 项外部 MCP 配置（默认停用）。"),
                    Lang::En => {
                        format!("Imported {imported_clean} external MCP config(s) (disabled by default).")
                    }
                },
                false,
                cx,
            );
        }
        cx.notify();
    }

    fn resolve_pending_import_item(&mut self, store_in_vault: bool, cx: &mut Context<Self>) {
        let lang = self.lang();
        let Some(item) = self.settings_mcp.pending_import_items.pop_front() else {
            return;
        };
        if !store_in_vault {
            self.record(
                None,
                "mcp.client_import",
                &format!(
                    "Rejected import item '{}' containing sensitive credentials",
                    item.config.name
                ),
                "rejected",
            );
            self.message(
                match lang {
                    Lang::Zh => format!("已拒绝导入包含敏感凭据的条目：{}", item.config.name),
                    Lang::En => format!("Rejected import item with secrets: {}", item.config.name),
                },
                true,
                cx,
            );
            cx.notify();
            return;
        }

        let finalized = match finalize_import_item(&item, true) {
            Ok(f) => f,
            Err(err) => {
                self.message(format!("{err:#}"), true, cx);
                cx.notify();
                return;
            }
        };
        for (secret_key, bound_scope, secret) in &finalized.secrets_to_store {
            if let Err(err) =
                self.store
                    .save_scoped_secret(secret_key, bound_scope.as_ref(), secret.as_str())
            {
                self.message(format!("{err:#}"), true, cx);
                cx.notify();
                return;
            }
        }

        let previous = self.data.preferences.clone();
        let name = finalized.config.name.clone();
        let mut cfg = finalized.config;
        cfg.enabled = false;
        self.data.preferences.mcp_clients.push(cfg);
        if self.persist(cx) {
            self.record(
                None,
                "mcp.client_import",
                &format!(
                    "Imported '{name}' with {} secret(s) transferred to encrypted vault (disabled)",
                    finalized.secrets_to_store.len()
                ),
                "completed",
            );
            self.message(
                match lang {
                    Lang::Zh => format!("已将「{name}」敏感凭据转存加密凭据库并导入（默认停用）。"),
                    Lang::En => {
                        format!("Transferred secrets to vault and imported '{name}' (disabled).")
                    }
                },
                false,
                cx,
            );
        } else {
            self.data.preferences = previous;
        }
        cx.notify();
    }

    fn export_mcp_clients_json(&mut self, format: McpConfigJsonFormat, cx: &mut Context<Self>) {
        let lang = self.lang();
        match export_mcp_configs_json(&self.data.preferences.mcp_clients, format) {
            Ok(json) => {
                cx.write_to_clipboard(ClipboardItem::new_string(json));
                self.message(tr(lang, "settings.mcp_client_export_notice"), false, cx);
            }
            Err(err) => self.message(format!("{err:#}"), true, cx),
        }
    }

    fn request_toggle_mcp_client(&mut self, server_id: &str, cx: &mut Context<Self>) {
        let Some(cfg) = self
            .data
            .preferences
            .mcp_clients
            .iter()
            .find(|c| c.id == server_id)
            .cloned()
        else {
            return;
        };
        if cfg.enabled {
            let sid = server_id.to_owned();
            self.mutate_mcp_preferences(
                |prefs| {
                    if let Some(c) = prefs.mcp_clients.iter_mut().find(|c| c.id == sid) {
                        c.enabled = false;
                    }
                },
                cx,
            );
            return;
        }
        if cfg.transport == McpClientTransport::Stdio
            && verify_stdio_launch_confirmed(&cfg).is_err()
        {
            match build_stdio_launch_preview(&cfg) {
                Ok(preview) => {
                    self.settings_mcp.pending_stdio_launch = Some(PendingStdioLaunchConfirm {
                        server_id: cfg.id,
                        preview,
                        follow_up: StdioLaunchFollowUp::EnableServer,
                    });
                    cx.notify();
                }
                Err(err) => self.message(format!("{err:#}"), true, cx),
            }
            return;
        }
        let sid = server_id.to_owned();
        self.mutate_mcp_preferences(
            |prefs| {
                if let Some(c) = prefs.mcp_clients.iter_mut().find(|c| c.id == sid) {
                    c.enabled = true;
                }
            },
            cx,
        );
    }

    fn request_test_mcp_client(&mut self, server_id: &str, cx: &mut Context<Self>) {
        if self.settings_mcp.client_test_running.is_some() {
            return;
        }
        let Some(cfg) = self
            .data
            .preferences
            .mcp_clients
            .iter()
            .find(|c| c.id == server_id)
            .cloned()
        else {
            return;
        };
        if cfg.transport == McpClientTransport::Stdio
            && verify_stdio_launch_confirmed(&cfg).is_err()
        {
            match build_stdio_launch_preview(&cfg) {
                Ok(preview) => {
                    self.settings_mcp.pending_stdio_launch = Some(PendingStdioLaunchConfirm {
                        server_id: cfg.id,
                        preview,
                        follow_up: StdioLaunchFollowUp::TestConnection,
                    });
                    cx.notify();
                }
                Err(err) => self.message(format!("{err:#}"), true, cx),
            }
            return;
        }
        self.spawn_mcp_client_connection_test(cfg, cx);
    }

    fn confirm_pending_stdio_launch(&mut self, approved: bool, cx: &mut Context<Self>) {
        let Some(pending) = self.settings_mcp.pending_stdio_launch.take() else {
            return;
        };
        if !approved {
            self.record(
                None,
                "mcp.client_launch",
                &format!(
                    "Rejected stdio launch for '{}' ({})",
                    pending.preview.server_name,
                    pending.preview.resolved_command.display()
                ),
                "rejected",
            );
            cx.notify();
            return;
        }

        let previous = self.data.preferences.clone();
        let mut target_cfg = None;
        if let Some(cfg) = self
            .data
            .preferences
            .mcp_clients
            .iter_mut()
            .find(|c| c.id == pending.server_id)
        {
            cfg.launch_confirmed_fingerprint = Some(pending.preview.fingerprint.clone());
            if pending.follow_up == StdioLaunchFollowUp::EnableServer {
                cfg.enabled = true;
            }
            target_cfg = Some(cfg.clone());
        }
        if self.persist(cx) {
            self.record(
                None,
                "mcp.client_launch",
                &format!(
                    "Confirmed stdio launch for '{}' ({})",
                    pending.preview.server_name,
                    pending.preview.resolved_command.display()
                ),
                "granted",
            );
            if pending.follow_up == StdioLaunchFollowUp::TestConnection
                && let Some(cfg) = target_cfg
            {
                self.spawn_mcp_client_connection_test(cfg, cx);
            }
        } else {
            self.data.preferences = previous;
        }
        cx.notify();
    }

    fn spawn_mcp_client_connection_test(
        &mut self,
        cfg: McpClientServerConfig,
        cx: &mut Context<Self>,
    ) {
        let lang = self.lang();
        let mut secret_env = BTreeMap::new();
        let mut auth_token = None;
        let mut secret_headers = BTreeMap::new();

        match cfg.transport {
            McpClientTransport::Stdio => {
                for key in &cfg.env_secret_keys {
                    let secret_key = format!("mcp_client:{}:env:{key}", cfg.id);
                    match self.store.load_scoped_secret(&secret_key, None) {
                        Ok(Some(val)) => {
                            secret_env.insert(key.clone(), val);
                        }
                        Ok(None) => {}
                        Err(err) => {
                            self.message(format!("{err:#}"), true, cx);
                            return;
                        }
                    }
                }
            }
            McpClientTransport::StreamableHttp => {
                let scope = match CredentialEndpointScope::from_url(&cfg.url) {
                    Ok(s) => s,
                    Err(err) => {
                        self.message(format!("{err}"), true, cx);
                        return;
                    }
                };
                if cfg.has_saved_auth_token {
                    let key = format!("mcp_client:{}:auth_token", cfg.id);
                    match self.store.load_scoped_secret(&key, Some(&scope)) {
                        Ok(val) => auth_token = val,
                        Err(err) => {
                            self.message(format!("{err:#}"), true, cx);
                            return;
                        }
                    }
                }
                for hdr in &cfg.header_secret_keys {
                    let key = format!("mcp_client:{}:header:{hdr}", cfg.id);
                    match self.store.load_scoped_secret(&key, Some(&scope)) {
                        Ok(Some(val)) => {
                            secret_headers.insert(hdr.clone(), val);
                        }
                        Ok(None) => {}
                        Err(err) => {
                            self.message(format!("{err:#}"), true, cx);
                            return;
                        }
                    }
                }
            }
        }

        let server_id = cfg.id.clone();
        let cancel = Arc::new(AtomicBool::new(false));
        let cancel_bg = Arc::clone(&cancel);
        let (tx, rx) = mpsc::channel();
        self.settings_mcp.client_test_running = Some(server_id.clone());
        self.settings_mcp.client_test_cancel = Some(cancel);
        self.settings_mcp.client_test_rx = Some(rx);
        self.settings_mcp.client_test_status.insert(
            server_id.clone(),
            (false, tr(lang, "settings.llm_testing").to_owned()),
        );

        std::thread::spawn(move || {
            let outcome = match cfg.transport {
                McpClientTransport::Stdio => StdioMcpClient::connect(&cfg, &secret_env, &cancel_bg)
                    .and_then(|mut client| {
                        let tools = client.list_tools(&cancel_bg);
                        let _ = client.close();
                        tools.map(|list| list.len())
                    }),
                McpClientTransport::StreamableHttp => StreamableHttpMcpClient::connect(
                    &cfg,
                    auth_token.as_ref(),
                    &secret_headers,
                    &cancel_bg,
                )
                .and_then(|mut client| {
                    let tools = client.list_tools(&cancel_bg);
                    client.close(&cancel_bg);
                    tools.map(|list| list.len())
                }),
            };
            let _ = tx.send((server_id, outcome));
        });
        cx.notify();
    }

    fn revoke_mcp_client_grants(&mut self, server_id: &str, cx: &mut Context<Self>) {
        let sid = server_id.to_owned();
        let mut revoked_name = String::new();
        let mut revoked_count = 0usize;
        let previous = self.data.preferences.clone();
        if let Some(cfg) = self
            .data
            .preferences
            .mcp_clients
            .iter_mut()
            .find(|c| c.id == sid)
        {
            revoked_name = cfg.name.clone();
            revoked_count = cfg.approved_tools.len();
            cfg.approved_tools.clear();
        }
        if self.persist(cx) {
            self.record(
                None,
                "mcp.client_tool_revoke",
                &format!("Revoked {revoked_count} tool grant(s) for external MCP '{revoked_name}'"),
                "revoked",
            );
            cx.notify();
        } else {
            self.data.preferences = previous;
        }
    }

    fn delete_mcp_client(&mut self, server_id: &str, cx: &mut Context<Self>) {
        let sid = server_id.to_owned();
        let previous = self.data.preferences.clone();
        let removed = self
            .data
            .preferences
            .mcp_clients
            .iter()
            .find(|c| c.id == sid)
            .cloned();
        self.data.preferences.mcp_clients.retain(|c| c.id != sid);
        if self.persist(cx) {
            if let Some(cfg) = removed {
                let _ = self
                    .store
                    .delete_scoped_secret(&format!("mcp_client:{}:auth_token", cfg.id));
                for k in &cfg.env_secret_keys {
                    let _ = self
                        .store
                        .delete_scoped_secret(&format!("mcp_client:{}:env:{k}", cfg.id));
                }
                for h in &cfg.header_secret_keys {
                    let _ = self
                        .store
                        .delete_scoped_secret(&format!("mcp_client:{}:header:{h}", cfg.id));
                }
            }
            if self
                .settings_mcp
                .client_editor
                .as_ref()
                .and_then(|e| e.editing_id.as_deref())
                == Some(sid.as_str())
            {
                self.settings_mcp.client_editor = None;
            }
            cx.notify();
        } else {
            self.data.preferences = previous;
        }
    }

    fn save_command_assist_numeric_settings(&mut self, cx: &mut Context<Self>) {
        let lang = self.lang();
        let debounce_raw = self
            .settings_mcp
            .cmd_debounce_ms
            .read(cx)
            .value()
            .to_string();
        let ctx_raw = self
            .settings_mcp
            .cmd_context_lines
            .read(cx)
            .value()
            .to_string();
        let max_hist_raw = self
            .settings_mcp
            .cmd_max_history
            .read(cx)
            .value()
            .to_string();
        let updated = match apply_command_assist_numeric_save(
            &self.data.preferences.command_assist,
            &debounce_raw,
            &ctx_raw,
            &max_hist_raw,
        ) {
            Ok(v) => v,
            Err(err) => {
                self.message(format!("{err:#}"), true, cx);
                return;
            }
        };
        let previous = self.data.preferences.clone();
        self.data.preferences.command_assist = updated;
        if self.persist(cx) {
            self.message(tr(lang, "settings.saved_notice"), false, cx);
            cx.notify();
        } else {
            self.data.preferences = previous;
        }
    }

    fn clear_all_command_history_action(&mut self, cx: &mut Context<Self>) {
        let lang = self.lang();
        match self.store.clear_command_history(None) {
            Ok(removed) => {
                self.command_assist.invalidate_history_cache();
                self.record(
                    None,
                    "cmd_assist.history_clear",
                    &format!("Cleared {removed} command history record(s)"),
                    "completed",
                );
                self.message(
                    tr(lang, "settings.command_assist_history_cleared"),
                    false,
                    cx,
                );
                cx.notify();
            }
            Err(err) => self.message(format!("{err:#}"), true, cx),
        }
    }

    /// 渲染 M5 设置页的 5 张正式等宽卡片（全部使用统一 `settings_card()` 样式，与其余卡片严格等宽）。
    pub(crate) fn render_settings_mcp_cards(
        &self,
        _window: &mut Window,
        cx: &mut Context<Self>,
    ) -> Vec<Div> {
        vec![
            self.render_llm_settings_card(cx),
            self.render_mcp_server_settings_card(cx),
            self.render_builtin_policy_settings_card(cx),
            self.render_mcp_clients_settings_card(cx),
            self.render_command_assist_settings_card(cx),
        ]
    }

    fn render_llm_settings_card(&self, cx: &mut Context<Self>) -> Div {
        let lang = self.lang();
        let llm = &self.data.preferences.llm;
        let current_url = self.settings_mcp.llm_base_url.read(cx).value().to_string();
        let show_http_warn = is_non_loopback_plaintext_http(&current_url);
        let show_scope_mismatch = llm.has_saved_api_key && !llm.api_key_scope_matches();

        settings_card()
            .child(
                div()
                    .w_full()
                    .flex()
                    .flex_wrap()
                    .items_center()
                    .justify_between()
                    .gap_2()
                    .child(card_header(
                        AppIcon::Bot,
                        tr(lang, "settings.section_llm").to_owned(),
                    ))
                    .child(if llm.is_configured() {
                        icon_badge(AppIcon::CircleCheck, llm.model.clone(), theme::green())
                    } else {
                        icon_badge(
                            AppIcon::Info,
                            tr(lang, "ai.not_configured").to_owned(),
                            theme::amber(),
                        )
                    }),
            )
            .child(settings_hint(tr(lang, "settings.llm_subtitle")))
            .when(show_http_warn, |c| {
                c.child(
                    div()
                        .w_full()
                        .flex()
                        .items_start()
                        .gap_2()
                        .p_3()
                        .rounded_md()
                        .bg(theme::red_soft())
                        .border_1()
                        .border_color(theme::red().opacity(0.45))
                        .text_xs()
                        .text_color(theme::red())
                        .child(icon(AppIcon::TriangleAlert, 14.))
                        .child(tr(lang, "settings.llm_plaintext_http_warning").to_owned()),
                )
            })
            .when(show_scope_mismatch, |c| {
                c.child(
                    div()
                        .w_full()
                        .flex()
                        .items_start()
                        .gap_2()
                        .p_3()
                        .rounded_md()
                        .bg(theme::amber_soft())
                        .border_1()
                        .border_color(theme::amber().opacity(0.45))
                        .text_xs()
                        .text_color(theme::amber())
                        .child(icon(AppIcon::TriangleAlert, 14.))
                        .child(tr(lang, "settings.llm_scope_mismatch").to_owned()),
                )
            })
            .child(field(
                tr(lang, "settings.llm_base_url"),
                &self.settings_mcp.llm_base_url,
            ))
            .child(
                div()
                    .w_full()
                    .grid()
                    .grid_cols(2)
                    .gap_3()
                    .child(field(
                        tr(lang, "settings.llm_model"),
                        &self.settings_mcp.llm_model,
                    ))
                    .child(field(
                        tr(lang, "settings.llm_fast_model"),
                        &self.settings_mcp.llm_fast_model,
                    )),
            )
            .child(
                div()
                    .w_full()
                    .flex()
                    .items_end()
                    .gap_2()
                    .child(div().flex_1().min_w_0().child(field(
                        tr(lang, "settings.llm_api_key"),
                        &self.settings_mcp.llm_api_key,
                    )))
                    .when(llm.has_saved_api_key, |row| {
                        row.child(
                            danger_icon_button(
                                "clear-llm-api-key",
                                AppIcon::Trash2,
                                tr(lang, "settings.llm_clear_api_key"),
                            )
                            .on_click(cx.listener(
                                |this, _, window, cx| {
                                    this.clear_llm_api_key_action(window, cx);
                                },
                            )),
                        )
                    }),
            )
            .child(
                div()
                    .w_full()
                    .grid()
                    .grid_cols(3)
                    .gap_3()
                    .child(field(
                        tr(lang, "settings.llm_timeout_secs"),
                        &self.settings_mcp.llm_timeout_secs,
                    ))
                    .child(field(
                        tr(lang, "settings.llm_max_tool_rounds"),
                        &self.settings_mcp.llm_max_tool_rounds,
                    ))
                    .child(field(
                        tr(lang, "settings.llm_max_tools_per_round"),
                        &self.settings_mcp.llm_max_tools_per_round,
                    ))
                    .child(field(
                        tr(lang, "settings.llm_max_total_tool_calls"),
                        &self.settings_mcp.llm_max_total_tool_calls,
                    ))
                    .child(field(
                        tr(lang, "settings.llm_max_tool_result_bytes"),
                        &self.settings_mcp.llm_max_tool_result_bytes,
                    ))
                    .child(field(
                        tr(lang, "settings.llm_max_turn_duration_secs"),
                        &self.settings_mcp.llm_max_turn_duration_secs,
                    )),
            )
            .child(
                div()
                    .w_full()
                    .flex()
                    .flex_wrap()
                    .items_center()
                    .gap_2()
                    .child(
                        primary_icon_button(
                            "save-llm-settings",
                            AppIcon::Save,
                            tr(lang, "common.save"),
                        )
                        .on_click(cx.listener(|this, _, window, cx| {
                            this.save_llm_settings(window, cx);
                        })),
                    )
                    .child(
                        icon_button(
                            "probe-llm-connection",
                            AppIcon::Play,
                            if self.settings_mcp.llm_probe_running {
                                tr(lang, "settings.llm_testing")
                            } else {
                                tr(lang, "settings.llm_test_connection")
                            },
                        )
                        .on_click(cx.listener(|this, _, _, cx| {
                            this.start_llm_connection_probe(cx);
                        })),
                    )
                    .when_some(
                        self.settings_mcp.llm_probe_status.clone(),
                        |row, (is_err, text)| {
                            row.child(badge(
                                text,
                                if is_err { theme::red() } else { theme::green() },
                            ))
                        },
                    ),
            )
    }

    fn render_mcp_server_settings_card(&self, cx: &mut Context<Self>) -> Div {
        let lang = self.lang();
        let mcp = &self.data.preferences.mcp_server;
        let ext = &mcp.external_policy;

        let (running, bound_url, last_error, draining) =
            if let Some(ctrl) = cx.try_global::<AppShellController>() {
                let (r, u, e) = ctrl.mcp_server_status();
                (r, u, e, ctrl.mcp_is_draining())
            } else {
                (false, None, None, false)
            };
        let endpoint = bound_url.unwrap_or_else(|| format!("http://127.0.0.1:{}/mcp", mcp.port));
        let (status_label, status_color) = if draining {
            (
                tr(lang, "settings.mcp_server_status_draining"),
                theme::amber(),
            )
        } else if running {
            (
                tr(lang, "settings.mcp_server_status_running"),
                theme::green(),
            )
        } else {
            (
                tr(lang, "settings.mcp_server_status_stopped"),
                theme::muted(),
            )
        };

        settings_card()
            .child(
                div()
                    .w_full()
                    .flex()
                    .flex_wrap()
                    .items_center()
                    .justify_between()
                    .gap_2()
                    .child(card_header(
                        AppIcon::Server,
                        tr(lang, "settings.section_mcp_server").to_owned(),
                    ))
                    .child(icon_badge(
                        if running {
                            AppIcon::CircleCheck
                        } else {
                            AppIcon::Info
                        },
                        status_label,
                        status_color,
                    )),
            )
            .child(settings_hint(tr(lang, "settings.mcp_server_subtitle")))
            .when_some(last_error, |c, err| {
                c.child(
                    div()
                        .w_full()
                        .p_2p5()
                        .rounded_md()
                        .bg(theme::red_soft())
                        .text_xs()
                        .text_color(theme::red())
                        .child(err),
                )
            })
            .child(
                div()
                    .w_full()
                    .flex()
                    .flex_wrap()
                    .items_center()
                    .justify_between()
                    .gap_2()
                    .child(
                        checkbox_button(
                            "toggle-mcp-server-enabled",
                            tr(lang, "settings.mcp_server_enable"),
                            mcp.enabled,
                        )
                        .on_click(cx.listener(|this, _, _, cx| {
                            this.mutate_mcp_preferences(
                                |p| p.mcp_server.enabled = !p.mcp_server.enabled,
                                cx,
                            );
                        })),
                    )
                    .child(
                        div()
                            .flex()
                            .items_center()
                            .gap_2()
                            .child(settings_hint(format!(
                                "{}:",
                                tr(lang, "settings.mcp_server_endpoint")
                            )))
                            .child(
                                div()
                                    .px_2()
                                    .py_0p5()
                                    .rounded_md()
                                    .bg(theme::background())
                                    .border_1()
                                    .border_color(theme::subtle_border())
                                    .font_family("Consolas")
                                    .text_xs()
                                    .text_color(theme::text())
                                    .child(endpoint),
                            ),
                    ),
            )
            .child(
                div()
                    .w_full()
                    .grid()
                    .grid_cols(3)
                    .gap_3()
                    .child(field(
                        tr(lang, "settings.mcp_server_port"),
                        &self.settings_mcp.mcp_server_port,
                    ))
                    .child(field(
                        tr(lang, "settings.mcp_server_max_terminal_lines"),
                        &self.settings_mcp.mcp_server_max_lines,
                    ))
                    .child(field(
                        tr(lang, "settings.mcp_server_max_sftp_bytes"),
                        &self.settings_mcp.mcp_server_max_sftp_bytes,
                    )),
            )
            .child(
                div()
                    .w_full()
                    .flex()
                    .flex_wrap()
                    .items_center()
                    .gap_2()
                    .child(
                        primary_icon_button(
                            "save-mcp-server-numeric",
                            AppIcon::Save,
                            tr(lang, "common.save"),
                        )
                        .on_click(cx.listener(|this, _, _, cx| {
                            this.save_mcp_server_numeric_settings(cx);
                        })),
                    )
                    .child(settings_hint(format!(
                        "{}:",
                        tr(lang, "settings.mcp_server_bearer_token")
                    )))
                    .child(
                        icon_button(
                            "copy-mcp-bearer-token",
                            AppIcon::Copy,
                            tr(lang, "settings.mcp_server_copy_token"),
                        )
                        .on_click(cx.listener(|this, _, _, cx| {
                            this.copy_mcp_bearer_token(cx);
                        })),
                    )
                    .child(
                        icon_button(
                            "rotate-mcp-bearer-token",
                            AppIcon::RefreshCw,
                            tr(lang, "settings.mcp_server_rotate_token"),
                        )
                        .on_click(cx.listener(|this, _, _, cx| {
                            this.rotate_mcp_bearer_token_action(cx);
                        })),
                    )
                    .child(
                        icon_button(
                            "copy-claude-mcp-cfg",
                            AppIcon::Copy,
                            tr(lang, "settings.mcp_server_copy_claude_cfg"),
                        )
                        .on_click(cx.listener(|this, _, _, cx| {
                            this.copy_mcp_client_snippet(McpConfigJsonFormat::ClaudeMcpServers, cx);
                        })),
                    )
                    .child(
                        icon_button(
                            "copy-vscode-mcp-cfg",
                            AppIcon::Copy,
                            tr(lang, "settings.mcp_server_copy_vscode_cfg"),
                        )
                        .on_click(cx.listener(|this, _, _, cx| {
                            this.copy_mcp_client_snippet(McpConfigJsonFormat::VsCodeServers, cx);
                        })),
                    ),
            )
            .child(
                div()
                    .w_full()
                    .flex()
                    .flex_col()
                    .gap_2()
                    .p_3p5()
                    .rounded_lg()
                    .bg(theme::background())
                    .border_1()
                    .border_color(theme::subtle_border())
                    .child(
                        div()
                            .text_xs()
                            .font_weight(FontWeight::SEMIBOLD)
                            .text_color(theme::text())
                            .child(tr(lang, "settings.policy_external_heading").to_owned()),
                    )
                    .child(
                        div()
                            .w_full()
                            .flex()
                            .flex_wrap()
                            .gap_2()
                            .child(
                                checkbox_button(
                                    "ext-pol-write",
                                    tr(lang, "settings.policy_allow_write_tools"),
                                    ext.allow_write_tools,
                                )
                                .on_click(cx.listener(
                                    |this, _, _, cx| {
                                        this.mutate_mcp_preferences(
                                            |p| {
                                                p.mcp_server.external_policy.allow_write_tools =
                                                    !p.mcp_server.external_policy.allow_write_tools;
                                            },
                                            cx,
                                        );
                                    },
                                )),
                            )
                            .child(
                                checkbox_button(
                                    "ext-pol-cross-session",
                                    tr(lang, "settings.policy_allow_cross_session_read"),
                                    ext.allow_cross_session_read,
                                )
                                .on_click(cx.listener(
                                    |this, _, _, cx| {
                                        this.mutate_mcp_preferences(
                                            |p| {
                                                p.mcp_server
                                                    .external_policy
                                                    .allow_cross_session_read = !p
                                                    .mcp_server
                                                    .external_policy
                                                    .allow_cross_session_read;
                                            },
                                            cx,
                                        );
                                    },
                                )),
                            )
                            .child(
                                checkbox_button(
                                    "ext-pol-sftp-read",
                                    tr(lang, "settings.policy_allow_sftp_read"),
                                    ext.allow_sftp_read,
                                )
                                .on_click(cx.listener(
                                    |this, _, _, cx| {
                                        this.mutate_mcp_preferences(
                                            |p| {
                                                p.mcp_server.external_policy.allow_sftp_read =
                                                    !p.mcp_server.external_policy.allow_sftp_read;
                                            },
                                            cx,
                                        );
                                    },
                                )),
                            )
                            .child(
                                checkbox_button(
                                    "ext-pol-sftp-write",
                                    tr(lang, "settings.policy_allow_sftp_write"),
                                    ext.allow_sftp_write,
                                )
                                .on_click(cx.listener(
                                    |this, _, _, cx| {
                                        this.mutate_mcp_preferences(
                                            |p| {
                                                p.mcp_server.external_policy.allow_sftp_write =
                                                    !p.mcp_server.external_policy.allow_sftp_write;
                                            },
                                            cx,
                                        );
                                    },
                                )),
                            )
                            .child(
                                checkbox_button(
                                    "ext-pol-snippet",
                                    tr(lang, "settings.policy_allow_snippet_content"),
                                    ext.allow_snippet_content_read,
                                )
                                .on_click(cx.listener(
                                    |this, _, _, cx| {
                                        this.mutate_mcp_preferences(
                                            |p| {
                                                p.mcp_server
                                                    .external_policy
                                                    .allow_snippet_content_read = !p
                                                    .mcp_server
                                                    .external_policy
                                                    .allow_snippet_content_read;
                                            },
                                            cx,
                                        );
                                    },
                                )),
                            ),
                    ),
            )
    }

    fn render_builtin_policy_settings_card(&self, cx: &mut Context<Self>) -> Div {
        let lang = self.lang();
        let pol = &self.data.preferences.builtin_assistant_policy;

        settings_card()
            .child(card_header(
                AppIcon::ShieldCheck,
                tr(lang, "settings.policy_builtin_heading").to_owned(),
            ))
            .child(
                div()
                    .w_full()
                    .flex()
                    .items_start()
                    .gap_2()
                    .p_3()
                    .rounded_md()
                    .bg(theme::accent_soft())
                    .border_1()
                    .border_color(theme::accent().opacity(0.35))
                    .text_xs()
                    .text_color(theme::text())
                    .child(icon(AppIcon::ShieldCheck, 14.))
                    .child(tr(lang, "settings.policy_isolation_notice").to_owned()),
            )
            .child(
                div()
                    .w_full()
                    .flex()
                    .flex_wrap()
                    .gap_2()
                    .child(
                        checkbox_button(
                            "builtin-pol-enable",
                            tr(lang, "settings.policy_allow_builtin_tools"),
                            pol.allow_builtin_tools,
                        )
                        .on_click(cx.listener(|this, _, _, cx| {
                            this.mutate_mcp_preferences(
                                |p| {
                                    p.builtin_assistant_policy.allow_builtin_tools =
                                        !p.builtin_assistant_policy.allow_builtin_tools;
                                },
                                cx,
                            );
                        })),
                    )
                    .child(
                        checkbox_button(
                            "builtin-pol-write",
                            tr(lang, "settings.policy_allow_write_tools"),
                            pol.allow_write_tools,
                        )
                        .on_click(cx.listener(|this, _, _, cx| {
                            this.mutate_mcp_preferences(
                                |p| {
                                    p.builtin_assistant_policy.allow_write_tools =
                                        !p.builtin_assistant_policy.allow_write_tools;
                                },
                                cx,
                            );
                        })),
                    )
                    .child(
                        checkbox_button(
                            "builtin-pol-cross-host",
                            tr(lang, "settings.policy_allow_cross_host_read"),
                            pol.allow_cross_host_read,
                        )
                        .on_click(cx.listener(|this, _, _, cx| {
                            this.mutate_mcp_preferences(
                                |p| {
                                    p.builtin_assistant_policy.allow_cross_host_read =
                                        !p.builtin_assistant_policy.allow_cross_host_read;
                                },
                                cx,
                            );
                        })),
                    )
                    .child(
                        checkbox_button(
                            "builtin-pol-sftp-read",
                            tr(lang, "settings.policy_allow_sftp_read"),
                            pol.allow_sftp_read,
                        )
                        .on_click(cx.listener(|this, _, _, cx| {
                            this.mutate_mcp_preferences(
                                |p| {
                                    p.builtin_assistant_policy.allow_sftp_read =
                                        !p.builtin_assistant_policy.allow_sftp_read;
                                },
                                cx,
                            );
                        })),
                    )
                    .child(
                        checkbox_button(
                            "builtin-pol-sftp-write",
                            tr(lang, "settings.policy_allow_sftp_write"),
                            pol.allow_sftp_write,
                        )
                        .on_click(cx.listener(|this, _, _, cx| {
                            this.mutate_mcp_preferences(
                                |p| {
                                    p.builtin_assistant_policy.allow_sftp_write =
                                        !p.builtin_assistant_policy.allow_sftp_write;
                                },
                                cx,
                            );
                        })),
                    )
                    .child(
                        checkbox_button(
                            "builtin-pol-snippet",
                            tr(lang, "settings.policy_allow_snippet_content"),
                            pol.allow_snippet_content_read,
                        )
                        .on_click(cx.listener(|this, _, _, cx| {
                            this.mutate_mcp_preferences(
                                |p| {
                                    p.builtin_assistant_policy.allow_snippet_content_read =
                                        !p.builtin_assistant_policy.allow_snippet_content_read;
                                },
                                cx,
                            );
                        })),
                    ),
            )
    }

    fn render_mcp_clients_settings_card(&self, cx: &mut Context<Self>) -> Div {
        let lang = self.lang();
        let clients = &self.data.preferences.mcp_clients;

        let mut card = settings_card()
            .child(
                div()
                    .w_full()
                    .flex()
                    .flex_wrap()
                    .items_center()
                    .justify_between()
                    .gap_2()
                    .child(card_header(
                        AppIcon::Plug,
                        tr(lang, "settings.section_mcp_clients").to_owned(),
                    ))
                    .child(
                        div()
                            .flex()
                            .flex_wrap()
                            .items_center()
                            .gap_2()
                            .child(
                                primary_icon_button(
                                    "add-mcp-client",
                                    AppIcon::Plus,
                                    tr(lang, "settings.mcp_client_add"),
                                )
                                .on_click(cx.listener(
                                    |this, _, window, cx| {
                                        this.open_mcp_client_editor(None, window, cx);
                                    },
                                )),
                            )
                            .child(
                                icon_button(
                                    "toggle-mcp-import-panel",
                                    AppIcon::Upload,
                                    tr(lang, "settings.mcp_client_import_json"),
                                )
                                .on_click(cx.listener(
                                    |this, _, _, cx| {
                                        this.settings_mcp.import_panel_open =
                                            !this.settings_mcp.import_panel_open;
                                        this.settings_mcp.import_error.clear();
                                        cx.notify();
                                    },
                                )),
                            )
                            .child(
                                icon_button(
                                    "export-mcp-claude-json",
                                    AppIcon::Download,
                                    format!(
                                        "{} (Claude)",
                                        tr(lang, "settings.mcp_client_export_json")
                                    ),
                                )
                                .on_click(cx.listener(
                                    |this, _, _, cx| {
                                        this.export_mcp_clients_json(
                                            McpConfigJsonFormat::ClaudeMcpServers,
                                            cx,
                                        );
                                    },
                                )),
                            )
                            .child(
                                icon_button(
                                    "export-mcp-vscode-json",
                                    AppIcon::Download,
                                    format!(
                                        "{} (VS Code)",
                                        tr(lang, "settings.mcp_client_export_json")
                                    ),
                                )
                                .on_click(cx.listener(
                                    |this, _, _, cx| {
                                        this.export_mcp_clients_json(
                                            McpConfigJsonFormat::VsCodeServers,
                                            cx,
                                        );
                                    },
                                )),
                            ),
                    ),
            )
            .child(settings_hint(tr(lang, "settings.mcp_client_subtitle")))
            .child(
                div()
                    .w_full()
                    .flex()
                    .items_start()
                    .gap_2()
                    .p_2p5()
                    .rounded_md()
                    .bg(theme::amber_soft())
                    .border_1()
                    .border_color(theme::amber().opacity(0.35))
                    .text_xs()
                    .text_color(theme::amber())
                    .child(icon(AppIcon::TriangleAlert, 14.))
                    .child(tr(lang, "settings.mcp_client_untrusted_hint").to_owned()),
            );

        if self.settings_mcp.import_panel_open {
            card = card.child(
                div()
                    .w_full()
                    .flex()
                    .flex_col()
                    .gap_2p5()
                    .p_3p5()
                    .rounded_lg()
                    .bg(theme::background())
                    .border_1()
                    .border_color(theme::border())
                    .child(text_area(
                        tr(lang, "settings.mcp_client_import_json"),
                        &self.settings_mcp.import_json_input,
                        110.,
                    ))
                    .when(!self.settings_mcp.import_error.is_empty(), |box_div| {
                        box_div.child(
                            div()
                                .text_xs()
                                .text_color(theme::red())
                                .child(self.settings_mcp.import_error.clone()),
                        )
                    })
                    .child(
                        div()
                            .flex()
                            .gap_2()
                            .child(
                                primary_icon_button(
                                    "submit-mcp-import-json",
                                    AppIcon::Check,
                                    tr(lang, "common.confirm"),
                                )
                                .on_click(cx.listener(
                                    |this, _, window, cx| {
                                        this.import_mcp_clients_from_json(window, cx);
                                    },
                                )),
                            )
                            .child(
                                icon_button(
                                    "cancel-mcp-import-json",
                                    AppIcon::Close,
                                    tr(lang, "common.cancel"),
                                )
                                .on_click(cx.listener(
                                    |this, _, _, cx| {
                                        this.settings_mcp.import_panel_open = false;
                                        this.settings_mcp.import_error.clear();
                                        cx.notify();
                                    },
                                )),
                            ),
                    ),
            );
        }

        if let Some(ed) = &self.settings_mcp.client_editor {
            let mut form = div()
                .w_full()
                .flex()
                .flex_col()
                .gap_3()
                .p_3p5()
                .rounded_lg()
                .bg(theme::background())
                .border_1()
                .border_color(theme::accent().opacity(0.45))
                .child(field(tr(lang, "settings.mcp_client_name"), &ed.name))
                .child(
                    div()
                        .w_full()
                        .flex()
                        .items_center()
                        .gap_2()
                        .child(settings_hint(tr(lang, "settings.mcp_client_transport")))
                        .child(
                            select_chip_with_icon(
                                "mcp-ed-transport-stdio",
                                Some(AppIcon::Terminal),
                                tr(lang, "settings.mcp_client_transport_stdio"),
                                ed.transport == McpClientTransport::Stdio,
                            )
                            .on_click(cx.listener(|this, _, _, cx| {
                                if let Some(ed) = &mut this.settings_mcp.client_editor {
                                    ed.transport = McpClientTransport::Stdio;
                                    ed.error.clear();
                                    cx.notify();
                                }
                            })),
                        )
                        .child(
                            select_chip_with_icon(
                                "mcp-ed-transport-http",
                                Some(AppIcon::Network),
                                tr(lang, "settings.mcp_client_transport_http"),
                                ed.transport == McpClientTransport::StreamableHttp,
                            )
                            .on_click(cx.listener(|this, _, _, cx| {
                                if let Some(ed) = &mut this.settings_mcp.client_editor {
                                    ed.transport = McpClientTransport::StreamableHttp;
                                    ed.error.clear();
                                    cx.notify();
                                }
                            })),
                        ),
                );
            match ed.transport {
                McpClientTransport::Stdio => {
                    form = form
                        .child(field(tr(lang, "settings.mcp_client_command"), &ed.command))
                        .child(text_area(
                            tr(lang, "settings.mcp_client_args"),
                            &ed.args,
                            68.,
                        ))
                        .child(field(tr(lang, "settings.mcp_client_cwd"), &ed.cwd))
                        .child(text_area(tr(lang, "settings.mcp_client_env"), &ed.env, 68.));
                }
                McpClientTransport::StreamableHttp => {
                    form = form
                        .child(field(tr(lang, "settings.mcp_client_url"), &ed.url))
                        .child(field(
                            tr(lang, "settings.mcp_client_auth_token"),
                            &ed.auth_token,
                        ))
                        .child(text_area(
                            tr(lang, "settings.mcp_client_headers"),
                            &ed.headers,
                            68.,
                        ));
                }
            }
            if !ed.error.is_empty() {
                form = form.child(
                    div()
                        .text_xs()
                        .text_color(theme::red())
                        .child(ed.error.clone()),
                );
            }
            form = form.child(
                div()
                    .flex()
                    .gap_2()
                    .child(
                        primary_icon_button(
                            "save-mcp-client-editor",
                            AppIcon::Save,
                            tr(lang, "common.save"),
                        )
                        .on_click(cx.listener(|this, _, _, cx| {
                            this.save_mcp_client_editor(cx);
                        })),
                    )
                    .child(
                        icon_button(
                            "cancel-mcp-client-editor",
                            AppIcon::Close,
                            tr(lang, "common.cancel"),
                        )
                        .on_click(cx.listener(|this, _, _, cx| {
                            this.settings_mcp.client_editor = None;
                            cx.notify();
                        })),
                    ),
            );
            card = card.child(form);
        }

        if clients.is_empty() {
            card = card.child(settings_hint(tr(lang, "settings.mcp_client_empty")));
        } else {
            let mut list = div().w_full().flex().flex_col().gap_2();
            for (idx, cfg) in clients.iter().enumerate() {
                let server_id = cfg.id.clone();
                let transport_label = match cfg.transport {
                    McpClientTransport::Stdio => tr(lang, "settings.mcp_client_transport_stdio"),
                    McpClientTransport::StreamableHttp => {
                        tr(lang, "settings.mcp_client_transport_http")
                    }
                };
                let target_preview = match cfg.transport {
                    McpClientTransport::Stdio => cfg.command.clone(),
                    McpClientTransport::StreamableHttp => cfg.url.clone(),
                };
                let test_status = self.settings_mcp.client_test_status.get(&cfg.id).cloned();
                let is_testing =
                    self.settings_mcp.client_test_running.as_deref() == Some(cfg.id.as_str());

                let id_toggle = server_id.clone();
                let id_test = server_id.clone();
                let id_edit = server_id.clone();
                let id_revoke = server_id.clone();
                let id_delete = server_id;

                list = list.child(
                    div()
                        .w_full()
                        .flex()
                        .flex_col()
                        .gap_2()
                        .p_3()
                        .rounded_lg()
                        .bg(theme::background())
                        .border_1()
                        .border_color(theme::subtle_border())
                        .child(
                            div()
                                .w_full()
                                .flex()
                                .flex_wrap()
                                .items_center()
                                .justify_between()
                                .gap_2()
                                .child(
                                    div()
                                        .flex()
                                        .flex_wrap()
                                        .items_center()
                                        .gap_2()
                                        .child(
                                            div()
                                                .text_sm()
                                                .font_weight(FontWeight::SEMIBOLD)
                                                .text_color(theme::text())
                                                .child(cfg.name.clone()),
                                        )
                                        .child(badge(transport_label, theme::accent()))
                                        .child(badge(
                                            if cfg.enabled {
                                                tr(lang, "settings.mcp_client_enabled")
                                            } else {
                                                tr(lang, "settings.mcp_client_disabled")
                                            },
                                            if cfg.enabled {
                                                theme::green()
                                            } else {
                                                theme::muted()
                                            },
                                        ))
                                        .child(badge(
                                            format!(
                                                "{}: {}",
                                                tr(lang, "settings.mcp_client_grants_count"),
                                                cfg.approved_tools.len()
                                            ),
                                            theme::muted(),
                                        )),
                                )
                                .child(
                                    div()
                                        .flex()
                                        .flex_wrap()
                                        .items_center()
                                        .gap_1p5()
                                        .child(
                                            compact_icon_button(
                                                ("mcp-client-toggle", idx),
                                                AppIcon::Power,
                                                if cfg.enabled {
                                                    tr(lang, "settings.mcp_client_disabled")
                                                } else {
                                                    tr(lang, "settings.mcp_client_enabled")
                                                },
                                            )
                                            .on_click(
                                                cx.listener(move |this, _, _, cx| {
                                                    this.request_toggle_mcp_client(&id_toggle, cx);
                                                }),
                                            ),
                                        )
                                        .child(
                                            compact_icon_button(
                                                ("mcp-client-test", idx),
                                                AppIcon::Play,
                                                if is_testing {
                                                    tr(lang, "settings.llm_testing")
                                                } else {
                                                    tr(lang, "settings.mcp_client_test")
                                                },
                                            )
                                            .on_click(
                                                cx.listener(move |this, _, _, cx| {
                                                    this.request_test_mcp_client(&id_test, cx);
                                                }),
                                            ),
                                        )
                                        .child(
                                            compact_icon_button(
                                                ("mcp-client-edit", idx),
                                                AppIcon::Pencil,
                                                tr(lang, "common.edit"),
                                            )
                                            .on_click(
                                                cx.listener(move |this, _, window, cx| {
                                                    let existing = this
                                                        .data
                                                        .preferences
                                                        .mcp_clients
                                                        .iter()
                                                        .find(|c| c.id == id_edit)
                                                        .cloned();
                                                    if let Some(cfg) = existing {
                                                        this.open_mcp_client_editor(
                                                            Some(&cfg),
                                                            window,
                                                            cx,
                                                        );
                                                    }
                                                }),
                                            ),
                                        )
                                        .when(!cfg.approved_tools.is_empty(), |row| {
                                            row.child(
                                                compact_icon_button(
                                                    ("mcp-client-revoke", idx),
                                                    AppIcon::ShieldCheck,
                                                    tr(lang, "settings.mcp_client_revoke_grants"),
                                                )
                                                .on_click(cx.listener(move |this, _, _, cx| {
                                                    this.revoke_mcp_client_grants(&id_revoke, cx);
                                                })),
                                            )
                                        })
                                        .child(
                                            compact_danger_button(
                                                ("mcp-client-del", idx),
                                                AppIcon::Trash2,
                                                tr(lang, "common.delete"),
                                            )
                                            .on_click(
                                                cx.listener(move |this, _, _, cx| {
                                                    this.delete_mcp_client(&id_delete, cx);
                                                }),
                                            ),
                                        ),
                                ),
                        )
                        .child(settings_hint(target_preview))
                        .when_some(test_status, |item, (is_err, text)| {
                            item.child(
                                div()
                                    .text_xs()
                                    .text_color(if is_err { theme::red() } else { theme::green() })
                                    .child(text),
                            )
                        }),
                );
            }
            card = card.child(list);
        }

        card
    }

    fn render_command_assist_settings_card(&self, cx: &mut Context<Self>) -> Div {
        let lang = self.lang();
        let cmd = &self.data.preferences.command_assist;

        settings_card()
            .child(card_header(
                AppIcon::Sparkles,
                tr(lang, "settings.section_command_assist").to_owned(),
            ))
            .child(settings_hint(tr(lang, "settings.command_assist_subtitle")))
            .child(
                div()
                    .w_full()
                    .flex()
                    .flex_wrap()
                    .gap_2()
                    .child(
                        checkbox_button(
                            "cmd-assist-local-predict",
                            tr(lang, "settings.command_assist_local_predict"),
                            cmd.local_prediction_enabled,
                        )
                        .on_click(cx.listener(|this, _, _, cx| {
                            this.mutate_mcp_preferences(
                                |p| {
                                    p.command_assist.local_prediction_enabled =
                                        !p.command_assist.local_prediction_enabled;
                                },
                                cx,
                            );
                        })),
                    )
                    .child(
                        checkbox_button(
                            "cmd-assist-record-history",
                            tr(lang, "settings.command_assist_record_history"),
                            cmd.record_command_history,
                        )
                        .on_click(cx.listener(|this, _, _, cx| {
                            this.mutate_mcp_preferences(
                                |p| {
                                    p.command_assist.record_command_history =
                                        !p.command_assist.record_command_history;
                                },
                                cx,
                            );
                        })),
                    )
                    .child(
                        checkbox_button(
                            "cmd-assist-cross-host",
                            tr(lang, "settings.command_assist_cross_host_history"),
                            cmd.cross_host_history_enabled,
                        )
                        .on_click(cx.listener(|this, _, _, cx| {
                            this.mutate_mcp_preferences(
                                |p| {
                                    p.command_assist.cross_host_history_enabled =
                                        !p.command_assist.cross_host_history_enabled;
                                },
                                cx,
                            );
                            this.command_assist.invalidate_history_cache();
                        })),
                    )
                    .child(
                        checkbox_button(
                            "cmd-assist-nl-local",
                            tr(lang, "settings.command_assist_nl_local_detect"),
                            cmd.nl_local_detect_enabled,
                        )
                        .on_click(cx.listener(|this, _, _, cx| {
                            this.mutate_mcp_preferences(
                                |p| {
                                    p.command_assist.nl_local_detect_enabled =
                                        !p.command_assist.nl_local_detect_enabled;
                                },
                                cx,
                            );
                        })),
                    )
                    .child(
                        checkbox_button(
                            "cmd-assist-nl-online",
                            tr(lang, "settings.command_assist_nl_online_convert"),
                            cmd.nl_online_convert_enabled,
                        )
                        .on_click(cx.listener(|this, _, _, cx| {
                            this.mutate_mcp_preferences(
                                |p| {
                                    p.command_assist.nl_online_convert_enabled =
                                        !p.command_assist.nl_online_convert_enabled;
                                },
                                cx,
                            );
                        })),
                    )
                    .child(
                        checkbox_button(
                            "cmd-assist-prefix-egress",
                            tr(lang, "settings.command_assist_prefix_egress"),
                            cmd.llm_prediction_prefix_egress_enabled,
                        )
                        .on_click(cx.listener(|this, _, _, cx| {
                            this.mutate_mcp_preferences(
                                |p| {
                                    p.command_assist.llm_prediction_prefix_egress_enabled =
                                        !p.command_assist.llm_prediction_prefix_egress_enabled;
                                },
                                cx,
                            );
                        })),
                    )
                    .child(
                        checkbox_button(
                            "cmd-assist-include-ctx",
                            tr(lang, "settings.command_assist_include_context"),
                            cmd.nl_include_terminal_context,
                        )
                        .on_click(cx.listener(|this, _, _, cx| {
                            this.mutate_mcp_preferences(
                                |p| {
                                    p.command_assist.nl_include_terminal_context =
                                        !p.command_assist.nl_include_terminal_context;
                                },
                                cx,
                            );
                        })),
                    ),
            )
            .child(
                div()
                    .w_full()
                    .grid()
                    .grid_cols(3)
                    .gap_3()
                    .child(field(
                        tr(lang, "settings.command_assist_debounce_ms"),
                        &self.settings_mcp.cmd_debounce_ms,
                    ))
                    .child(field(
                        tr(lang, "settings.command_assist_context_lines"),
                        &self.settings_mcp.cmd_context_lines,
                    ))
                    .child(field(
                        tr(lang, "settings.command_assist_max_history"),
                        &self.settings_mcp.cmd_max_history,
                    )),
            )
            .child(
                div()
                    .w_full()
                    .flex()
                    .flex_wrap()
                    .items_center()
                    .gap_2()
                    .child(
                        primary_icon_button(
                            "save-cmd-assist-numeric",
                            AppIcon::Save,
                            tr(lang, "common.save"),
                        )
                        .on_click(cx.listener(|this, _, _, cx| {
                            this.save_command_assist_numeric_settings(cx);
                        })),
                    )
                    .child(
                        danger_icon_button(
                            "clear-cmd-assist-history",
                            AppIcon::Trash2,
                            tr(lang, "settings.command_assist_clear_history"),
                        )
                        .on_click(cx.listener(|this, _, _, cx| {
                            this.clear_all_command_history_action(cx);
                        })),
                    ),
            )
    }

    /// 渲染外部 MCP Client 独立 Stdio 启动确认窗与 JSON 敏感凭据导入确认窗。
    pub(crate) fn render_settings_mcp_overlays(
        &self,
        _window: &mut Window,
        cx: &mut Context<Self>,
    ) -> Option<Div> {
        let lang = self.lang();
        if let Some(pending) = &self.settings_mcp.pending_stdio_launch {
            let p = &pending.preview;
            let cwd_text = p
                .cwd
                .as_ref()
                .map(|c| c.display().to_string())
                .unwrap_or_else(|| "-".to_owned());
            let args_text = if p.args.is_empty() {
                "[]".to_owned()
            } else {
                serde_json::to_string(&p.args).unwrap_or_else(|_| p.args.join(" "))
            };
            let env_names: Vec<String> = p
                .plain_env_names
                .iter()
                .cloned()
                .chain(p.secret_env_names.iter().map(|k| format!("{k} (vault)")))
                .collect();
            let env_text = if env_names.is_empty() {
                "-".to_owned()
            } else {
                env_names.join(", ")
            };
            let detail = format!(
                "Server: {}\nExecutable: {}\nArgs: {}\nCWD: {}\nEnv vars: {}\nFingerprint: {}",
                p.server_name,
                p.resolved_command.display(),
                args_text,
                cwd_text,
                env_text,
                p.fingerprint
            );
            return Some(
                div()
                    .absolute()
                    .inset_0()
                    .bg(rgba(0x000000a0))
                    .flex()
                    .items_center()
                    .justify_center()
                    .child(
                        div()
                            .w(px(580.))
                            .max_h(px(640.))
                            .p_6()
                            .flex()
                            .flex_col()
                            .gap_4()
                            .bg(theme::panel())
                            .border_1()
                            .border_color(theme::border())
                            .rounded_xl()
                            .child(card_header(
                                AppIcon::TriangleAlert,
                                tr(lang, "settings.mcp_client_launch_confirm_title").to_owned(),
                            ))
                            .child(div().text_sm().text_color(theme::muted()).child(
                                tr(lang, "settings.mcp_client_launch_confirm_desc").to_owned(),
                            ))
                            .child(
                                div()
                                    .w_full()
                                    .p_3()
                                    .rounded_lg()
                                    .bg(theme::background())
                                    .border_1()
                                    .border_color(theme::subtle_border())
                                    .font_family("Consolas")
                                    .text_xs()
                                    .text_color(theme::text())
                                    .child(detail),
                            )
                            .child(
                                div()
                                    .w_full()
                                    .flex()
                                    .justify_end()
                                    .gap_2()
                                    .child(
                                        icon_button(
                                            "reject-stdio-launch",
                                            AppIcon::Close,
                                            tr(lang, "common.cancel"),
                                        )
                                        .on_click(
                                            cx.listener(|this, _, _, cx| {
                                                this.confirm_pending_stdio_launch(false, cx);
                                            }),
                                        ),
                                    )
                                    .child(
                                        primary_icon_button(
                                            "approve-stdio-launch",
                                            AppIcon::Check,
                                            tr(lang, "common.confirm"),
                                        )
                                        .on_click(
                                            cx.listener(|this, _, _, cx| {
                                                this.confirm_pending_stdio_launch(true, cx);
                                            }),
                                        ),
                                    ),
                            ),
                    ),
            );
        }

        if let Some(item) = self.settings_mcp.pending_import_items.front() {
            let findings_text = item
                .sensitive_findings
                .iter()
                .map(|f| format!("• {:?} [{}]: {}", f.location, f.field_name, f.detail))
                .collect::<Vec<_>>()
                .join("\n");
            let detail = format!("Server: {}\n{}", item.config.name, findings_text);
            return Some(
                div()
                    .absolute()
                    .inset_0()
                    .bg(rgba(0x000000a0))
                    .flex()
                    .items_center()
                    .justify_center()
                    .child(
                        div()
                            .w(px(580.))
                            .max_h(px(640.))
                            .p_6()
                            .flex()
                            .flex_col()
                            .gap_4()
                            .bg(theme::panel())
                            .border_1()
                            .border_color(theme::border())
                            .rounded_xl()
                            .child(card_header(
                                AppIcon::Lock,
                                tr(lang, "settings.mcp_client_import_secret_title").to_owned(),
                            ))
                            .child(div().text_sm().text_color(theme::muted()).child(
                                tr(lang, "settings.mcp_client_import_secret_desc").to_owned(),
                            ))
                            .child(
                                div()
                                    .w_full()
                                    .p_3()
                                    .rounded_lg()
                                    .bg(theme::background())
                                    .border_1()
                                    .border_color(theme::subtle_border())
                                    .font_family("Consolas")
                                    .text_xs()
                                    .text_color(theme::text())
                                    .child(detail),
                            )
                            .child(
                                div()
                                    .w_full()
                                    .flex()
                                    .justify_end()
                                    .gap_2()
                                    .child(
                                        danger_icon_button(
                                            "reject-import-secret-item",
                                            AppIcon::Close,
                                            tr(lang, "settings.mcp_client_import_reject"),
                                        )
                                        .on_click(
                                            cx.listener(|this, _, _, cx| {
                                                this.resolve_pending_import_item(false, cx);
                                            }),
                                        ),
                                    )
                                    .child(
                                        primary_icon_button(
                                            "store-import-secret-item",
                                            AppIcon::Lock,
                                            tr(lang, "settings.mcp_client_import_store_vault"),
                                        )
                                        .on_click(
                                            cx.listener(|this, _, _, cx| {
                                                this.resolve_pending_import_item(true, cx);
                                            }),
                                        ),
                                    ),
                            ),
                    ),
            );
        }

        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use core_model::{BuiltinAssistantPolicy, ExternalMcpServerPolicy, WorkspaceData};
    use std::prelude::v1::test;

    fn open_test_store(path: std::path::PathBuf) -> Store {
        let store = Store::open(path).unwrap();
        #[cfg(not(windows))]
        let store = {
            use std::sync::{Arc, Mutex};
            use workspace_store::{KeyLookup, MasterKey, MasterKeyProvider};
            #[derive(Default)]
            struct TestKeyring(Mutex<Option<MasterKey>>);
            impl MasterKeyProvider for TestKeyring {
                fn load_key(&self) -> anyhow::Result<KeyLookup> {
                    Ok(match self.0.lock().unwrap().as_ref() {
                        Some(key) => KeyLookup::Found(key.clone()),
                        None => KeyLookup::NotFound,
                    })
                }
                fn store_key(&self, key: &MasterKey) -> anyhow::Result<()> {
                    *self.0.lock().unwrap() = Some(key.clone());
                    Ok(())
                }
            }
            store.with_key_provider(Arc::new(TestKeyring::default()))
        };
        store
    }

    #[test]
    fn llm_settings_save_binds_scope_and_changing_base_url_unbinds_key_and_egress_scope() {
        let dir = tempfile::TempDir::new().unwrap();
        let store = open_test_store(dir.path().join("workspace.db"));

        // 1. 首次保存 HTTPS Base URL + API Key：正确绑定 CredentialEndpointScope
        let first = apply_llm_settings_save(
            &store,
            &LlmConfig::default(),
            "https://api.openai.com/v1",
            "gpt-4o",
            "gpt-4o-mini",
            "sk-live-secret-1234",
            "60",
            "8",
            "4",
            "16",
            "65536",
            "180",
        )
        .unwrap();
        assert!(first.updated_llm.has_saved_api_key);
        assert!(first.updated_llm.api_key_scope_matches());
        assert!(!first.scope_mismatch_unbound);
        assert!(!first.plaintext_http_warning);

        let scope1 = CredentialEndpointScope::from_url("https://api.openai.com/v1").unwrap();
        let stored_key = store
            .load_scoped_secret(LLM_API_KEY_SECRET_KEY, Some(&scope1))
            .unwrap()
            .expect("API key must be saved with bound scope");
        assert_eq!(stored_key.as_str(), "sk-live-secret-1234");

        // 2. 修改 Base URL 到非环回 HTTP（未重新填写 API Key）：
        // 必须立即解绑旧 api_key_bound_scope、触发 scope_mismatch_unbound、清空外发确认并给出明文警告
        let second = apply_llm_settings_save(
            &store,
            &first.updated_llm,
            "http://llm.internal.example:8080/v1",
            "gpt-4o",
            "gpt-4o-mini",
            "",
            "60",
            "8",
            "4",
            "16",
            "65536",
            "180",
        )
        .unwrap();
        assert!(second.updated_llm.has_saved_api_key);
        assert!(second.updated_llm.api_key_bound_scope.is_none());
        assert!(!second.updated_llm.api_key_scope_matches());
        assert!(second.scope_mismatch_unbound);
        assert!(second.clear_command_assist_egress);
        assert!(second.plaintext_http_warning);

        // 用新 Scope 读取旧 Key 必须被加密凭据库拒绝（ScopeMismatch）
        let scope2 =
            CredentialEndpointScope::from_url("http://llm.internal.example:8080/v1").unwrap();
        assert!(
            store
                .load_scoped_secret(LLM_API_KEY_SECRET_KEY, Some(&scope2))
                .is_err()
        );

        // 3. 环回 HTTP 不触发非环回明文警告，且清除 API Key 后状态归零
        assert!(!is_non_loopback_plaintext_http("http://127.0.0.1:11434/v1"));
        assert!(!is_non_loopback_plaintext_http("http://localhost:11434/v1"));
        assert!(is_non_loopback_plaintext_http("http://10.0.0.5:8080/v1"));

        let mut cleared = second.updated_llm;
        clear_saved_llm_api_key(&store, &mut cleared).unwrap();
        assert!(!cleared.has_saved_api_key);
        assert!(cleared.api_key_bound_scope.is_none());
        assert!(
            store
                .load_scoped_secret(LLM_API_KEY_SECRET_KEY, Some(&scope1))
                .unwrap()
                .is_none()
        );
    }

    #[test]
    fn mcp_settings_three_way_merge_preserves_independent_policies_and_client_configs() {
        let base = WorkspaceData::default();

        // 本地窗口修改内置助手策略与命令辅助配置
        let mut local = base.clone();
        local.preferences.builtin_assistant_policy = BuiltinAssistantPolicy {
            allow_builtin_tools: true,
            allow_write_tools: true,
            allow_cross_host_read: true,
            allow_sftp_read: true,
            allow_sftp_write: false,
            allow_snippet_content_read: false,
        };
        local.preferences.command_assist.nl_online_convert_enabled = true;
        local.preferences.mcp_clients.push(McpClientServerConfig {
            id: "mcp-local".into(),
            name: "LocalDocs".into(),
            enabled: false,
            transport: McpClientTransport::Stdio,
            command: "npx".into(),
            ..McpClientServerConfig::default()
        });

        // 远端窗口同时修改外部 MCP Server 策略与另一项外部 MCP 客户端
        let mut remote = base.clone();
        remote.preferences.mcp_server.enabled = true;
        remote.preferences.mcp_server.port = 39420;
        remote.preferences.mcp_server.external_policy = ExternalMcpServerPolicy {
            allow_write_tools: false,
            allow_cross_session_read: true,
            allow_sftp_read: false,
            allow_sftp_write: false,
            allow_snippet_content_read: false,
        };
        remote.preferences.mcp_clients.push(McpClientServerConfig {
            id: "mcp-remote".into(),
            name: "RemoteGit".into(),
            enabled: false,
            transport: McpClientTransport::StreamableHttp,
            url: "https://git-mcp.example.test/mcp".into(),
            ..McpClientServerConfig::default()
        });

        let merged = workspace_store::merge_workspace(&base, &local, &remote).unwrap();
        // 内置策略与外部 MCP 策略完全隔离并同时保留
        assert!(
            merged
                .preferences
                .builtin_assistant_policy
                .allow_cross_host_read
        );
        assert!(merged.preferences.builtin_assistant_policy.allow_sftp_read);
        assert!(merged.preferences.mcp_server.enabled);
        assert_eq!(merged.preferences.mcp_server.port, 39420);
        assert!(
            merged
                .preferences
                .mcp_server
                .external_policy
                .allow_cross_session_read
        );
        assert!(
            !merged
                .preferences
                .mcp_server
                .external_policy
                .allow_write_tools
        );
        assert!(merged.preferences.command_assist.nl_online_convert_enabled);
        assert_eq!(merged.preferences.mcp_clients.len(), 2);
        assert!(
            merged
                .preferences
                .mcp_clients
                .iter()
                .any(|c| c.id == "mcp-local")
        );
        assert!(
            merged
                .preferences
                .mcp_clients
                .iter()
                .any(|c| c.id == "mcp-remote")
        );
    }

    #[test]
    fn mcp_client_import_with_secrets_transfers_to_vault_and_forces_disabled() {
        let dir = tempfile::TempDir::new().unwrap();
        let store = open_test_store(dir.path().join("workspace.db"));

        let raw_json = r#"{
            "servers": {
                "prod-http": {
                    "type": "http",
                    "url": "https://mcp.example.test/v1/mcp",
                    "headers": {
                        "Authorization": "Bearer super-secret-import-token"
                    }
                },
                "bad-var": {
                    "type": "stdio",
                    "command": "npx",
                    "args": ["${workspaceFolder}"]
                }
            }
        }"#;

        let report = parse_mcp_import_json(raw_json).unwrap();
        // 包含 ${workspaceFolder} 的条目被明确拒绝导入
        assert_eq!(report.rejected_entries.len(), 1);
        assert_eq!(report.rejected_entries[0].name, "bad-var");

        // 检出敏感 Authorization 头：拒绝明文导入，确认转存后写入凭据库且强制 enabled = false
        assert_eq!(report.items.len(), 1);
        let item = &report.items[0];
        assert!(item.has_sensitive_findings());
        assert!(finalize_import_item(item, false).is_err());

        let finalized = finalize_import_item(item, true).unwrap();
        assert!(!finalized.config.enabled);
        assert!(finalized.config.has_saved_auth_token);
        assert!(finalized.config.headers.is_empty());
        assert!(!finalized.secrets_to_store.is_empty());

        for (key, scope, secret) in &finalized.secrets_to_store {
            store
                .save_scoped_secret(key, scope.as_ref(), secret.as_str())
                .unwrap();
        }
        let exported =
            export_mcp_configs_json(&[finalized.config], McpConfigJsonFormat::VsCodeServers)
                .unwrap();
        assert!(!exported.contains("super-secret-import-token"));

        let claude_snip = build_claude_mcp_server_snippet(38420, "tok-demo");
        assert!(claude_snip.contains("\"mcpServers\""));
        assert!(claude_snip.contains("http://127.0.0.1:38420/mcp"));
        let vscode_snip = build_vscode_mcp_server_snippet(38420, "tok-demo");
        assert!(vscode_snip.contains("\"servers\""));
        assert!(vscode_snip.contains("\"type\": \"http\""));
    }
}
