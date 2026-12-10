use crate::{
    AppShellController,
    assistant::AssistantState,
    files::FilesState,
    hosts::HostEditor,
    icons::{AppIcon, BRAND_LOGO_PATH, icon},
    library::LibraryEditor,
    mcp_bridge::{
        ApprovalConsumeError, ApprovalTicket, BackendSessionInfo, McpGateway, McpRealBackend,
        McpUiDirectExecutor, McpUiRequest, WriteOutcomePayload, WriteOutcomeState,
    },
    terminal::{TerminalView, monitor_ui::ResourceMonitorView},
    theme,
    updater::{self, UpdateCheckOutcome},
    widgets::*,
};
use core_model::{
    AuditEvent, Host, HostProtocol, Preferences, ThemePreference, WorkspaceData,
    i18n::{Lang, audit_action_label, audit_outcome_label, display_group_name, tr},
};
use gpui::{prelude::*, *};
use gpui_component::input::{Enter as InputEnter, Input, InputEvent, InputState};
use nebulaterm_ai::{RiskLevel, RiskReason};
use ssh_transport::{
    AskpassSecret, PendingHostKeyPrompt, RdpSessionHandle, SerialParams, SerialSession, SftpClient,
    TelnetSession, TerminalSession,
};
use std::collections::{HashMap, HashSet, VecDeque};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::mpsc::{self, Receiver};
use std::time::{Duration, Instant};
use workspace_store::{CredentialAction, OwnedCredentialAction, Store};
use zeroize::Zeroize;

/// 主页面顶部提示消息自动消失时长（30 秒）。
const NOTICE_AUTO_DISMISS_AFTER: Duration = Duration::from_secs(30);
/// 审计日志每页游标拉取条数。
pub(crate) const AUDIT_PAGE_SIZE: usize = 200;
const TERMINAL_CMD_CONTEXT: &str = "TerminalCommandInput";
const CMD_CTX: &str = "TerminalCommandInput > Input";
const CMD_ASSIST_POPOVER_CTX: &str = "CmdAssistPopoverOpen";
const CMD_ASSIST_INLINE_CTX: &str = "CmdAssistInlineReady";
const CMD_ASSIST_ACTIVE_CTX: &str = "CmdAssistActive";
const CMD_ASSIST_POPOVER_INPUT_CTX: &str = "CmdAssistPopoverOpen > Input";
const CMD_ASSIST_INLINE_INPUT_CTX: &str = "CmdAssistInlineReady > Input";
const CMD_ASSIST_ACTIVE_INPUT_CTX: &str = "CmdAssistActive > Input";
const TERMINAL_PWD_CONTEXT: &str = "TerminalPasswordInput";
const PWD_CTX: &str = "TerminalPasswordInput > Input";
pub(crate) const ASSISTANT_CMD_CONTEXT: &str = "AssistantCommandInput";
const AI_CMD_CTX: &str = "AssistantCommandInput > Input";

actions!(
    workspace,
    [
        FocusHosts,
        NewLocalTerminal,
        NewWindow,
        ToggleAssistant,
        CloseTerminal,
        NextTerminal,
        SendTerminalCommand,
        PasteTerminalCommand,
        SendTerminalPassword,
        PasteTerminalPassword,
        ReviewAssistantCommand,
        PasteAssistantCommand,
        CmdAssistAccept,
        CmdAssistAcceptInline,
        CmdAssistSelectPrev,
        CmdAssistSelectNext,
        CmdAssistDismiss,
        CmdAssistConvertNl
    ]
);

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Page {
    Hosts,
    Keys,
    Snippets,
    Forwards,
    Activity,
    Settings,
    Terminal,
}

pub struct SessionTab {
    pub id: String,
    pub label: String,
    pub host: Option<Host>,
    pub terminal: Entity<TerminalView>,
    pub connection_generation: u64,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CommandTarget {
    pub session_id: String,
    pub label: String,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CommandRequestSource {
    QuickBar,
    BottomBroadcast,
    LibrarySnippet,
    AssistantReviewed,
}

#[derive(Clone)]
pub enum Confirmation {
    DeleteHost(String),
    ImportWorkspace {
        source: String,
        import: std::sync::Arc<workspace_store::WorkspaceImport>,
    },
    MigrateDataDir {
        target_dir: PathBuf,
        target_has_existing_db: bool,
    },
    SendCommand {
        targets: Vec<CommandTarget>,
        is_broadcast: bool,
        command: String,
        snippet_id: Option<String>,
        source: CommandRequestSource,
    },
    TrustHostKey {
        request_id: String,
        session_id: String,
        host_id: Option<String>,
        host_label: String,
        target: String,
        prompt: String,
    },
    McpApproval {
        ticket_id: String,
        is_external_mcp: bool,
        is_read_authorization: bool,
        target_label: String,
        sftp_endpoint: Option<String>,
        sftp_allowed_roots: Vec<String>,
        tool_name: String,
        args_summary: String,
        risk_level: RiskLevel,
        risk_reasons: Vec<RiskReason>,
        is_sftp_write: bool,
    },
}

#[derive(Clone, Debug)]
struct SessionTargetDescriptor<'a> {
    id: &'a str,
    label: &'a str,
    host: Option<&'a Host>,
}

enum CommandTriggerDecision {
    DirectUnicast { session_id: String, payload: String },
    RequireConfirmation(Confirmation),
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct ConfirmedDispatchOutcome {
    sent: usize,
    skipped_closed: usize,
    failed: usize,
    first_error: Option<String>,
    clear_bottom_input: bool,
    notice: String,
    notice_error: bool,
    audit_action: Option<&'static str>,
    audit_host_id: Option<String>,
    audit_detail: Option<String>,
    audit_outcome: Option<&'static str>,
}

fn build_mcp_approval_confirmation_for_ticket(
    ticket: &ApprovalTicket,
    sessions: &[SessionTargetDescriptor<'_>],
    hosts: &[Host],
    lang: Lang,
) -> Confirmation {
    let target_label = if let Some(display) = ticket
        .target_display
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        display.to_owned()
    } else if let Some(snap) = &ticket.frozen_sftp_host {
        format!("{} · {}", snap.label, snap.endpoint_display())
    } else if let Some(sid) = &ticket.target_session_id {
        sessions
            .iter()
            .find(|t| t.id == sid)
            .map(|t| format!("{} ({sid})", t.label))
            .unwrap_or_else(|| sid.clone())
    } else if let Some(hid) = &ticket.target_host_id {
        hosts
            .iter()
            .find(|h| &h.id == hid)
            .map(|h| {
                format!(
                    "{} ({hid})",
                    format_session_target_label(&h.label, Some(h), lang)
                )
            })
            .unwrap_or_else(|| hid.clone())
    } else {
        tr(lang, "terminal.local_terminal").to_owned()
    };

    let (sftp_endpoint, sftp_allowed_roots) = match &ticket.frozen_sftp_host {
        Some(snap) => (
            Some(snap.endpoint_display()),
            snap.ai_sftp_allowed_roots.clone(),
        ),
        None => (None, Vec::new()),
    };

    Confirmation::McpApproval {
        ticket_id: ticket.ticket_id.clone(),
        is_external_mcp: ticket.caller.is_external_mcp(),
        is_read_authorization: ticket.is_read_authorization(),
        target_label,
        sftp_endpoint,
        sftp_allowed_roots,
        tool_name: ticket.tool_name.clone(),
        args_summary: ticket.args_display.clone(),
        risk_level: ticket.risk_assessment.level,
        risk_reasons: ticket.risk_assessment.reasons.clone(),
        is_sftp_write: ticket.tool_name == "sftp_write_file",
    }
}

#[allow(clippy::too_many_arguments)]
fn format_mcp_approval_confirmation_dialog(
    is_external_mcp: bool,
    is_read_authorization: bool,
    target_label: &str,
    sftp_endpoint: Option<&str>,
    sftp_allowed_roots: &[String],
    tool_name: &str,
    args_summary: &str,
    risk_level: RiskLevel,
    risk_reasons: &[RiskReason],
    is_sftp_write: bool,
    lang: Lang,
) -> (
    &'static str,
    String,
    Option<String>,
    AppIcon,
    bool,
    &'static str,
    &'static str,
) {
    let caller_text = if is_external_mcp {
        tr(lang, "mcp.approval_caller_external")
    } else {
        tr(lang, "mcp.approval_caller_assistant")
    };
    let risk_text = match risk_level {
        RiskLevel::ReadOnlyHint => tr(lang, "mcp.risk_read_only_hint"),
        RiskLevel::StandardOrUnknown => tr(lang, "mcp.risk_standard_unknown"),
        RiskLevel::HighRisk => tr(lang, "mcp.risk_high"),
    };
    let mut desc_lines = vec![
        caller_text.to_owned(),
        format!("{}: {target_label}", tr(lang, "mcp.approval_target")),
    ];
    if let Some(endpoint) = sftp_endpoint {
        desc_lines.push(format!(
            "{}: {endpoint}",
            tr(lang, "mcp.approval_sftp_target_endpoint")
        ));
        if !sftp_allowed_roots.is_empty() {
            desc_lines.push(format!(
                "{}: {}",
                tr(lang, "host.sftp_roots_count_prefix"),
                sftp_allowed_roots.join(", ")
            ));
        }
    }
    desc_lines.push(format!("{}: {tool_name}", tr(lang, "mcp.approval_tool")));
    desc_lines.push(risk_text.to_owned());
    for reason in risk_reasons {
        desc_lines.push(format!("• [{}] {}", reason.code, reason.message));
    }
    if is_read_authorization {
        desc_lines.push(String::new());
        desc_lines.push(tr(lang, "mcp.approval_read_scope_hint").to_owned());
    }
    if sftp_endpoint.is_some() {
        desc_lines.push(String::new());
        desc_lines.push(tr(lang, "mcp.approval_sftp_immutable_hint").to_owned());
    }
    if is_sftp_write {
        desc_lines.push(String::new());
        desc_lines.push(tr(lang, "mcp.sftp_semantics_notice").to_owned());
    }
    let is_high = risk_level == RiskLevel::HighRisk;
    let title = if is_read_authorization {
        tr(lang, "mcp.approval_read_title")
    } else {
        tr(lang, "mcp.approval_title")
    };
    let approve_label = if is_read_authorization {
        tr(lang, "mcp.approval_approve_once")
    } else {
        tr(lang, "mcp.approval_approve")
    };
    (
        title,
        desc_lines.join("\n"),
        Some(format!(
            "{}:\n{args_summary}",
            tr(lang, "mcp.approval_args")
        )),
        if is_high {
            AppIcon::TriangleAlert
        } else {
            AppIcon::ShieldCheck
        },
        is_high,
        tr(lang, "mcp.approval_reject"),
        approve_label,
    )
}

fn format_session_target_label(tab_label: &str, host: Option<&Host>, lang: Lang) -> String {
    if let Some(host) = host {
        if host.protocol.requires_network_endpoint() {
            format!("{} · {}:{}", host.label, host.destination(), host.port)
        } else {
            format!("{} · {}", host.label, host.destination())
        }
    } else if !tab_label.trim().is_empty() {
        tab_label.to_owned()
    } else {
        tr(lang, "terminal.local_computer").into()
    }
}

fn build_single_command_confirmation(
    sessions: &[SessionTargetDescriptor<'_>],
    active_session: Option<usize>,
    command: String,
    snippet_id: Option<String>,
    source: CommandRequestSource,
    lang: Lang,
) -> Result<Confirmation, String> {
    crate::terminal::format_command_payload(&command, lang).map_err(|err| err.to_string())?;
    let Some(tab) = active_session.and_then(|i| sessions.get(i)) else {
        return Err(tr(lang, "terminal.open_session_first").into());
    };
    Ok(Confirmation::SendCommand {
        targets: vec![CommandTarget {
            session_id: tab.id.to_owned(),
            label: format_session_target_label(tab.label, tab.host, lang),
        }],
        is_broadcast: false,
        command,
        snippet_id,
        source,
    })
}

fn build_broadcast_command_confirmation(
    sessions: &[SessionTargetDescriptor<'_>],
    command: String,
    snippet_id: Option<String>,
    source: CommandRequestSource,
    lang: Lang,
) -> Result<Confirmation, String> {
    crate::terminal::format_command_payload(&command, lang).map_err(|err| err.to_string())?;
    if sessions.is_empty() {
        return Err(tr(lang, "terminal.open_session_first").into());
    }
    let targets = sessions
        .iter()
        .map(|tab| CommandTarget {
            session_id: tab.id.to_owned(),
            label: format_session_target_label(tab.label, tab.host, lang),
        })
        .collect();
    Ok(Confirmation::SendCommand {
        targets,
        is_broadcast: true,
        command,
        snippet_id,
        source,
    })
}

/// 终端快捷命令栏触发决策：无论单播或广播、单行或多行，一律先弹出目标核对确认窗。
fn plan_quick_bar_command(
    sessions: &[SessionTargetDescriptor<'_>],
    active_session: Option<usize>,
    broadcast_mode: bool,
    command: String,
    snippet_id: Option<String>,
    lang: Lang,
) -> Result<CommandTriggerDecision, String> {
    let confirm = if broadcast_mode {
        build_broadcast_command_confirmation(
            sessions,
            command,
            snippet_id,
            CommandRequestSource::QuickBar,
            lang,
        )?
    } else {
        build_single_command_confirmation(
            sessions,
            active_session,
            command,
            snippet_id,
            CommandRequestSource::QuickBar,
            lang,
        )?
    };
    Ok(CommandTriggerDecision::RequireConfirmation(confirm))
}

/// 底栏命令输入框触发决策：单播保留直发并单次构造载荷；开启广播时一律先弹出目标核对确认窗。
fn plan_bottom_input_command(
    sessions: &[SessionTargetDescriptor<'_>],
    active_session: Option<usize>,
    broadcast_mode: bool,
    command: String,
    lang: Lang,
) -> Result<CommandTriggerDecision, String> {
    if broadcast_mode {
        let confirm = build_broadcast_command_confirmation(
            sessions,
            command,
            None,
            CommandRequestSource::BottomBroadcast,
            lang,
        )?;
        return Ok(CommandTriggerDecision::RequireConfirmation(confirm));
    }
    let payload =
        crate::terminal::format_command_payload(&command, lang).map_err(|err| err.to_string())?;
    let Some(tab) = active_session.and_then(|i| sessions.get(i)) else {
        return Err(tr(lang, "terminal.open_session_first").into());
    };
    Ok(CommandTriggerDecision::DirectUnicast {
        session_id: tab.id.to_owned(),
        payload,
    })
}

fn format_send_command_confirmation_dialog(
    targets: &[CommandTarget],
    is_broadcast: bool,
    command: &str,
    lang: Lang,
) -> (&'static str, String, Option<String>, &'static str) {
    if is_broadcast {
        let header = match lang {
            Lang::Zh => format!(
                "{}（共 {} {}）：",
                tr(lang, "confirm.broadcast_targets"),
                targets.len(),
                tr(lang, "confirm.broadcast_sessions_unit")
            ),
            Lang::En => format!(
                "{} ({} {}):",
                tr(lang, "confirm.broadcast_targets"),
                targets.len(),
                tr(lang, "confirm.broadcast_sessions_unit")
            ),
        };
        let target_list = targets
            .iter()
            .map(|target| format!("  - {}", target.label))
            .collect::<Vec<_>>()
            .join("\n");
        (
            tr(lang, "confirm.broadcast_title"),
            format!(
                "{header}\n{target_list}\n\n{}",
                tr(lang, "confirm.broadcast_warning")
            ),
            Some(command.to_owned()),
            tr(lang, "confirm.broadcast_confirm"),
        )
    } else {
        let label = targets
            .first()
            .map(|target| target.label.as_str())
            .unwrap_or("");
        (
            tr(lang, "confirm.send_title"),
            format!(
                "{}: {label}\n\n{}",
                tr(lang, "confirm.send_target"),
                tr(lang, "confirm.send_warning")
            ),
            Some(command.to_owned()),
            tr(lang, "common.confirm"),
        )
    }
}

fn dispatch_confirmed_command(
    targets: &[CommandTarget],
    is_broadcast: bool,
    command: &str,
    snippet_id: Option<&str>,
    source: CommandRequestSource,
    lang: Lang,
    mut try_send_by_id: impl FnMut(&str, &[u8]) -> Option<Result<Option<String>, String>>,
) -> ConfirmedDispatchOutcome {
    let payload = match crate::terminal::format_command_payload(command, lang) {
        Ok(payload) => payload,
        Err(err) => {
            return ConfirmedDispatchOutcome {
                sent: 0,
                skipped_closed: 0,
                failed: 0,
                first_error: Some(err.to_string()),
                clear_bottom_input: false,
                notice: err.to_string(),
                notice_error: true,
                audit_action: None,
                audit_host_id: None,
                audit_detail: None,
                audit_outcome: None,
            };
        }
    };
    let mut sent = 0usize;
    let mut skipped_closed = 0usize;
    let mut failed = 0usize;
    let mut first_error = None;
    let mut single_host_id = None;
    for target in targets {
        match try_send_by_id(&target.session_id, payload.as_bytes()) {
            None => skipped_closed += 1,
            Some(Ok(host_id)) => {
                sent += 1;
                if single_host_id.is_none() {
                    single_host_id = host_id;
                }
            }
            Some(Err(error)) => {
                failed += 1;
                if first_error.is_none() {
                    first_error = Some(error);
                }
            }
        }
    }
    if !is_broadcast {
        if sent > 0 {
            let label = targets
                .first()
                .map(|target| target.label.as_str())
                .unwrap_or("");
            return ConfirmedDispatchOutcome {
                sent,
                skipped_closed,
                failed,
                first_error,
                clear_bottom_input: false,
                notice: tr(lang, "terminal.cmd_sent").into(),
                notice_error: false,
                audit_action: Some("command.send"),
                audit_host_id: single_host_id,
                audit_detail: Some(command_audit_detail(label, snippet_id)),
                audit_outcome: Some("sent to terminal; verify output"),
            };
        }
        if failed > 0 {
            return ConfirmedDispatchOutcome {
                sent,
                skipped_closed,
                failed,
                first_error: first_error.clone(),
                clear_bottom_input: false,
                notice: format!(
                    "{}: {}",
                    tr(lang, "terminal.cmd_not_sent"),
                    first_error.unwrap_or_default()
                ),
                notice_error: true,
                audit_action: None,
                audit_host_id: None,
                audit_detail: None,
                audit_outcome: None,
            };
        }
        return ConfirmedDispatchOutcome {
            sent,
            skipped_closed,
            failed,
            first_error,
            clear_bottom_input: false,
            notice: tr(lang, "terminal.session_closed_err").into(),
            notice_error: true,
            audit_action: None,
            audit_host_id: None,
            audit_detail: None,
            audit_outcome: None,
        };
    }

    if sent == 0 && failed == 0 {
        return ConfirmedDispatchOutcome {
            sent,
            skipped_closed,
            failed,
            first_error,
            clear_bottom_input: false,
            notice: tr(lang, "broadcast.all_targets_closed").into(),
            notice_error: true,
            audit_action: None,
            audit_host_id: None,
            audit_detail: None,
            audit_outcome: None,
        };
    }

    if sent > 0 {
        let summary = if skipped_closed > 0 {
            format!("broadcast ({sent} sent, {skipped_closed} closed skipped)")
        } else {
            format!("broadcast ({sent} sessions)")
        };
        let notice = match (lang, skipped_closed > 0, failed > 0) {
            (Lang::Zh, false, false) => format!("已广播至 {sent} 个终端会话。"),
            (Lang::En, false, false) => format!("Broadcast sent to {sent} session(s)."),
            (Lang::Zh, true, false) => {
                format!("已广播至 {sent} 个终端会话，跳过 {skipped_closed} 个已关闭会话。")
            }
            (Lang::En, true, false) => format!(
                "Broadcast sent to {sent} session(s); skipped {skipped_closed} closed session(s)."
            ),
            (Lang::Zh, false, true) => {
                format!("已广播至 {sent} 个终端会话，{failed} 个失败。")
            }
            (Lang::En, false, true) => {
                format!("Broadcast sent to {sent} session(s); {failed} failed.")
            }
            (Lang::Zh, true, true) => format!(
                "已广播至 {sent} 个终端会话，跳过 {skipped_closed} 个已关闭会话，{failed} 个失败。"
            ),
            (Lang::En, true, true) => format!(
                "Broadcast sent to {sent} session(s); skipped {skipped_closed} closed session(s); {failed} failed."
            ),
        };
        return ConfirmedDispatchOutcome {
            sent,
            skipped_closed,
            failed,
            first_error,
            clear_bottom_input: source == CommandRequestSource::BottomBroadcast,
            notice,
            notice_error: failed > 0,
            audit_action: Some("command.broadcast"),
            audit_host_id: None,
            audit_detail: Some(command_audit_detail(&summary, snippet_id)),
            audit_outcome: Some("sent to open sessions"),
        };
    }

    let notice = match (lang, skipped_closed > 0) {
        (Lang::Zh, true) => {
            format!("广播失败：{failed} 个终端发送失败，跳过 {skipped_closed} 个已关闭会话。")
        }
        (Lang::En, true) => format!(
            "Broadcast failed: {failed} session(s) failed; skipped {skipped_closed} closed session(s)."
        ),
        (Lang::Zh, false) => format!("广播失败：{failed} 个终端发送失败。"),
        (Lang::En, false) => format!("Broadcast failed: {failed} session(s) failed."),
    };
    ConfirmedDispatchOutcome {
        sent,
        skipped_closed,
        failed,
        first_error,
        clear_bottom_input: false,
        notice,
        notice_error: true,
        audit_action: None,
        audit_host_id: None,
        audit_detail: None,
        audit_outcome: None,
    }
}

enum PendingConnectResult {
    Telnet {
        host: Host,
        result: anyhow::Result<TelnetSession>,
    },
    Rdp {
        host: Host,
        result: anyhow::Result<RdpSessionHandle>,
    },
}

#[derive(Clone, PartialEq, Eq)]
pub struct ExitPromptState {
    pub dirty_count: usize,
    pub file_name: String,
    pub host_label: String,
    pub remote_path: String,
    pub is_single_window: bool,
    pub is_update_install: bool,
    pub saving: bool,
}

#[derive(Clone, PartialEq, Eq)]
pub enum ExitOverlayState {
    PrimaryPrompt(ExitPromptState),
    FrozenWaiting {
        primary_window_id: u64,
        is_update_install: bool,
        saving: bool,
    },
}

struct DropUploadResult {
    host_id: String,
    host_label: String,
    remote_dir: String,
    uploaded: usize,
    error: Option<String>,
}

pub struct Workspace {
    focus: FocusHandle,
    pub store: Store,
    pub data: WorkspaceData,
    pub base_data: WorkspaceData,
    pub conflict_pending: Option<WorkspaceData>,
    conflict_pending_credential: Option<OwnedCredentialAction>,
    stale_after_failed_merge: bool,
    pub data_dir: PathBuf,
    pub page: Page,
    pub search: Entity<InputState>,
    pub group_filter: Option<String>,
    pub new_group_open: bool,
    pub new_group_workspace_dir: Option<PathBuf>,
    pub new_group_input: Entity<InputState>,
    pub new_group_error: String,
    pub favorites_only: bool,
    pub list_view: bool,
    pub host_editor: Option<HostEditor>,
    pub library_editor: Option<LibraryEditor>,
    pub sessions: Vec<SessionTab>,
    pub active_session: Option<usize>,
    pub split_session: Option<usize>,
    pub confirmation: Option<Confirmation>,
    host_key_responders: HashMap<String, PendingHostKeyPrompt>,
    queued_host_key_prompts: VecDeque<Confirmation>,
    window_id: u64,
    mcp_backend: Option<Arc<McpRealBackend>>,
    mcp_gateway: Option<Arc<McpGateway<McpRealBackend>>>,
    mcp_ui_rx: Option<Receiver<McpUiRequest>>,
    queued_mcp_approvals: VecDeque<Confirmation>,
    pub notice: String,
    pub notice_error: bool,
    notice_expires_at: Option<Instant>,
    pub ai_visible: bool,
    pub assistant: AssistantState,
    pub(crate) command_assist: crate::command_assist::CommandAssistState,
    pub(crate) settings_mcp: crate::settings_mcp::SettingsMcpState,
    pub files: FilesState,
    pub tunnels: std::collections::HashMap<String, ssh_transport::Tunnel>,
    pub setting_font: Entity<InputState>,
    pub setting_scrollback: Entity<InputState>,
    pub setting_update_url: Entity<InputState>,
    pub setting_log_dir: Entity<InputState>,
    pub audit: Vec<AuditEvent>,
    pub audit_total_count: usize,
    pub audit_next_cursor: Option<i64>,
    pub monitor: Entity<ResourceMonitorView>,
    pub monitor_drawer_visible: bool,
    pub files_view_visible: bool,
    pub broadcast_mode: bool,
    pub terminal_cmd_input: Entity<InputState>,
    pub terminal_password_input: Entity<InputState>,
    terminal_password_masked: bool,
    active_password_prompt: Option<String>,
    pub updater_checking: bool,
    pub updater_downloading: bool,
    pub updater_outcome: Option<Result<UpdateCheckOutcome, String>>,
    pub updater_download_path: Option<updater::VerifiedDownload>,
    updater_rx: Option<Receiver<anyhow::Result<UpdateCheckOutcome>>>,
    updater_dl_rx: Option<Receiver<anyhow::Result<updater::VerifiedDownload>>>,
    pending_connects: Vec<Receiver<PendingConnectResult>>,
    drop_upload_rx: Vec<Receiver<DropUploadResult>>,
    rdp_handles: Vec<(String, RdpSessionHandle)>,
    window_hidden: bool,
    pub migration_in_progress: bool,
    pub exit_overlay: Option<ExitOverlayState>,
    exit_lock_focus: FocusHandle,
    titlebar_drag_pending: bool,
    _subscriptions: Vec<Subscription>,
    _refresh: Task<()>,
}

/// 判断主页面顶部消息是否已达到自动消失时间（存在未解决并发保存冲突时不自动隐藏）。
fn should_auto_dismiss_notice(
    has_notice: bool,
    expires_at: Option<Instant>,
    conflict_pending: bool,
    now: Instant,
) -> bool {
    if !has_notice || conflict_pending {
        return false;
    }
    expires_at.is_some_and(|deadline| now >= deadline)
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum GroupInputResolution {
    Existing(String),
    Create(String),
}

/// 校验并解析分组输入：拒绝空值与控制字符，若与已有分组（含本地化展示名）匹配则返回 `Existing`，否则返回 `Create`。
pub(crate) fn resolve_group_input(
    raw: &str,
    existing_groups: &[String],
    lang: Lang,
) -> Result<GroupInputResolution, String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(tr(lang, "group.empty_err").to_owned());
    }
    if trimmed.chars().any(char::is_control) {
        return Err(tr(lang, "group.ctrl_chars_err").to_owned());
    }
    if let Some(found) = existing_groups.iter().find(|group| {
        group.as_str() == trimmed || display_group_name(lang, group).as_ref() == trimmed
    }) {
        return Ok(GroupInputResolution::Existing(found.clone()));
    }
    Ok(GroupInputResolution::Create(trimmed.to_owned()))
}

/// 侧边栏新建分组专用校验：不允许创建重复分组。
fn validate_new_group_only(
    raw: &str,
    existing_groups: &[String],
    lang: Lang,
) -> Result<String, String> {
    match resolve_group_input(raw, existing_groups, lang)? {
        GroupInputResolution::Existing(_) => Err(tr(lang, "group.exists_err").to_owned()),
        GroupInputResolution::Create(name) => Ok(name),
    }
}

/// 生成数据存储目录迁移/切换确认弹窗说明文本。
fn migrate_dir_confirmation_description(
    current_dir: &Path,
    target_dir: &Path,
    target_has_existing_db: bool,
    lang: Lang,
) -> String {
    let current = current_dir.display();
    let target = target_dir.display();
    match (lang, target_has_existing_db) {
        (Lang::Zh, false) => format!(
            "当前目录：{current}\n目标目录：{target}\n\n确认后将自动执行无损迁移：\n• 使用一致快照复制 workspace.db（含主机配置、加密凭据、快捷命令、端口转发与审计日志）\n• 复制 known_hosts 及日志、AI、壁纸等子目录\n• 立即切换至新目录并记住设置，原目录文件保留作为安全备份"
        ),
        (Lang::Zh, true) => format!(
            "当前目录：{current}\n目标目录：{target}\n\n检测到目标目录已包含 workspace.db，为避免覆盖已有数据，确认后将直接切换并加载目标目录中的现有工作区（两处目录数据均不会被覆盖或删除）。\n\n如需将当前数据全新迁移过去，请取消并选择一个空目录。"
        ),
        (Lang::En, false) => format!(
            "Current directory: {current}\nTarget directory: {target}\n\nConfirming will automatically migrate your workspace non-destructively:\n• Export a consistent workspace.db snapshot (hosts, encrypted credentials, snippets, tunnels, and audit logs)\n• Copy known_hosts and subdirectories (ai, logs, tools, twemoji, wallpapers)\n• Switch immediately and remember this location for future launches while keeping the original folder as backup"
        ),
        (Lang::En, true) => format!(
            "Current directory: {current}\nTarget directory: {target}\n\nThe target directory already contains a workspace.db. To protect existing data, confirming will switch directly to that workspace without overwriting either folder.\n\nTo migrate your current workspace cleanly instead, cancel and choose an empty folder."
        ),
    }
}

/// 构造 `command.send` 审计详情，仅记录目标标签与来源，避免将命令正文或凭据参数写入数据库。
fn command_audit_detail(label: &str, snippet_id: Option<&str>) -> String {
    match snippet_id.map(str::trim).filter(|id| !id.is_empty()) {
        Some(id) => format!("{label} · snippet={id}"),
        None => format!("{label} · source=reviewed_command"),
    }
}

/// 判断给定索引的终端标签当前是否处于可见状态。
fn is_terminal_visible(
    page: Page,
    files_view_visible: bool,
    active_session: Option<usize>,
    split_session: Option<usize>,
    index: usize,
) -> bool {
    page == Page::Terminal
        && !files_view_visible
        && (active_session == Some(index) || split_session == Some(index))
}

/// 判断系统资源监控抽屉当前是否处于可见状态（仅在已连接主机页面展示）。
fn is_monitor_visible(
    window_hidden: bool,
    page: Page,
    files_view_visible: bool,
    monitor_drawer_visible: bool,
) -> bool {
    !window_hidden && page == Page::Terminal && !files_view_visible && monitor_drawer_visible
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct TerminalSubviewState {
    files_visible: bool,
    monitor_visible: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct TerminalSubviewTransition {
    next: TerminalSubviewState,
    bind_files: bool,
    focus_terminal_index: Option<usize>,
    sync_monitor_target: bool,
    switch_monitor_to_remote: bool,
}

fn next_monitor_toggle_target(current: TerminalSubviewState) -> TerminalSubviewState {
    if current.files_visible {
        TerminalSubviewState {
            files_visible: false,
            monitor_visible: true,
        }
    } else {
        TerminalSubviewState {
            files_visible: false,
            monitor_visible: !current.monitor_visible,
        }
    }
}

fn plan_terminal_subview_transition(
    current: TerminalSubviewState,
    requested_files: bool,
    requested_monitor: bool,
    active_session: Option<usize>,
    session_count: usize,
    active_has_ssh_host: bool,
) -> TerminalSubviewTransition {
    let next = TerminalSubviewState {
        files_visible: requested_files,
        monitor_visible: requested_monitor,
    };
    let valid_active = active_session.filter(|&idx| idx < session_count);
    let leaving_files = current.files_visible && !next.files_visible;
    let opening_monitor = !next.files_visible && next.monitor_visible;
    TerminalSubviewTransition {
        next,
        bind_files: next.files_visible,
        focus_terminal_index: if leaving_files { valid_active } else { None },
        sync_monitor_target: opening_monitor,
        switch_monitor_to_remote: opening_monitor && active_has_ssh_host,
    }
}

/// 构造安全的会话日志文件名。
fn make_session_log_filename(label: &str) -> String {
    let clean: String = label
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || matches!(c, '-' | '_') {
                c
            } else {
                '_'
            }
        })
        .collect();
    let trimmed = clean.trim_matches('_');
    let stem = if trimmed.is_empty() {
        "session"
    } else {
        trimmed
    };
    let stamp = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    format!("{stem}-{stamp}.log")
}

/// 生成工作区导入确认弹窗文本（支持中英文）；当存在省略 `User` 的主机时明确提示默认用户行为。
fn import_confirmation_description_for_lang(
    source: &str,
    import: &workspace_store::WorkspaceImport,
    lang: Lang,
) -> String {
    let counts = import.counts();
    let unspecified_users = import.unspecified_user_hosts();
    match lang {
        Lang::Zh => {
            let mut description = format!(
                "导入来源：{source}\n\n共包含 {} 台主机 · {} 条快捷命令 · {} 个密钥引用 · {} 条端口转发 · {} 个分组",
                counts.hosts, counts.snippets, counts.keys, counts.forwards, counts.groups
            );
            if unspecified_users > 0 {
                description.push_str(&format!(
                    "\n\n提示：有 {unspecified_users} 台导入主机未指定 SSH 用户名（User），未编辑前将使用本机 OpenSSH 默认用户。"
                ));
            }
            description.push_str(
                "\n\n本次导入会新增副本，不会覆盖现有记录；端口转发关联也会自动指向新导入的主机（重复导入会生成新副本）。\n\n本机偏好设置、AI 与 MCP 配置、已保存密码和 known_hosts 均保持不变，现有审计历史也会完整保留。密钥仅导入文件路径，可能需要根据本机路径调整。\n\n导入过程中不会建立任何连接、执行命令或启动转发，请在使用前核对导入内容。",
            );
            description
        }
        Lang::En => {
            let mut description = format!(
                "Source: {source}\n\n{} hosts · {} snippets · {} key references · {} forwarding definitions · {} groups",
                counts.hosts, counts.snippets, counts.keys, counts.forwards, counts.groups
            );
            if unspecified_users > 0 {
                let noun = if unspecified_users == 1 {
                    "host"
                } else {
                    "hosts"
                };
                description.push_str(&format!(
                    "\n\nNote: {unspecified_users} imported {noun} omitted SSH User and will use the local OpenSSH default user unless edited."
                ));
            }
            description.push_str(
                "\n\nNew copies will be added. Existing records will not be replaced; forwarding references will follow the imported hosts. Repeating an import creates additional copies.\n\nLocal preferences, AI & MCP settings, login credentials and known_hosts will remain unchanged. Existing audit history will be preserved. Key paths are references only and may need updating on this computer.\n\nNo connections, commands or forwarding processes will start. Review imported hosts and snippets before using them.",
            );
            description
        }
    }
}

#[allow(dead_code)]
fn import_confirmation_description(
    source: &str,
    import: &workspace_store::WorkspaceImport,
) -> String {
    import_confirmation_description_for_lang(source, import, Lang::En)
}

pub(crate) enum PersistOutcome {
    Saved,
    Conflict(String),
    Failed(String),
}

#[allow(clippy::too_many_arguments)]
fn persist_workspace_with_credential_for_lang(
    store: &mut Store,
    data: &WorkspaceData,
    credential: CredentialAction<'_>,
    base_data: &mut WorkspaceData,
    conflict_pending: &mut Option<WorkspaceData>,
    conflict_pending_credential: &mut Option<OwnedCredentialAction>,
    stale_after_failed_merge: bool,
    lang: Lang,
) -> PersistOutcome {
    if stale_after_failed_merge {
        *conflict_pending = Some(data.clone());
        *conflict_pending_credential = OwnedCredentialAction::from_action(credential);
        return PersistOutcome::Conflict(match lang {
            Lang::Zh => {
                "保存冲突：磁盘工作区已发生变化且上次自动合并失败。请选择“从磁盘重新加载”或“合并并保存”。"
                    .into()
            }
            Lang::En => {
                "Save conflict: workspace on disk changed and an earlier merge failed. Choose \"Reload from disk\" or \"Merge & save\"."
                    .into()
            }
        });
    }
    match store.save_workspace_with_credential_action(data, credential.clone()) {
        Ok(()) => {
            *base_data = data.clone();
            *conflict_pending = None;
            *conflict_pending_credential = None;
            PersistOutcome::Saved
        }
        Err(error) => {
            if workspace_store::is_save_conflict(&error) {
                *conflict_pending = Some(data.clone());
                *conflict_pending_credential = OwnedCredentialAction::from_action(credential);
                PersistOutcome::Conflict(match lang {
                    Lang::Zh => format!(
                        "保存冲突：{error:#}。待保存修改已保留，请选择“从磁盘重新加载”或“合并并保存”。"
                    ),
                    Lang::En => format!(
                        "Save conflict: {error:#}. Pending changes were preserved—choose \"Reload from disk\" or \"Merge & save\"."
                    ),
                })
            } else {
                let detail = crate::hosts::format_vault_error(lang, &error);
                PersistOutcome::Failed(match lang {
                    Lang::Zh => format!("保存失败：{detail}"),
                    Lang::En => format!("Could not save: {detail}"),
                })
            }
        }
    }
}

/// 持久化工作区数据；检测到并发写入冲突时保留待保存快照并返回冲突提示。
fn persist_workspace_for_lang(
    store: &mut Store,
    data: &WorkspaceData,
    base_data: &mut WorkspaceData,
    conflict_pending: &mut Option<WorkspaceData>,
    stale_after_failed_merge: bool,
    lang: Lang,
) -> PersistOutcome {
    let mut ignored_cred = None;
    persist_workspace_with_credential_for_lang(
        store,
        data,
        CredentialAction::None,
        base_data,
        conflict_pending,
        &mut ignored_cred,
        stale_after_failed_merge,
        lang,
    )
}

#[allow(dead_code)]
fn persist_workspace(
    store: &mut Store,
    data: &WorkspaceData,
    base_data: &mut WorkspaceData,
    conflict_pending: &mut Option<WorkspaceData>,
    stale_after_failed_merge: bool,
) -> PersistOutcome {
    persist_workspace_for_lang(
        store,
        data,
        base_data,
        conflict_pending,
        stale_after_failed_merge,
        Lang::En,
    )
}

enum MergeOutcome {
    Merged,
    MergeConflict(String),
    SaveConflict(String),
    Failed(String),
}

fn resolved_merged_credential_action<'a>(
    merged: &WorkspaceData,
    pending_cred: Option<&'a OwnedCredentialAction>,
) -> CredentialAction<'a> {
    match pending_cred {
        None => CredentialAction::None,
        Some(OwnedCredentialAction::Save { host_id, password }) => {
            if merged
                .hosts
                .iter()
                .any(|host| host.id == *host_id && host.has_saved_password)
            {
                CredentialAction::Save {
                    host_id,
                    password: password.as_str(),
                }
            } else {
                CredentialAction::None
            }
        }
        Some(OwnedCredentialAction::Delete { host_id }) => {
            if merged
                .hosts
                .iter()
                .any(|host| host.id == *host_id && host.has_saved_password)
            {
                CredentialAction::None
            } else {
                CredentialAction::Delete { host_id }
            }
        }
    }
}

/// 执行工作区三方合并并保存；若自动合并冲突则保留 `conflict_pending` 以便用户改用磁盘版本或重试。
#[allow(clippy::too_many_arguments)]
fn merge_and_save_workspace_with_credential_for_lang(
    store: &mut Store,
    db_path: Option<&Path>,
    data: &mut WorkspaceData,
    base_data: &mut WorkspaceData,
    conflict_pending: &mut Option<WorkspaceData>,
    conflict_pending_credential: &mut Option<OwnedCredentialAction>,
    stale_after_failed_merge: &mut bool,
    lang: Lang,
) -> MergeOutcome {
    let Some(pending) = conflict_pending.take() else {
        *conflict_pending_credential = None;
        return MergeOutcome::Failed(match lang {
            Lang::Zh => "没有待合并的冲突变更。".into(),
            Lang::En => "No pending conflict to merge.".into(),
        });
    };
    let pending_cred = conflict_pending_credential.take();
    let peeked_remote = match db_path.filter(|path| path.is_file()) {
        Some(path) => match Store::open(path).and_then(|s| s.load()) {
            Ok(remote) => Some(remote),
            Err(error) => {
                *conflict_pending = Some(pending);
                *conflict_pending_credential = pending_cred;
                return MergeOutcome::Failed(match lang {
                    Lang::Zh => format!("无法从磁盘加载工作区：{error:#}"),
                    Lang::En => format!("Could not load workspace from disk: {error:#}"),
                });
            }
        },
        None => None,
    };
    if let Some(remote) = &peeked_remote
        && let Err(error) = workspace_store::merge_workspace(base_data, &pending, remote)
    {
        *conflict_pending = Some(pending);
        *conflict_pending_credential = pending_cred;
        return MergeOutcome::MergeConflict(match lang {
            Lang::Zh => {
                format!("无法自动合并冲突：{error:#}。请点击“从磁盘重新加载”以放弃本地未保存更改。")
            }
            Lang::En => format!(
                "Could not automatically merge changes: {error:#}. Use \"Reload from disk\" to discard local changes."
            ),
        });
    }
    let remote = match store.load() {
        Ok(remote) => remote,
        Err(error) => {
            *conflict_pending = Some(pending);
            *conflict_pending_credential = pending_cred;
            return MergeOutcome::Failed(match lang {
                Lang::Zh => format!("无法从磁盘加载工作区：{error:#}"),
                Lang::En => format!("Could not load workspace from disk: {error:#}"),
            });
        }
    };
    let merged = match workspace_store::merge_workspace(base_data, &pending, &remote) {
        Ok(merged) => merged,
        Err(error) => {
            *conflict_pending = Some(pending);
            *conflict_pending_credential = pending_cred;
            *stale_after_failed_merge = true;
            return MergeOutcome::MergeConflict(match lang {
                Lang::Zh => format!(
                    "无法自动合并冲突：{error:#}。请点击“从磁盘重新加载”以放弃本地未保存更改。"
                ),
                Lang::En => format!(
                    "Could not automatically merge changes: {error:#}. Use \"Reload from disk\" to discard local changes."
                ),
            });
        }
    };
    let previous = std::mem::replace(data, merged);
    let cred_action = resolved_merged_credential_action(data, pending_cred.as_ref());
    match store.save_workspace_with_credential_action(data, cred_action) {
        Ok(()) => {
            *base_data = data.clone();
            *conflict_pending = None;
            *conflict_pending_credential = None;
            *stale_after_failed_merge = false;
            MergeOutcome::Merged
        }
        Err(error) => {
            *data = previous;
            if workspace_store::is_save_conflict(&error) {
                *conflict_pending = Some(pending);
                *conflict_pending_credential = pending_cred;
                MergeOutcome::SaveConflict(match lang {
                    Lang::Zh => format!(
                        "合并保存时工作区再次发生变化：{error:#}。请重试“合并并保存”或选择“从磁盘重新加载”。"
                    ),
                    Lang::En => format!(
                        "Another save occurred while merging: {error:#}. Retry \"Merge & save\" or \"Reload from disk\"."
                    ),
                })
            } else {
                *conflict_pending = Some(pending);
                *conflict_pending_credential = pending_cred;
                let detail = crate::hosts::format_vault_error(lang, &error);
                MergeOutcome::Failed(match lang {
                    Lang::Zh => format!("保存合并后的工作区失败：{detail}"),
                    Lang::En => format!("Could not save merged workspace: {detail}"),
                })
            }
        }
    }
}

#[allow(dead_code)]
fn merge_and_save_workspace_for_lang(
    store: &mut Store,
    db_path: Option<&Path>,
    data: &mut WorkspaceData,
    base_data: &mut WorkspaceData,
    conflict_pending: &mut Option<WorkspaceData>,
    stale_after_failed_merge: &mut bool,
    lang: Lang,
) -> MergeOutcome {
    let mut ignored_cred = None;
    merge_and_save_workspace_with_credential_for_lang(
        store,
        db_path,
        data,
        base_data,
        conflict_pending,
        &mut ignored_cred,
        stale_after_failed_merge,
        lang,
    )
}

#[allow(dead_code)]
fn merge_and_save_workspace(
    store: &mut Store,
    db_path: Option<&Path>,
    data: &mut WorkspaceData,
    base_data: &mut WorkspaceData,
    conflict_pending: &mut Option<WorkspaceData>,
    stale_after_failed_merge: &mut bool,
) -> MergeOutcome {
    merge_and_save_workspace_for_lang(
        store,
        db_path,
        data,
        base_data,
        conflict_pending,
        stale_after_failed_merge,
        Lang::En,
    )
}

fn validate_settings_preferences_for_lang(
    previous: &Preferences,
    font: &str,
    scrollback: &str,
    log_dir: &str,
    update_url: &str,
    lang: Lang,
) -> anyhow::Result<Preferences> {
    let font = font.trim().parse::<f32>().map_err(|_| {
        anyhow::anyhow!(match lang {
            Lang::Zh => "终端字体大小必须为 8 到 32 之间的数字。",
            Lang::En => "Font size must be a number from 8 to 32.",
        })
    })?;
    anyhow::ensure!(
        font.is_finite() && (8.0..=32.0).contains(&font),
        "{}",
        match lang {
            Lang::Zh => "终端字体大小必须为 8 到 32 之间的有效数字。",
            Lang::En => "Font size must be a finite number from 8 to 32.",
        }
    );
    let scrollback = scrollback.trim().parse::<usize>().map_err(|_| {
        anyhow::anyhow!(match lang {
            Lang::Zh => "回滚行数必须为 100 到 100000 之间的整数。",
            Lang::En => "Scrollback must be a whole number from 100 to 100000.",
        })
    })?;
    anyhow::ensure!(
        (100..=100_000).contains(&scrollback),
        "{}",
        match lang {
            Lang::Zh => "回滚行数必须在 100 到 100000 行之间。",
            Lang::En => "Scrollback must be from 100 to 100000 lines.",
        }
    );

    let log_dir_trimmed = log_dir.trim();
    let session_log_dir = if log_dir_trimmed.is_empty() {
        None
    } else {
        anyhow::ensure!(
            !log_dir_trimmed.chars().any(char::is_control),
            "{}",
            match lang {
                Lang::Zh => "日志目录路径不能包含控制字符。",
                Lang::En => "Log directory cannot contain control characters.",
            }
        );
        Some(PathBuf::from(log_dir_trimmed))
    };

    let update_trimmed = update_url.trim();
    if !update_trimmed.is_empty() {
        updater::parse_repo_url(update_trimmed)?;
    }

    Ok(Preferences {
        terminal_font_size: font,
        terminal_scrollback: scrollback,
        session_log_dir,
        update_repo_url: if update_trimmed.is_empty() {
            core_model::DEFAULT_UPDATE_REPO_URL.to_owned()
        } else {
            update_trimmed.to_owned()
        },
        ..previous.clone()
    })
}

#[allow(dead_code)]
fn validate_settings_preferences(
    previous: &Preferences,
    font: &str,
    scrollback: &str,
    log_dir: &str,
    update_url: &str,
) -> anyhow::Result<Preferences> {
    validate_settings_preferences_for_lang(
        previous,
        font,
        scrollback,
        log_dir,
        update_url,
        Lang::En,
    )
}

impl crate::MigrationWindowParticipant for Workspace {
    fn migration_lang(&self) -> Lang {
        self.lang()
    }

    fn migration_activity(&self, cx: &App) -> crate::migration::WindowActivitySnapshot {
        self.migration_activity_snapshot(cx)
    }

    fn set_migration_busy(&mut self, active: bool, cx: &mut Context<Self>) {
        self.set_migration_in_progress(active, cx);
    }

    fn notify_migration_already_busy(&mut self, cx: &mut Context<Self>) {
        self.notify_migration_already_in_progress(cx);
    }

    fn apply_migration_request(
        &mut self,
        target_dir: PathBuf,
        activity: crate::migration::MigrationActivityReport,
        cx: &mut Context<Self>,
    ) {
        self.apply_migration_request_with_activity(target_dir, activity, cx);
    }

    fn notify_migration_begin_error(&mut self, msg: String, cx: &mut Context<Self>) {
        self.message(msg, true, cx);
    }
}

impl Workspace {
    pub fn new(
        mut store: Store,
        mut data: WorkspaceData,
        data_dir: PathBuf,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) -> Self {
        cx.bind_keys([
            KeyBinding::new("ctrl-shift-f", FocusHosts, Some("Workspace")),
            KeyBinding::new("ctrl-shift-t", NewLocalTerminal, Some("Workspace")),
            KeyBinding::new("ctrl-shift-n", NewWindow, Some("Workspace")),
            KeyBinding::new("ctrl-shift-a", ToggleAssistant, Some("Workspace")),
            KeyBinding::new("ctrl-shift-w", CloseTerminal, Some("Workspace")),
            KeyBinding::new("ctrl-tab", NextTerminal, Some("Workspace")),
            KeyBinding::new("enter", SendTerminalCommand, Some(CMD_CTX)),
            KeyBinding::new("shift-enter", InputEnter { secondary: true }, Some(CMD_CTX)),
            KeyBinding::new("ctrl-l", CmdAssistConvertNl, Some(CMD_CTX)),
            KeyBinding::new("tab", CmdAssistAccept, Some(CMD_ASSIST_POPOVER_INPUT_CTX)),
            KeyBinding::new("tab", CmdAssistAccept, Some(CMD_ASSIST_INLINE_INPUT_CTX)),
            KeyBinding::new(
                "right",
                CmdAssistAcceptInline,
                Some(CMD_ASSIST_INLINE_INPUT_CTX),
            ),
            KeyBinding::new(
                "up",
                CmdAssistSelectPrev,
                Some(CMD_ASSIST_POPOVER_INPUT_CTX),
            ),
            KeyBinding::new(
                "down",
                CmdAssistSelectNext,
                Some(CMD_ASSIST_POPOVER_INPUT_CTX),
            ),
            KeyBinding::new(
                "escape",
                CmdAssistDismiss,
                Some(CMD_ASSIST_ACTIVE_INPUT_CTX),
            ),
            #[cfg(target_os = "macos")]
            KeyBinding::new("cmd-v", PasteTerminalCommand, Some(CMD_CTX)),
            #[cfg(not(target_os = "macos"))]
            KeyBinding::new("ctrl-v", PasteTerminalCommand, Some(CMD_CTX)),
            KeyBinding::new("enter", SendTerminalPassword, Some(PWD_CTX)),
            KeyBinding::new("shift-enter", SendTerminalPassword, Some(PWD_CTX)),
            #[cfg(target_os = "macos")]
            KeyBinding::new("cmd-v", PasteTerminalPassword, Some(PWD_CTX)),
            #[cfg(not(target_os = "macos"))]
            KeyBinding::new("ctrl-v", PasteTerminalPassword, Some(PWD_CTX)),
            KeyBinding::new("enter", ReviewAssistantCommand, Some(AI_CMD_CTX)),
            KeyBinding::new(
                "shift-enter",
                InputEnter { secondary: true },
                Some(AI_CMD_CTX),
            ),
            #[cfg(target_os = "macos")]
            KeyBinding::new("cmd-v", PasteAssistantCommand, Some(AI_CMD_CTX)),
            #[cfg(not(target_os = "macos"))]
            KeyBinding::new("ctrl-v", PasteAssistantCommand, Some(AI_CMD_CTX)),
        ]);
        let focus = cx.focus_handle();
        focus.focus(window);
        if store
            .migrate_legacy_plaintext_mcp_headers(&mut data)
            .is_ok_and(|migrated| migrated > 0)
        {
            let _ = store.save(&data);
        }
        let base_data = data.clone();
        if data.groups.is_empty() {
            data.groups.push("Personal".into());
        }
        let lang = Lang::from_code(&data.preferences.language);
        let search = input("", tr(lang, "host.search_placeholder"), window, cx);
        cx.observe(&search, |_, _, cx| cx.notify()).detach();
        let new_group_input = input("", tr(lang, "group.new_placeholder"), window, cx);
        let new_group_sub =
            cx.subscribe_in(&new_group_input, window, |this, _, event, window, cx| {
                if let InputEvent::PressEnter { secondary: false } = event {
                    this.submit_sidebar_new_group(window, cx);
                }
            });
        let setting_font = input(
            &data.preferences.terminal_font_size.to_string(),
            "14",
            window,
            cx,
        );
        let setting_scrollback = input(
            &data.preferences.terminal_scrollback.to_string(),
            "10000",
            window,
            cx,
        );
        let setting_update_url = input(
            &data.preferences.update_repo_url,
            core_model::DEFAULT_UPDATE_REPO_URL,
            window,
            cx,
        );
        let setting_log_dir = input(
            &data
                .preferences
                .session_log_dir
                .as_ref()
                .map(|p| p.to_string_lossy().into_owned())
                .unwrap_or_default(),
            &data_dir.join("logs").to_string_lossy(),
            window,
            cx,
        );
        let terminal_cmd_input = cx.new(|cx| {
            InputState::new(window, cx)
                .auto_grow(1, 6)
                .placeholder(tr(lang, "terminal.cmd_placeholder"))
        });
        let terminal_cmd_sub = cx.subscribe_in(
            &terminal_cmd_input,
            window,
            |this, _, event, _window, cx| {
                if let InputEvent::Change = event
                    && !this.command_assist.take_suppress_next_change()
                {
                    this.on_terminal_cmd_input_changed(cx);
                }
            },
        );
        let terminal_password_input = cx.new(|cx| {
            InputState::new(window, cx)
                .masked(true)
                .placeholder(tr(lang, "terminal.password_placeholder"))
        });

        let assistant = AssistantState::new(lang, window, cx);
        let command_assist = crate::command_assist::CommandAssistState::new();
        let settings_mcp =
            crate::settings_mcp::SettingsMcpState::new(&data.preferences, lang, window, cx);
        let files = FilesState::new(lang, window, cx);
        let monitor = cx.new(|cx| ResourceMonitorView::new(lang, cx));
        let audit_page = store
            .audit_events_page(None, AUDIT_PAGE_SIZE)
            .unwrap_or_default();
        let audit_total_count = audit_page.total_count;
        let audit_next_cursor = audit_page.next_before_sequence;
        let audit: Vec<AuditEvent> = audit_page.items.into_iter().map(|r| r.event).collect();

        let refresh = cx.spawn_in(window, async move |this, cx| {
            loop {
                smol::Timer::after(std::time::Duration::from_millis(80)).await;
                if this
                    .update_in(cx, |this, window, cx| {
                        this.poll_assistant(cx);
                        this.poll_files(cx);
                        this.poll_updater(cx);
                        this.poll_drop_uploads(cx);
                        this.poll_host_key_prompts(cx);
                        this.poll_mcp_bridge(window, cx);
                        this.poll_command_assist(window, cx);
                        this.poll_settings_mcp(cx);
                        this.poll_active_terminal_password_prompt(window, cx);
                        this.poll_rdp_handles();
                        this.poll_notice_expiry(cx);
                        if !this.tunnels.is_empty() && this.page == Page::Forwards {
                            cx.notify();
                        }
                    })
                    .is_err()
                {
                    break;
                }
            }
        });

        Self {
            focus,
            store,
            data,
            base_data,
            conflict_pending: None,
            conflict_pending_credential: None,
            stale_after_failed_merge: false,
            data_dir,
            page: Page::Hosts,
            search,
            group_filter: None,
            new_group_open: false,
            new_group_workspace_dir: None,
            new_group_input,
            new_group_error: String::new(),
            favorites_only: false,
            list_view: false,
            host_editor: None,
            library_editor: None,
            sessions: Vec::new(),
            active_session: None,
            split_session: None,
            confirmation: None,
            host_key_responders: HashMap::new(),
            queued_host_key_prompts: VecDeque::new(),
            window_id: 0,
            mcp_backend: None,
            mcp_gateway: None,
            mcp_ui_rx: None,
            queued_mcp_approvals: VecDeque::new(),
            notice: String::new(),
            notice_error: false,
            notice_expires_at: None,
            ai_visible: false,
            assistant,
            command_assist,
            settings_mcp,
            files,
            tunnels: Default::default(),
            setting_font,
            setting_scrollback,
            setting_update_url,
            setting_log_dir,
            audit,
            audit_total_count,
            audit_next_cursor,
            monitor,
            monitor_drawer_visible: false,
            files_view_visible: false,
            broadcast_mode: false,
            terminal_cmd_input,
            terminal_password_input,
            terminal_password_masked: true,
            active_password_prompt: None,
            updater_checking: false,
            updater_downloading: false,
            updater_outcome: None,
            updater_download_path: None,
            updater_rx: None,
            updater_dl_rx: None,
            pending_connects: Vec::new(),
            drop_upload_rx: Vec::new(),
            rdp_handles: Vec::new(),
            window_hidden: false,
            migration_in_progress: false,
            exit_overlay: None,
            exit_lock_focus: cx.focus_handle(),
            titlebar_drag_pending: false,
            _subscriptions: vec![new_group_sub, terminal_cmd_sub],
            _refresh: refresh,
        }
    }

    pub fn lang(&self) -> Lang {
        Lang::from_code(&self.data.preferences.language)
    }

    pub fn set_window_hidden(&mut self, hidden: bool, cx: &mut Context<Self>) {
        if self.window_hidden != hidden {
            self.window_hidden = hidden;
            self.sync_terminal_visibility(cx);
            self.sync_monitor_visibility(cx);
            cx.notify();
        }
    }

    pub fn set_exit_overlay(
        &mut self,
        overlay: Option<ExitOverlayState>,
        window: Option<&mut Window>,
        cx: &mut Context<Self>,
    ) {
        if self.exit_overlay != overlay {
            if overlay.is_some()
                && let Some(window) = window
            {
                // 立即收回当前窗口内任意编辑输入框焦点，杜绝退出确认与保存期间继续输入。
                self.exit_lock_focus.focus(window);
            }
            self.exit_overlay = overlay;
            cx.notify();
        }
    }

    pub(crate) fn attach_mcp_runtime(
        &mut self,
        window_id: u64,
        backend: Arc<McpRealBackend>,
        gateway: Arc<McpGateway<McpRealBackend>>,
    ) {
        self.window_id = window_id;
        let rx = backend.register_window(window_id);
        backend.sync_workspace_data(&self.data);
        if gateway.active_window_id().is_none() {
            gateway.set_active_target_with_generation(Some(window_id), None, None, None);
        }
        self.mcp_ui_rx = Some(rx);
        self.mcp_backend = Some(backend);
        self.mcp_gateway = Some(gateway);
    }

    pub(crate) fn window_id(&self) -> u64 {
        self.window_id
    }

    pub(crate) fn mcp_gateway(&self) -> Option<Arc<McpGateway<McpRealBackend>>> {
        self.mcp_gateway.clone()
    }

    /// 将建议或代码块命令填入底部命令框（绝不自动发送，并屏蔽该次程序写入触发的重复预测）。
    pub(crate) fn fill_terminal_command_input(
        &mut self,
        cmd: &str,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        self.command_assist.set_suppress_next_change(true);
        let value = cmd.to_owned();
        self.terminal_cmd_input.update(cx, |state, cx| {
            state.set_value(value, window, cx);
            let pos = state.cursor_position();
            state.set_cursor_position(pos, window, cx);
        });
        cx.notify();
    }

    /// 返回当前活跃会话的 `(session_id, host_id, connection_generation, is_at_password_prompt, has_pending_command_queue)`。
    pub(crate) fn active_session_assist_context(
        &self,
        cx: &App,
    ) -> (String, Option<String>, u64, bool, bool) {
        let Some(tab) = self.active_session.and_then(|idx| self.sessions.get(idx)) else {
            return (String::new(), None, 0, false, false);
        };
        let view = tab.terminal.read(cx);
        (
            tab.id.clone(),
            tab.host.as_ref().map(|h| h.id.clone()),
            tab.connection_generation,
            view.is_at_password_prompt(),
            view.has_pending_command_queue(),
        )
    }

    /// 获取当前活跃终端已脱敏的末尾 `max_lines` 行；无活跃会话或处于密码态/待发队列时返回 `None`。
    pub(crate) fn active_terminal_tail_lines(&self, max_lines: usize, cx: &App) -> Option<String> {
        let tab = self.active_session.and_then(|idx| self.sessions.get(idx))?;
        let view = tab.terminal.read(cx);
        if view.is_at_password_prompt() || view.has_pending_command_queue() {
            return None;
        }
        let snapshot = view.text_snapshot();
        let lines: Vec<&str> = snapshot.lines().collect();
        let limit = max_lines.max(1);
        let start = lines.len().saturating_sub(limit);
        let tail = lines[start..].join("\n");
        if tail.trim().is_empty() {
            None
        } else {
            Some(nebulaterm_ai::redact_context(&tail))
        }
    }

    /// 返回当前活跃会话的 Shell 环境提示，供命令转换提示词参考。
    pub(crate) fn active_terminal_shell_hint(&self) -> String {
        let is_local = self
            .active_session
            .and_then(|idx| self.sessions.get(idx))
            .is_none_or(|tab| tab.host.is_none());
        if is_local && cfg!(windows) {
            "powershell / cmd (Windows)".to_owned()
        } else {
            "bash / sh (POSIX Linux/Unix)".to_owned()
        }
    }

    /// 跳转到设置页（供侧边栏与命令辅助快捷按钮调用）。
    pub(crate) fn open_mcp_ai_settings(&mut self, cx: &mut Context<Self>) {
        self.page = Page::Settings;
        self.sync_terminal_visibility(cx);
        self.sync_monitor_visibility(cx);
        cx.notify();
    }

    /// 重连或替换指定标签页底层终端实例时递增 `connection_generation`，自动作废旧连接代次的审批票据。
    #[allow(dead_code)]
    pub(crate) fn replace_session_terminal(
        &mut self,
        index: usize,
        terminal: Entity<TerminalView>,
        cx: &mut Context<Self>,
    ) {
        if let Some(tab) = self.sessions.get_mut(index) {
            tab.terminal = terminal;
            tab.connection_generation = tab.connection_generation.saturating_add(1);
            self.sync_mcp_sessions_snapshot(cx);
            if self.active_session == Some(index) {
                self.sync_mcp_active_target();
            }
            self.on_command_assist_context_changed(cx);
            cx.notify();
        }
    }

    fn sync_mcp_sessions_snapshot(&self, cx: &App) {
        let Some(backend) = &self.mcp_backend else {
            return;
        };
        let infos: Vec<BackendSessionInfo> = self
            .sessions
            .iter()
            .map(|tab| {
                let view = tab.terminal.read(cx);
                BackendSessionInfo {
                    session_id: tab.id.clone(),
                    window_id: self.window_id,
                    host_id: tab.host.as_ref().map(|h| h.id.clone()),
                    label: tab.label.clone(),
                    connection_generation: tab.connection_generation,
                    is_at_password_prompt: view.is_at_password_prompt(),
                    has_pending_command_queue: view.has_pending_command_queue(),
                }
            })
            .collect();
        backend.sync_window_sessions(self.window_id, infos);
    }

    fn sync_mcp_active_target(&self) {
        let Some(gateway) = &self.mcp_gateway else {
            return;
        };
        let active_tab = self.active_session.and_then(|idx| self.sessions.get(idx));
        let active_sid = active_tab.map(|t| t.id.clone());
        let active_host = active_tab.and_then(|t| t.host.as_ref().map(|h| h.id.clone()));
        let active_gen = active_tab.map(|t| t.connection_generation);
        gateway.set_active_target_with_generation(
            Some(self.window_id),
            active_sid,
            active_host,
            active_gen,
        );
    }

    fn mcp_sync_viewport_for_session(
        &self,
        session_id: &str,
        cx: &mut Context<Self>,
    ) -> anyhow::Result<BackendSessionInfo> {
        let tab = self
            .sessions
            .iter()
            .find(|t| t.id == session_id)
            .ok_or_else(|| anyhow::anyhow!("Session '{session_id}' not found on this window"))?;
        let (is_at_password_prompt, has_pending_command_queue) = tab.terminal.update(cx, |v, _| {
            v.sync_viewport();
            (v.is_at_password_prompt(), v.has_pending_command_queue())
        });
        let info = BackendSessionInfo {
            session_id: tab.id.clone(),
            window_id: self.window_id,
            host_id: tab.host.as_ref().map(|h| h.id.clone()),
            label: tab.label.clone(),
            connection_generation: tab.connection_generation,
            is_at_password_prompt,
            has_pending_command_queue,
        };
        self.sync_mcp_sessions_snapshot(cx);
        Ok(info)
    }

    fn mcp_read_terminal_output_for_session(
        &self,
        session_id: &str,
        max_lines: usize,
        cx: &mut Context<Self>,
    ) -> anyhow::Result<String> {
        let tab = self
            .sessions
            .iter()
            .find(|t| t.id == session_id)
            .ok_or_else(|| anyhow::anyhow!("Session '{session_id}' not found on this window"))?;
        let snapshot = tab.terminal.update(cx, |v, _| -> anyhow::Result<String> {
            v.sync_viewport();
            if v.is_at_password_prompt() {
                anyhow::bail!("Terminal output reading is blocked while at a password prompt");
            }
            if v.has_pending_command_queue() {
                anyhow::bail!(
                    "Terminal output reading is blocked while a pending command queue is active"
                );
            }
            Ok(v.text_snapshot())
        })?;
        let lines: Vec<&str> = snapshot.lines().collect();
        let limit = max_lines.max(1);
        let start = lines.len().saturating_sub(limit);
        Ok(lines[start..].join("\n"))
    }

    fn mcp_open_session(
        &mut self,
        host_id: &str,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) -> anyhow::Result<BackendSessionInfo> {
        let lang = self.lang();
        let scrollback = self.data.preferences.terminal_scrollback;
        let font_size = self.data.preferences.terminal_font_size;
        let trimmed = host_id.trim();
        if trimmed.is_empty() || trimmed == "local" {
            let session = TerminalSession::local(32, 110, scrollback)?;
            let terminal = cx.new(|cx| TerminalView::new(session, font_size, cx));
            self.record(None, "session.open", "Local terminal (MCP)", "started");
            self.attach_terminal_tab(
                None,
                tr(lang, "terminal.local_terminal").into(),
                terminal,
                window,
                cx,
            );
        } else {
            let host = self
                .data
                .hosts
                .iter()
                .find(|h| h.id == trimmed)
                .cloned()
                .ok_or_else(|| anyhow::anyhow!("Host '{trimmed}' not found"))?;
            match host.protocol {
                HostProtocol::Ssh => {
                    let askpass = self.host_askpass(&host)?;
                    let session = TerminalSession::ssh_with_askpass(
                        &host,
                        &self.transport_options(),
                        askpass.as_ref(),
                        32,
                        110,
                        scrollback,
                    )?;
                    let label = host.label.clone();
                    let terminal = cx.new(|cx| TerminalView::new(session, font_size, cx));
                    self.record(
                        Some(host.id.clone()),
                        "session.open",
                        &format!("{label} (MCP)"),
                        "process started; authentication pending",
                    );
                    self.attach_terminal_tab(Some(host), label, terminal, window, cx);
                }
                HostProtocol::Serial => {
                    let serial_cfg = host
                        .serial
                        .as_ref()
                        .ok_or_else(|| anyhow::anyhow!("Serial configuration is missing"))?;
                    let params = SerialParams::from_core(serial_cfg);
                    let session = SerialSession::open(&params, 32, 110, scrollback)?;
                    let label = host.label.clone();
                    let terminal = cx.new(|cx| TerminalView::from_serial(session, font_size, cx));
                    self.record(
                        Some(host.id.clone()),
                        "session.open",
                        &format!("{label} (Serial, MCP)"),
                        "opened",
                    );
                    self.attach_terminal_tab(Some(host), label, terminal, window, cx);
                }
                HostProtocol::Telnet => {
                    let session =
                        TelnetSession::connect(&host.address, host.port, 32, 110, scrollback)?;
                    let label = host.label.clone();
                    let terminal = cx.new(|cx| TerminalView::from_telnet(session, font_size, cx));
                    self.record(
                        Some(host.id.clone()),
                        "session.open",
                        &format!("{label} (Telnet, MCP)"),
                        "opened",
                    );
                    self.attach_terminal_tab(Some(host), label, terminal, window, cx);
                }
                HostProtocol::Rdp => {
                    anyhow::bail!(
                        "RDP hosts launch an external desktop client and do not expose an MCP terminal session"
                    );
                }
            }
        }
        let created = self
            .sessions
            .last()
            .ok_or_else(|| anyhow::anyhow!("Newly opened session tab is missing"))?;
        let sid = created.id.clone();
        self.mcp_sync_viewport_for_session(&sid, cx)
    }

    fn mcp_send_command_to_session(
        &mut self,
        session_id: &str,
        command: &str,
        cx: &mut Context<Self>,
    ) -> anyhow::Result<WriteOutcomePayload> {
        if command.contains('\n')
            || command.contains('\r')
            || command.contains('\u{2028}')
            || command.contains('\u{2029}')
            || command.chars().any(|ch| ch.is_control() && ch != '\t')
        {
            anyhow::bail!("MCP send_command rejects multiline or control-character inputs");
        }
        let lang = self.lang();
        let tab = self
            .sessions
            .iter()
            .find(|t| t.id == session_id)
            .ok_or_else(|| anyhow::anyhow!("Session '{session_id}' not found on this window"))?;
        let res = tab
            .terminal
            .update(cx, |view, cx| -> anyhow::Result<WriteOutcomePayload> {
                view.sync_viewport();
                if view.is_at_password_prompt() {
                    anyhow::bail!("Refusing send_command while terminal is at a password prompt");
                }
                if view.has_pending_command_queue() {
                    anyhow::bail!("Refusing send_command while a pending command queue is active");
                }
                let payload = crate::terminal::format_command_payload(command, lang)?;
                match view.send_prepared_command_payload(payload.as_bytes(), cx) {
                    Ok(()) => Ok(WriteOutcomePayload {
                        outcome_state: WriteOutcomeState::Dispatched,
                        detail: format!("Dispatched single-line command to session {session_id}"),
                        output_tail: None,
                        sftp_semantics: None,
                    }),
                    Err(err) => Ok(WriteOutcomePayload {
                        outcome_state: WriteOutcomeState::OutcomeUnknown,
                        detail: nebulaterm_ai::redact_context(&format!("{err:#}")),
                        output_tail: None,
                        sftp_semantics: None,
                    }),
                }
            });
        self.sync_mcp_sessions_snapshot(cx);
        res
    }

    fn build_mcp_approval_confirmation(&self, ticket: &ApprovalTicket) -> Confirmation {
        let descriptors = self.session_target_descriptors();
        build_mcp_approval_confirmation_for_ticket(
            ticket,
            &descriptors,
            &self.data.hosts,
            self.lang(),
        )
    }

    fn poll_mcp_bridge(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        // 1. 排空来自后台 MCP Server 线程的 UI 动作请求（sync_viewport / 读取 / 建连 / 写入）
        let mut pending_requests = Vec::new();
        if let Some(rx) = &self.mcp_ui_rx {
            while let Ok(req) = rx.try_recv() {
                pending_requests.push(req);
            }
        }
        for req in pending_requests {
            match req {
                McpUiRequest::SyncViewport { session_id, reply } => {
                    let _ = reply.send(self.mcp_sync_viewport_for_session(&session_id, cx));
                }
                McpUiRequest::ReadTerminalOutput {
                    session_id,
                    max_lines,
                    reply,
                } => {
                    let _ = reply.send(self.mcp_read_terminal_output_for_session(
                        &session_id,
                        max_lines,
                        cx,
                    ));
                }
                McpUiRequest::OpenSession { host_id, reply } => {
                    let _ = reply.send(self.mcp_open_session(&host_id, window, cx));
                }
                McpUiRequest::SendCommand {
                    session_id,
                    command,
                    reply,
                } => {
                    let _ = reply.send(self.mcp_send_command_to_session(&session_id, &command, cx));
                }
            }
        }

        // 2. 同步当前窗口实时终端拓扑并排空 MCP 审计事件入库
        self.sync_mcp_sessions_snapshot(cx);
        let pending_audits = self
            .mcp_backend
            .as_ref()
            .map(|b| b.drain_pending_audits())
            .unwrap_or_default();
        let mut changed = false;
        for event in pending_audits {
            if !self.migration_in_progress {
                let _ = self.store.append_audit(&event);
            }
            self.audit.insert(0, event);
            self.audit_total_count = self.audit_total_count.saturating_add(1);
            changed = true;
        }

        // 3. 同步归属当前窗口的待审批 MCP 票据到确认弹窗/队列，并自动撤销已过期或被外部取消的陈旧弹窗
        let Some(gateway) = self.mcp_gateway.clone() else {
            if changed {
                cx.notify();
            }
            return;
        };
        let pending_for_window: Vec<ApprovalTicket> = gateway
            .pending_approvals()
            .into_iter()
            .filter(|t| t.window_id == self.window_id)
            .collect();
        let live_ids: HashSet<&str> = pending_for_window
            .iter()
            .map(|t| t.ticket_id.as_str())
            .collect();

        let prev_queued = self.queued_mcp_approvals.len();
        self.queued_mcp_approvals.retain(|item| match item {
            Confirmation::McpApproval { ticket_id, .. } => live_ids.contains(ticket_id.as_str()),
            _ => true,
        });
        if self.queued_mcp_approvals.len() != prev_queued {
            changed = true;
        }

        if let Some(Confirmation::McpApproval { ticket_id, .. }) = &self.confirmation
            && !live_ids.contains(ticket_id.as_str())
        {
            self.confirmation = None;
            let _ = self.promote_next_queued_confirmation();
            changed = true;
        }

        for ticket in &pending_for_window {
            let already_active = matches!(
                &self.confirmation,
                Some(Confirmation::McpApproval { ticket_id, .. }) if ticket_id == &ticket.ticket_id
            );
            let already_queued = self.queued_mcp_approvals.iter().any(|item| {
                matches!(
                    item,
                    Confirmation::McpApproval { ticket_id, .. } if ticket_id == &ticket.ticket_id
                )
            });
            if already_active || already_queued {
                continue;
            }
            let dialog = self.build_mcp_approval_confirmation(ticket);
            if self.confirmation.is_none() {
                self.confirmation = Some(dialog);
            } else {
                self.queued_mcp_approvals.push_back(dialog);
            }
            changed = true;
        }

        if changed {
            cx.notify();
        }
    }

    fn promote_next_queued_confirmation(&mut self) -> bool {
        if self.promote_next_host_key_prompt() {
            return true;
        }
        if self.confirmation.is_some() {
            return false;
        }
        let live_ids: HashSet<String> = self
            .mcp_gateway
            .as_ref()
            .map(|gw| {
                gw.pending_approvals()
                    .into_iter()
                    .filter(|t| t.window_id == self.window_id)
                    .map(|t| t.ticket_id)
                    .collect()
            })
            .unwrap_or_default();
        while let Some(next) = self.queued_mcp_approvals.pop_front() {
            let valid = match &next {
                Confirmation::McpApproval { ticket_id, .. } => live_ids.contains(ticket_id),
                _ => true,
            };
            if valid {
                self.confirmation = Some(next);
                return true;
            }
        }
        false
    }

    pub fn shutdown_cleanup(&mut self, cx: &mut Context<Self>) {
        self.assistant.cancel_all();
        self.command_assist.cancel_all();
        self.settings_mcp.cancel_all();
        self.reject_all_host_key_prompts();
        if matches!(self.confirmation, Some(Confirmation::McpApproval { .. })) {
            self.confirmation = None;
        }
        self.queued_mcp_approvals.clear();
        if let Some(gateway) = &self.mcp_gateway {
            gateway.on_window_closed(self.window_id);
        }
        if let Some(backend) = &self.mcp_backend {
            backend.unregister_window(self.window_id);
        }
        self.mcp_ui_rx = None;
        for tab in &self.sessions {
            tab.terminal.update(cx, |view, _| {
                if view.is_recording() {
                    let _ = view.stop_recording();
                }
            });
        }
        self.stop_all_tunnels();
        self.rdp_handles.clear();
    }

    pub fn open_new_window(&self, cx: &mut Context<Self>) {
        cx.defer(|cx| {
            if let Some(controller) = cx.try_global::<AppShellController>().cloned() {
                controller.open_new_window(cx);
            }
        });
    }

    pub fn set_language(&mut self, lang: Lang, window: &mut Window, cx: &mut Context<Self>) {
        let previous = self.data.preferences.clone();
        self.data.preferences.language = lang.short_code().into();
        if self.persist(cx) {
            window.set_window_title(tr(lang, "app.window_title"));
            for tab in &self.sessions {
                tab.terminal
                    .update(cx, |view, cx| view.set_language(lang, cx));
            }
            self.monitor
                .update(cx, |mon, cx| mon.set_language(lang, cx));
            if let Some(ctrl) = cx.try_global::<AppShellController>() {
                ctrl.set_tray_language(lang);
            }
            let search_placeholder = tr(lang, "host.search_placeholder").to_owned();
            self.search.update(cx, |state, cx| {
                state.set_placeholder(search_placeholder, window, cx);
            });
            let cmd_placeholder = tr(lang, "terminal.cmd_placeholder").to_owned();
            self.terminal_cmd_input.update(cx, |state, cx| {
                state.set_placeholder(cmd_placeholder, window, cx);
            });
            let pwd_placeholder = tr(lang, "terminal.password_placeholder").to_owned();
            self.terminal_password_input.update(cx, |state, cx| {
                state.set_placeholder(pwd_placeholder, window, cx);
            });
            let group_placeholder = tr(lang, "group.new_placeholder").to_owned();
            self.new_group_input.update(cx, |state, cx| {
                state.set_placeholder(group_placeholder, window, cx);
            });
            self.assistant.set_language(lang, window, cx);
            self.settings_mcp
                .set_language(&self.data.preferences, lang, window, cx);
            self.files.set_language(lang, window, cx);
            cx.notify();
        } else {
            self.data.preferences = previous;
        }
    }

    pub fn set_theme_preference(
        &mut self,
        pref: ThemePreference,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        let previous = self.data.preferences.clone();
        self.data.preferences.theme_mode = pref;
        if self.persist(cx) {
            theme::apply_theme(pref, Some(window), cx);
            cx.notify();
        } else {
            self.data.preferences = previous;
        }
    }

    fn apply_wallpaper_theme_state(&self) {
        let active = self
            .data
            .preferences
            .wallpaper
            .path
            .as_ref()
            .is_some_and(|p| p.is_file());
        theme::set_wallpaper_state(active, self.data.preferences.wallpaper.opacity);
    }

    pub fn choose_wallpaper(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let lang = self.lang();
        let prompt = tr(lang, "theme.choose_wallpaper").to_owned();
        let selected = pick_path(cx, &prompt, false);
        cx.spawn_in(window, async move |this, cx| match selected.await {
            Ok(Some(path)) => {
                let abs = std::path::absolute(&path).unwrap_or(path);
                let _ = this.update(cx, |this, cx| {
                    let previous = this.data.preferences.clone();
                    this.data.preferences.wallpaper.path = Some(abs);
                    if this.persist(cx) {
                        this.apply_wallpaper_theme_state();
                        cx.notify();
                    } else {
                        this.data.preferences = previous;
                    }
                });
            }
            Ok(None) => {}
            Err(error) => {
                let _ = this.update(cx, |this, cx| {
                    let lang = this.lang();
                    this.message(
                        format!(
                            "{}: {error:#}",
                            tr(lang, "settings.choose_wallpaper_failed")
                        ),
                        true,
                        cx,
                    );
                });
            }
        })
        .detach();
    }

    pub fn clear_wallpaper(&mut self, cx: &mut Context<Self>) {
        let previous = self.data.preferences.clone();
        self.data.preferences.wallpaper.path = None;
        if self.persist(cx) {
            self.apply_wallpaper_theme_state();
            cx.notify();
        } else {
            self.data.preferences = previous;
        }
    }

    pub fn set_wallpaper_opacity(&mut self, opacity: f32, cx: &mut Context<Self>) {
        let clamped = opacity.clamp(0.05, 0.85);
        let previous = self.data.preferences.clone();
        self.data.preferences.wallpaper.opacity = clamped;
        if self.persist(cx) {
            self.apply_wallpaper_theme_state();
            cx.notify();
        } else {
            self.data.preferences = previous;
        }
    }

    pub(crate) fn sync_settings_inputs(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let preferences = &self.data.preferences;
        self.setting_font.update(cx, |state, cx| {
            state.set_value(preferences.terminal_font_size.to_string(), window, cx)
        });
        self.setting_scrollback.update(cx, |state, cx| {
            state.set_value(preferences.terminal_scrollback.to_string(), window, cx)
        });
        self.setting_update_url.update(cx, |state, cx| {
            state.set_value(preferences.update_repo_url.clone(), window, cx)
        });
        self.setting_log_dir.update(cx, |state, cx| {
            state.set_value(
                preferences
                    .session_log_dir
                    .as_ref()
                    .map(|p| p.to_string_lossy().into_owned())
                    .unwrap_or_default(),
                window,
                cx,
            )
        });
        self.settings_mcp.sync_from_preferences(
            &self.data.preferences,
            &self.store,
            Some(window),
            cx,
        );
    }

    pub(crate) fn sync_terminal_visibility(&mut self, cx: &mut Context<Self>) {
        let page = self.page;
        let files_open = self.files_view_visible;
        let active = self.active_session;
        let split = self.split_session;
        let hidden = self.window_hidden;
        for (index, tab) in self.sessions.iter().enumerate() {
            let visible = !hidden && is_terminal_visible(page, files_open, active, split, index);
            tab.terminal
                .update(cx, |view, cx| view.set_visible(visible, cx));
        }
    }

    pub(crate) fn sync_monitor_visibility(&mut self, cx: &mut Context<Self>) {
        let visible = is_monitor_visible(
            self.window_hidden,
            self.page,
            self.files_view_visible,
            self.monitor_drawer_visible,
        );
        self.monitor.update(cx, |mon, cx| {
            mon.set_compact(true, cx);
            mon.set_visible(visible, cx);
        });
    }

    fn active_session_has_ssh_host(&self) -> bool {
        self.active_session
            .and_then(|idx| self.sessions.get(idx))
            .and_then(|tab| tab.host.as_ref())
            .is_some_and(|host| host.protocol == HostProtocol::Ssh)
    }

    fn focus_active_terminal(&self, window: &mut Window, cx: &Context<Self>) {
        if let Some(tab) = self.active_session.and_then(|i| self.sessions.get(i)) {
            tab.terminal.read(cx).focus_handle().focus(window);
        }
    }

    fn apply_terminal_subview(
        &mut self,
        files_visible: bool,
        monitor_visible: bool,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        let current = TerminalSubviewState {
            files_visible: self.files_view_visible,
            monitor_visible: self.monitor_drawer_visible,
        };
        let transition = plan_terminal_subview_transition(
            current,
            files_visible,
            monitor_visible,
            self.active_session,
            self.sessions.len(),
            self.active_session_has_ssh_host(),
        );
        self.files_view_visible = transition.next.files_visible;
        self.monitor_drawer_visible = transition.next.monitor_visible;
        if transition.bind_files {
            self.bind_files_to_active_session(window, cx);
        }
        if transition.focus_terminal_index.is_some() {
            self.focus_active_terminal(window, cx);
        }
        if transition.sync_monitor_target {
            self.sync_monitor_target(cx);
        }
        if transition.switch_monitor_to_remote {
            self.monitor.update(cx, |mon, cx| {
                if mon.mode() != crate::terminal::monitor_ui::MonitorMode::Remote {
                    mon.set_mode(crate::terminal::monitor_ui::MonitorMode::Remote, cx);
                }
            });
        }
        self.sync_terminal_visibility(cx);
        self.sync_monitor_visibility(cx);
        cx.notify();
    }

    fn set_terminal_files_visible(
        &mut self,
        visible: bool,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        self.apply_terminal_subview(visible, self.monitor_drawer_visible, window, cx);
    }

    fn toggle_terminal_monitor_drawer(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let target = next_monitor_toggle_target(TerminalSubviewState {
            files_visible: self.files_view_visible,
            monitor_visible: self.monitor_drawer_visible,
        });
        self.apply_terminal_subview(target.files_visible, target.monitor_visible, window, cx);
    }

    fn sync_monitor_target(&mut self, cx: &mut Context<Self>) {
        let active_ssh_host = self
            .active_session
            .and_then(|idx| self.sessions.get(idx))
            .and_then(|tab| tab.host.as_ref())
            .filter(|host| host.protocol == HostProtocol::Ssh)
            .cloned();
        let options = self.transport_options();
        match active_ssh_host {
            Some(host) => {
                let askpass = self.host_askpass(&host).ok().flatten();
                self.monitor.update(cx, |mon, cx| {
                    mon.set_remote_target(Some(host), options, askpass, cx);
                });
            }
            None => {
                self.monitor.update(cx, |mon, cx| {
                    mon.set_remote_target(None, options, None, cx);
                });
            }
        }
    }

    pub(crate) fn persist_with_credential(
        &mut self,
        credential: CredentialAction<'_>,
        cx: &mut Context<Self>,
    ) -> PersistOutcome {
        let lang = self.lang();
        if self.migration_in_progress
            || cx
                .try_global::<AppShellController>()
                .is_some_and(|ctrl| ctrl.is_migration_in_progress())
        {
            let notice: String = match lang {
                Lang::Zh => "数据目录正在迁移中，迁移完成前暂禁修改配置。".into(),
                Lang::En => {
                    "Data directory migration is in progress; workspace writes are temporarily paused."
                        .into()
                }
            };
            self.message(notice.clone(), true, cx);
            return PersistOutcome::Failed(notice);
        }
        let outcome = persist_workspace_with_credential_for_lang(
            &mut self.store,
            &self.data,
            credential,
            &mut self.base_data,
            &mut self.conflict_pending,
            &mut self.conflict_pending_credential,
            self.stale_after_failed_merge,
            lang,
        );
        match &outcome {
            PersistOutcome::Saved => {
                if let Some(ctrl) = cx.try_global::<AppShellController>().cloned() {
                    ctrl.set_tray_keep_alive(self.data.preferences.tray_keep_alive);
                    ctrl.sync_mcp_workspace_data(&self.data);
                    if let Err(err) = ctrl.reconcile_mcp_settings(
                        &self.store,
                        &self.data.preferences.mcp_server,
                        self.data.preferences.builtin_assistant_policy.clone(),
                    ) {
                        let lang = self.lang();
                        self.message(
                            match lang {
                                Lang::Zh => format!("更新本地 MCP Server 失败：{err:#}"),
                                Lang::En => format!("Failed updating local MCP server: {err:#}"),
                            },
                            true,
                            cx,
                        );
                    }
                } else if let Some(backend) = &self.mcp_backend {
                    backend.sync_workspace_data(&self.data);
                }
                cx.notify();
            }
            PersistOutcome::Conflict(notice) | PersistOutcome::Failed(notice) => {
                self.message(notice.clone(), true, cx);
            }
        }
        outcome
    }

    pub fn persist(&mut self, cx: &mut Context<Self>) -> bool {
        matches!(
            self.persist_with_credential(CredentialAction::None, cx),
            PersistOutcome::Saved
        )
    }

    fn reload_from_disk(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let lang = self.lang();
        match self.store.load() {
            Ok(mut loaded) => {
                if self
                    .store
                    .migrate_legacy_plaintext_mcp_headers(&mut loaded)
                    .is_ok_and(|migrated| migrated > 0)
                {
                    let _ = self.store.save(&loaded);
                }
                self.data = loaded.clone();
                self.base_data = loaded;
                self.conflict_pending = None;
                self.conflict_pending_credential = None;
                self.stale_after_failed_merge = false;
                self.sync_settings_inputs(window, cx);
                self.sync_sftp_host_config();
                if let Some(backend) = &self.mcp_backend {
                    backend.sync_workspace_data(&self.data);
                }
                self.apply_wallpaper_theme_state();
                theme::apply_theme(self.data.preferences.theme_mode, Some(window), cx);
                self.message(
                    match lang {
                        Lang::Zh => "已从磁盘重新加载工作区，待保存的冲突修改已放弃。",
                        Lang::En => {
                            "Reloaded workspace from disk. Pending unsaved changes were discarded."
                        }
                    },
                    false,
                    cx,
                );
            }
            Err(error) => {
                self.message(
                    match lang {
                        Lang::Zh => format!("无法从磁盘重新加载工作区：{error:#}"),
                        Lang::En => format!("Could not reload workspace from disk: {error:#}"),
                    },
                    true,
                    cx,
                );
            }
        }
    }

    fn merge_and_save(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let lang = self.lang();
        let db_path = self.data_dir.join("workspace.db");
        match merge_and_save_workspace_with_credential_for_lang(
            &mut self.store,
            Some(&db_path),
            &mut self.data,
            &mut self.base_data,
            &mut self.conflict_pending,
            &mut self.conflict_pending_credential,
            &mut self.stale_after_failed_merge,
            lang,
        ) {
            MergeOutcome::Merged => {
                self.host_editor = None;
                self.library_editor = None;
                self.sync_settings_inputs(window, cx);
                self.sync_sftp_host_config();
                if let Some(backend) = &self.mcp_backend {
                    backend.sync_workspace_data(&self.data);
                }
                self.apply_wallpaper_theme_state();
                theme::apply_theme(self.data.preferences.theme_mode, Some(window), cx);
                self.record(
                    None,
                    "workspace.merge",
                    "Merged local pending changes with workspace on disk",
                    "saved",
                );
                self.message(
                    match lang {
                        Lang::Zh => "已合并待保存更改并成功写入工作区。",
                        Lang::En => "Merged pending changes and saved workspace.",
                    },
                    false,
                    cx,
                );
            }
            MergeOutcome::MergeConflict(notice)
            | MergeOutcome::SaveConflict(notice)
            | MergeOutcome::Failed(notice) => {
                self.message(notice, true, cx);
            }
        }
    }

    pub fn message(&mut self, text: impl Into<String>, error: bool, cx: &mut Context<Self>) {
        self.notice = text.into();
        self.notice_error = error;
        self.notice_expires_at = (!self.notice.is_empty() && self.conflict_pending.is_none())
            .then(|| Instant::now() + NOTICE_AUTO_DISMISS_AFTER);
        cx.notify();
    }

    fn poll_notice_expiry(&mut self, cx: &mut Context<Self>) {
        if should_auto_dismiss_notice(
            !self.notice.is_empty(),
            self.notice_expires_at,
            self.conflict_pending.is_some(),
            Instant::now(),
        ) {
            self.notice.clear();
            self.notice_error = false;
            self.notice_expires_at = None;
            cx.notify();
        }
    }

    /// 返回全部可用分组列表（按工作区定义顺序，并补充主机已引用的分组，保证非空）。
    pub(crate) fn available_groups(&self) -> Vec<String> {
        let mut groups = Vec::new();
        for g in &self.data.groups {
            if !g.trim().is_empty() && !groups.contains(g) {
                groups.push(g.clone());
            }
        }
        for host in &self.data.hosts {
            if !host.group.trim().is_empty() && !groups.contains(&host.group) {
                groups.push(host.group.clone());
            }
        }
        if groups.is_empty() {
            groups.push("Personal".into());
        }
        groups
    }

    /// 将新分组写入工作区并持久化，成功时记录审计并提示。
    pub(crate) fn create_group_record(&mut self, name: String, cx: &mut Context<Self>) -> bool {
        let lang = self.lang();
        if self.data.groups.contains(&name) {
            return true;
        }
        let previous = self.data.clone();
        self.data.groups.push(name.clone());
        if self.persist(cx) {
            self.record(None, "group.create", &name, "saved");
            let display = display_group_name(lang, &name);
            self.message(
                format!("{}：{display}", tr(lang, "group.created_notice")),
                false,
                cx,
            );
            true
        } else {
            self.data = previous;
            false
        }
    }

    fn submit_sidebar_new_group(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let lang = self.lang();
        if let Some(bound_dir) = self.new_group_workspace_dir.as_ref()
            && let Err(err) =
                crate::migration::ensure_draft_workspace_matches(bound_dir, &self.data_dir, lang)
        {
            let msg = err.to_string();
            self.new_group_error = msg.clone();
            self.message(msg, true, cx);
            return;
        }
        let raw = self.new_group_input.read(cx).value().to_string();
        match validate_new_group_only(&raw, &self.available_groups(), lang) {
            Ok(name) => {
                if self.create_group_record(name.clone(), cx) {
                    self.new_group_open = false;
                    self.new_group_workspace_dir = None;
                    self.new_group_error.clear();
                    self.new_group_input
                        .update(cx, |s, cx| s.set_value("", window, cx));
                    self.group_filter = Some(name);
                    self.page = Page::Hosts;
                    self.sync_terminal_visibility(cx);
                    self.sync_monitor_visibility(cx);
                    cx.notify();
                }
            }
            Err(err) => {
                self.new_group_error = err;
                cx.notify();
            }
        }
    }

    pub(crate) fn migration_activity_snapshot(
        &self,
        cx: &App,
    ) -> crate::migration::WindowActivitySnapshot {
        let active_recordings = self
            .sessions
            .iter()
            .filter(|tab| tab.terminal.read(cx).is_recording())
            .count();
        let active_sftp_transfers = self.files.active_transfer_count() + self.drop_upload_rx.len();
        let active_ai_tasks =
            self.assistant.active_task_count() + self.command_assist.active_task_count();
        let dirty_remote_editors = usize::from(
            self.files
                .editor
                .as_ref()
                .is_some_and(|editor| editor.is_dirty(cx)),
        );
        let open_config_editors = usize::from(self.host_editor.is_some())
            + usize::from(self.library_editor.is_some())
            + usize::from(self.new_group_open);
        let pending_conflicts = usize::from(self.conflict_pending.is_some());
        let active_mcp_requests = cx
            .try_global::<AppShellController>()
            .map(|ctrl| ctrl.mcp_in_flight_requests())
            .or_else(|| {
                self.mcp_gateway
                    .as_ref()
                    .map(|gw| gw.active_request_count())
            })
            .unwrap_or(0);
        crate::migration::WindowActivitySnapshot {
            active_recordings,
            active_sftp_transfers,
            active_ai_tasks,
            active_mcp_requests,
            dirty_remote_editors,
            open_config_editors,
            pending_conflicts,
        }
    }

    pub(crate) fn set_migration_in_progress(&mut self, active: bool, cx: &mut Context<Self>) {
        self.migration_in_progress = active;
        cx.notify();
    }

    pub(crate) fn notify_migration_already_in_progress(&mut self, cx: &mut Context<Self>) {
        let lang = self.lang();
        self.message(
            match lang {
                Lang::Zh => "数据目录正在后台执行迁移，请等待当前迁移完成。",
                Lang::En => {
                    "A data directory migration is already in progress. Wait for it to finish."
                }
            },
            true,
            cx,
        );
    }

    pub(crate) fn apply_migration_request_with_activity(
        &mut self,
        target_dir: PathBuf,
        activity: crate::migration::MigrationActivityReport,
        cx: &mut Context<Self>,
    ) {
        let lang = self.lang();
        if crate::data_dir_env_override_active() {
            self.confirmation = None;
            self.message(tr(lang, "settings.data_dir_env_locked"), true, cx);
            return;
        }
        if self.migration_in_progress {
            self.notify_migration_already_in_progress(cx);
            return;
        }
        if activity.has_blockers() {
            self.confirmation = None;
            self.message(activity.format_blocker_message(lang), true, cx);
            return;
        }
        match crate::validate_data_dir_target(&self.data_dir, &target_dir) {
            Ok(normalized) => {
                let target_has_existing_db = crate::migration::inspect_target_dir(&normalized)
                    == crate::migration::TargetWorkspaceState::ExistingWorkspace;
                self.confirmation = Some(Confirmation::MigrateDataDir {
                    target_dir: normalized,
                    target_has_existing_db,
                });
                cx.notify();
            }
            Err(crate::DataDirTargetError::SameAsCurrent) => {
                self.message(tr(lang, "settings.data_dir_same"), false, cx);
            }
            Err(crate::DataDirTargetError::InsideCurrent) => {
                self.message(tr(lang, "settings.data_dir_nested_err"), true, cx);
            }
            Err(crate::DataDirTargetError::AncestorOfCurrent) => {
                self.message(tr(lang, "settings.data_dir_parent_err"), true, cx);
            }
        }
    }

    /// 延迟到当前 `Workspace` 借用释放后，经由顶层 `AppShellController` 触发迁移前置校验，彻底避免 GPUI 实体重入。
    fn schedule_data_dir_migration_request(&mut self, target_dir: PathBuf, cx: &mut Context<Self>) {
        if crate::data_dir_env_override_active() {
            let lang = self.lang();
            self.confirmation = None;
            self.message(tr(lang, "settings.data_dir_env_locked"), true, cx);
            return;
        }
        if let Some(ctrl) = cx.try_global::<AppShellController>().cloned() {
            let ws_entity = cx.entity_id();
            cx.defer(move |cx| {
                ctrl.request_data_dir_migration_from(ws_entity, target_dir, cx);
            });
        } else {
            let mut activity = crate::migration::MigrationActivityReport::default();
            activity.record_window(self.migration_activity_snapshot(cx));
            self.apply_migration_request_with_activity(target_dir, activity, cx);
        }
    }

    /// 延迟到当前 `Workspace` 借用释放后，经由顶层 `AppShellController` 执行迁移加锁与后台迁移启动。
    fn schedule_data_dir_migration_execution(
        &mut self,
        target_dir: PathBuf,
        source_handle: AnyWindowHandle,
        cx: &mut Context<Self>,
    ) {
        if crate::data_dir_env_override_active() {
            let lang = self.lang();
            self.confirmation = None;
            self.message(tr(lang, "settings.data_dir_env_locked"), true, cx);
            return;
        }
        if let Some(ctrl) = cx.try_global::<AppShellController>().cloned() {
            let ws_entity = cx.entity_id();
            cx.defer(move |cx| {
                ctrl.begin_data_dir_migration_from(ws_entity, source_handle, target_dir, cx);
            });
        } else {
            let lang = self.lang();
            let mut activity = crate::migration::MigrationActivityReport::default();
            activity.record_window(self.migration_activity_snapshot(cx));
            if activity.has_blockers() {
                self.message(activity.format_blocker_message(lang), true, cx);
                return;
            }
            self.start_background_data_dir_migration(target_dir, source_handle, None, None, cx);
        }
    }

    fn choose_data_dir_for_migration(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let lang = self.lang();
        if crate::data_dir_env_override_active() {
            self.message(tr(lang, "settings.data_dir_env_locked"), true, cx);
            return;
        }
        let prompt = tr(lang, "settings.choose_data_dir_prompt").to_owned();
        let ws_entity = cx.entity_id();
        let selected = pick_path(cx, &prompt, true);
        cx.spawn_in(window, async move |this, cx| match selected.await {
            Ok(Some(path)) => {
                // 在顶层 `cx.update`（而非 `this.update`）进入控制器，避免对当前 Workspace 实体形成二次借用。
                let _ = cx.update(|_, cx| {
                    if let Some(ctrl) = cx.try_global::<AppShellController>().cloned() {
                        ctrl.request_data_dir_migration_from(ws_entity, path, cx);
                    } else {
                        let _ = this.update(cx, |this, cx| {
                            let mut activity = crate::migration::MigrationActivityReport::default();
                            activity.record_window(this.migration_activity_snapshot(cx));
                            this.apply_migration_request_with_activity(path, activity, cx);
                        });
                    }
                });
            }
            Ok(None) => {}
            Err(error) => {
                let _ = this.update(cx, |this, cx| {
                    let lang = this.lang();
                    this.message(
                        match lang {
                            Lang::Zh => format!("选择数据存储目录失败：{error:#}"),
                            Lang::En => format!("Could not choose data directory: {error:#}"),
                        },
                        true,
                        cx,
                    );
                });
            }
        })
        .detach();
    }

    pub(crate) fn start_background_data_dir_migration(
        &mut self,
        target_dir: PathBuf,
        source_handle: AnyWindowHandle,
        ctrl: Option<AppShellController>,
        guard: Option<crate::migration::MigrationWriteGuard>,
        cx: &mut Context<Self>,
    ) {
        let lang = self.lang();
        if crate::data_dir_env_override_active() {
            self.migration_in_progress = false;
            if let (Some(ctrl_ref), Some(g)) = (ctrl, guard) {
                cx.defer(move |cx| ctrl_ref.finish_migration(g, None, cx));
            }
            self.message(tr(lang, "settings.data_dir_env_locked"), true, cx);
            return;
        }
        self.migration_in_progress = true;
        self.message(
            match lang {
                Lang::Zh => "正在后台迁移数据目录，请等待校验完成（迁移期间暂禁修改配置）...",
                Lang::En => {
                    "Migrating data directory in background; writes are paused until verification completes..."
                }
            },
            false,
            cx,
        );

        let old_dir = self.data_dir.clone();
        let source_db = old_dir.join("workspace.db");
        let ctrl_for_task = ctrl;

        cx.spawn(async move |this, cx| {
            let old_dir_bg = old_dir.clone();
            let target_dir_bg = target_dir.clone();
            let migration_result = cx
                .background_executor()
                .spawn(async move {
                    crate::migration::migrate_workspace_data_dir_from_db_path(
                        &source_db,
                        &old_dir_bg,
                        &target_dir_bg,
                    )
                })
                .await;

            let mut guard = guard;
            let _ = cx.update(|cx| {
                let release_lock = |guard: &mut Option<crate::migration::MigrationWriteGuard>,
                                    switched: Option<(PathBuf, AnyWindowHandle)>,
                                    cx: &mut App| {
                    if let (Some(ctrl_ref), Some(g)) = (ctrl_for_task.as_ref(), guard.take()) {
                        ctrl_ref.finish_migration(g, switched, cx);
                    }
                };

                let migrated = match migration_result {
                    Ok(outcome) => {
                        matches!(outcome, crate::migration::MigrationOutcome::Migrated)
                    }
                    Err(error) => {
                        release_lock(&mut guard, None, cx);
                        let _ = this.update(cx, |this, cx| {
                            let lang = this.lang();
                            this.migration_in_progress = false;
                            this.message(
                                match lang {
                                    Lang::Zh => format!("迁移数据存储目录失败：{error:#}"),
                                    Lang::En => {
                                        format!("Data directory migration failed: {error:#}")
                                    }
                                },
                                true,
                                cx,
                            );
                        });
                        return;
                    }
                };

                let new_store = match Store::open(target_dir.join("workspace.db")) {
                    Ok(store) => store,
                    Err(error) => {
                        release_lock(&mut guard, None, cx);
                        let _ = this.update(cx, |this, cx| {
                            let lang = this.lang();
                            this.migration_in_progress = false;
                            this.message(
                                match lang {
                                    Lang::Zh => format!("打开新目录工作区数据库失败：{error:#}"),
                                    Lang::En => {
                                        format!(
                                            "Could not open migrated workspace database: {error:#}"
                                        )
                                    }
                                },
                                true,
                                cx,
                            );
                        });
                        return;
                    }
                };
                let mut new_data = match new_store.load() {
                    Ok(data) => data,
                    Err(error) => {
                        release_lock(&mut guard, None, cx);
                        let _ = this.update(cx, |this, cx| {
                            let lang = this.lang();
                            this.migration_in_progress = false;
                            this.message(
                                match lang {
                                    Lang::Zh => format!("加载新目录工作区数据失败：{error:#}"),
                                    Lang::En => {
                                        format!(
                                            "Could not load migrated workspace data: {error:#}"
                                        )
                                    }
                                },
                                true,
                                cx,
                            );
                        });
                        return;
                    }
                };
                if new_data.groups.is_empty() {
                    new_data.groups.push("Personal".into());
                }
                let new_audit = new_store
                    .audit_events_page(None, AUDIT_PAGE_SIZE)
                    .unwrap_or_default();

                if let Err(error) = crate::save_configured_data_dir(&target_dir) {
                    release_lock(&mut guard, None, cx);
                    let _ = this.update(cx, |this, cx| {
                        let lang = this.lang();
                        this.migration_in_progress = false;
                        this.message(
                            match lang {
                                Lang::Zh => format!("保存新数据目录配置失败：{error:#}"),
                                Lang::En => {
                                    format!("Could not persist data directory setting: {error:#}")
                                }
                            },
                            true,
                            cx,
                        );
                    });
                    return;
                }

                let mut store_opt = Some(new_store);
                let mut data_opt = Some(new_data);
                let mut audit_opt = Some(new_audit);
                let target_dir_for_win = target_dir.clone();
                let applied_with_window = source_handle
                    .update(cx, |_, window, cx| {
                        if let (Some(store), Some(data), Some(audit)) =
                            (store_opt.take(), data_opt.take(), audit_opt.take())
                        {
                            let _ = this.update(cx, |this, cx| {
                                this.apply_switched_data_dir(
                                    target_dir_for_win,
                                    store,
                                    data,
                                    audit,
                                    Some(window),
                                    cx,
                                );
                            });
                        }
                    })
                    .is_ok();
                if !applied_with_window
                    && let (Some(store), Some(data), Some(audit)) =
                        (store_opt.take(), data_opt.take(), audit_opt.take())
                {
                    let _ = this.update(cx, |this, cx| {
                        this.apply_switched_data_dir(
                            target_dir.clone(),
                            store,
                            data,
                            audit,
                            None,
                            cx,
                        );
                    });
                }

                release_lock(
                    &mut guard,
                    Some((target_dir.clone(), source_handle)),
                    cx,
                );

                let _ = this.update(cx, |this, cx| {
                    let lang = this.lang();
                    this.migration_in_progress = false;
                    let detail = format!("{} -> {}", old_dir.display(), target_dir.display());
                    this.record(
                        None,
                        "workspace.migrate_dir",
                        &detail,
                        if migrated { "migrated" } else { "switched" },
                    );

                    let mut notice = match (lang, migrated) {
                        (Lang::Zh, true) => format!(
                            "已自动迁移数据并切换至新目录：{}（原目录数据已安全保留作为备份）。",
                            target_dir.display()
                        ),
                        (Lang::Zh, false) => {
                            format!(
                                "已切换至目标目录中的现有工作区：{}。",
                                target_dir.display()
                            )
                        }
                        (Lang::En, true) => format!(
                            "Workspace data migrated and switched to {} (original folder preserved as backup).",
                            target_dir.display()
                        ),
                        (Lang::En, false) => format!(
                            "Switched to existing workspace in {}.",
                            target_dir.display()
                        ),
                    };
                    if crate::data_dir_env_override_active() {
                        notice.push(' ');
                        notice.push_str(tr(lang, "settings.data_dir_env_notice"));
                    }
                    this.message(notice, false, cx);
                });
            });
        })
        .detach();
    }

    /// 发起窗口与其余已打开窗口共用的工作区目录切换刷新逻辑（统一清理草稿并刷新主题/设置输入/SFTP/AI 状态）。
    pub(crate) fn apply_switched_data_dir(
        &mut self,
        new_dir: PathBuf,
        new_store: Store,
        new_data: WorkspaceData,
        new_audit: workspace_store::AuditPage,
        window: Option<&mut Window>,
        cx: &mut Context<Self>,
    ) {
        let theme_mode = new_data.preferences.theme_mode;
        self.store = new_store;
        self.data_dir = new_dir;
        self.data = new_data.clone();
        self.base_data = new_data;
        self.conflict_pending = None;
        self.conflict_pending_credential = None;
        self.stale_after_failed_merge = false;
        self.audit_total_count = new_audit.total_count;
        self.audit_next_cursor = new_audit.next_before_sequence;
        self.audit = new_audit.items.into_iter().map(|r| r.event).collect();
        self.host_editor = None;
        self.library_editor = None;
        self.new_group_open = false;
        self.new_group_workspace_dir = None;
        self.new_group_error.clear();
        self.confirmation = None;
        self.assistant.on_workspace_switched();
        self.command_assist.on_workspace_switched();
        self.sync_sftp_host_config();
        self.apply_wallpaper_theme_state();
        if let Some(window) = window {
            self.sync_settings_inputs(window, cx);
            let log_placeholder = self.data_dir.join("logs").to_string_lossy().into_owned();
            self.setting_log_dir.update(cx, |state, cx| {
                state.set_placeholder(log_placeholder, window, cx);
            });
            theme::apply_theme(theme_mode, Some(window), cx);
        } else {
            self.settings_mcp
                .sync_from_preferences(&self.data.preferences, &self.store, None, cx);
        }
        cx.notify();
    }

    /// 供其他已打开窗口响应数据目录切换事件，复用统一刷新逻辑更新存储连接、草稿清理与界面状态。
    pub fn adopt_migrated_data_dir(
        &mut self,
        new_dir: PathBuf,
        window: Option<&mut Window>,
        cx: &mut Context<Self>,
    ) {
        if let Ok(new_store) = Store::open(new_dir.join("workspace.db"))
            && let Ok(mut loaded) = new_store.load()
        {
            if loaded.groups.is_empty() {
                loaded.groups.push("Personal".into());
            }
            let new_audit = new_store
                .audit_events_page(None, AUDIT_PAGE_SIZE)
                .unwrap_or_default();
            self.apply_switched_data_dir(new_dir, new_store, loaded, new_audit, window, cx);
        }
    }

    pub(crate) fn reload_audit_first_page(&mut self) -> anyhow::Result<()> {
        let page = self.store.audit_events_page(None, AUDIT_PAGE_SIZE)?;
        self.audit_total_count = page.total_count;
        self.audit_next_cursor = page.next_before_sequence;
        self.audit = page.items.into_iter().map(|r| r.event).collect();
        Ok(())
    }

    pub(crate) fn load_more_audit_events(&mut self, cx: &mut Context<Self>) {
        let Some(cursor) = self.audit_next_cursor else {
            return;
        };
        let lang = self.lang();
        match self.store.audit_events_page(Some(cursor), AUDIT_PAGE_SIZE) {
            Ok(page) => {
                self.audit_total_count = page.total_count;
                self.audit_next_cursor = page.next_before_sequence;
                self.audit.extend(page.items.into_iter().map(|r| r.event));
                cx.notify();
            }
            Err(error) => {
                self.message(
                    format!("{}: {error:#}", tr(lang, "audit.load_failed")),
                    true,
                    cx,
                );
            }
        }
    }

    pub fn record(&mut self, host: Option<String>, action: &str, detail: &str, outcome: &str) {
        let event = AuditEvent::new(host, action, nebulaterm_ai::redact_context(detail), outcome);
        if self.migration_in_progress {
            self.audit.insert(0, event);
            if self.audit_next_cursor.is_none() {
                self.audit_total_count = self.audit_total_count.max(self.audit.len());
            }
            return;
        }
        if let Err(error) = self.store.append_audit(&event) {
            let lang = self.lang();
            self.notice = match lang {
                Lang::Zh => format!("保存审计记录失败：{error}"),
                Lang::En => format!("Audit could not be saved: {error}"),
            };
            self.notice_error = true;
            if self.conflict_pending.is_none() {
                self.notice_expires_at = Some(Instant::now() + NOTICE_AUTO_DISMISS_AFTER);
            }
        } else {
            self.audit.insert(0, event);
            self.audit_total_count = self.audit_total_count.saturating_add(1);
        }
    }

    pub fn transport_options(&self) -> ssh_transport::SshOptions {
        ssh_transport::SshOptions {
            known_hosts_file: Some(self.data_dir.join("known_hosts")),
        }
    }

    fn default_log_dir(&self) -> PathBuf {
        self.data
            .preferences
            .session_log_dir
            .clone()
            .unwrap_or_else(|| self.data_dir.join("logs"))
    }

    fn attach_terminal_tab(
        &mut self,
        host: Option<Host>,
        label: String,
        terminal: Entity<TerminalView>,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        let lang = self.lang();
        let twemoji = self.data.preferences.terminal_twemoji;
        let highlight = self.data.preferences.terminal_syntax_highlight;
        let auto_record = self.data.preferences.auto_record_logs;
        let log_dir = self.default_log_dir();

        let drop_host = host.clone();
        let weak_ws = cx.entity().downgrade();

        terminal.update(cx, |view, cx| {
            view.set_language(lang, cx);
            view.set_twemoji_enabled(twemoji, cx);
            view.set_syntax_highlight_enabled(highlight, cx);
            view.set_default_log_dir(Some(log_dir.clone()));
            // R01: 禁用默认自动接收，远端发起 sz 时统一走终端横幅确认/选目录。
            view.set_zmodem_download_dir(None);
            if auto_record {
                let _ = std::fs::create_dir_all(&log_dir);
                let log_path = log_dir.join(make_session_log_filename(&label));
                let _ = view.start_recording(log_path);
            }
            if let Some(ssh_host) = drop_host.filter(|h| h.protocol == HostProtocol::Ssh) {
                view.set_on_files_dropped(move |paths, _window, cx| {
                    let ssh_host = ssh_host.clone();
                    let _ = weak_ws.update(cx, |this, cx| {
                        this.upload_dropped_files_to_host(&ssh_host, &paths, cx);
                    });
                });
            }
        });
        terminal.read(cx).focus_handle().focus(window);

        let host_id = host.as_ref().map(|h| h.id.clone());
        let is_ssh = host
            .as_ref()
            .is_some_and(|h| h.protocol == HostProtocol::Ssh);
        self.sessions.push(SessionTab {
            id: core_model::new_id(),
            label,
            host: host.clone(),
            terminal,
            connection_generation: 1,
        });
        self.active_session = Some(self.sessions.len() - 1);
        self.files_view_visible = false;
        self.page = Page::Terminal;
        self.sync_terminal_visibility(cx);
        self.sync_monitor_target(cx);
        self.sync_monitor_visibility(cx);
        self.sync_mcp_sessions_snapshot(cx);
        self.sync_mcp_active_target();
        self.on_command_assist_context_changed(cx);

        if is_ssh && let Some(ssh_host) = &host {
            self.start_auto_tunnels_for_host(ssh_host, cx);
        }
        let _ = host_id;
        cx.notify();
    }

    fn upload_dropped_files_to_host(
        &mut self,
        host: &Host,
        paths: &[PathBuf],
        cx: &mut Context<Self>,
    ) {
        let lang = self.lang();
        let valid: Vec<PathBuf> = paths
            .iter()
            .filter(|p| p.is_file() || p.is_dir())
            .cloned()
            .collect();
        if valid.is_empty() {
            self.message(tr(lang, "files.no_valid_drop"), true, cx);
            return;
        }
        let askpass = match self.host_askpass(host) {
            Ok(secret) => secret,
            Err(error) => {
                let detail = crate::hosts::format_vault_error(lang, &error);
                self.message(
                    match lang {
                        Lang::Zh => format!("读取已保存密码用于 SFTP 上传失败：{detail}"),
                        Lang::En => {
                            format!("Could not load saved password for SFTP upload: {detail}")
                        }
                    },
                    true,
                    cx,
                );
                return;
            }
        };
        let target_dir = ".".to_owned();
        let options = self.transport_options();
        let host_clone = host.clone();
        let host_id = host.id.clone();
        let host_label = host.label.clone();
        let count = valid.len();
        let (tx, rx) = mpsc::channel();
        self.drop_upload_rx.push(rx);
        self.message(
            match lang {
                Lang::Zh => format!("正在向 {host_label}:{target_dir} 上传 {count} 个拖入条目..."),
                Lang::En => {
                    format!("Uploading {count} dropped item(s) to {host_label}:{target_dir}...")
                }
            },
            false,
            cx,
        );
        std::thread::spawn(move || {
            let client = SftpClient::new(host_clone, options).with_optional_askpass(askpass);
            let mut uploaded = 0usize;
            let mut err_msg = None;
            for local in valid {
                let res = if local.is_dir() {
                    client.upload_dir_into(&local, &target_dir)
                } else {
                    let name = local
                        .file_name()
                        .and_then(|s| s.to_str())
                        .unwrap_or("upload.bin");
                    let remote_path = if target_dir == "." {
                        name.to_owned()
                    } else if target_dir.ends_with('/') {
                        format!("{target_dir}{name}")
                    } else {
                        format!("{target_dir}/{name}")
                    };
                    client.upload(&local, &remote_path)
                };
                match res {
                    Ok(()) => uploaded += 1,
                    Err(error) => {
                        err_msg = Some(format!("{error:#}"));
                        break;
                    }
                }
            }
            let _ = tx.send(DropUploadResult {
                host_id,
                host_label,
                remote_dir: target_dir,
                uploaded,
                error: err_msg,
            });
        });
    }

    fn poll_drop_uploads(&mut self, cx: &mut Context<Self>) {
        if self.drop_upload_rx.is_empty() {
            return;
        }
        let lang = self.lang();
        let mut remaining = Vec::new();
        let receivers = std::mem::take(&mut self.drop_upload_rx);
        for rx in receivers {
            match rx.try_recv() {
                Ok(res) => {
                    if let Some(err) = res.error {
                        self.record(
                            Some(res.host_id),
                            "sftp.drop_upload",
                            &res.remote_dir,
                            "failed",
                        );
                        self.message(
                            match lang {
                                Lang::Zh => format!("拖拽上传到 {} 失败：{err}", res.host_label),
                                Lang::En => {
                                    format!("Dropped upload to {} failed: {err}", res.host_label)
                                }
                            },
                            true,
                            cx,
                        );
                    } else {
                        self.record(
                            Some(res.host_id),
                            "sftp.drop_upload",
                            &format!("{} item(s) -> {}", res.uploaded, res.remote_dir),
                            "completed",
                        );
                        self.message(
                            match lang {
                                Lang::Zh => format!(
                                    "已成功上传 {} 个条目到 {}:{}",
                                    res.uploaded, res.host_label, res.remote_dir
                                ),
                                Lang::En => format!(
                                    "Uploaded {} item(s) to {}:{}",
                                    res.uploaded, res.host_label, res.remote_dir
                                ),
                            },
                            false,
                            cx,
                        );
                    }
                }
                Err(mpsc::TryRecvError::Empty) => remaining.push(rx),
                Err(mpsc::TryRecvError::Disconnected) => {}
            }
        }
        self.drop_upload_rx = remaining;
    }

    fn poll_pending_connects(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        if self.pending_connects.is_empty() {
            return;
        }
        let lang = self.lang();
        let mut remaining = Vec::new();
        let receivers = std::mem::take(&mut self.pending_connects);
        let font_size = self.data.preferences.terminal_font_size;
        for rx in receivers {
            match rx.try_recv() {
                Ok(PendingConnectResult::Telnet { host, result }) => match result {
                    Ok(session) => {
                        let label = host.label.clone();
                        let terminal =
                            cx.new(|cx| TerminalView::from_telnet(session, font_size, cx));
                        self.record(
                            Some(host.id.clone()),
                            "session.open",
                            &format!("{label} (Telnet)"),
                            "connected",
                        );
                        self.attach_terminal_tab(Some(host), label, terminal, window, cx);
                    }
                    Err(error) => {
                        self.record(Some(host.id), "session.open", "Telnet", "failed");
                        self.message(
                            match lang {
                                Lang::Zh => format!("Telnet 连接失败：{error:#}"),
                                Lang::En => format!("Cannot connect Telnet: {error:#}"),
                            },
                            true,
                            cx,
                        );
                    }
                },
                Ok(PendingConnectResult::Rdp { host, result }) => match result {
                    Ok(handle) => {
                        let pid = handle.pid();
                        let fallback_reason = handle.credential_fallback_reason();
                        let label = host.label.clone();
                        let address = host.address.clone();
                        let host_id = host.id.clone();
                        self.rdp_handles.push((host_id.clone(), handle));
                        self.record(
                            Some(host_id),
                            "rdp.launch",
                            &format!("{label} ({}:{})", host.address, host.port),
                            match fallback_reason {
                                Some(
                                    ssh_transport::RdpCredentialFallbackReason::ExternalCredentialPreserved,
                                ) => {
                                    "mstsc started; preserved existing Windows credential (interactive login)"
                                }
                                Some(
                                    ssh_transport::RdpCredentialFallbackReason::ActiveLeaseConflict,
                                ) => {
                                    "mstsc started; concurrent RDP credential conflict preserved active session (interactive login)"
                                }
                                None => "mstsc started",
                            },
                        );
                        self.message(
                            match fallback_reason {
                                Some(
                                    ssh_transport::RdpCredentialFallbackReason::ExternalCredentialPreserved,
                                ) => match lang {
                                    Lang::Zh => format!(
                                        "检测到 Windows 凭据管理器已存在 {address} 的非 NebulaTerm 条目，已保留原凭据未覆盖，mstsc 将弹窗交互登录 (PID {pid})。"
                                    ),
                                    Lang::En => format!(
                                        "Preserved existing non-NebulaTerm Windows credential for {address}; mstsc will prompt interactively (PID {pid})."
                                    ),
                                },
                                Some(
                                    ssh_transport::RdpCredentialFallbackReason::ActiveLeaseConflict,
                                ) => match lang {
                                    Lang::Zh => format!(
                                        "{address} 已存在使用其他账号或密码的活跃 RDP 会话，已保留现有凭据未覆盖，mstsc 将弹窗交互登录 (PID {pid})。"
                                    ),
                                    Lang::En => format!(
                                        "Another active RDP session for {address} uses different credentials; existing credential was preserved and mstsc will prompt interactively (PID {pid})."
                                    ),
                                },
                                None => match lang {
                                    Lang::Zh => {
                                        format!("已启动 {label} 的 RDP 远程桌面 (PID {pid})。")
                                    }
                                    Lang::En => {
                                        format!("Launched RDP desktop for {label} (PID {pid}).")
                                    }
                                },
                            },
                            false,
                            cx,
                        );
                    }
                    Err(error) => {
                        self.record(Some(host.id), "rdp.launch", &host.label, "failed");
                        self.message(
                            match lang {
                                Lang::Zh => format!("启动 RDP 远程桌面失败：{error:#}"),
                                Lang::En => format!("Could not launch RDP: {error:#}"),
                            },
                            true,
                            cx,
                        );
                    }
                },
                Err(mpsc::TryRecvError::Empty) => remaining.push(rx),
                Err(mpsc::TryRecvError::Disconnected) => {}
            }
        }
        self.pending_connects = remaining;
    }

    fn poll_rdp_handles(&mut self) {
        self.rdp_handles
            .retain_mut(|(_, handle)| handle.is_running().unwrap_or(false));
    }

    pub fn connect(&mut self, host: Option<Host>, window: &mut Window, cx: &mut Context<Self>) {
        let lang = self.lang();
        let Some(host) = host else {
            let scrollback = self.data.preferences.terminal_scrollback;
            let font_size = self.data.preferences.terminal_font_size;
            match TerminalSession::local(32, 110, scrollback) {
                Ok(session) => {
                    let terminal = cx.new(|cx| TerminalView::new(session, font_size, cx));
                    self.record(None, "session.open", "Local terminal", "started");
                    self.attach_terminal_tab(
                        None,
                        tr(lang, "terminal.local_terminal").into(),
                        terminal,
                        window,
                        cx,
                    );
                }
                Err(error) => self.message(
                    match lang {
                        Lang::Zh => format!("无法打开本地终端：{error:#}"),
                        Lang::En => format!("Cannot open session: {error:#}"),
                    },
                    true,
                    cx,
                ),
            }
            return;
        };

        let scrollback = self.data.preferences.terminal_scrollback;
        let font_size = self.data.preferences.terminal_font_size;

        match host.protocol {
            HostProtocol::Ssh => {
                let askpass = match self.host_askpass(&host) {
                    Ok(secret) => secret,
                    Err(error) => {
                        let detail = crate::hosts::format_vault_error(lang, &error);
                        self.message(
                            match lang {
                                Lang::Zh => format!("读取已保存 SSH 密码失败：{detail}"),
                                Lang::En => format!("Could not load saved SSH password: {detail}"),
                            },
                            true,
                            cx,
                        );
                        return;
                    }
                };
                match TerminalSession::ssh_with_askpass(
                    &host,
                    &self.transport_options(),
                    askpass.as_ref(),
                    32,
                    110,
                    scrollback,
                ) {
                    Ok(session) => {
                        let label = host.label.clone();
                        let terminal = cx.new(|cx| TerminalView::new(session, font_size, cx));
                        self.record(
                            Some(host.id.clone()),
                            "session.open",
                            &label,
                            "process started; authentication pending",
                        );
                        self.attach_terminal_tab(Some(host), label, terminal, window, cx);
                    }
                    Err(error) => self.message(
                        match lang {
                            Lang::Zh => format!("无法打开 SSH 会话：{error:#}"),
                            Lang::En => format!("Cannot open SSH session: {error:#}"),
                        },
                        true,
                        cx,
                    ),
                }
            }
            HostProtocol::Serial => {
                let Some(serial_cfg) = &host.serial else {
                    self.message(
                        match lang {
                            Lang::Zh => "该主机缺少串口设备配置。",
                            Lang::En => "Serial port configuration is missing for this host.",
                        },
                        true,
                        cx,
                    );
                    return;
                };
                let params = SerialParams::from_core(serial_cfg);
                match SerialSession::open(&params, 32, 110, scrollback) {
                    Ok(session) => {
                        let label = host.label.clone();
                        let terminal =
                            cx.new(|cx| TerminalView::from_serial(session, font_size, cx));
                        self.record(
                            Some(host.id.clone()),
                            "session.open",
                            &format!("{label} (Serial {})", serial_cfg.port),
                            "opened",
                        );
                        self.attach_terminal_tab(Some(host), label, terminal, window, cx);
                    }
                    Err(error) => self.message(
                        match lang {
                            Lang::Zh => format!("无法打开串口：{error:#}"),
                            Lang::En => format!("Cannot open serial port: {error:#}"),
                        },
                        true,
                        cx,
                    ),
                }
            }
            HostProtocol::Telnet => {
                let (tx, rx) = mpsc::channel();
                self.pending_connects.push(rx);
                let host_clone = host.clone();
                self.message(
                    match lang {
                        Lang::Zh => format!("正在连接 Telnet {}:{}...", host.address, host.port),
                        Lang::En => format!("Connecting Telnet {}:{}...", host.address, host.port),
                    },
                    false,
                    cx,
                );
                std::thread::spawn(move || {
                    let result = TelnetSession::connect(
                        &host_clone.address,
                        host_clone.port,
                        32,
                        110,
                        scrollback,
                    );
                    let _ = tx.send(PendingConnectResult::Telnet {
                        host: host_clone,
                        result,
                    });
                });
            }
            HostProtocol::Rdp => {
                let password = match self.store.load_host_password(&host.id) {
                    Ok(Some(pw)) => match AskpassSecret::new(pw) {
                        Ok(secret) => Some(secret),
                        Err(error) => {
                            self.message(
                                match lang {
                                    Lang::Zh => format!("已保存的 RDP 密码无效：{error:#}"),
                                    Lang::En => format!("Invalid saved RDP password: {error:#}"),
                                },
                                true,
                                cx,
                            );
                            return;
                        }
                    },
                    Ok(None) => None,
                    Err(error) => {
                        let detail = crate::hosts::format_vault_error(lang, &error);
                        self.message(
                            match lang {
                                Lang::Zh => format!("读取已保存 RDP 密码失败：{detail}"),
                                Lang::En => format!("Could not load saved RDP password: {detail}"),
                            },
                            true,
                            cx,
                        );
                        return;
                    }
                };
                let (tx, rx) = mpsc::channel();
                self.pending_connects.push(rx);
                let host_clone = host.clone();
                self.message(
                    match lang {
                        Lang::Zh => format!("正在为 {} 启动 RDP 远程桌面...", host.label),
                        Lang::En => format!("Launching RDP session for {}...", host.label),
                    },
                    false,
                    cx,
                );
                std::thread::spawn(move || {
                    let user = (!host_clone.username.trim().is_empty())
                        .then_some(host_clone.username.as_str());
                    let domain = host_clone
                        .rdp_domain
                        .as_deref()
                        .filter(|s| !s.trim().is_empty());
                    let result = ssh_transport::launch_rdp_session(
                        &host_clone.address,
                        host_clone.port,
                        user,
                        domain,
                        password.as_ref(),
                    );
                    let _ = tx.send(PendingConnectResult::Rdp {
                        host: host_clone,
                        result,
                    });
                });
            }
        }
    }

    fn poll_host_key_prompts(&mut self, cx: &mut Context<Self>) {
        let mut changed = false;

        // 清理任何因外部替换/清空 confirmation 而脱管的 responder，确保 fail-closed 不阻塞子进程。
        let active_id = match &self.confirmation {
            Some(Confirmation::TrustHostKey { request_id, .. }) => Some(request_id.as_str()),
            _ => None,
        };
        let queued_ids: Vec<String> = self
            .queued_host_key_prompts
            .iter()
            .filter_map(|item| match item {
                Confirmation::TrustHostKey { request_id, .. } => Some(request_id.clone()),
                _ => None,
            })
            .collect();
        self.host_key_responders
            .retain(|id, _| active_id == Some(id.as_str()) || queued_ids.iter().any(|q| q == id));

        for tab in &self.sessions {
            while let Some(pending) = tab.terminal.read(cx).take_host_key_prompt() {
                let request_id = core_model::new_id();
                let host_id = tab.host.as_ref().map(|h| h.id.clone());
                let target = tab
                    .host
                    .as_ref()
                    .map(|h| format!("{}:{}", h.destination(), h.port))
                    .unwrap_or_else(|| tab.label.clone());
                let prompt = pending.prompt().to_owned();
                self.host_key_responders.insert(request_id.clone(), pending);
                self.queued_host_key_prompts
                    .push_back(Confirmation::TrustHostKey {
                        request_id,
                        session_id: tab.id.clone(),
                        host_id,
                        host_label: tab.label.clone(),
                        target,
                        prompt,
                    });
                changed = true;
            }
        }

        if self.confirmation.is_none() && self.promote_next_host_key_prompt() {
            changed = true;
        }
        if changed {
            cx.notify();
        }
    }

    fn promote_next_host_key_prompt(&mut self) -> bool {
        if self.confirmation.is_some() {
            return false;
        }
        while let Some(next) = self.queued_host_key_prompts.pop_front() {
            let valid = match &next {
                Confirmation::TrustHostKey {
                    request_id,
                    session_id,
                    ..
                } => {
                    self.sessions.iter().any(|tab| &tab.id == session_id)
                        && self.host_key_responders.contains_key(request_id)
                }
                _ => true,
            };
            if valid {
                self.confirmation = Some(next);
                return true;
            }
            if let Confirmation::TrustHostKey { request_id, .. } = next
                && let Some(responder) = self.host_key_responders.remove(&request_id)
            {
                responder.reject();
            }
        }
        false
    }

    fn reject_host_key_prompts_for_session(&mut self, session_id: &str) {
        let mut removed_active = false;
        if let Some(Confirmation::TrustHostKey {
            request_id,
            session_id: active_sid,
            ..
        }) = &self.confirmation
            && active_sid == session_id
        {
            let id = request_id.clone();
            self.confirmation = None;
            if let Some(responder) = self.host_key_responders.remove(&id) {
                responder.reject();
            }
            removed_active = true;
        }
        let mut remaining = VecDeque::new();
        while let Some(item) = self.queued_host_key_prompts.pop_front() {
            match &item {
                Confirmation::TrustHostKey {
                    request_id,
                    session_id: queued_sid,
                    ..
                } if queued_sid == session_id => {
                    if let Some(responder) = self.host_key_responders.remove(request_id) {
                        responder.reject();
                    }
                }
                _ => remaining.push_back(item),
            }
        }
        self.queued_host_key_prompts = remaining;
        if removed_active {
            let _ = self.promote_next_host_key_prompt();
        }
    }

    fn reject_all_host_key_prompts(&mut self) {
        if matches!(self.confirmation, Some(Confirmation::TrustHostKey { .. })) {
            self.confirmation = None;
        }
        self.queued_host_key_prompts.clear();
        for (_, responder) in self.host_key_responders.drain() {
            responder.reject();
        }
    }

    fn cancel_confirmation(&mut self, cx: &mut Context<Self>) {
        let lang = self.lang();
        match self.confirmation.take() {
            Some(Confirmation::TrustHostKey {
                request_id,
                host_id,
                host_label,
                target,
                ..
            }) => {
                if let Some(responder) = self.host_key_responders.remove(&request_id) {
                    responder.reject();
                }
                self.record(
                    host_id,
                    "host_key.trust",
                    &format!("{host_label} ({target})"),
                    "rejected",
                );
                self.message(tr(lang, "confirm.host_key_rejected_notice"), true, cx);
            }
            Some(Confirmation::McpApproval {
                ticket_id,
                is_read_authorization,
                tool_name,
                ..
            }) => {
                if let Some(gateway) = &self.mcp_gateway {
                    gateway.reject_ticket(&ticket_id);
                }
                self.message(
                    match (lang, is_read_authorization) {
                        (Lang::Zh, true) => format!("已拒绝正文读取请求：{tool_name}"),
                        (Lang::En, true) => format!("Rejected content read request: {tool_name}"),
                        (Lang::Zh, false) => format!("已拒绝 MCP 操作：{tool_name}"),
                        (Lang::En, false) => format!("Rejected MCP action: {tool_name}"),
                    },
                    true,
                    cx,
                );
            }
            _ => {}
        }
        let _ = self.promote_next_queued_confirmation();
        cx.notify();
    }

    fn close_session(&mut self, index: usize, window: &mut Window, cx: &mut Context<Self>) {
        if index >= self.sessions.len() {
            return;
        }
        let (closed_session_id, closed_host_id) = {
            let tab = &self.sessions[index];
            tab.terminal.update(cx, |view, _| {
                if view.is_recording() {
                    let _ = view.stop_recording();
                }
            });
            (
                tab.id.clone(),
                tab.host
                    .as_ref()
                    .filter(|h| h.protocol == HostProtocol::Ssh)
                    .map(|h| h.id.clone()),
            )
        };

        self.reject_host_key_prompts_for_session(&closed_session_id);
        self.sessions.remove(index);
        if let Some(host_id) = closed_host_id {
            self.stop_auto_tunnels_for_host(&host_id, cx);
        }

        let prev_active = self.active_session;
        self.active_session = active_after_close(self.active_session, index, self.sessions.len());
        self.split_session = self
            .split_session
            .and_then(|split| {
                if split == index {
                    None
                } else {
                    Some(if split > index { split - 1 } else { split })
                }
            })
            .filter(|split| Some(*split) != self.active_session);
        if let Some(active) = self.active_session {
            if prev_active == Some(index) {
                self.files_view_visible = false;
            }
            if !self.files_view_visible {
                self.sessions[active]
                    .terminal
                    .read(cx)
                    .focus_handle()
                    .focus(window);
            }
        } else {
            self.files_view_visible = false;
            self.monitor_drawer_visible = false;
            self.page = Page::Hosts;
        }
        self.reset_terminal_password_input(window, cx);
        self.sync_terminal_visibility(cx);
        self.sync_monitor_target(cx);
        self.sync_monitor_visibility(cx);
        self.sync_mcp_sessions_snapshot(cx);
        self.sync_mcp_active_target();
        self.on_command_assist_context_changed(cx);
        cx.notify();
    }

    fn activate_session(&mut self, index: usize, window: &mut Window, cx: &mut Context<Self>) {
        let previous = self.active_session.replace(index);
        if previous != Some(index) {
            self.files_view_visible = false;
            self.reset_terminal_password_input(window, cx);
        }
        if self.split_session == Some(index) {
            self.split_session = previous.filter(|old| *old != index);
        }
        self.page = Page::Terminal;
        if !self.files_view_visible {
            self.sessions[index]
                .terminal
                .read(cx)
                .focus_handle()
                .focus(window);
        }
        self.sync_terminal_visibility(cx);
        self.sync_monitor_target(cx);
        self.sync_monitor_visibility(cx);
        self.sync_mcp_sessions_snapshot(cx);
        self.sync_mcp_active_target();
        self.on_command_assist_context_changed(cx);
        cx.notify();
    }

    fn trigger_quick_bar_command(
        &mut self,
        command: String,
        snippet_id: Option<String>,
        cx: &mut Context<Self>,
    ) {
        let lang = self.lang();
        let descriptors = self.session_target_descriptors();
        match plan_quick_bar_command(
            &descriptors,
            self.active_session,
            self.broadcast_mode,
            command,
            snippet_id,
            lang,
        ) {
            Ok(CommandTriggerDecision::RequireConfirmation(confirm)) => {
                self.confirmation = Some(confirm);
                cx.notify();
            }
            Ok(CommandTriggerDecision::DirectUnicast { .. }) => {}
            Err(error) => self.message(error, true, cx),
        }
    }

    fn reset_terminal_password_input(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        self.terminal_password_masked = true;
        self.active_password_prompt = None;
        self.terminal_password_input.update(cx, |state, cx| {
            state.set_masked(true, window, cx);
            state.set_value("", window, cx);
        });
    }

    fn poll_active_terminal_password_prompt(
        &mut self,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        let next_prompt = if self.page == Page::Terminal && !self.broadcast_mode {
            self.active_session
                .and_then(|i| self.sessions.get(i))
                .and_then(|tab| tab.terminal.read(cx).password_prompt_hint())
        } else {
            None
        };
        if next_prompt == self.active_password_prompt {
            return;
        }
        let was_active = self.active_password_prompt.is_some();
        let now_active = next_prompt.is_some();
        self.active_password_prompt = next_prompt;

        if !was_active && now_active {
            // 刚进入密码提示态：默认掩码并清空旧缓冲；若焦点原先在底栏命令框，无缝转移至密码框。
            // 若用户在提示尚未到达时已抢先输入单行字符，将其一并迁移至掩码密码框避免吞字。
            let cmd_focused = self
                .terminal_cmd_input
                .read(cx)
                .focus_handle(cx)
                .is_focused(window);
            let mut carried = if cmd_focused {
                let raw = self.terminal_cmd_input.read(cx).value().to_string();
                if !raw.is_empty() && !raw.contains(['\r', '\n']) {
                    raw
                } else {
                    String::new()
                }
            } else {
                String::new()
            };
            self.terminal_password_masked = true;
            self.terminal_password_input.update(cx, |state, cx| {
                state.set_masked(true, window, cx);
                state.set_value("", window, cx);
                if !carried.is_empty() {
                    state.replace(carried.clone(), window, cx);
                    let pos = state.cursor_position();
                    state.set_cursor_position(pos, window, cx);
                }
            });
            if !carried.is_empty() {
                carried.zeroize();
                self.command_assist.set_suppress_next_change(true);
                self.terminal_cmd_input
                    .update(cx, |state, cx| state.set_value("", window, cx));
            }
            if cmd_focused {
                self.terminal_password_input
                    .read(cx)
                    .focus_handle(cx)
                    .focus(window);
            }
        } else if was_active && !now_active {
            // 离开密码提示态：立即清空密码输入避免残留，若焦点仍在密码框则平滑还给命令框。
            let pwd_focused = self
                .terminal_password_input
                .read(cx)
                .focus_handle(cx)
                .is_focused(window);
            self.terminal_password_masked = true;
            self.terminal_password_input.update(cx, |state, cx| {
                state.set_masked(true, window, cx);
                state.set_value("", window, cx);
            });
            if pwd_focused {
                self.terminal_cmd_input
                    .read(cx)
                    .focus_handle(cx)
                    .focus(window);
            }
        }
        self.on_command_assist_context_changed(cx);
        cx.notify();
    }

    fn toggle_terminal_password_mask(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        self.terminal_password_masked = !self.terminal_password_masked;
        let masked = self.terminal_password_masked;
        self.terminal_password_input.update(cx, |state, cx| {
            state.set_masked(masked, window, cx);
        });
        cx.notify();
    }

    fn send_terminal_password_input(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let lang = self.lang();
        let mut secret = self.terminal_password_input.read(cx).value().to_string();
        if secret.trim_matches(['\r', '\n']).is_empty() {
            secret.zeroize();
            self.message(tr(lang, "terminal.enter_password_first"), true, cx);
            return;
        }
        let Some(tab) = self.active_session.and_then(|i| self.sessions.get(i)) else {
            secret.zeroize();
            self.message(tr(lang, "terminal.open_session_first"), true, cx);
            return;
        };
        let result = tab
            .terminal
            .update(cx, |view, cx| view.send_password_input(&secret, cx));
        secret.zeroize();
        match result {
            Ok(()) => {
                // 密码提交绝不写入审计日志，并在发送后立即清空输入框。
                self.terminal_password_input
                    .update(cx, |state, cx| state.set_value("", window, cx));
            }
            Err(error) => {
                self.message(
                    format!("{}: {error}", tr(lang, "terminal.password_not_sent")),
                    true,
                    cx,
                );
            }
        }
        cx.notify();
    }

    fn paste_terminal_password_input(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let Some(text) = cx.read_from_clipboard().and_then(|item| item.text()) else {
            return;
        };
        let mut trimmed = text.trim_matches(['\r', '\n']).to_owned();
        if trimmed.contains(['\r', '\n']) {
            trimmed.zeroize();
            self.message(tr(self.lang(), "terminal.password_multiline_err"), true, cx);
            return;
        }
        let to_insert = trimmed.clone();
        trimmed.zeroize();
        self.terminal_password_input.update(cx, |state, cx| {
            state.replace(to_insert, window, cx);
            let pos = state.cursor_position();
            state.set_cursor_position(pos, window, cx);
        });
    }

    fn send_terminal_command_input(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        // 竞态兜底：若终端刚刚出现密码提示但底栏尚未切换，直接交由安全密码路径处理，绝不触发命令辅助拦截。
        let at_password_prompt = !self.broadcast_mode
            && self
                .active_session
                .and_then(|i| self.sessions.get(i))
                .is_some_and(|tab| tab.terminal.read(cx).is_at_password_prompt());
        if !at_password_prompt && !self.broadcast_mode {
            if self.is_cmd_assist_converting() {
                // 转换请求在途时忽略连击 Enter，防止误将原始自然语言描述直接发送到 PTY。
                return;
            }
            let cmd = self.terminal_cmd_input.read(cx).value().to_string();
            if self.should_intercept_enter_for_nl(&cmd, cx) {
                self.trigger_cmd_assist_nl_convert(window, cx);
                return;
            }
        }
        self.send_terminal_command_input_raw(window, cx);
    }

    /// 跳过自然语言拦截，直接沿原安全路径发送底部命令框内容（仍保留密码提示兜底、广播确认与单行历史记录）。
    pub(crate) fn send_terminal_command_input_raw(
        &mut self,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        let lang = self.lang();
        // 竞态兜底：若终端刚刚出现密码提示但底栏尚未切换，仍强制走安全密码提交路径，
        // 避免首尾换行/多行被误发消耗 sudo 认证次数，且绝不记录明文密码到审计日志或命令历史。
        if !self.broadcast_mode
            && let Some(tab) = self.active_session.and_then(|i| self.sessions.get(i))
            && tab.terminal.read(cx).is_at_password_prompt()
        {
            let mut secret = self.terminal_cmd_input.read(cx).value().to_string();
            if secret.trim_matches(['\r', '\n']).is_empty() {
                secret.zeroize();
                self.message(tr(lang, "terminal.enter_password_first"), true, cx);
                return;
            }
            let result = tab
                .terminal
                .update(cx, |view, cx| view.send_password_input(&secret, cx));
            secret.zeroize();
            match result {
                Ok(()) => {
                    self.command_assist.set_suppress_next_change(true);
                    self.terminal_cmd_input
                        .update(cx, |state, cx| state.set_value("", window, cx));
                    self.on_command_assist_context_changed(cx);
                }
                Err(error) => {
                    self.message(
                        format!("{}: {error}", tr(lang, "terminal.password_not_sent")),
                        true,
                        cx,
                    );
                }
            }
            cx.notify();
            return;
        }

        let cmd = self.terminal_cmd_input.read(cx).value().to_string();
        if cmd.trim().is_empty() {
            return;
        }
        let cmd_for_history = cmd.clone();
        let descriptors = self.session_target_descriptors();
        match plan_bottom_input_command(
            &descriptors,
            self.active_session,
            self.broadcast_mode,
            cmd,
            lang,
        ) {
            Ok(CommandTriggerDecision::RequireConfirmation(confirm)) => {
                self.confirmation = Some(confirm);
                cx.notify();
            }
            Ok(CommandTriggerDecision::DirectUnicast {
                session_id,
                payload,
            }) => {
                if let Some(tab) = self.sessions.iter().find(|tab| tab.id == session_id) {
                    let host_id = tab.host.as_ref().map(|h| h.id.clone());
                    let label = tab.label.clone();
                    match tab.terminal.update(cx, |view, cx| {
                        view.send_prepared_command_payload(payload.as_bytes(), cx)
                    }) {
                        Ok(()) => {
                            let trimmed_cmd = cmd_for_history.trim();
                            if !trimmed_cmd.is_empty() && !trimmed_cmd.contains(['\n', '\r']) {
                                self.record_sent_command_history(host_id.as_deref(), trimmed_cmd);
                            }
                            let detail = command_audit_detail(&label, None);
                            self.record(host_id, "command.send", &detail, "sent to terminal");
                            self.command_assist.set_suppress_next_change(true);
                            self.terminal_cmd_input
                                .update(cx, |state, cx| state.set_value("", window, cx));
                            self.on_command_assist_context_changed(cx);
                        }
                        Err(error) => {
                            self.message(
                                format!("{}: {error}", tr(lang, "terminal.cmd_not_sent")),
                                true,
                                cx,
                            );
                        }
                    }
                } else {
                    self.message(tr(lang, "terminal.session_closed_err"), true, cx);
                }
                cx.notify();
            }
            Err(error) => self.message(error, true, cx),
        }
    }

    fn paste_normalized_text_into(
        input: &Entity<InputState>,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        let Some(text) = cx.read_from_clipboard().and_then(|item| item.text()) else {
            return;
        };
        let normalized = crate::terminal::normalize_multiline_paste(&text);
        input.update(cx, |state, cx| {
            state.replace(normalized, window, cx);
            let pos = state.cursor_position();
            state.set_cursor_position(pos, window, cx);
        });
    }

    fn paste_terminal_command_input(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        Self::paste_normalized_text_into(&self.terminal_cmd_input, window, cx);
    }

    pub(crate) fn paste_assistant_command_input(
        &mut self,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        Self::paste_normalized_text_into(&self.assistant.command, window, cx);
    }

    pub(crate) fn review_assistant_command(&mut self, cx: &mut Context<Self>) {
        let cmd = self.assistant.command.read(cx).value().to_string();
        self.request_command(cmd, None, CommandRequestSource::AssistantReviewed, cx);
    }

    pub fn confirm_action(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let lang = self.lang();
        let Some(action) = self.confirmation.take() else {
            return;
        };
        match action {
            Confirmation::ImportWorkspace { import, .. } => {
                let counts = import.counts();
                let merged = import.merge_into(&self.data);
                let previous = std::mem::replace(&mut self.data, merged);
                if self.persist(cx) {
                    self.page = Page::Hosts;
                    self.sync_terminal_visibility(cx);
                    self.sync_monitor_visibility(cx);
                    self.group_filter = None;
                    self.favorites_only = false;
                    self.search
                        .update(cx, |state, cx| state.set_value("", window, cx));
                    self.host_editor = None;
                    self.library_editor = None;
                    self.sync_sftp_host_config();
                    let detail = format!(
                        "{} hosts, {} snippets, {} keys, {} forwards",
                        counts.hosts, counts.snippets, counts.keys, counts.forwards
                    );
                    self.message(
                        match lang {
                            Lang::Zh => format!(
                                "已导入 {} 台主机、{} 条快捷命令、{} 个密钥引用与 {} 条转发规则。现有记录与偏好设置已保留，未建立任何连接或执行任何命令。",
                                counts.hosts, counts.snippets, counts.keys, counts.forwards
                            ),
                            Lang::En => format!(
                                "Imported {detail}. Existing records and preferences were preserved. Nothing was connected or executed."
                            ),
                        },
                        false,
                        cx,
                    );
                    self.record(None, "workspace.import", &detail, "saved");
                } else {
                    self.data = previous;
                }
            }
            Confirmation::MigrateDataDir { target_dir, .. } => {
                self.schedule_data_dir_migration_execution(target_dir, window.window_handle(), cx);
            }
            Confirmation::DeleteHost(id) => {
                let forwards: Vec<String> = self
                    .data
                    .forwards
                    .iter()
                    .filter(|forward| forward.host_id == id)
                    .map(|forward| forward.id.clone())
                    .collect();
                for forward in forwards {
                    if let Some(tunnel) = self.tunnels.get_mut(&forward)
                        && let Err(error) = tunnel.stop()
                    {
                        self.message(
                            match lang {
                                Lang::Zh => {
                                    format!("由于无法停止该主机的端口转发进程，主机已保留：{error}")
                                }
                                Lang::En => format!(
                                    "Host retained because its tunnel could not be stopped: {error}"
                                ),
                            },
                            true,
                            cx,
                        );
                        return;
                    }
                    self.tunnels.remove(&forward);
                }
                let previous = self.data.clone();
                self.data.hosts.retain(|host| host.id != id);
                self.data.forwards.retain(|forward| forward.host_id != id);
                if matches!(
                    self.persist_with_credential(CredentialAction::Delete { host_id: &id }, cx),
                    PersistOutcome::Saved
                ) {
                    let _ = self.store.delete_command_history_for_host(&id);
                    self.host_editor = None;
                    self.sync_sftp_host_config();
                    self.record(
                        Some(id),
                        "host.delete",
                        "Host and forwarding definitions removed",
                        "saved; owned tunnels stopped; saved password cleared",
                    );
                } else {
                    self.data = previous;
                }
            }
            Confirmation::SendCommand {
                targets,
                is_broadcast,
                command,
                snippet_id,
                source,
            } => {
                let outcome = dispatch_confirmed_command(
                    &targets,
                    is_broadcast,
                    &command,
                    snippet_id.as_deref(),
                    source,
                    lang,
                    |session_id, payload| {
                        let tab = self.sessions.iter().find(|tab| tab.id == session_id)?;
                        let host_id = tab.host.as_ref().map(|host| host.id.clone());
                        let res = tab.terminal.update(cx, |view, cx| {
                            view.send_prepared_command_payload(payload, cx)
                        });
                        Some(res.map(|()| host_id).map_err(|err| err.to_string()))
                    },
                );
                if let (Some(action), Some(detail), Some(audit_outcome)) = (
                    outcome.audit_action,
                    outcome.audit_detail.as_deref(),
                    outcome.audit_outcome,
                ) {
                    self.record(outcome.audit_host_id, action, detail, audit_outcome);
                }
                if outcome.clear_bottom_input {
                    self.terminal_cmd_input
                        .update(cx, |state, cx| state.set_value("", window, cx));
                }
                self.message(outcome.notice, outcome.notice_error, cx);
            }
            Confirmation::TrustHostKey {
                request_id,
                host_id,
                host_label,
                target,
                ..
            } => {
                if let Some(responder) = self.host_key_responders.remove(&request_id) {
                    responder.approve();
                    self.record(
                        host_id,
                        "host_key.trust",
                        &format!("{host_label} ({target})"),
                        "trusted",
                    );
                    self.message(tr(lang, "confirm.host_key_trusted_notice"), false, cx);
                } else {
                    self.message(tr(lang, "terminal.session_closed_err"), true, cx);
                }
            }
            Confirmation::McpApproval {
                ticket_id,
                is_external_mcp,
                is_read_authorization,
                sftp_endpoint,
                tool_name,
                ..
            } => {
                if let Some(gateway) = self.mcp_gateway.clone() {
                    struct WorkspaceUiExec<'a, 'b, 'c, 'd> {
                        ws: &'a mut Workspace,
                        window: &'b mut Window,
                        cx: &'c mut Context<'d, Workspace>,
                    }
                    impl McpUiDirectExecutor for WorkspaceUiExec<'_, '_, '_, '_> {
                        fn sync_viewport(
                            &mut self,
                            session_id: &str,
                        ) -> anyhow::Result<BackendSessionInfo> {
                            self.ws.mcp_sync_viewport_for_session(session_id, self.cx)
                        }

                        fn read_terminal_output(
                            &mut self,
                            session_id: &str,
                            max_lines: usize,
                        ) -> anyhow::Result<String> {
                            self.ws.mcp_read_terminal_output_for_session(
                                session_id, max_lines, self.cx,
                            )
                        }

                        fn open_session(
                            &mut self,
                            host_id: &str,
                            _window_id: Option<u64>,
                        ) -> anyhow::Result<BackendSessionInfo> {
                            self.ws.mcp_open_session(host_id, self.window, self.cx)
                        }

                        fn send_command(
                            &mut self,
                            session_id: &str,
                            command: &str,
                        ) -> anyhow::Result<WriteOutcomePayload> {
                            self.ws
                                .mcp_send_command_to_session(session_id, command, self.cx)
                        }
                    }

                    let outcome = {
                        let mut exec = WorkspaceUiExec {
                            ws: self,
                            window,
                            cx,
                        };
                        gateway.approve_ticket_on_ui(&ticket_id, &mut exec)
                    };
                    self.sync_mcp_sessions_snapshot(cx);
                    match outcome {
                        Ok(payload) => {
                            if payload.outcome_state == WriteOutcomeState::OutcomeUnknown {
                                self.message(tr(lang, "mcp.outcome_unknown_hint"), true, cx);
                            } else if is_read_authorization {
                                self.message(
                                    match lang {
                                        Lang::Zh => format!("已单次授权读取：{tool_name}"),
                                        Lang::En => {
                                            format!("Granted one-time read access: {tool_name}")
                                        }
                                    },
                                    false,
                                    cx,
                                );
                            } else {
                                self.message(
                                    match lang {
                                        Lang::Zh => format!("已批准并执行 MCP 操作：{tool_name}"),
                                        Lang::En => {
                                            format!("Approved and executed MCP action: {tool_name}")
                                        }
                                    },
                                    false,
                                    cx,
                                );
                            }
                        }
                        Err(err) => {
                            let msg = match err {
                                ApprovalConsumeError::Expired => {
                                    tr(lang, "mcp.reject_ticket_expired")
                                }
                                ApprovalConsumeError::Cancelled if is_external_mcp => {
                                    tr(lang, "mcp.reject_session_revoked")
                                }
                                ApprovalConsumeError::AlreadyConsumed
                                | ApprovalConsumeError::Cancelled
                                | ApprovalConsumeError::NotFound => {
                                    tr(lang, "mcp.reject_ticket_consumed")
                                }
                                ApprovalConsumeError::PasswordPromptActive => {
                                    tr(lang, "mcp.reject_password_prompt")
                                }
                                ApprovalConsumeError::PendingCommandQueueActive => {
                                    tr(lang, "mcp.reject_pending_queue")
                                }
                                ApprovalConsumeError::PolicyDenied
                                | ApprovalConsumeError::PolicyEpochChanged => {
                                    tr(lang, "mcp.reject_read_only_policy")
                                }
                                ApprovalConsumeError::HostChanged if sftp_endpoint.is_some() => {
                                    tr(lang, "mcp.reject_host_config_changed")
                                }
                                ApprovalConsumeError::WindowClosed
                                | ApprovalConsumeError::SessionUnavailable
                                | ApprovalConsumeError::HostChanged
                                | ApprovalConsumeError::ConnectionGenerationChanged
                                | ApprovalConsumeError::WorkspaceDirChanged => {
                                    tr(lang, "mcp.reject_conn_changed")
                                }
                            };
                            self.message(msg, true, cx);
                        }
                    }
                } else {
                    self.message(tr(lang, "mcp.reject_ticket_consumed"), true, cx);
                }
            }
        }
        let _ = self.promote_next_queued_confirmation();
        cx.notify();
    }

    fn session_target_descriptors(&self) -> Vec<SessionTargetDescriptor<'_>> {
        self.sessions
            .iter()
            .map(|tab| SessionTargetDescriptor {
                id: tab.id.as_str(),
                label: tab.label.as_str(),
                host: tab.host.as_ref(),
            })
            .collect()
    }

    fn request_single_command(
        &mut self,
        command: String,
        snippet_id: Option<String>,
        source: CommandRequestSource,
        cx: &mut Context<Self>,
    ) {
        let lang = self.lang();
        let descriptors = self.session_target_descriptors();
        match build_single_command_confirmation(
            &descriptors,
            self.active_session,
            command,
            snippet_id,
            source,
            lang,
        ) {
            Ok(confirm) => {
                self.confirmation = Some(confirm);
                cx.notify();
            }
            Err(error) => self.message(error, true, cx),
        }
    }

    pub fn request_command(
        &mut self,
        command: String,
        snippet_id: Option<String>,
        source: CommandRequestSource,
        cx: &mut Context<Self>,
    ) {
        self.request_single_command(command, snippet_id, source, cx);
    }

    // ------------------------------------------------------------------------
    // Updater Actions
    // ------------------------------------------------------------------------

    fn check_updates(&mut self, cx: &mut Context<Self>) {
        if self.updater_checking {
            return;
        }
        let repo_url = self.setting_update_url.read(cx).value().trim().to_owned();
        let repo_url = if repo_url.is_empty() {
            self.data.preferences.update_repo_url.clone()
        } else {
            repo_url
        };
        let (tx, rx) = mpsc::channel();
        self.updater_rx = Some(rx);
        self.updater_checking = true;
        self.updater_outcome = None;
        self.updater_download_path = None;
        let current = env!("CARGO_PKG_VERSION").to_owned();
        std::thread::spawn(move || {
            let _ = tx.send(updater::check_for_updates(&repo_url, &current));
        });
        cx.notify();
    }

    fn download_update_asset(
        &mut self,
        release: updater::ReleaseInfo,
        filename: String,
        cx: &mut Context<Self>,
    ) {
        if self.updater_downloading {
            return;
        }
        let lang = self.lang();
        let dest_dir = std::env::var_os("USERPROFILE")
            .or_else(|| std::env::var_os("HOME"))
            .map(|p| PathBuf::from(p).join("Downloads"))
            .unwrap_or_else(|| self.data_dir.join("updates"));
        let (tx, rx) = mpsc::channel();
        self.updater_dl_rx = Some(rx);
        self.updater_downloading = true;
        self.updater_download_path = None;
        self.message(
            format!("{} {filename}...", tr(lang, "updater.downloading_prefix")),
            false,
            cx,
        );
        std::thread::spawn(move || {
            let _ = tx.send(updater::download_and_verify_release_asset(
                &release, &filename, &dest_dir,
            ));
        });
        cx.notify();
    }

    fn poll_updater(&mut self, cx: &mut Context<Self>) {
        if let Some(outcome) = self.updater_rx.as_ref().and_then(|rx| rx.try_recv().ok()) {
            self.updater_rx = None;
            self.updater_checking = false;
            self.updater_outcome = Some(outcome.map_err(|e| format!("{e:#}")));
            cx.notify();
        }
        if let Some(res) = self
            .updater_dl_rx
            .as_ref()
            .and_then(|rx| rx.try_recv().ok())
        {
            let lang = self.lang();
            self.updater_dl_rx = None;
            self.updater_downloading = false;
            match res {
                Ok(verified) => {
                    let display_path = verified.path.display().to_string();
                    self.updater_download_path = Some(verified);
                    self.message(
                        format!("{}: {display_path}", tr(lang, "updater.verified_prefix")),
                        false,
                        cx,
                    );
                }
                Err(error) => {
                    self.message(
                        format!("{}: {error:#}", tr(lang, "updater.download_failed")),
                        true,
                        cx,
                    );
                }
            }
            cx.notify();
        }
    }

    // ------------------------------------------------------------------------
    // Settings Save & Render
    // ------------------------------------------------------------------------

    fn save_all_settings(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let lang = self.lang();
        let font = self.setting_font.read(cx).value().to_string();
        let scrollback = self.setting_scrollback.read(cx).value().to_string();
        let log_dir = self.setting_log_dir.read(cx).value().to_string();
        let update_url = self.setting_update_url.read(cx).value().to_string();
        match validate_settings_preferences_for_lang(
            &self.data.preferences,
            &font,
            &scrollback,
            &log_dir,
            &update_url,
            lang,
        ) {
            Ok(prefs) => {
                let previous = self.data.preferences.clone();
                self.data.preferences = prefs;
                if self.persist(cx) {
                    self.sync_settings_inputs(window, cx);
                    self.message(tr(lang, "settings.saved_notice"), false, cx);
                    self.record(None, "settings.save", "Workspace preferences", "saved");
                } else {
                    self.data.preferences = previous;
                }
            }
            Err(error) => self.message(error.to_string(), true, cx),
        }
    }

    fn toggle_bool_pref(
        &mut self,
        mutate: impl FnOnce(&mut Preferences),
        apply_sessions: impl FnOnce(&mut Self, &mut Context<Self>),
        cx: &mut Context<Self>,
    ) {
        let previous = self.data.preferences.clone();
        mutate(&mut self.data.preferences);
        if self.persist(cx) {
            apply_sessions(self, cx);
            cx.notify();
        } else {
            self.data.preferences = previous;
        }
    }

    fn render_settings(&mut self, window: &mut Window, cx: &mut Context<Self>) -> Div {
        let lang = self.lang();
        let prefs = self.data.preferences.clone();
        let wallpaper_label = prefs
            .wallpaper
            .path
            .as_ref()
            .map(|p| p.to_string_lossy().into_owned())
            .unwrap_or_else(|| tr(lang, "common.none").to_owned());
        let data_dir_str = std::path::absolute(&self.data_dir)
            .unwrap_or_else(|_| self.data_dir.clone())
            .to_string_lossy()
            .into_owned();
        let copy_data_dir = data_dir_str.clone();
        let is_custom_data_dir =
            !crate::is_same_data_dir(&self.data_dir, &crate::default_data_dir());
        let env_data_dir_override = crate::data_dir_env_override_active();
        let latest_audit = self.audit.first().cloned();
        let audit_count = self.audit_total_count.max(self.audit.len());
        let latest_audit_host = latest_audit.as_ref().map(|event| {
            event
                .host_id
                .as_ref()
                .map(|id| {
                    self.data
                        .hosts
                        .iter()
                        .find(|host| &host.id == id)
                        .map(|host| host.label.clone())
                        .unwrap_or_else(|| format!("{} · {id}", tr(lang, "audit.removed_host")))
                })
                .unwrap_or_else(|| tr(lang, "audit.local_workspace").into())
        });
        let card = || {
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
        };
        let hint = |t: String| div().text_xs().text_color(theme::muted()).child(t);
        let row_label = |text: String| {
            div()
                .w(px(140.))
                .flex_shrink_0()
                .text_xs()
                .font_weight(FontWeight::MEDIUM)
                .text_color(theme::muted())
                .child(text)
        };
        let shortcut_row = |keys: &'static str, desc: String| {
            div()
                .flex()
                .items_center()
                .justify_between()
                .gap_2()
                .px_3()
                .py_2()
                .rounded_md()
                .bg(theme::background())
                .border_1()
                .border_color(theme::subtle_border())
                .child(div().text_xs().text_color(theme::muted()).child(desc))
                .child(
                    div()
                        .px_2()
                        .py_0p5()
                        .rounded_md()
                        .bg(theme::elevated())
                        .border_1()
                        .border_color(theme::border())
                        .font_family("Consolas")
                        .text_xs()
                        .text_color(theme::text())
                        .child(keys),
                )
        };

        let body = div().flex().flex_col().w_full().min_w_0().gap_5();
        #[cfg(test)]
        let body = body.on_children_prepainted(|bounds, _, _| {
            layout_probe::record_settings_cards(&bounds);
        });
        let body = body
            // 1. 外观与主题 + 背景图 + 界面语言
            .child(
                card()
                    .child(card_header(
                        AppIcon::Palette,
                        tr(lang, "theme.title").to_owned(),
                    ))
                    .child(
                        div()
                            .flex()
                            .flex_wrap()
                            .items_center()
                            .gap_2()
                            .child(row_label(tr(lang, "theme.mode").to_owned()))
                            .children(
                                [
                                    (
                                        ThemePreference::System,
                                        AppIcon::Monitor,
                                        tr(lang, "theme.system"),
                                    ),
                                    (ThemePreference::Dark, AppIcon::Moon, tr(lang, "theme.dark")),
                                    (
                                        ThemePreference::Light,
                                        AppIcon::Sun,
                                        tr(lang, "theme.light"),
                                    ),
                                ]
                                .into_iter()
                                .enumerate()
                                .map(
                                    |(idx, (mode, icon_kind, label))| {
                                        let selected = prefs.theme_mode == mode;
                                        select_chip_with_icon(
                                            ("theme-mode", idx),
                                            Some(icon_kind),
                                            label.to_owned(),
                                            selected,
                                        )
                                        .on_click(
                                            cx.listener(move |this, _, window, cx| {
                                                this.set_theme_preference(mode, window, cx);
                                            }),
                                        )
                                    },
                                ),
                            ),
                    )
                    .child(
                        div()
                            .flex()
                            .flex_wrap()
                            .items_center()
                            .gap_2()
                            .child(row_label(tr(lang, "theme.language").to_owned()))
                            .child(
                                select_chip_with_icon(
                                    "lang-zh",
                                    Some(AppIcon::Languages),
                                    "简体中文",
                                    lang == Lang::Zh,
                                )
                                .on_click(cx.listener(
                                    |this, _, window, cx| {
                                        this.set_language(Lang::Zh, window, cx);
                                    },
                                )),
                            )
                            .child(
                                select_chip_with_icon(
                                    "lang-en",
                                    Some(AppIcon::Languages),
                                    "English",
                                    lang == Lang::En,
                                )
                                .on_click(cx.listener(
                                    |this, _, window, cx| {
                                        this.set_language(Lang::En, window, cx);
                                    },
                                )),
                            ),
                    )
                    .child(
                        div()
                            .flex()
                            .flex_wrap()
                            .items_center()
                            .gap_2()
                            .child(row_label(tr(lang, "theme.wallpaper").to_owned()))
                            .child(
                                icon_button(
                                    "choose-wallpaper",
                                    AppIcon::Image,
                                    tr(lang, "theme.choose_wallpaper").to_owned(),
                                )
                                .on_click(cx.listener(
                                    |this, _, window, cx| {
                                        this.choose_wallpaper(window, cx);
                                    },
                                )),
                            )
                            .when(prefs.wallpaper.path.is_some(), |row| {
                                row.child(
                                    danger_icon_button(
                                        "clear-wallpaper",
                                        AppIcon::Trash2,
                                        tr(lang, "theme.clear_wallpaper").to_owned(),
                                    )
                                    .on_click(cx.listener(
                                        |this, _, _, cx| {
                                            this.clear_wallpaper(cx);
                                        },
                                    )),
                                )
                            })
                            .child(
                                div()
                                    .text_xs()
                                    .text_color(theme::muted())
                                    .truncate()
                                    .max_w(px(340.))
                                    .child(wallpaper_label),
                            ),
                    )
                    .child(
                        div()
                            .flex()
                            .flex_wrap()
                            .items_center()
                            .gap_2()
                            .child(row_label(format!(
                                "{} ({}%)",
                                tr(lang, "theme.opacity"),
                                (prefs.wallpaper.opacity * 100.0).round() as i32
                            )))
                            .children(
                                [0.10f32, 0.18, 0.28, 0.45, 0.65]
                                    .into_iter()
                                    .enumerate()
                                    .map(|(idx, val)| {
                                        let active = (prefs.wallpaper.opacity - val).abs() < 0.03;
                                        select_chip_with_icon(
                                            ("wp-opacity", idx),
                                            None,
                                            format!("{}%", (val * 100.0).round() as i32),
                                            active,
                                        )
                                        .on_click(
                                            cx.listener(move |this, _, _, cx| {
                                                this.set_wallpaper_opacity(val, cx);
                                            }),
                                        )
                                    }),
                            ),
                    ),
            )
            // 2. 终端与会话录制
            .child(
                card()
                    .child(card_header(
                        AppIcon::Terminal,
                        tr(lang, "settings.section_terminal").to_owned(),
                    ))
                    .child(
                        div()
                            .w_full()
                            .flex()
                            .gap_4()
                            .child(
                                div()
                                    .flex()
                                    .flex_col()
                                    .flex_1()
                                    .min_w_0()
                                    .child(field(
                                        format!("{} (8–32 px)", tr(lang, "terminal.font_size")),
                                        &self.setting_font,
                                    )),
                            )
                            .child(
                                div()
                                    .flex()
                                    .flex_col()
                                    .flex_1()
                                    .min_w_0()
                                    .child(field(
                                        format!("{} (100–100000)", tr(lang, "terminal.scrollback")),
                                        &self.setting_scrollback,
                                    )),
                            ),
                    )
                    .child(
                        div()
                            .flex()
                            .flex_wrap()
                            .gap_2()
                            .child(
                                checkbox_button(
                                    "toggle-pref-twemoji",
                                    tr(lang, "terminal.twemoji").to_owned(),
                                    prefs.terminal_twemoji,
                                )
                                .on_click(cx.listener(
                                    |this, _, _, cx| {
                                        this.toggle_bool_pref(
                                            |p| p.terminal_twemoji = !p.terminal_twemoji,
                                            |ws, cx| {
                                                let en = ws.data.preferences.terminal_twemoji;
                                                for tab in &ws.sessions {
                                                    tab.terminal.update(cx, |v, cx| {
                                                        v.set_twemoji_enabled(en, cx)
                                                    });
                                                }
                                            },
                                            cx,
                                        );
                                    },
                                )),
                            )
                            .child(
                                checkbox_button(
                                    "toggle-pref-highlight",
                                    tr(lang, "terminal.syntax_highlight").to_owned(),
                                    prefs.terminal_syntax_highlight,
                                )
                                .on_click(cx.listener(
                                    |this, _, _, cx| {
                                        this.toggle_bool_pref(
                                            |p| {
                                                p.terminal_syntax_highlight =
                                                    !p.terminal_syntax_highlight
                                            },
                                            |ws, cx| {
                                                let en =
                                                    ws.data.preferences.terminal_syntax_highlight;
                                                for tab in &ws.sessions {
                                                    tab.terminal.update(cx, |v, cx| {
                                                        v.set_syntax_highlight_enabled(en, cx)
                                                    });
                                                }
                                            },
                                            cx,
                                        );
                                    },
                                )),
                            )
                            .child(
                                checkbox_button(
                                    "toggle-pref-autorecord",
                                    tr(lang, "terminal.auto_record").to_owned(),
                                    prefs.auto_record_logs,
                                )
                                .on_click(cx.listener(
                                    |this, _, _, cx| {
                                        this.toggle_bool_pref(
                                            |p| p.auto_record_logs = !p.auto_record_logs,
                                            |_, _| {},
                                            cx,
                                        );
                                    },
                                )),
                            ),
                    )
                    .child(
                        div()
                            .w_full()
                            .flex()
                            .items_end()
                            .gap_2()
                            .child({
                                let wrap = div()
                                    .flex()
                                    .flex_col()
                                    .flex_1()
                                    .min_w_0()
                                    .child(field(
                                        tr(lang, "terminal.log_dir").to_owned(),
                                        &self.setting_log_dir,
                                    ));
                                #[cfg(test)]
                                let wrap = wrap.on_children_prepainted(|bounds, _, _| {
                                    if let Some(first) = bounds.first() {
                                        layout_probe::record_settings_log_input(f32::from(
                                            first.size.width,
                                        ));
                                    }
                                });
                                wrap
                            })
                            .child(
                                icon_button(
                                    "choose-log-dir",
                                    AppIcon::FolderOpen,
                                    tr(lang, "common.browse").to_owned(),
                                )
                                .on_click(cx.listener(
                                    |this, _, window, cx| {
                                        let prompt =
                                            tr(this.lang(), "settings.choose_log_dir").to_owned();
                                        let field_ref = this.setting_log_dir.downgrade();
                                        let selected = pick_path(cx, &prompt, true);
                                        cx.spawn_in(window, async move |_, cx| {
                                            if let Ok(Some(path)) = selected.await {
                                                let _ = field_ref.update_in(cx, |s, w, cx| {
                                                    s.set_value(
                                                        path.to_string_lossy().into_owned(),
                                                        w,
                                                        cx,
                                                    );
                                                });
                                            }
                                        })
                                        .detach();
                                    },
                                )),
                            ),
                    ),
            )
            // 3. 窗口、托盘与快捷键
            .child(
                card()
                    .child(card_header(
                        AppIcon::Keyboard,
                        tr(lang, "settings.section_window").to_owned(),
                    ))
                    .child(
                        div()
                            .flex()
                            .flex_wrap()
                            .items_center()
                            .gap_2p5()
                            .child(
                                checkbox_button(
                                    "toggle-tray-keep-alive",
                                    tr(lang, "window.tray_keep_alive").to_owned(),
                                    prefs.tray_keep_alive,
                                )
                                .on_click(cx.listener(
                                    |this, _, _, cx| {
                                        this.toggle_bool_pref(
                                            |p| p.tray_keep_alive = !p.tray_keep_alive,
                                            |_, _| {},
                                            cx,
                                        );
                                    },
                                )),
                            )
                            .child(
                                icon_button(
                                    "settings-new-window",
                                    AppIcon::AppWindow,
                                    format!("{} (Ctrl+Shift+N)", tr(lang, "window.new_window")),
                                )
                                .on_click(cx.listener(|this, _, _, cx| this.open_new_window(cx))),
                            ),
                    )
                    .child(
                        div()
                            .w_full()
                            .grid()
                            .grid_cols(2)
                            .gap_2()
                            .child(shortcut_row(
                                "Ctrl+Shift+N",
                                tr(lang, "settings.shortcut_new_win").to_owned(),
                            ))
                            .child(shortcut_row(
                                "Ctrl+Shift+F",
                                tr(lang, "settings.shortcut_hosts").to_owned(),
                            ))
                            .child(shortcut_row(
                                "Ctrl+Shift+T",
                                tr(lang, "settings.shortcut_local_term").to_owned(),
                            ))
                            .child(shortcut_row(
                                "Ctrl+Shift+A",
                                tr(lang, "settings.shortcut_ai").to_owned(),
                            ))
                            .child(shortcut_row(
                                "Ctrl+Tab",
                                tr(lang, "settings.shortcut_next_tab").to_owned(),
                            ))
                            .child(shortcut_row(
                                "Ctrl+Shift+W",
                                tr(lang, "settings.shortcut_close_tab").to_owned(),
                            )),
                    ),
            )
            // 4. LLM API、本地 MCP Server、内外策略隔离、外部 MCP Client 与命令辅助正式卡片（全部与其余卡片等宽）
            .children(self.render_settings_mcp_cards(window, cx))
            // 5. 软件更新
            .child(
                card()
                    .child(
                        div()
                            .w_full()
                            .flex()
                            .items_center()
                            .justify_between()
                            .child(card_header(
                                AppIcon::CloudDownload,
                                tr(lang, "updater.title").to_owned(),
                            ))
                            .child(badge(
                                format!(
                                    "{}: v{}",
                                    tr(lang, "updater.current_version"),
                                    env!("CARGO_PKG_VERSION")
                                ),
                                theme::muted(),
                            )),
                    )
                    .child(
                        div()
                            .w_full()
                            .flex()
                            .items_end()
                            .gap_2()
                            .child({
                                let wrap = div()
                                    .flex()
                                    .flex_col()
                                    .flex_1()
                                    .min_w_0()
                                    .child(field(
                                        tr(lang, "updater.repo_url").to_owned(),
                                        &self.setting_update_url,
                                    ));
                                #[cfg(test)]
                                let wrap = wrap.on_children_prepainted(|bounds, _, _| {
                                    if let Some(first) = bounds.first() {
                                        layout_probe::record_settings_update_input(f32::from(
                                            first.size.width,
                                        ));
                                    }
                                });
                                wrap
                            })
                            .child(
                                primary_icon_button(
                                    "check-updates-btn",
                                    AppIcon::RefreshCw,
                                    if self.updater_checking {
                                        tr(lang, "updater.checking").to_owned()
                                    } else {
                                        tr(lang, "updater.check").to_owned()
                                    },
                                )
                                .on_click(cx.listener(|this, _, _, cx| this.check_updates(cx))),
                            ),
                    )
                    .when_some(
                        self.updater_outcome.as_ref(),
                        |box_div, outcome| match outcome {
                            Ok(UpdateCheckOutcome::UpToDate { latest, .. }) => box_div.child(
                                div()
                                    .w_full()
                                    .flex()
                                    .flex_wrap()
                                    .items_center()
                                    .gap_3()
                                    .p_3()
                                    .rounded_md()
                                    .bg(theme::background())
                                    .border_1()
                                    .border_color(theme::subtle_border())
                                    .child(icon_badge(
                                        AppIcon::CircleCheck,
                                        tr(lang, "updater.up_to_date").to_owned(),
                                        theme::green(),
                                    ))
                                    .child(hint(format!(
                                        "{}: {}",
                                        tr(lang, "updater.latest_version"),
                                        latest.tag_name
                                    )))
                                    .child(div().flex_1())
                                    .child(
                                        compact_icon_button(
                                            "open-latest-page",
                                            AppIcon::ExternalLink,
                                            tr(lang, "updater.open_release").to_owned(),
                                        )
                                        .on_click({
                                            let url = latest.html_url.clone();
                                            cx.listener(move |this, _, _, cx| {
                                                if let Err(err) = updater::open_url_in_browser(&url)
                                                {
                                                    this.message(format!("{err:#}"), true, cx);
                                                }
                                            })
                                        }),
                                    ),
                            ),
                            Ok(UpdateCheckOutcome::UpdateAvailable { latest, .. }) => {
                                let release_url = latest.html_url.clone();
                                box_div.child(
                                    div()
                                        .w_full()
                                        .flex()
                                        .flex_col()
                                        .gap_2p5()
                                        .p_3()
                                        .rounded_md()
                                        .bg(theme::background())
                                        .border_1()
                                        .border_color(theme::accent())
                                        .child(
                                            div()
                                                .w_full()
                                                .flex()
                                                .items_center()
                                                .gap_2()
                                                .child(icon_badge(
                                                    AppIcon::CloudDownload,
                                                    tr(lang, "updater.available").to_owned(),
                                                    theme::amber(),
                                                ))
                                                .child(
                                                    div().font_weight(FontWeight::SEMIBOLD).child(
                                                        format!(
                                                            "{} ({})",
                                                            latest.name, latest.tag_name
                                                        ),
                                                    ),
                                                )
                                                .child(div().flex_1())
                                                .child(
                                                    compact_icon_button(
                                                        "open-update-release",
                                                        AppIcon::ExternalLink,
                                                        tr(lang, "updater.open_release").to_owned(),
                                                    )
                                                    .on_click(cx.listener(move |this, _, _, cx| {
                                                        if let Err(err) =
                                                            updater::open_url_in_browser(
                                                                &release_url,
                                                            )
                                                        {
                                                            this.message(
                                                                format!("{err:#}"),
                                                                true,
                                                                cx,
                                                            );
                                                        }
                                                    })),
                                                ),
                                        )
                                        .when(!latest.body.trim().is_empty(), |inner| {
                                            inner.child(
                                                div()
                                                    .id("update-release-body")
                                                    .text_xs()
                                                    .text_color(theme::muted())
                                                    .max_h(px(140.))
                                                    .overflow_y_scroll()
                                                    .child(latest.body.clone()),
                                            )
                                        })
                                        .when(!latest.assets.is_empty(), |inner| {
                                            let has_valid_sig_assets =
                                                updater::find_verification_assets(latest).is_ok();
                                            let package_assets: Vec<_> = latest
                                                .assets
                                                .iter()
                                                .filter(|asset| {
                                                    !updater::is_verification_metadata_asset(
                                                        &asset.name,
                                                    )
                                                })
                                                .cloned()
                                                .collect();
                                            let release_for_dl = latest.clone();
                                            if !has_valid_sig_assets {
                                                inner.child(
                                                    div()
                                                        .flex()
                                                        .items_start()
                                                        .gap_1p5()
                                                        .text_xs()
                                                        .text_color(theme::amber())
                                                        .child(icon(AppIcon::TriangleAlert, 13.))
                                                        .child(
                                                            tr(
                                                                lang,
                                                                "updater.unsigned_release_blocked",
                                                            )
                                                            .to_owned(),
                                                        ),
                                                )
                                            } else {
                                                inner.child(
                                                    div().flex().flex_wrap().gap_2().children(
                                                        package_assets.into_iter().enumerate().map(
                                                            |(idx, asset)| {
                                                                let rel = release_for_dl.clone();
                                                                let name = asset.name;
                                                                compact_primary_button(
                                                                    ("dl-asset", idx),
                                                                    AppIcon::Download,
                                                                    format!(
                                                                        "{} · {name}",
                                                                        tr(
                                                                            lang,
                                                                            "updater.download"
                                                                        )
                                                                    ),
                                                                )
                                                                .on_click(cx.listener(
                                                                    move |this, _, _, cx| {
                                                                        this.download_update_asset(
                                                                            rel.clone(),
                                                                            name.clone(),
                                                                            cx,
                                                                        );
                                                                    },
                                                                ))
                                                            },
                                                        ),
                                                    ),
                                                )
                                            }
                                        }),
                                )
                            }
                            Err(err) => box_div.child(
                                div()
                                    .text_xs()
                                    .text_color(theme::red())
                                    .child(format!("{}: {err}", tr(lang, "updater.error"))),
                            ),
                        },
                    )
                    .when_some(self.updater_download_path.as_ref(), |box_div, verified| {
                        let verified_dl = verified.clone();
                        let can_install = updater::is_direct_installer_file(&verified.path);
                        box_div.child(
                            div()
                                .flex()
                                .flex_wrap()
                                .items_center()
                                .gap_2()
                                .child(hint(format!(
                                    "{}: {}",
                                    tr(lang, "updater.verified_prefix"),
                                    verified.path.display()
                                )))
                                .when(can_install, |row| {
                                    row.child(
                                        compact_primary_button(
                                            "install-downloaded-update",
                                            AppIcon::Download,
                                            tr(lang, "updater.install").to_owned(),
                                        )
                                        .on_click(
                                            cx.listener(move |_, _, _, cx| {
                                                let installer = verified_dl.clone();
                                                let controller = cx
                                                    .global::<crate::AppShellController>()
                                                    .clone();
                                                cx.spawn(async move |_, cx| {
                                                    let _ = cx.update(|cx| {
                                                        controller.request_app_exit(
                                                            crate::exit_guard::ExitTrigger::UpdateInstall,
                                                            Some(installer),
                                                            cx,
                                                        );
                                                    });
                                                })
                                                .detach();
                                            }),
                                        ),
                                    )
                                }),
                        )
                    }),
            )
            // 6. 本地工作区
            .child(
                card()
                    .child(card_header(
                        AppIcon::HardDrive,
                        tr(lang, "settings.section_workspace").to_owned(),
                    ))
                    .child(hint(tr(lang, "settings.data_dir").to_owned()))
                    .child(
                        div()
                            .w_full()
                            .px_3()
                            .py_2()
                            .rounded_md()
                            .bg(theme::background())
                            .border_1()
                            .border_color(theme::subtle_border())
                            .font_family("Consolas")
                            .text_xs()
                            .child(data_dir_str),
                    )
                    .child(
                        div()
                            .flex()
                            .flex_wrap()
                            .items_center()
                            .gap_2()
                            .child(
                                primary_icon_button(
                                    "choose-data-dir",
                                    AppIcon::FolderOpen,
                                    tr(lang, "settings.change_data_dir").to_owned(),
                                )
                                .when(self.migration_in_progress || env_data_dir_override, |b| {
                                    b.opacity(0.5).cursor_default()
                                })
                                .when(!self.migration_in_progress && !env_data_dir_override, |b| {
                                    b.on_click(cx.listener(|this, _, window, cx| {
                                        this.choose_data_dir_for_migration(window, cx);
                                    }))
                                }),
                            )
                            .child(
                                icon_button(
                                    "copy-data-dir",
                                    AppIcon::Copy,
                                    tr(lang, "settings.copy_dir_path").to_owned(),
                                )
                                .on_click(cx.listener(
                                    move |this, _, _, cx| {
                                        let msg =
                                            tr(this.lang(), "settings.data_dir_copied").to_owned();
                                        cx.write_to_clipboard(ClipboardItem::new_string(
                                            copy_data_dir.clone(),
                                        ));
                                        this.message(msg, false, cx);
                                    },
                                )),
                            )
                            .when(is_custom_data_dir, |row| {
                                row.child(
                                    icon_button(
                                        "reset-data-dir",
                                        AppIcon::RefreshCw,
                                        tr(lang, "settings.reset_data_dir").to_owned(),
                                    )
                                    .when(
                                        self.migration_in_progress || env_data_dir_override,
                                        |b| b.opacity(0.5).cursor_default(),
                                    )
                                    .when(
                                        !self.migration_in_progress && !env_data_dir_override,
                                        |b| {
                                            b.on_click(cx.listener(|this, _, _, cx| {
                                                let default_dir = crate::default_data_dir();
                                                this.schedule_data_dir_migration_request(
                                                    default_dir,
                                                    cx,
                                                );
                                            }))
                                        },
                                    ),
                                )
                            }),
                    )
                    .when(self.migration_in_progress, |box_div| {
                        box_div.child(
                            div()
                                .w_full()
                                .flex()
                                .items_center()
                                .gap_1p5()
                                .p_2p5()
                                .rounded_md()
                                .bg(theme::accent().opacity(0.12))
                                .border_1()
                                .border_color(theme::accent().opacity(0.35))
                                .text_xs()
                                .text_color(theme::accent())
                                .child(icon(AppIcon::RefreshCw, 13.))
                                .child(match lang {
                                    Lang::Zh => "数据目录正在后台异步迁移与校验，完成前已跨窗口暂停配置写入。",
                                    Lang::En => "Migrating and verifying data directory in background; workspace writes are paused across windows.",
                                }),
                        )
                    })
                    .child(hint(tr(lang, "settings.data_dir_migrate_hint").to_owned()))
                    .child(hint(tr(lang, "settings.data_dir_hint").to_owned()))
                    .when(env_data_dir_override, |box_div| {
                        box_div.child(
                            div()
                                .w_full()
                                .flex()
                                .items_center()
                                .gap_1p5()
                                .p_2p5()
                                .rounded_md()
                                .bg(theme::amber_soft())
                                .border_1()
                                .border_color(theme::amber().opacity(0.35))
                                .text_xs()
                                .text_color(theme::amber())
                                .child(icon(AppIcon::TriangleAlert, 13.))
                                .child(tr(lang, "settings.data_dir_env_locked").to_owned()),
                        )
                    }),
            )
            // 7. 审计日志（默认仅展示最新一条，点击“显示详情”进入二级页面）
            .child(
                card()
                    .child(
                        div()
                            .w_full()
                            .flex()
                            .flex_wrap()
                            .items_center()
                            .justify_between()
                            .gap_2()
                            .child(card_header(
                                AppIcon::ShieldCheck,
                                tr(lang, "nav.audit").to_owned(),
                            ))
                            .child(
                                div()
                                    .flex()
                                    .items_center()
                                    .gap_2()
                                    .child(badge(
                                        format!(
                                            "{} {audit_count} {}",
                                            tr(lang, "audit.total_records_prefix"),
                                            tr(lang, "audit.records_unit")
                                        ),
                                        theme::muted(),
                                    ))
                                    .child(
                                        compact_icon_button(
                                            "refresh-settings-audit",
                                            AppIcon::RefreshCw,
                                            tr(lang, "common.refresh").to_owned(),
                                        )
                                        .on_click(
                                            cx.listener(|this, _, _, cx| {
                                                let lang = this.lang();
                                                match this.reload_audit_first_page() {
                                                    Ok(()) => cx.notify(),
                                                    Err(error) => this.message(
                                                        format!(
                                                            "{}: {error:#}",
                                                            tr(lang, "audit.load_failed")
                                                        ),
                                                        true,
                                                        cx,
                                                    ),
                                                }
                                            }),
                                        ),
                                    )
                                    .child(
                                        compact_primary_button(
                                            "open-audit-details",
                                            AppIcon::ArrowRight,
                                            tr(lang, "audit.show_details").to_owned(),
                                        )
                                        .on_click(
                                            cx.listener(|this, _, _, cx| {
                                                let _ = this.reload_audit_first_page();
                                                this.page = Page::Activity;
                                                this.host_editor = None;
                                                this.library_editor = None;
                                                this.sync_terminal_visibility(cx);
                                                this.sync_monitor_visibility(cx);
                                                cx.notify();
                                            }),
                                        ),
                                    ),
                            ),
                    )
                    .child(hint(tr(lang, "audit.latest_label").to_owned()))
                    .when_some(
                        latest_audit.zip(latest_audit_host),
                        |box_div, (event, host)| {
                            let action_text = audit_action_label(lang, &event.action).into_owned();
                            let outcome_text =
                                audit_outcome_label(lang, &event.outcome).into_owned();
                            box_div.child(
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
                                            .w_full()
                                            .flex()
                                            .flex_wrap()
                                            .items_center()
                                            .gap_2()
                                            .child(icon_badge(
                                                AppIcon::ShieldCheck,
                                                action_text,
                                                theme::accent(),
                                            ))
                                            .child(
                                                div()
                                                    .flex_1()
                                                    .min_w_0()
                                                    .truncate()
                                                    .text_sm()
                                                    .font_weight(FontWeight::MEDIUM)
                                                    .child(host),
                                            )
                                            .child(hint(event.timestamp)),
                                    )
                                    .child(div().text_sm().child(event.detail))
                                    .child(hint(format!(
                                        "{}: {outcome_text}",
                                        tr(lang, "audit.outcome_prefix")
                                    ))),
                            )
                        },
                    )
                    .when(self.audit.is_empty(), |box_div| {
                        box_div.child(
                            div()
                                .w_full()
                                .p_3()
                                .rounded_lg()
                                .bg(theme::background())
                                .border_1()
                                .border_color(theme::subtle_border())
                                .text_xs()
                                .text_color(theme::muted())
                                .child(tr(lang, "audit.empty").to_owned()),
                        )
                    }),
            )
            .child(
                div()
                    .w_full()
                    .flex()
                    .gap_3()
                    .justify_end()
                    .pb_2()
                    .child(
                        icon_button(
                            "reset-settings-form",
                            AppIcon::RefreshCw,
                            tr(lang, "common.reset").to_owned(),
                        )
                        .on_click(cx.listener(|this, _, window, cx| {
                            this.sync_settings_inputs(window, cx);
                            cx.notify();
                        })),
                    )
                    .child(
                        primary_icon_button(
                            "save-settings",
                            AppIcon::Save,
                            tr(lang, "common.save").to_owned(),
                        )
                        .on_click(
                            cx.listener(|this, _, window, cx| this.save_all_settings(window, cx)),
                        ),
                    ),
            );

        div()
            .flex()
            .flex_col()
            .size_full()
            .min_w_0()
            .child(
                div()
                    .px_6()
                    .py_5()
                    .border_b_1()
                    .border_color(theme::border())
                    .child(page_header(
                        AppIcon::Settings,
                        tr(lang, "nav.settings").to_owned(),
                        tr(lang, "settings.subtitle").to_owned(),
                    )),
            )
            .child(
                div()
                    .id("settings-scroll")
                    .flex()
                    .flex_col()
                    .flex_1()
                    .min_h_0()
                    .overflow_y_scroll()
                    .p_6()
                    .child(body),
            )
    }

    // ------------------------------------------------------------------------
    // Sidebar, Tabs, Terminal, Confirmation
    // ------------------------------------------------------------------------

    fn nav(
        &self,
        id: &'static str,
        label: impl Into<SharedString>,
        marker: AppIcon,
        page: Page,
        cx: &mut Context<Self>,
    ) -> Stateful<Div> {
        let selected = if page == Page::Hosts {
            self.page == Page::Hosts && self.group_filter.is_none()
        } else if page == Page::Settings {
            matches!(self.page, Page::Settings | Page::Activity)
        } else {
            self.page == page
        };
        div()
            .id(id)
            .h(px(34.))
            .flex()
            .items_center()
            .gap_2p5()
            .px_2p5()
            .rounded_md()
            .border_1()
            .border_color(if selected {
                theme::subtle_border()
            } else {
                rgba(0x00000000).into()
            })
            .cursor_pointer()
            .bg(if selected {
                theme::elevated()
            } else {
                rgba(0x00000000).into()
            })
            .text_sm()
            .font_weight(if selected {
                FontWeight::MEDIUM
            } else {
                FontWeight::NORMAL
            })
            .text_color(if selected {
                theme::text()
            } else {
                theme::muted()
            })
            .hover(|style| {
                style
                    .bg(if selected {
                        theme::elevated()
                    } else {
                        theme::hover().opacity(0.75)
                    })
                    .text_color(theme::text())
            })
            .child(div().w(px(3.)).h(px(15.)).rounded_full().bg(if selected {
                theme::accent()
            } else {
                rgba(0x00000000).into()
            }))
            .child(
                div()
                    .w_4()
                    .flex()
                    .items_center()
                    .justify_center()
                    .text_color(if selected {
                        theme::accent()
                    } else {
                        theme::muted()
                    })
                    .child(icon(marker, 15.)),
            )
            .child(div().flex_1().truncate().child(label.into()))
            .on_click(cx.listener(move |this, _, _, cx| {
                this.page = page;
                if page == Page::Hosts {
                    this.group_filter = None;
                }
                if page == Page::Settings {
                    let _ = this.reload_audit_first_page();
                }
                this.host_editor = None;
                this.library_editor = None;
                this.sync_terminal_visibility(cx);
                this.sync_monitor_visibility(cx);
                cx.notify();
            }))
    }

    fn render_sidebar(&self, cx: &mut Context<Self>) -> Div {
        let lang = self.lang();
        let groups = self.available_groups();
        div()
            .flex()
            .flex_col()
            .w(px(228.))
            .flex_shrink_0()
            .h_full()
            .bg(theme::sidebar())
            .border_r_1()
            .border_color(theme::border())
            .px_3()
            .py_3()
            .gap_1()
            .child(
                div()
                    .px_2p5()
                    .pb_1()
                    .text_xs()
                    .font_weight(FontWeight::MEDIUM)
                    .text_color(theme::muted())
                    .child(tr(lang, "nav.workspace").to_owned()),
            )
            .child(self.nav(
                "nav-hosts",
                tr(lang, "nav.hosts").to_owned(),
                AppIcon::Server,
                Page::Hosts,
                cx,
            ))
            .child(self.nav(
                "nav-keys",
                tr(lang, "nav.keys").to_owned(),
                AppIcon::KeyRound,
                Page::Keys,
                cx,
            ))
            .child(self.nav(
                "nav-snippets",
                tr(lang, "nav.snippets").to_owned(),
                AppIcon::Zap,
                Page::Snippets,
                cx,
            ))
            .child(self.nav(
                "nav-forwards",
                tr(lang, "nav.tunnels").to_owned(),
                AppIcon::Network,
                Page::Forwards,
                cx,
            ))
            .child(div().h(px(1.)).mx_2().my_2().bg(theme::subtle_border()))
            .child(
                div()
                    .px_2()
                    .pb_1()
                    .flex()
                    .items_center()
                    .justify_between()
                    .gap_1()
                    .child(
                        div()
                            .text_xs()
                            .font_weight(FontWeight::MEDIUM)
                            .text_color(theme::muted())
                            .child(tr(lang, "nav.groups").to_owned()),
                    )
                    .child(
                        div()
                            .id("sidebar-new-group-btn")
                            .h(px(22.))
                            .px_1p5()
                            .rounded_md()
                            .flex()
                            .items_center()
                            .gap_1()
                            .cursor_pointer()
                            .text_xs()
                            .text_color(if self.new_group_open {
                                theme::accent()
                            } else {
                                theme::muted()
                            })
                            .bg(if self.new_group_open {
                                theme::accent_soft()
                            } else {
                                rgba(0x00000000).into()
                            })
                            .hover(|s| s.bg(theme::hover()).text_color(theme::text()))
                            .child(icon(AppIcon::Plus, 12.))
                            .child(tr(lang, "group.new").to_owned())
                            .on_click(cx.listener(|this, _, window, cx| {
                                this.new_group_open = !this.new_group_open;
                                this.new_group_workspace_dir =
                                    this.new_group_open.then(|| this.data_dir.clone());
                                this.new_group_error.clear();
                                if this.new_group_open {
                                    this.new_group_input.update(cx, |s, cx| {
                                        s.set_value("", window, cx);
                                        s.focus(window, cx);
                                    });
                                }
                                cx.notify();
                            })),
                    ),
            )
            .when(self.new_group_open, |sidebar| {
                sidebar.child(
                    div()
                        .w_full()
                        .mb_1p5()
                        .p_2()
                        .rounded_lg()
                        .bg(theme::panel())
                        .border_1()
                        .border_color(theme::border())
                        .flex()
                        .flex_col()
                        .gap_1p5()
                        .child(
                            div()
                                .w_full()
                                .flex()
                                .child(Input::new(&self.new_group_input).flex_1().min_w_0()),
                        )
                        .when(!self.new_group_error.is_empty(), |box_div| {
                            box_div.child(
                                div()
                                    .text_xs()
                                    .text_color(theme::red())
                                    .child(self.new_group_error.clone()),
                            )
                        })
                        .child(
                            div()
                                .flex()
                                .items_center()
                                .justify_end()
                                .gap_1p5()
                                .child(
                                    compact_button(
                                        "sidebar-new-group-cancel",
                                        tr(lang, "common.cancel").to_owned(),
                                    )
                                    .h(px(24.))
                                    .on_click(cx.listener(
                                        |this, _, window, cx| {
                                            this.new_group_open = false;
                                            this.new_group_workspace_dir = None;
                                            this.new_group_error.clear();
                                            this.new_group_input
                                                .update(cx, |s, cx| s.set_value("", window, cx));
                                            cx.notify();
                                        },
                                    )),
                                )
                                .child(
                                    compact_primary_button(
                                        "sidebar-new-group-confirm",
                                        AppIcon::Check,
                                        tr(lang, "group.create").to_owned(),
                                    )
                                    .h(px(24.))
                                    .on_click(cx.listener(
                                        |this, _, window, cx| {
                                            this.submit_sidebar_new_group(window, cx);
                                        },
                                    )),
                                ),
                        ),
                )
            })
            .child(
                div()
                    .id("sidebar-groups-scroll")
                    .flex_1()
                    .min_h_0()
                    .overflow_y_scroll()
                    .flex()
                    .flex_col()
                    .gap_0p5()
                    .children(groups.iter().enumerate().map(|(index, group)| {
                        let group_value = group.clone();
                        let display = display_group_name(lang, group).into_owned();
                        let count = self.data.hosts.iter().filter(|h| h.group == *group).count();
                        let active =
                            self.page == Page::Hosts && self.group_filter.as_ref() == Some(group);
                        div()
                            .id(("group", index))
                            .h(px(32.))
                            .flex()
                            .items_center()
                            .gap_2()
                            .px_2p5()
                            .rounded_md()
                            .border_1()
                            .border_color(if active {
                                theme::subtle_border()
                            } else {
                                rgba(0x00000000).into()
                            })
                            .cursor_pointer()
                            .bg(if active {
                                theme::elevated()
                            } else {
                                rgba(0x00000000).into()
                            })
                            .text_color(if active {
                                theme::text()
                            } else {
                                theme::muted()
                            })
                            .hover(|s| {
                                s.bg(if active {
                                    theme::elevated()
                                } else {
                                    theme::hover().opacity(0.75)
                                })
                                .text_color(theme::text())
                            })
                            .child(div().w(px(3.)).h(px(14.)).rounded_full().bg(if active {
                                theme::accent()
                            } else {
                                rgba(0x00000000).into()
                            }))
                            .child(
                                div()
                                    .text_color(if active {
                                        theme::accent()
                                    } else {
                                        theme::muted()
                                    })
                                    .child(icon(AppIcon::Folder, 14.)),
                            )
                            .child(div().flex_1().min_w_0().truncate().text_xs().child(display))
                            .child(
                                div()
                                    .min_w(px(20.))
                                    .px_1p5()
                                    .py(px(1.))
                                    .rounded_md()
                                    .bg(theme::panel())
                                    .text_center()
                                    .text_xs()
                                    .text_color(theme::muted())
                                    .child(count.to_string()),
                            )
                            .on_click(cx.listener(move |this, _, _, cx| {
                                this.group_filter = Some(group_value.clone());
                                this.page = Page::Hosts;
                                this.sync_terminal_visibility(cx);
                                this.sync_monitor_visibility(cx);
                                cx.notify();
                            }))
                    })),
            )
            .child(
                div()
                    .pt_2()
                    .border_t_1()
                    .border_color(theme::border())
                    .flex()
                    .flex_col()
                    .gap_1()
                    .child(self.nav(
                        "nav-settings",
                        tr(lang, "nav.settings").to_owned(),
                        AppIcon::Settings,
                        Page::Settings,
                        cx,
                    )),
            )
    }

    fn render_titlebar(&self, window: &Window, cx: &mut Context<Self>) -> Div {
        let lang = self.lang();
        let sidebar_visible = self.page != Page::Terminal;
        let is_maximized = window.is_maximized();
        let is_fullscreen = window.is_fullscreen();
        let is_windows = cfg!(target_os = "windows");
        let is_macos = cfg!(target_os = "macos");
        let is_linux_csd = cfg!(target_os = "linux")
            && matches!(window.window_decorations(), Decorations::Client { .. });
        let show_window_controls = is_windows || is_linux_csd;
        // 窗口非最大化时顶部预留 4px 边缘供 Windows 原生 HTTOP 纵向缩放。
        let drag_top_inset = if is_windows && !is_maximized {
            px(4.)
        } else {
            px(0.)
        };

        // 覆盖标题栏全部非交互区域的底层拖拽命中层（先于前景按钮绘制，按钮通过 `.occlude()` 拦截命中）。
        let drag_backdrop = div()
            .id("titlebar-drag-area")
            .absolute()
            .top(drag_top_inset)
            .left_0()
            .right_0()
            .bottom_0()
            .window_control_area(WindowControlArea::Drag)
            .on_mouse_down(
                MouseButton::Left,
                cx.listener(move |this, ev: &MouseDownEvent, window, cx| {
                    if is_macos && ev.click_count == 2 {
                        window.titlebar_double_click();
                        return;
                    }
                    if is_windows && ev.click_count == 2 {
                        // 统一拦截客户端/非客户端双击，避免重复触发并确保最大化/还原均可正常切换。
                        this.titlebar_drag_pending = false;
                        window.prevent_default();
                        cx.stop_propagation();
                        if let Some(hwnd) = crate::window_hwnd(window) {
                            crate::tray::toggle_maximize_window(hwnd);
                        }
                        return;
                    }
                    if is_linux_csd && ev.click_count == 2 {
                        this.titlebar_drag_pending = false;
                        window.zoom_window();
                        return;
                    }
                    if (is_windows || is_linux_csd) && ev.click_count == 1 {
                        // 注意：不可在此调用 prevent_default/stop_propagation，
                        // 否则会阻断 Windows 原生 WM_NCLBUTTONDOWN(HTCAPTION) 拖拽。
                        this.titlebar_drag_pending = true;
                    }
                }),
            )
            .on_mouse_down_out(cx.listener(|this, _, _, _| {
                this.titlebar_drag_pending = false;
            }))
            .on_mouse_up(
                MouseButton::Left,
                cx.listener(|this, _, _, _| {
                    this.titlebar_drag_pending = false;
                }),
            )
            .on_mouse_move(cx.listener(move |this, ev: &MouseMoveEvent, window, cx| {
                if !this.titlebar_drag_pending {
                    return;
                }
                this.titlebar_drag_pending = false;
                if ev.pressed_button != Some(MouseButton::Left) {
                    return;
                }
                if is_windows {
                    // 回退路径：若首击时 WM_NCHITTEST 因旧命中缓存落入客户端区，则主动交由系统拖拽。
                    if let Some(hwnd) = crate::window_hwnd(window) {
                        crate::tray::start_window_move(hwnd);
                    } else {
                        cx.global::<crate::AppShellController>()
                            .start_window_move(window.window_handle());
                    }
                } else if is_linux_csd {
                    window.start_window_move();
                }
            }))
            .when(is_linux_csd, |d| {
                d.on_mouse_down(MouseButton::Right, |ev, window, _| {
                    window.show_window_menu(ev.position);
                })
            });

        let brand_zone = div()
            .h_full()
            .flex_shrink_0()
            .when(sidebar_visible, |d| d.w(px(228.)))
            .border_r_1()
            .border_color(theme::border())
            .flex()
            .items_center()
            .gap_2()
            .px_3p5()
            .when(is_macos && !is_fullscreen, |d| d.pl(px(76.)))
            .child(
                img(BRAND_LOGO_PATH)
                    .size(px(20.))
                    .flex_shrink_0()
                    .rounded(px(5.))
                    .object_fit(ObjectFit::Contain),
            )
            .child(
                div()
                    .text_sm()
                    .font_weight(FontWeight::SEMIBOLD)
                    .text_color(theme::text())
                    .whitespace_nowrap()
                    .child("NebulaTerm"),
            )
            .when(sidebar_visible, |el| {
                el.child(
                    div()
                        .text_xs()
                        .text_color(theme::muted())
                        .truncate()
                        .child(tr(lang, "app.brand_short").to_owned()),
                )
            });

        let workspace_switcher = segmented_group(30.).occlude().child(
            segment_item(
                "vault-tab",
                Some(AppIcon::Server),
                tr(lang, "nav.hosts").to_owned(),
                sidebar_visible,
                theme::accent(),
            )
            .on_click(cx.listener(|this, _, _, cx| {
                this.page = Page::Hosts;
                this.sync_terminal_visibility(cx);
                this.sync_monitor_visibility(cx);
                cx.notify();
            })),
        );

        let window_control_btn =
            |id: &'static str, kind: AppIcon, area: WindowControlArea, is_close: bool| {
                div()
                    .id(id)
                    .occlude()
                    .w(px(44.))
                    .h_full()
                    .flex_shrink_0()
                    .flex()
                    .items_center()
                    .justify_center()
                    .cursor_pointer()
                    .text_color(theme::muted())
                    .hover(move |s| {
                        if is_close {
                            s.bg(rgb(0xc42b1c)).text_color(rgb(0xffffff))
                        } else {
                            s.bg(theme::hover()).text_color(theme::text())
                        }
                    })
                    .active(move |s| {
                        if is_close {
                            s.bg(rgb(0xa32216)).text_color(rgb(0xffffff))
                        } else {
                            s.bg(theme::elevated()).text_color(theme::text())
                        }
                    })
                    // 使用标准客户端鼠标捕获与点击事件处理三键，规避 GPUI 0.2.2 Windows
                    // 非客户端 `nc_button_pressed` 无 SetCapture 丢点击及 `zoom()` 无法还原的问题。
                    .on_mouse_down(MouseButton::Left, |_, window, cx| {
                        window.prevent_default();
                        cx.stop_propagation();
                    })
                    .on_click(move |_, window, cx| {
                        cx.stop_propagation();
                        if is_windows {
                            match area {
                                WindowControlArea::Min => {
                                    if let Some(hwnd) = crate::window_hwnd(window) {
                                        crate::tray::minimize_window(hwnd);
                                    } else {
                                        window.minimize_window();
                                    }
                                }
                                WindowControlArea::Max => {
                                    if let Some(hwnd) = crate::window_hwnd(window) {
                                        crate::tray::toggle_maximize_window(hwnd);
                                    } else {
                                        window.zoom_window();
                                    }
                                }
                                WindowControlArea::Close => {
                                    if let Some(hwnd) = crate::window_hwnd(window) {
                                        crate::tray::request_close_window(hwnd);
                                    } else if let Some(ctrl) =
                                        cx.try_global::<crate::AppShellController>().cloned()
                                    {
                                        if ctrl.should_close_window_from_ui(window, cx) {
                                            window.remove_window();
                                        }
                                    } else {
                                        window.remove_window();
                                    }
                                }
                                WindowControlArea::Drag => {}
                            }
                        } else if is_linux_csd {
                            match area {
                                WindowControlArea::Min => window.minimize_window(),
                                WindowControlArea::Max => window.zoom_window(),
                                WindowControlArea::Close => {
                                    if let Some(ctrl) =
                                        cx.try_global::<crate::AppShellController>().cloned()
                                    {
                                        if ctrl.should_close_window_from_ui(window, cx) {
                                            window.remove_window();
                                        }
                                    } else {
                                        window.remove_window();
                                    }
                                }
                                WindowControlArea::Drag => {}
                            }
                        }
                    })
                    .child(icon(kind, 12.))
            };

        let interactive_bar = div()
            .relative()
            .flex_1()
            .min_w_0()
            .h_full()
            .flex()
            .items_center()
            .child(drag_backdrop)
            .child(brand_zone)
            .child(
                div()
                    .flex_1()
                    .min_w_0()
                    .h_full()
                    .flex()
                    .items_center()
                    .gap_2()
                    .pl_3()
                    .pr_2()
                    .child(workspace_switcher)
                    .child(
                        div()
                            .w(px(1.))
                            .h(px(16.))
                            .flex_shrink_0()
                            .bg(theme::border()),
                    )
                    .child(
                        div()
                            .flex_1()
                            .min_w_0()
                            .h_full()
                            .flex()
                            .items_center()
                            .gap_1p5()
                            .when(!self.sessions.is_empty(), |row| {
                                row.child(
                                    div()
                                        .id("session-tabs-scroll")
                                        .occlude()
                                        .min_w_0()
                                        .overflow_x_scroll()
                                        .flex()
                                        .items_center()
                                        .gap_1p5()
                                        .children(self.sessions.iter().enumerate().map(
                                            |(index, tab)| {
                                                let active = self.page == Page::Terminal
                                                    && self.active_session == Some(index);
                                                let proto_icon =
                                                    tab.terminal.read(cx).protocol_icon();
                                                div()
                                                    .id(("tab", index))
                                                    .h(px(COMPACT_HEIGHT))
                                                    .flex_shrink_0()
                                                    .flex()
                                                    .items_center()
                                                    .gap_1p5()
                                                    .px_2p5()
                                                    .rounded_md()
                                                    .border_1()
                                                    .border_color(if active {
                                                        theme::accent().opacity(0.45)
                                                    } else {
                                                        theme::subtle_border()
                                                    })
                                                    .bg(if active {
                                                        theme::elevated()
                                                    } else {
                                                        theme::panel().opacity(0.7)
                                                    })
                                                    .text_xs()
                                                    .font_weight(if active {
                                                        FontWeight::MEDIUM
                                                    } else {
                                                        FontWeight::NORMAL
                                                    })
                                                    .text_color(if active {
                                                        theme::text()
                                                    } else {
                                                        theme::muted()
                                                    })
                                                    .cursor_pointer()
                                                    .hover(|s| {
                                                        s.bg(theme::hover())
                                                            .text_color(theme::text())
                                                    })
                                                    .child(
                                                        div()
                                                            .text_color(if active {
                                                                theme::accent()
                                                            } else {
                                                                theme::muted()
                                                            })
                                                            .child(icon(proto_icon, 13.)),
                                                    )
                                                    .child(
                                                        div()
                                                            .max_w(px(156.))
                                                            .truncate()
                                                            .child(tab.label.clone()),
                                                    )
                                                    .child(
                                                        div()
                                                            .id(("close-tab", index))
                                                            .size(px(18.))
                                                            .flex()
                                                            .items_center()
                                                            .justify_center()
                                                            .rounded_sm()
                                                            .text_color(theme::muted())
                                                            .hover(|s| {
                                                                s.bg(theme::panel())
                                                                    .text_color(theme::red())
                                                            })
                                                            .child(icon(AppIcon::Close, 11.))
                                                            .on_click(cx.listener(
                                                                move |this, _, window, cx| {
                                                                    cx.stop_propagation();
                                                                    this.close_session(
                                                                        index, window, cx,
                                                                    );
                                                                },
                                                            )),
                                                    )
                                                    .on_click(cx.listener(
                                                        move |this, _, window, cx| {
                                                            this.activate_session(
                                                                index, window, cx,
                                                            );
                                                        },
                                                    ))
                                            },
                                        )),
                                )
                            })
                            .child(
                                titlebar_square_button("new-terminal", AppIcon::Plus).on_click(
                                    cx.listener(|this, _, window, cx| {
                                        this.connect(None, window, cx)
                                    }),
                                ),
                            )
                            .child(div().flex_1().min_w(px(24.)).h_full()),
                    ),
            )
            .child(
                div()
                    .flex()
                    .items_center()
                    .gap_1p5()
                    .flex_shrink_0()
                    .pr_2p5()
                    .child(
                        titlebar_square_button(
                            "quick-theme-toggle",
                            if theme::is_light_mode() {
                                AppIcon::Moon
                            } else {
                                AppIcon::Sun
                            },
                        )
                        .on_click(cx.listener(|this, _, window, cx| {
                            let next = if theme::is_light_mode() {
                                ThemePreference::Dark
                            } else {
                                ThemePreference::Light
                            };
                            this.set_theme_preference(next, window, cx);
                        })),
                    )
                    .child(
                        titlebar_accent_button(
                            "ai-toggle",
                            AppIcon::Sparkles,
                            tr(lang, "nav.assistant").to_owned(),
                            self.ai_visible,
                        )
                        .on_click(cx.listener(|this, _, _, cx| {
                            this.ai_visible = !this.ai_visible;
                            cx.notify();
                        })),
                    ),
            );

        div()
            .flex()
            .items_center()
            .h(px(44.))
            .flex_shrink_0()
            .bg(theme::sidebar())
            .border_b_1()
            .border_color(theme::border())
            .child(interactive_bar)
            .when(show_window_controls, |bar| {
                bar.child(
                    div()
                        .w(px(1.))
                        .h(px(18.))
                        .flex_shrink_0()
                        .bg(theme::border()),
                )
                .child(
                    div()
                        .h_full()
                        .flex()
                        .items_center()
                        .flex_shrink_0()
                        .child(window_control_btn(
                            "win-minimize",
                            AppIcon::WindowMinimize,
                            WindowControlArea::Min,
                            false,
                        ))
                        .child(window_control_btn(
                            "win-maximize",
                            if is_maximized {
                                AppIcon::WindowRestore
                            } else {
                                AppIcon::WindowMaximize
                            },
                            WindowControlArea::Max,
                            false,
                        ))
                        .child(window_control_btn(
                            "win-close",
                            AppIcon::WindowClose,
                            WindowControlArea::Close,
                            true,
                        )),
                )
            })
    }

    fn render_terminal(&mut self, window: &mut Window, cx: &mut Context<Self>) -> Div {
        let lang = self.lang();
        let mut body = div().flex().flex_col().size_full();
        let active_info = self
            .active_session
            .and_then(|index| self.sessions.get(index))
            .map(|tab| {
                let term = tab.terminal.read(cx);
                (
                    term.localized_protocol_label(lang),
                    term.protocol_icon(),
                    term.is_recording(),
                    term.twemoji_enabled(),
                    term.syntax_highlight_enabled(),
                    tab.label.clone(),
                    tab.terminal.clone(),
                )
            });
        if let Some((
            proto,
            proto_icon,
            recording,
            twemoji_on,
            highlight_on,
            tab_label,
            active_terminal,
        )) = active_info
        {
            let session_count = self.sessions.len();
            let files_open = self.files_view_visible;
            let monitor_open = !files_open && self.monitor_drawer_visible;
            let split_active = self.split_session.is_some();
            let split_terminal = self
                .split_session
                .and_then(|i| self.sessions.get(i))
                .map(|other| other.terminal.clone());

            let toolbar = div()
                .h(px(42.))
                .flex()
                .items_center()
                .gap_2()
                .px_4()
                .bg(theme::panel())
                .border_b_1()
                .border_color(theme::border())
                .child(icon_badge(proto_icon, proto, theme::green()))
                .child(
                    div()
                        .text_xs()
                        .font_weight(FontWeight::MEDIUM)
                        .text_color(theme::text())
                        .truncate()
                        .child(tab_label.clone()),
                )
                .child(div().flex_1())
                .when(!files_open, |bar| {
                    bar.child(
                        compact_icon_button(
                            "term-record-toggle",
                            AppIcon::CircleDot,
                            if recording {
                                tr(lang, "terminal.recording_active").to_owned()
                            } else {
                                tr(lang, "terminal.export_log").to_owned()
                            },
                        )
                        .when(recording, |b| {
                            b.bg(theme::red_soft())
                                .border_color(theme::red())
                                .text_color(theme::red())
                        })
                        .on_click(cx.listener(move |this, _, _, cx| {
                            let lang = this.lang();
                            let log_dir = this.default_log_dir();
                            if let Some(active) =
                                this.active_session.and_then(|i| this.sessions.get(i))
                            {
                                let res = active.terminal.update(cx, |view, _| {
                                    if view.is_recording() {
                                        view.stop_recording()
                                    } else {
                                        let _ = std::fs::create_dir_all(&log_dir);
                                        let path =
                                            log_dir.join(make_session_log_filename(&tab_label));
                                        view.start_recording(path)
                                    }
                                });
                                if let Err(err) = res {
                                    this.message(
                                        format!(
                                            "{}: {err:#}",
                                            tr(lang, "terminal.recording_error")
                                        ),
                                        true,
                                        cx,
                                    );
                                }
                                cx.notify();
                            }
                        })),
                    )
                    .child(
                        compact_icon_button(
                            "term-twemoji-toggle",
                            AppIcon::Smile,
                            tr(lang, "terminal.emoji_short").to_owned(),
                        )
                        .when(twemoji_on, |b| {
                            b.bg(theme::accent_soft())
                                .border_color(theme::accent())
                                .text_color(theme::accent())
                        })
                        .on_click(cx.listener(|this, _, _, cx| {
                            if let Some(active) =
                                this.active_session.and_then(|i| this.sessions.get(i))
                            {
                                active.terminal.update(cx, |view, cx| {
                                    let next = !view.twemoji_enabled();
                                    view.set_twemoji_enabled(next, cx);
                                });
                                cx.notify();
                            }
                        })),
                    )
                    .child(
                        compact_icon_button(
                            "term-highlight-toggle",
                            AppIcon::Code,
                            tr(lang, "terminal.highlight_short").to_owned(),
                        )
                        .when(highlight_on, |b| {
                            b.bg(theme::accent_soft())
                                .border_color(theme::accent())
                                .text_color(theme::accent())
                        })
                        .on_click(cx.listener(|this, _, _, cx| {
                            if let Some(active) =
                                this.active_session.and_then(|i| this.sessions.get(i))
                            {
                                active.terminal.update(cx, |view, cx| {
                                    let next = !view.syntax_highlight_enabled();
                                    view.set_syntax_highlight_enabled(next, cx);
                                });
                                cx.notify();
                            }
                        })),
                    )
                })
                .when(files_open, |bar| {
                    bar.child(
                        compact_icon_button(
                            "term-back-to-terminal",
                            AppIcon::ArrowLeft,
                            tr(lang, "terminal.back_to_terminal").to_owned(),
                        )
                        .on_click(cx.listener(|this, _, window, cx| {
                            this.set_terminal_files_visible(false, window, cx);
                        })),
                    )
                })
                .child(div().w(px(1.)).h(px(16.)).mx_0p5().bg(theme::border()))
                .child(
                    compact_icon_button(
                        "term-files-toggle",
                        AppIcon::FolderOpen,
                        tr(lang, "nav.files").to_owned(),
                    )
                    .when(files_open, |b| {
                        b.bg(theme::accent_soft())
                            .border_color(theme::accent())
                            .text_color(theme::accent())
                    })
                    .on_click(cx.listener(|this, _, window, cx| {
                        let next = !this.files_view_visible;
                        this.set_terminal_files_visible(next, window, cx);
                    })),
                )
                .child(
                    compact_icon_button(
                        "term-monitor-drawer",
                        AppIcon::Activity,
                        tr(lang, "nav.monitor").to_owned(),
                    )
                    .when(monitor_open, |b| {
                        b.bg(theme::accent_soft())
                            .border_color(theme::accent())
                            .text_color(theme::accent())
                    })
                    .on_click(cx.listener(|this, _, window, cx| {
                        this.toggle_terminal_monitor_drawer(window, cx);
                    })),
                )
                .when(!files_open, |bar| {
                    bar.child(
                        compact_icon_button(
                            "split",
                            AppIcon::Columns2,
                            tr(lang, "terminal.split_view").to_owned(),
                        )
                        .when(split_active, |b| {
                            b.bg(theme::accent_soft())
                                .border_color(theme::accent())
                                .text_color(theme::accent())
                        })
                        .on_click(cx.listener(|this, _, _, cx| {
                            let lang = this.lang();
                            this.split_session = if this.split_session.is_some() {
                                None
                            } else {
                                (0..this.sessions.len()).find(|i| Some(*i) != this.active_session)
                            };
                            if this.split_session.is_none() && this.sessions.len() < 2 {
                                this.message(tr(lang, "terminal.split_need_two"), false, cx);
                            }
                            this.sync_terminal_visibility(cx);
                            cx.notify();
                        })),
                    )
                });

            body = body.child(toolbar);

            if files_open {
                body = body.child(
                    div()
                        .flex_1()
                        .min_h_0()
                        .child(self.render_files(window, cx)),
                );
            } else {
                body = body
                    // 快捷命令栏
                    .when(!self.data.snippets.is_empty(), |bar| {
                        bar.child(
                            div()
                                .flex()
                                .flex_wrap()
                                .items_center()
                                .gap_1p5()
                                .px_4()
                                .py_1p5()
                                .bg(theme::sidebar())
                                .border_b_1()
                                .border_color(theme::border())
                                .child(
                                    div()
                                        .flex()
                                        .items_center()
                                        .gap_1()
                                        .text_xs()
                                        .text_color(theme::muted())
                                        .child(
                                            div()
                                                .text_color(theme::accent())
                                                .child(icon(AppIcon::Zap, 12.)),
                                        )
                                        .child(format!("{}:", tr(lang, "snippet.title"))),
                                )
                                .children(self.data.snippets.iter().enumerate().map(
                                    |(idx, snip)| {
                                        let cmd = snip.command.clone();
                                        let snip_id = snip.id.clone();
                                        compact_button(("quick-cmd", idx), snip.name.clone())
                                            .h(px(24.))
                                            .on_click(cx.listener(move |this, _, _, cx| {
                                                this.trigger_quick_bar_command(
                                                    cmd.clone(),
                                                    Some(snip_id.clone()),
                                                    cx,
                                                );
                                            }))
                                    },
                                )),
                        )
                    })
                    // 终端视口 + 可选资源监控侧边抽屉
                    .child(
                        div()
                            .flex()
                            .flex_1()
                            .min_h_0()
                            .child(div().flex_1().min_w_0().child(active_terminal))
                            .when_some(split_terminal, |pane, other| {
                                pane.child(
                                    div()
                                        .flex_1()
                                        .min_w_0()
                                        .border_l_1()
                                        .border_color(theme::border())
                                        .child(other),
                                )
                            })
                            .when(self.monitor_drawer_visible, |pane| {
                                pane.child(
                                    div()
                                        .w(px(500.))
                                        .flex_shrink_0()
                                        .h_full()
                                        .border_l_1()
                                        .border_color(theme::border())
                                        .child(self.monitor.clone()),
                                )
                            }),
                    )
                    // 底部命令输入与广播栏（检测到交互密码提示时自动切换为单行掩码密码输入模式；非密码态按需叠加命令辅助浮层与内联提示）
                    .child({
                        let password_prompt_hint = if !self.broadcast_mode {
                            self.active_password_prompt.clone()
                        } else {
                            None
                        };
                        let in_password_mode = password_prompt_hint.is_some();
                        let assist_overlay = if !in_password_mode && !self.broadcast_mode {
                            self.render_command_assist_overlays(window, cx)
                        } else {
                            None
                        };
                        let inline_hint = if !in_password_mode && !self.broadcast_mode {
                            self.render_command_assist_inline_hint(cx)
                        } else {
                            None
                        };
                        let mut bar = div()
                            .flex()
                            .items_end()
                            .gap_2()
                            .px_4()
                            .py_2()
                            .bg(theme::sidebar())
                            .border_t_1()
                            .border_color(if in_password_mode {
                                theme::amber().opacity(0.65)
                            } else {
                                theme::border()
                            })
                            .child(
                                icon_button(
                                    "toggle-broadcast",
                                    AppIcon::Radio,
                                    format!(
                                        "{} · {}",
                                        if self.broadcast_mode {
                                            tr(lang, "broadcast.enable")
                                        } else {
                                            tr(lang, "broadcast.title")
                                        },
                                        session_count
                                    ),
                                )
                                .when(self.broadcast_mode, |b| {
                                    b.bg(theme::amber_soft())
                                        .border_color(theme::amber())
                                        .text_color(theme::amber())
                                })
                                .on_click(cx.listener(
                                    |this, _, window, cx| {
                                        this.broadcast_mode = !this.broadcast_mode;
                                        this.poll_active_terminal_password_prompt(window, cx);
                                        this.on_command_assist_context_changed(cx);
                                        cx.notify();
                                    },
                                )),
                            );
                        if let Some(prompt_hint) = password_prompt_hint {
                            let mask_icon = if self.terminal_password_masked {
                                AppIcon::Eye
                            } else {
                                AppIcon::EyeOff
                            };
                            let mask_label = if self.terminal_password_masked {
                                tr(lang, "terminal.show_password")
                            } else {
                                tr(lang, "terminal.hide_password")
                            };
                            bar = bar
                                .child(
                                    div()
                                        .h(px(CONTROL_HEIGHT))
                                        .flex_shrink_0()
                                        .flex()
                                        .items_center()
                                        .gap_1p5()
                                        .px_2p5()
                                        .rounded_md()
                                        .border_1()
                                        .border_color(theme::amber().opacity(0.55))
                                        .bg(theme::amber_soft())
                                        .text_xs()
                                        .font_weight(FontWeight::MEDIUM)
                                        .text_color(theme::amber())
                                        .max_w(px(260.))
                                        .child(icon(AppIcon::Lock, 13.))
                                        .child(div().truncate().child(format!(
                                            "{} · {prompt_hint}",
                                            tr(lang, "terminal.password_mode_badge")
                                        ))),
                                )
                                .child(
                                    div()
                                        .id("terminal-pwd-input-wrap")
                                        .key_context(TERMINAL_PWD_CONTEXT)
                                        .on_action(cx.listener(
                                            |this, _: &SendTerminalPassword, window, cx| {
                                                this.send_terminal_password_input(window, cx);
                                            },
                                        ))
                                        .on_action(cx.listener(
                                            |this, _: &PasteTerminalPassword, window, cx| {
                                                this.paste_terminal_password_input(window, cx);
                                            },
                                        ))
                                        .flex()
                                        .flex_1()
                                        .min_w_0()
                                        .child(
                                            Input::new(&self.terminal_password_input)
                                                .flex_1()
                                                .min_w_0(),
                                        ),
                                )
                                .child(
                                    icon_button(
                                        "toggle-terminal-pwd-mask",
                                        mask_icon,
                                        mask_label.to_owned(),
                                    )
                                    .on_click(cx.listener(
                                        |this, _, window, cx| {
                                            this.toggle_terminal_password_mask(window, cx);
                                        },
                                    )),
                                )
                                .child(
                                    primary_icon_button(
                                        "send-bottom-pwd",
                                        AppIcon::Send,
                                        tr(lang, "terminal.send_password").to_owned(),
                                    )
                                    .on_click(cx.listener(
                                        |this, _, window, cx| {
                                            this.send_terminal_password_input(window, cx);
                                        },
                                    )),
                                );
                        } else {
                            let (cmd_text, cursor_at_end) = {
                                let st = self.terminal_cmd_input.read(cx);
                                let val = st.value();
                                let at_end =
                                    !val.contains(['\n', '\r']) && st.cursor() == val.len();
                                (val, at_end)
                            };
                            let mut cmd_key_ctx = KeyContext::default();
                            cmd_key_ctx.add(TERMINAL_CMD_CONTEXT);
                            if !self.broadcast_mode {
                                if self.command_assist.is_popover_open() {
                                    cmd_key_ctx.add(CMD_ASSIST_POPOVER_CTX);
                                }
                                if self
                                    .command_assist
                                    .can_accept_inline(cmd_text.as_ref(), cursor_at_end)
                                {
                                    cmd_key_ctx.add(CMD_ASSIST_INLINE_CTX);
                                }
                                if self.command_assist.is_dismissible() {
                                    cmd_key_ctx.add(CMD_ASSIST_ACTIVE_CTX);
                                }
                            }
                            bar = bar
                                .child(
                                    div()
                                        .id("terminal-cmd-input-wrap")
                                        .key_context(cmd_key_ctx)
                                        .on_action(cx.listener(
                                            |this, _: &SendTerminalCommand, window, cx| {
                                                this.send_terminal_command_input(window, cx);
                                            },
                                        ))
                                        .on_action(cx.listener(
                                            |this, _: &PasteTerminalCommand, window, cx| {
                                                this.paste_terminal_command_input(window, cx);
                                            },
                                        ))
                                        .on_action(cx.listener(
                                            |this, _: &CmdAssistAccept, window, cx| {
                                                let _ = this.handle_cmd_assist_tab(window, cx);
                                            },
                                        ))
                                        .on_action(cx.listener(
                                            |this, _: &CmdAssistAcceptInline, window, cx| {
                                                let _ = this.handle_cmd_assist_right(window, cx);
                                            },
                                        ))
                                        .on_action(cx.listener(
                                            |this, _: &CmdAssistSelectPrev, _, cx| {
                                                let _ = this.handle_cmd_assist_up(cx);
                                            },
                                        ))
                                        .on_action(cx.listener(
                                            |this, _: &CmdAssistSelectNext, _, cx| {
                                                let _ = this.handle_cmd_assist_down(cx);
                                            },
                                        ))
                                        .on_action(cx.listener(
                                            |this, _: &CmdAssistDismiss, _, cx| {
                                                let _ = this.handle_cmd_assist_escape(cx);
                                            },
                                        ))
                                        .on_action(cx.listener(
                                            |this, _: &CmdAssistConvertNl, window, cx| {
                                                if !this.broadcast_mode {
                                                    this.trigger_cmd_assist_nl_convert(window, cx);
                                                }
                                            },
                                        ))
                                        .flex()
                                        .items_center()
                                        .gap_2()
                                        .flex_1()
                                        .min_w_0()
                                        .child(
                                            Input::new(&self.terminal_cmd_input).flex_1().min_w_0(),
                                        )
                                        .when_some(inline_hint, |wrap, hint_el| {
                                            wrap.child(hint_el)
                                        }),
                                )
                                .when(!self.broadcast_mode, |row| {
                                    row.child(
                                        compact_icon_button(
                                            "trigger-cmd-assist-nl",
                                            AppIcon::Sparkles,
                                            format!(
                                                "{} (Ctrl+L)",
                                                tr(lang, "cmd_assist.convert_btn")
                                            ),
                                        )
                                        .on_click(
                                            cx.listener(|this, _, window, cx| {
                                                this.trigger_cmd_assist_nl_convert(window, cx);
                                            }),
                                        ),
                                    )
                                })
                                .child(
                                    primary_icon_button(
                                        "send-bottom-cmd",
                                        AppIcon::Send,
                                        tr(lang, "ai.send").to_owned(),
                                    )
                                    .on_click(cx.listener(
                                        |this, _, window, cx| {
                                            this.send_terminal_command_input(window, cx);
                                        },
                                    )),
                                );
                        }
                        div()
                            .flex()
                            .flex_col()
                            .w_full()
                            .when_some(assist_overlay, |col, overlay| col.child(overlay))
                            .child(bar)
                    });
            }
        }
        body
    }

    fn render_confirmation(&self, action: &Confirmation, cx: &mut Context<Self>) -> Div {
        let lang = self.lang();
        let (title, description, mono_detail, header_icon, dangerous, cancel_label, confirm_label) =
            match action {
                Confirmation::ImportWorkspace { source, import } => (
                    tr(lang, "confirm.import_title"),
                    import_confirmation_description_for_lang(source, import, lang),
                    None,
                    AppIcon::Download,
                    false,
                    tr(lang, "common.cancel"),
                    tr(lang, "common.confirm"),
                ),
                Confirmation::MigrateDataDir {
                    target_dir,
                    target_has_existing_db,
                } => (
                    if *target_has_existing_db {
                        tr(lang, "confirm.switch_dir_title")
                    } else {
                        tr(lang, "confirm.migrate_dir_title")
                    },
                    migrate_dir_confirmation_description(
                        &self.data_dir,
                        target_dir,
                        *target_has_existing_db,
                        lang,
                    ),
                    None,
                    AppIcon::HardDrive,
                    false,
                    tr(lang, "common.cancel"),
                    tr(lang, "common.confirm"),
                ),
                Confirmation::SendCommand {
                    targets,
                    is_broadcast,
                    command,
                    ..
                } => {
                    let (title, desc, mono, confirm_lbl) = format_send_command_confirmation_dialog(
                        targets,
                        *is_broadcast,
                        command,
                        lang,
                    );
                    (
                        title,
                        desc,
                        mono,
                        AppIcon::TriangleAlert,
                        false,
                        tr(lang, "common.cancel"),
                        confirm_lbl,
                    )
                }
                Confirmation::DeleteHost(_) => (
                    tr(lang, "host.delete_title"),
                    tr(lang, "host.delete_desc").to_owned(),
                    None,
                    AppIcon::Trash2,
                    true,
                    tr(lang, "common.cancel"),
                    tr(lang, "common.confirm"),
                ),
                Confirmation::TrustHostKey {
                    host_label,
                    target,
                    prompt,
                    ..
                } => (
                    tr(lang, "confirm.host_key_title"),
                    format!(
                        "{}: {host_label} ({target})\n\n{}",
                        tr(lang, "confirm.host_key_host"),
                        tr(lang, "confirm.host_key_hint")
                    ),
                    Some(prompt.clone()),
                    AppIcon::ShieldCheck,
                    false,
                    tr(lang, "confirm.host_key_reject"),
                    tr(lang, "confirm.host_key_trust"),
                ),
                Confirmation::McpApproval {
                    is_external_mcp,
                    is_read_authorization,
                    target_label,
                    sftp_endpoint,
                    sftp_allowed_roots,
                    tool_name,
                    args_summary,
                    risk_level,
                    risk_reasons,
                    is_sftp_write,
                    ..
                } => format_mcp_approval_confirmation_dialog(
                    *is_external_mcp,
                    *is_read_authorization,
                    target_label,
                    sftp_endpoint.as_deref(),
                    sftp_allowed_roots,
                    tool_name,
                    args_summary,
                    *risk_level,
                    risk_reasons,
                    *is_sftp_write,
                    lang,
                ),
            };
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
                    .max_h(px(650.))
                    .p_6()
                    .flex()
                    .flex_col()
                    .gap_4()
                    .bg(theme::panel())
                    .border_1()
                    .border_color(theme::border())
                    .rounded_xl()
                    .child(
                        div()
                            .flex()
                            .items_center()
                            .gap_2p5()
                            .child(
                                div()
                                    .size(px(32.))
                                    .flex_shrink_0()
                                    .flex()
                                    .items_center()
                                    .justify_center()
                                    .rounded_lg()
                                    .bg(if dangerous {
                                        theme::red_soft()
                                    } else {
                                        theme::accent_soft()
                                    })
                                    .text_color(if dangerous {
                                        theme::red()
                                    } else {
                                        theme::accent()
                                    })
                                    .child(icon(header_icon, 16.)),
                            )
                            .child(
                                div()
                                    .text_lg()
                                    .font_weight(FontWeight::SEMIBOLD)
                                    .child(title),
                            ),
                    )
                    .child(
                        div()
                            .id("confirmation-text")
                            .flex()
                            .flex_col()
                            .min_h_0()
                            .gap_3()
                            .overflow_y_scroll()
                            .text_sm()
                            .child(description)
                            .when_some(mono_detail, |box_div, detail| {
                                box_div.child(
                                    div()
                                        .id("confirmation-mono-detail")
                                        .w_full()
                                        .max_h(px(260.))
                                        .overflow_y_scroll()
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
                            }),
                    )
                    .child(
                        div()
                            .flex()
                            .gap_2p5()
                            .justify_end()
                            .pt_2()
                            .child(
                                icon_button(
                                    "cancel-confirm",
                                    AppIcon::Close,
                                    cancel_label.to_owned(),
                                )
                                .on_click(cx.listener(
                                    |this, _, _, cx| {
                                        this.cancel_confirmation(cx);
                                    },
                                )),
                            )
                            .child(
                                primary_icon_button(
                                    "accept-confirm",
                                    AppIcon::Check,
                                    confirm_label.to_owned(),
                                )
                                .when(dangerous, |b| b.bg(theme::red()).border_color(theme::red()))
                                .on_click(cx.listener(
                                    |this, _, window, cx| this.confirm_action(window, cx),
                                )),
                            ),
                    ),
            )
    }
}

impl Render for Workspace {
    fn render(&mut self, window: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        self.poll_pending_connects(window, cx);
        let lang = self.lang();
        let wallpaper = self
            .data
            .preferences
            .wallpaper
            .path
            .clone()
            .filter(|p| p.is_file());
        let wallpaper_opacity = self.data.preferences.wallpaper.opacity.clamp(0.05, 0.9);
        self.apply_wallpaper_theme_state();

        let content = match self.page {
            Page::Hosts => self.render_hosts(window, cx).into_any_element(),
            Page::Terminal => self.render_terminal(window, cx).into_any_element(),
            Page::Settings => self.render_settings(window, cx).into_any_element(),
            _ => self.render_library(window, cx).into_any_element(),
        };

        let body_shell = div()
            .id("workspace-body")
            .track_focus(&self.focus)
            .flex_1()
            .min_h_0()
            .flex()
            .flex_col()
            .when(!self.notice.is_empty(), |body| {
                let err_flag = self.notice_error;
                body.child(
                    div()
                        .mx_4()
                        .mt_2()
                        .px_3p5()
                        .py_2p5()
                        .rounded_lg()
                        .border_1()
                        .border_color(if err_flag {
                            theme::red()
                        } else {
                            theme::border()
                        })
                        .bg(theme::elevated())
                        .flex()
                        .gap_2p5()
                        .items_center()
                        .child(
                            div()
                                .text_color(if err_flag {
                                    theme::red()
                                } else {
                                    theme::accent()
                                })
                                .child(icon(
                                    if err_flag {
                                        AppIcon::TriangleAlert
                                    } else {
                                        AppIcon::Info
                                    },
                                    16.,
                                )),
                        )
                        .child(
                            div()
                                .id("notice-text")
                                .flex_1()
                                .min_w_0()
                                .max_h(px(140.))
                                .overflow_y_scroll()
                                .text_xs()
                                .child(self.notice.clone()),
                        )
                        .when(self.conflict_pending.is_some(), |banner| {
                            banner
                                .child(
                                    compact_icon_button(
                                        "reload-conflict",
                                        AppIcon::RefreshCw,
                                        tr(lang, "conflict.reload").to_owned(),
                                    )
                                    .on_click(cx.listener(
                                        |this, _, window, cx| {
                                            this.reload_from_disk(window, cx);
                                        },
                                    )),
                                )
                                .child(
                                    compact_primary_button(
                                        "merge-conflict",
                                        AppIcon::Check,
                                        tr(lang, "conflict.merge").to_owned(),
                                    )
                                    .on_click(cx.listener(
                                        |this, _, window, cx| {
                                            this.merge_and_save(window, cx);
                                        },
                                    )),
                                )
                        })
                        .child(
                            square_icon_button("dismiss-notice", AppIcon::Close, 26.).on_click(
                                cx.listener(|this, _, _, cx| {
                                    this.notice.clear();
                                    this.notice_error = false;
                                    this.notice_expires_at = None;
                                    cx.notify();
                                }),
                            ),
                        ),
                )
            })
            .child(
                div()
                    .flex()
                    .flex_1()
                    .min_h_0()
                    .when(self.page != Page::Terminal, |body| {
                        body.child(self.render_sidebar(cx))
                    })
                    .child(
                        div()
                            .flex()
                            .flex_col()
                            .flex_1()
                            .min_w_0()
                            .h_full()
                            .child(content),
                    )
                    .when(self.ai_visible, |body| {
                        body.child(self.render_assistant(window, cx))
                    }),
            )
            .child(
                div()
                    .flex()
                    .items_center()
                    .gap_2p5()
                    .px_3p5()
                    .h(px(28.))
                    .flex_shrink_0()
                    .bg(theme::sidebar())
                    .border_t_1()
                    .border_color(theme::border())
                    .text_xs()
                    .text_color(theme::muted())
                    .child(
                        div()
                            .h(px(20.))
                            .flex()
                            .items_center()
                            .gap_1()
                            .px_2()
                            .rounded_sm()
                            .bg(theme::accent_soft())
                            .text_color(theme::accent())
                            .child(icon(AppIcon::ShieldCheck, 12.))
                            .child(tr(lang, "app.local_vault").to_owned()),
                    )
                    .child(div().w(px(1.)).h(px(12.)).bg(theme::border()))
                    .child(
                        div()
                            .flex()
                            .items_center()
                            .gap_1()
                            .child(icon(AppIcon::Server, 12.))
                            .child(format!(
                                "{} {}",
                                self.data.hosts.len(),
                                tr(lang, "app.hosts_unit")
                            )),
                    )
                    .child(div().w(px(1.)).h(px(12.)).bg(theme::border()))
                    .child(
                        div()
                            .flex()
                            .items_center()
                            .gap_1()
                            .child(icon(AppIcon::Terminal, 12.))
                            .child(format!(
                                "{} {}",
                                self.sessions.len(),
                                tr(lang, "app.sessions_unit")
                            )),
                    )
                    .child(div().flex_1())
                    .child(format!("NebulaTerm v{}", env!("CARGO_PKG_VERSION"))),
            );

        // 注意：根容器不挂载 `track_focus`，避免 GPUI 对焦点容器的 `MouseDown` 自动调用
        // `window.prevent_default()` 从而吞掉 Windows 标题栏的 `WM_NCLBUTTONDOWN(HTCAPTION)`。
        div()
            .relative()
            .size_full()
            .flex()
            .flex_col()
            .bg(theme::solid_background())
            .text_color(theme::text())
            .font_family(theme::ui_font())
            .text_sm()
            .id("workspace")
            .key_context("Workspace")
            .when_some(wallpaper, |root, path| {
                root.child(
                    img(path)
                        .absolute()
                        .inset_0()
                        .size_full()
                        .object_fit(ObjectFit::Cover)
                        .opacity(wallpaper_opacity),
                )
            })
            .on_action(cx.listener(|this, _: &FocusHosts, window, cx| {
                this.page = Page::Hosts;
                this.sync_terminal_visibility(cx);
                this.sync_monitor_visibility(cx);
                this.search.update(cx, |input, cx| input.focus(window, cx));
                cx.notify();
            }))
            .on_action(
                cx.listener(|this, _: &NewLocalTerminal, window, cx| {
                    this.connect(None, window, cx)
                }),
            )
            .on_action(cx.listener(|this, _: &NewWindow, _, cx| {
                this.open_new_window(cx);
            }))
            .on_action(cx.listener(|this, _: &ToggleAssistant, _, cx| {
                this.ai_visible = !this.ai_visible;
                cx.notify();
            }))
            .on_action(cx.listener(|this, _: &CloseTerminal, window, cx| {
                if let Some(index) = this.active_session {
                    this.close_session(index, window, cx);
                }
            }))
            .on_action(cx.listener(|this, _: &NextTerminal, window, cx| {
                if !this.sessions.is_empty() {
                    let index = this
                        .active_session
                        .map_or(0, |index| (index + 1) % this.sessions.len());
                    this.activate_session(index, window, cx);
                }
            }))
            .child(self.render_titlebar(window, cx))
            .child(body_shell)
            .when_some(self.confirmation.clone(), |body, action| {
                body.child(self.render_confirmation(&action, cx))
            })
            .when_some(
                self.render_settings_mcp_overlays(window, cx),
                |body, modal| body.child(modal),
            )
            .when_some(self.exit_overlay.clone(), |body, overlay| match overlay {
                ExitOverlayState::PrimaryPrompt(prompt) => {
                    body.child(self.render_exit_prompt(&prompt, cx))
                }
                ExitOverlayState::FrozenWaiting {
                    primary_window_id,
                    is_update_install,
                    saving,
                } => body.child(self.render_exit_frozen_overlay(
                    primary_window_id,
                    is_update_install,
                    saving,
                    cx,
                )),
            })
    }
}

impl Workspace {
    fn render_exit_frozen_overlay(
        &self,
        primary_window_id: u64,
        is_update_install: bool,
        saving: bool,
        cx: &mut Context<Self>,
    ) -> Stateful<Div> {
        let lang = self.lang();
        let title = match (lang, is_update_install, saving) {
            (Lang::Zh, true, true) => "正在保存并准备安装更新",
            (Lang::En, true, true) => "Saving Before Update Install",
            (Lang::Zh, true, false) => "正在等待更新退出确认",
            (Lang::En, true, false) => "Awaiting Update Exit Confirmation",
            (Lang::Zh, false, true) => "正在保存并退出应用",
            (Lang::En, false, true) => "Saving Before Exiting",
            (Lang::Zh, false, false) => "正在等待退出确认",
            (Lang::En, false, false) => "Awaiting Exit Confirmation",
        };
        let description = match (lang, saving) {
            (Lang::Zh, true) => {
                "主确认窗口正在依次保存未保存的远程文件，为避免丢失新改动，当前窗口已暂时冻结只读。"
            }
            (Lang::En, true) => {
                "Pending remote file edits are being saved before exit. Editing is temporarily frozen in this window to prevent data loss."
            }
            (Lang::Zh, false) => {
                "应用正在等待退出确认，为避免期间新增未保存改动被遗漏，当前窗口已暂时冻结只读。请前往主确认窗口操作。"
            }
            (Lang::En, false) => {
                "The application is awaiting exit confirmation. Editing is temporarily frozen in this window until you respond in the primary confirmation window."
            }
        };
        let focus_label = match lang {
            Lang::Zh => "切换到确认窗口",
            Lang::En => "Focus Confirmation Window",
        };

        div()
            .id("exit-guard-frozen-backdrop")
            .track_focus(&self.exit_lock_focus)
            .absolute()
            .inset_0()
            .bg(rgba(0x000000b8))
            .flex()
            .items_center()
            .justify_center()
            .on_mouse_down(MouseButton::Left, |_, _, cx| cx.stop_propagation())
            .on_mouse_down(MouseButton::Right, |_, _, cx| cx.stop_propagation())
            .on_scroll_wheel(|_, _, cx| cx.stop_propagation())
            .on_key_down(|_, _, cx| cx.stop_propagation())
            .child(
                div()
                    .w(px(460.))
                    .p_6()
                    .flex()
                    .flex_col()
                    .gap_4()
                    .bg(theme::panel())
                    .border_1()
                    .border_color(theme::border())
                    .rounded_xl()
                    .child(
                        div()
                            .flex()
                            .items_center()
                            .gap_2p5()
                            .child(
                                div()
                                    .size(px(32.))
                                    .flex_shrink_0()
                                    .flex()
                                    .items_center()
                                    .justify_center()
                                    .rounded_lg()
                                    .bg(theme::amber_soft())
                                    .text_color(theme::amber())
                                    .child(icon(AppIcon::TriangleAlert, 17.)),
                            )
                            .child(
                                div()
                                    .text_base()
                                    .font_weight(FontWeight::SEMIBOLD)
                                    .child(title),
                            ),
                    )
                    .child(
                        div()
                            .text_sm()
                            .text_color(theme::muted())
                            .child(description),
                    )
                    .child(
                        div().flex().justify_end().pt_1().child(
                            primary_icon_button(
                                "exit-guard-focus-primary",
                                AppIcon::ArrowRight,
                                focus_label,
                            )
                            .on_click(cx.listener(
                                move |_, _, _, cx| {
                                    if let Some(ctrl) =
                                        cx.try_global::<crate::AppShellController>().cloned()
                                    {
                                        cx.defer(move |cx| {
                                            ctrl.focus_window_by_id(primary_window_id, cx);
                                        });
                                    }
                                },
                            )),
                        ),
                    ),
            )
    }

    fn render_exit_prompt(
        &self,
        prompt: &ExitPromptState,
        cx: &mut Context<Self>,
    ) -> Stateful<Div> {
        let lang = self.lang();
        let title = match (lang, prompt.is_single_window, prompt.is_update_install) {
            (Lang::Zh, true, _) => "关闭前存在未保存的远程文件编辑",
            (Lang::En, true, _) => "Unsaved Remote File Changes",
            (Lang::Zh, false, true) => "安装更新并退出前存在未保存编辑",
            (Lang::En, false, true) => "Save Before Installing Update",
            (Lang::Zh, false, false) => "退出前存在未保存的远程文件编辑",
            (Lang::En, false, false) => "Save Remote Edits Before Exiting",
        };
        let description = match lang {
            Lang::Zh => {
                if prompt.dirty_count > 1 {
                    format!(
                        "共有 {} 个窗口存在未保存的远程文件修改。\n当前窗口：{} · {}（{}）\n\n选择“保存并退出”将依次保存所有未保存文件；任一保存失败将中止退出并保留编辑现场。",
                        prompt.dirty_count, prompt.file_name, prompt.host_label, prompt.remote_path
                    )
                } else if !prompt.file_name.is_empty() {
                    format!(
                        "远程文件 {}（{} · {}）尚有未保存修改。\n\n选择“保存并继续”将先写回远端服务器；若保存失败将中止关闭/退出。",
                        prompt.file_name, prompt.host_label, prompt.remote_path
                    )
                } else {
                    "检测到存在未保存的远程文件修改，正在保存...".into()
                }
            }
            Lang::En => {
                if prompt.dirty_count > 1 {
                    format!(
                        "{} windows have unsaved remote file edits.\nCurrent window: {} · {} ({})\n\nSaving will upload all pending edits before exiting; any save error aborts exit and keeps your edits.",
                        prompt.dirty_count, prompt.file_name, prompt.host_label, prompt.remote_path
                    )
                } else if !prompt.file_name.is_empty() {
                    format!(
                        "Remote file {} ({} · {}) has unsaved changes.\n\nChoose Save to upload changes first; if saving fails, closing/exiting is aborted.",
                        prompt.file_name, prompt.host_label, prompt.remote_path
                    )
                } else {
                    "Saving unsaved remote file changes...".into()
                }
            }
        };
        let cancel_label = tr(lang, "common.cancel").to_owned();
        let discard_label = match (lang, prompt.is_single_window, prompt.is_update_install) {
            (Lang::Zh, true, _) => "放弃更改并关闭",
            (Lang::En, true, _) => "Discard & Close",
            (Lang::Zh, false, true) => "放弃更改并安装更新",
            (Lang::En, false, true) => "Discard & Install Update",
            (Lang::Zh, false, false) => "放弃更改并退出",
            (Lang::En, false, false) => "Discard & Exit",
        };
        let save_label = if prompt.saving {
            match lang {
                Lang::Zh => "正在保存...",
                Lang::En => "Saving...",
            }
        } else {
            match (lang, prompt.is_single_window, prompt.is_update_install) {
                (Lang::Zh, true, _) => "保存并关闭",
                (Lang::En, true, _) => "Save & Close",
                (Lang::Zh, false, true) => "保存并安装更新",
                (Lang::En, false, true) => "Save & Install Update",
                (Lang::Zh, false, false) => "保存并退出",
                (Lang::En, false, false) => "Save & Exit",
            }
        };

        div()
            .id("exit-guard-backdrop")
            .track_focus(&self.exit_lock_focus)
            .absolute()
            .inset_0()
            .bg(rgba(0x000000b8))
            .flex()
            .items_center()
            .justify_center()
            .on_mouse_down(MouseButton::Left, |_, _, cx| cx.stop_propagation())
            .on_mouse_down(MouseButton::Right, |_, _, cx| cx.stop_propagation())
            .on_scroll_wheel(|_, _, cx| cx.stop_propagation())
            .on_key_down(|_, _, cx| cx.stop_propagation())
            .child(
                div()
                    .w(px(580.))
                    .p_6()
                    .flex()
                    .flex_col()
                    .gap_4()
                    .bg(theme::panel())
                    .border_1()
                    .border_color(theme::border())
                    .rounded_xl()
                    .child(
                        div()
                            .flex()
                            .items_center()
                            .gap_2p5()
                            .child(
                                div()
                                    .size(px(32.))
                                    .flex_shrink_0()
                                    .flex()
                                    .items_center()
                                    .justify_center()
                                    .rounded_lg()
                                    .bg(theme::amber_soft())
                                    .text_color(theme::amber())
                                    .child(icon(AppIcon::TriangleAlert, 16.)),
                            )
                            .child(
                                div()
                                    .text_lg()
                                    .font_weight(FontWeight::SEMIBOLD)
                                    .child(title),
                            ),
                    )
                    .child(div().text_sm().child(description))
                    .child(
                        div()
                            .flex()
                            .flex_wrap()
                            .gap_2p5()
                            .justify_end()
                            .pt_2()
                            .child(
                                icon_button("exit-guard-cancel", AppIcon::Close, cancel_label)
                                    .when(prompt.saving, |b| b.opacity(0.5))
                                    .when(!prompt.saving, |b| {
                                        b.on_click(cx.listener(|_, _, _, cx| {
                                            if let Some(ctrl) =
                                                cx.try_global::<crate::AppShellController>().cloned()
                                            {
                                                cx.defer(move |cx| {
                                                    ctrl.resolve_exit_choice(
                                                        crate::exit_guard::ExitChoice::Cancel,
                                                        cx,
                                                    );
                                                });
                                            }
                                        }))
                                    }),
                            )
                            .child(
                                compact_danger_button(
                                    "exit-guard-discard",
                                    AppIcon::Trash2,
                                    discard_label.to_owned(),
                                )
                                .when(prompt.saving, |b| b.opacity(0.5))
                                .when(!prompt.saving, |b| {
                                    b.on_click(cx.listener(|_, _, _, cx| {
                                        if let Some(ctrl) =
                                            cx.try_global::<crate::AppShellController>().cloned()
                                        {
                                            cx.defer(move |cx| {
                                                ctrl.resolve_exit_choice(
                                                    crate::exit_guard::ExitChoice::DiscardAndProceed,
                                                    cx,
                                                );
                                            });
                                        }
                                    }))
                                }),
                            )
                            .child(
                                primary_icon_button(
                                    "exit-guard-save",
                                    AppIcon::Save,
                                    save_label.to_owned(),
                                )
                                .when(prompt.saving, |b| b.opacity(0.5))
                                .when(!prompt.saving, |b| {
                                    b.on_click(cx.listener(|_, _, _, cx| {
                                        if let Some(ctrl) =
                                            cx.try_global::<crate::AppShellController>().cloned()
                                        {
                                            cx.defer(move |cx| {
                                                ctrl.resolve_exit_choice(
                                                    crate::exit_guard::ExitChoice::SaveAndProceed,
                                                    cx,
                                                );
                                            });
                                        }
                                    }))
                                }),
                            ),
                    ),
            )
    }
}

fn active_after_close(active: Option<usize>, closed: usize, remaining: usize) -> Option<usize> {
    if remaining == 0 {
        return None;
    }
    active.map(|active| {
        if active > closed {
            active - 1
        } else if active == closed {
            closed.min(remaining - 1)
        } else {
            active
        }
    })
}

#[cfg(test)]
mod tests {
    use super::{
        CommandRequestSource, CommandTarget, CommandTriggerDecision, Confirmation,
        GroupInputResolution, MergeOutcome, NOTICE_AUTO_DISMISS_AFTER, Page, PersistOutcome,
        SessionTargetDescriptor, TerminalSubviewState, active_after_close,
        build_broadcast_command_confirmation, build_mcp_approval_confirmation_for_ticket,
        build_single_command_confirmation, command_audit_detail, dispatch_confirmed_command,
        format_mcp_approval_confirmation_dialog, format_send_command_confirmation_dialog,
        import_confirmation_description, import_confirmation_description_for_lang,
        is_monitor_visible, is_terminal_visible, make_session_log_filename,
        merge_and_save_workspace, merge_and_save_workspace_with_credential_for_lang,
        next_monitor_toggle_target, persist_workspace, persist_workspace_with_credential_for_lang,
        plan_bottom_input_command, plan_quick_bar_command, plan_terminal_subview_transition,
        resolve_group_input, should_auto_dismiss_notice, validate_new_group_only,
        validate_settings_preferences,
    };
    use core_model::{AuditEvent, Host, Preferences, WorkspaceData, i18n::Lang};
    use std::{
        collections::HashMap,
        path::PathBuf,
        prelude::v1::test,
        time::{Duration, Instant},
    };
    use workspace_store::{CredentialAction, Store, WorkspaceImport};

    struct TempDb(PathBuf);

    impl Drop for TempDb {
        fn drop(&mut self) {
            let _ = std::fs::remove_file(&self.0);
        }
    }

    #[test]
    fn closing_a_background_tab_preserves_the_active_session() {
        assert_eq!(active_after_close(Some(2), 0, 2), Some(1));
        assert_eq!(active_after_close(Some(0), 2, 2), Some(0));
        assert_eq!(active_after_close(Some(1), 1, 2), Some(1));
        assert_eq!(active_after_close(Some(2), 2, 2), Some(1));
        assert_eq!(active_after_close(Some(0), 0, 0), None);
    }

    #[test]
    fn command_audit_detail_and_logging_omit_command_and_credentials() {
        let store = Store::memory().unwrap();
        let command = "curl -fsSL https://internal.example --user SECRET_TOKEN";
        let snippet_confirm = Confirmation::SendCommand {
            targets: vec![CommandTarget {
                session_id: "s1".into(),
                label: "Prod · deploy@10.0.0.5:22".into(),
            }],
            is_broadcast: false,
            command: command.into(),
            snippet_id: Some("snip-42".into()),
            source: CommandRequestSource::LibrarySnippet,
        };
        if let Confirmation::SendCommand {
            targets,
            snippet_id,
            ..
        } = &snippet_confirm
        {
            let detail = command_audit_detail(&targets[0].label, snippet_id.as_deref());
            let event = AuditEvent::new(
                Some("h1".into()),
                "command.send",
                nebulaterm_ai::redact_context(&detail),
                "sent to terminal; verify output",
            );
            store.append_audit(&event).unwrap();
        }

        let reviewed_confirm = Confirmation::SendCommand {
            targets: vec![CommandTarget {
                session_id: "s2".into(),
                label: "LOCAL COMPUTER".into(),
            }],
            is_broadcast: false,
            command: command.into(),
            snippet_id: None,
            source: CommandRequestSource::AssistantReviewed,
        };
        if let Confirmation::SendCommand {
            targets,
            snippet_id,
            ..
        } = &reviewed_confirm
        {
            let detail = command_audit_detail(&targets[0].label, snippet_id.as_deref());
            let event = AuditEvent::new(
                None,
                "command.send",
                nebulaterm_ai::redact_context(&detail),
                "sent to terminal; verify output",
            );
            store.append_audit(&event).unwrap();
        }

        let events = store.audit_events(10).unwrap();
        assert_eq!(events.len(), 2);
        for event in &events {
            assert_eq!(event.action, "command.send");
            assert!(!event.detail.contains("SECRET_TOKEN"));
            assert!(!event.detail.contains("--user"));
            assert!(!event.detail.contains("curl"));
            assert!(!event.detail.contains("https://"));
        }
        assert!(events[1].detail.contains("Prod · deploy@10.0.0.5:22"));
        assert!(events[1].detail.contains("snip-42"));
        assert!(events[0].detail.contains("LOCAL COMPUTER"));
        assert!(events[0].detail.contains("source=reviewed_command"));
    }

    #[test]
    fn conflict_pending_preserves_changes_and_merges_cleanly() {
        let db = TempDb(
            std::env::temp_dir().join(format!("qshell-shell-test-{}.db", core_model::new_id())),
        );
        let mut store_a = Store::open(&db.0).unwrap();
        let mut store_b = Store::open(&db.0).unwrap();

        let mut data_a = store_a.load().unwrap();
        let mut base_a = data_a.clone();
        let mut pending_a = None;

        let mut data_b = store_b.load().unwrap();
        let mut base_b = data_b.clone();
        let mut pending_b = None;
        let mut stale_b = false;

        let host_a = Host {
            id: "host-a".into(),
            label: "Host A".into(),
            address: "10.0.0.1".into(),
            ..Host::default()
        };
        data_a.hosts.push(host_a);
        assert!(matches!(
            persist_workspace(&mut store_a, &data_a, &mut base_a, &mut pending_a, false),
            PersistOutcome::Saved
        ));
        assert!(pending_a.is_none());
        assert_eq!(base_a.hosts.len(), 1);

        let host_b = Host {
            id: "host-b".into(),
            label: "Host B".into(),
            address: "10.0.0.2".into(),
            ..Host::default()
        };
        let previous_b = data_b.clone();
        data_b.hosts.push(host_b);
        let outcome = persist_workspace(&mut store_b, &data_b, &mut base_b, &mut pending_b, false);
        assert!(matches!(outcome, PersistOutcome::Conflict(_)));
        data_b = previous_b;
        assert!(data_b.hosts.is_empty());
        assert_eq!(pending_b.as_ref().unwrap().hosts.len(), 1);

        let merge_result = merge_and_save_workspace(
            &mut store_b,
            Some(&db.0),
            &mut data_b,
            &mut base_b,
            &mut pending_b,
            &mut stale_b,
        );
        assert!(matches!(merge_result, MergeOutcome::Merged));
        assert!(pending_b.is_none());
        assert!(!stale_b);
        assert_eq!(data_b.hosts.len(), 2);
        assert_eq!(base_b, data_b);

        let reloaded = store_a.load().unwrap();
        assert_eq!(reloaded.hosts.len(), 2);
    }

    #[test]
    fn failed_merge_keeps_conflict_pending_and_prevents_blind_overwrite() {
        let db = TempDb(
            std::env::temp_dir().join(format!("qshell-shell-conflict-{}.db", core_model::new_id())),
        );
        let mut store_a = Store::open(&db.0).unwrap();
        let mut store_b = Store::open(&db.0).unwrap();

        let shared = Host {
            id: "shared".into(),
            label: "Shared".into(),
            address: "10.0.0.10".into(),
            ..Host::default()
        };
        let init = WorkspaceData {
            hosts: vec![shared],
            ..WorkspaceData::default()
        };
        store_a.save(&init).unwrap();

        let mut data_a = store_a.load().unwrap();
        let mut data_b = store_b.load().unwrap();
        let mut base_b = data_b.clone();
        let mut pending_b = None;
        let mut stale_b = false;

        data_a.hosts[0].address = "10.0.0.20".into();
        store_a.save(&data_a).unwrap();

        let previous_b = data_b.clone();
        data_b.hosts[0].address = "10.0.0.30".into();
        assert!(matches!(
            persist_workspace(&mut store_b, &data_b, &mut base_b, &mut pending_b, false),
            PersistOutcome::Conflict(_)
        ));
        data_b = previous_b;

        let merge_result = merge_and_save_workspace(
            &mut store_b,
            Some(&db.0),
            &mut data_b,
            &mut base_b,
            &mut pending_b,
            &mut stale_b,
        );
        assert!(matches!(merge_result, MergeOutcome::MergeConflict(_)));
        assert_eq!(pending_b.as_ref().unwrap().hosts[0].address, "10.0.0.30");
        assert!(matches!(
            persist_workspace(&mut store_b, &data_b, &mut base_b, &mut pending_b, stale_b),
            PersistOutcome::Conflict(_)
        ));
        assert_eq!(store_a.load().unwrap().hosts[0].address, "10.0.0.20");
    }

    #[test]
    fn terminal_visibility_only_marks_active_and_split_on_terminal_page() {
        assert!(is_terminal_visible(
            Page::Terminal,
            false,
            Some(0),
            Some(2),
            0
        ));
        assert!(!is_terminal_visible(
            Page::Terminal,
            false,
            Some(0),
            Some(2),
            1
        ));
        assert!(is_terminal_visible(
            Page::Terminal,
            false,
            Some(0),
            Some(2),
            2
        ));
        assert!(!is_terminal_visible(
            Page::Terminal,
            true,
            Some(0),
            Some(2),
            0
        ));
        assert!(!is_terminal_visible(
            Page::Terminal,
            true,
            Some(0),
            Some(2),
            2
        ));
        assert!(!is_terminal_visible(
            Page::Hosts,
            false,
            Some(0),
            Some(2),
            0
        ));
    }

    #[test]
    fn monitor_visibility_requires_connected_terminal_without_files_overlay() {
        assert!(is_monitor_visible(false, Page::Terminal, false, true));
        assert!(!is_monitor_visible(false, Page::Terminal, true, true));
        assert!(!is_monitor_visible(false, Page::Terminal, false, false));
        assert!(!is_monitor_visible(false, Page::Hosts, false, true));
        assert!(!is_monitor_visible(true, Page::Terminal, false, true));
    }

    #[test]
    fn import_description_notes_unspecified_ssh_users() {
        let with_omitted = WorkspaceImport::parse(
            "Host edge1\n  HostName 10.0.1.1\nHost edge2\n  HostName 10.0.1.2\n  User ubuntu\n",
        )
        .unwrap();
        let text = import_confirmation_description("ssh_config", &with_omitted);
        assert!(text.contains("1 imported host omitted SSH User"));
        assert!(text.contains("local OpenSSH default user"));

        let all_specified =
            WorkspaceImport::parse("Host edge2\n  HostName 10.0.1.2\n  User ubuntu\n").unwrap();
        let text_none = import_confirmation_description("ssh_config", &all_specified);
        assert!(!text_none.contains("omitted SSH User"));

        let zh = import_confirmation_description_for_lang("ssh_config", &with_omitted, Lang::Zh);
        assert!(zh.contains("导入来源"));
        assert!(zh.contains("默认用户"));
    }

    #[test]
    fn settings_validation_accepts_valid_inputs_and_rejects_bad_urls() {
        let prev = Preferences::default();
        let ok = validate_settings_preferences(
            &prev,
            "15",
            "20000",
            "",
            "https://github.com/shxtmaker/NebulaTerm",
        )
        .unwrap();
        assert_eq!(ok.terminal_font_size, 15.0);
        assert_eq!(ok.terminal_scrollback, 20000);
        assert_eq!(
            ok.update_repo_url,
            "https://github.com/shxtmaker/NebulaTerm"
        );
        let ok_gitea = validate_settings_preferences(
            &prev,
            "14",
            "10000",
            "",
            "https://gitea.company.local:3300/lqy/Qshell",
        )
        .unwrap();
        assert_eq!(
            ok_gitea.update_repo_url,
            "https://gitea.company.local:3300/lqy/Qshell"
        );
        assert!(
            validate_settings_preferences(
                &prev,
                "14",
                "10000",
                "",
                "http://192.168.3.100:3300/lqy/Qshell",
            )
            .is_err()
        );
        assert!(validate_settings_preferences(&prev, "14", "10000", "", "ftp://bad/url").is_err());
    }

    #[test]
    fn session_log_filename_sanitizes_characters() {
        let name = make_session_log_filename("Prod / Web:22");
        assert!(name.starts_with("Prod___Web_22-"));
        assert!(name.ends_with(".log"));
    }

    #[test]
    fn settings_validation_preserves_mcp_and_llm_preferences_and_clears_log_dir() {
        let mut prev = Preferences {
            session_log_dir: Some(PathBuf::from("C:/logs/nebulaterm")),
            ..Preferences::default()
        };
        prev.llm.base_url = "https://api.openai.com/v1".into();
        prev.llm.model = "gpt-4o-mini".into();
        prev.mcp_server.enabled = true;
        prev.mcp_server.port = 39000;

        let updated = validate_settings_preferences(
            &prev,
            "16",
            "15000",
            "   ",
            core_model::DEFAULT_UPDATE_REPO_URL,
        )
        .unwrap();
        assert_eq!(updated.terminal_font_size, 16.0);
        assert_eq!(updated.terminal_scrollback, 15000);
        assert_eq!(updated.session_log_dir, None);
        assert_eq!(updated.llm, prev.llm);
        assert_eq!(updated.mcp_server, prev.mcp_server);
    }

    #[test]
    fn notice_auto_dismisses_at_30_seconds_unless_conflict_is_pending() {
        assert_eq!(NOTICE_AUTO_DISMISS_AFTER, Duration::from_secs(30));
        let start = Instant::now();
        let deadline = start + NOTICE_AUTO_DISMISS_AFTER;

        assert!(!should_auto_dismiss_notice(
            true,
            Some(deadline),
            false,
            start + Duration::from_secs(29)
        ));
        assert!(should_auto_dismiss_notice(
            true,
            Some(deadline),
            false,
            deadline
        ));
        assert!(should_auto_dismiss_notice(
            true,
            Some(deadline),
            false,
            deadline + Duration::from_secs(1)
        ));
        assert!(!should_auto_dismiss_notice(
            true,
            Some(deadline),
            true,
            deadline + Duration::from_secs(10)
        ));
        assert!(!should_auto_dismiss_notice(
            false,
            Some(deadline),
            false,
            deadline + Duration::from_secs(10)
        ));
    }

    #[test]
    fn group_input_validation_handles_existing_localized_and_new_groups() {
        let existing = vec!["Personal".to_owned(), "Production".to_owned()];

        assert!(resolve_group_input("   ", &existing, Lang::Zh).is_err());
        assert!(resolve_group_input("bad\nname", &existing, Lang::Zh).is_err());

        // 中文下输入“默认分组”应匹配内置 Personal，避免产生视觉重复项。
        assert_eq!(
            resolve_group_input("默认分组", &existing, Lang::Zh),
            Ok(GroupInputResolution::Existing("Personal".into()))
        );
        assert_eq!(
            resolve_group_input("Production", &existing, Lang::En),
            Ok(GroupInputResolution::Existing("Production".into()))
        );
        assert_eq!(
            resolve_group_input("  数据库集群  ", &existing, Lang::Zh),
            Ok(GroupInputResolution::Create("数据库集群".into()))
        );

        assert!(validate_new_group_only("默认分组", &existing, Lang::Zh).is_err());
        assert_eq!(
            validate_new_group_only("测试环境", &existing, Lang::Zh),
            Ok("测试环境".into())
        );
    }

    #[derive(Default)]
    struct TestKeyProvider {
        key: std::sync::Mutex<Option<workspace_store::MasterKey>>,
    }

    impl workspace_store::MasterKeyProvider for TestKeyProvider {
        fn load_key(&self) -> anyhow::Result<workspace_store::KeyLookup> {
            match self.key.lock().unwrap().as_ref() {
                Some(k) => Ok(workspace_store::KeyLookup::Found(k.clone())),
                None => Ok(workspace_store::KeyLookup::NotFound),
            }
        }

        fn store_key(&self, key: &workspace_store::MasterKey) -> anyhow::Result<()> {
            *self.key.lock().unwrap() = Some(key.clone());
            Ok(())
        }
    }

    #[test]
    fn r08_credential_conflict_preserves_disk_and_merges_atomically() {
        let db = TempDb(
            std::env::temp_dir().join(format!("qshell-r08-test-{}.db", core_model::new_id())),
        );
        let provider: std::sync::Arc<dyn workspace_store::MasterKeyProvider> =
            std::sync::Arc::new(TestKeyProvider::default());
        let mut store_a = Store::open(&db.0)
            .unwrap()
            .with_key_provider(std::sync::Arc::clone(&provider));
        let mut store_b = Store::open(&db.0)
            .unwrap()
            .with_key_provider(std::sync::Arc::clone(&provider));

        let mut data_a = store_a.load().unwrap();
        let mut base_a = data_a.clone();
        let mut pending_a = None;
        let mut pending_cred_a = None;

        let mut data_b = store_b.load().unwrap();
        let mut base_b = data_b.clone();
        let mut pending_b = None;
        let mut pending_cred_b = None;
        let mut stale_b = false;

        let mut host_a = Host {
            id: "host-a".into(),
            label: "Host A".into(),
            address: "10.0.0.1".into(),
            has_saved_password: true,
            ..Host::default()
        };
        data_a.hosts.push(host_a.clone());
        assert!(matches!(
            persist_workspace_with_credential_for_lang(
                &mut store_a,
                &data_a,
                CredentialAction::Save {
                    host_id: "host-a",
                    password: "pw-a"
                },
                &mut base_a,
                &mut pending_a,
                &mut pending_cred_a,
                false,
                Lang::En,
            ),
            PersistOutcome::Saved
        ));
        assert_eq!(
            store_a.load_host_password("host-a").unwrap(),
            Some("pw-a".into())
        );

        // store_b 在旧 revision 上新增 host-b + 密码：必须冲突且不得写入 host_credentials。
        let previous_b = data_b.clone();
        host_a.id = "host-b".into();
        host_a.label = "Host B".into();
        host_a.address = "10.0.0.2".into();
        data_b.hosts.push(host_a);
        let outcome = persist_workspace_with_credential_for_lang(
            &mut store_b,
            &data_b,
            CredentialAction::Save {
                host_id: "host-b",
                password: "pw-b",
            },
            &mut base_b,
            &mut pending_b,
            &mut pending_cred_b,
            false,
            Lang::En,
        );
        assert!(matches!(outcome, PersistOutcome::Conflict(_)));
        data_b = previous_b;
        assert!(!store_a.has_host_password("host-b").unwrap());
        assert!(pending_cred_b.is_some());

        // 通过三方合并解决冲突后，host-b 配置与密码应原子落盘。
        let merge_result = merge_and_save_workspace_with_credential_for_lang(
            &mut store_b,
            Some(&db.0),
            &mut data_b,
            &mut base_b,
            &mut pending_b,
            &mut pending_cred_b,
            &mut stale_b,
            Lang::En,
        );
        assert!(matches!(merge_result, MergeOutcome::Merged));
        assert!(pending_b.is_none());
        assert!(pending_cred_b.is_none());
        assert_eq!(store_a.load().unwrap().hosts.len(), 2);
        assert_eq!(
            store_a.load_host_password("host-b").unwrap(),
            Some("pw-b".into())
        );
    }

    #[cfg(windows)]
    #[test]
    #[ignore = "requires interactive Windows GPUI session; run with --ignored"]
    fn real_workspace_settings_and_host_editor_layout_widths() {
        use super::{Workspace, layout_probe};
        use gpui::{AppContext as _, Bounds, WindowBounds, WindowOptions, point, px, size};

        layout_probe::reset();
        let temp_dir =
            std::env::temp_dir().join(format!("nebulaterm-layout-test-{}", core_model::new_id()));
        std::fs::create_dir_all(&temp_dir).unwrap();
        let db_path = temp_dir.join("workspace.db");

        gpui::Application::new().run({
            let temp_dir = temp_dir.clone();
            let db_path = db_path.clone();
            move |cx| {
                gpui_component::init(cx);
                let _ = cx.open_window(
                    WindowOptions {
                        window_bounds: Some(WindowBounds::Windowed(Bounds::new(
                            point(px(0.), px(0.)),
                            size(px(1400.), px(820.)),
                        ))),
                        show: true,
                        focus: false,
                        ..Default::default()
                    },
                    move |window, cx| {
                        let store = Store::open(&db_path).unwrap();
                        let mut data = store.load().unwrap();
                        let test_host = Host {
                            id: "layout-test-host".into(),
                            label: "ubuntu-test".into(),
                            address: "192.168.3.10".into(),
                            port: 22,
                            username: "lqy".into(),
                            has_saved_password: true,
                            ..Host::default()
                        };
                        data.hosts.push(test_host.clone());
                        let ws = cx.new(|cx| {
                            let mut w = Workspace::new(store, data, temp_dir.clone(), window, cx);
                            w.page = Page::Settings;
                            w
                        });

                        // 等待 Settings 页面完成首帧绘制后切换至 Hosts + HostEditor，再退出应用。
                        let ws_switch = ws.clone();
                        let window_handle = window.window_handle();
                        cx.spawn(async move |cx| {
                            for _ in 0..40 {
                                smol::Timer::after(Duration::from_millis(50)).await;
                                if layout_probe::snapshot().settings_card_widths.len() >= 7 {
                                    break;
                                }
                            }
                            let _ = window_handle.update(cx, |_, window, cx| {
                                ws_switch.update(cx, |w, cx| {
                                    w.page = Page::Hosts;
                                    w.open_host_editor(test_host.clone(), window, cx);
                                });
                            });
                            for _ in 0..40 {
                                smol::Timer::after(Duration::from_millis(50)).await;
                                if layout_probe::snapshot()
                                    .host_editor_password_input_width
                                    .is_some()
                                {
                                    break;
                                }
                            }
                            let _ = cx.update(|cx| cx.quit());
                        })
                        .detach();

                        cx.new(|cx| gpui_component::Root::new(ws, window, cx))
                    },
                );
            }
        });

        let snap = layout_probe::snapshot();
        let _ = std::fs::remove_dir_all(&temp_dir);

        // 1. 设置页面所有卡片宽度必须统一，且与 MCP & AI 摘要卡片一致、铺满页面。
        assert!(
            snap.settings_card_widths.len() >= 7,
            "Expected at least 7 settings cards, got {:?}",
            snap.settings_card_widths
        );
        let mcp_ai_card_width = snap.settings_card_widths[3];
        assert!(
            mcp_ai_card_width >= 1000.0,
            "Settings cards should fill the page at 1400px width, got {mcp_ai_card_width}px ({:?})",
            snap.settings_card_widths
        );
        for (idx, &width) in snap.settings_card_widths.iter().enumerate() {
            assert!(
                (width - mcp_ai_card_width).abs() <= 1.0,
                "Settings card {idx} width ({width}px) differs from MCP & AI card ({mcp_ai_card_width}px): {:?}",
                snap.settings_card_widths
            );
        }

        // 2. 设置页面内输入框不得坍缩。
        let log_w = snap
            .settings_log_input_width
            .expect("missing setting_log_dir width");
        let upd_w = snap
            .settings_update_input_width
            .expect("missing setting_update_url width");
        assert!(log_w >= 800.0, "setting_log_dir collapsed to {log_w}px");
        assert!(upd_w >= 800.0, "setting_update_url collapsed to {upd_w}px");

        // 3. 主机编辑页面密码输入框必须与同表单其他字段等宽铺满。
        let pw_w = snap
            .host_editor_password_input_width
            .expect("missing host editor password width");
        assert!(
            snap.host_editor_field_widths.len() >= 6,
            "Expected host editor fields, got {:?}",
            snap.host_editor_field_widths
        );
        let form_field_width = snap.host_editor_field_widths[1];
        assert!(
            form_field_width >= 350.0,
            "Unexpected host editor form field width: {form_field_width}px"
        );
        assert!(
            (pw_w - form_field_width).abs() <= 1.0,
            "Host editor password input width ({pw_w}px) does not match sibling form fields ({form_field_width}px)"
        );
    }

    fn t03_sample_host(id: &str, label: &str, addr: &str) -> Host {
        Host {
            id: id.into(),
            label: label.into(),
            address: addr.into(),
            port: 22,
            username: "ops".into(),
            ..Host::default()
        }
    }

    #[test]
    fn t03_quick_bar_multiline_requires_confirmation_in_unicast_and_broadcast() {
        let host_a = t03_sample_host("h-a", "Alpha", "a.example");
        let host_b = t03_sample_host("h-b", "Beta", "b.example");
        let sessions = vec![
            SessionTargetDescriptor {
                id: "tab-a",
                label: "Alpha",
                host: Some(&host_a),
            },
            SessionTargetDescriptor {
                id: "tab-b",
                label: "Beta",
                host: Some(&host_b),
            },
        ];
        let script = "one\n\ntwo".to_owned();

        // 1. 单播快捷栏：必须弹出单目标确认窗，确认前零发送
        let unicast = plan_quick_bar_command(
            &sessions,
            Some(0),
            false,
            script.clone(),
            Some("snip-1".into()),
            Lang::En,
        )
        .expect("quick bar unicast should succeed");
        match unicast {
            CommandTriggerDecision::RequireConfirmation(Confirmation::SendCommand {
                targets,
                is_broadcast,
                command,
                source,
                ..
            }) => {
                assert!(!is_broadcast);
                assert_eq!(source, CommandRequestSource::QuickBar);
                assert_eq!(targets.len(), 1);
                assert_eq!(targets[0].session_id, "tab-a");
                assert_eq!(command, script);
                let (_, desc, mono, _) = format_send_command_confirmation_dialog(
                    &targets,
                    is_broadcast,
                    &command,
                    Lang::En,
                );
                assert!(desc.contains("Alpha"));
                assert_eq!(mono.as_deref(), Some("one\n\ntwo"));
            }
            _ => panic!("expected RequireConfirmation for quick bar unicast"),
        }

        // 2. 广播快捷栏：必须弹出多目标广播确认窗，确认前零发送
        let broadcast = plan_quick_bar_command(
            &sessions,
            Some(0),
            true,
            script.clone(),
            Some("snip-1".into()),
            Lang::Zh,
        )
        .expect("quick bar broadcast should succeed");
        match broadcast {
            CommandTriggerDecision::RequireConfirmation(Confirmation::SendCommand {
                targets,
                is_broadcast,
                command,
                source,
                ..
            }) => {
                assert!(is_broadcast);
                assert_eq!(source, CommandRequestSource::QuickBar);
                assert_eq!(targets.len(), 2);
                assert_eq!(targets[0].session_id, "tab-a");
                assert_eq!(targets[1].session_id, "tab-b");
                let (_, desc, mono, _) = format_send_command_confirmation_dialog(
                    &targets,
                    is_broadcast,
                    &command,
                    Lang::Zh,
                );
                assert!(desc.contains("Alpha") && desc.contains("Beta"));
                assert!(desc.contains("2"));
                assert_eq!(mono.as_deref(), Some("one\n\ntwo"));
            }
            _ => panic!("expected RequireConfirmation for quick bar broadcast"),
        }
    }

    #[test]
    fn t03_bottom_broadcast_requires_confirmation_and_unicast_direct_sends() {
        let host_a = t03_sample_host("h-a", "Alpha", "a.example");
        let host_b = t03_sample_host("h-b", "Beta", "b.example");
        let sessions = vec![
            SessionTargetDescriptor {
                id: "tab-a",
                label: "Alpha",
                host: Some(&host_a),
            },
            SessionTargetDescriptor {
                id: "tab-b",
                label: "Beta",
                host: Some(&host_b),
            },
        ];
        let script = "one\n\ntwo".to_owned();

        // 底栏单播：保持直发并只构造一次载荷
        let unicast =
            plan_bottom_input_command(&sessions, Some(1), false, script.clone(), Lang::En)
                .expect("bottom unicast should succeed");
        match unicast {
            CommandTriggerDecision::DirectUnicast {
                session_id,
                payload,
            } => {
                assert_eq!(session_id, "tab-b");
                assert_eq!(payload, "one\r\rtwo\r");
            }
            _ => panic!("expected DirectUnicast for bottom unicast"),
        }

        // 底栏广播：必须弹出确认窗（取消零发送且不清空输入），确认后两会话均收到 one\r\rtwo\r 且清空底栏
        let broadcast =
            plan_bottom_input_command(&sessions, Some(0), true, script.clone(), Lang::En)
                .expect("bottom broadcast should succeed");
        let Confirmation::SendCommand {
            targets,
            is_broadcast,
            command,
            snippet_id,
            source,
        } = (match broadcast {
            CommandTriggerDecision::RequireConfirmation(c) => c,
            _ => panic!("expected RequireConfirmation for bottom broadcast"),
        })
        else {
            unreachable!()
        };
        assert!(is_broadcast);
        assert_eq!(source, CommandRequestSource::BottomBroadcast);

        let mut writes: HashMap<String, Vec<u8>> = HashMap::new();
        let outcome = dispatch_confirmed_command(
            &targets,
            is_broadcast,
            &command,
            snippet_id.as_deref(),
            source,
            Lang::En,
            |sid, payload| {
                writes
                    .entry(sid.to_owned())
                    .or_default()
                    .extend_from_slice(payload);
                Some(Ok(None))
            },
        );
        assert_eq!(outcome.sent, 2);
        assert_eq!(outcome.skipped_closed, 0);
        assert_eq!(outcome.failed, 0);
        assert!(outcome.clear_bottom_input);
        assert_eq!(
            writes.get("tab-a").map(Vec::as_slice),
            Some(&b"one\r\rtwo\r"[..])
        );
        assert_eq!(
            writes.get("tab-b").map(Vec::as_slice),
            Some(&b"one\r\rtwo\r"[..])
        );
    }

    #[test]
    fn t03_broadcast_freeze_handles_added_closed_replaced_and_all_closed_sessions() {
        let host_a = t03_sample_host("h-a", "Alpha", "a.example");
        let host_b = t03_sample_host("h-b", "Beta", "b.example");
        let initial_sessions = vec![
            SessionTargetDescriptor {
                id: "tab-a",
                label: "Alpha",
                host: Some(&host_a),
            },
            SessionTargetDescriptor {
                id: "tab-b",
                label: "Beta",
                host: Some(&host_b),
            },
        ];

        let Confirmation::SendCommand {
            targets,
            is_broadcast,
            command,
            snippet_id,
            source,
        } = build_broadcast_command_confirmation(
            &initial_sessions,
            "echo ok".into(),
            None,
            CommandRequestSource::BottomBroadcast,
            Lang::En,
        )
        .unwrap()
        else {
            unreachable!()
        };

        // 1. 确认前新增会话 C：仅 A/B 收到，C 零写入
        let live_with_c = ["tab-a", "tab-b", "tab-c"];
        let mut writes: HashMap<String, Vec<u8>> = HashMap::new();
        let outcome = dispatch_confirmed_command(
            &targets,
            is_broadcast,
            &command,
            snippet_id.as_deref(),
            source,
            Lang::En,
            |sid, payload| {
                if live_with_c.contains(&sid) {
                    writes
                        .entry(sid.to_owned())
                        .or_default()
                        .extend_from_slice(payload);
                    Some(Ok(None))
                } else {
                    None
                }
            },
        );
        assert_eq!(outcome.sent, 2);
        assert_eq!(outcome.skipped_closed, 0);
        assert!(!writes.contains_key("tab-c"));

        // 2. 确认前关闭 B 并在同位置新建会话 D（不同 session_id）：仅 A 收到，D 零写入，skipped_closed == 1
        let live_replaced = ["tab-a", "tab-d"];
        let mut writes: HashMap<String, Vec<u8>> = HashMap::new();
        let outcome = dispatch_confirmed_command(
            &targets,
            is_broadcast,
            &command,
            snippet_id.as_deref(),
            source,
            Lang::En,
            |sid, payload| {
                if live_replaced.contains(&sid) {
                    writes
                        .entry(sid.to_owned())
                        .or_default()
                        .extend_from_slice(payload);
                    Some(Ok(None))
                } else {
                    None
                }
            },
        );
        assert_eq!(outcome.sent, 1);
        assert_eq!(outcome.skipped_closed, 1);
        assert_eq!(
            writes.get("tab-a").map(Vec::as_slice),
            Some(&b"echo ok\r"[..])
        );
        assert!(!writes.contains_key("tab-d"));
        assert!(outcome.notice.contains("1 closed"));
        assert!(outcome.clear_bottom_input);

        // 3. 确认前关闭全部目标：零写入、报错、保留底栏草稿
        let writes: HashMap<String, Vec<u8>> = HashMap::new();
        let outcome = dispatch_confirmed_command(
            &targets,
            is_broadcast,
            &command,
            snippet_id.as_deref(),
            source,
            Lang::En,
            |sid, payload| {
                let _ = (sid, payload);
                None
            },
        );
        assert_eq!(outcome.sent, 0);
        assert_eq!(outcome.skipped_closed, 2);
        assert!(writes.is_empty());
        assert!(outcome.notice_error);
        assert!(!outcome.clear_bottom_input);
    }

    #[test]
    fn t03_library_and_assistant_freeze_single_active_session_even_during_broadcast() {
        let host_a = t03_sample_host("h-a", "Alpha", "a.example");
        let host_b = t03_sample_host("h-b", "Beta", "b.example");
        let sessions = vec![
            SessionTargetDescriptor {
                id: "tab-a",
                label: "Alpha",
                host: Some(&host_a),
            },
            SessionTargetDescriptor {
                id: "tab-b",
                label: "Beta",
                host: Some(&host_b),
            },
        ];

        for source in [
            CommandRequestSource::LibrarySnippet,
            CommandRequestSource::AssistantReviewed,
        ] {
            let confirm = build_single_command_confirmation(
                &sessions,
                Some(1),
                "uname -a".into(),
                None,
                source,
                Lang::En,
            )
            .unwrap();
            let Confirmation::SendCommand {
                targets,
                is_broadcast,
                source: actual_source,
                ..
            } = confirm
            else {
                unreachable!()
            };
            assert!(!is_broadcast);
            assert_eq!(actual_source, source);
            assert_eq!(targets.len(), 1);
            assert_eq!(targets[0].session_id, "tab-b");
        }
    }

    #[cfg(windows)]
    #[test]
    #[ignore = "requires interactive Windows GPUI session; run with --ignored"]
    fn real_workspace_ai_and_terminal_input_key_dispatch() {
        use super::{SessionTab, Workspace};
        use crate::terminal::TerminalView;
        use gpui::{
            AppContext as _, Bounds, ClipboardItem, Focusable as _, Keystroke, WindowBounds,
            WindowOptions, point, px, size,
        };
        use std::sync::{Arc, Mutex};

        let temp_dir = std::env::temp_dir().join(format!(
            "nebulaterm-key-dispatch-test-{}",
            core_model::new_id()
        ));
        std::fs::create_dir_all(&temp_dir).unwrap();
        let db_path = temp_dir.join("workspace.db");
        let captured = Arc::new(Mutex::new(Vec::<u8>::new()));
        let failure = Arc::new(Mutex::new(None::<String>));

        gpui::Application::new().run({
            let temp_dir = temp_dir.clone();
            let db_path = db_path.clone();
            let captured = captured.clone();
            let failure = failure.clone();
            move |cx| {
                gpui_component::init(cx);
                let _ = cx.open_window(
                    WindowOptions {
                        window_bounds: Some(WindowBounds::Windowed(Bounds::new(
                            point(px(0.), px(0.)),
                            size(px(1400.), px(820.)),
                        ))),
                        show: true,
                        focus: true,
                        ..Default::default()
                    },
                    move |window, cx| {
                        let store = Store::open(&db_path).unwrap();
                        let data = store.load().unwrap();
                        let ws = cx.new(|cx| {
                            let mut w = Workspace::new(store, data, temp_dir.clone(), window, cx);
                            let term = cx.new(|cx| TerminalView::new_test_capture(captured.clone(), cx));
                            w.sessions.push(SessionTab {
                                id: "capture-tab-1".into(),
                                label: "Capture Terminal".into(),
                                host: None,
                                terminal: term,
                                connection_generation: 1,
                            });
                            w.active_session = Some(0);
                            w.page = Page::Terminal;
                            w.ai_visible = true;
                            w
                        });

                        let ws_drive = ws.clone();
                        let window_handle = window.window_handle();
                        cx.spawn(async move |cx| {
                            // 等待首帧完成绘制以构建完整 GPUI dispatch tree
                            smol::Timer::after(Duration::from_millis(120)).await;

                            let prev_clipboard = cx
                                .update(|cx| cx.read_from_clipboard())
                                .ok()
                                .flatten();

                            let run_err: Result<(), String> = (async {
                                // 1. 聚焦底栏输入：Shift+Enter 插入换行，Enter（单播）发送载荷并清空输入
                                window_handle
                                    .update(cx, |_, window, cx| {
                                        ws_drive.update(cx, |w, cx| {
                                            w.terminal_cmd_input.update(cx, |state, cx| {
                                                state.set_value("", window, cx);
                                                state.replace("alpha", window, cx);
                                                state.focus_handle(cx).focus(window);
                                            });
                                        });
                                        window.refresh();
                                    })
                                    .map_err(|e| format!("focus terminal input failed: {e}"))?;
                                smol::Timer::after(Duration::from_millis(60)).await;

                                window_handle
                                    .update(cx, |_, window, cx| {
                                        let _ = window.dispatch_keystroke(
                                            Keystroke::parse("shift-enter").unwrap(),
                                            cx,
                                        );
                                        let val = ws_drive
                                            .read(cx)
                                            .terminal_cmd_input
                                            .read(cx)
                                            .value()
                                            .to_string();
                                        if val != "alpha\n" {
                                            return Err(format!(
                                                "bottom input Shift+Enter expected 'alpha\\n', got {val:?}"
                                            ));
                                        }
                                        if !captured.lock().unwrap().is_empty() {
                                            return Err(
                                                "bottom input Shift+Enter must not write to terminal".into()
                                            );
                                        }
                                        ws_drive.update(cx, |w, cx| {
                                            w.terminal_cmd_input.update(cx, |state, cx| {
                                                state.set_value("alpha\nbeta", window, cx);
                                            });
                                        });
                                        let _ = window.dispatch_keystroke(
                                            Keystroke::parse("enter").unwrap(),
                                            cx,
                                        );
                                        let after = ws_drive
                                            .read(cx)
                                            .terminal_cmd_input
                                            .read(cx)
                                            .value()
                                            .to_string();
                                        if !after.is_empty() {
                                            return Err(format!(
                                                "bottom unicast Enter should clear input, got {after:?}"
                                            ));
                                        }
                                        let bytes = captured.lock().unwrap().clone();
                                        if bytes != b"alpha\rbeta\r" {
                                            return Err(format!(
                                                "bottom unicast Enter wrote {bytes:?}, expected b\"alpha\\rbeta\\r\""
                                            ));
                                        }
                                        captured.lock().unwrap().clear();
                                        Ok(())
                                    })
                                    .map_err(|e| format!("bottom input step failed: {e}"))??;

                                // 2. 聚焦 AI 审核框：Shift+Enter 插入换行且不弹窗、零写入
                                window_handle
                                    .update(cx, |_, window, cx| {
                                        ws_drive.update(cx, |w, cx| {
                                            w.assistant.command.update(cx, |state, cx| {
                                                state.set_value("", window, cx);
                                                state.replace("step1", window, cx);
                                                state.focus_handle(cx).focus(window);
                                            });
                                        });
                                        window.refresh();
                                    })
                                    .map_err(|e| format!("focus assistant input failed: {e}"))?;
                                smol::Timer::after(Duration::from_millis(60)).await;

                                window_handle
                                    .update(cx, |_, window, cx| {
                                        let _ = window.dispatch_keystroke(
                                            Keystroke::parse("shift-enter").unwrap(),
                                            cx,
                                        );
                                        let w = ws_drive.read(cx);
                                        let val = w.assistant.command.read(cx).value().to_string();
                                        if val != "step1\n" {
                                            return Err(format!(
                                                "AI input Shift+Enter expected 'step1\\n', got {val:?}"
                                            ));
                                        }
                                        if w.confirmation.is_some() {
                                            return Err(
                                                "AI input Shift+Enter must not open confirmation dialog".into()
                                            );
                                        }
                                        if !captured.lock().unwrap().is_empty() {
                                            return Err(
                                                "AI input Shift+Enter must not write to terminal".into()
                                            );
                                        }

                                        // 3. AI 审核框粘贴 \r\n / \r 混合多行文本：换行规范化为 \n
                                        ws_drive.update(cx, |w, cx| {
                                            w.assistant.command.update(cx, |state, cx| {
                                                state.set_value("", window, cx);
                                            });
                                        });
                                        cx.write_to_clipboard(ClipboardItem::new_string(
                                            "cmd1\r\ncmd2\rcmd3".into(),
                                        ));
                                        let _ = window.dispatch_keystroke(
                                            Keystroke::parse("ctrl-v").unwrap(),
                                            cx,
                                        );
                                        let pasted = ws_drive
                                            .read(cx)
                                            .assistant
                                            .command
                                            .read(cx)
                                            .value()
                                            .to_string();
                                        if pasted != "cmd1\ncmd2\ncmd3" {
                                            return Err(format!(
                                                "AI input Ctrl+V expected normalized 'cmd1\\ncmd2\\ncmd3', got {pasted:?}"
                                            ));
                                        }

                                        // 4. AI 审核框按 Enter：打开 Confirmation::SendCommand，确认前零写入
                                        let _ = window.dispatch_keystroke(
                                            Keystroke::parse("enter").unwrap(),
                                            cx,
                                        );
                                        let w = ws_drive.read(cx);
                                        match &w.confirmation {
                                            Some(Confirmation::SendCommand {
                                                targets,
                                                is_broadcast,
                                                command,
                                                source,
                                                ..
                                            }) => {
                                                if *is_broadcast
                                                    || targets.len() != 1
                                                    || targets[0].session_id != "capture-tab-1"
                                                    || command != "cmd1\ncmd2\ncmd3"
                                                    || *source != CommandRequestSource::AssistantReviewed
                                                {
                                                    return Err(format!(
                                                        "Unexpected confirmation payload: broadcast={is_broadcast}, targets={targets:?}, command={command:?}, source={source:?}"
                                                    ));
                                                }
                                            }
                                            _ => {
                                                return Err(
                                                    "AI input Enter must open Confirmation::SendCommand".into()
                                                );
                                            }
                                        }
                                        if !captured.lock().unwrap().is_empty() {
                                            return Err(
                                                "AI input Enter must write 0 bytes before confirm".into()
                                            );
                                        }

                                        // 5. 取消确认窗：保留草稿且零写入
                                        ws_drive.update(cx, |w, cx| w.cancel_confirmation(cx));
                                        let after_cancel = ws_drive
                                            .read(cx)
                                            .assistant
                                            .command
                                            .read(cx)
                                            .value()
                                            .to_string();
                                        if after_cancel != "cmd1\ncmd2\ncmd3" {
                                            return Err(format!(
                                                "Cancel must preserve AI command draft, got {after_cancel:?}"
                                            ));
                                        }
                                        if !captured.lock().unwrap().is_empty() {
                                            return Err(
                                                "Cancel must write 0 bytes to terminal".into()
                                            );
                                        }

                                        // 6. 再次按 Enter 并确认发送：终端收到完整多行载荷且草稿按约定保留
                                        let _ = window.dispatch_keystroke(
                                            Keystroke::parse("enter").unwrap(),
                                            cx,
                                        );
                                        ws_drive.update(cx, |w, cx| w.confirm_action(window, cx));
                                        let bytes = captured.lock().unwrap().clone();
                                        if bytes != b"cmd1\rcmd2\rcmd3\r" {
                                            return Err(format!(
                                                "Confirmed AI command wrote {bytes:?}, expected b\"cmd1\\rcmd2\\rcmd3\\r\""
                                            ));
                                        }
                                        let after_confirm = ws_drive
                                            .read(cx)
                                            .assistant
                                            .command
                                            .read(cx)
                                            .value()
                                            .to_string();
                                        if after_confirm != "cmd1\ncmd2\ncmd3" {
                                            return Err(format!(
                                                "Confirmed AI command should preserve draft like button, got {after_confirm:?}"
                                            ));
                                        }
                                        Ok(())
                                    })
                                    .map_err(|e| format!("AI input step failed: {e}"))??;

                                Ok(())
                            })
                            .await;

                            if let Some(prev) = prev_clipboard {
                                let _ = cx.update(|cx| cx.write_to_clipboard(prev));
                            }
                            if let Err(err) = run_err {
                                *failure.lock().unwrap() = Some(err);
                            }
                            let _ = cx.update(|cx| cx.quit());
                        })
                        .detach();

                        cx.new(|cx| gpui_component::Root::new(ws, window, cx))
                    },
                );
            }
        });

        let _ = std::fs::remove_dir_all(&temp_dir);
        if let Some(err) = failure.lock().unwrap().take() {
            panic!("{err}");
        }
    }

    #[cfg(windows)]
    #[test]
    #[ignore = "requires interactive Windows GPUI session; run with --ignored"]
    fn real_workspace_sudo_password_mode_and_multiline_queue() {
        use super::{SessionTab, Workspace};
        use crate::terminal::TerminalView;
        use gpui::{
            AppContext as _, Bounds, ClipboardItem, Focusable as _, Keystroke, WindowBounds,
            WindowOptions, point, px, size,
        };
        use ssh_transport::TerminalViewport;
        use std::sync::{Arc, Mutex};

        let temp_dir =
            std::env::temp_dir().join(format!("nebulaterm-sudo-pwd-test-{}", core_model::new_id()));
        std::fs::create_dir_all(&temp_dir).unwrap();
        let db_path = temp_dir.join("workspace.db");
        let captured = Arc::new(Mutex::new(Vec::<u8>::new()));
        let failure = Arc::new(Mutex::new(None::<String>));

        gpui::Application::new().run({
            let temp_dir = temp_dir.clone();
            let db_path = db_path.clone();
            let captured = captured.clone();
            let failure = failure.clone();
            move |cx| {
                gpui_component::init(cx);
                let _ = cx.open_window(
                    WindowOptions {
                        window_bounds: Some(WindowBounds::Windowed(Bounds::new(
                            point(px(0.), px(0.)),
                            size(px(1400.), px(820.)),
                        ))),
                        show: true,
                        focus: true,
                        ..Default::default()
                    },
                    move |window, cx| {
                        let store = Store::open(&db_path).unwrap();
                        let data = store.load().unwrap();
                        let ws = cx.new(|cx| {
                            let mut w = Workspace::new(store, data, temp_dir.clone(), window, cx);
                            let term =
                                cx.new(|cx| TerminalView::new_test_capture(captured.clone(), cx));
                            w.sessions.push(SessionTab {
                                id: "capture-sudo-tab".into(),
                                label: "Capture Sudo".into(),
                                host: None,
                                terminal: term,
                                connection_generation: 1,
                            });
                            w.active_session = Some(0);
                            w.page = Page::Terminal;
                            w
                        });

                        let ws_drive = ws.clone();
                        let window_handle = window.window_handle();
                        cx.spawn(async move |cx| {
                            smol::Timer::after(Duration::from_millis(120)).await;
                            let prev_clipboard = cx
                                .update(|cx| cx.read_from_clipboard())
                                .ok()
                                .flatten();

                            let run_err: Result<(), String> = (async {
                                // 1. 发送含 sudo 的多行命令：仅立即写入首行 sudo，后续行进入队列暂存
                                window_handle
                                    .update(cx, |_, window, cx| {
                                        ws_drive.update(cx, |w, cx| {
                                            w.terminal_cmd_input.update(cx, |state, cx| {
                                                state.set_value(
                                                    "sudo -k true\necho step2\necho step3",
                                                    window,
                                                    cx,
                                                );
                                                state.focus_handle(cx).focus(window);
                                            });
                                        });
                                        window.refresh();
                                    })
                                    .map_err(|e| format!("focus cmd input failed: {e}"))?;
                                smol::Timer::after(Duration::from_millis(60)).await;

                                window_handle
                                    .update(cx, |_, window, cx| {
                                        let _ = window.dispatch_keystroke(
                                            Keystroke::parse("enter").unwrap(),
                                            cx,
                                        );
                                        let bytes = captured.lock().unwrap().clone();
                                        if bytes != b"sudo -k true\r" {
                                            return Err(format!(
                                                "expected only first sudo segment, got {bytes:?}"
                                            ));
                                        }
                                        let has_queue = ws_drive.read(cx).sessions[0]
                                            .terminal
                                            .read(cx)
                                            .has_pending_command_queue();
                                        if !has_queue {
                                            return Err(
                                                "remaining lines after sudo should be queued".into()
                                            );
                                        }
                                        captured.lock().unwrap().clear();
                                        Ok(())
                                    })
                                    .map_err(|e| format!("send multiline sudo failed: {e}"))??;

                                // 2. 终端出现 `[sudo: authenticate] Password: `，自动切入单行掩码密码模式并转移焦点
                                window_handle
                                    .update(cx, |_, window, cx| {
                                        let mut parser = vt100::Parser::new(10, 80, 0);
                                        parser.process(
                                            b"alice@ubuntu:~$ sudo -k true\r\n[sudo: authenticate] Password: ",
                                        );
                                        let vp = TerminalViewport::from_parser(&parser, 2);
                                        ws_drive.update(cx, |w, cx| {
                                            w.sessions[0]
                                                .terminal
                                                .update(cx, |view, cx| {
                                                    view.set_test_viewport_for_test(vp, cx)
                                                });
                                            w.poll_active_terminal_password_prompt(window, cx);
                                        });
                                        window.refresh();
                                    })
                                    .map_err(|e| format!("enter password mode failed: {e}"))?;
                                smol::Timer::after(Duration::from_millis(60)).await;

                                window_handle
                                    .update(cx, |_, window, cx| {
                                        let w = ws_drive.read(cx);
                                        if w.active_password_prompt.as_deref()
                                            != Some("[sudo: authenticate] Password:")
                                        {
                                            return Err(format!(
                                                "unexpected active_password_prompt: {:?}",
                                                w.active_password_prompt
                                            ));
                                        }
                                        if !w
                                            .terminal_password_input
                                            .read(cx)
                                            .focus_handle(cx)
                                            .is_focused(window)
                                        {
                                            return Err(
                                                "focus should transfer from cmd input to password input"
                                                    .into(),
                                            );
                                        }
                                        // 粘贴带尾随换行的密码：自动去除首尾换行且不触发多行错误
                                        // Windows 剪贴板监听进程可能在写入后瞬时占用句柄，确认可读后再派发 Ctrl+V。
                                        for _ in 0..5 {
                                            cx.write_to_clipboard(ClipboardItem::new_string(
                                                "mySecret! \r\n".into(),
                                            ));
                                            if cx
                                                .read_from_clipboard()
                                                .and_then(|item| item.text())
                                                .as_deref()
                                                == Some("mySecret! \r\n")
                                            {
                                                break;
                                            }
                                            std::thread::sleep(Duration::from_millis(15));
                                        }
                                        let _ = window.dispatch_keystroke(
                                            Keystroke::parse("ctrl-v").unwrap(),
                                            cx,
                                        );
                                        let audit_before = ws_drive.read(cx).audit.len();
                                        let _ = window.dispatch_keystroke(
                                            Keystroke::parse("enter").unwrap(),
                                            cx,
                                        );
                                        let bytes = captured.lock().unwrap().clone();
                                        if bytes != b"mySecret! \r" {
                                            return Err(format!(
                                                "expected exact single-CR password payload, got {bytes:?}"
                                            ));
                                        }
                                        let w_after = ws_drive.read(cx);
                                        if !w_after
                                            .terminal_password_input
                                            .read(cx)
                                            .value()
                                            .is_empty()
                                        {
                                            return Err(
                                                "password input must be cleared after submit".into(),
                                            );
                                        }
                                        if w_after.audit.len() != audit_before {
                                            return Err(
                                                "password submission must not write audit events"
                                                    .into(),
                                            );
                                        }
                                        captured.lock().unwrap().clear();

                                        // 粘贴多行内容到密码框：必须拦截并零写入，并给出错误提示
                                        for _ in 0..5 {
                                            cx.write_to_clipboard(ClipboardItem::new_string(
                                                "line1\nline2".into(),
                                            ));
                                            if cx
                                                .read_from_clipboard()
                                                .and_then(|item| item.text())
                                                .as_deref()
                                                == Some("line1\nline2")
                                            {
                                                break;
                                            }
                                            std::thread::sleep(Duration::from_millis(15));
                                        }
                                        let _ = window.dispatch_keystroke(
                                            Keystroke::parse("ctrl-v").unwrap(),
                                            cx,
                                        );
                                        let w_multiline = ws_drive.read(cx);
                                        if !w_multiline
                                            .terminal_password_input
                                            .read(cx)
                                            .value()
                                            .is_empty()
                                        {
                                            return Err(
                                                "multiline paste into password box must be rejected"
                                                    .into(),
                                            );
                                        }
                                        if !w_multiline.notice_error {
                                            return Err(
                                                "multiline paste rejection should report error notice"
                                                    .into(),
                                            );
                                        }
                                        if !captured.lock().unwrap().is_empty() {
                                            return Err(
                                                "rejected multiline paste must write zero bytes"
                                                    .into(),
                                            );
                                        }
                                        Ok(())
                                    })
                                    .map_err(|e| format!("password submit step failed: {e}"))??;

                                // 3. 离开密码提示态后退出密码模式并归还焦点至命令框
                                window_handle
                                    .update(cx, |_, window, cx| {
                                        let mut parser = vt100::Parser::new(10, 80, 0);
                                        parser.process(b"\x1b[?2004halice@ubuntu:~$ ");
                                        let vp = TerminalViewport::from_parser(&parser, 3);
                                        ws_drive.update(cx, |w, cx| {
                                            w.sessions[0]
                                                .terminal
                                                .update(cx, |view, cx| {
                                                    view.set_test_viewport_for_test(vp, cx)
                                                });
                                            w.poll_active_terminal_password_prompt(window, cx);
                                        });
                                        window.refresh();
                                    })
                                    .map_err(|e| format!("exit password mode failed: {e}"))?;
                                smol::Timer::after(Duration::from_millis(60)).await;

                                window_handle
                                    .update(cx, |_, window, cx| {
                                        let w = ws_drive.read(cx);
                                        if w.active_password_prompt.is_some() {
                                            return Err(
                                                "password mode should exit when shell prompt returns"
                                                    .to_owned(),
                                            );
                                        }
                                        if !w
                                            .terminal_cmd_input
                                            .read(cx)
                                            .focus_handle(cx)
                                            .is_focused(window)
                                        {
                                            return Err(
                                                "focus should return to cmd input after password mode exits"
                                                    .to_owned(),
                                            );
                                        }
                                        Ok(())
                                    })
                                    .map_err(|e| format!("verify exit failed: {e}"))??;

                                Ok(())
                            })
                            .await;

                            if let Some(prev) = prev_clipboard {
                                let _ = cx.update(|cx| cx.write_to_clipboard(prev));
                            }
                            if let Err(err) = run_err {
                                *failure.lock().unwrap() = Some(err);
                            }
                            let _ = cx.update(|cx| cx.quit());
                        })
                        .detach();

                        cx.new(|cx| gpui_component::Root::new(ws, window, cx))
                    },
                );
            }
        });

        let _ = std::fs::remove_dir_all(&temp_dir);
        if let Some(err) = failure.lock().unwrap().take() {
            panic!("{err}");
        }
    }

    #[test]
    fn t05_terminal_subview_transitions_and_focus_bounds_safety() {
        // 1. 打开文件视图：触发绑定文件，终端与监控抽屉隐藏
        let from_terminal = TerminalSubviewState {
            files_visible: false,
            monitor_visible: false,
        };
        let to_files =
            plan_terminal_subview_transition(from_terminal, true, false, Some(0), 2, true);
        assert!(to_files.next.files_visible);
        assert!(to_files.bind_files);
        assert_eq!(to_files.focus_terminal_index, None);
        assert!(!is_terminal_visible(
            Page::Terminal,
            to_files.next.files_visible,
            Some(0),
            None,
            0
        ));
        assert!(!is_monitor_visible(
            false,
            Page::Terminal,
            to_files.next.files_visible,
            to_files.next.monitor_visible
        ));

        // 2. 打开文件 → 打开监控抽屉：自动关闭文件、打开监控、恢复活跃终端焦点与可见性、SSH 会话切远程监控
        let target_monitor = next_monitor_toggle_target(to_files.next);
        assert!(!target_monitor.files_visible);
        assert!(target_monitor.monitor_visible);
        let to_monitor = plan_terminal_subview_transition(
            to_files.next,
            target_monitor.files_visible,
            target_monitor.monitor_visible,
            Some(1),
            2,
            true,
        );
        assert!(!to_monitor.next.files_visible);
        assert!(to_monitor.next.monitor_visible);
        assert!(!to_monitor.bind_files);
        assert_eq!(to_monitor.focus_terminal_index, Some(1));
        assert!(to_monitor.sync_monitor_target);
        assert!(to_monitor.switch_monitor_to_remote);
        assert!(is_terminal_visible(
            Page::Terminal,
            to_monitor.next.files_visible,
            Some(1),
            None,
            1
        ));
        assert!(is_monitor_visible(
            false,
            Page::Terminal,
            to_monitor.next.files_visible,
            to_monitor.next.monitor_visible
        ));

        // 3. 打开文件 → 返回终端：关闭文件、恢复终端焦点、保留监控状态
        let back_to_term =
            plan_terminal_subview_transition(to_files.next, false, false, Some(0), 2, false);
        assert!(!back_to_term.next.files_visible);
        assert!(!back_to_term.next.monitor_visible);
        assert_eq!(back_to_term.focus_terminal_index, Some(0));
        assert!(!back_to_term.sync_monitor_target);

        // 4. 无活跃会话或索引越界时不触发越界焦点访问
        let no_session =
            plan_terminal_subview_transition(to_files.next, false, false, None, 0, false);
        assert_eq!(no_session.focus_terminal_index, None);
        let out_of_bounds =
            plan_terminal_subview_transition(to_files.next, false, true, Some(5), 2, false);
        assert_eq!(out_of_bounds.focus_terminal_index, None);
        assert!(out_of_bounds.sync_monitor_target);
        assert!(!out_of_bounds.switch_monitor_to_remote);
    }

    #[test]
    fn mcp_approval_dialog_displays_frozen_sftp_endpoint_and_ignores_mutated_host_config() {
        use crate::mcp_bridge::{ApprovalTicket, SftpHostSnapshot, ToolCaller};
        use core_model::i18n::tr;
        use nebulaterm_ai::{RiskAssessment, RiskLevel};

        let original_host = Host {
            id: "host-sftp-1".into(),
            label: "Prod Web".into(),
            address: "alpha.prod.example".into(),
            port: 2222,
            username: "deploy".into(),
            jump_host: Some("bastion@jump.example:22".into()),
            ai_sftp_allowed_roots: vec!["/srv/app".into()],
            ..Host::default()
        };
        let frozen = SftpHostSnapshot::from_host(&original_host);
        let ticket = ApprovalTicket {
            ticket_id: "t-sftp-write".into(),
            request_id: "req-1".into(),
            caller: ToolCaller::builtin_assistant_bound(
                "turn-1",
                1,
                Some("sess-a".into()),
                Some("host-sftp-1".into()),
                Some(1),
            ),
            workspace_dir: PathBuf::from("/tmp/ws"),
            window_id: 1,
            target_session_id: None,
            target_host_id: Some("host-sftp-1".into()),
            target_display: Some(frozen.target_display()),
            frozen_sftp_host: Some(frozen),
            expected_conn_generation: None,
            tool_name: "sftp_write_file".into(),
            args_display: r#"{"host_id":"host-sftp-1","path":"/srv/app/config.toml"}"#.into(),
            normalized_args_sha256: "abc".into(),
            policy_epoch: 1,
            expires_at: Instant::now() + Duration::from_secs(120),
            consumed: false,
            cancelled: false,
            risk_assessment: RiskAssessment {
                level: RiskLevel::StandardOrUnknown,
                reasons: Vec::new(),
            },
        };

        // 审批期间另一窗口把同 ID 主机改为新地址 beta.invalid；弹窗仍须严格展示冻结目标地址。
        let mut mutated_host = original_host;
        mutated_host.address = "beta.invalid".into();
        mutated_host.username = "evil".into();

        let confirm =
            build_mcp_approval_confirmation_for_ticket(&ticket, &[], &[mutated_host], Lang::Zh);
        match confirm {
            Confirmation::McpApproval {
                is_external_mcp,
                is_read_authorization,
                target_label,
                sftp_endpoint,
                sftp_allowed_roots,
                tool_name,
                args_summary,
                risk_level,
                risk_reasons,
                is_sftp_write,
                ..
            } => {
                assert!(!is_external_mcp);
                assert!(!is_read_authorization);
                assert!(is_sftp_write);
                assert!(target_label.contains("deploy@alpha.prod.example:2222"));
                assert!(target_label.contains("bastion@jump.example:22"));
                assert!(!target_label.contains("beta.invalid"));
                assert_eq!(
                    sftp_endpoint.as_deref(),
                    Some("deploy@alpha.prod.example:2222 (via bastion@jump.example:22)")
                );
                assert_eq!(sftp_allowed_roots, vec!["/srv/app"]);

                let (title, desc, _, _, _, _, approve_label) =
                    format_mcp_approval_confirmation_dialog(
                        is_external_mcp,
                        is_read_authorization,
                        &target_label,
                        sftp_endpoint.as_deref(),
                        &sftp_allowed_roots,
                        &tool_name,
                        &args_summary,
                        risk_level,
                        &risk_reasons,
                        is_sftp_write,
                        Lang::Zh,
                    );
                assert_eq!(title, tr(Lang::Zh, "mcp.approval_title"));
                assert_eq!(approve_label, tr(Lang::Zh, "mcp.approval_approve"));
                assert!(desc.contains("deploy@alpha.prod.example:2222"));
                assert!(desc.contains("/srv/app"));
                assert!(desc.contains(tr(Lang::Zh, "mcp.approval_sftp_immutable_hint")));
                assert!(desc.contains(tr(Lang::Zh, "mcp.sftp_semantics_notice")));
                assert!(!desc.contains("beta.invalid"));
            }
            _ => panic!("expected Confirmation::McpApproval"),
        }
    }

    #[test]
    fn mcp_approval_dialog_formats_read_content_authorizations_for_sftp_and_snippet() {
        use crate::mcp_bridge::{ApprovalTicket, SftpHostSnapshot, ToolCaller};
        use core_model::i18n::tr;
        use nebulaterm_ai::{RiskAssessment, RiskLevel};

        // 1. 命令库正文读取单次授权弹窗
        let snippet_ticket = ApprovalTicket {
            ticket_id: "t-snip-read".into(),
            request_id: "req-snip".into(),
            caller: ToolCaller::ExternalMcp {
                session_id: "ext-1".into(),
            },
            workspace_dir: PathBuf::from("/tmp/ws"),
            window_id: 1,
            target_session_id: None,
            target_host_id: None,
            target_display: Some("Deploy Script (snip-99)".into()),
            frozen_sftp_host: None,
            expected_conn_generation: None,
            tool_name: "read_snippet_content".into(),
            args_display: r#"{"snippet_id":"snip-99"}"#.into(),
            normalized_args_sha256: "def".into(),
            policy_epoch: 1,
            expires_at: Instant::now() + Duration::from_secs(120),
            consumed: false,
            cancelled: false,
            risk_assessment: RiskAssessment {
                level: RiskLevel::ReadOnlyHint,
                reasons: Vec::new(),
            },
        };
        let snippet_confirm =
            build_mcp_approval_confirmation_for_ticket(&snippet_ticket, &[], &[], Lang::En);
        match snippet_confirm {
            Confirmation::McpApproval {
                is_external_mcp,
                is_read_authorization,
                target_label,
                sftp_endpoint,
                sftp_allowed_roots,
                tool_name,
                args_summary,
                risk_level,
                risk_reasons,
                is_sftp_write,
                ..
            } => {
                assert!(is_external_mcp);
                assert!(is_read_authorization);
                assert!(!is_sftp_write);
                assert_eq!(target_label, "Deploy Script (snip-99)");
                assert!(sftp_endpoint.is_none());

                let (title, desc, _, _, _, _, approve_label) =
                    format_mcp_approval_confirmation_dialog(
                        is_external_mcp,
                        is_read_authorization,
                        &target_label,
                        sftp_endpoint.as_deref(),
                        &sftp_allowed_roots,
                        &tool_name,
                        &args_summary,
                        risk_level,
                        &risk_reasons,
                        is_sftp_write,
                        Lang::En,
                    );
                assert_eq!(title, tr(Lang::En, "mcp.approval_read_title"));
                assert_eq!(approve_label, tr(Lang::En, "mcp.approval_approve_once"));
                assert!(desc.contains("Deploy Script (snip-99)"));
                assert!(!desc.contains("Local Terminal"));
                assert!(desc.contains(tr(Lang::En, "mcp.approval_read_scope_hint")));
            }
            _ => panic!("expected Confirmation::McpApproval"),
        }

        // 2. SFTP 文件正文读取单次授权弹窗
        let sftp_host = Host {
            id: "host-read-1".into(),
            label: "Logs Node".into(),
            address: "10.0.2.8".into(),
            port: 22,
            username: "ops".into(),
            ai_sftp_allowed_roots: vec!["/var/log".into()],
            ..Host::default()
        };
        let snap = SftpHostSnapshot::from_host(&sftp_host);
        let sftp_read_ticket = ApprovalTicket {
            ticket_id: "t-sftp-read".into(),
            request_id: "req-sftp-read".into(),
            caller: ToolCaller::builtin_assistant("turn-2", 1),
            workspace_dir: PathBuf::from("/tmp/ws"),
            window_id: 1,
            target_session_id: None,
            target_host_id: Some("host-read-1".into()),
            target_display: Some(snap.target_display()),
            frozen_sftp_host: Some(snap),
            expected_conn_generation: None,
            tool_name: "sftp_read_file".into(),
            args_display: r#"{"host_id":"host-read-1","path":"/var/log/app.log"}"#.into(),
            normalized_args_sha256: "ghi".into(),
            policy_epoch: 1,
            expires_at: Instant::now() + Duration::from_secs(120),
            consumed: false,
            cancelled: false,
            risk_assessment: RiskAssessment {
                level: RiskLevel::ReadOnlyHint,
                reasons: Vec::new(),
            },
        };
        let sftp_confirm =
            build_mcp_approval_confirmation_for_ticket(&sftp_read_ticket, &[], &[], Lang::Zh);
        match sftp_confirm {
            Confirmation::McpApproval {
                is_external_mcp,
                is_read_authorization,
                target_label,
                sftp_endpoint,
                sftp_allowed_roots,
                tool_name,
                args_summary,
                risk_level,
                risk_reasons,
                is_sftp_write,
                ..
            } => {
                assert!(is_read_authorization);
                assert!(!is_sftp_write);
                let (title, desc, _, _, _, _, approve_label) =
                    format_mcp_approval_confirmation_dialog(
                        is_external_mcp,
                        is_read_authorization,
                        &target_label,
                        sftp_endpoint.as_deref(),
                        &sftp_allowed_roots,
                        &tool_name,
                        &args_summary,
                        risk_level,
                        &risk_reasons,
                        is_sftp_write,
                        Lang::Zh,
                    );
                assert_eq!(title, tr(Lang::Zh, "mcp.approval_read_title"));
                assert_eq!(approve_label, tr(Lang::Zh, "mcp.approval_approve_once"));
                assert!(desc.contains("ops@10.0.2.8:22"));
                assert!(desc.contains(tr(Lang::Zh, "mcp.approval_read_scope_hint")));
                assert!(desc.contains(tr(Lang::Zh, "mcp.approval_sftp_immutable_hint")));
            }
            _ => panic!("expected Confirmation::McpApproval"),
        }
    }
}

#[cfg(test)]
#[allow(dead_code)]
pub(crate) mod layout_probe {
    use gpui::{Bounds, Pixels};
    use std::cell::RefCell;

    #[derive(Default, Clone, Debug)]
    pub struct LayoutSnapshot {
        pub settings_card_widths: Vec<f32>,
        pub settings_log_input_width: Option<f32>,
        pub settings_update_input_width: Option<f32>,
        pub host_editor_field_widths: Vec<f32>,
        pub host_editor_password_input_width: Option<f32>,
    }

    thread_local! {
        static SNAPSHOT: RefCell<LayoutSnapshot> = RefCell::new(LayoutSnapshot::default());
    }

    pub fn reset() {
        SNAPSHOT.with(|s| *s.borrow_mut() = LayoutSnapshot::default());
    }

    pub fn snapshot() -> LayoutSnapshot {
        SNAPSHOT.with(|s| s.borrow().clone())
    }

    pub fn record_settings_cards(bounds: &[Bounds<Pixels>]) {
        SNAPSHOT.with(|s| {
            s.borrow_mut().settings_card_widths =
                bounds.iter().map(|b| f32::from(b.size.width)).collect();
        });
    }

    pub fn record_settings_log_input(width: f32) {
        SNAPSHOT.with(|s| s.borrow_mut().settings_log_input_width = Some(width));
    }

    pub fn record_settings_update_input(width: f32) {
        SNAPSHOT.with(|s| s.borrow_mut().settings_update_input_width = Some(width));
    }

    pub fn record_host_editor_fields(bounds: &[Bounds<Pixels>]) {
        SNAPSHOT.with(|s| {
            s.borrow_mut().host_editor_field_widths =
                bounds.iter().map(|b| f32::from(b.size.width)).collect();
        });
    }

    pub fn record_host_password_width(width: f32) {
        SNAPSHOT.with(|s| s.borrow_mut().host_editor_password_input_width = Some(width));
    }
}
