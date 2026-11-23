use crate::{
    AppShellController,
    assistant::{AssistantState, active_cli_display_name},
    files::FilesState,
    hosts::HostEditor,
    library::LibraryEditor,
    terminal::{TerminalView, monitor_ui::ResourceMonitorView},
    theme,
    updater::{self, UpdateCheckOutcome},
    widgets::*,
};
use core_model::{
    AuditEvent, Host, HostProtocol, Preferences, ThemePreference, WorkspaceData,
    i18n::{Lang, tr},
};
use gpui::{prelude::*, *};
use gpui_component::{
    Icon, IconName,
    input::{Input, InputEvent, InputState},
};
use ssh_transport::{
    AskpassSecret, RdpSessionHandle, SerialParams, SerialSession, SftpClient, TelnetSession,
    TerminalSession,
};
use std::path::{Path, PathBuf};
use std::sync::mpsc::{self, Receiver};
use workspace_store::Store;

actions!(
    workspace,
    [
        FocusHosts,
        NewLocalTerminal,
        NewWindow,
        ToggleAssistant,
        CloseTerminal,
        NextTerminal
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
    Sftp,
    Terminal,
    Monitor,
}

pub struct SessionTab {
    pub id: String,
    pub label: String,
    pub host: Option<Host>,
    pub terminal: Entity<TerminalView>,
}

#[derive(Clone)]
pub enum Confirmation {
    DeleteHost(String),
    ImportWorkspace {
        source: String,
        import: std::sync::Arc<workspace_store::WorkspaceImport>,
    },
    SendCommand {
        session_id: String,
        label: String,
        command: String,
        snippet_id: Option<String>,
    },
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
    stale_after_failed_merge: bool,
    pub data_dir: PathBuf,
    pub page: Page,
    pub search: Entity<InputState>,
    pub group_filter: Option<String>,
    pub favorites_only: bool,
    pub list_view: bool,
    pub host_editor: Option<HostEditor>,
    pub library_editor: Option<LibraryEditor>,
    pub sessions: Vec<SessionTab>,
    pub active_session: Option<usize>,
    pub split_session: Option<usize>,
    pub confirmation: Option<Confirmation>,
    pub notice: String,
    pub notice_error: bool,
    pub ai_visible: bool,
    pub assistant: AssistantState,
    pub files: FilesState,
    pub tunnels: std::collections::HashMap<String, ssh_transport::Tunnel>,
    pub setting_cli: Entity<InputState>,
    pub setting_font: Entity<InputState>,
    pub setting_scrollback: Entity<InputState>,
    pub setting_update_url: Entity<InputState>,
    pub setting_log_dir: Entity<InputState>,
    pub audit: Vec<AuditEvent>,
    pub monitor: Entity<ResourceMonitorView>,
    pub monitor_drawer_visible: bool,
    pub broadcast_mode: bool,
    pub terminal_cmd_input: Entity<InputState>,
    pub updater_checking: bool,
    pub updater_downloading: bool,
    pub updater_outcome: Option<Result<UpdateCheckOutcome, String>>,
    pub updater_download_path: Option<PathBuf>,
    updater_rx: Option<Receiver<anyhow::Result<UpdateCheckOutcome>>>,
    updater_dl_rx: Option<Receiver<anyhow::Result<PathBuf>>>,
    pending_connects: Vec<Receiver<PendingConnectResult>>,
    drop_upload_rx: Vec<Receiver<DropUploadResult>>,
    rdp_handles: Vec<(String, RdpSessionHandle)>,
    window_hidden: bool,
    _subscriptions: Vec<Subscription>,
    _refresh: Task<()>,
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
    active_session: Option<usize>,
    split_session: Option<usize>,
    index: usize,
) -> bool {
    page == Page::Terminal && (active_session == Some(index) || split_session == Some(index))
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
    let stem = if trimmed.is_empty() { "session" } else { trimmed };
    let stamp = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    format!("{stem}-{stamp}.log")
}

/// 生成工作区导入确认弹窗文本；当存在省略 `User` 的主机时明确提示默认用户行为。
fn import_confirmation_description(
    source: &str,
    import: &workspace_store::WorkspaceImport,
) -> String {
    let counts = import.counts();
    let unspecified_users = import.unspecified_user_hosts();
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
        "\n\nNew copies will be added. Existing records will not be replaced; forwarding references will follow the imported hosts. Repeating an import creates additional copies.\n\nLocal preferences, CLI path, login credentials and known_hosts will remain unchanged. Existing audit history will be preserved. Key paths are references only and may need updating on this computer.\n\nNo connections, commands or forwarding processes will start. Review imported hosts and snippets before using them.",
    );
    description
}

enum PersistOutcome {
    Saved,
    Conflict(String),
    Failed(String),
}

/// 持久化工作区数据；检测到并发写入冲突时保留待保存快照并返回冲突提示。
fn persist_workspace(
    store: &mut Store,
    data: &WorkspaceData,
    base_data: &mut WorkspaceData,
    conflict_pending: &mut Option<WorkspaceData>,
    stale_after_failed_merge: bool,
) -> PersistOutcome {
    if stale_after_failed_merge {
        *conflict_pending = Some(data.clone());
        return PersistOutcome::Conflict(
            "Save conflict: workspace on disk changed and an earlier merge failed. Choose \"Reload from disk\" or \"Merge & save\".".into(),
        );
    }
    match store.save(data) {
        Ok(()) => {
            *base_data = data.clone();
            *conflict_pending = None;
            PersistOutcome::Saved
        }
        Err(error) => {
            if workspace_store::is_save_conflict(&error) {
                *conflict_pending = Some(data.clone());
                PersistOutcome::Conflict(format!(
                    "Save conflict: {error:#}. Pending changes were preserved—choose \"Reload from disk\" or \"Merge & save\"."
                ))
            } else {
                PersistOutcome::Failed(format!("Could not save: {error:#}"))
            }
        }
    }
}

enum MergeOutcome {
    Merged,
    MergeConflict(String),
    SaveConflict(String),
    Failed(String),
}

/// 执行工作区三方合并并保存；若自动合并冲突则保留 `conflict_pending` 以便用户改用磁盘版本或重试。
fn merge_and_save_workspace(
    store: &mut Store,
    db_path: Option<&Path>,
    data: &mut WorkspaceData,
    base_data: &mut WorkspaceData,
    conflict_pending: &mut Option<WorkspaceData>,
    stale_after_failed_merge: &mut bool,
) -> MergeOutcome {
    let Some(pending) = conflict_pending.take() else {
        return MergeOutcome::Failed("No pending conflict to merge.".into());
    };
    let peeked_remote = match db_path.filter(|path| path.is_file()) {
        Some(path) => match Store::open(path).and_then(|s| s.load()) {
            Ok(remote) => Some(remote),
            Err(error) => {
                *conflict_pending = Some(pending);
                return MergeOutcome::Failed(format!(
                    "Could not load workspace from disk: {error:#}"
                ));
            }
        },
        None => None,
    };
    if let Some(remote) = &peeked_remote
        && let Err(error) = workspace_store::merge_workspace(base_data, &pending, remote)
    {
        *conflict_pending = Some(pending);
        return MergeOutcome::MergeConflict(format!(
            "Could not automatically merge changes: {error:#}. Use \"Reload from disk\" to discard local changes."
        ));
    }
    let remote = match store.load() {
        Ok(remote) => remote,
        Err(error) => {
            *conflict_pending = Some(pending);
            return MergeOutcome::Failed(format!(
                "Could not load workspace from disk: {error:#}"
            ));
        }
    };
    let merged = match workspace_store::merge_workspace(base_data, &pending, &remote) {
        Ok(merged) => merged,
        Err(error) => {
            *conflict_pending = Some(pending);
            *stale_after_failed_merge = true;
            return MergeOutcome::MergeConflict(format!(
                "Could not automatically merge changes: {error:#}. Use \"Reload from disk\" to discard local changes."
            ));
        }
    };
    let previous = std::mem::replace(data, merged);
    match store.save(data) {
        Ok(()) => {
            *base_data = data.clone();
            *conflict_pending = None;
            *stale_after_failed_merge = false;
            MergeOutcome::Merged
        }
        Err(error) => {
            *data = previous;
            if workspace_store::is_save_conflict(&error) {
                *conflict_pending = Some(pending);
                MergeOutcome::SaveConflict(format!(
                    "Another save occurred while merging: {error:#}. Retry \"Merge & save\" or \"Reload from disk\"."
                ))
            } else {
                *conflict_pending = Some(pending);
                MergeOutcome::Failed(format!("Could not save merged workspace: {error:#}"))
            }
        }
    }
}

fn validate_settings_preferences(
    previous: &Preferences,
    cli: &str,
    font: &str,
    scrollback: &str,
    log_dir: &str,
    update_url: &str,
) -> anyhow::Result<Preferences> {
    let cli = cli.trim();
    let cli_path = if cli.is_empty() {
        previous.ai_cli_executable.clone()
    } else {
        anyhow::ensure!(
            !cli.chars().any(char::is_control),
            "CLI path cannot contain control characters."
        );
        let path = PathBuf::from(cli);
        anyhow::ensure!(
            path.is_absolute()
                || (path.components().count() == 1 && !cli.chars().any(char::is_whitespace)),
            "Use an absolute executable path or a name on PATH, not a command with arguments."
        );
        anyhow::ensure!(
            path.file_name().is_some() && !matches!(cli, "." | ".."),
            "Choose an executable, not a directory."
        );
        let extension = path
            .extension()
            .and_then(|ext| ext.to_str())
            .unwrap_or("")
            .to_ascii_lowercase();
        anyhow::ensure!(
            !matches!(extension.as_str(), "ps1" | "vbs"),
            "PowerShell and VBScript wrappers are not supported as CLI executables."
        );
        path
    };

    let font = font
        .trim()
        .parse::<f32>()
        .map_err(|_| anyhow::anyhow!("Font size must be a number from 8 to 32."))?;
    anyhow::ensure!(
        font.is_finite() && (8.0..=32.0).contains(&font),
        "Font size must be a finite number from 8 to 32."
    );
    let scrollback = scrollback
        .trim()
        .parse::<usize>()
        .map_err(|_| anyhow::anyhow!("Scrollback must be a whole number from 100 to 100000."))?;
    anyhow::ensure!(
        (100..=100_000).contains(&scrollback),
        "Scrollback must be from 100 to 100000 lines."
    );

    let log_dir_trimmed = log_dir.trim();
    let session_log_dir = if log_dir_trimmed.is_empty() {
        None
    } else {
        anyhow::ensure!(
            !log_dir_trimmed.chars().any(char::is_control),
            "Log directory cannot contain control characters."
        );
        Some(PathBuf::from(log_dir_trimmed))
    };

    let update_trimmed = update_url.trim();
    if !update_trimmed.is_empty() {
        updater::parse_repo_url(update_trimmed)?;
    }

    Ok(Preferences {
        qoder_executable: cli_path.clone(),
        ai_cli_executable: cli_path,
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

impl Workspace {
    pub fn new(
        store: Store,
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
        ]);
        let focus = cx.focus_handle();
        focus.focus(window);
        let base_data = data.clone();
        if data.groups.is_empty() {
            data.groups.push("Personal".into());
        }
        let lang = Lang::from_code(&data.preferences.language);
        let search = input("", tr(lang, "host.search_placeholder"), window, cx);
        cx.observe(&search, |_, _, cx| cx.notify()).detach();
        let setting_cli = input(
            &data
                .preferences
                .effective_ai_cli_executable()
                .to_string_lossy(),
            "AI CLI executable path",
            window,
            cx,
        );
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
        let terminal_cmd_input = input("", "Enter command to send (Enter to execute)...", window, cx);
        let cmd_sub = cx.subscribe_in(&terminal_cmd_input, window, |this, _, event, window, cx| {
            if let InputEvent::PressEnter { secondary: false } = event {
                this.send_terminal_command_input(window, cx);
            }
        });

        let assistant = AssistantState::new(window, cx);
        let files = FilesState::new(window, cx);
        let monitor = cx.new(|cx| ResourceMonitorView::new(lang, cx));
        let audit = store.audit_events(200).unwrap_or_default();

        let refresh = cx.spawn(async move |this, cx| {
            loop {
                smol::Timer::after(std::time::Duration::from_millis(80)).await;
                if this
                    .update(cx, |this, cx| {
                        this.poll_assistant(cx);
                        this.poll_files(cx);
                        this.poll_updater(cx);
                        this.poll_drop_uploads(cx);
                        this.poll_rdp_handles();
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

        let mut workspace = Self {
            focus,
            store,
            data,
            base_data,
            conflict_pending: None,
            stale_after_failed_merge: false,
            data_dir,
            page: Page::Hosts,
            search,
            group_filter: None,
            favorites_only: false,
            list_view: false,
            host_editor: None,
            library_editor: None,
            sessions: Vec::new(),
            active_session: None,
            split_session: None,
            confirmation: None,
            notice: String::new(),
            notice_error: false,
            ai_visible: false,
            assistant,
            files,
            tunnels: Default::default(),
            setting_cli,
            setting_font,
            setting_scrollback,
            setting_update_url,
            setting_log_dir,
            audit,
            monitor,
            monitor_drawer_visible: false,
            broadcast_mode: false,
            terminal_cmd_input,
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
            _subscriptions: vec![cmd_sub],
            _refresh: refresh,
        };
        workspace.scan_ai_clis(cx);
        workspace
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

    pub fn shutdown_cleanup(&mut self, cx: &mut Context<Self>) {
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
            for tab in &self.sessions {
                tab.terminal.update(cx, |view, cx| view.set_language(lang, cx));
            }
            self.monitor.update(cx, |mon, cx| mon.set_language(lang, cx));
            if let Some(ctrl) = cx.try_global::<AppShellController>() {
                ctrl.set_tray_language(lang);
            }
            let placeholder = tr(lang, "host.search_placeholder").to_owned();
            self.search.update(cx, |state, cx| {
                let current = state.value().to_string();
                if current.is_empty() {
                    state.set_value("", window, cx);
                }
                let _ = placeholder;
            });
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
                    this.message(format!("Could not choose wallpaper: {error:#}"), true, cx);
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

    pub(crate) fn sync_settings_inputs(&self, window: &mut Window, cx: &mut Context<Self>) {
        let preferences = &self.data.preferences;
        self.setting_cli.update(cx, |state, cx| {
            state.set_value(
                preferences
                    .effective_ai_cli_executable()
                    .to_string_lossy()
                    .into_owned(),
                window,
                cx,
            )
        });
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
    }

    fn sync_terminal_visibility(&mut self, cx: &mut Context<Self>) {
        let page = self.page;
        let active = self.active_session;
        let split = self.split_session;
        let hidden = self.window_hidden;
        for (index, tab) in self.sessions.iter().enumerate() {
            let visible = !hidden && is_terminal_visible(page, active, split, index);
            tab.terminal
                .update(cx, |view, cx| view.set_visible(visible, cx));
        }
    }

    fn sync_monitor_visibility(&mut self, cx: &mut Context<Self>) {
        let visible = !self.window_hidden
            && (self.page == Page::Monitor
                || (self.page == Page::Terminal && self.monitor_drawer_visible));
        self.monitor
            .update(cx, |mon, cx| mon.set_visible(visible, cx));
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

    pub fn persist(&mut self, cx: &mut Context<Self>) -> bool {
        match persist_workspace(
            &mut self.store,
            &self.data,
            &mut self.base_data,
            &mut self.conflict_pending,
            self.stale_after_failed_merge,
        ) {
            PersistOutcome::Saved => {
                if let Some(ctrl) = cx.try_global::<AppShellController>() {
                    ctrl.set_tray_keep_alive(self.data.preferences.tray_keep_alive);
                }
                cx.notify();
                true
            }
            PersistOutcome::Conflict(notice) | PersistOutcome::Failed(notice) => {
                self.message(notice, true, cx);
                false
            }
        }
    }

    fn reload_from_disk(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        match self.store.load() {
            Ok(loaded) => {
                self.data = loaded.clone();
                self.base_data = loaded;
                self.conflict_pending = None;
                self.stale_after_failed_merge = false;
                self.sync_settings_inputs(window, cx);
                self.sync_sftp_host_config();
                self.apply_wallpaper_theme_state();
                theme::apply_theme(self.data.preferences.theme_mode, Some(window), cx);
                self.message(
                    "Reloaded workspace from disk. Pending unsaved changes were discarded.",
                    false,
                    cx,
                );
            }
            Err(error) => {
                self.message(
                    format!("Could not reload workspace from disk: {error:#}"),
                    true,
                    cx,
                );
            }
        }
    }

    fn merge_and_save(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let db_path = self.data_dir.join("workspace.db");
        match merge_and_save_workspace(
            &mut self.store,
            Some(&db_path),
            &mut self.data,
            &mut self.base_data,
            &mut self.conflict_pending,
            &mut self.stale_after_failed_merge,
        ) {
            MergeOutcome::Merged => {
                self.host_editor = None;
                self.library_editor = None;
                self.sync_settings_inputs(window, cx);
                self.sync_sftp_host_config();
                self.apply_wallpaper_theme_state();
                theme::apply_theme(self.data.preferences.theme_mode, Some(window), cx);
                self.record(
                    None,
                    "workspace.merge",
                    "Merged local pending changes with workspace on disk",
                    "saved",
                );
                self.message("Merged pending changes and saved workspace.", false, cx);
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
        cx.notify();
    }

    pub fn record(&mut self, host: Option<String>, action: &str, detail: &str, outcome: &str) {
        let event = AuditEvent::new(host, action, qoder_ai::redact_context(detail), outcome);
        if let Err(error) = self.store.append_audit(&event) {
            self.notice = format!("Audit could not be saved: {error}");
            self.notice_error = true;
        } else {
            self.audit.insert(0, event);
            self.audit.truncate(200);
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
        let zmodem_dir = std::env::var_os("USERPROFILE")
            .or_else(|| std::env::var_os("HOME"))
            .map(|p| PathBuf::from(p).join("Downloads"));

        let drop_host = host.clone();
        let weak_ws = cx.entity().downgrade();

        terminal.update(cx, |view, cx| {
            view.set_language(lang, cx);
            view.set_twemoji_enabled(twemoji, cx);
            view.set_syntax_highlight_enabled(highlight, cx);
            view.set_default_log_dir(Some(log_dir.clone()));
            view.set_zmodem_download_dir(zmodem_dir);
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
        });
        self.active_session = Some(self.sessions.len() - 1);
        self.page = Page::Terminal;
        self.sync_terminal_visibility(cx);
        self.sync_monitor_target(cx);
        self.sync_monitor_visibility(cx);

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
        let valid: Vec<PathBuf> = paths
            .iter()
            .filter(|p| p.is_file() || p.is_dir())
            .cloned()
            .collect();
        if valid.is_empty() {
            self.message("No valid local files or folders were dropped.", true, cx);
            return;
        }
        let askpass = match self.host_askpass(host) {
            Ok(secret) => secret,
            Err(error) => {
                self.message(
                    format!("Could not load saved password for SFTP upload: {error:#}"),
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
            format!("Uploading {count} dropped item(s) to {host_label}:{target_dir}..."),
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
        let mut remaining = Vec::new();
        let receivers = std::mem::take(&mut self.drop_upload_rx);
        for rx in receivers {
            match rx.try_recv() {
                Ok(res) => {
                    if let Some(err) = res.error {
                        self.record(Some(res.host_id), "sftp.drop_upload", &res.remote_dir, "failed");
                        self.message(
                            format!("Dropped upload to {} failed: {err}", res.host_label),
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
                            format!(
                                "Uploaded {} item(s) to {}:{}",
                                res.uploaded, res.host_label, res.remote_dir
                            ),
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
        let mut remaining = Vec::new();
        let receivers = std::mem::take(&mut self.pending_connects);
        let font_size = self.data.preferences.terminal_font_size;
        for rx in receivers {
            match rx.try_recv() {
                Ok(PendingConnectResult::Telnet { host, result }) => match result {
                    Ok(session) => {
                        let label = host.label.clone();
                        let terminal = cx.new(|cx| TerminalView::from_telnet(session, font_size, cx));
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
                        self.message(format!("Cannot connect Telnet: {error:#}"), true, cx);
                    }
                },
                Ok(PendingConnectResult::Rdp { host, result }) => match result {
                    Ok(handle) => {
                        let pid = handle.pid();
                        let label = host.label.clone();
                        let host_id = host.id.clone();
                        self.rdp_handles.push((host_id.clone(), handle));
                        self.record(
                            Some(host_id),
                            "rdp.launch",
                            &format!("{label} ({}:{})", host.address, host.port),
                            &format!("mstsc pid={pid}"),
                        );
                        self.message(
                            format!("Launched RDP desktop for {label} (PID {pid})."),
                            false,
                            cx,
                        );
                    }
                    Err(error) => {
                        self.record(Some(host.id), "rdp.launch", &host.label, "failed");
                        self.message(format!("Could not launch RDP: {error:#}"), true, cx);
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
        let Some(host) = host else {
            let scrollback = self.data.preferences.terminal_scrollback;
            let font_size = self.data.preferences.terminal_font_size;
            match TerminalSession::local(32, 110, scrollback) {
                Ok(session) => {
                    let terminal = cx.new(|cx| TerminalView::new(session, font_size, cx));
                    self.record(None, "session.open", "Local terminal", "started");
                    self.attach_terminal_tab(None, "Local terminal".into(), terminal, window, cx);
                }
                Err(error) => self.message(format!("Cannot open session: {error:#}"), true, cx),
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
                        self.message(
                            format!("Could not load saved SSH password: {error:#}"),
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
                    Err(error) => self.message(format!("Cannot open SSH session: {error:#}"), true, cx),
                }
            }
            HostProtocol::Serial => {
                let Some(serial_cfg) = &host.serial else {
                    self.message("Serial port configuration is missing for this host.", true, cx);
                    return;
                };
                let params = SerialParams::from_core(serial_cfg);
                match SerialSession::open(&params, 32, 110, scrollback) {
                    Ok(session) => {
                        let label = host.label.clone();
                        let terminal = cx.new(|cx| TerminalView::from_serial(session, font_size, cx));
                        self.record(
                            Some(host.id.clone()),
                            "session.open",
                            &format!("{label} (Serial {})", serial_cfg.port),
                            "opened",
                        );
                        self.attach_terminal_tab(Some(host), label, terminal, window, cx);
                    }
                    Err(error) => {
                        self.message(format!("Cannot open serial port: {error:#}"), true, cx)
                    }
                }
            }
            HostProtocol::Telnet => {
                let (tx, rx) = mpsc::channel();
                self.pending_connects.push(rx);
                let host_clone = host.clone();
                self.message(
                    format!("Connecting Telnet {}:{}...", host.address, host.port),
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
                            self.message(format!("Invalid saved RDP password: {error:#}"), true, cx);
                            return;
                        }
                    },
                    Ok(None) => None,
                    Err(error) => {
                        self.message(
                            format!("Could not load saved RDP password: {error:#}"),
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
                    format!("Launching RDP session for {}...", host.label),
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

    fn close_session(&mut self, index: usize, window: &mut Window, cx: &mut Context<Self>) {
        if index >= self.sessions.len() {
            return;
        }
        let closed_host_id = {
            let tab = &self.sessions[index];
            tab.terminal.update(cx, |view, _| {
                if view.is_recording() {
                    let _ = view.stop_recording();
                }
            });
            tab.host
                .as_ref()
                .filter(|h| h.protocol == HostProtocol::Ssh)
                .map(|h| h.id.clone())
        };

        self.sessions.remove(index);
        if let Some(host_id) = closed_host_id {
            self.stop_auto_tunnels_for_host(&host_id, cx);
        }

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
            self.sessions[active]
                .terminal
                .read(cx)
                .focus_handle()
                .focus(window);
        } else {
            self.page = Page::Hosts;
        }
        self.sync_terminal_visibility(cx);
        self.sync_monitor_target(cx);
        self.sync_monitor_visibility(cx);
        cx.notify();
    }

    fn activate_session(&mut self, index: usize, window: &mut Window, cx: &mut Context<Self>) {
        let previous = self.active_session.replace(index);
        if self.split_session == Some(index) {
            self.split_session = previous.filter(|old| *old != index);
        }
        self.page = Page::Terminal;
        self.sessions[index]
            .terminal
            .read(cx)
            .focus_handle()
            .focus(window);
        self.sync_terminal_visibility(cx);
        self.sync_monitor_target(cx);
        self.sync_monitor_visibility(cx);
        cx.notify();
    }

    fn send_command_to_targets(
        &mut self,
        command: &str,
        snippet_id: Option<&str>,
        cx: &mut Context<Self>,
    ) {
        let trimmed = command.trim();
        if trimmed.is_empty() {
            self.message("Enter a command first.", true, cx);
            return;
        }
        if command
            .chars()
            .any(|c| c.is_control() && !matches!(c, '\n' | '\r' | '\t'))
        {
            self.message(
                "Commands must not contain terminal control characters.",
                true,
                cx,
            );
            return;
        }
        if self.sessions.is_empty() {
            self.message("Open a terminal session before sending a command.", true, cx);
            return;
        }

        if self.broadcast_mode {
            let mut sent = 0usize;
            let mut failed = 0usize;
            for tab in &self.sessions {
                let res = tab
                    .terminal
                    .update(cx, |view, cx| view.send_command_line(command, cx));
                match res {
                    Ok(()) => sent += 1,
                    Err(_) => failed += 1,
                }
            }
            let detail = command_audit_detail(&format!("broadcast ({sent} sessions)"), snippet_id);
            self.record(None, "command.broadcast", &detail, "sent to open sessions");
            if failed > 0 {
                self.message(
                    format!("Broadcast sent to {sent} session(s); {failed} failed."),
                    true,
                    cx,
                );
            } else {
                self.message(format!("Broadcast sent to {sent} session(s)."), false, cx);
            }
        } else if let Some(tab) = self.active_session.and_then(|i| self.sessions.get(i)) {
            let host_id = tab.host.as_ref().map(|h| h.id.clone());
            let label = tab.label.clone();
            match tab
                .terminal
                .update(cx, |view, cx| view.send_command_line(command, cx))
            {
                Ok(()) => {
                    let detail = command_audit_detail(&label, snippet_id);
                    self.record(host_id, "command.send", &detail, "sent to terminal");
                }
                Err(error) => self.message(format!("Command not sent: {error}"), true, cx),
            }
        }
        cx.notify();
    }

    fn send_terminal_command_input(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let cmd = self.terminal_cmd_input.read(cx).value().to_string();
        if cmd.trim().is_empty() {
            return;
        }
        self.send_command_to_targets(&cmd, None, cx);
        self.terminal_cmd_input
            .update(cx, |state, cx| state.set_value("", window, cx));
    }

    pub fn confirm_action(&mut self, window: &mut Window, cx: &mut Context<Self>) {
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
                        format!(
                            "Imported {detail}. Existing records and preferences were preserved. Nothing was connected or executed."
                        ),
                        false,
                        cx,
                    );
                    self.record(None, "workspace.import", &detail, "saved");
                } else {
                    self.data = previous;
                }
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
                            format!(
                                "Host retained because its tunnel could not be stopped: {error}"
                            ),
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
                if self.persist(cx) {
                    self.cleanup_host_credentials(&id);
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
                session_id,
                label,
                command,
                snippet_id,
            } => {
                if let Some(tab) = self.sessions.iter().find(|tab| tab.id == session_id) {
                    let host_id = tab.host.as_ref().map(|host| host.id.clone());
                    let result = tab.terminal.update(cx, |view, _| {
                        view.send(format!("{}\r", command.trim_end()).as_bytes())
                    });
                    match result {
                        Ok(()) => {
                            let detail = command_audit_detail(&label, snippet_id.as_deref());
                            self.record(
                                host_id,
                                "command.send",
                                &detail,
                                "sent to terminal; verify output",
                            );
                            self.message(
                                "Command sent. Check the terminal output before continuing.",
                                false,
                                cx,
                            );
                        }
                        Err(error) => self.message(format!("Command not sent: {error}"), true, cx),
                    }
                } else {
                    self.message(
                        "The selected session is closed. Nothing was executed.",
                        true,
                        cx,
                    );
                }
            }
        }
        cx.notify();
    }

    pub fn request_command(
        &mut self,
        command: String,
        snippet_id: Option<String>,
        cx: &mut Context<Self>,
    ) {
        if command.trim().is_empty() {
            self.message("Enter a command first.", true, cx);
            return;
        }
        if command
            .chars()
            .any(|c| c.is_control() && !matches!(c, '\n' | '\r' | '\t'))
        {
            self.message(
                "Commands must not contain terminal control characters.",
                true,
                cx,
            );
            return;
        }
        if let Some(tab) = self.active_session.and_then(|i| self.sessions.get(i)) {
            let label = tab
                .host
                .as_ref()
                .map(|host| format!("{} · {}:{}", host.label, host.destination(), host.port))
                .unwrap_or_else(|| "LOCAL COMPUTER".into());
            self.confirmation = Some(Confirmation::SendCommand {
                session_id: tab.id.clone(),
                label,
                command,
                snippet_id,
            });
            cx.notify();
        } else {
            self.message(
                "Open a terminal session before sending a command.",
                true,
                cx,
            );
        }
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

    fn download_update_asset(&mut self, url: String, filename: String, cx: &mut Context<Self>) {
        if self.updater_downloading {
            return;
        }
        let dest_dir = std::env::var_os("USERPROFILE")
            .or_else(|| std::env::var_os("HOME"))
            .map(|p| PathBuf::from(p).join("Downloads"))
            .unwrap_or_else(|| self.data_dir.join("updates"));
        let (tx, rx) = mpsc::channel();
        self.updater_dl_rx = Some(rx);
        self.updater_downloading = true;
        self.message(format!("Downloading {filename}..."), false, cx);
        std::thread::spawn(move || {
            let _ = tx.send(updater::download_asset(&url, &dest_dir, &filename));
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
        if let Some(res) = self.updater_dl_rx.as_ref().and_then(|rx| rx.try_recv().ok()) {
            self.updater_dl_rx = None;
            self.updater_downloading = false;
            match res {
                Ok(path) => {
                    self.updater_download_path = Some(path.clone());
                    self.message(
                        format!("Downloaded update asset to {}", path.display()),
                        false,
                        cx,
                    );
                }
                Err(error) => {
                    self.message(format!("Update download failed: {error:#}"), true, cx);
                }
            }
            cx.notify();
        }
    }

    // ------------------------------------------------------------------------
    // Settings Save & Render
    // ------------------------------------------------------------------------

    fn save_all_settings(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let cli = self.setting_cli.read(cx).value().to_string();
        let font = self.setting_font.read(cx).value().to_string();
        let scrollback = self.setting_scrollback.read(cx).value().to_string();
        let log_dir = self.setting_log_dir.read(cx).value().to_string();
        let update_url = self.setting_update_url.read(cx).value().to_string();
        match validate_settings_preferences(
            &self.data.preferences,
            &cli,
            &font,
            &scrollback,
            &log_dir,
            &update_url,
        ) {
            Ok(prefs) => {
                let previous = self.data.preferences.clone();
                self.data.preferences = prefs;
                if self.persist(cx) {
                    self.sync_settings_inputs(window, cx);
                    self.message("Settings saved.", false, cx);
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
        let active_cli_label = active_cli_display_name(
            &prefs.ai_cli_id,
            prefs.effective_ai_cli_executable(),
            &self.assistant.detected_clis,
            lang,
        );
        let is_auto = prefs.ai_cli_id.trim().is_empty() || prefs.ai_cli_id.eq_ignore_ascii_case("auto");
        let is_custom = prefs.ai_cli_id.eq_ignore_ascii_case("custom");
        let wallpaper_label = prefs
            .wallpaper
            .path
            .as_ref()
            .map(|p| p.to_string_lossy().into_owned())
            .unwrap_or_else(|| "None".into());
        let data_dir_str = std::path::absolute(&self.data_dir)
            .unwrap_or_else(|_| self.data_dir.clone())
            .to_string_lossy()
            .into_owned();
        let copy_data_dir = data_dir_str.clone();
        let _ = window;

        let card = || {
            div()
                .flex()
                .flex_col()
                .gap_3()
                .p_5()
                .w_full()
                .rounded_lg()
                .bg(theme::panel())
                .border_1()
                .border_color(theme::border())
        };
        let hint = |t: String| div().text_xs().text_color(theme::muted()).child(t);

        let body = div()
            .flex()
            .flex_col()
            .gap_5()
            .max_w(px(860.))
            // 1. Appearance & Theme + Wallpaper + Language
            .child(
                card()
                    .child(
                        div()
                            .text_lg()
                            .font_weight(FontWeight::SEMIBOLD)
                            .child(tr(lang, "theme.title").to_owned()),
                    )
                    .child(
                        div()
                            .flex()
                            .flex_wrap()
                            .items_center()
                            .gap_2()
                            .child(div().text_xs().text_color(theme::muted()).w(px(140.)).child(tr(lang, "theme.mode").to_owned()))
                            .children(
                                [
                                    (ThemePreference::System, tr(lang, "theme.system")),
                                    (ThemePreference::Dark, tr(lang, "theme.dark")),
                                    (ThemePreference::Light, tr(lang, "theme.light")),
                                ]
                                .into_iter()
                                .enumerate()
                                .map(|(idx, (mode, label))| {
                                    let selected = prefs.theme_mode == mode;
                                    button(("theme-mode", idx), label.to_owned())
                                        .when(selected, |b| {
                                            b.bg(theme::elevated())
                                                .border_color(theme::accent())
                                                .text_color(theme::accent())
                                        })
                                        .on_click(cx.listener(move |this, _, window, cx| {
                                            this.set_theme_preference(mode, window, cx);
                                        }))
                                }),
                            ),
                    )
                    .child(
                        div()
                            .flex()
                            .flex_wrap()
                            .items_center()
                            .gap_2()
                            .child(div().text_xs().text_color(theme::muted()).w(px(140.)).child(tr(lang, "theme.language").to_owned()))
                            .child(
                                button("lang-en", "English")
                                    .when(lang == Lang::En, |b| {
                                        b.bg(theme::elevated())
                                            .border_color(theme::accent())
                                            .text_color(theme::accent())
                                    })
                                    .on_click(cx.listener(|this, _, window, cx| {
                                        this.set_language(Lang::En, window, cx);
                                    })),
                            )
                            .child(
                                button("lang-zh", "简体中文")
                                    .when(lang == Lang::Zh, |b| {
                                        b.bg(theme::elevated())
                                            .border_color(theme::accent())
                                            .text_color(theme::accent())
                                    })
                                    .on_click(cx.listener(|this, _, window, cx| {
                                        this.set_language(Lang::Zh, window, cx);
                                    })),
                            ),
                    )
                    .child(
                        div()
                            .flex()
                            .flex_wrap()
                            .items_center()
                            .gap_2()
                            .child(div().text_xs().text_color(theme::muted()).w(px(140.)).child(tr(lang, "theme.wallpaper").to_owned()))
                            .child(
                                button("choose-wallpaper", tr(lang, "theme.choose_wallpaper").to_owned())
                                    .on_click(cx.listener(|this, _, window, cx| {
                                        this.choose_wallpaper(window, cx);
                                    })),
                            )
                            .when(prefs.wallpaper.path.is_some(), |row| {
                                row.child(
                                    button("clear-wallpaper", tr(lang, "theme.clear_wallpaper").to_owned())
                                        .on_click(cx.listener(|this, _, _, cx| {
                                            this.clear_wallpaper(cx);
                                        })),
                                )
                            })
                            .child(div().text_xs().text_color(theme::muted()).truncate().max_w(px(340.)).child(wallpaper_label)),
                    )
                    .child(
                        div()
                            .flex()
                            .flex_wrap()
                            .items_center()
                            .gap_2()
                            .child(div().text_xs().text_color(theme::muted()).w(px(140.)).child(format!(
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
                                        button(("wp-opacity", idx), format!("{}%", (val * 100.0).round() as i32))
                                            .py_1()
                                            .px_2()
                                            .text_xs()
                                            .when(active, |b| {
                                                b.bg(theme::elevated())
                                                    .border_color(theme::accent())
                                                    .text_color(theme::accent())
                                            })
                                            .on_click(cx.listener(move |this, _, _, cx| {
                                                this.set_wallpaper_opacity(val, cx);
                                            }))
                                    }),
                            ),
                    ),
            )
            // 2. Terminal & Recording
            .child(
                card()
                    .child(
                        div()
                            .text_lg()
                            .font_weight(FontWeight::SEMIBOLD)
                            .child(tr(lang, "nav.terminal").to_owned()),
                    )
                    .child(
                        div()
                            .flex()
                            .gap_4()
                            .child(field(
                                format!("{} (8–32 px)", tr(lang, "terminal.font_size")),
                                &self.setting_font,
                            ))
                            .child(field(
                                format!("{} (100–100000)", tr(lang, "terminal.scrollback")),
                                &self.setting_scrollback,
                            )),
                    )
                    .child(
                        div()
                            .flex()
                            .flex_wrap()
                            .gap_2()
                            .child(
                                button(
                                    "toggle-pref-twemoji",
                                    format!(
                                        "{} {}",
                                        if prefs.terminal_twemoji { "☑" } else { "☐" },
                                        tr(lang, "terminal.twemoji")
                                    ),
                                )
                                .when(prefs.terminal_twemoji, |b| {
                                    b.border_color(theme::accent()).text_color(theme::accent())
                                })
                                .on_click(cx.listener(|this, _, _, cx| {
                                    this.toggle_bool_pref(
                                        |p| p.terminal_twemoji = !p.terminal_twemoji,
                                        |ws, cx| {
                                            let en = ws.data.preferences.terminal_twemoji;
                                            for tab in &ws.sessions {
                                                tab.terminal.update(cx, |v, cx| v.set_twemoji_enabled(en, cx));
                                            }
                                        },
                                        cx,
                                    );
                                })),
                            )
                            .child(
                                button(
                                    "toggle-pref-highlight",
                                    format!(
                                        "{} {}",
                                        if prefs.terminal_syntax_highlight { "☑" } else { "☐" },
                                        tr(lang, "terminal.syntax_highlight")
                                    ),
                                )
                                .when(prefs.terminal_syntax_highlight, |b| {
                                    b.border_color(theme::accent()).text_color(theme::accent())
                                })
                                .on_click(cx.listener(|this, _, _, cx| {
                                    this.toggle_bool_pref(
                                        |p| p.terminal_syntax_highlight = !p.terminal_syntax_highlight,
                                        |ws, cx| {
                                            let en = ws.data.preferences.terminal_syntax_highlight;
                                            for tab in &ws.sessions {
                                                tab.terminal.update(cx, |v, cx| {
                                                    v.set_syntax_highlight_enabled(en, cx)
                                                });
                                            }
                                        },
                                        cx,
                                    );
                                })),
                            )
                            .child(
                                button(
                                    "toggle-pref-autorecord",
                                    format!(
                                        "{} {}",
                                        if prefs.auto_record_logs { "☑" } else { "☐" },
                                        tr(lang, "terminal.auto_record")
                                    ),
                                )
                                .when(prefs.auto_record_logs, |b| {
                                    b.border_color(theme::accent()).text_color(theme::accent())
                                })
                                .on_click(cx.listener(|this, _, _, cx| {
                                    this.toggle_bool_pref(
                                        |p| p.auto_record_logs = !p.auto_record_logs,
                                        |_, _| {},
                                        cx,
                                    );
                                })),
                            ),
                    )
                    .child(
                        div()
                            .flex()
                            .items_end()
                            .gap_2()
                            .child(
                                div()
                                    .flex_1()
                                    .min_w_0()
                                    .child(field(tr(lang, "terminal.log_dir").to_owned(), &self.setting_log_dir)),
                            )
                            .child(
                                button("choose-log-dir", "...").on_click(cx.listener(|this, _, window, cx| {
                                    let field_ref = this.setting_log_dir.downgrade();
                                    let selected = pick_path(cx, "Select session log directory", true);
                                    cx.spawn_in(window, async move |_, cx| {
                                        if let Ok(Some(path)) = selected.await {
                                            let _ = field_ref.update_in(cx, |s, w, cx| {
                                                s.set_value(path.to_string_lossy().into_owned(), w, cx);
                                            });
                                        }
                                    })
                                    .detach();
                                })),
                            ),
                    ),
            )
            // 3. Tray & Multi-Window
            .child(
                card()
                    .child(
                        div()
                            .text_lg()
                            .font_weight(FontWeight::SEMIBOLD)
                            .child(tr(lang, "window.tray_keep_alive").to_owned()),
                    )
                    .child(
                        div()
                            .flex()
                            .flex_wrap()
                            .items_center()
                            .gap_3()
                            .child(
                                button(
                                    "toggle-tray-keep-alive",
                                    format!(
                                        "{} {}",
                                        if prefs.tray_keep_alive { "☑" } else { "☐" },
                                        tr(lang, "window.tray_keep_alive")
                                    ),
                                )
                                .when(prefs.tray_keep_alive, |b| {
                                    b.border_color(theme::accent()).text_color(theme::accent())
                                })
                                .on_click(cx.listener(|this, _, _, cx| {
                                    this.toggle_bool_pref(
                                        |p| p.tray_keep_alive = !p.tray_keep_alive,
                                        |_, _| {},
                                        cx,
                                    );
                                })),
                            )
                            .child(
                                button("settings-new-window", format!("{} (Ctrl+Shift+N)", tr(lang, "window.new_window")))
                                    .on_click(cx.listener(|this, _, _, cx| this.open_new_window(cx))),
                            ),
                    )
                    .child(hint(
                        "Ctrl+Shift+N · New Window   Ctrl+Shift+F · Hosts   Ctrl+Shift+T · Local Terminal   Ctrl+Shift+A · AI Assistant".into(),
                    )),
            )
            // 4. AI CLI Provider
            .child(
                card()
                    .child(
                        div()
                            .flex()
                            .items_center()
                            .justify_between()
                            .child(
                                div()
                                    .text_lg()
                                    .font_weight(FontWeight::SEMIBOLD)
                                    .child(tr(lang, "ai.cli_selector").to_owned()),
                            )
                            .child(
                                button(
                                    "settings-rescan-clis",
                                    if self.assistant.scanning_clis {
                                        "Scanning...".to_owned()
                                    } else {
                                        tr(lang, "common.refresh").to_owned()
                                    },
                                )
                                .on_click(cx.listener(|this, _, _, cx| this.scan_ai_clis(cx))),
                            ),
                    )
                    .child(hint(format!("Active: {active_cli_label}")))
                    .child(
                        div()
                            .flex()
                            .flex_wrap()
                            .gap_2()
                            .child(
                                button("settings-cli-auto", tr(lang, "ai.cli_auto").to_owned())
                                    .when(is_auto, |b| {
                                        b.bg(theme::elevated())
                                            .border_color(theme::accent())
                                            .text_color(theme::accent())
                                    })
                                    .on_click(cx.listener(|this, _, window, cx| {
                                        this.select_ai_cli("auto".into(), None, window, cx);
                                    })),
                            )
                            .children(self.assistant.detected_clis.iter().enumerate().map(|(idx, cli)| {
                                let id = cli.id.clone();
                                let selected = prefs.ai_cli_id.eq_ignore_ascii_case(&id);
                                let text = match &cli.version {
                                    Some(v) => format!("{} ({v})", cli.display_name),
                                    None => cli.display_name.clone(),
                                };
                                button(("settings-cli-item", idx), text)
                                    .when(selected, |b| {
                                        b.bg(theme::elevated())
                                            .border_color(theme::accent())
                                            .text_color(theme::accent())
                                    })
                                    .on_click(cx.listener(move |this, _, window, cx| {
                                        this.select_ai_cli(id.clone(), None, window, cx);
                                    }))
                            }))
                            .child(
                                button("settings-cli-custom", tr(lang, "ai.cli_custom").to_owned())
                                    .when(is_custom, |b| {
                                        b.bg(theme::elevated())
                                            .border_color(theme::accent())
                                            .text_color(theme::accent())
                                    })
                                    .on_click(cx.listener(|this, _, window, cx| {
                                        this.choose_custom_ai_cli(window, cx);
                                    })),
                            ),
                    )
                    .child(
                        div()
                            .flex()
                            .items_end()
                            .gap_2()
                            .child(
                                div()
                                    .flex_1()
                                    .min_w_0()
                                    .child(field(tr(lang, "ai.cli_executable").to_owned(), &self.setting_cli)),
                            )
                            .child(
                                button("choose-custom-cli-path", "...").on_click(cx.listener(
                                    |this, _, window, cx| this.choose_custom_ai_cli(window, cx),
                                )),
                            ),
                    ),
            )
            // 5. Built-in Version Updater
            .child(
                card()
                    .child(
                        div()
                            .flex()
                            .items_center()
                            .justify_between()
                            .child(
                                div()
                                    .text_lg()
                                    .font_weight(FontWeight::SEMIBOLD)
                                    .child(tr(lang, "updater.title").to_owned()),
                            )
                            .child(badge(
                                format!("{}: v{}", tr(lang, "updater.current_version"), env!("CARGO_PKG_VERSION")),
                                theme::muted(),
                            )),
                    )
                    .child(
                        div()
                            .flex()
                            .items_end()
                            .gap_2()
                            .child(
                                div()
                                    .flex_1()
                                    .min_w_0()
                                    .child(field(tr(lang, "updater.repo_url").to_owned(), &self.setting_update_url)),
                            )
                            .child(
                                primary(
                                    "check-updates-btn",
                                    if self.updater_checking {
                                        tr(lang, "updater.checking").to_owned()
                                    } else {
                                        tr(lang, "updater.check").to_owned()
                                    },
                                )
                                .on_click(cx.listener(|this, _, _, cx| this.check_updates(cx))),
                            ),
                    )
                    .when_some(self.updater_outcome.as_ref(), |box_div, outcome| match outcome {
                        Ok(UpdateCheckOutcome::UpToDate { latest, .. }) => box_div.child(
                            div()
                                .flex()
                                .flex_wrap()
                                .items_center()
                                .gap_3()
                                .p_3()
                                .rounded_md()
                                .bg(theme::background())
                                .child(badge(tr(lang, "updater.up_to_date").to_owned(), theme::green()))
                                .child(hint(format!(
                                    "{}: {}",
                                    tr(lang, "updater.latest_version"),
                                    latest.tag_name
                                )))
                                .child(button("open-latest-page", "Open Release").on_click({
                                    let url = latest.html_url.clone();
                                    cx.listener(move |this, _, _, cx| {
                                        if let Err(err) = updater::open_url_in_browser(&url) {
                                            this.message(format!("{err:#}"), true, cx);
                                        }
                                    })
                                })),
                        ),
                        Ok(UpdateCheckOutcome::UpdateAvailable { latest, .. }) => {
                            let release_url = latest.html_url.clone();
                            box_div.child(
                                div()
                                    .flex()
                                    .flex_col()
                                    .gap_2()
                                    .p_3()
                                    .rounded_md()
                                    .bg(theme::background())
                                    .border_1()
                                    .border_color(theme::accent())
                                    .child(
                                        div()
                                            .flex()
                                            .items_center()
                                            .gap_2()
                                            .child(badge(tr(lang, "updater.available").to_owned(), theme::amber()))
                                            .child(
                                                div()
                                                    .font_weight(FontWeight::SEMIBOLD)
                                                    .child(format!("{} ({})", latest.name, latest.tag_name)),
                                            )
                                            .child(div().flex_1())
                                            .child(button("open-update-release", "Open Release").on_click(
                                                cx.listener(move |this, _, _, cx| {
                                                    if let Err(err) = updater::open_url_in_browser(&release_url) {
                                                        this.message(format!("{err:#}"), true, cx);
                                                    }
                                                }),
                                            )),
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
                                        inner.child(
                                            div()
                                                .flex()
                                                .flex_wrap()
                                                .gap_2()
                                                .children(latest.assets.iter().enumerate().map(
                                                    |(idx, asset)| {
                                                        let url = asset.download_url.clone();
                                                        let name = asset.name.clone();
                                                        primary(
                                                            ("dl-asset", idx),
                                                            format!("{} · {name}", tr(lang, "updater.download")),
                                                        )
                                                        .on_click(cx.listener(move |this, _, _, cx| {
                                                            this.download_update_asset(
                                                                url.clone(),
                                                                name.clone(),
                                                                cx,
                                                            );
                                                        }))
                                                    },
                                                )),
                                        )
                                    }),
                            )
                        }
                        Err(err) => box_div.child(
                            div()
                                .text_xs()
                                .text_color(theme::red())
                                .child(format!("{}: {err}", tr(lang, "updater.error"))),
                        ),
                    })
                    .when_some(self.updater_download_path.as_ref(), |box_div, path| {
                        box_div.child(hint(format!("Downloaded: {}", path.display())))
                    }),
            )
            // 6. Local Workspace & Save Bar
            .child(
                card()
                    .child(
                        div()
                            .text_lg()
                            .font_weight(FontWeight::SEMIBOLD)
                            .child("Local workspace"),
                    )
                    .child(div().font_family("Consolas").text_xs().child(data_dir_str))
                    .child(
                        button("copy-data-dir", "Copy directory path").on_click(cx.listener(
                            move |this, _, _, cx| {
                                cx.write_to_clipboard(ClipboardItem::new_string(copy_data_dir.clone()));
                                this.message("Data directory path copied.", false, cx);
                            },
                        )),
                    ),
            )
            .child(
                div()
                    .flex()
                    .gap_3()
                    .justify_end()
                    .child(button("reset-settings-form", tr(lang, "common.cancel").to_owned()).on_click(
                        cx.listener(|this, _, window, cx| {
                            this.sync_settings_inputs(window, cx);
                            cx.notify();
                        }),
                    ))
                    .child(
                        primary("save-settings", tr(lang, "common.save").to_owned()).on_click(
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
                    .p_6()
                    .border_b_1()
                    .border_color(theme::border())
                    .child(section_title(
                        tr(lang, "nav.settings").to_owned(),
                        tr(lang, "theme.title").to_owned(),
                    )),
            )
            .child(
                div()
                    .id("settings-scroll")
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
        marker: IconName,
        page: Page,
        cx: &mut Context<Self>,
    ) -> Stateful<Div> {
        let selected = self.page == page;
        div()
            .id(id)
            .flex()
            .items_center()
            .gap_3()
            .px_3()
            .py_2p5()
            .rounded_md()
            .cursor_pointer()
            .bg(if selected {
                theme::elevated()
            } else {
                theme::sidebar()
            })
            .text_color(if selected {
                theme::text()
            } else {
                theme::muted()
            })
            .hover(|style| style.bg(theme::elevated()))
            .child(
                div()
                    .w_5()
                    .text_center()
                    .text_color(if selected {
                        theme::accent()
                    } else {
                        theme::muted()
                    })
                    .child(Icon::new(marker).size_4()),
            )
            .child(label.into())
            .on_click(cx.listener(move |this, _, _, cx| {
                this.page = page;
                this.host_editor = None;
                this.library_editor = None;
                this.sync_terminal_visibility(cx);
                this.sync_monitor_visibility(cx);
                cx.notify();
            }))
    }

    fn render_sidebar(&self, cx: &mut Context<Self>) -> Div {
        let lang = self.lang();
        div()
            .flex()
            .flex_col()
            .w(px(220.))
            .flex_shrink_0()
            .h_full()
            .bg(theme::sidebar())
            .border_r_1()
            .border_color(theme::border())
            .p_4()
            .gap_1p5()
            .child(
                div()
                    .flex()
                    .items_center()
                    .gap_3()
                    .py_3()
                    .mb_2()
                    .child(
                        div()
                            .bg(theme::accent())
                            .text_color(rgb(0xffffff))
                            .rounded_lg()
                            .p_2()
                            .font_weight(FontWeight::BOLD)
                            .child(">_"),
                    )
                    .child(
                        div()
                            .flex()
                            .flex_col()
                            .child(
                                div()
                                    .text_lg()
                                    .font_weight(FontWeight::SEMIBOLD)
                                    .child("Qshell"),
                            )
                            .child(
                                div()
                                    .text_xs()
                                    .text_color(theme::muted())
                                    .child("AI SSH WORKSPACE"),
                            ),
                    ),
            )
            .child(self.nav("nav-hosts", tr(lang, "nav.hosts").to_owned(), IconName::LayoutDashboard, Page::Hosts, cx))
            .child(self.nav("nav-keys", tr(lang, "nav.keys").to_owned(), IconName::CircleUser, Page::Keys, cx))
            .child(self.nav("nav-snippets", tr(lang, "nav.snippets").to_owned(), IconName::SquareTerminal, Page::Snippets, cx))
            .child(self.nav("nav-forwards", tr(lang, "nav.tunnels").to_owned(), IconName::Replace, Page::Forwards, cx))
            .child(self.nav("nav-monitor", tr(lang, "nav.monitor").to_owned(), IconName::ChartPie, Page::Monitor, cx))
            .child(self.nav("nav-audit", tr(lang, "nav.audit").to_owned(), IconName::BookOpen, Page::Activity, cx))
            .child(
                div()
                    .mt_4()
                    .px_3()
                    .py_1()
                    .text_xs()
                    .text_color(theme::muted())
                    .child("GROUPS"),
            )
            .children(self.data.groups.iter().enumerate().map(|(index, group)| {
                let group = group.clone();
                div()
                    .id(("group", index))
                    .px_3()
                    .py_1p5()
                    .rounded_md()
                    .cursor_pointer()
                    .text_color(theme::muted())
                    .hover(|s| s.bg(theme::elevated()))
                    .child(format!("□   {group}"))
                    .on_click(cx.listener(move |this, _, _, cx| {
                        this.group_filter = Some(group.clone());
                        this.page = Page::Hosts;
                        this.sync_terminal_visibility(cx);
                        this.sync_monitor_visibility(cx);
                        cx.notify();
                    }))
            }))
            .child(div().flex_1())
            .child(
                button("ai-sidebar", format!("✦  {}", tr(lang, "nav.assistant")))
                    .text_color(theme::accent())
                    .on_click(cx.listener(|this, _, _, cx| {
                        this.ai_visible = !this.ai_visible;
                        cx.notify();
                    })),
            )
            .child(self.nav("nav-settings", tr(lang, "nav.settings").to_owned(), IconName::Settings2, Page::Settings, cx))
    }

    fn render_tabs(&self, cx: &mut Context<Self>) -> Div {
        let lang = self.lang();
        div()
            .flex()
            .items_center()
            .gap_1()
            .h(px(48.))
            .px_3()
            .bg(theme::sidebar())
            .border_b_1()
            .border_color(theme::border())
            .child(
                button("vault-tab", tr(lang, "nav.hosts").to_owned())
                    .bg(if !matches!(self.page, Page::Terminal | Page::Sftp | Page::Monitor) {
                        theme::elevated()
                    } else {
                        theme::sidebar()
                    })
                    .on_click(cx.listener(|this, _, _, cx| {
                        this.page = Page::Hosts;
                        this.sync_terminal_visibility(cx);
                        this.sync_monitor_visibility(cx);
                        cx.notify();
                    })),
            )
            .child(
                button("sftp-tab", tr(lang, "nav.files").to_owned())
                    .bg(if self.page == Page::Sftp {
                        theme::elevated()
                    } else {
                        theme::sidebar()
                    })
                    .on_click(cx.listener(|this, _, _, cx| {
                        this.page = Page::Sftp;
                        this.sync_terminal_visibility(cx);
                        this.sync_monitor_visibility(cx);
                        cx.notify();
                    })),
            )
            .child(
                button("monitor-tab", tr(lang, "nav.monitor").to_owned())
                    .bg(if self.page == Page::Monitor {
                        theme::elevated()
                    } else {
                        theme::sidebar()
                    })
                    .on_click(cx.listener(|this, _, _, cx| {
                        this.page = Page::Monitor;
                        this.sync_terminal_visibility(cx);
                        this.sync_monitor_target(cx);
                        this.sync_monitor_visibility(cx);
                        cx.notify();
                    })),
            )
            .children(self.sessions.iter().enumerate().map(|(index, tab)| {
                div()
                    .id(("tab", index))
                    .flex()
                    .items_center()
                    .gap_2p5()
                    .px_3()
                    .py_1p5()
                    .rounded_md()
                    .cursor_pointer()
                    .bg(
                        if self.page == Page::Terminal && self.active_session == Some(index) {
                            theme::elevated()
                        } else {
                            theme::sidebar()
                        },
                    )
                    .child(div().text_color(theme::accent()).child(">_"))
                    .child(div().text_sm().child(tab.label.clone()))
                    .child(
                        div()
                            .id(("close-tab", index))
                            .px_1()
                            .text_color(theme::muted())
                            .child("×")
                            .on_click(cx.listener(move |this, _, window, cx| {
                                cx.stop_propagation();
                                this.close_session(index, window, cx);
                            })),
                    )
                    .on_click(cx.listener(move |this, _, window, cx| {
                        this.activate_session(index, window, cx);
                    }))
            }))
            .child(
                button("new-terminal", "+")
                    .on_click(cx.listener(|this, _, window, cx| this.connect(None, window, cx))),
            )
            .child(div().flex_1())
            .child(
                button(
                    "quick-lang-toggle",
                    if lang == Lang::En { "EN / 中文" } else { "中文 / EN" },
                )
                .py_1()
                .px_2()
                .text_xs()
                .on_click(cx.listener(|this, _, window, cx| {
                    let next = this.lang().toggle();
                    this.set_language(next, window, cx);
                })),
            )
            .child(
                button("new-window-tab-btn", "+ Win")
                    .py_1()
                    .px_2()
                    .text_xs()
                    .on_click(cx.listener(|this, _, _, cx| this.open_new_window(cx))),
            )
            .child(
                button("ai-toggle", format!("✦  {}", tr(lang, "nav.assistant")))
                    .text_color(theme::accent())
                    .on_click(cx.listener(|this, _, _, cx| {
                        this.ai_visible = !this.ai_visible;
                        cx.notify();
                    })),
            )
    }

    fn render_terminal(&self, cx: &mut Context<Self>) -> Div {
        let lang = self.lang();
        let mut body = div().flex().flex_col().size_full();
        if let Some(index) = self.active_session
            && let Some(tab) = self.sessions.get(index)
        {
            let term = tab.terminal.read(cx);
            let proto = term.protocol_label();
            let recording = term.is_recording();
            let twemoji_on = term.twemoji_enabled();
            let highlight_on = term.syntax_highlight_enabled();
            let session_count = self.sessions.len();
            let tab_label = tab.label.clone();

            body = body
                // Terminal Header Bar
                .child(
                    div()
                        .flex()
                        .flex_wrap()
                        .items_center()
                        .gap_2()
                        .px_4()
                        .py_2()
                        .border_b_1()
                        .border_color(theme::border())
                        .child(badge(proto, theme::green()))
                        .child(
                            button(
                                "term-record-toggle",
                                if recording {
                                    format!("● {}", tr(lang, "terminal.recording_active"))
                                } else {
                                    tr(lang, "terminal.export_log").to_owned()
                                },
                            )
                            .py_1()
                            .px_2()
                            .text_xs()
                            .when(recording, |b| {
                                b.border_color(theme::red()).text_color(theme::red())
                            })
                            .on_click(cx.listener(move |this, _, _, cx| {
                                let log_dir = this.default_log_dir();
                                if let Some(active) =
                                    this.active_session.and_then(|i| this.sessions.get(i))
                                {
                                    let res = active.terminal.update(cx, |view, _| {
                                        if view.is_recording() {
                                            view.stop_recording()
                                        } else {
                                            let _ = std::fs::create_dir_all(&log_dir);
                                            let path = log_dir
                                                .join(make_session_log_filename(&tab_label));
                                            view.start_recording(path)
                                        }
                                    });
                                    if let Err(err) = res {
                                        this.message(
                                            format!("Recording error: {err:#}"),
                                            true,
                                            cx,
                                        );
                                    }
                                    cx.notify();
                                }
                            })),
                        )
                        .child(
                            button("term-twemoji-toggle", "Emoji")
                                .py_1()
                                .px_2()
                                .text_xs()
                                .when(twemoji_on, |b| {
                                    b.bg(theme::elevated())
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
                            button("term-highlight-toggle", "Highlight")
                                .py_1()
                                .px_2()
                                .text_xs()
                                .when(highlight_on, |b| {
                                    b.bg(theme::elevated())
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
                        .child(div().flex_1())
                        .child(
                            button("term-monitor-drawer", tr(lang, "nav.monitor").to_owned())
                                .py_1()
                                .px_2()
                                .text_xs()
                                .when(self.monitor_drawer_visible, |b| {
                                    b.bg(theme::elevated())
                                        .border_color(theme::accent())
                                        .text_color(theme::accent())
                                })
                                .on_click(cx.listener(|this, _, _, cx| {
                                    this.monitor_drawer_visible = !this.monitor_drawer_visible;
                                    this.sync_monitor_target(cx);
                                    this.sync_monitor_visibility(cx);
                                    cx.notify();
                                })),
                        )
                        .child(
                            button("split", "Split view")
                                .py_1()
                                .px_2()
                                .text_xs()
                                .on_click(cx.listener(|this, _, _, cx| {
                                    this.split_session = if this.split_session.is_some() {
                                        None
                                    } else {
                                        (0..this.sessions.len())
                                            .find(|i| Some(*i) != this.active_session)
                                    };
                                    if this.split_session.is_none() && this.sessions.len() < 2 {
                                        this.message(
                                            "Open a second session to split the workspace.",
                                            false,
                                            cx,
                                        );
                                    }
                                    this.sync_terminal_visibility(cx);
                                    cx.notify();
                                })),
                        ),
                )
                // Quick Command Bar (1-click snippet pills)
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
                                    .text_xs()
                                    .text_color(theme::muted())
                                    .child(format!("{}:", tr(lang, "snippet.title"))),
                            )
                            .children(self.data.snippets.iter().enumerate().map(|(idx, snip)| {
                                let cmd = snip.command.clone();
                                let snip_id = snip.id.clone();
                                button(("quick-cmd", idx), snip.name.clone())
                                    .py_0p5()
                                    .px_2()
                                    .text_xs()
                                    .on_click(cx.listener(move |this, _, _, cx| {
                                        this.send_command_to_targets(&cmd, Some(&snip_id), cx);
                                    }))
                            })),
                    )
                })
                // Terminal Viewport(s) + Optional Resource Monitor Drawer
                .child(
                    div()
                        .flex()
                        .flex_1()
                        .min_h_0()
                        .child(div().flex_1().min_w_0().child(tab.terminal.clone()))
                        .when_some(
                            self.split_session.and_then(|i| self.sessions.get(i)),
                            |body, other| {
                                body.child(
                                    div()
                                        .flex_1()
                                        .min_w_0()
                                        .border_l_1()
                                        .border_color(theme::border())
                                        .child(other.terminal.clone()),
                                )
                            },
                        )
                        .when(self.monitor_drawer_visible, |body| {
                            body.child(
                                div()
                                    .w(px(520.))
                                    .flex_shrink_0()
                                    .h_full()
                                    .border_l_1()
                                    .border_color(theme::border())
                                    .child(self.monitor.clone()),
                            )
                        }),
                )
                // Bottom Command Input + Broadcast Bar
                .child(
                    div()
                        .flex()
                        .items_center()
                        .gap_2()
                        .px_4()
                        .py_2()
                        .bg(theme::sidebar())
                        .border_t_1()
                        .border_color(theme::border())
                        .child(
                            button(
                                "toggle-broadcast",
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
                            .py_1()
                            .px_2()
                            .text_xs()
                            .when(self.broadcast_mode, |b| {
                                b.bg(theme::elevated())
                                    .border_color(theme::amber())
                                    .text_color(theme::amber())
                            })
                            .on_click(cx.listener(|this, _, _, cx| {
                                this.broadcast_mode = !this.broadcast_mode;
                                cx.notify();
                            })),
                        )
                        .child(div().flex_1().min_w_0().child(Input::new(&self.terminal_cmd_input)))
                        .child(
                            primary("send-bottom-cmd", tr(lang, "ai.send").to_owned())
                                .py_1()
                                .px_3()
                                .on_click(cx.listener(|this, _, window, cx| {
                                    this.send_terminal_command_input(window, cx);
                                })),
                        ),
                );
        }
        body
    }

    fn render_confirmation(&self, action: &Confirmation, cx: &mut Context<Self>) -> Div {
        let lang = self.lang();
        let (title, description) = match action {
            Confirmation::ImportWorkspace { source, import } => (
                "Import workspace records?",
                import_confirmation_description(source, import),
            ),
            Confirmation::SendCommand { label, command, .. } => (
                "Review before execution",
                format!(
                    "Target: {label}\n\n{command}\n\nThis sends the exact command to the selected terminal. Confirm it is at a shell prompt. Commands may change or delete remote data; AI output is not trusted."
                ),
            ),
            Confirmation::DeleteHost(_) => (
                "Remove host?",
                "This removes the saved host, its forwarding definitions, and its saved password, and stops their owned tunnels. It does not delete anything on the server.".into(),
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
                    .gap_5()
                    .bg(theme::panel())
                    .border_1()
                    .border_color(theme::border())
                    .rounded_xl()
                    .child(
                        div()
                            .text_xl()
                            .font_weight(FontWeight::SEMIBOLD)
                            .child(title),
                    )
                    .child(
                        div()
                            .id("confirmation-text")
                            .overflow_y_scroll()
                            .text_sm()
                            .child(description),
                    )
                    .child(
                        div()
                            .flex()
                            .gap_3()
                            .justify_end()
                            .child(
                                button("cancel-confirm", tr(lang, "common.cancel").to_owned())
                                    .on_click(cx.listener(|this, _, _, cx| {
                                        this.confirmation = None;
                                        cx.notify();
                                    })),
                            )
                            .child(
                                primary("accept-confirm", tr(lang, "common.confirm").to_owned())
                                    .on_click(cx.listener(|this, _, window, cx| {
                                        this.confirm_action(window, cx)
                                    })),
                            ),
                    ),
            )
    }
}

impl Render for Workspace {
    fn render(&mut self, window: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        self.poll_pending_connects(window, cx);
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
            Page::Terminal => self.render_terminal(cx).into_any_element(),
            Page::Sftp => self.render_files(window, cx).into_any_element(),
            Page::Monitor => self.monitor.clone().into_any_element(),
            Page::Settings => self.render_settings(window, cx).into_any_element(),
            _ => self.render_library(window, cx).into_any_element(),
        };

        div()
            .relative()
            .size_full()
            .flex()
            .flex_col()
            .bg(theme::solid_background())
            .text_color(theme::text())
            .font_family("Segoe UI")
            .text_sm()
            .id("workspace")
            .track_focus(&self.focus)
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
            .child(self.render_tabs(cx))
            .when(!self.notice.is_empty(), |body| {
                body.child(
                    div()
                        .mx_4()
                        .mt_2()
                        .p_3()
                        .rounded_lg()
                        .border_1()
                        .border_color(if self.notice_error {
                            theme::red()
                        } else {
                            theme::border()
                        })
                        .bg(theme::elevated())
                        .flex()
                        .gap_3()
                        .items_start()
                        .child(
                            div()
                                .id("notice-text")
                                .flex_1()
                                .min_w_0()
                                .max_h(px(160.))
                                .overflow_y_scroll()
                                .child(self.notice.clone()),
                        )
                        .when(self.conflict_pending.is_some(), |banner| {
                            banner
                                .child(
                                    button("reload-conflict", "Reload from disk")
                                        .flex_shrink_0()
                                        .on_click(cx.listener(|this, _, window, cx| {
                                            this.reload_from_disk(window, cx);
                                        })),
                                )
                                .child(
                                    primary("merge-conflict", "Merge & save")
                                        .flex_shrink_0()
                                        .on_click(cx.listener(|this, _, window, cx| {
                                            this.merge_and_save(window, cx);
                                        })),
                                )
                        })
                        .child(button("dismiss-notice", "×").flex_shrink_0().on_click(
                            cx.listener(|this, _, _, cx| {
                                this.notice.clear();
                                cx.notify();
                            }),
                        )),
                )
            })
            .child(
                div()
                    .flex()
                    .flex_1()
                    .min_h_0()
                    .when(
                        !matches!(self.page, Page::Terminal | Page::Sftp | Page::Monitor),
                        |body| body.child(self.render_sidebar(cx)),
                    )
                    .child(div().flex_1().min_w_0().h_full().child(content))
                    .when(self.ai_visible, |body| {
                        body.child(self.render_assistant(window, cx))
                    }),
            )
            .child(
                div()
                    .flex()
                    .items_center()
                    .gap_3()
                    .px_4()
                    .h(px(28.))
                    .bg(theme::sidebar())
                    .border_t_1()
                    .border_color(theme::border())
                    .text_xs()
                    .text_color(theme::muted())
                    .child(badge("LOCAL VAULT", theme::accent()))
                    .child(format!(
                        "{} hosts  ·  {} sessions",
                        self.data.hosts.len(),
                        self.sessions.len()
                    ))
                    .child(div().flex_1())
                    .child(format!("Qshell v{}", env!("CARGO_PKG_VERSION"))),
            )
            .when_some(self.confirmation.clone(), |body, action| {
                body.child(self.render_confirmation(&action, cx))
            })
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
        Confirmation, MergeOutcome, Page, PersistOutcome, active_after_close, command_audit_detail,
        import_confirmation_description, is_terminal_visible, make_session_log_filename,
        merge_and_save_workspace, persist_workspace, validate_settings_preferences,
    };
    use core_model::{AuditEvent, Host, Preferences, WorkspaceData};
    use std::{path::PathBuf, prelude::v1::test};
    use workspace_store::{Store, WorkspaceImport};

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
            session_id: "s1".into(),
            label: "Prod · deploy@10.0.0.5:22".into(),
            command: command.into(),
            snippet_id: Some("snip-42".into()),
        };
        if let Confirmation::SendCommand {
            label, snippet_id, ..
        } = &snippet_confirm
        {
            let detail = command_audit_detail(label, snippet_id.as_deref());
            let event = AuditEvent::new(
                Some("h1".into()),
                "command.send",
                qoder_ai::redact_context(&detail),
                "sent to terminal; verify output",
            );
            store.append_audit(&event).unwrap();
        }

        let reviewed_confirm = Confirmation::SendCommand {
            session_id: "s2".into(),
            label: "LOCAL COMPUTER".into(),
            command: command.into(),
            snippet_id: None,
        };
        if let Confirmation::SendCommand {
            label, snippet_id, ..
        } = &reviewed_confirm
        {
            let detail = command_audit_detail(label, snippet_id.as_deref());
            let event = AuditEvent::new(
                None,
                "command.send",
                qoder_ai::redact_context(&detail),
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
        assert_eq!(
            pending_b.as_ref().unwrap().hosts[0].address,
            "10.0.0.30"
        );
        assert!(matches!(
            persist_workspace(&mut store_b, &data_b, &mut base_b, &mut pending_b, stale_b),
            PersistOutcome::Conflict(_)
        ));
        assert_eq!(store_a.load().unwrap().hosts[0].address, "10.0.0.20");
    }

    #[test]
    fn terminal_visibility_only_marks_active_and_split_on_terminal_page() {
        assert!(is_terminal_visible(Page::Terminal, Some(0), Some(2), 0));
        assert!(!is_terminal_visible(Page::Terminal, Some(0), Some(2), 1));
        assert!(is_terminal_visible(Page::Terminal, Some(0), Some(2), 2));
        assert!(!is_terminal_visible(Page::Hosts, Some(0), Some(2), 0));
        assert!(!is_terminal_visible(Page::Sftp, Some(0), Some(2), 2));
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
    }

    #[test]
    fn settings_validation_accepts_valid_inputs_and_rejects_bad_urls() {
        let prev = Preferences::default();
        let ok = validate_settings_preferences(
            &prev,
            "claude",
            "15",
            "20000",
            "",
            "http://192.168.3.100:3300/lqy/Qshell",
        )
        .unwrap();
        assert_eq!(ok.terminal_font_size, 15.0);
        assert_eq!(ok.terminal_scrollback, 20000);
        assert!(
            validate_settings_preferences(&prev, "claude", "14", "10000", "", "ftp://bad/url")
                .is_err()
        );
    }

    #[test]
    fn session_log_filename_sanitizes_characters() {
        let name = make_session_log_filename("Prod / Web:22");
        assert!(name.starts_with("Prod___Web_22-"));
        assert!(name.ends_with(".log"));
    }
}
