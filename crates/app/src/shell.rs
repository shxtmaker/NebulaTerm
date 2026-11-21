use crate::{
    assistant::AssistantState, files::FilesState, hosts::HostEditor, library::LibraryEditor,
    terminal::TerminalView, theme, widgets::*,
};
use core_model::{AuditEvent, Host, WorkspaceData};
use gpui::{prelude::*, *};
use gpui_component::{Icon, IconName, input::InputState};
use std::path::PathBuf;
use workspace_store::Store;

actions!(
    workspace,
    [
        FocusHosts,
        NewLocalTerminal,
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
    pub audit: Vec<AuditEvent>,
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
    db_path: Option<&std::path::Path>,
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
    if let Some(remote) = &peeked_remote {
        if let Err(error) = workspace_store::merge_workspace(base_data, &pending, remote) {
            *conflict_pending = Some(pending);
            return MergeOutcome::MergeConflict(format!(
                "Could not automatically merge changes: {error:#}. Use \"Reload from disk\" to discard local changes."
            ));
        }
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
        let search = input("", "Search hosts, addresses or tags...", window, cx);
        cx.observe(&search, |_, _, cx| cx.notify()).detach();
        let setting_cli = input(
            &data.preferences.qoder_executable.to_string_lossy(),
            "qodercli executable path",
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
        let assistant = AssistantState::new(window, cx);
        let files = FilesState::new(window, cx);
        let audit = store.audit_events(200).unwrap_or_default();
        let refresh = cx.spawn(async move |this, cx| {
            loop {
                smol::Timer::after(std::time::Duration::from_millis(80)).await;
                if this
                    .update(cx, |this, cx| {
                        this.poll_assistant(cx);
                        this.poll_files(cx);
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
            audit,
            _refresh: refresh,
        }
    }

    pub(crate) fn sync_settings_inputs(&self, window: &mut Window, cx: &mut Context<Self>) {
        let preferences = &self.data.preferences;
        self.setting_cli.update(cx, |state, cx| {
            state.set_value(
                preferences.qoder_executable.to_string_lossy().into_owned(),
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
    }

    fn sync_terminal_visibility(&mut self, cx: &mut Context<Self>) {
        let page = self.page;
        let active = self.active_session;
        let split = self.split_session;
        for (index, tab) in self.sessions.iter().enumerate() {
            let visible = is_terminal_visible(page, active, split, index);
            tab.terminal
                .update(cx, |view, cx| view.set_visible(visible, cx));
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

    pub fn connect(&mut self, host: Option<Host>, window: &mut Window, cx: &mut Context<Self>) {
        let session = match &host {
            Some(host) => ssh_transport::TerminalSession::ssh(
                host,
                &self.transport_options(),
                32,
                110,
                self.data.preferences.terminal_scrollback,
            ),
            None => ssh_transport::TerminalSession::local(
                32,
                110,
                self.data.preferences.terminal_scrollback,
            ),
        };
        match session {
            Ok(session) => {
                let label = host
                    .as_ref()
                    .map(|h| h.label.clone())
                    .unwrap_or_else(|| "Local terminal".into());
                let font_size = self.data.preferences.terminal_font_size;
                let terminal = cx.new(|cx| TerminalView::new(session, font_size, cx));
                terminal.read(cx).focus_handle().focus(window);
                self.record(
                    host.as_ref().map(|h| h.id.clone()),
                    "session.open",
                    &label,
                    "process started; authentication pending",
                );
                self.sessions.push(SessionTab {
                    id: core_model::new_id(),
                    label,
                    host,
                    terminal,
                });
                self.active_session = Some(self.sessions.len() - 1);
                self.page = Page::Terminal;
                self.sync_terminal_visibility(cx);
                cx.notify();
            }
            Err(error) => self.message(format!("Cannot open session: {error:#}"), true, cx),
        }
    }

    fn close_session(&mut self, index: usize, window: &mut Window, cx: &mut Context<Self>) {
        if index >= self.sessions.len() {
            return;
        }
        self.sessions.remove(index);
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
        cx.notify();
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
                    self.message(format!("Imported {detail}. Existing records and preferences were preserved. Nothing was connected or executed."), false, cx);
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
                    if let Some(tunnel) = self.tunnels.get_mut(&forward) {
                        if let Err(error) = tunnel.stop() {
                            self.message(
                                format!(
                                    "Host retained because its tunnel could not be stopped: {error}"
                                ),
                                true,
                                cx,
                            );
                            return;
                        }
                    }
                    self.tunnels.remove(&forward);
                }
                let previous = self.data.clone();
                self.data.hosts.retain(|host| host.id != id);
                self.data.forwards.retain(|forward| forward.host_id != id);
                if self.persist(cx) {
                    self.host_editor = None;
                    self.sync_sftp_host_config();
                    self.record(
                        Some(id),
                        "host.delete",
                        "Host and forwarding definitions removed",
                        "saved; owned tunnels stopped",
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

    fn nav(
        &self,
        label: &'static str,
        marker: IconName,
        page: Page,
        cx: &mut Context<Self>,
    ) -> Stateful<Div> {
        let selected = self.page == page;
        div()
            .id(label)
            .flex()
            .items_center()
            .gap_3()
            .px_3()
            .py_3()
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
            .child(label)
            .on_click(cx.listener(move |this, _, _, cx| {
                this.page = page;
                this.host_editor = None;
                this.library_editor = None;
                this.sync_terminal_visibility(cx);
                cx.notify();
            }))
    }

    fn render_sidebar(&self, cx: &mut Context<Self>) -> Div {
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
            .gap_2()
            .child(
                div()
                    .flex()
                    .items_center()
                    .gap_3()
                    .py_4()
                    .mb_3()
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
                                    .child("AI SSH"),
                            )
                            .child(
                                div()
                                    .text_xs()
                                    .text_color(theme::muted())
                                    .child("SECURE CONNECTIONS"),
                            ),
                    ),
            )
            .child(
                div()
                    .text_xs()
                    .text_color(theme::muted())
                    .px_3()
                    .py_2()
                    .child("PERSONAL VAULT"),
            )
            .child(self.nav("Hosts", IconName::LayoutDashboard, Page::Hosts, cx))
            .child(self.nav("Keychain", IconName::CircleUser, Page::Keys, cx))
            .child(self.nav("Snippets", IconName::SquareTerminal, Page::Snippets, cx))
            .child(self.nav("Port forwarding", IconName::Replace, Page::Forwards, cx))
            .child(self.nav("Activity", IconName::BookOpen, Page::Activity, cx))
            .child(
                div()
                    .mt_5()
                    .px_3()
                    .py_2()
                    .text_xs()
                    .text_color(theme::muted())
                    .child("GROUPS"),
            )
            .children(self.data.groups.iter().enumerate().map(|(index, group)| {
                let group = group.clone();
                div()
                    .id(("group", index))
                    .px_3()
                    .py_2()
                    .rounded_md()
                    .cursor_pointer()
                    .text_color(theme::muted())
                    .hover(|s| s.bg(theme::elevated()))
                    .child(format!("□   {group}"))
                    .on_click(cx.listener(move |this, _, _, cx| {
                        this.group_filter = Some(group.clone());
                        this.page = Page::Hosts;
                        this.sync_terminal_visibility(cx);
                        cx.notify();
                    }))
            }))
            .child(div().flex_1())
            .child(
                button("ai-sidebar", "✦  AI Maintenance")
                    .text_color(theme::accent())
                    .on_click(cx.listener(|this, _, _, cx| {
                        this.ai_visible = !this.ai_visible;
                        cx.notify();
                    })),
            )
            .child(self.nav("Settings", IconName::Settings2, Page::Settings, cx))
            .child(
                div()
                    .border_t_1()
                    .border_color(theme::border())
                    .mt_3()
                    .pt_4()
                    .flex()
                    .items_center()
                    .gap_3()
                    .child(div().rounded_full().bg(theme::elevated()).p_2().child("P"))
                    .child(
                        div()
                            .flex()
                            .flex_col()
                            .child(div().text_sm().child("Personal workspace"))
                            .child(
                                div()
                                    .text_xs()
                                    .text_color(theme::muted())
                                    .child("Local-first · No cloud sync"),
                            ),
                    ),
            )
    }

    fn render_tabs(&self, cx: &mut Context<Self>) -> Div {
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
                button("vault-tab", "Vaults")
                    .bg(if !matches!(self.page, Page::Terminal | Page::Sftp) {
                        theme::elevated()
                    } else {
                        theme::sidebar()
                    })
                    .on_click(cx.listener(|this, _, _, cx| {
                        this.page = Page::Hosts;
                        this.sync_terminal_visibility(cx);
                        cx.notify();
                    })),
            )
            .child(
                button("sftp-tab", "SFTP").on_click(cx.listener(|this, _, _, cx| {
                    this.page = Page::Sftp;
                    this.sync_terminal_visibility(cx);
                    cx.notify();
                })),
            )
            .children(self.sessions.iter().enumerate().map(|(index, tab)| {
                div()
                    .id(("tab", index))
                    .flex()
                    .items_center()
                    .gap_3()
                    .px_3()
                    .py_2()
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
                button("ai-toggle", "✦  AI")
                    .text_color(theme::accent())
                    .on_click(cx.listener(|this, _, _, cx| {
                        this.ai_visible = !this.ai_visible;
                        cx.notify();
                    })),
            )
    }

    fn render_terminal(&self, cx: &mut Context<Self>) -> Div {
        let mut body = div().flex().flex_col().size_full();
        if let Some(index) = self.active_session {
            if let Some(tab) = self.sessions.get(index) {
                body = body
                    .child(
                        div()
                            .flex()
                            .items_center()
                            .gap_3()
                            .px_5()
                            .py_2()
                            .border_b_1()
                            .border_color(theme::border())
                            .child(badge("TERMINAL", theme::green()))
                            .child(div().text_xs().text_color(theme::muted()).child(
                                "Ctrl+Shift+C copy screen · Ctrl+Shift+V paste · Ctrl+C interrupt",
                            ))
                            .child(div().flex_1())
                            .child(button("split", "Split view").on_click(cx.listener(
                                |this, _, _, cx| {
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
                                },
                            ))),
                    )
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
                            ),
                    );
            }
        }
        body
    }

    fn render_confirmation(&self, action: &Confirmation, cx: &mut Context<Self>) -> Div {
        let (title, description) = match action {
            Confirmation::ImportWorkspace { source, import } => (
                "Import workspace records?",
                import_confirmation_description(source, import),
            ),
            Confirmation::SendCommand { label, command, .. } => ("Review before execution", format!("Target: {label}\n\n{command}\n\nThis sends the exact command to the selected terminal. Confirm it is at a shell prompt. Commands may change or delete remote data; AI output is not trusted.")),
            Confirmation::DeleteHost(_) => ("Remove host?", "This removes the saved host and its forwarding definitions, and stops their owned tunnels. It does not delete anything on the server.".into()),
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
                            .child(button("cancel-confirm", "Cancel").on_click(cx.listener(
                                |this, _, _, cx| {
                                    this.confirmation = None;
                                    cx.notify();
                                },
                            )))
                            .child(primary("accept-confirm", "Confirm").on_click(
                                cx.listener(|this, _, window, cx| this.confirm_action(window, cx)),
                            )),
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
        Confirmation, MergeOutcome, Page, PersistOutcome, active_after_close, command_audit_detail,
        import_confirmation_description, is_terminal_visible, merge_and_save_workspace,
        persist_workspace,
    };
    use core_model::{AuditEvent, Host, WorkspaceData};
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
        // 模拟调用方回滚内存数据，同时保留 conflict_pending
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
        // 再次直接保存时仍应被检测为冲突，绝不能静默覆盖实例 A 的修改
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
}

impl Render for Workspace {
    fn render(&mut self, window: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        let content = match self.page {
            Page::Hosts => self.render_hosts(window, cx).into_any_element(),
            Page::Terminal => self.render_terminal(cx).into_any_element(),
            Page::Sftp => self.render_files(window, cx).into_any_element(),
            _ => self.render_library(window, cx).into_any_element(),
        };
        div()
            .relative()
            .size_full()
            .flex()
            .flex_col()
            .bg(theme::background())
            .text_color(theme::text())
            .font_family("Segoe UI")
            .text_sm()
            .id("workspace")
            .track_focus(&self.focus)
            .key_context("Workspace")
            .on_action(cx.listener(|this, _: &FocusHosts, window, cx| {
                this.page = Page::Hosts;
                this.sync_terminal_visibility(cx);
                this.search.update(cx, |input, cx| input.focus(window, cx));
                cx.notify();
            }))
            .on_action(
                cx.listener(|this, _: &NewLocalTerminal, window, cx| {
                    this.connect(None, window, cx)
                }),
            )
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
                    .when(!matches!(self.page, Page::Terminal | Page::Sftp), |body| {
                        body.child(self.render_sidebar(cx))
                    })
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
                    .child("Rust + GPUI  ·  OpenSSH transport"),
            )
            .when_some(self.confirmation.clone(), |body, action| {
                body.child(self.render_confirmation(&action, cx))
            })
    }
}
