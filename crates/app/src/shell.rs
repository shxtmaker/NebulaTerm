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
    },
}

pub struct Workspace {
    focus: FocusHandle,
    pub store: Store,
    pub data: WorkspaceData,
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

    pub fn persist(&mut self, cx: &mut Context<Self>) -> bool {
        match self.store.save(&self.data) {
            Ok(()) => {
                cx.notify();
                true
            }
            Err(error) => {
                self.message(format!("Could not save: {error:#}"), true, cx);
                false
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
                    self.group_filter = None;
                    self.favorites_only = false;
                    self.search
                        .update(cx, |state, cx| state.set_value("", window, cx));
                    self.host_editor = None;
                    self.library_editor = None;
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
            } => {
                if let Some(tab) = self.sessions.iter().find(|tab| tab.id == session_id) {
                    let host_id = tab.host.as_ref().map(|host| host.id.clone());
                    let result = tab.terminal.update(cx, |view, _| {
                        view.send(format!("{}\r", command.trim_end()).as_bytes())
                    });
                    match result {
                        Ok(()) => {
                            self.record(
                                host_id,
                                "command.send",
                                &format!("{label}: {command}"),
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

    pub fn request_command(&mut self, command: String, cx: &mut Context<Self>) {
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
                        cx.notify();
                    })),
            )
            .child(
                button("sftp-tab", "SFTP").on_click(cx.listener(|this, _, _, cx| {
                    this.page = Page::Sftp;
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
            Confirmation::ImportWorkspace { source, import } => {
                let counts = import.counts();
                ("Import workspace records?", format!(
                    "Source: {source}\n\n{} hosts · {} snippets · {} key references · {} forwarding definitions · {} groups\n\nNew copies will be added. Existing records will not be replaced; forwarding references will follow the imported hosts. Repeating an import creates additional copies.\n\nLocal preferences, CLI path, login credentials and known_hosts will remain unchanged. Existing audit history will be preserved. Key paths are references only and may need updating on this computer.\n\nNo connections, commands or forwarding processes will start. Review imported hosts and snippets before using them.",
                    counts.hosts, counts.snippets, counts.keys, counts.forwards, counts.groups
                ))
            }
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
    use super::active_after_close;
    use std::prelude::v1::test;

    #[test]
    fn closing_a_background_tab_preserves_the_active_session() {
        assert_eq!(active_after_close(Some(2), 0, 2), Some(1));
        assert_eq!(active_after_close(Some(0), 2, 2), Some(0));
        assert_eq!(active_after_close(Some(1), 1, 2), Some(1));
        assert_eq!(active_after_close(Some(2), 2, 2), Some(1));
        assert_eq!(active_after_close(Some(0), 0, 0), None);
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
