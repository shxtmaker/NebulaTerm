use anyhow::{Result, bail, ensure};
use core_model::{
    ForwardKind, HostProtocol, KeyReference, PortForward, Preferences, Snippet,
    i18n::tr_code, validate_key, validate_snippet,
};
use gpui::{prelude::*, *};
use gpui_component::input::{Input, InputState};
use std::{collections::HashMap, path::PathBuf};

use crate::{
    shell::{Page, Workspace},
    theme,
    widgets::*,
};

pub struct LibraryEditor {
    page: Page,
    original_id: Option<String>,
    form: LibraryForm,
    error: String,
}

enum LibraryForm {
    Key {
        name: Entity<InputState>,
        path: Entity<InputState>,
    },
    Snippet {
        name: Entity<InputState>,
        group: Entity<InputState>,
        command: Entity<InputState>,
    },
    Forward {
        name: Entity<InputState>,
        host: Entity<InputState>,
        kind: ForwardKind,
        bind: Entity<InputState>,
        target: Entity<InputState>,
        port: Entity<InputState>,
        auto_start: bool,
    },
    Delete {
        name: String,
    },
}

enum LibraryItem {
    Key(KeyReference),
    Snippet(Snippet),
    Forward(PortForward),
}

fn value(state: &Entity<InputState>, cx: &App) -> String {
    state.read(cx).value().trim().to_owned()
}

fn port_number(text: &str, label: &str) -> Result<u16> {
    let port = text.parse::<u16>().ok().filter(|port| *port != 0);
    port.ok_or_else(|| anyhow::anyhow!("{label} must be between 1 and 65535."))
}

fn parse_preferences(
    previous: &Preferences,
    cli: &str,
    font: &str,
    scrollback: &str,
) -> Result<Preferences> {
    let cli = cli.trim();
    ensure!(
        !cli.is_empty() && !cli.chars().any(char::is_control),
        "Enter a CLI executable path or executable name."
    );
    let path = PathBuf::from(cli);
    ensure!(
        path.is_absolute()
            || (path.components().count() == 1 && !cli.chars().any(char::is_whitespace)),
        "Use an absolute executable path or a name on PATH, not a command with arguments."
    );
    ensure!(
        path.file_name().is_some() && !matches!(cli, "." | ".."),
        "Choose an executable, not a directory."
    );
    let extension = path
        .extension()
        .and_then(|ext| ext.to_str())
        .unwrap_or("")
        .to_ascii_lowercase();
    ensure!(
        !matches!(extension.as_str(), "cmd" | "bat" | "ps1" | "sh"),
        "Choose a trusted native executable, not a shell script."
    );
    #[cfg(windows)]
    ensure!(
        extension.is_empty() || extension == "exe",
        "Choose the native Qoder .exe or its executable name on PATH."
    );
    let font = font
        .trim()
        .parse::<f32>()
        .map_err(|_| anyhow::anyhow!("Font size must be a number from 8 to 32."))?;
    ensure!(
        font.is_finite() && (8.0..=32.0).contains(&font),
        "Font size must be a finite number from 8 to 32."
    );
    let scrollback = scrollback
        .trim()
        .parse::<usize>()
        .map_err(|_| anyhow::anyhow!("Scrollback must be a whole number from 100 to 100000."))?;
    ensure!(
        (100..=100_000).contains(&scrollback),
        "Scrollback must be from 100 to 100000 lines."
    );
    Ok(Preferences {
        qoder_executable: path,
        terminal_font_size: font,
        terminal_scrollback: scrollback,
        ..previous.clone()
    })
}

#[allow(dead_code)] // Called by auto_bound_forwards_for_host (Wave 2B) and unit tests
fn auto_start_forwards_for_host(forwards: &[PortForward], host_id: &str) -> Vec<PortForward> {
    forwards
        .iter()
        .filter(|forward| forward.auto_start && forward.host_id == host_id)
        .cloned()
        .collect()
}

fn kind_label(kind: ForwardKind) -> &'static str {
    match kind {
        ForwardKind::Local => "Local",
        ForwardKind::Remote => "Remote",
        ForwardKind::Dynamic => "Dynamic SOCKS",
    }
}

fn card() -> Div {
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
}

fn hint(text: impl Into<SharedString>) -> Div {
    div()
        .text_xs()
        .text_color(theme::muted())
        .child(text.into())
}

impl LibraryEditor {
    fn item(&self, cx: &App) -> Result<LibraryItem> {
        let id = self.original_id.clone().unwrap_or_else(core_model::new_id);
        match &self.form {
            LibraryForm::Key { name, path } => {
                let key = KeyReference {
                    id,
                    name: value(name, cx),
                    private_key_path: value(path, cx).into(),
                };
                validate_key(&key.name, &key.private_key_path)?;
                Ok(LibraryItem::Key(key))
            }
            LibraryForm::Snippet {
                name,
                group,
                command,
            } => {
                // Preserve the command, including newlines and indentation.
                let snippet = Snippet {
                    id,
                    name: value(name, cx),
                    group: value(group, cx),
                    command: command.read(cx).value().to_string(),
                };
                validate_snippet(&snippet.name, &snippet.command)?;
                Ok(LibraryItem::Snippet(Snippet {
                    group: if snippet.group.is_empty() {
                        "Personal".into()
                    } else {
                        snippet.group.clone()
                    },
                    ..snippet
                }))
            }
            LibraryForm::Forward {
                name,
                host,
                kind,
                bind,
                target,
                port,
                auto_start,
            } => {
                let forward = PortForward {
                    id,
                    name: value(name, cx),
                    host_id: value(host, cx),
                    kind: *kind,
                    bind_port: port_number(&value(bind, cx), "Bind port")?,
                    target_address: if *kind == ForwardKind::Dynamic {
                        String::new()
                    } else {
                        value(target, cx)
                    },
                    target_port: if *kind == ForwardKind::Dynamic {
                        0
                    } else {
                        port_number(&value(port, cx), "Target port")?
                    },
                    auto_start: *auto_start,
                };
                forward.validate()?;
                Ok(LibraryItem::Forward(forward))
            }
            LibraryForm::Delete { .. } => bail!("This item is awaiting deletion confirmation."),
        }
    }
}

impl Workspace {
    fn open_library_editor(
        &mut self,
        page: Page,
        id: Option<String>,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        if page == Page::Forwards && id.as_ref().is_some_and(|id| self.tunnels.contains_key(id)) {
            self.message(
                "Stop the owned forwarding process before editing its definition.",
                true,
                cx,
            );
            return;
        }
        let form = match page {
            Page::Keys => {
                let item = id
                    .as_ref()
                    .and_then(|id| self.data.keys.iter().find(|item| &item.id == id));
                if id.is_some() && item.is_none() {
                    self.message("This key reference no longer exists.", true, cx);
                    return;
                }
                LibraryForm::Key {
                    name: input(
                        item.map_or("", |item| &item.name),
                        "Workstation key",
                        window,
                        cx,
                    ),
                    path: input(
                        &item
                            .map(|item| item.private_key_path.to_string_lossy().into_owned())
                            .unwrap_or_default(),
                        "Absolute private key path",
                        window,
                        cx,
                    ),
                }
            }
            Page::Snippets => {
                let item = id
                    .as_ref()
                    .and_then(|id| self.data.snippets.iter().find(|item| &item.id == id));
                if id.is_some() && item.is_none() {
                    self.message("This snippet no longer exists.", true, cx);
                    return;
                }
                let command = item.map_or("", |item| item.command.as_str()).to_owned();
                LibraryForm::Snippet {
                    name: input(
                        item.map_or("", |item| &item.name),
                        "Inspect disk usage",
                        window,
                        cx,
                    ),
                    group: input(
                        item.map_or("Personal", |item| &item.group),
                        "Personal",
                        window,
                        cx,
                    ),
                    command: cx.new(|cx| {
                        InputState::new(window, cx)
                            .multi_line(true)
                            .rows(8)
                            .placeholder("Enter shell commands")
                            .default_value(command)
                    }),
                }
            }
            Page::Forwards => {
                let item = id
                    .as_ref()
                    .and_then(|id| self.data.forwards.iter().find(|item| &item.id == id));
                if id.is_some() && item.is_none() {
                    self.message("This forwarding definition no longer exists.", true, cx);
                    return;
                }
                LibraryForm::Forward {
                    name: input(
                        item.map_or("", |item| &item.name),
                        "Database tunnel",
                        window,
                        cx,
                    ),
                    host: input(
                        item.map_or("", |item| &item.host_id),
                        "Choose a host below or enter its ID",
                        window,
                        cx,
                    ),
                    kind: item.map_or(ForwardKind::Local, |item| item.kind),
                    bind: input(
                        &item.map_or(8080, |item| item.bind_port).to_string(),
                        "8080",
                        window,
                        cx,
                    ),
                    target: input(
                        item.map_or("127.0.0.1", |item| &item.target_address),
                        "127.0.0.1",
                        window,
                        cx,
                    ),
                    port: input(
                        &item.map_or(80, |item| item.target_port).to_string(),
                        "80",
                        window,
                        cx,
                    ),
                    auto_start: item.is_some_and(|item| item.auto_start),
                }
            }
            _ => return,
        };
        self.library_editor = Some(LibraryEditor {
            page,
            original_id: id,
            form,
            error: String::new(),
        });
        cx.notify();
    }

    fn save_library_item(&mut self, cx: &mut Context<Self>) {
        let Some(editor) = &self.library_editor else {
            return;
        };
        let editing = editor.original_id.is_some();
        let result = editor.item(cx).and_then(|item| {
            if let LibraryItem::Forward(forward) = &item {
                ensure!(
                    !self.tunnels.contains_key(&forward.id),
                    "Stop this forwarding process before saving changes."
                );
                let host = self
                    .data
                    .hosts
                    .iter()
                    .find(|host| host.id == forward.host_id)
                    .ok_or_else(|| anyhow::anyhow!("Choose one of the saved SSH hosts."))?;
                ensure!(
                    host.protocol == HostProtocol::Ssh,
                    "Port forwarding requires an SSH host."
                );
                host.validate()?;
            }
            Ok(item)
        });
        let item = match result {
            Ok(item) => item,
            Err(error) => {
                if let Some(editor) = &mut self.library_editor {
                    editor.error = error.to_string();
                }
                cx.notify();
                return;
            }
        };
        let previous = self.data.clone();
        let (host, action, detail, exists) = match item {
            LibraryItem::Key(item) => {
                let detail = format!("Key reference {}", item.id);
                let exists = self.data.keys.iter().any(|old| old.id == item.id);
                if let Some(old) = self.data.keys.iter_mut().find(|old| old.id == item.id) {
                    *old = item;
                } else {
                    self.data.keys.push(item);
                }
                (None, "key.save", detail, exists)
            }
            LibraryItem::Snippet(item) => {
                let detail = format!("Snippet {}", item.id);
                let exists = self.data.snippets.iter().any(|old| old.id == item.id);
                if let Some(old) = self.data.snippets.iter_mut().find(|old| old.id == item.id) {
                    *old = item;
                } else {
                    self.data.snippets.push(item);
                }
                (None, "snippet.save", detail, exists)
            }
            LibraryItem::Forward(item) => {
                let detail = format!("Forward {}", item.id);
                let host = Some(item.host_id.clone());
                let exists = self.data.forwards.iter().any(|old| old.id == item.id);
                if let Some(old) = self.data.forwards.iter_mut().find(|old| old.id == item.id) {
                    *old = item;
                } else {
                    self.data.forwards.push(item);
                }
                (host, "forward.save", detail, exists)
            }
        };
        if editing && !exists {
            self.data = previous;
            self.message(
                "This item was removed while being edited. Cancel and create a new item instead.",
                true,
                cx,
            );
            return;
        }
        if self.persist(cx) {
            self.library_editor = None;
            self.message("Saved in your local vault.", false, cx);
            self.record(
                host,
                action,
                &detail,
                if editing { "updated" } else { "created" },
            );
        } else {
            self.data = previous;
        }
    }

    fn request_library_delete(
        &mut self,
        page: Page,
        id: String,
        name: String,
        cx: &mut Context<Self>,
    ) {
        self.library_editor = Some(LibraryEditor {
            page,
            original_id: Some(id),
            form: LibraryForm::Delete { name },
            error: String::new(),
        });
        cx.notify();
    }

    fn delete_library_item(&mut self, cx: &mut Context<Self>) {
        let Some(editor) = &self.library_editor else {
            return;
        };
        if !matches!(editor.form, LibraryForm::Delete { .. }) {
            return;
        }
        let Some(id) = editor.original_id.clone() else {
            return;
        };
        let page = editor.page;
        if page == Page::Forwards && !self.stop_library_tunnel(&id, cx) {
            return;
        }
        let previous = self.data.clone();
        let (host, action) = match page {
            Page::Keys => {
                self.data.keys.retain(|item| item.id != id);
                (None, "key.delete")
            }
            Page::Snippets => {
                self.data.snippets.retain(|item| item.id != id);
                (None, "snippet.delete")
            }
            Page::Forwards => {
                let host = self
                    .data
                    .forwards
                    .iter()
                    .find(|item| item.id == id)
                    .map(|item| item.host_id.clone());
                self.data.forwards.retain(|item| item.id != id);
                (host, "forward.delete")
            }
            _ => return,
        };
        if self.persist(cx) {
            self.library_editor = None;
            self.message(
                "Local record removed. External files were not changed.",
                false,
                cx,
            );
            self.record(host, action, &id, "removed");
        } else {
            self.data = previous;
            // A stopped process stays stopped even when saving the deletion fails.
        }
    }

    #[allow(dead_code)] // Wave 2B shell.rs auto-tunnel integration
    pub fn auto_bound_forwards_for_host(&self, host_id: &str) -> Vec<PortForward> {
        auto_start_forwards_for_host(&self.data.forwards, host_id)
    }

    /// 启动绑定到指定 SSH 主机且开启 `auto_start` 的端口转发隧道（供会话建立时调用）。
    #[allow(dead_code)] // Wave 2B shell.rs auto-tunnel integration
    pub fn start_auto_tunnels_for_host(
        &mut self,
        host: &core_model::Host,
        cx: &mut Context<Self>,
    ) {
        if host.protocol != HostProtocol::Ssh {
            return;
        }
        let forwards = self.auto_bound_forwards_for_host(&host.id);
        if forwards.is_empty() {
            return;
        }
        let askpass = match self.host_askpass(host) {
            Ok(secret) => secret,
            Err(error) => {
                self.message(
                    format!("Auto-start tunnels skipped; failed to load credentials: {error:#}"),
                    true,
                    cx,
                );
                return;
            }
        };
        let options = self.transport_options();
        let mut started = 0usize;
        let mut failures = Vec::new();

        for forward in forwards {
            if self.tunnels.contains_key(&forward.id) {
                continue;
            }
            let result = ssh_transport::Tunnel::start_with_askpass(
                host,
                &forward,
                &options,
                askpass.as_ref(),
            )
            .and_then(|mut tunnel| {
                ensure!(
                    tunnel.is_running()?,
                    "The forwarding process exited during startup: {}",
                    tunnel.output()
                );
                Ok(tunnel)
            });
            match result {
                Ok(tunnel) => {
                    self.tunnels.insert(forward.id.clone(), tunnel);
                    self.record(
                        Some(host.id.clone()),
                        "forward.auto_start",
                        &forward.id,
                        "process started on SSH connect",
                    );
                    started += 1;
                }
                Err(error) => {
                    self.record(
                        Some(host.id.clone()),
                        "forward.auto_start",
                        &forward.id,
                        "failed",
                    );
                    failures.push(format!("{}: {}", forward.name, qoder_ai::redact_context(&format!("{error:#}"))));
                }
            }
        }

        if !failures.is_empty() {
            self.message(
                format!("Auto-start tunnel error: {}", failures.join("; ")),
                true,
                cx,
            );
        } else if started > 0 {
            self.message(
                format!("Started {started} auto-bound tunnel(s) for {}.", host.label),
                false,
                cx,
            );
        }
    }

    /// 当主机的最后一个活跃会话关闭时，停止其 `auto_start` 绑定隧道。
    #[allow(dead_code)] // Wave 2B shell.rs auto-tunnel integration
    pub fn stop_auto_tunnels_for_host(&mut self, host_id: &str, cx: &mut Context<Self>) {
        let still_open = self
            .sessions
            .iter()
            .any(|tab| tab.host.as_ref().is_some_and(|h| h.id == host_id));
        if still_open {
            return;
        }
        let ids: Vec<String> = self
            .data
            .forwards
            .iter()
            .filter(|f| f.host_id == host_id && f.auto_start)
            .map(|f| f.id.clone())
            .collect();
        for id in ids {
            if let Some(mut tunnel) = self.tunnels.remove(&id) {
                if let Err(error) = tunnel.stop() {
                    self.tunnels.insert(id, tunnel);
                    self.message(
                        format!("Could not stop auto-bound tunnel: {error:#}"),
                        true,
                        cx,
                    );
                } else {
                    self.record(
                        Some(host_id.to_owned()),
                        "forward.auto_stop",
                        &id,
                        "stopped on SSH disconnect",
                    );
                }
            }
        }
        cx.notify();
    }

    #[allow(dead_code)] // Wave 2B shell.rs shutdown integration
    pub fn stop_all_tunnels(&mut self) {
        let ids: Vec<String> = self.tunnels.keys().cloned().collect();
        for id in ids {
            if let Some(mut tunnel) = self.tunnels.remove(&id) {
                let _ = tunnel.stop();
            }
        }
    }

    fn start_library_tunnel(&mut self, id: &str, cx: &mut Context<Self>) {
        if self.tunnels.contains_key(id) {
            self.message(
                "This definition already owns a forwarding process. Stop it before restarting.",
                true,
                cx,
            );
            return;
        }
        let Some(forward) = self
            .data
            .forwards
            .iter()
            .find(|item| item.id == id)
            .cloned()
        else {
            return;
        };
        let Some(host) = self
            .data
            .hosts
            .iter()
            .find(|host| host.id == forward.host_id)
            .cloned()
        else {
            self.message(
                "The SSH host was removed. Edit this forwarding definition first.",
                true,
                cx,
            );
            return;
        };
        let askpass = match self.host_askpass(&host) {
            Ok(secret) => secret,
            Err(error) => {
                self.message(
                    format!("Could not load saved password for tunnel: {error:#}"),
                    true,
                    cx,
                );
                return;
            }
        };
        // Transport only validates and spawns here; it never waits for SSH authentication.
        // is_running is a process check, not proof of authentication or listener readiness.
        let result = ssh_transport::Tunnel::start_with_askpass(
            &host,
            &forward,
            &self.transport_options(),
            askpass.as_ref(),
        )
        .and_then(|mut tunnel| {
            ensure!(
                tunnel.is_running()?,
                "The forwarding process exited during startup: {}",
                tunnel.output()
            );
            Ok(tunnel)
        });
        match result {
            Ok(tunnel) => {
                self.tunnels.insert(id.to_owned(), tunnel);
                self.message("Forwarding process started. Authentication and listener readiness are not verified.", false, cx);
                self.record(
                    Some(host.id),
                    "forward.start",
                    &forward.id,
                    "process started; readiness unverified",
                );
            }
            Err(error) => {
                self.message(
                    format!(
                        "Forwarding did not start: {}",
                        qoder_ai::redact_context(&format!("{error:#}"))
                    ),
                    true,
                    cx,
                );
                self.record(Some(host.id), "forward.start", &forward.id, "failed");
            }
        }
    }

    fn stop_library_tunnel(&mut self, id: &str, cx: &mut Context<Self>) -> bool {
        let Some(tunnel) = self.tunnels.get_mut(id) else {
            return true;
        };
        if let Err(error) = tunnel.stop() {
            self.message(
                format!("Could not stop the forwarding process: {error:#}"),
                true,
                cx,
            );
            return false;
        }
        self.tunnels.remove(id);
        let host = self
            .data
            .forwards
            .iter()
            .find(|item| item.id == id)
            .map(|item| item.host_id.clone());
        self.message("Owned forwarding process stopped.", false, cx);
        self.record(host, "forward.stop", id, "stopped");
        true
    }

    fn library_tunnel_states(&mut self, cx: &mut Context<Self>) -> HashMap<String, bool> {
        let mut states = HashMap::new();
        let mut exited = Vec::new();
        for (id, tunnel) in &mut self.tunnels {
            match tunnel.is_running() {
                Ok(true) => {
                    states.insert(id.clone(), true);
                }
                Ok(false) => exited.push((id.clone(), None)),
                Err(error) => {
                    // Keep ownership if termination fails; never offer a second Start.
                    match tunnel.stop() {
                        Ok(()) => exited.push((id.clone(), Some(format!("{error:#}")))),
                        Err(_) => {
                            states.insert(id.clone(), false);
                        }
                    }
                }
            }
        }
        for (id, error) in exited {
            self.tunnels.remove(&id);
            let host = self
                .data
                .forwards
                .iter()
                .find(|item| item.id == id)
                .map(|item| item.host_id.clone());
            if let Some(error) = error {
                self.message(
                    format!("Forwarding stopped: {}", qoder_ai::redact_context(&error)),
                    true,
                    cx,
                );
                self.record(host, "forward.exit", &id, "failed; see process diagnostics");
            } else {
                self.record(host, "forward.exit", &id, "process exited");
            }
        }
        states
    }

    fn save_library_settings(&mut self, cx: &mut Context<Self>) {
        let result = parse_preferences(
            &self.data.preferences,
            &value(&self.setting_cli, cx),
            &value(&self.setting_font, cx),
            &value(&self.setting_scrollback, cx),
        );
        match result {
            Ok(preferences) => {
                let previous = self.data.preferences.clone();
                self.data.preferences = preferences;
                if self.persist(cx) {
                    self.message(
                        "Settings saved. Terminal settings apply to new sessions.",
                        false,
                        cx,
                    );
                    self.record(
                        None,
                        "settings.save",
                        "Terminal and isolated AI preferences",
                        "saved",
                    );
                } else {
                    self.data.preferences = previous;
                }
            }
            Err(error) => self.message(error.to_string(), true, cx),
        }
    }

    fn render_library_editor(&self, cx: &mut Context<Self>) -> Div {
        let Some(editor) = &self.library_editor else {
            return div();
        };
        let deleting = matches!(editor.form, LibraryForm::Delete { .. });
        let title = if deleting {
            "Remove saved item?"
        } else if editor.original_id.is_some() {
            "Edit saved item"
        } else {
            "Create a new item"
        };
        let mut body = div().flex().flex_col().w_full().min_w_0().gap_5();
        match &editor.form {
            LibraryForm::Key { name, path } => {
                body = body.child(field("KEY NAME", name)).child(field("EXTERNAL PRIVATE KEY PATH", path))
                    .child(button("choose-private-key", "Choose private key file...").on_click(cx.listener(|this, _, window, cx| {
                        let Some(LibraryEditor { form: LibraryForm::Key { path: field, .. }, .. }) = &this.library_editor else { return; };
                        let field = field.downgrade();
                        let selected = pick_path(cx, "Select key", false);
                        cx.spawn_in(window, async move |this, cx| {
                            match selected.await {
                                Ok(Some(path)) => {
                                    // Update only the original field. No key bytes are read.
                                    let _ = field.update_in(cx, |state, window, cx| state.set_value(path.to_string_lossy().into_owned(), window, cx));
                                }
                                Ok(None) => {}
                                Err(error) => {
                                    let _ = this.update(cx, |this, cx| this.message(format!("Could not choose a private key: {error:#}"), true, cx));
                                }
                            }
                        }).detach();
                    })))
                    .child(hint("Only the path is saved. The app never imports or displays private key contents. Configure host identity paths separately; changing this reference does not rewrite hosts."));
            }
            LibraryForm::Snippet {
                name,
                group,
                command,
            } => {
                body = body.child(field("SNIPPET NAME", name)).child(field("GROUP", group))
                    .child(div().flex().flex_col().gap_2().child(hint("COMMAND / SCRIPT")).child(Input::new(command).h(px(190.))))
                    .child(hint("Saving never executes commands. Send always opens a target-bound confirmation; review the full script and terminal prompt first."));
            }
            LibraryForm::Forward {
                name,
                host,
                kind,
                bind,
                target,
                port,
                auto_start,
            } => {
                let lang = &self.data.preferences.language;
                let selected_host_id = host.read(cx).value();
                let ssh_hosts: Vec<_> = self
                    .data
                    .hosts
                    .iter()
                    .filter(|choice| choice.protocol == HostProtocol::Ssh)
                    .collect();
                body = body
                    .child(field("FORWARD NAME", name))
                    .child(field("SSH HOST ID", host))
                    .child(
                        div()
                            .id("forward-host-choices")
                            .max_h(px(160.))
                            .overflow_y_scroll()
                            .flex()
                            .flex_col()
                            .gap_2()
                            .when(ssh_hosts.is_empty(), |body| {
                                body.child(hint("No saved SSH hosts. Add an SSH host in Hosts first."))
                            })
                            .children(ssh_hosts.into_iter().enumerate().map(|(index, choice)| {
                                let id = choice.id.clone();
                                let selected = selected_host_id.as_ref().trim() == choice.id;
                                button(
                                    ("forward-host-choice", index),
                                    format!(
                                        "{} · {}:{}",
                                        choice.label,
                                        choice.destination(),
                                        choice.port
                                    ),
                                )
                                .justify_start()
                                .when(selected, |b| {
                                    b.bg(theme::elevated())
                                        .border_color(theme::accent())
                                        .text_color(theme::accent())
                                })
                                .on_click(cx.listener(
                                    move |this, _, window, cx| {
                                        if let Some(LibraryEditor {
                                            form: LibraryForm::Forward { host, .. },
                                            ..
                                        }) = &this.library_editor
                                        {
                                            host.update(cx, |state, cx| {
                                                state.set_value(id.clone(), window, cx)
                                            });
                                        }
                                        cx.notify();
                                    },
                                ))
                            })),
                    )
                    .child(
                        div().flex().flex_wrap().gap_2().children(
                            [
                                ForwardKind::Local,
                                ForwardKind::Remote,
                                ForwardKind::Dynamic,
                            ]
                            .into_iter()
                            .enumerate()
                            .map(|(index, choice)| {
                                button(("forward-kind", index), kind_label(choice))
                                    .bg(if *kind == choice {
                                        theme::elevated()
                                    } else {
                                        theme::panel()
                                    })
                                    .text_color(if *kind == choice {
                                        theme::accent()
                                    } else {
                                        theme::muted()
                                    })
                                    .on_click(cx.listener(move |this, _, _, cx| {
                                        if let Some(LibraryEditor {
                                            form: LibraryForm::Forward { kind, .. },
                                            ..
                                        }) = &mut this.library_editor
                                        {
                                            *kind = choice;
                                        }
                                        cx.notify();
                                    }))
                            }),
                        ),
                    )
                    .child(field(tr_code(lang, "tunnel.bind_port"), bind));
                body = if *kind == ForwardKind::Dynamic {
                    body.child(hint("Creates a local SOCKS proxy on 127.0.0.1. No fixed destination is required."))
                } else {
                    body.child(field(tr_code(lang, "tunnel.target_address"), target))
                        .child(field(tr_code(lang, "tunnel.target_port"), port))
                        .child(hint(if *kind == ForwardKind::Local { "Local listener → destination reached from the SSH server." } else { "Remote listener → destination reached from this computer. Server GatewayPorts policy can override the requested loopback binding." }))
                };
                body = body
                    .child(
                        button(
                            "toggle-forward-auto-start",
                            format!(
                                "{} {}",
                                if *auto_start { "☑" } else { "☐" },
                                tr_code(lang, "tunnel.auto_start")
                            ),
                        )
                        .justify_start()
                        .bg(if *auto_start {
                            theme::elevated()
                        } else {
                            theme::panel()
                        })
                        .border_color(if *auto_start {
                            theme::accent()
                        } else {
                            theme::border()
                        })
                        .text_color(if *auto_start {
                            theme::accent()
                        } else {
                            theme::muted()
                        })
                        .on_click(cx.listener(|this, _, _, cx| {
                            if let Some(LibraryEditor {
                                form: LibraryForm::Forward { auto_start, .. },
                                ..
                            }) = &mut this.library_editor
                            {
                                *auto_start = !*auto_start;
                            }
                            cx.notify();
                        })),
                    )
                    .child(hint("Save creates a definition only. When enabled, Auto-start launches this tunnel automatically when the bound SSH host connects."));
            }
            LibraryForm::Delete { name } => {
                body = body.child(div().font_weight(FontWeight::SEMIBOLD).child(name.clone()))
                    .child(hint(if editor.page == Page::Forwards { "The owned forwarding process will be stopped before removing this local definition." } else { "This removes only the local record. External key files and host identity paths are not changed." }));
            }
        }
        div()
            .flex()
            .flex_col()
            .w(px(370.))
            .flex_shrink_0()
            .h_full()
            .border_l_1()
            .border_color(theme::border())
            .bg(theme::sidebar())
            .child(
                div()
                    .flex()
                    .items_center()
                    .gap_3()
                    .p_5()
                    .border_b_1()
                    .border_color(theme::border())
                    .child(
                        div()
                            .flex_1()
                            .text_lg()
                            .font_weight(FontWeight::SEMIBOLD)
                            .child(title),
                    )
                    .child(button("close-library-editor", "×").on_click(cx.listener(
                        |this, _, _, cx| {
                            this.library_editor = None;
                            cx.notify();
                        },
                    ))),
            )
            .child(
                div()
                    .id("library-editor-fields")
                    .flex()
                    .flex_col()
                    .w_full()
                    .min_w_0()
                    .flex_1()
                    .min_h_0()
                    .overflow_y_scroll()
                    .p_5()
                    .child(body)
                    .when(!editor.error.is_empty(), |body| {
                        body.child(
                            div()
                                .mt_4()
                                .text_color(theme::red())
                                .child(editor.error.clone()),
                        )
                    }),
            )
            .child(
                div()
                    .flex()
                    .gap_3()
                    .justify_end()
                    .p_5()
                    .border_t_1()
                    .border_color(theme::border())
                    .child(
                        button("cancel-library-editor", "Cancel").on_click(cx.listener(
                            |this, _, _, cx| {
                                this.library_editor = None;
                                cx.notify();
                            },
                        )),
                    )
                    .child(
                        primary(
                            "save-library-editor",
                            if deleting { "Remove" } else { "Save item" },
                        )
                        .when(deleting, |button| {
                            button.bg(theme::red()).border_color(theme::red())
                        })
                        .on_click(cx.listener(move |this, _, _, cx| {
                            if deleting {
                                this.delete_library_item(cx);
                            } else {
                                this.save_library_item(cx);
                            }
                        })),
                    ),
            )
    }

    fn render_library_keys(&self, cx: &mut Context<Self>) -> Div {
        div().flex().flex_col().gap_4()
            .child(hint("References to external key files. Key material stays outside the vault; authentication is handled by OpenSSH."))
            .when(self.data.keys.is_empty(), |body| body.child(empty("Your keychain is empty", "Add an existing private key path. No keys are generated, uploaded, or copied into the database.")))
            .children(self.data.keys.iter().enumerate().map(|(index, key)| {
                let edit_id = key.id.clone();
                let delete_id = key.id.clone();
                let name = key.name.clone();
                card().child(div().flex().items_center().gap_3().child(badge("KEY", theme::accent()))
                    .child(div().flex_1().font_weight(FontWeight::SEMIBOLD).child(key.name.clone()))
                    .child(badge("PATH ONLY", theme::muted())))
                    .child(div().font_family("Consolas").child(key.private_key_path.to_string_lossy().into_owned()))
                    .child(div().flex().gap_2().justify_end()
                        .child(button(("edit-key", index), "Edit").on_click(cx.listener(move |this, _, window, cx| this.open_library_editor(Page::Keys, Some(edit_id.clone()), window, cx))))
                        .child(button(("delete-key", index), "Remove").text_color(theme::red()).on_click(cx.listener(move |this, _, _, cx| this.request_library_delete(Page::Keys, delete_id.clone(), name.clone(), cx)))))
            }))
    }

    fn render_library_snippets(&self, cx: &mut Context<Self>) -> Div {
        let target = self
            .active_session
            .and_then(|index| self.sessions.get(index))
            .map(|tab| {
                tab.host
                    .as_ref()
                    .map(|host| format!("{} · {}:{}", host.label, host.destination(), host.port))
                    .unwrap_or_else(|| "LOCAL COMPUTER".into())
            });
        div().flex().flex_col().gap_4()
            .child(hint(target.map(|target| format!("Send target: {target}. Every send requires confirmation.")).unwrap_or_else(|| "No terminal selected. Open a session before sending; copying is always available.".into())))
            .when(self.data.snippets.is_empty(), |body| body.child(empty("Keep useful commands close", "Create reusable commands or multiline scripts. Saving and copying never executes them.")))
            .children(self.data.snippets.iter().enumerate().map(|(index, snippet)| {
                let edit_id = snippet.id.clone();
                let delete_id = snippet.id.clone();
                let snippet_id = snippet.id.clone();
                let name = snippet.name.clone();
                let copy = snippet.command.clone();
                let send = snippet.command.clone();
                let preview = snippet.command.lines().take(5).collect::<Vec<_>>().join("\n");
                card().child(div().flex().items_center().gap_3()
                    .child(badge("{ }", theme::accent())).child(div().flex_1().font_weight(FontWeight::SEMIBOLD).child(snippet.name.clone()))
                    .child(badge(snippet.group.clone(), theme::muted())))
                    .child(div().p_3().rounded_md().bg(theme::background()).font_family("Consolas").child(preview))
                    .when(snippet.command.lines().count() > 5, |body| body.child(hint("Preview: first five lines. Edit, copy, or review the complete script before sending.")))
                    .child(div().flex().flex_wrap().gap_2().justify_end()
                        .child(button(("copy-snippet", index), "Copy").on_click(cx.listener(move |this, _, _, cx| {
                            cx.write_to_clipboard(ClipboardItem::new_string(copy.clone()));
                            this.message("Complete snippet copied. Nothing was executed.", false, cx);
                        })))
                        .child(button(("edit-snippet", index), "Edit").on_click(cx.listener(move |this, _, window, cx| this.open_library_editor(Page::Snippets, Some(edit_id.clone()), window, cx))))
                        .child(button(("delete-snippet", index), "Remove").text_color(theme::red()).on_click(cx.listener(move |this, _, _, cx| this.request_library_delete(Page::Snippets, delete_id.clone(), name.clone(), cx))))
                        .child(primary(("send-snippet", index), "Review & send").on_click(cx.listener(move |this, _, _, cx| {
                            match validate_snippet("Snippet", &send) {
                                Ok(()) => this.request_command(send.clone(), Some(snippet_id.clone()), cx),
                                Err(error) => this.message(error.to_string(), true, cx),
                            }
                        }))))
            }))
    }

    fn render_library_forwards(
        &self,
        states: &HashMap<String, bool>,
        cx: &mut Context<Self>,
    ) -> Div {
        // A host can be removed elsewhere in the shell. Keep any surviving owned
        // process reachable here, even after its saved definition disappears.
        let orphans = self
            .tunnels
            .keys()
            .filter(|id| !self.data.forwards.iter().any(|item| &item.id == *id));
        div().flex().flex_col().gap_4()
            .child(hint("Start is explicit. Process status is not a readiness probe; this page never tests destination ports. Closing the app stops its owned tunnels."))
            .children(orphans.enumerate().map(|(index, id)| {
                let id = id.clone();
                card().child(badge("DEFINITION REMOVED", theme::amber()))
                    .child(hint(format!("Owned process {id}. Stop it to release its resources.")))
                    .child(button(("stop-orphan-forward", index), "Stop process").on_click(cx.listener(move |this, _, _, cx| { this.stop_library_tunnel(&id, cx); })))
            }))
            .when(self.data.forwards.is_empty(), |body| body.child(empty("Private access, on demand", "Save a local, remote, or dynamic SOCKS forwarding definition, then explicitly start it when needed.")))
            .children(self.data.forwards.iter().enumerate().map(|(index, forward)| {
                let lang = &self.data.preferences.language;
                let owned = self.tunnels.contains_key(&forward.id);
                let running = states.get(&forward.id).copied().unwrap_or(false);
                let host = self.data.hosts.iter().find(|host| host.id == forward.host_id);
                let host_label = host
                    .map(|host| format!("SSH host: {} · {}:{}", host.label, host.destination(), host.port))
                    .unwrap_or_else(|| format!("Missing SSH host · {}", forward.host_id));
                let target = if forward.kind == ForwardKind::Dynamic { "SOCKS proxy".into() } else { format!("{}:{}", forward.target_address, forward.target_port) };
                let edit_id = forward.id.clone();
                let delete_id = forward.id.clone();
                let toggle_id = forward.id.clone();
                let name = forward.name.clone();
                let status_label = if running {
                    tr_code(lang, "tunnel.running")
                } else if owned {
                    "STATE UNKNOWN"
                } else {
                    tr_code(lang, "tunnel.stopped")
                };
                card().child(div().flex().flex_wrap().items_center().gap_3()
                    .child(badge(kind_label(forward.kind), theme::accent()))
                    .child(div().flex_1().font_weight(FontWeight::SEMIBOLD).child(forward.name.clone()))
                    .when(forward.auto_start, |row| {
                        row.child(badge(tr_code(lang, "tunnel.auto_start"), theme::green()))
                    })
                    .child(badge(status_label, if running { theme::green() } else if owned { theme::amber() } else { theme::muted() })))
                    .child(hint(host_label))
                    .child(div().font_family("Consolas").child(format!("127.0.0.1:{}  →  {target}", forward.bind_port)))
                    .when(owned, |body| body.child(hint(if running { "Authentication / listener readiness is not verified." } else { "Status check and stop failed. Ownership retained; retry Stop before restarting." })))
                    .child(div().flex().flex_wrap().gap_2().justify_end()
                        .child(button(("edit-forward", index), tr_code(lang, "common.edit")).on_click(cx.listener(move |this, _, window, cx| this.open_library_editor(Page::Forwards, Some(edit_id.clone()), window, cx))))
                        .child(button(("delete-forward", index), tr_code(lang, "common.delete")).text_color(theme::red()).on_click(cx.listener(move |this, _, _, cx| this.request_library_delete(Page::Forwards, delete_id.clone(), name.clone(), cx))))
                        .child(primary(("toggle-forward", index), if owned { tr_code(lang, "tunnel.stop") } else { tr_code(lang, "tunnel.start") }).on_click(cx.listener(move |this, _, _, cx| {
                            if this.tunnels.contains_key(&toggle_id) { this.stop_library_tunnel(&toggle_id, cx); }
                            else { this.start_library_tunnel(&toggle_id, cx); }
                        }))))
            }))
    }

    fn render_library_activity(&self, cx: &mut Context<Self>) -> Div {
        div().flex().flex_col().gap_4()
            .child(div().flex().items_center().gap_3().child(hint("Latest 200 persisted audit records · newest first · outcomes are recorded facts, not health checks"))
                .child(div().flex_1()).child(button("refresh-library-audit", "Refresh").on_click(cx.listener(|this, _, _, cx| {
                    match this.store.audit_events(200) {
                        Ok(events) => { this.audit = events; cx.notify(); }
                        Err(error) => this.message(format!("Could not load activity: {error:#}"), true, cx),
                    }
                }))))
            .when(self.audit.is_empty(), |body| body.child(empty("No recorded activity", "Actual session, command, and vault actions appear here as they are recorded. No sample events are shown.")))
            .children(self.audit.iter().map(|event| {
                let host = event.host_id.as_ref().map(|id| self.data.hosts.iter().find(|host| &host.id == id)
                    .map(|host| host.label.clone()).unwrap_or_else(|| format!("Removed host · {id}"))).unwrap_or_else(|| "Local workspace".into());
                card().child(div().flex().flex_wrap().items_center().gap_3().child(badge(event.action.clone(), theme::accent()))
                    .child(div().flex_1().child(host)).child(hint(event.timestamp.clone())))
                    .child(div().child(event.detail.clone()))
                    .child(hint(format!("Outcome: {}", event.outcome)))
            }))
    }

    fn render_library_settings(&self, _window: &mut Window, cx: &mut Context<Self>) -> Div {
        // PowerShell literal quoting: paths are data, never interpolated shell syntax.
        let quote = |text: &str| format!("'{}'", text.replace('\'', "''"));
        let directory =
            std::path::absolute(&self.data_dir).unwrap_or_else(|_| self.data_dir.clone());
        let config = directory.join("ai").join("config");
        let login = format!(
            "& {} --config-dir {} login",
            quote(&self.data.preferences.qoder_executable.to_string_lossy()),
            quote(&config.to_string_lossy())
        );
        let copy_login = login.clone();
        let data_dir = directory.to_string_lossy().into_owned();
        let copy_dir = data_dir.clone();
        div().flex().flex_col().gap_5().max_w(px(820.))
            .child(card().child(div().text_lg().font_weight(FontWeight::SEMIBOLD).child("Terminal"))
                .child(div().flex().gap_4().child(field("FONT SIZE (8–32 PX)", &self.setting_font)).child(field("SCROLLBACK LINES (100–100000)", &self.setting_scrollback)))
                .child(hint("Terminal preferences apply to new sessions. Existing sessions keep their current font and scrollback.")))
            .child(card().child(div().text_lg().font_weight(FontWeight::SEMIBOLD).child("Keyboard shortcuts"))
                .child(hint("Ctrl+Shift+F · Search hosts     Ctrl+Shift+A · Toggle AI maintenance"))
                .child(hint("Ctrl+Shift+T · New local terminal     Ctrl+Tab · Next terminal     Ctrl+Shift+W · Close terminal"))
                .child(hint("Terminal: Ctrl+Shift+C · Copy selection or screen     Ctrl+Shift+V · Paste single-line text     Mouse wheel · Scroll history")))
            .child(card().child(div().text_lg().font_weight(FontWeight::SEMIBOLD).child("AI maintenance"))
                .child(
                    div()
                        .flex()
                        .items_end()
                        .gap_2()
                        .child(
                            div()
                                .flex_1()
                                .min_w_0()
                                .child(field("TRUSTED NATIVE QODER CLI EXECUTABLE", &self.setting_cli)),
                        )
                        .child(
                            button("choose-qoder-cli", "Choose executable...")
                                .flex_shrink_0()
                                .on_click(cx.listener(|this, _, window, cx| {
                                    let field = this.setting_cli.downgrade();
                                    let selected = pick_path(
                                        cx,
                                        "Select trusted Qoder CLI executable",
                                        false,
                                    );
                                    cx.spawn_in(window, async move |this, cx| {
                                        match selected.await {
                                            Ok(Some(path)) => {
                                                let path =
                                                    std::path::absolute(&path).unwrap_or(path);
                                                let _ = field.update_in(
                                                    cx,
                                                    |state, window, cx| {
                                                        state.set_value(
                                                            path.to_string_lossy().into_owned(),
                                                            window,
                                                            cx,
                                                        )
                                                    },
                                                );
                                            }
                                            Ok(None) => {}
                                            Err(error) => {
                                                let _ = this.update(cx, |this, cx| {
                                                    this.message(
                                                        format!(
                                                            "Could not choose Qoder CLI executable: {error:#}"
                                                        ),
                                                        true,
                                                        cx,
                                                    )
                                                });
                                            }
                                        }
                                    })
                                    .detach();
                                })),
                        ),
                )
                .child(hint("Only an explicit absolute path, the verified controlled directory under app data, or a trusted bare command on PATH (never the current working directory) is used, without arguments. Saving does not launch the CLI or connect to a server."))
                .child(hint("Separate AI login · run this in PowerShell after saving the executable setting:"))
                .child(div().bg(theme::background()).p_3().rounded_md().font_family("Consolas").child(login))
                .child(button("copy-ai-login", "Copy isolated login command").on_click(cx.listener(move |this, _, _, cx| {
                    cx.write_to_clipboard(ClipboardItem::new_string(copy_login.clone()));
                    this.message("Isolated login command copied. Run it yourself in PowerShell.", false, cx);
                })))
                .child(hint("The app uses a dedicated configuration and work directory, not your normal Qoder login. Directory isolation is not an OS sandbox; use only a trusted CLI. AI output is never executed automatically.")))
            .child(card().child(div().text_lg().font_weight(FontWeight::SEMIBOLD).child("Local workspace"))
                .child(hint("DATA DIRECTORY")).child(div().font_family("Consolas").child(data_dir))
                .child(hint("Workspace records, audit history and known_hosts are stored locally. Private key contents are not stored here. Saved connections use explicit vault settings, not your user SSH config. Protect this directory and its backups."))
                .child(button("copy-data-dir", "Copy directory path").on_click(cx.listener(move |this, _, _, cx| {
                    cx.write_to_clipboard(ClipboardItem::new_string(copy_dir.clone()));
                    this.message("Data directory path copied.", false, cx);
                }))))
            .child(div().flex().gap_3().justify_end()
                .child(button("reset-settings-form", "Discard changes").on_click(cx.listener(|this, _, window, cx| {
                    this.sync_settings_inputs(window, cx);
                    cx.notify();
                })))
                .child(primary("save-library-settings", "Save preferences").on_click(cx.listener(|this, _, _, cx| this.save_library_settings(cx)))))
    }

    pub fn render_library(&mut self, window: &mut Window, cx: &mut Context<Self>) -> Div {
        let (title, subtitle, create) = match self.page {
            Page::Keys => (
                "Keychain",
                "Your identities. Your files. Always under your control.",
                Some("Add key reference"),
            ),
            Page::Snippets => (
                "Snippets",
                "A personal command library, with deliberate execution.",
                Some("New snippet"),
            ),
            Page::Forwards => (
                "Port forwarding",
                "Secure routes to the services you need.",
                Some("New forward"),
            ),
            Page::Activity => (
                "Activity",
                "A local record of what actually happened.",
                None,
            ),
            Page::Settings => ("Settings", "Make this workspace your own.", None),
            _ => return div(),
        };
        let page = self.page;
        let states = self.library_tunnel_states(cx);
        let content = match page {
            Page::Keys => self.render_library_keys(cx),
            Page::Snippets => self.render_library_snippets(cx),
            Page::Forwards => self.render_library_forwards(&states, cx),
            Page::Activity => self.render_library_activity(cx),
            Page::Settings => self.render_library_settings(window, cx),
            _ => div(),
        };
        div()
            .flex()
            .size_full()
            .min_w_0()
            .child(
                div()
                    .flex()
                    .flex_col()
                    .flex_1()
                    .min_w_0()
                    .h_full()
                    .child(
                        div()
                            .flex()
                            .flex_wrap()
                            .items_center()
                            .gap_4()
                            .p_6()
                            .border_b_1()
                            .border_color(theme::border())
                            .child(section_title(title, subtitle))
                            .child(div().flex_1())
                            .when_some(create, |body, label| {
                                body.child(primary("create-library-item", label).on_click(
                                    cx.listener(move |this, _, window, cx| {
                                        this.open_library_editor(page, None, window, cx)
                                    }),
                                ))
                            }),
                    )
                    .child(
                        div()
                            .id("library-content")
                            .flex_1()
                            .min_h_0()
                            .overflow_y_scroll()
                            .p_6()
                            .child(content),
                    ),
            )
            .when(
                self.library_editor
                    .as_ref()
                    .is_some_and(|editor| editor.page == page),
                |body| body.child(self.render_library_editor(cx)),
            )
    }
}

#[cfg(test)]
mod tests {
    use super::{
        auto_start_forwards_for_host, parse_preferences, port_number, validate_key,
        validate_snippet,
    };
    use core_model::{ForwardKind, PortForward, Preferences};
    use std::{path::Path, prelude::v1::test};

    #[test]
    fn rejects_invalid_ports_and_terminal_settings() {
        for text in ["", "0", "65536", "-1", "abc"] {
            assert!(port_number(text, "Port").is_err());
        }
        assert_eq!(port_number("65535", "Port").unwrap(), 65535);
        let previous = Preferences::default();
        for text in ["NaN", "inf", "0", "33"] {
            assert!(parse_preferences(&previous, "qodercli", text, "10000").is_err());
        }
        for text in ["0", "99", "100001", "1.5"] {
            assert!(parse_preferences(&previous, "qodercli", "14", text).is_err());
        }
        assert!(parse_preferences(&previous, "qodercli --unsafe", "14", "10000").is_err());
        assert!(parse_preferences(&previous, "qodercli.cmd", "14", "10000").is_err());
        assert!(parse_preferences(&previous, "qodercli", "14.5", "10000").is_ok());
    }

    #[test]
    fn validates_key_paths_without_reading_files() {
        assert!(validate_key("Example", Path::new("relative-key")).is_err());
        assert!(validate_key("", Path::new("relative-key")).is_err());
        let path = std::env::current_dir()
            .unwrap()
            .join("nonexistent-test-key");
        assert!(validate_key("Example", &path).is_ok());
    }

    #[test]
    fn snippet_validation_preserves_scripts_but_rejects_escape_sequences() {
        assert!(validate_snippet("Inspect", "df -h\n\tdu -sh .\n").is_ok());
        assert!(validate_snippet("Inspect", "\x1b[2J").is_err());
        assert!(validate_snippet("Inspect", " ").is_err());
        assert!(validate_snippet("", "pwd").is_err());
    }

    #[test]
    fn auto_start_forwards_filter_by_host_and_flag() {
        let forwards = vec![
            PortForward {
                id: "f1".into(),
                name: "DB".into(),
                host_id: "h1".into(),
                kind: ForwardKind::Local,
                bind_port: 15432,
                target_address: "127.0.0.1".into(),
                target_port: 5432,
                auto_start: true,
            },
            PortForward {
                id: "f2".into(),
                name: "Manual".into(),
                host_id: "h1".into(),
                kind: ForwardKind::Local,
                bind_port: 8080,
                target_address: "127.0.0.1".into(),
                target_port: 80,
                auto_start: false,
            },
            PortForward {
                id: "f3".into(),
                name: "Other".into(),
                host_id: "h2".into(),
                kind: ForwardKind::Dynamic,
                bind_port: 1080,
                target_address: String::new(),
                target_port: 0,
                auto_start: true,
            },
        ];
        let h1 = auto_start_forwards_for_host(&forwards, "h1");
        assert_eq!(h1.len(), 1);
        assert_eq!(h1[0].id, "f1");
    }
}
