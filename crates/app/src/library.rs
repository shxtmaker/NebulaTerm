use anyhow::{Result, bail, ensure};
use core_model::{
    ForwardKind, HostProtocol, KeyReference, PortForward, Snippet,
    i18n::{
        Lang, audit_action_label, audit_outcome_label, display_group_name,
        localize_validation_error, tr,
    },
    validate_key, validate_snippet,
};
use gpui::{prelude::*, *};
use gpui_component::input::InputState;
use std::collections::HashMap;
use std::path::PathBuf;

use crate::{
    icons::{AppIcon, icon},
    shell::{Page, Workspace},
    theme,
    widgets::*,
};

pub struct LibraryEditor {
    workspace_dir: PathBuf,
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

fn port_number_for_lang(text: &str, label: &str, lang: Lang) -> Result<u16> {
    let port = text.parse::<u16>().ok().filter(|port| *port != 0);
    port.ok_or_else(|| {
        anyhow::anyhow!(match lang {
            Lang::Zh => format!("{label} 必须为 1 到 65535 之间的数字。"),
            Lang::En => format!("{label} must be between 1 and 65535."),
        })
    })
}

#[cfg(test)]
fn port_number(text: &str, label: &str) -> Result<u16> {
    port_number_for_lang(text, label, Lang::En)
}

#[cfg(test)]
fn parse_preferences(
    previous: &core_model::Preferences,
    cli: &str,
    font: &str,
    scrollback: &str,
) -> Result<core_model::Preferences> {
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
    Ok(core_model::Preferences {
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

fn kind_label_for_lang(kind: ForwardKind, lang: Lang) -> &'static str {
    match kind {
        ForwardKind::Local => tr(lang, "tunnel.local"),
        ForwardKind::Remote => tr(lang, "tunnel.remote"),
        ForwardKind::Dynamic => tr(lang, "tunnel.dynamic"),
    }
}

fn card() -> Div {
    div()
        .flex()
        .flex_col()
        .gap_3()
        .p_5()
        .w_full()
        .rounded_xl()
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
    fn item(&self, lang: Lang, cx: &App) -> Result<LibraryItem> {
        let id = self.original_id.clone().unwrap_or_else(core_model::new_id);
        match &self.form {
            LibraryForm::Key { name, path } => {
                let key = KeyReference {
                    id,
                    name: value(name, cx),
                    private_key_path: value(path, cx).into(),
                };
                if let Err(err) = validate_key(&key.name, &key.private_key_path) {
                    bail!("{}", localize_validation_error(lang, &err.to_string()));
                }
                Ok(LibraryItem::Key(key))
            }
            LibraryForm::Snippet {
                name,
                group,
                command,
            } => {
                // 保留命令正文里的换行与缩进。
                let snippet = Snippet {
                    id,
                    name: value(name, cx),
                    group: value(group, cx),
                    command: command.read(cx).value().to_string(),
                };
                if let Err(err) = validate_snippet(&snippet.name, &snippet.command) {
                    bail!("{}", localize_validation_error(lang, &err.to_string()));
                }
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
                    bind_port: port_number_for_lang(
                        &value(bind, cx),
                        tr(lang, "tunnel.bind_port"),
                        lang,
                    )?,
                    target_address: if *kind == ForwardKind::Dynamic {
                        String::new()
                    } else {
                        value(target, cx)
                    },
                    target_port: if *kind == ForwardKind::Dynamic {
                        0
                    } else {
                        port_number_for_lang(
                            &value(port, cx),
                            tr(lang, "tunnel.target_port"),
                            lang,
                        )?
                    },
                    auto_start: *auto_start,
                };
                if let Err(err) = forward.validate() {
                    bail!("{}", localize_validation_error(lang, &err.to_string()));
                }
                Ok(LibraryItem::Forward(forward))
            }
            LibraryForm::Delete { .. } => bail!(
                "{}",
                match lang {
                    Lang::Zh => "该条目正等待删除确认。",
                    Lang::En => "This item is awaiting deletion confirmation.",
                }
            ),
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
        let lang = self.lang();
        if page == Page::Forwards && id.as_ref().is_some_and(|id| self.tunnels.contains_key(id)) {
            self.message(tr(lang, "tunnel.stop_before_edit"), true, cx);
            return;
        }
        let form = match page {
            Page::Keys => {
                let item = id
                    .as_ref()
                    .and_then(|id| self.data.keys.iter().find(|item| &item.id == id));
                if id.is_some() && item.is_none() {
                    self.message(tr(lang, "key.missing_err"), true, cx);
                    return;
                }
                LibraryForm::Key {
                    name: input(
                        item.map_or("", |item| &item.name),
                        tr(lang, "key.name_placeholder"),
                        window,
                        cx,
                    ),
                    path: input(
                        &item
                            .map(|item| item.private_key_path.to_string_lossy().into_owned())
                            .unwrap_or_default(),
                        tr(lang, "key.path_placeholder"),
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
                    self.message(tr(lang, "snippet.missing_err"), true, cx);
                    return;
                }
                let command = item.map_or("", |item| item.command.as_str()).to_owned();
                LibraryForm::Snippet {
                    name: input(
                        item.map_or("", |item| &item.name),
                        tr(lang, "snippet.name_placeholder"),
                        window,
                        cx,
                    ),
                    group: input(
                        item.map_or("Personal", |item| &item.group),
                        tr(lang, "host.group_placeholder"),
                        window,
                        cx,
                    ),
                    command: cx.new(|cx| {
                        InputState::new(window, cx)
                            .multi_line(true)
                            .rows(8)
                            .placeholder(tr(lang, "snippet.command_placeholder"))
                            .default_value(command)
                    }),
                }
            }
            Page::Forwards => {
                let item = id
                    .as_ref()
                    .and_then(|id| self.data.forwards.iter().find(|item| &item.id == id));
                if id.is_some() && item.is_none() {
                    self.message(tr(lang, "tunnel.missing_err"), true, cx);
                    return;
                }
                LibraryForm::Forward {
                    name: input(
                        item.map_or("", |item| &item.name),
                        tr(lang, "tunnel.name_placeholder"),
                        window,
                        cx,
                    ),
                    host: input(
                        item.map_or("", |item| &item.host_id),
                        tr(lang, "tunnel.host_placeholder"),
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
            workspace_dir: self.data_dir.clone(),
            page,
            original_id: id,
            form,
            error: String::new(),
        });
        cx.notify();
    }

    fn save_library_item(&mut self, cx: &mut Context<Self>) {
        let lang = self.lang();
        let Some(editor) = &self.library_editor else {
            return;
        };
        if let Err(err) = crate::migration::ensure_draft_workspace_matches(
            &editor.workspace_dir,
            &self.data_dir,
            lang,
        ) {
            let msg = err.to_string();
            if let Some(editor) = &mut self.library_editor {
                editor.error = msg.clone();
            }
            self.message(msg, true, cx);
            return;
        }
        let editing = editor.original_id.is_some();
        let result = editor.item(lang, cx).and_then(|item| {
            if let LibraryItem::Forward(forward) = &item {
                ensure!(
                    !self.tunnels.contains_key(&forward.id),
                    "{}",
                    tr(lang, "tunnel.stop_before_save")
                );
                let host = self
                    .data
                    .hosts
                    .iter()
                    .find(|host| host.id == forward.host_id)
                    .ok_or_else(|| anyhow::anyhow!("{}", tr(lang, "tunnel.choose_ssh_host_err")))?;
                ensure!(
                    host.protocol == HostProtocol::Ssh,
                    "{}",
                    tr(lang, "tunnel.require_ssh_err")
                );
                if let Err(err) = host.validate() {
                    bail!("{}", localize_validation_error(lang, &err.to_string()));
                }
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
            self.message(tr(lang, "library.edited_gone"), true, cx);
            return;
        }
        if self.persist(cx) {
            self.library_editor = None;
            self.message(tr(lang, "common.saved_vault"), false, cx);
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
            workspace_dir: self.data_dir.clone(),
            page,
            original_id: Some(id),
            form: LibraryForm::Delete { name },
            error: String::new(),
        });
        cx.notify();
    }

    fn delete_library_item(&mut self, cx: &mut Context<Self>) {
        let lang = self.lang();
        let Some(editor) = &self.library_editor else {
            return;
        };
        if let Err(err) = crate::migration::ensure_draft_workspace_matches(
            &editor.workspace_dir,
            &self.data_dir,
            lang,
        ) {
            let msg = err.to_string();
            if let Some(editor) = &mut self.library_editor {
                editor.error = msg.clone();
            }
            self.message(msg, true, cx);
            return;
        }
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
            self.message(tr(lang, "library.removed_notice"), false, cx);
            self.record(host, action, &id, "removed");
        } else {
            self.data = previous;
            // 删除持久化失败时，已停止的进程仍保持停止状态。
        }
    }

    #[allow(dead_code)] // Wave 2B shell.rs auto-tunnel integration
    pub fn auto_bound_forwards_for_host(&self, host_id: &str) -> Vec<PortForward> {
        auto_start_forwards_for_host(&self.data.forwards, host_id)
    }

    /// 启动绑定到指定 SSH 主机且开启 `auto_start` 的端口转发隧道（供会话建立时调用）。
    #[allow(dead_code)] // Wave 2B shell.rs auto-tunnel integration
    pub fn start_auto_tunnels_for_host(&mut self, host: &core_model::Host, cx: &mut Context<Self>) {
        if host.protocol != HostProtocol::Ssh {
            return;
        }
        let forwards = self.auto_bound_forwards_for_host(&host.id);
        if forwards.is_empty() {
            return;
        }
        let lang = self.lang();
        let askpass = match self.host_askpass(host) {
            Ok(secret) => secret,
            Err(error) => {
                self.message(
                    match lang {
                        Lang::Zh => format!("已跳过自动启动隧道：读取凭据失败：{error:#}"),
                        Lang::En => format!(
                            "Auto-start tunnels skipped; failed to load credentials: {error:#}"
                        ),
                    },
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
                    failures.push(format!(
                        "{}: {}",
                        forward.name,
                        qoder_ai::redact_context(&format!("{error:#}"))
                    ));
                }
            }
        }

        if !failures.is_empty() {
            self.message(
                match lang {
                    Lang::Zh => format!("自动启动隧道失败：{}", failures.join("; ")),
                    Lang::En => format!("Auto-start tunnel error: {}", failures.join("; ")),
                },
                true,
                cx,
            );
        } else if started > 0 {
            self.message(
                match lang {
                    Lang::Zh => format!("已为 {} 自动启动 {started} 条端口转发隧道。", host.label),
                    Lang::En => {
                        format!("Started {started} auto-bound tunnel(s) for {}.", host.label)
                    }
                },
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
        let lang = self.lang();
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
                        match lang {
                            Lang::Zh => format!("无法停止自动绑定的隧道：{error:#}"),
                            Lang::En => format!("Could not stop auto-bound tunnel: {error:#}"),
                        },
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
        let lang = self.lang();
        if self.tunnels.contains_key(id) {
            self.message(tr(lang, "tunnel.already_running"), true, cx);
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
            self.message(tr(lang, "tunnel.host_removed_err"), true, cx);
            return;
        };
        let askpass = match self.host_askpass(&host) {
            Ok(secret) => secret,
            Err(error) => {
                self.message(
                    match lang {
                        Lang::Zh => format!("读取隧道关联主机的密码失败：{error:#}"),
                        Lang::En => format!("Could not load saved password for tunnel: {error:#}"),
                    },
                    true,
                    cx,
                );
                return;
            }
        };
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
                self.message(tr(lang, "tunnel.started_notice"), false, cx);
                self.record(
                    Some(host.id),
                    "forward.start",
                    &forward.id,
                    "process started; readiness unverified",
                );
            }
            Err(error) => {
                let detail = qoder_ai::redact_context(&format!("{error:#}"));
                self.message(
                    match lang {
                        Lang::Zh => format!("端口转发启动失败：{detail}"),
                        Lang::En => format!("Forwarding did not start: {detail}"),
                    },
                    true,
                    cx,
                );
                self.record(Some(host.id), "forward.start", &forward.id, "failed");
            }
        }
    }

    fn stop_library_tunnel(&mut self, id: &str, cx: &mut Context<Self>) -> bool {
        let lang = self.lang();
        let Some(tunnel) = self.tunnels.get_mut(id) else {
            return true;
        };
        if let Err(error) = tunnel.stop() {
            self.message(
                match lang {
                    Lang::Zh => format!("停止转发进程失败：{error:#}"),
                    Lang::En => format!("Could not stop the forwarding process: {error:#}"),
                },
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
        self.message(tr(lang, "tunnel.stopped_notice"), false, cx);
        self.record(host, "forward.stop", id, "stopped");
        true
    }

    fn library_tunnel_states(&mut self, cx: &mut Context<Self>) -> HashMap<String, bool> {
        let lang = self.lang();
        let mut states = HashMap::new();
        let mut exited = Vec::new();
        for (id, tunnel) in &mut self.tunnels {
            match tunnel.is_running() {
                Ok(true) => {
                    states.insert(id.clone(), true);
                }
                Ok(false) => exited.push((id.clone(), None)),
                Err(error) => match tunnel.stop() {
                    Ok(()) => exited.push((id.clone(), Some(format!("{error:#}")))),
                    Err(_) => {
                        states.insert(id.clone(), false);
                    }
                },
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
                let detail = qoder_ai::redact_context(&error);
                self.message(
                    match lang {
                        Lang::Zh => format!("端口转发已退出：{detail}"),
                        Lang::En => format!("Forwarding stopped: {detail}"),
                    },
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

    fn render_library_editor(&self, cx: &mut Context<Self>) -> Div {
        let lang = self.lang();
        let Some(editor) = &self.library_editor else {
            return div();
        };
        let deleting = matches!(editor.form, LibraryForm::Delete { .. });
        let (title, header_icon) = if deleting {
            (tr(lang, "library.editor_delete"), AppIcon::Trash2)
        } else if editor.original_id.is_some() {
            (
                tr(lang, "library.editor_edit"),
                match editor.page {
                    Page::Keys => AppIcon::KeyRound,
                    Page::Snippets => AppIcon::Zap,
                    _ => AppIcon::Network,
                },
            )
        } else {
            (
                tr(lang, "library.editor_create"),
                match editor.page {
                    Page::Keys => AppIcon::KeyRound,
                    Page::Snippets => AppIcon::Zap,
                    _ => AppIcon::Network,
                },
            )
        };
        let mut body = div().flex().flex_col().w_full().min_w_0().gap_4();
        match &editor.form {
            LibraryForm::Key { name, path } => {
                body = body
                    .child(field(tr(lang, "key.name").to_owned(), name))
                    .child(field(tr(lang, "key.path").to_owned(), path))
                    .child(
                        icon_button(
                            "choose-private-key",
                            AppIcon::FolderOpen,
                            tr(lang, "key.choose_file").to_owned(),
                        )
                        .on_click(cx.listener(|this, _, window, cx| {
                            let Some(LibraryEditor {
                                form: LibraryForm::Key { path: field, .. },
                                ..
                            }) = &this.library_editor
                            else {
                                return;
                            };
                            let lang = this.lang();
                            let field = field.downgrade();
                            let selected = pick_path(cx, tr(lang, "host.select_key_prompt"), false);
                            cx.spawn_in(window, async move |this, cx| match selected.await {
                                Ok(Some(path)) => {
                                    // 仅更新路径字段，不读取私钥内容。
                                    let _ = field.update_in(cx, |state, window, cx| {
                                        state.set_value(
                                            path.to_string_lossy().into_owned(),
                                            window,
                                            cx,
                                        )
                                    });
                                }
                                Ok(None) => {}
                                Err(error) => {
                                    let _ = this.update(cx, |this, cx| {
                                        let lang = this.lang();
                                        this.message(
                                            format!("{}: {error:#}", tr(lang, "key.choose_failed")),
                                            true,
                                            cx,
                                        )
                                    });
                                }
                            })
                            .detach();
                        })),
                    )
                    .child(hint(tr(lang, "key.editor_hint").to_owned()));
            }
            LibraryForm::Snippet {
                name,
                group,
                command,
            } => {
                body = body
                    .child(field(tr(lang, "snippet.name").to_owned(), name))
                    .child(field(tr(lang, "snippet.group").to_owned(), group))
                    .child(text_area(
                        tr(lang, "snippet.command").to_owned(),
                        command,
                        190.,
                    ))
                    .child(hint(tr(lang, "snippet.editor_hint").to_owned()));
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
                let selected_host_id = host.read(cx).value();
                let ssh_hosts: Vec<_> = self
                    .data
                    .hosts
                    .iter()
                    .filter(|choice| choice.protocol == HostProtocol::Ssh)
                    .collect();
                body = body
                    .child(field(tr(lang, "tunnel.name").to_owned(), name))
                    .child(field(tr(lang, "tunnel.ssh_host").to_owned(), host))
                    .child(
                        div()
                            .id("forward-host-choices")
                            .max_h(px(160.))
                            .overflow_y_scroll()
                            .flex()
                            .flex_col()
                            .gap_1p5()
                            .when(ssh_hosts.is_empty(), |body| {
                                body.child(hint(tr(lang, "tunnel.no_ssh_hosts").to_owned()))
                            })
                            .children(ssh_hosts.into_iter().enumerate().map(|(index, choice)| {
                                let id = choice.id.clone();
                                let selected = selected_host_id.as_ref().trim() == choice.id;
                                select_chip_with_icon(
                                    ("forward-host-choice", index),
                                    Some(AppIcon::Server),
                                    format!(
                                        "{} · {}:{}",
                                        choice.label,
                                        choice.destination(),
                                        choice.port
                                    ),
                                    selected,
                                )
                                .justify_start()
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
                        div().flex().flex_wrap().gap_1p5().children(
                            [
                                ForwardKind::Local,
                                ForwardKind::Remote,
                                ForwardKind::Dynamic,
                            ]
                            .into_iter()
                            .enumerate()
                            .map(|(index, choice)| {
                                select_chip_with_icon(
                                    ("forward-kind", index),
                                    Some(AppIcon::Network),
                                    kind_label_for_lang(choice, lang).to_owned(),
                                    *kind == choice,
                                )
                                .on_click(cx.listener(
                                    move |this, _, _, cx| {
                                        if let Some(LibraryEditor {
                                            form: LibraryForm::Forward { kind, .. },
                                            ..
                                        }) = &mut this.library_editor
                                        {
                                            *kind = choice;
                                        }
                                        cx.notify();
                                    },
                                ))
                            }),
                        ),
                    )
                    .child(field(tr(lang, "tunnel.bind_port").to_owned(), bind));
                body = if *kind == ForwardKind::Dynamic {
                    body.child(hint(tr(lang, "tunnel.dynamic_hint").to_owned()))
                } else {
                    body.child(field(tr(lang, "tunnel.target_address").to_owned(), target))
                        .child(field(tr(lang, "tunnel.target_port").to_owned(), port))
                        .child(hint(if *kind == ForwardKind::Local {
                            tr(lang, "tunnel.local_hint").to_owned()
                        } else {
                            tr(lang, "tunnel.remote_hint").to_owned()
                        }))
                };
                body = body
                    .child(
                        checkbox_button(
                            "toggle-forward-auto-start",
                            tr(lang, "tunnel.auto_start").to_owned(),
                            *auto_start,
                        )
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
                    .child(hint(tr(lang, "tunnel.save_hint").to_owned()));
            }
            LibraryForm::Delete { name } => {
                body = body
                    .child(div().font_weight(FontWeight::SEMIBOLD).child(name.clone()))
                    .child(hint(if editor.page == Page::Forwards {
                        tr(lang, "library.delete_forward_hint").to_owned()
                    } else {
                        tr(lang, "library.delete_item_hint").to_owned()
                    }));
            }
        }
        div()
            .flex()
            .flex_col()
            .w(px(400.))
            .flex_shrink_0()
            .h_full()
            .border_l_1()
            .border_color(theme::border())
            .bg(theme::panel())
            .child(
                div()
                    .flex()
                    .items_center()
                    .gap_2p5()
                    .px_5()
                    .py_4()
                    .border_b_1()
                    .border_color(theme::border())
                    .child(
                        div()
                            .text_color(if deleting {
                                theme::red()
                            } else {
                                theme::accent()
                            })
                            .child(icon(header_icon, 16.)),
                    )
                    .child(
                        div()
                            .flex_1()
                            .text_base()
                            .font_weight(FontWeight::SEMIBOLD)
                            .child(title.to_owned()),
                    )
                    .child(
                        square_icon_button("close-library-editor", AppIcon::Close, 28.).on_click(
                            cx.listener(|this, _, _, cx| {
                                this.library_editor = None;
                                cx.notify();
                            }),
                        ),
                    ),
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
                                .p_2p5()
                                .rounded_md()
                                .bg(theme::red_soft())
                                .border_1()
                                .border_color(theme::red().opacity(0.4))
                                .text_xs()
                                .text_color(theme::red())
                                .child(editor.error.clone()),
                        )
                    }),
            )
            .child(
                div()
                    .flex()
                    .gap_2p5()
                    .justify_end()
                    .p_4()
                    .border_t_1()
                    .border_color(theme::border())
                    .child(
                        icon_button(
                            "cancel-library-editor",
                            AppIcon::Close,
                            tr(lang, "common.cancel").to_owned(),
                        )
                        .on_click(cx.listener(|this, _, _, cx| {
                            this.library_editor = None;
                            cx.notify();
                        })),
                    )
                    .child(
                        primary_icon_button(
                            "save-library-editor",
                            if deleting {
                                AppIcon::Trash2
                            } else {
                                AppIcon::Save
                            },
                            if deleting {
                                tr(lang, "common.remove").to_owned()
                            } else {
                                tr(lang, "library.save_item").to_owned()
                            },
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
        let lang = self.lang();
        div()
            .flex()
            .flex_col()
            .w_full()
            .min_w_0()
            .gap_4()
            .child(hint(tr(lang, "key.hint").to_owned()))
            .when(self.data.keys.is_empty(), |body| {
                body.child(empty_with_icon(
                    AppIcon::KeyRound,
                    tr(lang, "key.empty_title").to_owned(),
                    tr(lang, "key.empty_detail").to_owned(),
                ))
            })
            .children(self.data.keys.iter().enumerate().map(|(index, key)| {
                let edit_id = key.id.clone();
                let delete_id = key.id.clone();
                let name = key.name.clone();
                card()
                    .child(
                        div()
                            .flex()
                            .items_center()
                            .gap_2p5()
                            .child(icon_badge(
                                AppIcon::KeyRound,
                                tr(lang, "host.key_badge").to_owned(),
                                theme::accent(),
                            ))
                            .child(
                                div()
                                    .flex_1()
                                    .min_w_0()
                                    .truncate()
                                    .font_weight(FontWeight::SEMIBOLD)
                                    .child(key.name.clone()),
                            )
                            .child(badge(tr(lang, "key.path_only").to_owned(), theme::muted())),
                    )
                    .child(
                        div()
                            .px_3()
                            .py_2()
                            .rounded_md()
                            .bg(theme::background())
                            .border_1()
                            .border_color(theme::subtle_border())
                            .font_family("Consolas")
                            .text_xs()
                            .child(key.private_key_path.to_string_lossy().into_owned()),
                    )
                    .child(
                        div()
                            .flex()
                            .gap_2()
                            .justify_end()
                            .child(
                                compact_icon_button(
                                    ("edit-key", index),
                                    AppIcon::Pencil,
                                    tr(lang, "common.edit").to_owned(),
                                )
                                .on_click(cx.listener(
                                    move |this, _, window, cx| {
                                        this.open_library_editor(
                                            Page::Keys,
                                            Some(edit_id.clone()),
                                            window,
                                            cx,
                                        )
                                    },
                                )),
                            )
                            .child(
                                compact_danger_button(
                                    ("delete-key", index),
                                    AppIcon::Trash2,
                                    tr(lang, "common.remove").to_owned(),
                                )
                                .on_click(cx.listener(
                                    move |this, _, _, cx| {
                                        this.request_library_delete(
                                            Page::Keys,
                                            delete_id.clone(),
                                            name.clone(),
                                            cx,
                                        )
                                    },
                                )),
                            ),
                    )
            }))
    }

    fn render_library_snippets(&self, cx: &mut Context<Self>) -> Div {
        let lang = self.lang();
        let target = self
            .active_session
            .and_then(|index| self.sessions.get(index))
            .map(|tab| {
                tab.host
                    .as_ref()
                    .map(|host| format!("{} · {}:{}", host.label, host.destination(), host.port))
                    .unwrap_or_else(|| tr(lang, "terminal.local_computer").into())
            });
        div()
            .flex()
            .flex_col()
            .w_full()
            .min_w_0()
            .gap_4()
            .child(hint(
                target
                    .map(|target| {
                        format!(
                            "{}: {target} · {}",
                            tr(lang, "snippet.send_target_prefix"),
                            tr(lang, "snippet.send_target_hint")
                        )
                    })
                    .unwrap_or_else(|| tr(lang, "snippet.no_terminal_hint").into()),
            ))
            .when(self.data.snippets.is_empty(), |body| {
                body.child(empty_with_icon(
                    AppIcon::Zap,
                    tr(lang, "snippet.empty_title").to_owned(),
                    tr(lang, "snippet.empty_detail").to_owned(),
                ))
            })
            .children(
                self.data
                    .snippets
                    .iter()
                    .enumerate()
                    .map(|(index, snippet)| {
                        let edit_id = snippet.id.clone();
                        let delete_id = snippet.id.clone();
                        let snippet_id = snippet.id.clone();
                        let name = snippet.name.clone();
                        let copy = snippet.command.clone();
                        let send = snippet.command.clone();
                        let preview = snippet
                            .command
                            .lines()
                            .take(5)
                            .collect::<Vec<_>>()
                            .join("\n");
                        let group_label = display_group_name(lang, &snippet.group).into_owned();
                        card()
                            .child(
                                div()
                                    .flex()
                                    .items_center()
                                    .gap_2p5()
                                    .child(icon_badge(
                                        AppIcon::Zap,
                                        tr(lang, "snippet.title").to_owned(),
                                        theme::accent(),
                                    ))
                                    .child(
                                        div()
                                            .flex_1()
                                            .min_w_0()
                                            .truncate()
                                            .font_weight(FontWeight::SEMIBOLD)
                                            .child(snippet.name.clone()),
                                    )
                                    .child(badge(group_label, theme::muted())),
                            )
                            .child(
                                div()
                                    .p_3()
                                    .rounded_md()
                                    .bg(theme::background())
                                    .border_1()
                                    .border_color(theme::subtle_border())
                                    .font_family("Consolas")
                                    .text_xs()
                                    .child(preview),
                            )
                            .when(snippet.command.lines().count() > 5, |body| {
                                body.child(hint(tr(lang, "snippet.preview_hint").to_owned()))
                            })
                            .child(
                                div()
                                    .flex()
                                    .flex_wrap()
                                    .gap_2()
                                    .justify_end()
                                    .child(
                                        compact_icon_button(
                                            ("copy-snippet", index),
                                            AppIcon::Copy,
                                            tr(lang, "common.copy").to_owned(),
                                        )
                                        .on_click(
                                            cx.listener(move |this, _, _, cx| {
                                                let lang = this.lang();
                                                cx.write_to_clipboard(ClipboardItem::new_string(
                                                    copy.clone(),
                                                ));
                                                this.message(
                                                    tr(lang, "snippet.copied_notice"),
                                                    false,
                                                    cx,
                                                );
                                            }),
                                        ),
                                    )
                                    .child(
                                        compact_icon_button(
                                            ("edit-snippet", index),
                                            AppIcon::Pencil,
                                            tr(lang, "common.edit").to_owned(),
                                        )
                                        .on_click(
                                            cx.listener(move |this, _, window, cx| {
                                                this.open_library_editor(
                                                    Page::Snippets,
                                                    Some(edit_id.clone()),
                                                    window,
                                                    cx,
                                                )
                                            }),
                                        ),
                                    )
                                    .child(
                                        compact_danger_button(
                                            ("delete-snippet", index),
                                            AppIcon::Trash2,
                                            tr(lang, "common.remove").to_owned(),
                                        )
                                        .on_click(
                                            cx.listener(move |this, _, _, cx| {
                                                this.request_library_delete(
                                                    Page::Snippets,
                                                    delete_id.clone(),
                                                    name.clone(),
                                                    cx,
                                                )
                                            }),
                                        ),
                                    )
                                    .child(
                                        compact_primary_button(
                                            ("send-snippet", index),
                                            AppIcon::Send,
                                            tr(lang, "snippet.review_send").to_owned(),
                                        )
                                        .on_click(
                                            cx.listener(move |this, _, _, cx| {
                                                let lang = this.lang();
                                                match validate_snippet("Snippet", &send) {
                                                    Ok(()) => this.request_command(
                                                        send.clone(),
                                                        Some(snippet_id.clone()),
                                                        crate::shell::CommandRequestSource::LibrarySnippet,
                                                        cx,
                                                    ),
                                                    Err(error) => this.message(
                                                        localize_validation_error(
                                                            lang,
                                                            &error.to_string(),
                                                        )
                                                        .into_owned(),
                                                        true,
                                                        cx,
                                                    ),
                                                }
                                            }),
                                        ),
                                    ),
                            )
                    }),
            )
    }

    fn render_library_forwards(
        &self,
        states: &HashMap<String, bool>,
        cx: &mut Context<Self>,
    ) -> Div {
        let lang = self.lang();
        // 若主机在其他页面被删除，仍保留其尚未停止的托管转发进程入口。
        let orphans = self
            .tunnels
            .keys()
            .filter(|id| !self.data.forwards.iter().any(|item| &item.id == *id));
        div()
            .flex()
            .flex_col()
            .w_full()
            .min_w_0()
            .gap_4()
            .child(hint(tr(lang, "tunnel.hint").to_owned()))
            .children(orphans.enumerate().map(|(index, id)| {
                let id = id.clone();
                card()
                    .child(icon_badge(
                        AppIcon::TriangleAlert,
                        tr(lang, "tunnel.def_removed").to_owned(),
                        theme::amber(),
                    ))
                    .child(hint(format!("{}: {id}", tr(lang, "tunnel.orphan_hint"))))
                    .child(
                        div().flex().justify_end().child(
                            compact_danger_button(
                                ("stop-orphan-forward", index),
                                AppIcon::Square,
                                tr(lang, "tunnel.stop_process").to_owned(),
                            )
                            .on_click(cx.listener(
                                move |this, _, _, cx| {
                                    this.stop_library_tunnel(&id, cx);
                                },
                            )),
                        ),
                    )
            }))
            .when(self.data.forwards.is_empty(), |body| {
                body.child(empty_with_icon(
                    AppIcon::Network,
                    tr(lang, "tunnel.empty_title").to_owned(),
                    tr(lang, "tunnel.empty_detail").to_owned(),
                ))
            })
            .children(
                self.data
                    .forwards
                    .iter()
                    .enumerate()
                    .map(|(index, forward)| {
                        let owned = self.tunnels.contains_key(&forward.id);
                        let running = states.get(&forward.id).copied().unwrap_or(false);
                        let host = self
                            .data
                            .hosts
                            .iter()
                            .find(|host| host.id == forward.host_id);
                        let host_label = host
                            .map(|host| {
                                format!(
                                    "{}: {} · {}:{}",
                                    tr(lang, "tunnel.ssh_host_prefix"),
                                    host.label,
                                    host.destination(),
                                    host.port
                                )
                            })
                            .unwrap_or_else(|| {
                                format!(
                                    "{} · {}",
                                    tr(lang, "tunnel.missing_ssh_host"),
                                    forward.host_id
                                )
                            });
                        let target = if forward.kind == ForwardKind::Dynamic {
                            tr(lang, "tunnel.socks_proxy").into()
                        } else {
                            format!("{}:{}", forward.target_address, forward.target_port)
                        };
                        let edit_id = forward.id.clone();
                        let delete_id = forward.id.clone();
                        let toggle_id = forward.id.clone();
                        let name = forward.name.clone();
                        let (status_label, status_icon, status_color) = if running {
                            (tr(lang, "tunnel.running"), AppIcon::Play, theme::green())
                        } else if owned {
                            (
                                tr(lang, "tunnel.state_unknown"),
                                AppIcon::TriangleAlert,
                                theme::amber(),
                            )
                        } else {
                            (tr(lang, "tunnel.stopped"), AppIcon::Square, theme::muted())
                        };
                        card()
                            .child(
                                div()
                                    .flex()
                                    .flex_wrap()
                                    .items_center()
                                    .gap_2()
                                    .child(icon_badge(
                                        AppIcon::Network,
                                        kind_label_for_lang(forward.kind, lang).to_owned(),
                                        theme::accent(),
                                    ))
                                    .child(
                                        div()
                                            .flex_1()
                                            .min_w_0()
                                            .truncate()
                                            .font_weight(FontWeight::SEMIBOLD)
                                            .child(forward.name.clone()),
                                    )
                                    .when(forward.auto_start, |row| {
                                        row.child(icon_badge(
                                            AppIcon::Zap,
                                            tr(lang, "tunnel.auto_start").to_owned(),
                                            theme::green(),
                                        ))
                                    })
                                    .child(icon_badge(
                                        status_icon,
                                        status_label.to_owned(),
                                        status_color,
                                    )),
                            )
                            .child(hint(host_label))
                            .child(
                                div()
                                    .px_3()
                                    .py_2()
                                    .rounded_md()
                                    .bg(theme::background())
                                    .border_1()
                                    .border_color(theme::subtle_border())
                                    .font_family("Consolas")
                                    .text_xs()
                                    .child(format!("127.0.0.1:{}  →  {target}", forward.bind_port)),
                            )
                            .when(owned, |body| {
                                body.child(hint(if running {
                                    tr(lang, "tunnel.unverified_hint").to_owned()
                                } else {
                                    tr(lang, "tunnel.stop_retry_hint").to_owned()
                                }))
                            })
                            .child(
                                div()
                                    .flex()
                                    .flex_wrap()
                                    .gap_2()
                                    .justify_end()
                                    .child(
                                        compact_icon_button(
                                            ("edit-forward", index),
                                            AppIcon::Pencil,
                                            tr(lang, "common.edit").to_owned(),
                                        )
                                        .on_click(
                                            cx.listener(move |this, _, window, cx| {
                                                this.open_library_editor(
                                                    Page::Forwards,
                                                    Some(edit_id.clone()),
                                                    window,
                                                    cx,
                                                )
                                            }),
                                        ),
                                    )
                                    .child(
                                        compact_danger_button(
                                            ("delete-forward", index),
                                            AppIcon::Trash2,
                                            tr(lang, "common.delete").to_owned(),
                                        )
                                        .on_click(
                                            cx.listener(move |this, _, _, cx| {
                                                this.request_library_delete(
                                                    Page::Forwards,
                                                    delete_id.clone(),
                                                    name.clone(),
                                                    cx,
                                                )
                                            }),
                                        ),
                                    )
                                    .child(
                                        compact_primary_button(
                                            ("toggle-forward", index),
                                            if owned {
                                                AppIcon::Square
                                            } else {
                                                AppIcon::Play
                                            },
                                            if owned {
                                                tr(lang, "tunnel.stop").to_owned()
                                            } else {
                                                tr(lang, "tunnel.start").to_owned()
                                            },
                                        )
                                        .when(owned, |b| {
                                            b.bg(theme::red()).border_color(theme::red())
                                        })
                                        .on_click(
                                            cx.listener(move |this, _, _, cx| {
                                                if this.tunnels.contains_key(&toggle_id) {
                                                    this.stop_library_tunnel(&toggle_id, cx);
                                                } else {
                                                    this.start_library_tunnel(&toggle_id, cx);
                                                }
                                            }),
                                        ),
                                    ),
                            )
                    }),
            )
    }

    fn render_library_activity(&self, cx: &mut Context<Self>) -> Div {
        let lang = self.lang();
        let shown = self.audit.len();
        let total = self.audit_total_count.max(shown);
        let has_more = self.audit_next_cursor.is_some();
        let count_text = match lang {
            Lang::Zh => format!("已显示 {shown} / 共 {total} 条"),
            Lang::En => format!("Showing {shown} / {total}"),
        };
        div()
            .flex()
            .flex_col()
            .w_full()
            .min_w_0()
            .gap_4()
            .child(
                div()
                    .flex()
                    .flex_wrap()
                    .items_center()
                    .gap_3()
                    .child(hint(tr(lang, "audit.hint").to_owned()))
                    .child(badge(count_text, theme::accent()))
                    .child(div().flex_1())
                    .child(
                        compact_icon_button(
                            "refresh-library-audit",
                            AppIcon::RefreshCw,
                            tr(lang, "common.refresh").to_owned(),
                        )
                        .on_click(cx.listener(|this, _, _, cx| {
                            let lang = this.lang();
                            match this.reload_audit_first_page() {
                                Ok(()) => cx.notify(),
                                Err(error) => this.message(
                                    format!("{}: {error:#}", tr(lang, "audit.load_failed")),
                                    true,
                                    cx,
                                ),
                            }
                        })),
                    ),
            )
            .when(self.audit.is_empty(), |body| {
                body.child(empty_with_icon(
                    AppIcon::ShieldCheck,
                    tr(lang, "audit.empty").to_owned(),
                    tr(lang, "audit.empty_detail").to_owned(),
                ))
            })
            .children(self.audit.iter().map(|event| {
                let host = event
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
                    .unwrap_or_else(|| tr(lang, "audit.local_workspace").into());
                let action_text = audit_action_label(lang, &event.action).into_owned();
                let outcome_text = audit_outcome_label(lang, &event.outcome).into_owned();
                card()
                    .child(
                        div()
                            .flex()
                            .flex_wrap()
                            .items_center()
                            .gap_2p5()
                            .child(icon_badge(
                                AppIcon::ShieldCheck,
                                action_text,
                                theme::accent(),
                            ))
                            .child(
                                div()
                                    .flex_1()
                                    .min_w_0()
                                    .font_weight(FontWeight::MEDIUM)
                                    .child(host),
                            )
                            .child(hint(event.timestamp.clone())),
                    )
                    .child(div().text_sm().child(event.detail.clone()))
                    .child(hint(format!(
                        "{}: {outcome_text}",
                        tr(lang, "audit.outcome_prefix")
                    )))
            }))
            .when(!self.audit.is_empty(), |body| {
                body.child(
                    div()
                        .flex()
                        .items_center()
                        .justify_center()
                        .py_2()
                        .child(if has_more {
                            compact_icon_button(
                                "audit-load-more",
                                AppIcon::ChevronDown,
                                tr(lang, "audit.load_more").to_owned(),
                            )
                            .on_click(cx.listener(|this, _, _, cx| {
                                this.load_more_audit_events(cx);
                            }))
                            .into_any_element()
                        } else {
                            hint(tr(lang, "audit.all_loaded").to_owned()).into_any_element()
                        }),
                )
            })
    }

    pub fn render_library(&mut self, _window: &mut Window, cx: &mut Context<Self>) -> Div {
        let lang = self.lang();
        let (page_icon, title, subtitle, create) = match self.page {
            Page::Keys => (
                AppIcon::KeyRound,
                tr(lang, "key.title"),
                tr(lang, "key.subtitle"),
                Some(tr(lang, "key.add")),
            ),
            Page::Snippets => (
                AppIcon::Zap,
                tr(lang, "snippet.title"),
                tr(lang, "snippet.subtitle"),
                Some(tr(lang, "snippet.add")),
            ),
            Page::Forwards => (
                AppIcon::Network,
                tr(lang, "tunnel.title"),
                tr(lang, "tunnel.subtitle"),
                Some(tr(lang, "tunnel.add")),
            ),
            Page::Activity => (
                AppIcon::ShieldCheck,
                tr(lang, "audit.title"),
                tr(lang, "audit.details_subtitle"),
                None,
            ),
            _ => return div(),
        };
        let page = self.page;
        let states = self.library_tunnel_states(cx);
        let content = match page {
            Page::Keys => self.render_library_keys(cx),
            Page::Snippets => self.render_library_snippets(cx),
            Page::Forwards => self.render_library_forwards(&states, cx),
            Page::Activity => self.render_library_activity(cx),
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
                            .px_6()
                            .py_5()
                            .border_b_1()
                            .border_color(theme::border())
                            .when(page == Page::Activity, |header| {
                                header.child(
                                    icon_button(
                                        "back-to-settings",
                                        AppIcon::ArrowLeft,
                                        tr(lang, "audit.back_to_settings").to_owned(),
                                    )
                                    .on_click(cx.listener(
                                        |this, _, _, cx| {
                                            this.page = Page::Settings;
                                            this.sync_terminal_visibility(cx);
                                            this.sync_monitor_visibility(cx);
                                            cx.notify();
                                        },
                                    )),
                                )
                            })
                            .child(page_header(
                                page_icon,
                                title.to_owned(),
                                subtitle.to_owned(),
                            ))
                            .child(div().flex_1())
                            .when_some(create, |body, label| {
                                body.child(
                                    primary_icon_button(
                                        "create-library-item",
                                        AppIcon::Plus,
                                        label.to_owned(),
                                    )
                                    .on_click(cx.listener(
                                        move |this, _, window, cx| {
                                            this.open_library_editor(page, None, window, cx)
                                        },
                                    )),
                                )
                            }),
                    )
                    .child(
                        div()
                            .id("library-content")
                            .flex()
                            .flex_col()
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
