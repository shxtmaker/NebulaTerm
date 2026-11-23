use crate::{
    shell::{Confirmation, Workspace},
    theme,
    widgets::*,
};
use core_model::{
    Host, HostProtocol, SerialConfig, SerialFlowControl, SerialParity, i18n::tr_code,
};
use gpui::{prelude::*, *};
use gpui_component::input::{Input, InputEvent, InputState};

const SERIAL_BAUD_RATES: &[u32] = &[9600, 19200, 38400, 57600, 115200, 230400, 460800, 921600];

pub struct HostEditor {
    original: Host,
    protocol: HostProtocol,
    label: Entity<InputState>,
    address: Entity<InputState>,
    port: Entity<InputState>,
    username: Entity<InputState>,
    group: Entity<InputState>,
    tags: Entity<InputState>,
    identity: Entity<InputState>,
    jump: Entity<InputState>,
    rdp_domain: Entity<InputState>,
    serial_port: Entity<InputState>,
    available_serial_ports: Vec<String>,
    serial_baud_rate: u32,
    serial_data_bits: u8,
    serial_parity: SerialParity,
    serial_stop_bits: u8,
    serial_flow_control: SerialFlowControl,
    password: Entity<InputState>,
    password_masked: bool,
    save_password: bool,
    clear_saved_password: bool,
    error: String,
    _subscriptions: Vec<Subscription>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum PasswordAction {
    KeepExisting,
    Save(String),
    Delete,
    None,
}

fn resolve_password_action(
    had_saved: bool,
    save_checked: bool,
    clear_requested: bool,
    entered: &str,
) -> anyhow::Result<PasswordAction> {
    if clear_requested {
        return Ok(PasswordAction::Delete);
    }
    if !entered.is_empty() {
        if save_checked {
            return Ok(PasswordAction::Save(entered.to_owned()));
        }
        return Ok(if had_saved {
            PasswordAction::KeepExisting
        } else {
            PasswordAction::None
        });
    }
    if save_checked {
        if had_saved {
            Ok(PasswordAction::KeepExisting)
        } else {
            anyhow::bail!("Enter a password to save, or uncheck Save password securely.")
        }
    } else if had_saved {
        Ok(PasswordAction::Delete)
    } else {
        Ok(PasswordAction::None)
    }
}

fn default_port_for_protocol(protocol: HostProtocol) -> &'static str {
    match protocol {
        HostProtocol::Ssh => "22",
        HostProtocol::Telnet => "23",
        HostProtocol::Serial => "0",
        HostProtocol::Rdp => "3389",
    }
}

fn is_standard_protocol_port(text: &str) -> bool {
    matches!(text.trim(), "" | "0" | "22" | "23" | "3389")
}

impl HostEditor {
    fn new(host: Host, window: &mut Window, cx: &mut Context<Workspace>) -> Self {
        let serial = host.serial.clone().unwrap_or_default();
        let available_serial_ports = if host.protocol == HostProtocol::Serial {
            ssh_transport::list_serial_ports()
        } else {
            Vec::new()
        };
        let initial_serial_port = if serial.port.is_empty() {
            available_serial_ports.first().cloned().unwrap_or_default()
        } else {
            serial.port.clone()
        };
        let port_text = if host.port == 0 {
            default_port_for_protocol(host.protocol).to_owned()
        } else {
            host.port.to_string()
        };
        let password_placeholder = if host.has_saved_password {
            "Saved password in vault (leave blank to keep)"
        } else {
            "Enter password (optional)"
        };
        let password = cx.new(|cx| {
            InputState::new(window, cx)
                .masked(true)
                .placeholder(password_placeholder)
        });
        let sub = cx.subscribe(&password, |this, entity, event: &InputEvent, cx| {
            if matches!(event, InputEvent::Change) {
                let empty = entity.read(cx).value().is_empty();
                if let Some(editor) = &mut this.host_editor
                    && !empty
                {
                    editor.save_password = true;
                    editor.clear_saved_password = false;
                    cx.notify();
                }
            }
        });

        Self {
            protocol: host.protocol,
            label: input(&host.label, "Production web server", window, cx),
            address: input(&host.address, "Hostname or IP address", window, cx),
            port: input(&port_text, default_port_for_protocol(host.protocol), window, cx),
            username: input(&host.username, "Default OS user (optional)", window, cx),
            group: input(&host.group, "Personal", window, cx),
            tags: input(&host.tags.join(", "), "production, linux", window, cx),
            identity: input(
                &host
                    .identity_file
                    .as_ref()
                    .map(|p| p.to_string_lossy().into_owned())
                    .unwrap_or_default(),
                "Optional private key file",
                window,
                cx,
            ),
            jump: input(
                host.jump_host.as_deref().unwrap_or(""),
                "Optional user@bastion:22",
                window,
                cx,
            ),
            rdp_domain: input(
                host.rdp_domain.as_deref().unwrap_or(""),
                "Optional Windows domain (e.g. CORP)",
                window,
                cx,
            ),
            serial_port: input(&initial_serial_port, "COM3 or /dev/ttyUSB0", window, cx),
            available_serial_ports,
            serial_baud_rate: serial.baud_rate,
            serial_data_bits: serial.data_bits,
            serial_parity: serial.parity,
            serial_stop_bits: serial.stop_bits,
            serial_flow_control: serial.flow_control,
            password,
            password_masked: true,
            save_password: host.has_saved_password,
            clear_saved_password: false,
            original: host,
            error: String::new(),
            _subscriptions: vec![sub],
        }
    }

    fn build_host_and_password_action(&self, cx: &App) -> anyhow::Result<(Host, PasswordAction)> {
        let value = |field: &Entity<InputState>| field.read(cx).value().trim().to_string();
        let mut host = self.original.clone();
        host.protocol = self.protocol;
        host.label = value(&self.label);
        host.group = value(&self.group);
        if host.group.is_empty() {
            host.group = "Personal".into();
        }
        host.tags = value(&self.tags)
            .split(',')
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_owned)
            .collect();

        match self.protocol {
            HostProtocol::Ssh => {
                host.address = value(&self.address);
                host.port = value(&self.port)
                    .parse()
                    .ok()
                    .filter(|p| *p != 0)
                    .ok_or_else(|| anyhow::anyhow!("Port must be between 1 and 65535"))?;
                host.username = value(&self.username);
                let identity = value(&self.identity);
                host.identity_file = (!identity.is_empty()).then(|| identity.into());
                let jump = value(&self.jump);
                host.jump_host = (!jump.is_empty()).then_some(jump);
                host.serial = None;
                host.rdp_domain = None;
            }
            HostProtocol::Telnet => {
                host.address = value(&self.address);
                host.port = value(&self.port)
                    .parse()
                    .ok()
                    .filter(|p| *p != 0)
                    .ok_or_else(|| anyhow::anyhow!("Port must be between 1 and 65535"))?;
                host.username.clear();
                host.identity_file = None;
                host.jump_host = None;
                host.serial = None;
                host.rdp_domain = None;
            }
            HostProtocol::Serial => {
                host.address.clear();
                host.port = 0;
                host.username.clear();
                host.identity_file = None;
                host.jump_host = None;
                host.rdp_domain = None;
                host.serial = Some(SerialConfig {
                    port: value(&self.serial_port),
                    baud_rate: self.serial_baud_rate,
                    data_bits: self.serial_data_bits,
                    stop_bits: self.serial_stop_bits,
                    parity: self.serial_parity,
                    flow_control: self.serial_flow_control,
                });
            }
            HostProtocol::Rdp => {
                host.address = value(&self.address);
                host.port = value(&self.port)
                    .parse()
                    .ok()
                    .filter(|p| *p != 0)
                    .ok_or_else(|| anyhow::anyhow!("Port must be between 1 and 65535"))?;
                host.username = value(&self.username);
                let domain = value(&self.rdp_domain);
                host.rdp_domain = (!domain.is_empty()).then_some(domain);
                host.identity_file = None;
                host.jump_host = None;
                host.serial = None;
            }
        }

        let password_action = if matches!(self.protocol, HostProtocol::Ssh | HostProtocol::Rdp) {
            let entered = self.password.read(cx).value();
            resolve_password_action(
                self.original.has_saved_password,
                self.save_password,
                self.clear_saved_password,
                entered.as_ref(),
            )?
        } else if self.original.has_saved_password {
            PasswordAction::Delete
        } else {
            PasswordAction::None
        };

        host.has_saved_password = matches!(
            password_action,
            PasswordAction::Save(_) | PasswordAction::KeepExisting
        );
        host.validate()?;
        Ok((host, password_action))
    }
}

fn protocol_badge_meta(protocol: HostProtocol) -> (&'static str, Hsla) {
    match protocol {
        HostProtocol::Ssh => ("SSH", theme::green()),
        HostProtocol::Telnet => ("TELNET", theme::amber()),
        HostProtocol::Serial => ("SERIAL", theme::accent()),
        HostProtocol::Rdp => ("RDP", rgb(0x5bc0de).into()),
    }
}

fn parity_short(parity: SerialParity) -> &'static str {
    match parity {
        SerialParity::None => "N",
        SerialParity::Odd => "O",
        SerialParity::Even => "E",
    }
}

/// 生成主机卡片副标题；省略用户名时避免显示误导性的 `@host`。
fn host_subtitle(host: &Host) -> String {
    match host.protocol {
        HostProtocol::Serial => {
            if let Some(serial) = &host.serial {
                format!(
                    "{} · {} {}{}{}",
                    serial.port,
                    serial.baud_rate,
                    serial.data_bits,
                    parity_short(serial.parity),
                    serial.stop_bits
                )
            } else {
                "Serial port".into()
            }
        }
        HostProtocol::Telnet => host.address.clone(),
        HostProtocol::Ssh | HostProtocol::Rdp => {
            if host.username.is_empty() {
                format!("default user · {}", host.address)
            } else {
                host.destination()
            }
        }
    }
}

fn host_footer_summary(host: &Host) -> String {
    match host.protocol {
        HostProtocol::Serial => host
            .serial
            .as_ref()
            .map(|s| format!("{} · {} baud", s.port, s.baud_rate))
            .unwrap_or_else(|| "Serial".into()),
        HostProtocol::Telnet => format!("Port {} · Telnet", host.port),
        HostProtocol::Rdp => {
            if let Some(domain) = &host.rdp_domain {
                format!("Port {} · {domain}", host.port)
            } else {
                format!("Port {} · RDP", host.port)
            }
        }
        HostProtocol::Ssh => {
            let auth = if host.identity_file.is_some() {
                "SSH key"
            } else if host.has_saved_password {
                "Saved password"
            } else {
                "Agent / prompt"
            };
            format!("Port {} · {auth}", host.port)
        }
    }
}

fn select_chip(
    id: impl Into<ElementId>,
    label: impl Into<SharedString>,
    selected: bool,
) -> Stateful<Div> {
    button(id, label)
        .bg(if selected {
            theme::elevated()
        } else {
            theme::panel()
        })
        .border_color(if selected {
            theme::accent()
        } else {
            theme::border()
        })
        .text_color(if selected {
            theme::accent()
        } else {
            theme::muted()
        })
}

impl Workspace {
    pub fn open_host_editor(&mut self, host: Host, window: &mut Window, cx: &mut Context<Self>) {
        self.host_editor = Some(HostEditor::new(host, window, cx));
        cx.notify();
    }

    #[allow(dead_code)] // Wave 2B shell.rs host deletion cleanup hook
    pub fn cleanup_host_credentials(&self, host_id: &str) {
        let _ = self.store.delete_host_password(host_id);
    }

    fn save_host(&mut self, connect: bool, window: &mut Window, cx: &mut Context<Self>) {
        let Some(editor) = &self.host_editor else {
            return;
        };
        match editor.build_host_and_password_action(cx) {
            Ok((mut host, password_action)) => {
                match password_action {
                    PasswordAction::Save(ref password) => {
                        if let Err(error) = self.store.save_host_password(&host.id, password) {
                            if let Some(editor) = &mut self.host_editor {
                                editor.error = format!("Could not save password securely: {error:#}");
                            }
                            cx.notify();
                            return;
                        }
                        host.has_saved_password = true;
                    }
                    PasswordAction::Delete => {
                        if let Err(error) = self.store.delete_host_password(&host.id) {
                            if let Some(editor) = &mut self.host_editor {
                                editor.error = format!("Could not clear saved password: {error:#}");
                            }
                            cx.notify();
                            return;
                        }
                        host.has_saved_password = false;
                    }
                    PasswordAction::KeepExisting => {
                        host.has_saved_password = true;
                    }
                    PasswordAction::None => {
                        host.has_saved_password = false;
                    }
                }

                let previous = self.data.clone();
                if let Some(existing) = self.data.hosts.iter_mut().find(|item| item.id == host.id) {
                    *existing = host.clone();
                } else {
                    self.data.hosts.push(host.clone());
                }
                if !self.data.groups.contains(&host.group) {
                    self.data.groups.push(host.group.clone());
                }
                if self.persist(cx) {
                    self.host_editor = None;
                    self.sync_sftp_host_config();
                    self.message("Host saved in your local vault.", false, cx);
                    if connect {
                        self.connect(Some(host), window, cx);
                    }
                } else {
                    self.data = previous;
                }
            }
            Err(error) => {
                if let Some(editor) = &mut self.host_editor {
                    editor.error = error.to_string();
                }
                cx.notify();
            }
        }
    }

    fn import_workspace(&mut self, cx: &mut Context<Self>) {
        let selected = pick_path(cx, "Import", false);
        cx.spawn(async move |this, cx| {
            let result = match selected.await {
                Ok(Some(path)) => {
                    cx.background_executor()
                        .spawn(async move {
                            workspace_store::WorkspaceImport::read(&path)
                                .map(|import| (path, import))
                        })
                        .await
                }
                Ok(None) => return,
                Err(error) => Err(error),
            };
            let _ = this.update(cx, |this, cx| match result {
                Ok((path, import)) => {
                    this.confirmation = Some(Confirmation::ImportWorkspace {
                        source: path.to_string_lossy().into_owned(),
                        import: std::sync::Arc::new(import),
                    });
                    cx.notify();
                }
                Err(error) => this.message(format!("Import failed: {error:#}"), true, cx),
            });
        })
        .detach();
    }

    fn export_vault(&mut self, cx: &mut Context<Self>) {
        let selected = save_path(cx, &self.data_dir, "ai-ssh-workspace.json");
        let data = self.data.clone();
        cx.spawn(async move |this, cx| {
            let result = match selected.await {
                Ok(Some(path)) => cx.background_executor().spawn(async move {
                    let bytes = serde_json::to_vec_pretty(&data)?;
                    std::fs::write(path, bytes).map_err(anyhow::Error::from)
                }).await,
                Ok(None) => return,
                Err(error) => Err(error),
            };
            let _ = this.update(cx, |this, cx| match result {
                Ok(()) => this.message("Workspace exported. Keep this file private: it includes host details, key paths, preferences and snippets, which may contain embedded secrets. Private key files and login credentials were not collected.", false, cx),
                Err(error) => this.message(format!("Export failed: {error:#}"), true, cx),
            });
        }).detach();
    }

    fn host_card(&self, host: Host, index: usize, cx: &mut Context<Self>) -> Stateful<Div> {
        let connect_host = host.clone();
        let edit_host = host.clone();
        let id = host.id.clone();
        let initial = host
            .label
            .chars()
            .next()
            .unwrap_or('H')
            .to_uppercase()
            .to_string();
        div()
            .id(("host-card", index))
            .flex()
            .flex_col()
            .gap_4()
            .p_5()
            .w(if self.list_view {
                relative(1.)
            } else {
                relative(0.31)
            })
            .min_w(px(235.))
            .rounded_xl()
            .bg(theme::panel())
            .border_1()
            .border_color(theme::border())
            .hover(|style| style.border_color(theme::accent()))
            .child(
                div()
                    .flex()
                    .items_center()
                    .gap_3()
                    .child(
                        div()
                            .size(px(42.))
                            .flex()
                            .items_center()
                            .justify_center()
                            .rounded_lg()
                            .bg(theme::elevated())
                            .text_color(theme::accent())
                            .text_lg()
                            .font_weight(FontWeight::SEMIBOLD)
                            .child(initial),
                    )
                    .child(
                        div()
                            .flex()
                            .flex_col()
                            .flex_1()
                            .min_w_0()
                            .gap_1()
                            .child(
                                div()
                                    .font_weight(FontWeight::SEMIBOLD)
                                    .truncate()
                                    .child(host.label.clone()),
                            )
                            .child(
                                div()
                                    .text_xs()
                                    .text_color(theme::muted())
                                    .truncate()
                                    .child(host_subtitle(&host)),
                            ),
                    )
                    .child(
                        div()
                            .id(("favorite", index))
                            .text_lg()
                            .text_color(if host.favorite {
                                theme::amber()
                            } else {
                                theme::muted()
                            })
                            .cursor_pointer()
                            .child(if host.favorite { "★" } else { "☆" })
                            .on_click(cx.listener(move |this, _, _, cx| {
                                let previous = this.data.clone();
                                if let Some(host) =
                                    this.data.hosts.iter_mut().find(|host| host.id == id)
                                {
                                    host.favorite = !host.favorite;
                                }
                                if !this.persist(cx) {
                                    this.data = previous;
                                }
                            })),
                    ),
            )
            .child(
                div()
                    .flex()
                    .gap_2()
                    .flex_wrap()
                    .child({
                        let (label, color) = protocol_badge_meta(host.protocol);
                        badge(label, color)
                    })
                    .when(host.identity_file.is_some(), |row| {
                        row.child(badge("KEY", theme::accent()))
                    })
                    .when(host.has_saved_password, |row| {
                        row.child(badge(
                            tr_code(&self.data.preferences.language, "password.saved_badge"),
                            theme::green(),
                        ))
                    })
                    .child(badge(host.group.clone(), theme::muted()))
                    .children(
                        host.tags
                            .iter()
                            .take(3)
                            .map(|tag| badge(tag.clone(), theme::muted())),
                    ),
            )
            .child(
                div()
                    .flex()
                    .items_center()
                    .justify_between()
                    .pt_2()
                    .border_t_1()
                    .border_color(theme::border())
                    .child(
                        div()
                            .text_xs()
                            .text_color(theme::muted())
                            .child(host_footer_summary(&host)),
                    )
                    .child(button(("edit-host", index), "Edit").on_click(cx.listener(
                        move |this, _, window, cx| {
                            this.open_host_editor(edit_host.clone(), window, cx)
                        },
                    ))),
            )
            .child(
                primary(("connect-host", index), "Connect  →").on_click(cx.listener(
                    move |this, _, window, cx| this.connect(Some(connect_host.clone()), window, cx),
                )),
            )
    }

    fn render_password_section(&self, editor: &HostEditor, cx: &mut Context<Self>) -> Div {
        let lang = &self.data.preferences.language;
        let has_existing_saved = editor.original.has_saved_password && !editor.clear_saved_password;
        div()
            .flex()
            .flex_col()
            .gap_3()
            .child(
                div()
                    .flex()
                    .items_center()
                    .justify_between()
                    .child(
                        div()
                            .text_xs()
                            .text_color(theme::muted())
                            .child(tr_code(lang, "password.label")),
                    )
                    .when(has_existing_saved, |row| {
                        row.child(badge(tr_code(lang, "password.saved_badge"), theme::green()))
                    }),
            )
            .child(
                div()
                    .flex()
                    .items_center()
                    .gap_2()
                    .child(div().flex_1().min_w_0().child(Input::new(&editor.password)))
                    .child(
                        button(
                            "toggle-password-mask",
                            if editor.password_masked { "Show" } else { "Hide" },
                        )
                        .on_click(cx.listener(|this, _, window, cx| {
                            if let Some(editor) = &mut this.host_editor {
                                editor.password_masked = !editor.password_masked;
                                let masked = editor.password_masked;
                                editor.password.update(cx, |state, cx| {
                                    state.set_masked(masked, window, cx);
                                });
                            }
                            cx.notify();
                        })),
                    ),
            )
            .child(
                div()
                    .flex()
                    .flex_wrap()
                    .items_center()
                    .gap_2()
                    .child(
                        select_chip(
                            "toggle-save-password",
                            format!(
                                "{} {}",
                                if editor.save_password { "☑" } else { "☐" },
                                tr_code(lang, "password.remember")
                            ),
                            editor.save_password,
                        )
                        .on_click(cx.listener(|this, _, _, cx| {
                            if let Some(editor) = &mut this.host_editor {
                                editor.save_password = !editor.save_password;
                                if editor.save_password {
                                    editor.clear_saved_password = false;
                                }
                            }
                            cx.notify();
                        })),
                    )
                    .when(
                        editor.original.has_saved_password || editor.save_password,
                        |row| {
                            row.child(
                                button(
                                    "clear-saved-password",
                                    tr_code(lang, "password.clear_password"),
                                )
                                .text_color(theme::red())
                                .on_click(cx.listener(|this, _, window, cx| {
                                    if let Some(editor) = &mut this.host_editor {
                                        editor.save_password = false;
                                        editor.clear_saved_password = true;
                                        editor.password.update(cx, |state, cx| {
                                            state.set_value("", window, cx);
                                        });
                                    }
                                    cx.notify();
                                })),
                            )
                        },
                    ),
            )
            .child(
                div()
                    .text_xs()
                    .text_color(theme::muted())
                    .child("Passwords are encrypted in your local vault and never written into Host JSON."),
            )
    }

    fn render_serial_fields(&self, editor: &HostEditor, cx: &mut Context<Self>) -> Div {
        let lang = &self.data.preferences.language;
        div()
            .flex()
            .flex_col()
            .gap_4()
            .child(
                div()
                    .flex()
                    .items_center()
                    .justify_between()
                    .gap_2()
                    .child(
                        div()
                            .text_xs()
                            .text_color(theme::muted())
                            .child(tr_code(lang, "protocol.serial_port")),
                    )
                    .child(
                        button("refresh-serial-ports", tr_code(lang, "common.refresh")).on_click(
                            cx.listener(|this, _, window, cx| {
                                let ports = ssh_transport::list_serial_ports();
                                if let Some(editor) = &mut this.host_editor {
                                    editor.available_serial_ports = ports;
                                    if editor.serial_port.read(cx).value().trim().is_empty()
                                        && let Some(first) = editor.available_serial_ports.first()
                                    {
                                        let first = first.clone();
                                        editor.serial_port.update(cx, |state, cx| {
                                            state.set_value(first, window, cx);
                                        });
                                    }
                                }
                                cx.notify();
                            }),
                        ),
                    ),
            )
            .when(!editor.available_serial_ports.is_empty(), |body| {
                let current_port = editor.serial_port.read(cx).value();
                body.child(
                    div().flex().flex_wrap().gap_2().children(
                        editor
                            .available_serial_ports
                            .iter()
                            .enumerate()
                            .map(|(index, port_name)| {
                                let port_value = port_name.clone();
                                let selected = current_port.as_ref().trim() == port_name;
                                select_chip(("serial-port-choice", index), port_name.clone(), selected)
                                    .on_click(cx.listener(move |this, _, window, cx| {
                                        if let Some(editor) = &this.host_editor {
                                            let val = port_value.clone();
                                            editor.serial_port.update(cx, |state, cx| {
                                                state.set_value(val, window, cx);
                                            });
                                        }
                                        cx.notify();
                                    }))
                            }),
                    ),
                )
            })
            .when(editor.available_serial_ports.is_empty(), |body| {
                body.child(
                    div()
                        .text_xs()
                        .text_color(theme::muted())
                        .child("No active COM/TTY ports detected. Enter a port name manually below."),
                )
            })
            .child(field("PORT NAME (MANUAL FALLBACK)", &editor.serial_port))
            .child(
                div()
                    .flex()
                    .flex_col()
                    .gap_2()
                    .child(
                        div()
                            .text_xs()
                            .text_color(theme::muted())
                            .child(tr_code(lang, "protocol.baud_rate")),
                    )
                    .child(
                        div().flex().flex_wrap().gap_2().children(
                            SERIAL_BAUD_RATES.iter().enumerate().map(|(index, &baud)| {
                                select_chip(
                                    ("serial-baud", index),
                                    baud.to_string(),
                                    editor.serial_baud_rate == baud,
                                )
                                .on_click(cx.listener(move |this, _, _, cx| {
                                    if let Some(editor) = &mut this.host_editor {
                                        editor.serial_baud_rate = baud;
                                    }
                                    cx.notify();
                                }))
                            }),
                        ),
                    ),
            )
            .child(
                div()
                    .flex()
                    .gap_4()
                    .child(
                        div()
                            .flex_1()
                            .flex()
                            .flex_col()
                            .gap_2()
                            .child(
                                div()
                                    .text_xs()
                                    .text_color(theme::muted())
                                    .child(tr_code(lang, "protocol.data_bits")),
                            )
                            .child(div().flex().gap_2().children([7u8, 8u8].into_iter().enumerate().map(
                                |(index, bits)| {
                                    select_chip(
                                        ("serial-data-bits", index),
                                        bits.to_string(),
                                        editor.serial_data_bits == bits,
                                    )
                                    .on_click(cx.listener(move |this, _, _, cx| {
                                        if let Some(editor) = &mut this.host_editor {
                                            editor.serial_data_bits = bits;
                                        }
                                        cx.notify();
                                    }))
                                },
                            ))),
                    )
                    .child(
                        div()
                            .flex_1()
                            .flex()
                            .flex_col()
                            .gap_2()
                            .child(
                                div()
                                    .text_xs()
                                    .text_color(theme::muted())
                                    .child(tr_code(lang, "protocol.stop_bits")),
                            )
                            .child(div().flex().gap_2().children([1u8, 2u8].into_iter().enumerate().map(
                                |(index, bits)| {
                                    select_chip(
                                        ("serial-stop-bits", index),
                                        bits.to_string(),
                                        editor.serial_stop_bits == bits,
                                    )
                                    .on_click(cx.listener(move |this, _, _, cx| {
                                        if let Some(editor) = &mut this.host_editor {
                                            editor.serial_stop_bits = bits;
                                        }
                                        cx.notify();
                                    }))
                                },
                            ))),
                    ),
            )
            .child(
                div()
                    .flex()
                    .flex_col()
                    .gap_2()
                    .child(
                        div()
                            .text_xs()
                            .text_color(theme::muted())
                            .child(tr_code(lang, "protocol.parity")),
                    )
                    .child(div().flex().flex_wrap().gap_2().children(
                        [
                            (SerialParity::None, tr_code(lang, "protocol.parity_none")),
                            (SerialParity::Odd, tr_code(lang, "protocol.parity_odd")),
                            (SerialParity::Even, tr_code(lang, "protocol.parity_even")),
                        ]
                        .into_iter()
                        .enumerate()
                        .map(|(index, (parity, label))| {
                            select_chip(
                                ("serial-parity", index),
                                label,
                                editor.serial_parity == parity,
                            )
                            .on_click(cx.listener(move |this, _, _, cx| {
                                if let Some(editor) = &mut this.host_editor {
                                    editor.serial_parity = parity;
                                }
                                cx.notify();
                            }))
                        }),
                    )),
            )
            .child(
                div()
                    .flex()
                    .flex_col()
                    .gap_2()
                    .child(
                        div()
                            .text_xs()
                            .text_color(theme::muted())
                            .child(tr_code(lang, "protocol.flow_control")),
                    )
                    .child(div().flex().flex_wrap().gap_2().children(
                        [
                            (SerialFlowControl::None, tr_code(lang, "protocol.flow_none")),
                            (
                                SerialFlowControl::Hardware,
                                tr_code(lang, "protocol.flow_hardware"),
                            ),
                            (
                                SerialFlowControl::Software,
                                tr_code(lang, "protocol.flow_software"),
                            ),
                        ]
                        .into_iter()
                        .enumerate()
                        .map(|(index, (flow, label))| {
                            select_chip(
                                ("serial-flow", index),
                                label,
                                editor.serial_flow_control == flow,
                            )
                            .on_click(cx.listener(move |this, _, _, cx| {
                                if let Some(editor) = &mut this.host_editor {
                                    editor.serial_flow_control = flow;
                                }
                                cx.notify();
                            }))
                        }),
                    )),
            )
    }

    fn render_host_editor(&self, editor: &HostEditor, cx: &mut Context<Self>) -> Div {
        let lang = &self.data.preferences.language;
        let saved = self
            .data
            .hosts
            .iter()
            .any(|host| host.id == editor.original.id);
        let id = editor.original.id.clone();

        let mut fields = div()
            .id("host-editor-fields")
            .overflow_y_scroll()
            .flex_1()
            .min_h_0()
            .flex()
            .flex_col()
            .gap_5()
            .p_5()
            .child(
                div()
                    .flex()
                    .flex_col()
                    .gap_2()
                    .child(
                        div()
                            .text_xs()
                            .text_color(theme::muted())
                            .child(tr_code(lang, "protocol.label")),
                    )
                    .child(
                        div().flex().flex_wrap().gap_2().children(
                            [
                                (HostProtocol::Ssh, tr_code(lang, "protocol.ssh")),
                                (HostProtocol::Telnet, tr_code(lang, "protocol.telnet")),
                                (HostProtocol::Serial, tr_code(lang, "protocol.serial")),
                                (HostProtocol::Rdp, tr_code(lang, "protocol.rdp")),
                            ]
                            .into_iter()
                            .enumerate()
                            .map(|(index, (proto, label))| {
                                select_chip(
                                    ("host-protocol", index),
                                    label,
                                    editor.protocol == proto,
                                )
                                .on_click(cx.listener(move |this, _, window, cx| {
                                    if let Some(editor) = &mut this.host_editor {
                                        editor.protocol = proto;
                                        let cur_port = editor.port.read(cx).value();
                                        if is_standard_protocol_port(cur_port.as_ref()) {
                                            editor.port.update(cx, |state, cx| {
                                                state.set_value(
                                                    default_port_for_protocol(proto),
                                                    window,
                                                    cx,
                                                );
                                            });
                                        }
                                        if proto == HostProtocol::Serial
                                            && editor.available_serial_ports.is_empty()
                                        {
                                            editor.available_serial_ports =
                                                ssh_transport::list_serial_ports();
                                            if editor.serial_port.read(cx).value().trim().is_empty()
                                                && let Some(first) =
                                                    editor.available_serial_ports.first()
                                            {
                                                let first = first.clone();
                                                editor.serial_port.update(cx, |state, cx| {
                                                    state.set_value(first, window, cx);
                                                });
                                            }
                                        }
                                    }
                                    cx.notify();
                                }))
                            }),
                        ),
                    ),
            )
            .child(field(tr_code(lang, "host.label"), &editor.label));

        match editor.protocol {
            HostProtocol::Ssh => {
                fields = fields
                    .child(field(tr_code(lang, "host.address"), &editor.address))
                    .child(
                        div()
                            .flex()
                            .gap_3()
                            .child(
                                div()
                                    .flex_1()
                                    .child(field(tr_code(lang, "host.username"), &editor.username)),
                            )
                            .child(
                                div()
                                    .w(px(90.))
                                    .child(field(tr_code(lang, "host.port"), &editor.port)),
                            ),
                    )
                    .child(field(tr_code(lang, "host.group"), &editor.group))
                    .child(field(tr_code(lang, "host.tags"), &editor.tags))
                    .child(
                        div()
                            .mt_2()
                            .border_t_1()
                            .border_color(theme::border())
                            .pt_4()
                            .text_xs()
                            .text_color(theme::accent())
                            .child("AUTHENTICATION"),
                    )
                    .child(field(tr_code(lang, "host.identity_file"), &editor.identity))
                    .children(self.data.keys.iter().enumerate().map(|(index, key)| {
                        let path = key.private_key_path.to_string_lossy().into_owned();
                        button(("host-key-reference", index), format!("Use key: {}", key.name))
                            .on_click(cx.listener(move |this, _, window, cx| {
                                if let Some(editor) = &this.host_editor {
                                    editor.identity.update(cx, |state, cx| {
                                        state.set_value(path.clone(), window, cx)
                                    });
                                }
                            }))
                    }))
                    .child(
                        button("browse-identity", "Choose private key...").on_click(cx.listener(
                            |this, _, window, cx| {
                                let Some(editor) = &this.host_editor else {
                                    return;
                                };
                                let field = editor.identity.downgrade();
                                let selected = pick_path(cx, "Select key", false);
                                cx.spawn_in(window, async move |this, cx| match selected.await {
                                    Ok(Some(path)) => {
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
                                            this.message(
                                                format!("Key selection failed: {error:#}"),
                                                true,
                                                cx,
                                            )
                                        });
                                    }
                                })
                                .detach();
                            },
                        )),
                    )
                    .child(field(tr_code(lang, "host.jump_host"), &editor.jump))
                    .child(self.render_password_section(editor, cx))
                    .child(
                        div()
                            .text_xs()
                            .text_color(theme::muted())
                            .child("Host fingerprints are verified by OpenSSH. The first connection asks you to verify and trust the host key."),
                    );
            }
            HostProtocol::Telnet => {
                fields = fields
                    .child(
                        div()
                            .flex()
                            .gap_3()
                            .child(
                                div()
                                    .flex_1()
                                    .child(field(tr_code(lang, "host.address"), &editor.address)),
                            )
                            .child(
                                div()
                                    .w(px(90.))
                                    .child(field(tr_code(lang, "host.port"), &editor.port)),
                            ),
                    )
                    .child(field(tr_code(lang, "host.group"), &editor.group))
                    .child(field(tr_code(lang, "host.tags"), &editor.tags))
                    .child(
                        div()
                            .text_xs()
                            .text_color(theme::muted())
                            .child("Telnet connects over unencrypted TCP. Use only on trusted management networks."),
                    );
            }
            HostProtocol::Serial => {
                fields = fields
                    .child(self.render_serial_fields(editor, cx))
                    .child(field(tr_code(lang, "host.group"), &editor.group))
                    .child(field(tr_code(lang, "host.tags"), &editor.tags));
            }
            HostProtocol::Rdp => {
                fields = fields
                    .child(
                        div()
                            .flex()
                            .gap_3()
                            .child(
                                div()
                                    .flex_1()
                                    .child(field(tr_code(lang, "host.address"), &editor.address)),
                            )
                            .child(
                                div()
                                    .w(px(90.))
                                    .child(field(tr_code(lang, "host.port"), &editor.port)),
                            ),
                    )
                    .child(field(tr_code(lang, "host.username"), &editor.username))
                    .child(field(tr_code(lang, "protocol.rdp_domain"), &editor.rdp_domain))
                    .child(field(tr_code(lang, "host.group"), &editor.group))
                    .child(field(tr_code(lang, "host.tags"), &editor.tags))
                    .child(self.render_password_section(editor, cx));
            }
        }

        if saved {
            fields = fields.child(
                button("delete-host", tr_code(lang, "host.delete"))
                    .text_color(theme::red())
                    .on_click(cx.listener(move |this, _, _, cx| {
                        this.confirmation = Some(Confirmation::DeleteHost(id.clone()));
                        cx.notify();
                    })),
            );
        }

        div()
            .w(px(400.))
            .flex_shrink_0()
            .h_full()
            .flex()
            .flex_col()
            .border_l_1()
            .border_color(theme::border())
            .bg(theme::panel())
            .child(
                div()
                    .flex()
                    .justify_between()
                    .items_center()
                    .p_5()
                    .border_b_1()
                    .border_color(theme::border())
                    .child(
                        div()
                            .text_lg()
                            .font_weight(FontWeight::SEMIBOLD)
                            .child(if saved {
                                tr_code(lang, "host.edit")
                            } else {
                                tr_code(lang, "host.add")
                            }),
                    )
                    .child(button("close-host-editor", "×").on_click(cx.listener(
                        |this, _, _, cx| {
                            this.host_editor = None;
                            cx.notify();
                        },
                    ))),
            )
            .when(!editor.error.is_empty(), |body| {
                body.child(
                    div()
                        .px_5()
                        .py_3()
                        .text_color(theme::red())
                        .child(editor.error.clone()),
                )
            })
            .child(fields)
            .child(
                div()
                    .p_5()
                    .flex()
                    .gap_3()
                    .border_t_1()
                    .border_color(theme::border())
                    .child(
                        button("save-host", tr_code(lang, "common.save")).on_click(cx.listener(
                            |this, _, window, cx| this.save_host(false, window, cx),
                        )),
                    )
                    .child(
                        primary("save-connect-host", "Save & connect")
                            .flex_1()
                            .on_click(cx.listener(|this, _, window, cx| {
                                this.save_host(true, window, cx)
                            })),
                    ),
            )
    }

    pub fn render_hosts(&mut self, _: &mut Window, cx: &mut Context<Self>) -> Div {
        let query = self.search.read(cx).value().to_string();
        let mut hosts: Vec<Host> = self
            .data
            .hosts
            .iter()
            .filter(|host| {
                host.matches(&query)
                    && (!self.favorites_only || host.favorite)
                    && self
                        .group_filter
                        .as_ref()
                        .is_none_or(|group| &host.group == group)
            })
            .cloned()
            .collect();
        hosts.sort_by(|a, b| {
            b.favorite
                .cmp(&a.favorite)
                .then_with(|| a.label.to_lowercase().cmp(&b.label.to_lowercase()))
        });
        div().flex().size_full()
            .child(div().flex().flex_col().flex_1().min_w_0().h_full()
                .child(div().p_7().flex().flex_wrap().items_center().justify_between().gap_4()
                    .child(section_title("Hosts", "All your connections. One quiet workspace."))
                    .child(div().flex().gap_2()
                        .child(button("import-hosts", "Import").on_click(cx.listener(|this, _, _, cx| this.import_workspace(cx))))
                        .child(button("export-vault", "Export").on_click(cx.listener(|this, _, _, cx| this.export_vault(cx))))
                        .child(primary("new-host", "+ New host").on_click(cx.listener(|this, _, window, cx| this.open_host_editor(Host::default(), window, cx))))))
                .child(div().flex().flex_wrap().gap_3().items_center().px_7().pb_5()
                    .child(div().flex_1().min_w(px(180.)).child(Input::new(&self.search).cleanable(true)))
                    .child(button("all-hosts", "All hosts").when(self.group_filter.is_none() && !self.favorites_only, |b| b.text_color(theme::accent())).on_click(cx.listener(|this, _, _, cx| { this.group_filter = None; this.favorites_only = false; cx.notify(); })))
                    .child(button("favorites-filter", "Favorites").when(self.favorites_only, |b| b.text_color(theme::amber())).on_click(cx.listener(|this, _, _, cx| { this.favorites_only = !this.favorites_only; cx.notify(); })))
                    .child(button("layout-toggle", if self.list_view { "Grid" } else { "List" }).on_click(cx.listener(|this, _, _, cx| { this.list_view = !this.list_view; cx.notify(); }))))
                .child(div().px_7().pb_4().flex().justify_between().text_xs().text_color(theme::muted())
                    .child(self.group_filter.clone().unwrap_or_else(|| "ALL CONNECTIONS".into())).child(format!("{} hosts", hosts.len())))
                .child(div().id("hosts-scroll").overflow_y_scroll().flex_1().min_h_0().px_7().pb_7()
                    .when(hosts.is_empty(), |body| body.child(div().flex().flex_col().items_center().pt_10().gap_6()
                        .child(div().size(px(90.)).flex().items_center().justify_center().rounded_2xl().bg(theme::panel()).border_1().border_color(theme::border()).text_3xl().text_color(theme::accent()).child(">_"))
                        .child(empty(if self.data.hosts.is_empty() { "Your next connection starts here" } else { "No matching hosts" }, "Save a host or import an OpenSSH config. Credentials stay on your computer; AI actions remain under your control."))
                        .child(button("empty-local", "Open a local terminal").on_click(cx.listener(|this, _, window, cx| this.connect(None, window, cx))))))
                    .child(div().flex().flex_wrap().gap_4().children(hosts.into_iter().enumerate().map(|(i, host)| self.host_card(host, i, cx))))))
            .when_some(self.host_editor.as_ref(), |body, editor| body.child(self.render_host_editor(editor, cx)))
    }
}

#[cfg(test)]
mod tests {
    use super::{
        PasswordAction, default_port_for_protocol, host_footer_summary, host_subtitle,
        is_standard_protocol_port, resolve_password_action,
    };
    use core_model::{Host, HostProtocol, SerialConfig};
    use std::prelude::v1::test;

    #[test]
    fn host_subtitle_avoids_at_host_when_username_is_empty() {
        let host = Host {
            label: "Bastion".into(),
            address: "bastion.example.test".into(),
            ..Host::default()
        };
        assert_eq!(host_subtitle(&host), "default user · bastion.example.test");
        assert!(!host_subtitle(&host).starts_with('@'));

        let explicit = Host {
            username: "ops".into(),
            address: "::1".into(),
            ..host
        };
        assert_eq!(host_subtitle(&explicit), "ops@[::1]");

        let serial = Host {
            label: "Switch".into(),
            protocol: HostProtocol::Serial,
            serial: Some(SerialConfig {
                port: "COM3".into(),
                baud_rate: 115_200,
                ..SerialConfig::default()
            }),
            ..Host::default()
        };
        assert_eq!(host_subtitle(&serial), "COM3 · 115200 8N1");
        assert_eq!(host_footer_summary(&serial), "COM3 · 115200 baud");
    }

    #[test]
    fn password_action_handles_save_keep_clear_and_validation() {
        assert_eq!(
            resolve_password_action(false, false, false, "").unwrap(),
            PasswordAction::None
        );
        assert_eq!(
            resolve_password_action(false, true, false, "pw123").unwrap(),
            PasswordAction::Save("pw123".into())
        );
        assert_eq!(
            resolve_password_action(true, true, false, "").unwrap(),
            PasswordAction::KeepExisting
        );
        assert_eq!(
            resolve_password_action(true, true, true, "pw123").unwrap(),
            PasswordAction::Delete
        );
        assert_eq!(
            resolve_password_action(true, false, false, "").unwrap(),
            PasswordAction::Delete
        );
        assert!(resolve_password_action(false, true, false, "").is_err());
    }

    #[test]
    fn protocol_defaults_match_standard_ports() {
        assert_eq!(default_port_for_protocol(HostProtocol::Ssh), "22");
        assert_eq!(default_port_for_protocol(HostProtocol::Telnet), "23");
        assert_eq!(default_port_for_protocol(HostProtocol::Rdp), "3389");
        assert_eq!(default_port_for_protocol(HostProtocol::Serial), "0");
        assert!(is_standard_protocol_port("22"));
        assert!(is_standard_protocol_port("23"));
        assert!(is_standard_protocol_port("3389"));
        assert!(!is_standard_protocol_port("2222"));
    }
}
