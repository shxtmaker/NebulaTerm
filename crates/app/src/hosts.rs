use crate::{
    icons::{AppIcon, icon},
    shell::{Confirmation, Workspace},
    theme,
    widgets::*,
};
use core_model::{
    Host, HostProtocol, SerialConfig, SerialFlowControl, SerialParity,
    i18n::{Lang, display_group_name, localize_validation_error, tr, tr_code},
};
use gpui::{prelude::*, *};
use gpui_component::input::{Input, InputEvent, InputState};

const SERIAL_BAUD_RATES: &[u32] = &[9600, 19200, 38400, 57600, 115200, 230400, 460800, 921600];

pub struct HostEditor {
    workspace_dir: std::path::PathBuf,
    original: Host,
    protocol: HostProtocol,
    label: Entity<InputState>,
    address: Entity<InputState>,
    port: Entity<InputState>,
    username: Entity<InputState>,
    selected_group: String,
    group_dropdown_open: bool,
    creating_group: bool,
    new_group_input: Entity<InputState>,
    new_group_error: String,
    tags: Entity<InputState>,
    identity: Entity<InputState>,
    jump: Entity<InputState>,
    ai_sftp_allowed_roots: Entity<InputState>,
    rdp_domain: Entity<InputState>,
    serial_port: Entity<InputState>,
    available_serial_ports: Vec<String>,
    serial_baud_rate: u32,
    serial_data_bits: u8,
    serial_parity: SerialParity,
    serial_stop_bits: u8,
    serial_flow_control: SerialFlowControl,
    password: Entity<InputState>,
    saved_password_len: Option<usize>,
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

fn resolve_password_action_for_lang(
    had_saved: bool,
    save_checked: bool,
    clear_requested: bool,
    entered: &str,
    lang: Lang,
) -> anyhow::Result<PasswordAction> {
    if clear_requested {
        return Ok(PasswordAction::Delete);
    }
    if save_checked {
        if !entered.is_empty() {
            Ok(PasswordAction::Save(entered.to_owned()))
        } else if had_saved {
            Ok(PasswordAction::KeepExisting)
        } else {
            anyhow::bail!("{}", tr(lang, "host.password_required_err"))
        }
    } else if had_saved {
        // 取消勾选“记住密码”时：无论输入框是否有残留文本，保存后一律清除已保存密码。
        Ok(PasswordAction::Delete)
    } else {
        Ok(PasswordAction::None)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum PasswordUiStatus {
    KeepExisting,
    WillSave { entered_chars: usize },
    WillClear { had_saved: bool },
    RequiredMissing,
    None,
}

/// 单一事实源：直接根据 `resolve_password_action_for_lang` 推导密码区徽章与底部说明，彻底消除 UI 提示与实际保存行为的矛盾。
fn password_ui_status(
    had_saved: bool,
    save_checked: bool,
    clear_requested: bool,
    entered: &str,
) -> PasswordUiStatus {
    match resolve_password_action_for_lang(
        had_saved,
        save_checked,
        clear_requested,
        entered,
        Lang::En,
    ) {
        Ok(PasswordAction::KeepExisting) => PasswordUiStatus::KeepExisting,
        Ok(PasswordAction::Save(_)) => PasswordUiStatus::WillSave {
            entered_chars: entered.chars().count(),
        },
        Ok(PasswordAction::Delete) => PasswordUiStatus::WillClear { had_saved },
        Ok(PasswordAction::None) => PasswordUiStatus::None,
        Err(_) => PasswordUiStatus::RequiredMissing,
    }
}

#[allow(dead_code)]
fn resolve_password_action(
    had_saved: bool,
    save_checked: bool,
    clear_requested: bool,
    entered: &str,
) -> anyhow::Result<PasswordAction> {
    resolve_password_action_for_lang(had_saved, save_checked, clear_requested, entered, Lang::En)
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

/// 生成已保存密码的 `*` 占位掩码文本（按实际字符位数显示）。
fn saved_password_mask_placeholder(saved_len: Option<usize>) -> String {
    "*".repeat(saved_len.filter(|&len| len > 0).unwrap_or(8))
}

impl HostEditor {
    fn new(
        workspace_dir: std::path::PathBuf,
        host: Host,
        saved_password_len: Option<usize>,
        lang: Lang,
        window: &mut Window,
        cx: &mut Context<Workspace>,
    ) -> Self {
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
            saved_password_mask_placeholder(saved_password_len)
        } else {
            tr(lang, "host.password_optional_placeholder").to_owned()
        };
        let password = cx.new(|cx| {
            InputState::new(window, cx)
                .masked(true)
                .placeholder(password_placeholder)
        });
        let sub = cx.subscribe(&password, |this, entity, event: &InputEvent, cx| {
            if matches!(event, InputEvent::Change) {
                let empty = entity.read(cx).value().is_empty();
                if let Some(editor) = &mut this.host_editor {
                    if !empty {
                        editor.save_password = true;
                        editor.clear_saved_password = false;
                    }
                    cx.notify();
                }
            }
        });
        let new_group_input = input("", tr(lang, "group.new_placeholder"), window, cx);
        let group_sub = cx.subscribe_in(&new_group_input, window, |this, _, event, window, cx| {
            if let InputEvent::PressEnter { secondary: false } = event {
                this.confirm_host_editor_new_group(window, cx);
            }
        });
        let selected_group = if host.group.trim().is_empty() {
            "Personal".into()
        } else {
            host.group.trim().to_owned()
        };

        Self {
            workspace_dir,
            protocol: host.protocol,
            label: input(&host.label, tr(lang, "host.label_placeholder"), window, cx),
            address: input(
                &host.address,
                tr(lang, "host.address_placeholder"),
                window,
                cx,
            ),
            port: input(
                &port_text,
                default_port_for_protocol(host.protocol),
                window,
                cx,
            ),
            username: input(
                &host.username,
                tr(lang, "host.username_placeholder"),
                window,
                cx,
            ),
            selected_group,
            group_dropdown_open: false,
            creating_group: false,
            new_group_input,
            new_group_error: String::new(),
            tags: input(
                &host.tags.join(", "),
                tr(lang, "host.tags_placeholder"),
                window,
                cx,
            ),
            identity: input(
                &host
                    .identity_file
                    .as_ref()
                    .map(|p| p.to_string_lossy().into_owned())
                    .unwrap_or_default(),
                tr(lang, "host.identity_placeholder"),
                window,
                cx,
            ),
            jump: input(
                host.jump_host.as_deref().unwrap_or(""),
                tr(lang, "host.jump_placeholder"),
                window,
                cx,
            ),
            ai_sftp_allowed_roots: input(
                &host.ai_sftp_allowed_roots.join(", "),
                tr(lang, "host.sftp_roots_placeholder"),
                window,
                cx,
            ),
            rdp_domain: input(
                host.rdp_domain.as_deref().unwrap_or(""),
                tr(lang, "host.rdp_domain_placeholder"),
                window,
                cx,
            ),
            serial_port: input(
                &initial_serial_port,
                tr(lang, "host.serial_port_placeholder"),
                window,
                cx,
            ),
            available_serial_ports,
            serial_baud_rate: serial.baud_rate,
            serial_data_bits: serial.data_bits,
            serial_parity: serial.parity,
            serial_stop_bits: serial.stop_bits,
            serial_flow_control: serial.flow_control,
            password,
            saved_password_len,
            password_masked: true,
            save_password: host.has_saved_password,
            clear_saved_password: false,
            original: host,
            error: String::new(),
            _subscriptions: vec![sub, group_sub],
        }
    }

    fn build_host_and_password_action(
        &self,
        lang: Lang,
        cx: &App,
    ) -> anyhow::Result<(Host, PasswordAction)> {
        let value = |field: &Entity<InputState>| field.read(cx).value().trim().to_string();
        let mut host = self.original.clone();
        host.protocol = self.protocol;
        host.label = value(&self.label);
        host.group = self.selected_group.trim().to_owned();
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
                    .ok_or_else(|| anyhow::anyhow!("{}", tr(lang, "host.port_range_err")))?;
                host.username = value(&self.username);
                let identity = value(&self.identity);
                host.identity_file = (!identity.is_empty()).then(|| identity.into());
                let jump = value(&self.jump);
                host.jump_host = (!jump.is_empty()).then_some(jump);
                let sftp_roots_raw = self.ai_sftp_allowed_roots.read(cx).value();
                host.ai_sftp_allowed_roots =
                    parse_and_normalize_sftp_roots(sftp_roots_raw.as_ref()).map_err(|err| {
                        anyhow::anyhow!("{}", localize_validation_error(lang, &err.to_string()))
                    })?;
                host.serial = None;
                host.rdp_domain = None;
            }
            HostProtocol::Telnet => {
                host.address = value(&self.address);
                host.port = value(&self.port)
                    .parse()
                    .ok()
                    .filter(|p| *p != 0)
                    .ok_or_else(|| anyhow::anyhow!("{}", tr(lang, "host.port_range_err")))?;
                host.username.clear();
                host.identity_file = None;
                host.jump_host = None;
                host.ai_sftp_allowed_roots.clear();
                host.serial = None;
                host.rdp_domain = None;
            }
            HostProtocol::Serial => {
                host.address.clear();
                host.port = 0;
                host.username.clear();
                host.identity_file = None;
                host.jump_host = None;
                host.ai_sftp_allowed_roots.clear();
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
                    .ok_or_else(|| anyhow::anyhow!("{}", tr(lang, "host.port_range_err")))?;
                host.username = value(&self.username);
                let domain = value(&self.rdp_domain);
                host.rdp_domain = (!domain.is_empty()).then_some(domain);
                host.identity_file = None;
                host.jump_host = None;
                host.ai_sftp_allowed_roots.clear();
                host.serial = None;
            }
        }

        let password_action = if matches!(self.protocol, HostProtocol::Ssh | HostProtocol::Rdp) {
            let entered = self.password.read(cx).value();
            resolve_password_action_for_lang(
                self.original.has_saved_password,
                self.save_password,
                self.clear_saved_password,
                entered.as_ref(),
                lang,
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
        if let Err(err) = host.validate() {
            anyhow::bail!("{}", localize_validation_error(lang, &err.to_string()));
        }
        Ok((host, password_action))
    }
}

/// 解析逗号或换行分隔的 AI/MCP SFTP 允许根目录输入，逐项经 `validate_sftp_allowed_root` 校验后规范化并去重。
fn parse_and_normalize_sftp_roots(raw: &str) -> Result<Vec<String>, core_model::ValidationError> {
    let mut normalized = Vec::new();
    for part in raw.split([',', '\n', '\r']) {
        let trimmed = part.trim();
        if trimmed.is_empty() {
            continue;
        }
        core_model::validate_sftp_allowed_root(trimmed)?;
        let collapsed = normalize_posix_root_path(trimmed);
        if !normalized.contains(&collapsed) {
            normalized.push(collapsed);
        }
    }
    Ok(normalized)
}

fn normalize_posix_root_path(path: &str) -> String {
    let mut out = String::with_capacity(path.len());
    let mut prev_slash = false;
    for ch in path.chars() {
        if ch == '/' {
            if !prev_slash {
                out.push('/');
            }
            prev_slash = true;
        } else {
            out.push(ch);
            prev_slash = false;
        }
    }
    if out.len() > 1 {
        while out.ends_with('/') {
            out.pop();
        }
    }
    out
}

fn count_sftp_roots_preview(raw: &str) -> usize {
    raw.split([',', '\n', '\r'])
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .count()
}

fn protocol_badge_meta(protocol: HostProtocol, lang: Lang) -> (&'static str, Hsla, AppIcon) {
    match protocol {
        HostProtocol::Ssh => ("SSH", theme::green(), AppIcon::Server),
        HostProtocol::Telnet => ("TELNET", theme::amber(), AppIcon::Plug),
        HostProtocol::Serial => (tr(lang, "host.serial_badge"), theme::accent(), AppIcon::Cpu),
        HostProtocol::Rdp => ("RDP", theme::blue(), AppIcon::Monitor),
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
fn host_subtitle_for_lang(host: &Host, lang: Lang) -> String {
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
                tr(lang, "protocol.serial_port").into()
            }
        }
        HostProtocol::Telnet => host.address.clone(),
        HostProtocol::Ssh | HostProtocol::Rdp => {
            if host.username.is_empty() {
                format!("{} · {}", tr(lang, "host.default_user"), host.address)
            } else {
                host.destination()
            }
        }
    }
}

#[allow(dead_code)]
fn host_subtitle(host: &Host) -> String {
    host_subtitle_for_lang(host, Lang::En)
}

fn host_footer_summary_for_lang(host: &Host, lang: Lang) -> String {
    let port_word = tr(lang, "host.port_prefix");
    match host.protocol {
        HostProtocol::Serial => host
            .serial
            .as_ref()
            .map(|s| {
                format!(
                    "{} · {} {}",
                    s.port,
                    s.baud_rate,
                    tr(lang, "host.baud_unit")
                )
            })
            .unwrap_or_else(|| tr(lang, "protocol.serial").into()),
        HostProtocol::Telnet => format!("{port_word} {} · Telnet", host.port),
        HostProtocol::Rdp => {
            if let Some(domain) = &host.rdp_domain {
                format!("{port_word} {} · {domain}", host.port)
            } else {
                format!("{port_word} {} · RDP", host.port)
            }
        }
        HostProtocol::Ssh => {
            let auth = if host.identity_file.is_some() {
                tr(lang, "host.auth_ssh_key")
            } else if host.has_saved_password {
                tr(lang, "host.auth_saved_password")
            } else {
                tr(lang, "host.auth_agent_prompt")
            };
            format!("{port_word} {} · {auth}", host.port)
        }
    }
}

#[allow(dead_code)]
fn host_footer_summary(host: &Host) -> String {
    host_footer_summary_for_lang(host, Lang::En)
}

pub(crate) fn format_vault_error(lang: Lang, error: &anyhow::Error) -> String {
    if workspace_store::is_legacy_credential_error(error) {
        tr(lang, "vault.legacy_format_invalidated").to_owned()
    } else if workspace_store::is_master_key_missing_error(error) {
        tr(lang, "vault.master_key_missing").to_owned()
    } else if workspace_store::is_keyring_unavailable_error(error) {
        format!("{} ({error:#})", tr(lang, "vault.keyring_unavailable"))
    } else {
        format!("{error:#}")
    }
}

impl Workspace {
    pub fn open_host_editor(&mut self, host: Host, window: &mut Window, cx: &mut Context<Self>) {
        let lang = self.lang();
        // 仅提取已保存密码的字符位数用于展示 `*` 占位，明文读取后立即释放不滞留在编辑状态中。
        let mut vault_warning = None;
        let saved_password_len = if host.has_saved_password {
            match self.store.load_host_password(&host.id) {
                Ok(pw) => pw.map(|s| s.chars().count()),
                Err(error) => {
                    vault_warning = Some(format_vault_error(lang, &error));
                    None
                }
            }
        } else {
            None
        };
        let mut editor = HostEditor::new(
            self.data_dir.clone(),
            host,
            saved_password_len,
            lang,
            window,
            cx,
        );
        if let Some(warning) = vault_warning {
            editor.error = warning;
        }
        self.host_editor = Some(editor);
        cx.notify();
    }

    /// 在主机编辑页分组选择器内确认新建或匹配分组。
    pub(crate) fn confirm_host_editor_new_group(
        &mut self,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        let lang = self.lang();
        let (workspace_dir, raw) = match &self.host_editor {
            Some(editor) => (
                editor.workspace_dir.clone(),
                editor.new_group_input.read(cx).value().to_string(),
            ),
            None => return,
        };
        if let Err(err) =
            crate::migration::ensure_draft_workspace_matches(&workspace_dir, &self.data_dir, lang)
        {
            let msg = err.to_string();
            if let Some(editor) = &mut self.host_editor {
                editor.new_group_error = msg.clone();
            }
            self.message(msg, true, cx);
            return;
        }
        match crate::shell::resolve_group_input(&raw, &self.available_groups(), lang) {
            Ok(crate::shell::GroupInputResolution::Existing(existing)) => {
                if let Some(editor) = &mut self.host_editor {
                    editor.selected_group = existing;
                    editor.group_dropdown_open = false;
                    editor.creating_group = false;
                    editor.new_group_error.clear();
                    editor
                        .new_group_input
                        .update(cx, |state, cx| state.set_value("", window, cx));
                }
                cx.notify();
            }
            Ok(crate::shell::GroupInputResolution::Create(name)) => {
                if self.create_group_record(name.clone(), cx) {
                    if let Some(editor) = &mut self.host_editor {
                        editor.selected_group = name;
                        editor.group_dropdown_open = false;
                        editor.creating_group = false;
                        editor.new_group_error.clear();
                        editor
                            .new_group_input
                            .update(cx, |state, cx| state.set_value("", window, cx));
                    }
                    cx.notify();
                }
            }
            Err(err) => {
                if let Some(editor) = &mut self.host_editor {
                    editor.new_group_error = err;
                }
                cx.notify();
            }
        }
    }

    fn save_host(&mut self, connect: bool, window: &mut Window, cx: &mut Context<Self>) {
        let lang = self.lang();
        let Some(editor) = &self.host_editor else {
            return;
        };
        if let Err(err) = crate::migration::ensure_draft_workspace_matches(
            &editor.workspace_dir,
            &self.data_dir,
            lang,
        ) {
            let msg = err.to_string();
            if let Some(editor) = &mut self.host_editor {
                editor.error = msg.clone();
            }
            self.message(msg, true, cx);
            return;
        }
        match editor.build_host_and_password_action(lang, cx) {
            Ok((mut host, password_action)) => {
                host.has_saved_password = matches!(
                    password_action,
                    PasswordAction::Save(_) | PasswordAction::KeepExisting
                );
                let credential_action = match password_action {
                    PasswordAction::Save(ref password) => workspace_store::CredentialAction::Save {
                        host_id: &host.id,
                        password,
                    },
                    PasswordAction::Delete => {
                        workspace_store::CredentialAction::Delete { host_id: &host.id }
                    }
                    PasswordAction::KeepExisting | PasswordAction::None => {
                        workspace_store::CredentialAction::None
                    }
                };

                let previous = self.data.clone();
                if let Some(existing) = self.data.hosts.iter_mut().find(|item| item.id == host.id) {
                    *existing = host.clone();
                } else {
                    self.data.hosts.push(host.clone());
                }
                if !self.data.groups.contains(&host.group) {
                    self.data.groups.push(host.group.clone());
                }
                match self.persist_with_credential(credential_action, cx) {
                    crate::shell::PersistOutcome::Saved => {
                        self.host_editor = None;
                        self.sync_sftp_host_config();
                        self.message(tr(lang, "host.saved_notice"), false, cx);
                        if connect {
                            self.connect(Some(host), window, cx);
                        }
                    }
                    crate::shell::PersistOutcome::Conflict(notice)
                    | crate::shell::PersistOutcome::Failed(notice) => {
                        self.data = previous;
                        if let Some(editor) = &mut self.host_editor {
                            editor.error = notice;
                        }
                        cx.notify();
                    }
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
        let lang = self.lang();
        let selected = pick_path(cx, tr(lang, "host.import_prompt"), false);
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
                Err(error) => this.message(
                    format!("{}: {error:#}", tr(lang, "host.import_failed")),
                    true,
                    cx,
                ),
            });
        })
        .detach();
    }

    fn export_vault(&mut self, cx: &mut Context<Self>) {
        let lang = self.lang();
        let selected = save_path(cx, &self.data_dir, "nebulaterm-workspace.json");
        let data = self.data.clone();
        cx.spawn(async move |this, cx| {
            let result = match selected.await {
                Ok(Some(path)) => {
                    cx.background_executor()
                        .spawn(async move {
                            let bytes = serde_json::to_vec_pretty(&data)?;
                            std::fs::write(path, bytes).map_err(anyhow::Error::from)
                        })
                        .await
                }
                Ok(None) => return,
                Err(error) => Err(error),
            };
            let _ = this.update(cx, |this, cx| match result {
                Ok(()) => this.message(tr(lang, "host.export_notice"), false, cx),
                Err(error) => this.message(
                    format!("{}: {error:#}", tr(lang, "host.export_failed")),
                    true,
                    cx,
                ),
            });
        })
        .detach();
    }

    fn host_card(&self, host: Host, index: usize, cx: &mut Context<Self>) -> Stateful<Div> {
        let lang = self.lang();
        let connect_host = host.clone();
        let edit_host = host.clone();
        let id = host.id.clone();
        let (proto_label, proto_color, proto_icon) = protocol_badge_meta(host.protocol, lang);
        let subtitle = host_subtitle_for_lang(&host, lang);
        let footer = host_footer_summary_for_lang(&host, lang);
        let group_display = display_group_name(lang, &host.group).into_owned();
        let star_id = ("favorite", index);

        let star_btn = div()
            .id(star_id)
            .size(px(28.))
            .flex_shrink_0()
            .flex()
            .items_center()
            .justify_center()
            .rounded_md()
            .text_color(if host.favorite {
                theme::amber()
            } else {
                theme::muted()
            })
            .cursor_pointer()
            .hover(|s| s.bg(theme::hover()))
            .child(icon(
                if host.favorite {
                    AppIcon::StarFilled
                } else {
                    AppIcon::Star
                },
                15.,
            ))
            .on_click(cx.listener(move |this, _, _, cx| {
                let previous = this.data.clone();
                if let Some(host) = this.data.hosts.iter_mut().find(|host| host.id == id) {
                    host.favorite = !host.favorite;
                }
                if !this.persist(cx) {
                    this.data = previous;
                }
            }));

        if self.list_view {
            return div()
                .id(("host-card", index))
                .w_full()
                .h(px(62.))
                .px_4()
                .rounded_xl()
                .bg(theme::panel())
                .border_1()
                .border_color(theme::border())
                .hover(|style| style.border_color(theme::accent()))
                .flex()
                .items_center()
                .gap_3()
                .child(
                    div()
                        .size(px(36.))
                        .flex_shrink_0()
                        .flex()
                        .items_center()
                        .justify_center()
                        .rounded_lg()
                        .bg(proto_color.opacity(0.14))
                        .border_1()
                        .border_color(proto_color.opacity(0.28))
                        .text_color(proto_color)
                        .child(icon(proto_icon, 16.)),
                )
                .child(
                    div()
                        .flex()
                        .flex_col()
                        .flex_1()
                        .min_w_0()
                        .gap_0p5()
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
                                .child(format!("{subtitle} · {footer}")),
                        ),
                )
                .child(
                    div()
                        .flex()
                        .items_center()
                        .gap_1p5()
                        .flex_shrink_0()
                        .child(icon_badge(proto_icon, proto_label, proto_color))
                        .when(host.identity_file.is_some(), |row| {
                            row.child(icon_badge(
                                AppIcon::KeyRound,
                                tr(lang, "host.key_badge"),
                                theme::accent(),
                            ))
                        })
                        .when(host.has_saved_password, |row| {
                            row.child(icon_badge(
                                AppIcon::Lock,
                                tr(lang, "password.saved_badge"),
                                theme::green(),
                            ))
                        })
                        .child(badge(group_display, theme::muted())),
                )
                .child(star_btn)
                .child(
                    compact_icon_button(
                        ("edit-host", index),
                        AppIcon::Pencil,
                        tr(lang, "common.edit").to_owned(),
                    )
                    .on_click(cx.listener(move |this, _, window, cx| {
                        this.open_host_editor(edit_host.clone(), window, cx)
                    })),
                )
                .child(
                    compact_primary_button(
                        ("connect-host", index),
                        AppIcon::Plug,
                        tr(lang, "host.connect").to_owned(),
                    )
                    .on_click(cx.listener(move |this, _, window, cx| {
                        this.connect(Some(connect_host.clone()), window, cx)
                    })),
                );
        }

        div()
            .id(("host-card", index))
            .flex()
            .flex_col()
            .gap_3()
            .p_4()
            .w_full()
            .min_w_0()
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
                            .size(px(40.))
                            .flex_shrink_0()
                            .flex()
                            .items_center()
                            .justify_center()
                            .rounded_lg()
                            .bg(proto_color.opacity(0.14))
                            .border_1()
                            .border_color(proto_color.opacity(0.28))
                            .text_color(proto_color)
                            .child(icon(proto_icon, 18.)),
                    )
                    .child(
                        div()
                            .flex()
                            .flex_col()
                            .flex_1()
                            .min_w_0()
                            .gap_0p5()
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
                                    .child(subtitle),
                            ),
                    )
                    .child(star_btn),
            )
            .child(
                div()
                    .flex()
                    .gap_1p5()
                    .flex_wrap()
                    .min_h(px(24.))
                    .child(icon_badge(proto_icon, proto_label, proto_color))
                    .when(host.identity_file.is_some(), |row| {
                        row.child(icon_badge(
                            AppIcon::KeyRound,
                            tr(lang, "host.key_badge"),
                            theme::accent(),
                        ))
                    })
                    .when(host.has_saved_password, |row| {
                        row.child(icon_badge(
                            AppIcon::Lock,
                            tr(lang, "password.saved_badge"),
                            theme::green(),
                        ))
                    })
                    .child(badge(group_display, theme::muted()))
                    .children(
                        host.tags
                            .iter()
                            .take(2)
                            .map(|tag| badge(tag.clone(), theme::muted())),
                    ),
            )
            .child(div().flex_1())
            .child(
                div()
                    .flex()
                    .items_center()
                    .justify_between()
                    .gap_2()
                    .pt_2p5()
                    .border_t_1()
                    .border_color(theme::subtle_border())
                    .child(
                        div()
                            .flex_1()
                            .min_w_0()
                            .truncate()
                            .text_xs()
                            .text_color(theme::muted())
                            .child(footer),
                    )
                    .child(
                        div()
                            .flex()
                            .items_center()
                            .gap_1p5()
                            .flex_shrink_0()
                            .child(
                                compact_icon_button(
                                    ("edit-host", index),
                                    AppIcon::Pencil,
                                    tr(lang, "common.edit").to_owned(),
                                )
                                .on_click(cx.listener(
                                    move |this, _, window, cx| {
                                        this.open_host_editor(edit_host.clone(), window, cx)
                                    },
                                )),
                            )
                            .child(
                                compact_primary_button(
                                    ("connect-host", index),
                                    AppIcon::Plug,
                                    tr(lang, "host.connect").to_owned(),
                                )
                                .on_click(cx.listener(
                                    move |this, _, window, cx| {
                                        this.connect(Some(connect_host.clone()), window, cx)
                                    },
                                )),
                            ),
                    ),
            )
    }

    fn render_group_selector(&self, editor: &HostEditor, cx: &mut Context<Self>) -> Div {
        let lang = self.lang();
        let groups = self.available_groups();
        let selected_display = display_group_name(lang, &editor.selected_group).into_owned();
        let open = editor.group_dropdown_open;

        div()
            .w_full()
            .flex()
            .flex_col()
            .gap_1p5()
            .child(
                div()
                    .text_xs()
                    .font_weight(FontWeight::MEDIUM)
                    .text_color(theme::muted())
                    .child(tr(lang, "host.group").to_owned()),
            )
            .child(
                div()
                    .id("host-group-selector-trigger")
                    .w_full()
                    .h(px(CONTROL_HEIGHT))
                    .px_3()
                    .rounded(px(6.))
                    .bg(theme::input_bg())
                    .border_1()
                    .border_color(if open {
                        theme::accent()
                    } else {
                        theme::border()
                    })
                    .flex()
                    .items_center()
                    .justify_between()
                    .gap_2()
                    .cursor_pointer()
                    .hover(|s| s.border_color(theme::accent()))
                    .child(
                        div()
                            .flex()
                            .items_center()
                            .gap_2()
                            .flex_1()
                            .min_w_0()
                            .child(
                                div()
                                    .text_color(theme::accent())
                                    .flex_shrink_0()
                                    .child(icon(AppIcon::Folder, 14.)),
                            )
                            .child(
                                div()
                                    .flex_1()
                                    .min_w_0()
                                    .truncate()
                                    .text_sm()
                                    .text_color(theme::text())
                                    .child(selected_display),
                            ),
                    )
                    .child(div().text_color(theme::muted()).flex_shrink_0().child(icon(
                        if open {
                            AppIcon::ChevronUp
                        } else {
                            AppIcon::ChevronDown
                        },
                        14.,
                    )))
                    .on_click(cx.listener(|this, _, _, cx| {
                        if let Some(editor) = &mut this.host_editor {
                            editor.group_dropdown_open = !editor.group_dropdown_open;
                            if !editor.group_dropdown_open {
                                editor.creating_group = false;
                                editor.new_group_error.clear();
                            }
                        }
                        cx.notify();
                    })),
            )
            .when(open, |col| {
                col.child(
                    div()
                        .w_full()
                        .p_1p5()
                        .rounded_lg()
                        .bg(theme::background())
                        .border_1()
                        .border_color(theme::border())
                        .flex()
                        .flex_col()
                        .gap_1()
                        .child(
                            div()
                                .id("host-group-options-scroll")
                                .w_full()
                                .max_h(px(164.))
                                .overflow_y_scroll()
                                .flex()
                                .flex_col()
                                .gap_0p5()
                                .children(groups.into_iter().enumerate().map(|(idx, group)| {
                                    let is_selected = editor.selected_group == group;
                                    let label = display_group_name(lang, &group).into_owned();
                                    let value = group.clone();
                                    div()
                                        .id(("host-group-option", idx))
                                        .w_full()
                                        .h(px(30.))
                                        .px_2p5()
                                        .rounded_md()
                                        .flex()
                                        .items_center()
                                        .justify_between()
                                        .gap_2()
                                        .cursor_pointer()
                                        .bg(if is_selected {
                                            theme::accent_soft()
                                        } else {
                                            rgba(0x00000000).into()
                                        })
                                        .text_xs()
                                        .font_weight(if is_selected {
                                            FontWeight::MEDIUM
                                        } else {
                                            FontWeight::NORMAL
                                        })
                                        .text_color(if is_selected {
                                            theme::accent()
                                        } else {
                                            theme::text()
                                        })
                                        .hover(|s| {
                                            s.bg(if is_selected {
                                                theme::accent_soft()
                                            } else {
                                                theme::hover()
                                            })
                                        })
                                        .child(
                                            div()
                                                .flex()
                                                .items_center()
                                                .gap_2()
                                                .flex_1()
                                                .min_w_0()
                                                .child(icon(AppIcon::Folder, 13.))
                                                .child(
                                                    div()
                                                        .flex_1()
                                                        .min_w_0()
                                                        .truncate()
                                                        .child(label),
                                                ),
                                        )
                                        .when(is_selected, |row| {
                                            row.child(icon(AppIcon::Check, 13.))
                                        })
                                        .on_click(cx.listener(move |this, _, _, cx| {
                                            if let Some(editor) = &mut this.host_editor {
                                                editor.selected_group = value.clone();
                                                editor.group_dropdown_open = false;
                                                editor.creating_group = false;
                                                editor.new_group_error.clear();
                                            }
                                            cx.notify();
                                        }))
                                })),
                        )
                        .child(div().h(px(1.)).mx_1().bg(theme::subtle_border()))
                        .when(!editor.creating_group, |panel| {
                            panel.child(
                                div()
                                    .id("host-group-create-trigger")
                                    .w_full()
                                    .h(px(30.))
                                    .px_2p5()
                                    .rounded_md()
                                    .flex()
                                    .items_center()
                                    .gap_2()
                                    .cursor_pointer()
                                    .text_xs()
                                    .font_weight(FontWeight::MEDIUM)
                                    .text_color(theme::accent())
                                    .hover(|s| s.bg(theme::accent_soft()))
                                    .child(icon(AppIcon::FolderPlus, 13.))
                                    .child(tr(lang, "group.new").to_owned())
                                    .on_click(cx.listener(|this, _, window, cx| {
                                        if let Some(editor) = &mut this.host_editor {
                                            editor.creating_group = true;
                                            editor.new_group_error.clear();
                                            editor.new_group_input.update(cx, |s, cx| {
                                                s.set_value("", window, cx);
                                                s.focus(window, cx);
                                            });
                                        }
                                        cx.notify();
                                    })),
                            )
                        })
                        .when(editor.creating_group, |panel| {
                            panel.child(
                                div()
                                    .w_full()
                                    .p_1p5()
                                    .flex()
                                    .flex_col()
                                    .gap_2()
                                    .child(div().w_full().flex().child(
                                        Input::new(&editor.new_group_input).flex_1().min_w_0(),
                                    ))
                                    .when(!editor.new_group_error.is_empty(), |box_div| {
                                        box_div.child(
                                            div()
                                                .text_xs()
                                                .text_color(theme::red())
                                                .child(editor.new_group_error.clone()),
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
                                                    "host-group-create-cancel",
                                                    tr(lang, "common.cancel").to_owned(),
                                                )
                                                .on_click(cx.listener(|this, _, window, cx| {
                                                    if let Some(editor) = &mut this.host_editor {
                                                        editor.creating_group = false;
                                                        editor.new_group_error.clear();
                                                        editor
                                                            .new_group_input
                                                            .update(cx, |s, cx| {
                                                                s.set_value("", window, cx)
                                                            });
                                                    }
                                                    cx.notify();
                                                })),
                                            )
                                            .child(
                                                compact_primary_button(
                                                    "host-group-create-confirm",
                                                    AppIcon::Check,
                                                    tr(lang, "group.create").to_owned(),
                                                )
                                                .on_click(cx.listener(|this, _, window, cx| {
                                                    this.confirm_host_editor_new_group(window, cx);
                                                })),
                                            ),
                                    ),
                            )
                        }),
                )
            })
    }

    fn render_password_section(&self, editor: &HostEditor, cx: &mut Context<Self>) -> Div {
        let lang = self.lang();
        let entered_value = editor.password.read(cx).value().to_string();
        let ui_status = password_ui_status(
            editor.original.has_saved_password,
            editor.save_password,
            editor.clear_saved_password,
            &entered_value,
        );
        let saved_badge_label = match editor.saved_password_len.filter(|&n| n > 0) {
            Some(len) => format!(
                "{} · {len} {}",
                tr(lang, "password.saved_badge"),
                tr(lang, "password.chars_unit")
            ),
            None => tr(lang, "password.saved_badge").to_owned(),
        };
        let mask_toggle_btn = div()
            .id("toggle-password-mask")
            .size(px(24.))
            .flex_shrink_0()
            .flex()
            .items_center()
            .justify_center()
            .rounded_sm()
            .text_color(theme::muted())
            .cursor_pointer()
            .hover(|s| s.bg(theme::hover()).text_color(theme::text()))
            .on_mouse_down(MouseButton::Left, |_, _, cx| {
                cx.stop_propagation();
            })
            .on_click(cx.listener(|this, _, window, cx| {
                cx.stop_propagation();
                if let Some(editor) = &mut this.host_editor {
                    editor.password_masked = !editor.password_masked;
                    let masked = editor.password_masked;
                    editor.password.update(cx, |state, cx| {
                        state.set_masked(masked, window, cx);
                    });
                }
                cx.notify();
            }))
            .child(icon(
                if editor.password_masked {
                    AppIcon::Eye
                } else {
                    AppIcon::EyeOff
                },
                14.,
            ));

        div()
            .w_full()
            .flex()
            .flex_col()
            .gap_2p5()
            .child(
                div()
                    .w_full()
                    .flex()
                    .items_center()
                    .justify_between()
                    .gap_2()
                    .child(
                        div()
                            .text_xs()
                            .font_weight(FontWeight::MEDIUM)
                            .text_color(theme::muted())
                            .child(tr(lang, "password.label").to_owned()),
                    )
                    .child(match ui_status {
                        PasswordUiStatus::WillSave { entered_chars } => {
                            div().flex().items_center().gap_1p5().child(badge(
                                format!(
                                    "{} {entered_chars} {}",
                                    tr(lang, "password.entered_prefix"),
                                    tr(lang, "password.chars_unit")
                                ),
                                theme::accent(),
                            ))
                        }
                        PasswordUiStatus::KeepExisting => div()
                            .flex()
                            .items_center()
                            .gap_1p5()
                            .child(icon_badge(AppIcon::Lock, saved_badge_label, theme::green())),
                        PasswordUiStatus::WillClear { had_saved: true } => {
                            div().flex().items_center().gap_1p5().child(icon_badge(
                                AppIcon::TriangleAlert,
                                tr(lang, "password.pending_clear_badge").to_owned(),
                                theme::amber(),
                            ))
                        }
                        PasswordUiStatus::WillClear { had_saved: false }
                        | PasswordUiStatus::RequiredMissing
                        | PasswordUiStatus::None => div(),
                    }),
            )
            .child({
                let row = div().w_full().flex().child(
                    Input::new(&editor.password)
                        .flex_1()
                        .min_w_0()
                        .suffix(mask_toggle_btn),
                );
                #[cfg(test)]
                let row = row.on_children_prepainted(|bounds, _, _| {
                    if let Some(first) = bounds.first() {
                        crate::shell::layout_probe::record_host_password_width(f32::from(
                            first.size.width,
                        ));
                    }
                });
                row
            })
            .child(
                div()
                    .w_full()
                    .flex()
                    .flex_wrap()
                    .items_center()
                    .gap_2()
                    .child(
                        checkbox_button(
                            "toggle-save-password",
                            tr(lang, "password.remember").to_owned(),
                            editor.save_password,
                        )
                        .on_click(cx.listener(|this, _, window, cx| {
                            let lang = this.lang();
                            if let Some(editor) = &mut this.host_editor {
                                editor.save_password = !editor.save_password;
                                if editor.save_password {
                                    editor.clear_saved_password = false;
                                    if editor.original.has_saved_password {
                                        let mask = saved_password_mask_placeholder(
                                            editor.saved_password_len,
                                        );
                                        editor.password.update(cx, |state, cx| {
                                            state.set_placeholder(mask, window, cx);
                                        });
                                    }
                                } else {
                                    // 取消勾选“记住密码”时清空密码输入并同步占位符，杜绝“未勾选但输入框残留文本”的歧义。
                                    let ph =
                                        tr(lang, "host.password_optional_placeholder").to_owned();
                                    editor.password.update(cx, |state, cx| {
                                        state.set_value("", window, cx);
                                        state.set_placeholder(ph, window, cx);
                                    });
                                }
                            }
                            cx.notify();
                        })),
                    )
                    .when(
                        editor.original.has_saved_password || editor.save_password,
                        |row| {
                            row.child(
                                danger_icon_button(
                                    "clear-saved-password",
                                    AppIcon::Trash2,
                                    tr(lang, "password.clear_password").to_owned(),
                                )
                                .on_click(cx.listener(
                                    |this, _, window, cx| {
                                        let lang = this.lang();
                                        if let Some(editor) = &mut this.host_editor {
                                            editor.save_password = false;
                                            editor.clear_saved_password = true;
                                            let ph = tr(lang, "host.password_optional_placeholder")
                                                .to_owned();
                                            editor.password.update(cx, |state, cx| {
                                                state.set_value("", window, cx);
                                                state.set_placeholder(ph, window, cx);
                                            });
                                        }
                                        cx.notify();
                                    },
                                )),
                            )
                        },
                    ),
            )
            .child(match ui_status {
                PasswordUiStatus::KeepExisting => div()
                    .text_xs()
                    .text_color(theme::muted())
                    .child(tr(lang, "password.saved_keep_hint").to_owned()),
                PasswordUiStatus::WillClear { had_saved: true } => div()
                    .text_xs()
                    .font_weight(FontWeight::MEDIUM)
                    .text_color(theme::amber())
                    .child(tr(lang, "password.will_clear_hint").to_owned()),
                PasswordUiStatus::RequiredMissing => div()
                    .text_xs()
                    .text_color(theme::amber())
                    .child(tr(lang, "host.password_required_err").to_owned()),
                PasswordUiStatus::WillSave { .. }
                | PasswordUiStatus::WillClear { had_saved: false }
                | PasswordUiStatus::None => div()
                    .text_xs()
                    .text_color(theme::muted())
                    .child(tr(lang, "host.password_hint").to_owned()),
            })
    }

    fn render_serial_fields(&self, editor: &HostEditor, cx: &mut Context<Self>) -> Div {
        let lang = &self.data.preferences.language;
        div()
            .w_full()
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
                            .font_weight(FontWeight::MEDIUM)
                            .text_color(theme::muted())
                            .child(tr_code(lang, "protocol.serial_port")),
                    )
                    .child(
                        compact_icon_button(
                            "refresh-serial-ports",
                            AppIcon::RefreshCw,
                            tr_code(lang, "common.refresh"),
                        )
                        .on_click(cx.listener(|this, _, window, cx| {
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
                        })),
                    ),
            )
            .when(!editor.available_serial_ports.is_empty(), |body| {
                let current_port = editor.serial_port.read(cx).value();
                body.child(
                    div().flex().flex_wrap().gap_2().children(
                        editor.available_serial_ports.iter().enumerate().map(
                            |(index, port_name)| {
                                let port_value = port_name.clone();
                                let selected = current_port.as_ref().trim() == port_name;
                                select_chip_with_icon(
                                    ("serial-port-choice", index),
                                    Some(AppIcon::Cpu),
                                    port_name.clone(),
                                    selected,
                                )
                                .on_click(cx.listener(
                                    move |this, _, window, cx| {
                                        if let Some(editor) = &this.host_editor {
                                            let val = port_value.clone();
                                            editor.serial_port.update(cx, |state, cx| {
                                                state.set_value(val, window, cx);
                                            });
                                        }
                                        cx.notify();
                                    },
                                ))
                            },
                        ),
                    ),
                )
            })
            .when(editor.available_serial_ports.is_empty(), |body| {
                body.child(
                    div()
                        .text_xs()
                        .text_color(theme::muted())
                        .child(tr_code(lang, "host.serial_none_detected")),
                )
            })
            .child(field(
                tr_code(lang, "host.serial_manual_label"),
                &editor.serial_port,
            ))
            .child(
                div()
                    .flex()
                    .flex_col()
                    .gap_2()
                    .child(
                        div()
                            .text_xs()
                            .font_weight(FontWeight::MEDIUM)
                            .text_color(theme::muted())
                            .child(tr_code(lang, "protocol.baud_rate")),
                    )
                    .child(div().flex().flex_wrap().gap_2().children(
                        SERIAL_BAUD_RATES.iter().enumerate().map(|(index, &baud)| {
                            select_chip_with_icon(
                                ("serial-baud", index),
                                None,
                                baud.to_string(),
                                editor.serial_baud_rate == baud,
                            )
                            .on_click(cx.listener(
                                move |this, _, _, cx| {
                                    if let Some(editor) = &mut this.host_editor {
                                        editor.serial_baud_rate = baud;
                                    }
                                    cx.notify();
                                },
                            ))
                        }),
                    )),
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
                                    .font_weight(FontWeight::MEDIUM)
                                    .text_color(theme::muted())
                                    .child(tr_code(lang, "protocol.data_bits")),
                            )
                            .child(div().flex().gap_2().children(
                                [7u8, 8u8].into_iter().enumerate().map(|(index, bits)| {
                                    select_chip_with_icon(
                                        ("serial-data-bits", index),
                                        None,
                                        bits.to_string(),
                                        editor.serial_data_bits == bits,
                                    )
                                    .on_click(cx.listener(
                                        move |this, _, _, cx| {
                                            if let Some(editor) = &mut this.host_editor {
                                                editor.serial_data_bits = bits;
                                            }
                                            cx.notify();
                                        },
                                    ))
                                }),
                            )),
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
                                    .font_weight(FontWeight::MEDIUM)
                                    .text_color(theme::muted())
                                    .child(tr_code(lang, "protocol.stop_bits")),
                            )
                            .child(div().flex().gap_2().children(
                                [1u8, 2u8].into_iter().enumerate().map(|(index, bits)| {
                                    select_chip_with_icon(
                                        ("serial-stop-bits", index),
                                        None,
                                        bits.to_string(),
                                        editor.serial_stop_bits == bits,
                                    )
                                    .on_click(cx.listener(
                                        move |this, _, _, cx| {
                                            if let Some(editor) = &mut this.host_editor {
                                                editor.serial_stop_bits = bits;
                                            }
                                            cx.notify();
                                        },
                                    ))
                                }),
                            )),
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
                            .font_weight(FontWeight::MEDIUM)
                            .text_color(theme::muted())
                            .child(tr_code(lang, "protocol.parity")),
                    )
                    .child(
                        div().flex().flex_wrap().gap_2().children(
                            [
                                (SerialParity::None, tr_code(lang, "protocol.parity_none")),
                                (SerialParity::Odd, tr_code(lang, "protocol.parity_odd")),
                                (SerialParity::Even, tr_code(lang, "protocol.parity_even")),
                            ]
                            .into_iter()
                            .enumerate()
                            .map(|(index, (parity, label))| {
                                select_chip_with_icon(
                                    ("serial-parity", index),
                                    None,
                                    label,
                                    editor.serial_parity == parity,
                                )
                                .on_click(cx.listener(
                                    move |this, _, _, cx| {
                                        if let Some(editor) = &mut this.host_editor {
                                            editor.serial_parity = parity;
                                        }
                                        cx.notify();
                                    },
                                ))
                            }),
                        ),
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
                            .font_weight(FontWeight::MEDIUM)
                            .text_color(theme::muted())
                            .child(tr_code(lang, "protocol.flow_control")),
                    )
                    .child(
                        div().flex().flex_wrap().gap_2().children(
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
                                select_chip_with_icon(
                                    ("serial-flow", index),
                                    None,
                                    label,
                                    editor.serial_flow_control == flow,
                                )
                                .on_click(cx.listener(
                                    move |this, _, _, cx| {
                                        if let Some(editor) = &mut this.host_editor {
                                            editor.serial_flow_control = flow;
                                        }
                                        cx.notify();
                                    },
                                ))
                            }),
                        ),
                    ),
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

        let fields_base = div();
        #[cfg(test)]
        let fields_base = fields_base.on_children_prepainted(|bounds, _, _| {
            crate::shell::layout_probe::record_host_editor_fields(&bounds);
        });
        let mut fields = fields_base
            .id("host-editor-fields")
            .overflow_y_scroll()
            .flex_1()
            .min_h_0()
            .flex()
            .flex_col()
            .gap_4()
            .p_5()
            .child(
                div()
                    .w_full()
                    .flex()
                    .flex_col()
                    .gap_2()
                    .child(
                        div()
                            .text_xs()
                            .font_weight(FontWeight::MEDIUM)
                            .text_color(theme::muted())
                            .child(tr_code(lang, "protocol.label")),
                    )
                    .child(
                        div().flex().gap_1p5().children(
                            [
                                (
                                    HostProtocol::Ssh,
                                    AppIcon::Server,
                                    tr_code(lang, "protocol.ssh"),
                                ),
                                (
                                    HostProtocol::Telnet,
                                    AppIcon::Plug,
                                    tr_code(lang, "protocol.telnet"),
                                ),
                                (
                                    HostProtocol::Serial,
                                    AppIcon::Cpu,
                                    tr_code(lang, "protocol.serial"),
                                ),
                                (
                                    HostProtocol::Rdp,
                                    AppIcon::Monitor,
                                    tr_code(lang, "protocol.rdp"),
                                ),
                            ]
                            .into_iter()
                            .enumerate()
                            .map(
                                |(index, (proto, proto_icon, label))| {
                                    select_chip_with_icon(
                                        ("host-protocol", index),
                                        Some(proto_icon),
                                        label,
                                        editor.protocol == proto,
                                    )
                                    .flex_1()
                                    .on_click(cx.listener(
                                        move |this, _, window, cx| {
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
                                                    if editor
                                                        .serial_port
                                                        .read(cx)
                                                        .value()
                                                        .trim()
                                                        .is_empty()
                                                        && let Some(first) =
                                                            editor.available_serial_ports.first()
                                                    {
                                                        let first = first.clone();
                                                        editor.serial_port.update(
                                                            cx,
                                                            |state, cx| {
                                                                state.set_value(first, window, cx);
                                                            },
                                                        );
                                                    }
                                                }
                                            }
                                            cx.notify();
                                        },
                                    ))
                                },
                            ),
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
                            .w_full()
                            .flex()
                            .gap_3()
                            .child(
                                div()
                                    .flex()
                                    .flex_col()
                                    .flex_1()
                                    .min_w_0()
                                    .child(field(tr_code(lang, "host.username"), &editor.username)),
                            )
                            .child(
                                div()
                                    .flex()
                                    .flex_col()
                                    .w(px(96.))
                                    .flex_shrink_0()
                                    .child(field(tr_code(lang, "host.port"), &editor.port)),
                            ),
                    )
                    .child(self.render_group_selector(editor, cx))
                    .child(field(tr_code(lang, "host.tags"), &editor.tags))
                    .child(
                        div()
                            .w_full()
                            .mt_1()
                            .border_t_1()
                            .border_color(theme::border())
                            .pt_3p5()
                            .flex()
                            .items_center()
                            .gap_1p5()
                            .text_xs()
                            .font_weight(FontWeight::MEDIUM)
                            .text_color(theme::accent())
                            .child(icon(AppIcon::ShieldCheck, 13.))
                            .child(tr_code(lang, "host.auth_section")),
                    )
                    .child(field(tr_code(lang, "host.identity_file"), &editor.identity))
                    .when(!self.data.keys.is_empty(), |col| {
                        col.child(div().w_full().flex().flex_wrap().gap_1p5().children(
                            self.data.keys.iter().enumerate().map(|(index, key)| {
                                let path = key.private_key_path.to_string_lossy().into_owned();
                                compact_icon_button(
                                    ("host-key-reference", index),
                                    AppIcon::KeyRound,
                                    format!("{}: {}", tr_code(lang, "host.use_key"), key.name),
                                )
                                .on_click(cx.listener(
                                    move |this, _, window, cx| {
                                        if let Some(editor) = &this.host_editor {
                                            editor.identity.update(cx, |state, cx| {
                                                state.set_value(path.clone(), window, cx)
                                            });
                                        }
                                    },
                                ))
                            }),
                        ))
                    })
                    .child(
                        icon_button(
                            "browse-identity",
                            AppIcon::FolderOpen,
                            tr_code(lang, "host.choose_key"),
                        )
                        .on_click(cx.listener(|this, _, window, cx| {
                            let Some(editor) = &this.host_editor else {
                                return;
                            };
                            let lang_now = this.lang();
                            let field = editor.identity.downgrade();
                            let selected =
                                pick_path(cx, tr(lang_now, "host.select_key_prompt"), false);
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
                                        let lang_now = this.lang();
                                        this.message(
                                            format!(
                                                "{}: {error:#}",
                                                tr(lang_now, "host.key_select_failed")
                                            ),
                                            true,
                                            cx,
                                        )
                                    });
                                }
                            })
                            .detach();
                        })),
                    )
                    .child(field(tr_code(lang, "host.jump_host"), &editor.jump))
                    .child(self.render_password_section(editor, cx))
                    .child({
                        let roots_count = count_sftp_roots_preview(
                            &editor.ai_sftp_allowed_roots.read(cx).value(),
                        );
                        div()
                            .w_full()
                            .flex()
                            .flex_col()
                            .gap_1p5()
                            .child(
                                div()
                                    .w_full()
                                    .flex()
                                    .items_center()
                                    .justify_between()
                                    .gap_2()
                                    .child(
                                        div()
                                            .text_xs()
                                            .font_weight(FontWeight::MEDIUM)
                                            .text_color(theme::muted())
                                            .child(tr_code(lang, "host.sftp_roots_label")),
                                    )
                                    .child(if roots_count == 0 {
                                        badge(
                                            tr_code(lang, "host.sftp_roots_disabled_badge"),
                                            theme::muted(),
                                        )
                                    } else {
                                        badge(
                                            format!(
                                                "{} {roots_count}",
                                                tr_code(lang, "host.sftp_roots_count_prefix")
                                            ),
                                            theme::accent(),
                                        )
                                    }),
                            )
                            .child(
                                div()
                                    .w_full()
                                    .min_w_0()
                                    .child(Input::new(&editor.ai_sftp_allowed_roots).w_full()),
                            )
                            .child(
                                div()
                                    .w_full()
                                    .text_xs()
                                    .text_color(theme::muted())
                                    .child(tr_code(lang, "host.sftp_roots_hint")),
                            )
                    })
                    .child(
                        div()
                            .w_full()
                            .text_xs()
                            .text_color(theme::muted())
                            .child(tr_code(lang, "host.fingerprint_hint")),
                    );
            }
            HostProtocol::Telnet => {
                fields =
                    fields
                        .child(
                            div()
                                .w_full()
                                .flex()
                                .gap_3()
                                .child(
                                    div().flex().flex_col().flex_1().min_w_0().child(field(
                                        tr_code(lang, "host.address"),
                                        &editor.address,
                                    )),
                                )
                                .child(
                                    div()
                                        .flex()
                                        .flex_col()
                                        .w(px(96.))
                                        .flex_shrink_0()
                                        .child(field(tr_code(lang, "host.port"), &editor.port)),
                                ),
                        )
                        .child(self.render_group_selector(editor, cx))
                        .child(field(tr_code(lang, "host.tags"), &editor.tags))
                        .child(
                            div()
                                .w_full()
                                .flex()
                                .items_start()
                                .gap_2()
                                .p_3()
                                .rounded_md()
                                .bg(theme::amber_soft())
                                .border_1()
                                .border_color(theme::amber().opacity(0.35))
                                .text_xs()
                                .text_color(theme::amber())
                                .child(icon(AppIcon::TriangleAlert, 14.))
                                .child(tr_code(lang, "host.telnet_warning")),
                        );
            }
            HostProtocol::Serial => {
                fields = fields
                    .child(self.render_serial_fields(editor, cx))
                    .child(self.render_group_selector(editor, cx))
                    .child(field(tr_code(lang, "host.tags"), &editor.tags));
            }
            HostProtocol::Rdp => {
                fields =
                    fields
                        .child(
                            div()
                                .w_full()
                                .flex()
                                .gap_3()
                                .child(
                                    div().flex().flex_col().flex_1().min_w_0().child(field(
                                        tr_code(lang, "host.address"),
                                        &editor.address,
                                    )),
                                )
                                .child(
                                    div()
                                        .flex()
                                        .flex_col()
                                        .w(px(96.))
                                        .flex_shrink_0()
                                        .child(field(tr_code(lang, "host.port"), &editor.port)),
                                ),
                        )
                        .child(field(tr_code(lang, "host.username"), &editor.username))
                        .child(field(
                            tr_code(lang, "protocol.rdp_domain"),
                            &editor.rdp_domain,
                        ))
                        .child(self.render_group_selector(editor, cx))
                        .child(field(tr_code(lang, "host.tags"), &editor.tags))
                        .child(self.render_password_section(editor, cx));
            }
        }

        div()
            .w(px(420.))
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
                    .px_5()
                    .py_4()
                    .border_b_1()
                    .border_color(theme::border())
                    .child(
                        div()
                            .flex()
                            .items_center()
                            .gap_2()
                            .child(
                                div()
                                    .text_color(theme::accent())
                                    .child(icon(AppIcon::Server, 16.)),
                            )
                            .child(div().text_base().font_weight(FontWeight::SEMIBOLD).child(
                                if saved {
                                    tr_code(lang, "host.edit")
                                } else {
                                    tr_code(lang, "host.add")
                                },
                            )),
                    )
                    .child(
                        square_icon_button("close-host-editor", AppIcon::Close, 28.).on_click(
                            cx.listener(|this, _, _, cx| {
                                this.host_editor = None;
                                cx.notify();
                            }),
                        ),
                    ),
            )
            .when(!editor.error.is_empty(), |body| {
                body.child(
                    div()
                        .mx_5()
                        .mt_3()
                        .p_2p5()
                        .rounded_md()
                        .bg(theme::red_soft())
                        .border_1()
                        .border_color(theme::red().opacity(0.4))
                        .text_xs()
                        .text_color(theme::red())
                        .child(editor.error.clone()),
                )
            })
            .child(fields)
            .child(
                div()
                    .p_4()
                    .flex()
                    .items_center()
                    .gap_2()
                    .border_t_1()
                    .border_color(theme::border())
                    .when(saved, |row| {
                        row.child(
                            danger_icon_button(
                                "delete-host",
                                AppIcon::Trash2,
                                tr_code(lang, "common.delete"),
                            )
                            .on_click(cx.listener(
                                move |this, _, _, cx| {
                                    this.confirmation = Some(Confirmation::DeleteHost(id.clone()));
                                    cx.notify();
                                },
                            )),
                        )
                    })
                    .child(
                        icon_button("save-host", AppIcon::Save, tr_code(lang, "common.save"))
                            .on_click(
                                cx.listener(|this, _, window, cx| {
                                    this.save_host(false, window, cx)
                                }),
                            ),
                    )
                    .child(
                        primary_icon_button(
                            "save-connect-host",
                            AppIcon::Plug,
                            tr_code(lang, "host.save_and_connect"),
                        )
                        .flex_1()
                        .on_click(
                            cx.listener(|this, _, window, cx| this.save_host(true, window, cx)),
                        ),
                    ),
            )
    }

    pub fn render_hosts(&mut self, window: &mut Window, cx: &mut Context<Self>) -> Div {
        let lang = self.lang();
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

        let viewport_w: f32 = window.viewport_size().width.into();
        let mut avail = viewport_w - 228.0 - 56.0;
        if self.host_editor.is_some() {
            avail -= 420.0;
        }
        if self.ai_visible {
            avail -= 395.0;
        }
        let cols: u16 = if avail >= 980.0 {
            3
        } else if avail >= 620.0 {
            2
        } else {
            1
        };

        let group_summary = self
            .group_filter
            .as_deref()
            .map(|g| display_group_name(lang, g).into_owned())
            .unwrap_or_else(|| tr(lang, "host.all_connections").to_owned());

        div()
            .flex()
            .size_full()
            .child(
                div()
                    .flex()
                    .flex_col()
                    .flex_1()
                    .min_w_0()
                    .h_full()
                    .child(
                        div()
                            .px_6()
                            .py_5()
                            .border_b_1()
                            .border_color(theme::border())
                            .flex()
                            .flex_wrap()
                            .items_center()
                            .justify_between()
                            .gap_4()
                            .child(page_header(
                                AppIcon::Server,
                                tr(lang, "host.title").to_owned(),
                                tr(lang, "host.subtitle").to_owned(),
                            ))
                            .child(
                                div()
                                    .flex()
                                    .items_center()
                                    .gap_2()
                                    .child(
                                        icon_button(
                                            "import-hosts",
                                            AppIcon::Download,
                                            tr(lang, "host.import").to_owned(),
                                        )
                                        .on_click(
                                            cx.listener(|this, _, _, cx| this.import_workspace(cx)),
                                        ),
                                    )
                                    .child(
                                        icon_button(
                                            "export-vault",
                                            AppIcon::Upload,
                                            tr(lang, "host.export").to_owned(),
                                        )
                                        .on_click(
                                            cx.listener(|this, _, _, cx| this.export_vault(cx)),
                                        ),
                                    )
                                    .child(
                                        primary_icon_button(
                                            "new-host",
                                            AppIcon::Plus,
                                            tr(lang, "host.add").to_owned(),
                                        )
                                        .on_click(
                                            cx.listener(|this, _, window, cx| {
                                                let mut host = Host::default();
                                                if let Some(group) = &this.group_filter {
                                                    host.group = group.clone();
                                                }
                                                this.open_host_editor(host, window, cx)
                                            }),
                                        ),
                                    ),
                            ),
                    )
                    .child(
                        div()
                            .flex()
                            .flex_wrap()
                            .gap_2p5()
                            .items_center()
                            .px_6()
                            .pt_4()
                            .pb_3()
                            .child(
                                div().flex().flex_1().min_w(px(220.)).child(
                                    Input::new(&self.search)
                                        .flex_1()
                                        .min_w_0()
                                        .prefix(
                                            div()
                                                .text_color(theme::muted())
                                                .child(icon(AppIcon::Search, 14.)),
                                        )
                                        .cleanable(true),
                                ),
                            )
                            .child(
                                segmented_group(CONTROL_HEIGHT)
                                    .child(
                                        segment_item(
                                            "all-hosts",
                                            Some(AppIcon::Server),
                                            tr(lang, "host.all_hosts").to_owned(),
                                            self.group_filter.is_none() && !self.favorites_only,
                                            theme::accent(),
                                        )
                                        .on_click(
                                            cx.listener(|this, _, _, cx| {
                                                this.group_filter = None;
                                                this.favorites_only = false;
                                                cx.notify();
                                            }),
                                        ),
                                    )
                                    .child(
                                        segment_item(
                                            "favorites-filter",
                                            Some(if self.favorites_only {
                                                AppIcon::StarFilled
                                            } else {
                                                AppIcon::Star
                                            }),
                                            tr(lang, "host.favorites_only").to_owned(),
                                            self.favorites_only,
                                            theme::amber(),
                                        )
                                        .on_click(
                                            cx.listener(|this, _, _, cx| {
                                                this.favorites_only = !this.favorites_only;
                                                cx.notify();
                                            }),
                                        ),
                                    ),
                            )
                            .child(
                                segmented_group(CONTROL_HEIGHT)
                                    .child(
                                        segment_item(
                                            "view-grid",
                                            Some(AppIcon::Grid2x2),
                                            tr(lang, "host.grid_view").to_owned(),
                                            !self.list_view,
                                            theme::accent(),
                                        )
                                        .on_click(
                                            cx.listener(|this, _, _, cx| {
                                                if this.list_view {
                                                    this.list_view = false;
                                                    cx.notify();
                                                }
                                            }),
                                        ),
                                    )
                                    .child(
                                        segment_item(
                                            "view-list",
                                            Some(AppIcon::List),
                                            tr(lang, "host.list_view").to_owned(),
                                            self.list_view,
                                            theme::accent(),
                                        )
                                        .on_click(
                                            cx.listener(|this, _, _, cx| {
                                                if !this.list_view {
                                                    this.list_view = true;
                                                    cx.notify();
                                                }
                                            }),
                                        ),
                                    ),
                            ),
                    )
                    .child(
                        div()
                            .px_6()
                            .pb_3()
                            .flex()
                            .items_center()
                            .justify_between()
                            .text_xs()
                            .text_color(theme::muted())
                            .child(
                                div()
                                    .flex()
                                    .items_center()
                                    .gap_1p5()
                                    .child(icon(AppIcon::Folder, 12.))
                                    .child(group_summary),
                            )
                            .child(format!(
                                "{} {} {}",
                                tr(lang, "host.total_prefix"),
                                hosts.len(),
                                tr(lang, "app.hosts_unit")
                            )),
                    )
                    .child(
                        div()
                            .id("hosts-scroll")
                            .overflow_y_scroll()
                            .flex_1()
                            .min_h_0()
                            .px_6()
                            .pb_6()
                            .when(hosts.is_empty(), |body| {
                                let no_hosts_at_all = self.data.hosts.is_empty();
                                body.child(
                                    div()
                                        .flex()
                                        .flex_col()
                                        .items_center()
                                        .pt_8()
                                        .gap_4()
                                        .child(empty_with_icon(
                                            AppIcon::Terminal,
                                            if no_hosts_at_all {
                                                tr(lang, "host.empty_title").to_owned()
                                            } else {
                                                tr(lang, "host.empty_no_match").to_owned()
                                            },
                                            tr(lang, "host.empty_detail").to_owned(),
                                        ))
                                        .child(
                                            div()
                                                .flex()
                                                .items_center()
                                                .gap_2p5()
                                                .when(no_hosts_at_all, |row| {
                                                    row.child(
                                                        primary_icon_button(
                                                            "empty-new-host",
                                                            AppIcon::Plus,
                                                            tr(lang, "host.add").to_owned(),
                                                        )
                                                        .on_click(cx.listener(
                                                            |this, _, window, cx| {
                                                                let mut host = Host::default();
                                                                if let Some(group) =
                                                                    &this.group_filter
                                                                {
                                                                    host.group = group.clone();
                                                                }
                                                                this.open_host_editor(
                                                                    host, window, cx,
                                                                )
                                                            },
                                                        )),
                                                    )
                                                })
                                                .when(!no_hosts_at_all, |row| {
                                                    row.child(
                                                        primary_icon_button(
                                                            "empty-clear-filters",
                                                            AppIcon::RefreshCw,
                                                            tr(lang, "host.clear_filters")
                                                                .to_owned(),
                                                        )
                                                        .on_click(cx.listener(
                                                            |this, _, window, cx| {
                                                                this.group_filter = None;
                                                                this.favorites_only = false;
                                                                this.search.update(
                                                                    cx,
                                                                    |input, cx| {
                                                                        input.set_value(
                                                                            "", window, cx,
                                                                        );
                                                                    },
                                                                );
                                                                cx.notify();
                                                            },
                                                        )),
                                                    )
                                                })
                                                .child(
                                                    icon_button(
                                                        "empty-local",
                                                        AppIcon::Terminal,
                                                        tr(lang, "host.open_local_terminal")
                                                            .to_owned(),
                                                    )
                                                    .on_click(cx.listener(|this, _, window, cx| {
                                                        this.connect(None, window, cx)
                                                    })),
                                                ),
                                        ),
                                )
                            })
                            .when(!hosts.is_empty(), |body| {
                                let cards = hosts
                                    .into_iter()
                                    .enumerate()
                                    .map(|(i, host)| self.host_card(host, i, cx));
                                if self.list_view {
                                    body.child(div().flex().flex_col().gap_2p5().children(cards))
                                } else {
                                    body.child(div().grid().grid_cols(cols).gap_4().children(cards))
                                }
                            }),
                    ),
            )
            .when_some(self.host_editor.as_ref(), |body, editor| {
                body.child(self.render_host_editor(editor, cx))
            })
    }
}

#[cfg(test)]
mod tests {
    use super::{
        PasswordAction, PasswordUiStatus, default_port_for_protocol, host_footer_summary,
        host_footer_summary_for_lang, host_subtitle, host_subtitle_for_lang,
        is_standard_protocol_port, password_ui_status, resolve_password_action,
        resolve_password_action_for_lang, saved_password_mask_placeholder,
    };
    use core_model::{Host, HostProtocol, SerialConfig, i18n::Lang};
    use std::prelude::v1::test;

    #[test]
    fn host_subtitle_avoids_at_host_when_username_is_empty() {
        let host = Host {
            label: "Bastion".into(),
            address: "bastion.example.test".into(),
            ..Host::default()
        };
        assert_eq!(host_subtitle(&host), "default user · bastion.example.test");
        assert_eq!(
            host_subtitle_for_lang(&host, Lang::Zh),
            "默认用户 · bastion.example.test"
        );
        assert!(host_footer_summary_for_lang(&host, Lang::Zh).contains("端口 22"));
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

    #[test]
    fn saved_password_mask_uses_exact_asterisk_count() {
        assert_eq!(saved_password_mask_placeholder(Some(1)), "*");
        assert_eq!(saved_password_mask_placeholder(Some(12)), "************");
        assert_eq!(saved_password_mask_placeholder(Some(0)), "********");
        assert_eq!(saved_password_mask_placeholder(None), "********");
    }

    #[test]
    fn m13_password_action_and_ui_status_are_consistent_across_all_16_states() {
        for had_saved in [false, true] {
            for save_checked in [false, true] {
                for clear_requested in [false, true] {
                    for entered in ["", "secret123"] {
                        let action = resolve_password_action_for_lang(
                            had_saved,
                            save_checked,
                            clear_requested,
                            entered,
                            Lang::Zh,
                        );
                        let ui =
                            password_ui_status(had_saved, save_checked, clear_requested, entered);

                        // 1. 核验决策语义：取消勾选“记住密码”且原本有保存密码时，无论是否输入均必须清除
                        if clear_requested {
                            assert_eq!(action.as_ref().ok(), Some(&PasswordAction::Delete));
                        } else if !save_checked && had_saved {
                            assert_eq!(
                                action.as_ref().ok(),
                                Some(&PasswordAction::Delete),
                                "unchecking remember with saved password must delete (entered={entered:?})"
                            );
                        } else if !save_checked && !had_saved {
                            assert_eq!(action.as_ref().ok(), Some(&PasswordAction::None));
                        } else if !entered.is_empty() {
                            assert_eq!(
                                action.as_ref().ok(),
                                Some(&PasswordAction::Save(entered.to_owned()))
                            );
                        } else if had_saved {
                            assert_eq!(action.as_ref().ok(), Some(&PasswordAction::KeepExisting));
                        } else {
                            assert!(action.is_err());
                        }

                        // 2. 核验 UI 状态与实际保存行为 100% 一致，零矛盾组合
                        match (&action, ui) {
                            (Ok(PasswordAction::KeepExisting), PasswordUiStatus::KeepExisting) => {}
                            (
                                Ok(PasswordAction::Save(s)),
                                PasswordUiStatus::WillSave { entered_chars },
                            ) => assert_eq!(entered_chars, s.chars().count()),
                            (
                                Ok(PasswordAction::Delete),
                                PasswordUiStatus::WillClear {
                                    had_saved: ui_had_saved,
                                },
                            ) => assert_eq!(ui_had_saved, had_saved),
                            (Ok(PasswordAction::None), PasswordUiStatus::None) => {}
                            (Err(_), PasswordUiStatus::RequiredMissing) => {}
                            other => panic!(
                                "contradiction for (had_saved={had_saved}, save_checked={save_checked}, clear={clear_requested}, entered={entered:?}): {other:?}"
                            ),
                        }
                    }
                }
            }
        }
    }

    #[test]
    fn sftp_allowed_roots_parsing_validates_and_normalizes_paths() {
        use super::parse_and_normalize_sftp_roots;

        // 空输入默认返回空列表（AI/MCP SFTP 访问保持默认拒绝）
        assert!(
            parse_and_normalize_sftp_roots("  , \n ")
                .unwrap()
                .is_empty()
        );

        // 逗号与换行混合分隔、规范化多余斜杠并去重
        let parsed =
            parse_and_normalize_sftp_roots("/var/log/, /opt/app//sub/\n/var/log, /").unwrap();
        assert_eq!(parsed, vec!["/var/log", "/opt/app/sub", "/"]);

        // 写回 SSH 主机可通过模型校验
        let host = Host {
            label: "Prod".into(),
            address: "10.0.0.10".into(),
            port: 22,
            protocol: HostProtocol::Ssh,
            ai_sftp_allowed_roots: parsed,
            ..Host::default()
        };
        assert!(host.validate().is_ok());

        // 相对路径、`~`、`..` 与反斜杠均必须严格拒绝
        for invalid in [
            "var/log",
            "~/app",
            "/var/../etc",
            "/opt/app\\sub",
            "/var/log, relative/path",
        ] {
            assert!(
                parse_and_normalize_sftp_roots(invalid).is_err(),
                "expected invalid SFTP root to be rejected: {invalid:?}"
            );
        }
    }
}
