use crate::{
    shell::{Confirmation, Workspace},
    theme,
    widgets::*,
};
use core_model::Host;
use gpui::{prelude::*, *};
use gpui_component::input::{Input, InputState};

pub struct HostEditor {
    original: Host,
    label: Entity<InputState>,
    address: Entity<InputState>,
    port: Entity<InputState>,
    username: Entity<InputState>,
    group: Entity<InputState>,
    tags: Entity<InputState>,
    identity: Entity<InputState>,
    jump: Entity<InputState>,
    error: String,
}

impl HostEditor {
    fn new(host: Host, window: &mut Window, cx: &mut App) -> Self {
        Self {
            label: input(&host.label, "Production web server", window, cx),
            address: input(&host.address, "Hostname or IP address", window, cx),
            port: input(&host.port.to_string(), "22", window, cx),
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
            original: host,
            error: String::new(),
        }
    }

    fn host(&self, cx: &App) -> anyhow::Result<Host> {
        let value = |field: &Entity<InputState>| field.read(cx).value().trim().to_string();
        let mut host = self.original.clone();
        host.label = value(&self.label);
        host.address = value(&self.address);
        host.port = value(&self.port)
            .parse()
            .map_err(|_| anyhow::anyhow!("Port must be between 1 and 65535"))?;
        host.username = value(&self.username);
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
        let identity = value(&self.identity);
        host.identity_file = (!identity.is_empty()).then(|| identity.into());
        let jump = value(&self.jump);
        host.jump_host = (!jump.is_empty()).then_some(jump);
        host.validate()?;
        Ok(host)
    }
}

/// 生成主机卡片副标题；省略用户名时避免显示误导性的 `@host`。
fn host_subtitle(host: &Host) -> String {
    if host.username.is_empty() {
        format!("default user · {}", host.address)
    } else {
        host.destination()
    }
}

impl Workspace {
    fn open_host_editor(&mut self, host: Host, window: &mut Window, cx: &mut Context<Self>) {
        self.host_editor = Some(HostEditor::new(host, window, cx));
        cx.notify();
    }

    fn save_host(&mut self, connect: bool, window: &mut Window, cx: &mut Context<Self>) {
        let Some(editor) = &self.host_editor else {
            return;
        };
        match editor.host(cx) {
            Ok(host) => {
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
                    .child(badge("SSH", theme::green()))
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
                    .child(div().text_xs().text_color(theme::muted()).child(format!(
                        "Port {} · {}",
                        host.port,
                        if host.identity_file.is_some() {
                            "SSH key"
                        } else {
                            "Agent / password"
                        }
                    )))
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

    fn render_host_editor(&self, editor: &HostEditor, cx: &mut Context<Self>) -> Div {
        let saved = self
            .data
            .hosts
            .iter()
            .any(|host| host.id == editor.original.id);
        let id = editor.original.id.clone();
        div().w(px(360.)).flex_shrink_0().h_full().flex().flex_col().border_l_1().border_color(theme::border()).bg(theme::panel())
            .child(div().flex().justify_between().items_center().p_5().border_b_1().border_color(theme::border())
                .child(div().text_lg().font_weight(FontWeight::SEMIBOLD).child(if saved { "Edit host" } else { "New host" }))
                .child(button("close-host-editor", "×").on_click(cx.listener(|this, _, _, cx| { this.host_editor = None; cx.notify(); }))))
            .when(!editor.error.is_empty(), |body| body.child(div().px_5().py_3().text_color(theme::red()).child(editor.error.clone())))
            .child(div().id("host-editor-fields").overflow_y_scroll().flex_1().min_h_0().flex().flex_col().gap_5().p_5()
                .child(field("LABEL", &editor.label)).child(field("HOSTNAME / IP ADDRESS", &editor.address))
                .child(div().flex().gap_3().child(div().flex_1().child(field("USERNAME", &editor.username))).child(div().w(px(90.)).child(field("PORT", &editor.port))))
                .child(field("GROUP", &editor.group)).child(field("TAGS", &editor.tags))
                .child(div().mt_2().border_t_1().border_color(theme::border()).pt_4().text_xs().text_color(theme::accent()).child("AUTHENTICATION"))
                .child(div().text_xs().text_color(theme::muted()).child("Use your SSH agent, a private key, or enter your password in the terminal. Passwords are never saved."))
                .child(field("PRIVATE KEY PATH (OPTIONAL)", &editor.identity))
                .children(self.data.keys.iter().enumerate().map(|(index, key)| {
                    let path = key.private_key_path.to_string_lossy().into_owned();
                    button(("host-key-reference", index), format!("Use key: {}", key.name))
                        .on_click(cx.listener(move |this, _, window, cx| {
                            if let Some(editor) = &this.host_editor {
                                editor.identity.update(cx, |state, cx| state.set_value(path.clone(), window, cx));
                            }
                        }))
                }))
                .child(button("browse-identity", "Choose private key...").on_click(cx.listener(|this, _, window, cx| {
                    let Some(editor) = &this.host_editor else { return; };
                    let field = editor.identity.downgrade();
                    let selected = pick_path(cx, "Select key", false);
                    cx.spawn_in(window, async move |this, cx| {
                        match selected.await {
                            Ok(Some(path)) => { let _ = field.update_in(cx, |state, window, cx| state.set_value(path.to_string_lossy().into_owned(), window, cx)); }
                            Ok(None) => {},
                            Err(error) => { let _ = this.update(cx, |this, cx| this.message(format!("Key selection failed: {error:#}"), true, cx)); }
                        }
                    }).detach();
                })))
                .child(field("JUMP HOST (OPTIONAL)", &editor.jump))
                .child(div().text_xs().text_color(theme::muted()).child("Host fingerprints are verified by OpenSSH. The first connection asks you to verify and trust the host key."))
                .when(saved, |body| body.child(button("delete-host", "Remove host").text_color(theme::red()).on_click(cx.listener(move |this, _, _, cx| { this.confirmation = Some(Confirmation::DeleteHost(id.clone())); cx.notify(); })))))
            .child(div().p_5().flex().gap_3().border_t_1().border_color(theme::border())
                .child(button("save-host", "Save").on_click(cx.listener(|this, _, window, cx| this.save_host(false, window, cx))))
                .child(primary("save-connect-host", "Save & connect").flex_1().on_click(cx.listener(|this, _, window, cx| this.save_host(true, window, cx)))))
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
    use super::host_subtitle;
    use core_model::Host;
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
    }
}
