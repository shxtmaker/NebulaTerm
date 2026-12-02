use crate::{icons::AppIcon, shell::Workspace, theme, widgets::*};
use core_model::{Host, i18n::tr};
use gpui::{prelude::*, *};
use gpui_component::input::{Input, InputState};
use ssh_transport::SftpClient;
use std::sync::{
    Arc, Once,
    atomic::{AtomicBool, Ordering},
};

pub const MAX_EDITOR_FILE_BYTES: usize = 2 * 1024 * 1024;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PendingEditorAction {
    Close,
    Reload,
}

pub struct RemoteFileEditor {
    pub host: Host,
    pub remote_path: String,
    pub file_name: String,
    pub content: Entity<InputState>,
    pub saved_content: String,
    pub byte_size: usize,
    pub line_ending: &'static str,
    pub loaded_ok: bool,
    pub loading: bool,
    pub saving: bool,
    pub pending_confirm: Option<PendingEditorAction>,
    pub error: Option<String>,
    pub status: String,
    pub request_id: u64,
    pub cancel: Option<Arc<AtomicBool>>,
}

impl RemoteFileEditor {
    pub fn is_dirty(&self, cx: &App) -> bool {
        editor_is_dirty(
            self.loaded_ok,
            self.loading,
            self.content.read(cx).value().as_ref(),
            &self.saved_content,
        )
    }

    pub fn can_save(&self, cx: &App) -> bool {
        editor_can_save(
            self.loaded_ok,
            self.loading,
            self.saving,
            self.content.read(cx).value().as_ref(),
            &self.saved_content,
        )
    }

    pub fn has_unsaved_or_saving(&self, cx: &App) -> bool {
        self.is_dirty(cx) || self.saving
    }

    pub fn line_count(&self, cx: &App) -> usize {
        if !self.loaded_ok {
            return 0;
        }
        let text = self.content.read(cx).value();
        if text.is_empty() {
            1
        } else {
            text.as_ref().lines().count().max(1)
        }
    }
}

pub(crate) fn editor_is_dirty(
    loaded_ok: bool,
    loading: bool,
    current_text: &str,
    saved_content: &str,
) -> bool {
    loaded_ok && !loading && current_text != saved_content
}

pub(crate) fn editor_can_save(
    loaded_ok: bool,
    loading: bool,
    saving: bool,
    current_text: &str,
    saved_content: &str,
) -> bool {
    loaded_ok
        && !loading
        && !saving
        && editor_is_dirty(loaded_ok, loading, current_text, saved_content)
}

pub(crate) fn editor_shows_load_error(loaded_ok: bool, loading: bool) -> bool {
    !loaded_ok && !loading
}

/// 远程文件读取完成后的纯状态迁移：
/// - 成功时置 `loaded_ok = true`、更新已保存快照并返回 `true`（调用方应刷新编辑器文本缓冲）；
/// - 失败时保持既有 `loaded_ok` 与快照不变并返回 `false`（首次失败维持禁用保存，已载入后二次刷新失败不丢稿）。
pub(crate) fn apply_editor_load_result(
    loaded_ok: &mut bool,
    loading: &mut bool,
    saved_content: &mut String,
    byte_size: &mut usize,
    line_ending: &mut &'static str,
    result: Result<&str, ()>,
) -> bool {
    *loading = false;
    if let Ok(text) = result {
        *loaded_ok = true;
        *byte_size = text.len();
        *line_ending = detect_line_ending(text);
        saved_content.clear();
        saved_content.push_str(text);
        true
    } else {
        false
    }
}

pub fn detect_line_ending(text: &str) -> &'static str {
    if text.contains("\r\n") { "CRLF" } else { "LF" }
}

pub fn editor_language_for_path(path: &str) -> &'static str {
    if path.to_ascii_lowercase().ends_with(".json") {
        "json"
    } else {
        "text"
    }
}

pub fn format_byte_size(bytes: usize) -> String {
    if bytes < 1024 {
        format!("{bytes} B")
    } else if bytes < 1024 * 1024 {
        format!("{:.1} KiB", bytes as f64 / 1024.0)
    } else {
        format!("{:.2} MiB", bytes as f64 / (1024.0 * 1024.0))
    }
}

fn remote_file_name(path: &str) -> String {
    path.rsplit('/')
        .find(|segment| !segment.is_empty())
        .unwrap_or(path)
        .to_owned()
}

/// 为纯文本文件注册无高亮规则的 `"text"` 语言，保留行号槽与基本编辑能力而不触发 JSON 报错着色。
fn ensure_plain_text_language_registered() {
    use gpui_component::highlighter::{LanguageConfig, LanguageRegistry};
    static INIT: Once = Once::new();
    INIT.call_once(|| {
        let registry = LanguageRegistry::singleton();
        if let Some(json) = registry.language("json") {
            registry.register(
                "text",
                &LanguageConfig::new("text", json.language, vec![], "", "", ""),
            );
        }
    });
}

impl Workspace {
    /// 打开远端文本文件编辑器，并在后台线程通过 SFTP 读取文件内容。
    pub fn open_remote_file_editor(
        &mut self,
        host: Host,
        remote_path: String,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        if let Some(existing) = &self.files.editor {
            if existing.is_dirty(cx) {
                self.message(tr(self.lang(), "files.unsaved_changes"), true, cx);
                return;
            }
            if let Some(cancel) = &existing.cancel {
                cancel.store(true, Ordering::Release);
            }
        }

        let ui_lang = self.lang();
        ensure_plain_text_language_registered();
        let syntax_lang = editor_language_for_path(&remote_path);
        let file_name = remote_file_name(&remote_path);
        let loading_placeholder = tr(ui_lang, "files.editor_loading").to_owned();
        let content = cx.new(|cx| {
            InputState::new(window, cx)
                .code_editor(syntax_lang)
                .line_number(true)
                .soft_wrap(false)
                .placeholder(loading_placeholder)
        });
        cx.observe(&content, |_, _, cx| cx.notify()).detach();

        self.files.editor_seq = self.files.editor_seq.wrapping_add(1);
        let request_id = self.files.editor_seq;
        let cancel = Arc::new(AtomicBool::new(false));
        self.files.editor = Some(RemoteFileEditor {
            host: host.clone(),
            remote_path: remote_path.clone(),
            file_name,
            content,
            saved_content: String::new(),
            byte_size: 0,
            line_ending: "LF",
            loaded_ok: false,
            loading: true,
            saving: false,
            pending_confirm: None,
            error: None,
            status: format!("{} {remote_path}...", tr(ui_lang, "common.loading")),
            request_id,
            cancel: Some(cancel.clone()),
        });
        cx.notify();

        self.fetch_remote_editor_content(host, remote_path, request_id, cancel, window, cx);
    }

    fn fetch_remote_editor_content(
        &mut self,
        host: Host,
        remote_path: String,
        request_id: u64,
        cancel: Arc<AtomicBool>,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        let ui_lang = self.lang();
        let askpass = match self.host_askpass(&host) {
            Ok(secret) => secret,
            Err(error) => {
                if let Some(editor) = &mut self.files.editor
                    && editor.request_id == request_id
                {
                    editor.loading = false;
                    editor.error = Some(format!("{error:#}"));
                    editor.status = tr(ui_lang, "files.editor_load_cred_failed").into();
                }
                cx.notify();
                return;
            }
        };
        let options = self.transport_options();
        let host_id = host.id.clone();

        cx.spawn_in(window, async move |this, cx| {
            let result = cx
                .background_executor()
                .spawn(async move {
                    let client = SftpClient::new(host, options)
                        .with_optional_askpass(askpass)
                        .cancellable(cancel);
                    client.read_text_file(&remote_path, MAX_EDITOR_FILE_BYTES)
                })
                .await;

            let _ = this.update_in(cx, |this, window, cx| {
                let ui_lang = this.lang();
                let Some(editor) = &mut this.files.editor else {
                    return;
                };
                if editor.request_id != request_id {
                    return;
                }
                editor.cancel = None;
                let remote_path = editor.remote_path.clone();
                match result {
                    Ok(text) => {
                        let _ = apply_editor_load_result(
                            &mut editor.loaded_ok,
                            &mut editor.loading,
                            &mut editor.saved_content,
                            &mut editor.byte_size,
                            &mut editor.line_ending,
                            Ok(&text),
                        );
                        editor.error = None;
                        editor.pending_confirm = None;
                        editor.status =
                            format!("{} {remote_path}", tr(ui_lang, "files.editor_loaded"));
                        let content_entity = editor.content.clone();
                        content_entity.update(cx, |state, cx| {
                            state.set_value(text, window, cx);
                        });
                        this.record(Some(host_id), "sftp.edit_open", &remote_path, "loaded");
                    }
                    Err(error) => {
                        let _ = apply_editor_load_result(
                            &mut editor.loaded_ok,
                            &mut editor.loading,
                            &mut editor.saved_content,
                            &mut editor.byte_size,
                            &mut editor.line_ending,
                            Err(()),
                        );
                        let msg = format!("{error:#}");
                        editor.error = Some(msg.clone());
                        editor.status =
                            format!("{}: {msg}", tr(ui_lang, "files.editor_load_failed"));
                        this.record(Some(host_id), "sftp.edit_open", &remote_path, "failed");
                    }
                }
                cx.notify();
            });
        })
        .detach();
    }

    pub fn reload_remote_file_editor(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let Some(editor) = &self.files.editor else {
            return;
        };
        if editor.loading || editor.saving {
            return;
        }
        if editor.is_dirty(cx) && editor.pending_confirm != Some(PendingEditorAction::Reload) {
            if let Some(editor) = &mut self.files.editor {
                editor.pending_confirm = Some(PendingEditorAction::Reload);
            }
            cx.notify();
            return;
        }
        self.execute_reload_remote_file_editor(window, cx);
    }

    fn execute_reload_remote_file_editor(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let ui_lang = self.lang();
        self.files.editor_seq = self.files.editor_seq.wrapping_add(1);
        let request_id = self.files.editor_seq;
        let cancel = Arc::new(AtomicBool::new(false));
        let (host, remote_path) = {
            let Some(editor) = &mut self.files.editor else {
                return;
            };
            if let Some(prev_cancel) = editor.cancel.take() {
                prev_cancel.store(true, Ordering::Release);
            }
            editor.loading = true;
            editor.pending_confirm = None;
            editor.error = None;
            editor.request_id = request_id;
            editor.cancel = Some(cancel.clone());
            editor.status = format!(
                "{} {}...",
                tr(ui_lang, "files.editor_reloading"),
                editor.remote_path
            );
            (editor.host.clone(), editor.remote_path.clone())
        };
        cx.notify();
        self.fetch_remote_editor_content(host, remote_path, request_id, cancel, window, cx);
    }

    pub fn save_remote_file_editor(&mut self, cx: &mut Context<Self>) {
        if !self
            .files
            .editor
            .as_ref()
            .is_some_and(|editor| editor.can_save(cx))
        {
            return;
        }
        let ui_lang = self.lang();
        let (host, remote_path, text, request_id) = {
            let Some(editor) = &mut self.files.editor else {
                return;
            };
            let text = editor.content.read(cx).value().to_string();
            editor.saving = true;
            editor.pending_confirm = None;
            editor.error = None;
            editor.status = format!(
                "{} {}...",
                tr(ui_lang, "files.editor_saving"),
                editor.remote_path
            );
            (
                editor.host.clone(),
                editor.remote_path.clone(),
                text,
                editor.request_id,
            )
        };
        cx.notify();

        let ws_entity = cx.entity_id();
        let askpass = match self.host_askpass(&host) {
            Ok(secret) => secret,
            Err(error) => {
                let err_msg = format!("{error:#}");
                if let Some(editor) = &mut self.files.editor
                    && editor.request_id == request_id
                {
                    editor.saving = false;
                    editor.error = Some(err_msg.clone());
                    editor.status = tr(ui_lang, "files.editor_load_cred_failed").into();
                }
                cx.defer(move |cx| {
                    if let Some(ctrl) = cx.try_global::<crate::AppShellController>().cloned() {
                        ctrl.on_exit_editor_save_finished(ws_entity, Err(err_msg), cx);
                    }
                });
                cx.notify();
                return;
            }
        };
        let options = self.transport_options();
        let cancel = Arc::new(AtomicBool::new(false));
        if let Some(editor) = &mut self.files.editor {
            editor.cancel = Some(cancel.clone());
        }
        let host_id = host.id.clone();

        cx.spawn(async move |this, cx| {
            let saved_text = text.clone();
            let path_for_task = remote_path.clone();
            let result = cx
                .background_executor()
                .spawn(async move {
                    let client = SftpClient::new(host, options)
                        .with_optional_askpass(askpass)
                        .cancellable(cancel);
                    client.write_text_file(&path_for_task, &text)
                })
                .await;

            let save_outcome = match &result {
                Ok(()) => Ok(()),
                Err(error) => Err(format!("{error:#}")),
            };
            let update_res = this.update(cx, |this, cx| {
                let ui_lang = this.lang();
                let Some(editor) = &mut this.files.editor else {
                    let notify_outcome = save_outcome.clone();
                    cx.defer(move |cx| {
                        if let Some(ctrl) = cx.try_global::<crate::AppShellController>().cloned() {
                            ctrl.on_exit_editor_save_finished(ws_entity, notify_outcome, cx);
                        }
                    });
                    return;
                };
                if editor.request_id != request_id {
                    return;
                }
                editor.saving = false;
                editor.cancel = None;
                let remote_path = editor.remote_path.clone();
                let host = editor.host.clone();
                match result {
                    Ok(()) => {
                        editor.byte_size = saved_text.len();
                        editor.line_ending = detect_line_ending(&saved_text);
                        editor.saved_content = saved_text;
                        editor.error = None;
                        editor.status =
                            format!("{} {remote_path}", tr(ui_lang, "files.editor_saved"));
                        this.record(Some(host_id), "sftp.edit_save", &remote_path, "saved");
                        this.refresh_current_remote_if_matching(&host, &remote_path, cx);
                    }
                    Err(error) => {
                        let msg = format!("{error:#}");
                        editor.error = Some(msg.clone());
                        editor.status =
                            format!("{}: {msg}", tr(ui_lang, "files.editor_save_failed"));
                        this.record(Some(host_id), "sftp.edit_save", &remote_path, "failed");
                    }
                }
                let notify_outcome = save_outcome.clone();
                cx.defer(move |cx| {
                    if let Some(ctrl) = cx.try_global::<crate::AppShellController>().cloned() {
                        ctrl.on_exit_editor_save_finished(ws_entity, notify_outcome, cx);
                    }
                });
                cx.notify();
            });
            if update_res.is_err() {
                let _ = cx.update(|cx| {
                    if let Some(ctrl) = cx.try_global::<crate::AppShellController>().cloned() {
                        ctrl.on_exit_editor_save_finished(ws_entity, save_outcome, cx);
                    }
                });
            }
        })
        .detach();
    }

    pub(crate) fn dirty_remote_editor_info(
        &self,
        window_id: u64,
        was_hidden: bool,
        cx: &App,
    ) -> Option<crate::exit_guard::DirtyEditorRef> {
        let editor = self.files.editor.as_ref()?;
        if !editor.has_unsaved_or_saving(cx) {
            return None;
        }
        Some(crate::exit_guard::DirtyEditorRef {
            window_id,
            was_hidden,
            file_name: editor.file_name.clone(),
            remote_path: editor.remote_path.clone(),
            host_label: editor.host.label.clone(),
        })
    }

    /// 触发或等待当前脏远程编辑器保存；返回 `true` 表示正在异步保存并将在完成后回调，返回 `false` 表示已无需保存。
    pub(crate) fn trigger_exit_editor_save(&mut self, cx: &mut Context<Self>) -> bool {
        let Some(editor) = &self.files.editor else {
            return false;
        };
        if editor.saving {
            return true;
        }
        if !editor.can_save(cx) {
            return false;
        }
        self.save_remote_file_editor(cx);
        true
    }

    pub fn request_close_remote_file_editor(&mut self, cx: &mut Context<Self>) {
        let Some(editor) = &mut self.files.editor else {
            return;
        };
        if editor.is_dirty(cx) {
            editor.pending_confirm = Some(PendingEditorAction::Close);
            cx.notify();
            return;
        }
        self.force_close_remote_file_editor(cx);
    }

    pub fn force_close_remote_file_editor(&mut self, cx: &mut Context<Self>) {
        let ws_entity = cx.entity_id();
        if let Some(editor) = self.files.editor.take() {
            let was_saving = editor.saving;
            if let Some(cancel) = editor.cancel {
                cancel.store(true, Ordering::Release);
            }
            if was_saving {
                cx.defer(move |cx| {
                    if let Some(ctrl) = cx.try_global::<crate::AppShellController>().cloned() {
                        ctrl.on_exit_editor_save_finished(
                            ws_entity,
                            Err("Remote file editor was closed before saving completed".into()),
                            cx,
                        );
                    }
                });
            }
        }
        cx.notify();
    }

    pub fn render_remote_file_editor(
        &self,
        editor: &RemoteFileEditor,
        cx: &mut Context<Self>,
    ) -> Stateful<Div> {
        let lang = self.lang();
        let dirty = editor.is_dirty(cx);
        let can_save = editor.can_save(cx);
        let show_load_error = editor_shows_load_error(editor.loaded_ok, editor.loading);
        let line_count = editor.line_count(cx);
        let title = if dirty {
            format!("{} *", editor.file_name)
        } else {
            editor.file_name.clone()
        };
        let save_label = tr(lang, "files.save_file").to_owned();
        let reload_label = tr(lang, "common.refresh").to_owned();
        let close_label = tr(lang, "common.close").to_owned();
        let unsaved_label = tr(lang, "files.unsaved_changes").to_owned();
        let busy = editor.loading || editor.saving;

        div()
            .id("remote-editor-backdrop")
            .absolute()
            .inset_0()
            .bg(rgba(0x000000a8))
            .flex()
            .items_center()
            .justify_center()
            .p_6()
            .on_mouse_down(MouseButton::Left, |_, _, cx| cx.stop_propagation())
            .child(
                div()
                    .w_full()
                    .max_w(px(1080.))
                    .h_full()
                    .max_h(px(780.))
                    .flex()
                    .flex_col()
                    .bg(theme::panel())
                    .border_1()
                    .border_color(theme::border())
                    .rounded_xl()
                    .overflow_hidden()
                    .child(
                        div()
                            .flex()
                            .items_center()
                            .gap_3()
                            .px_5()
                            .py_3()
                            .bg(theme::sidebar())
                            .border_b_1()
                            .border_color(theme::border())
                            .child(icon_badge(
                                AppIcon::FileCode,
                                tr(lang, "files.editor_badge").to_owned(),
                                theme::accent(),
                            ))
                            .child(
                                div()
                                    .flex()
                                    .flex_col()
                                    .flex_1()
                                    .min_w_0()
                                    .child(
                                        div()
                                            .flex()
                                            .items_center()
                                            .gap_2()
                                            .child(
                                                div()
                                                    .font_weight(FontWeight::SEMIBOLD)
                                                    .truncate()
                                                    .child(title),
                                            )
                                            .when(dirty, |row| {
                                                row.child(icon_badge(
                                                    AppIcon::TriangleAlert,
                                                    unsaved_label,
                                                    theme::amber(),
                                                ))
                                            }),
                                    )
                                    .child(
                                        div()
                                            .text_xs()
                                            .text_color(theme::muted())
                                            .truncate()
                                            .child(format!(
                                                "{} · {}",
                                                editor.host.label, editor.remote_path
                                            )),
                                    ),
                            )
                            .child(
                                icon_button("editor-reload", AppIcon::RefreshCw, reload_label)
                                    .when(busy, |b| b.text_color(theme::muted()).cursor_default())
                                    .when(!busy, |b| {
                                        b.on_click(cx.listener(|this, _, window, cx| {
                                            this.reload_remote_file_editor(window, cx);
                                        }))
                                    }),
                            )
                            .child(
                                primary_icon_button("editor-save", AppIcon::Save, save_label)
                                    .when(!can_save, |b| {
                                        b.bg(theme::elevated())
                                            .border_color(theme::border())
                                            .text_color(theme::muted())
                                            .cursor_default()
                                    })
                                    .when(can_save, |b| {
                                        b.on_click(cx.listener(|this, _, _, cx| {
                                            this.save_remote_file_editor(cx);
                                        }))
                                    }),
                            )
                            .child(
                                icon_button("editor-close", AppIcon::Close, close_label).on_click(
                                    cx.listener(|this, _, _, cx| {
                                        this.request_close_remote_file_editor(cx);
                                    }),
                                ),
                            ),
                    )
                    .when_some(editor.pending_confirm, |body, pending| {
                        let prompt = match pending {
                            PendingEditorAction::Close => tr(lang, "files.editor_discard_close"),
                            PendingEditorAction::Reload => tr(lang, "files.editor_discard_reload"),
                        };
                        let confirm_text = match pending {
                            PendingEditorAction::Close => tr(lang, "files.editor_confirm_close"),
                            PendingEditorAction::Reload => tr(lang, "files.editor_confirm_reload"),
                        };
                        body.child(
                            div()
                                .px_5()
                                .py_3()
                                .bg(theme::amber_soft())
                                .border_b_1()
                                .border_color(theme::amber())
                                .flex()
                                .items_center()
                                .gap_3()
                                .child(
                                    div()
                                        .text_color(theme::amber())
                                        .child(crate::icons::icon(AppIcon::TriangleAlert, 16.)),
                                )
                                .child(
                                    div()
                                        .flex_1()
                                        .text_sm()
                                        .text_color(theme::amber())
                                        .child(prompt.to_owned()),
                                )
                                .child(
                                    compact_icon_button(
                                        "editor-confirm-cancel",
                                        AppIcon::Pencil,
                                        tr(lang, "files.editor_keep_editing").to_owned(),
                                    )
                                    .on_click(cx.listener(
                                        |this, _, _, cx| {
                                            if let Some(editor) = &mut this.files.editor {
                                                editor.pending_confirm = None;
                                            }
                                            cx.notify();
                                        },
                                    )),
                                )
                                .child(
                                    compact_danger_button(
                                        "editor-confirm-discard",
                                        AppIcon::Trash2,
                                        confirm_text.to_owned(),
                                    )
                                    .on_click(cx.listener(
                                        move |this, _, window, cx| match pending {
                                            PendingEditorAction::Close => {
                                                this.force_close_remote_file_editor(cx);
                                            }
                                            PendingEditorAction::Reload => {
                                                this.execute_reload_remote_file_editor(window, cx);
                                            }
                                        },
                                    )),
                                ),
                        )
                    })
                    .when(!show_load_error, |body| {
                        body.when_some(editor.error.as_ref(), |body, err| {
                            body.child(
                                div()
                                    .px_5()
                                    .py_2()
                                    .bg(theme::red_soft())
                                    .border_b_1()
                                    .border_color(theme::red())
                                    .text_xs()
                                    .text_color(theme::red())
                                    .child(err.clone()),
                            )
                        })
                    })
                    .child(if show_load_error {
                        div()
                            .flex_1()
                            .min_h_0()
                            .p_6()
                            .bg(theme::background())
                            .flex()
                            .flex_col()
                            .items_center()
                            .justify_center()
                            .gap_3()
                            .child(
                                div()
                                    .max_w(px(560.))
                                    .w_full()
                                    .p_5()
                                    .rounded_xl()
                                    .bg(theme::panel())
                                    .border_1()
                                    .border_color(theme::red().opacity(0.5))
                                    .flex()
                                    .flex_col()
                                    .items_center()
                                    .gap_3()
                                    .child(
                                        div()
                                            .text_color(theme::red())
                                            .child(crate::icons::icon(AppIcon::TriangleAlert, 28.)),
                                    )
                                    .child(
                                        div()
                                            .text_base()
                                            .font_weight(FontWeight::SEMIBOLD)
                                            .text_color(theme::text())
                                            .child(
                                                tr(lang, "files.editor_load_failed_title")
                                                    .to_owned(),
                                            ),
                                    )
                                    .child(div().text_xs().text_color(theme::muted()).child(
                                        tr(lang, "files.editor_load_failed_hint").to_owned(),
                                    ))
                                    .when_some(editor.error.as_ref(), |card, err| {
                                        card.child(
                                            div()
                                                .w_full()
                                                .px_3()
                                                .py_2()
                                                .rounded_md()
                                                .bg(theme::red_soft())
                                                .border_1()
                                                .border_color(theme::red().opacity(0.4))
                                                .text_xs()
                                                .text_color(theme::red())
                                                .child(err.clone()),
                                        )
                                    })
                                    .child(
                                        primary_icon_button(
                                            "editor-retry-load",
                                            AppIcon::RefreshCw,
                                            tr(lang, "files.editor_retry_load").to_owned(),
                                        )
                                        .on_click(
                                            cx.listener(|this, _, window, cx| {
                                                this.reload_remote_file_editor(window, cx);
                                            }),
                                        ),
                                    ),
                            )
                    } else if !editor.loaded_ok {
                        div()
                            .flex_1()
                            .min_h_0()
                            .p_6()
                            .bg(theme::background())
                            .flex()
                            .items_center()
                            .justify_center()
                            .text_sm()
                            .text_color(theme::muted())
                            .child(tr(lang, "files.editor_loading").to_owned())
                    } else {
                        div()
                            .flex_1()
                            .min_h_0()
                            .p_3()
                            .bg(theme::background())
                            .child(Input::new(&editor.content).h_full())
                    })
                    .child(
                        div()
                            .h(px(28.))
                            .flex()
                            .items_center()
                            .gap_4()
                            .px_5()
                            .bg(theme::sidebar())
                            .border_t_1()
                            .border_color(theme::border())
                            .text_xs()
                            .text_color(theme::muted())
                            .child("UTF-8")
                            .child(editor.line_ending)
                            .child(format_byte_size(editor.byte_size))
                            .child(format!(
                                "{line_count} {}",
                                tr(lang, "files.editor_lines_unit")
                            ))
                            .child(div().flex_1().truncate().child(editor.status.clone())),
                    ),
            )
    }
}

#[cfg(test)]
mod tests {
    use super::{
        apply_editor_load_result, detect_line_ending, editor_can_save, editor_is_dirty,
        editor_language_for_path, editor_shows_load_error, format_byte_size,
    };
    use std::prelude::v1::test;

    #[test]
    fn detects_line_endings_and_language() {
        assert_eq!(detect_line_ending("a\nb\n"), "LF");
        assert_eq!(detect_line_ending("a\r\nb\r\n"), "CRLF");
        assert_eq!(editor_language_for_path("/etc/app/config.json"), "json");
        assert_eq!(editor_language_for_path("/etc/nginx/nginx.conf"), "text");
    }

    #[test]
    fn formats_byte_sizes_human_readably() {
        assert_eq!(format_byte_size(512), "512 B");
        assert_eq!(format_byte_size(2048), "2.0 KiB");
        assert_eq!(format_byte_size(1_572_864), "1.50 MiB");
    }

    #[test]
    fn remote_editor_save_gate_blocks_until_loaded_and_dirty() {
        let mut loaded_ok = false;
        let mut loading = true;
        let mut saved_content = String::new();
        let mut byte_size = 0usize;
        let mut line_ending = "LF";
        let mut current_buffer = String::new();

        // 1. 初始 loading 态：不可保存、不视为 dirty、不显示失败占位
        assert!(!editor_is_dirty(
            loaded_ok,
            loading,
            &current_buffer,
            &saved_content
        ));
        assert!(!editor_can_save(
            loaded_ok,
            loading,
            false,
            &current_buffer,
            &saved_content
        ));
        assert!(!editor_shows_load_error(loaded_ok, loading));

        // 2. 首次读取失败（例如超过 2 MiB 或非 UTF-8）：loaded_ok 仍为 false，禁止保存且不视为 dirty
        let replace = apply_editor_load_result(
            &mut loaded_ok,
            &mut loading,
            &mut saved_content,
            &mut byte_size,
            &mut line_ending,
            Err(()),
        );
        assert!(!replace);
        assert!(!loaded_ok);
        assert!(!loading);
        assert!(!editor_is_dirty(loaded_ok, loading, "", &saved_content));
        assert!(!editor_is_dirty(
            loaded_ok,
            loading,
            "typed-before-load",
            &saved_content
        ));
        assert!(!editor_can_save(
            loaded_ok,
            loading,
            false,
            "",
            &saved_content
        ));
        assert!(!editor_can_save(
            loaded_ok,
            loading,
            false,
            "typed-before-load",
            &saved_content
        ));
        assert!(editor_shows_load_error(loaded_ok, loading));

        // 3. 重试读取成功：loaded_ok 变为 true，未修改前 can_save 仍为 false
        loading = true;
        let replace = apply_editor_load_result(
            &mut loaded_ok,
            &mut loading,
            &mut saved_content,
            &mut byte_size,
            &mut line_ending,
            Ok("server=1\r\n"),
        );
        assert!(replace);
        current_buffer = "server=1\r\n".to_owned();
        assert!(loaded_ok);
        assert!(!loading);
        assert_eq!(line_ending, "CRLF");
        assert_eq!(byte_size, 10);
        assert!(!editor_is_dirty(
            loaded_ok,
            loading,
            &current_buffer,
            &saved_content
        ));
        assert!(!editor_can_save(
            loaded_ok,
            loading,
            false,
            &current_buffer,
            &saved_content
        ));
        assert!(!editor_shows_load_error(loaded_ok, loading));

        // 4. 修改后：is_dirty 与 can_save 均为 true；保存中禁用 can_save
        current_buffer = "server=2\r\n".to_owned();
        assert!(editor_is_dirty(
            loaded_ok,
            loading,
            &current_buffer,
            &saved_content
        ));
        assert!(editor_can_save(
            loaded_ok,
            loading,
            false,
            &current_buffer,
            &saved_content
        ));
        assert!(!editor_can_save(
            loaded_ok,
            loading,
            true,
            &current_buffer,
            &saved_content
        ));

        // 5. 保存成功后快照一致：回归 can_save == false
        saved_content = current_buffer.clone();
        assert!(!editor_is_dirty(
            loaded_ok,
            loading,
            &current_buffer,
            &saved_content
        ));
        assert!(!editor_can_save(
            loaded_ok,
            loading,
            false,
            &current_buffer,
            &saved_content
        ));

        // 6. 已载入后有本地改动，手动刷新失败：保持 loaded_ok=true、原快照与未保存改动不丢失
        current_buffer = "local-draft\r\n".to_owned();
        loading = true;
        let replace = apply_editor_load_result(
            &mut loaded_ok,
            &mut loading,
            &mut saved_content,
            &mut byte_size,
            &mut line_ending,
            Err(()),
        );
        assert!(!replace);
        assert!(loaded_ok);
        assert!(!loading);
        assert_eq!(saved_content, "server=2\r\n");
        assert!(!editor_shows_load_error(loaded_ok, loading));
        assert!(editor_is_dirty(
            loaded_ok,
            loading,
            &current_buffer,
            &saved_content
        ));
        assert!(editor_can_save(
            loaded_ok,
            loading,
            false,
            &current_buffer,
            &saved_content
        ));
    }
}
