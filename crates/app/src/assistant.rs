use crate::{
    icons::{AppIcon, icon},
    shell::Workspace,
    theme,
    widgets::*,
};
use core_model::i18n::{Lang, tr};
use gpui::{prelude::*, *};
use gpui_component::input::InputState;
use qoder_ai::{
    AiClient, AiEvent, AiJob, AiRequest, CliAdapterKind, CliIsolationLevel, DetectedCli,
};
use std::path::PathBuf;
use std::sync::{
    Arc,
    atomic::{AtomicBool, Ordering},
    mpsc::{self, Receiver},
};

pub struct AssistantState {
    pub question: Entity<InputState>,
    pub context: Entity<InputState>,
    pub command: Entity<InputState>,
    pub response: String,
    pub status: String,
    pub reviewing: bool,
    pub job: Option<AiJob>,
    pub detected_clis: Vec<DetectedCli>,
    pub scanning_clis: bool,
    scan_rx: Option<Receiver<Vec<DetectedCli>>>,
    launch: Option<Receiver<anyhow::Result<(String, AiJob)>>>,
    probe: Option<Receiver<anyhow::Result<String>>>,
    approved_request: Option<(String, String)>,
    launch_cancel: Option<Arc<AtomicBool>>,
}

impl AssistantState {
    pub fn new(lang: Lang, window: &mut Window, cx: &mut App) -> Self {
        Self {
            question: cx.new(|cx| {
                InputState::new(window, cx)
                    .multi_line(true)
                    .rows(3)
                    .placeholder(tr(lang, "ai.question_placeholder"))
            }),
            context: cx.new(|cx| {
                InputState::new(window, cx)
                    .multi_line(true)
                    .rows(5)
                    .placeholder(tr(lang, "ai.context_placeholder"))
            }),
            command: input("", tr(lang, "ai.reviewed_cmd_placeholder"), window, cx),
            response: String::new(),
            status: tr(lang, "ai.initial_status").into(),
            reviewing: false,
            job: None,
            detected_clis: Vec::new(),
            scanning_clis: false,
            scan_rx: None,
            launch: None,
            probe: None,
            approved_request: None,
            launch_cancel: None,
        }
    }

    pub fn set_language(&mut self, lang: Lang, window: &mut Window, cx: &mut App) {
        let q_ph = tr(lang, "ai.question_placeholder").to_owned();
        let ctx_ph = tr(lang, "ai.context_placeholder").to_owned();
        let cmd_ph = tr(lang, "ai.reviewed_cmd_placeholder").to_owned();
        self.question
            .update(cx, |s, cx| s.set_placeholder(q_ph, window, cx));
        self.context
            .update(cx, |s, cx| s.set_placeholder(ctx_ph, window, cx));
        self.command
            .update(cx, |s, cx| s.set_placeholder(cmd_ph, window, cx));
        if self.status == tr(Lang::En, "ai.initial_status")
            || self.status == tr(Lang::Zh, "ai.initial_status")
        {
            self.status = tr(lang, "ai.initial_status").into();
        }
    }

    fn busy(&self) -> bool {
        self.job.is_some() || self.launch.is_some()
    }
}

#[derive(Debug, PartialEq, Eq)]
enum LaunchResolution<J> {
    Started(J),
    CancelledDuringStartup,
    CancellationFailed(String),
    Failed(String),
}

/// 统一判定启动阶段返回结果与取消标记，确保启动期取消不会误报为常规启动失败。
fn resolve_launch_outcome<J>(
    result: anyhow::Result<J>,
    cancelled: bool,
    cancel_job: impl FnOnce(&mut J) -> anyhow::Result<()>,
) -> LaunchResolution<J> {
    match result {
        Ok(mut job) => {
            if cancelled {
                match cancel_job(&mut job) {
                    Ok(()) => LaunchResolution::CancelledDuringStartup,
                    Err(error) => LaunchResolution::CancellationFailed(format!("{error:#}")),
                }
            } else {
                LaunchResolution::Started(job)
            }
        }
        Err(error) => {
            let message = format!("{error:#}");
            if cancelled || message.to_ascii_lowercase().contains("cancelled") {
                LaunchResolution::CancelledDuringStartup
            } else {
                LaunchResolution::Failed(message)
            }
        }
    }
}

/// 推断当前选中 AI CLI 的基准安全隔离等级（供侧边栏徽章与风险提示展示）。
pub fn active_cli_isolation_level(
    cli_id: &str,
    custom_exec: &std::path::Path,
    detected: &[DetectedCli],
) -> Option<CliIsolationLevel> {
    let trimmed = cli_id.trim();
    if trimmed.is_empty() || trimmed.eq_ignore_ascii_case("auto") {
        if let Some(first) = detected.first() {
            return Some(first.isolation_level());
        }
        if !custom_exec.as_os_str().is_empty() {
            return Some(
                CliAdapterKind::infer_from_executable(custom_exec).baseline_isolation_level(),
            );
        }
        return None;
    }
    if trimmed.eq_ignore_ascii_case("custom") {
        return Some(CliIsolationLevel::Unisolated);
    }
    if let Some(found) = detected
        .iter()
        .find(|cli| cli.id.eq_ignore_ascii_case(trimmed))
    {
        return Some(found.isolation_level());
    }
    CliAdapterKind::from_id(trimmed).map(CliAdapterKind::baseline_isolation_level)
}

/// 返回当前选中 AI CLI 的展示名称。
pub fn active_cli_display_name(
    cli_id: &str,
    custom_exec: &std::path::Path,
    detected: &[DetectedCli],
    lang: Lang,
) -> String {
    let trimmed = cli_id.trim();
    if trimmed.is_empty() || trimmed.eq_ignore_ascii_case("auto") {
        if let Some(first) = detected.first() {
            return format!("{} ({})", tr(lang, "ai.cli_auto"), first.display_name);
        }
        return tr(lang, "ai.cli_auto").to_owned();
    }
    if trimmed.eq_ignore_ascii_case("custom") {
        let name = custom_exec
            .file_name()
            .and_then(|s| s.to_str())
            .filter(|s| !s.is_empty())
            .unwrap_or("custom");
        return format!("{} ({name})", tr(lang, "ai.cli_custom"));
    }
    detected
        .iter()
        .find(|cli| cli.id.eq_ignore_ascii_case(trimmed))
        .map(|cli| cli.display_name.clone())
        .unwrap_or_else(|| trimmed.to_owned())
}

impl Workspace {
    /// 在后台线程扫描本机已安装的受支持 AI CLI（不阻塞 UI）。
    pub fn scan_ai_clis(&mut self, cx: &mut Context<Self>) {
        if self.assistant.scanning_clis {
            return;
        }
        let data_dir = self.data_dir.clone();
        let (tx, rx) = mpsc::channel();
        self.assistant.scan_rx = Some(rx);
        self.assistant.scanning_clis = true;
        std::thread::spawn(move || {
            let clis = qoder_ai::discover_installed_clis_with_data_dir(Some(&data_dir));
            let _ = tx.send(clis);
        });
        cx.notify();
    }

    /// 切换并持久化当前选择的 AI CLI 提供方（`auto`、已检测 CLI id 或 `custom`）。
    pub fn select_ai_cli(
        &mut self,
        cli_id: String,
        custom_executable: Option<PathBuf>,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        let previous = self.data.preferences.clone();
        self.data.preferences.ai_cli_id = cli_id.clone();
        if let Some(path) = custom_executable {
            self.data.preferences.ai_cli_executable = path.clone();
            self.data.preferences.qoder_executable = path;
        } else if cli_id.trim().is_empty() || cli_id.eq_ignore_ascii_case("auto") {
            self.data.preferences.ai_cli_executable = PathBuf::new();
            self.data.preferences.qoder_executable = PathBuf::new();
        } else if let Some(found) = self
            .assistant
            .detected_clis
            .iter()
            .find(|cli| cli.id.eq_ignore_ascii_case(&cli_id))
        {
            self.data.preferences.ai_cli_executable = found.executable.clone();
            self.data.preferences.qoder_executable = found.executable.clone();
        }
        if self.persist(cx) {
            let lang = self.lang();
            self.sync_settings_inputs(window, cx);
            let label = active_cli_display_name(
                &self.data.preferences.ai_cli_id,
                self.data.preferences.effective_ai_cli_executable(),
                &self.assistant.detected_clis,
                lang,
            );
            self.assistant.status = format!("{}: {label}", tr(lang, "ai.selected_cli_prefix"));
            self.record(
                None,
                "ai.cli_select",
                &self.data.preferences.ai_cli_id.clone(),
                "saved",
            );
            cx.notify();
        } else {
            self.data.preferences = previous;
        }
    }

    /// 选择自定义 AI CLI 可执行文件并立即生效。
    pub fn choose_custom_ai_cli(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let lang = self.lang();
        let prompt = tr(lang, "ai.cli_executable").to_owned();
        let selected = pick_path(cx, &prompt, false);
        cx.spawn_in(window, async move |this, cx| match selected.await {
            Ok(Some(path)) => {
                let abs = std::path::absolute(&path).unwrap_or(path);
                let _ = this.update_in(cx, |this, window, cx| {
                    this.select_ai_cli("custom".into(), Some(abs), window, cx);
                });
            }
            Ok(None) => {}
            Err(error) => {
                let _ = this.update(cx, |this, cx| {
                    let lang = this.lang();
                    this.message(
                        format!("{}: {error:#}", tr(lang, "ai.choose_failed")),
                        true,
                        cx,
                    );
                });
            }
        })
        .detach();
    }

    pub fn poll_assistant(&mut self, cx: &mut Context<Self>) {
        let lang = self.lang();
        if let Some(clis) = self
            .assistant
            .scan_rx
            .as_ref()
            .and_then(|rx| rx.try_recv().ok())
        {
            self.assistant.scan_rx = None;
            self.assistant.scanning_clis = false;
            self.assistant.detected_clis = clis;
            cx.notify();
        }
        if let Some(result) = self
            .assistant
            .probe
            .as_ref()
            .and_then(|rx| rx.try_recv().ok())
        {
            self.assistant.probe = None;
            self.assistant.status = match result {
                Ok(version) => format!("{}: {version}", tr(lang, "ai.cli_available")),
                Err(error) => format!("{}: {error:#}", tr(lang, "ai.cli_unavailable")),
            };
            cx.notify();
        }
        if let Some(result) = self
            .assistant
            .launch
            .as_ref()
            .and_then(|rx| rx.try_recv().ok())
        {
            self.assistant.launch = None;
            let cancelled = self
                .assistant
                .launch_cancel
                .take()
                .is_some_and(|flag| flag.load(Ordering::Acquire));
            match resolve_launch_outcome(result, cancelled, |(_, job)| job.cancel()) {
                LaunchResolution::Started((cli_name, job)) => {
                    self.assistant.job = Some(job);
                    self.assistant.status =
                        format!("{cli_name} {}", tr(lang, "ai.analyzing_suffix"));
                }
                LaunchResolution::CancelledDuringStartup => {
                    self.assistant.status = tr(lang, "ai.cancelled_startup").into();
                    self.record(None, "ai.start", "approved request", "cancelled");
                }
                LaunchResolution::CancellationFailed(error) => {
                    self.assistant.status = format!("{}: {error}", tr(lang, "ai.cancel_failed"));
                    self.record(None, "ai.start", "approved request", "cancelled");
                }
                LaunchResolution::Failed(error) => {
                    self.assistant.status = format!("{}: {error}", tr(lang, "ai.start_failed"));
                    self.record(None, "ai.start", "approved request", "failed");
                }
            }
            cx.notify();
        }
        let events: Vec<AiEvent> = if let Some(job) = &mut self.assistant.job {
            std::iter::from_fn(|| job.try_recv()).take(128).collect()
        } else {
            Vec::new()
        };
        for event in events {
            match event {
                AiEvent::Text(text) => self.assistant.response.push_str(&text),
                AiEvent::Status(status) => self.assistant.status = status,
                AiEvent::Error(error) => {
                    self.assistant
                        .response
                        .push_str(&format!("\n\n{}: {error}\n", tr(lang, "common.error")));
                    self.assistant.status = format!("{}: {error}", tr(lang, "ai.error_prefix"));
                }
                AiEvent::Finished { success } => {
                    self.assistant.status = if success {
                        tr(lang, "ai.done_ok").into()
                    } else {
                        tr(lang, "ai.done_fail").into()
                    };
                    self.assistant.job = None;
                    self.record(
                        None,
                        "ai.finish",
                        "analysis only",
                        if success {
                            "completed"
                        } else {
                            "failed or cancelled"
                        },
                    );
                }
            }
            cx.notify();
        }
    }

    fn resolve_active_client(
        cli_id: &str,
        custom_exec: Option<&std::path::Path>,
        data_dir: &std::path::Path,
        allow_unisolated: bool,
    ) -> anyhow::Result<(String, AiClient)> {
        let detected = qoder_ai::resolve_cli_selection(cli_id, custom_exec, Some(data_dir))?;
        let label = match &detected.version {
            Some(ver) => format!("{} ({ver})", detected.display_name),
            None => detected.display_name.clone(),
        };
        let mut client = AiClient::from_detected(&detected, data_dir.join("ai"))
            .with_allow_unisolated(allow_unisolated);
        // 自定义 CLI 路径固定归类为 PlainText/Unisolated，绝不凭文件名跳过风险门禁。
        if cli_id.trim().eq_ignore_ascii_case("custom") {
            client = AiClient::with_adapter(
                detected.executable,
                data_dir.join("ai"),
                CliAdapterKind::PlainText,
            )
            .with_allow_unisolated(allow_unisolated);
        }
        Ok((label, client))
    }

    fn probe_cli(&mut self, cx: &mut Context<Self>) {
        if self.assistant.probe.is_some() {
            return;
        }
        let lang = self.lang();
        let cli_id = self.data.preferences.ai_cli_id.clone();
        let custom_exec = {
            let eff = self.data.preferences.effective_ai_cli_executable();
            (!eff.as_os_str().is_empty()).then(|| eff.to_path_buf())
        };
        let allow_unisolated = self.data.preferences.allow_unisolated_ai_cli;
        let data_dir = self.data_dir.clone();
        let (tx, rx) = mpsc::channel();
        self.assistant.probe = Some(rx);
        self.assistant.status = tr(lang, "ai.checking_cli").into();
        std::thread::spawn(move || {
            let outcome = Self::resolve_active_client(
                &cli_id,
                custom_exec.as_deref(),
                &data_dir,
                allow_unisolated,
            )
            .and_then(|(label, client)| {
                let (ver, level) = client.probe_isolation()?;
                let level_tag = match level {
                    CliIsolationLevel::VerifiedReadOnly => tr(lang, "ai.isolation_verified"),
                    CliIsolationLevel::Unisolated => tr(lang, "ai.isolation_unisolated"),
                };
                if level == CliIsolationLevel::Unisolated && !allow_unisolated {
                    anyhow::bail!(
                        "{label} · {ver} [{level_tag}] — {}",
                        tr(lang, "ai.unisolated_blocked_hint")
                    );
                }
                Ok(format!("{label} · {ver} [{level_tag}]"))
            });
            let _ = tx.send(outcome);
        });
        cx.notify();
    }

    fn preview_ai(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        if self.assistant.busy() {
            return;
        }
        let lang = self.lang();
        let question = self.assistant.question.read(cx).value().to_string();
        if question.trim().is_empty() {
            self.message(tr(lang, "ai.describe_task_err"), true, cx);
            return;
        }
        let context = qoder_ai::redact_context(&self.assistant.context.read(cx).value());
        self.assistant
            .context
            .update(cx, |state, cx| state.set_value(context.clone(), window, cx));
        self.assistant.approved_request = Some((question, context));
        self.assistant.reviewing = true;
        cx.notify();
    }

    fn ask_ai(&mut self, cx: &mut Context<Self>) {
        if self.assistant.busy() {
            return;
        }
        let lang = self.lang();
        let Some((question, context)) = self.assistant.approved_request.take() else {
            return;
        };
        if question != self.assistant.question.read(cx).value().as_str()
            || context != self.assistant.context.read(cx).value().as_str()
        {
            self.assistant.reviewing = false;
            self.message(tr(lang, "ai.request_changed_err"), true, cx);
            return;
        }
        let cli_id = self.data.preferences.ai_cli_id.clone();
        let custom_exec = {
            let eff = self.data.preferences.effective_ai_cli_executable();
            (!eff.as_os_str().is_empty()).then(|| eff.to_path_buf())
        };
        let allow_unisolated = self.data.preferences.allow_unisolated_ai_cli;
        let data_dir = self.data_dir.clone();
        let (tx, rx) = mpsc::channel();
        let cancel = Arc::new(AtomicBool::new(false));
        self.assistant.launch = Some(rx);
        self.assistant.launch_cancel = Some(cancel.clone());
        self.assistant.reviewing = false;
        self.assistant.response.clear();
        self.assistant.status = tr(lang, "ai.starting_session").into();
        self.record(
            None,
            "ai.request",
            &format!("user approved context transmission ({cli_id})"),
            "starting",
        );
        std::thread::spawn(move || {
            let outcome = Self::resolve_active_client(
                &cli_id,
                custom_exec.as_deref(),
                &data_dir,
                allow_unisolated,
            )
            .and_then(|(label, client)| {
                client
                    .start_cancellable(AiRequest { question, context }, cancel)
                    .map(|job| (label, job))
            });
            let _ = tx.send(outcome);
        });
        cx.notify();
    }

    pub fn render_assistant(&mut self, _: &mut Window, cx: &mut Context<Self>) -> Div {
        let lang = self.lang();
        let busy = self.assistant.busy();
        let active_id = self.data.preferences.ai_cli_id.clone();
        let active_cli_label = active_cli_display_name(
            &active_id,
            self.data.preferences.effective_ai_cli_executable(),
            &self.assistant.detected_clis,
            lang,
        );
        let is_auto = active_id.trim().is_empty() || active_id.eq_ignore_ascii_case("auto");
        let is_custom = active_id.eq_ignore_ascii_case("custom");
        let active_isolation = active_cli_isolation_level(
            &active_id,
            self.data.preferences.effective_ai_cli_executable(),
            &self.assistant.detected_clis,
        );
        let allow_unisolated = self.data.preferences.allow_unisolated_ai_cli;

        div()
            .w(px(395.))
            .flex_shrink_0()
            .h_full()
            .flex()
            .flex_col()
            .bg(theme::panel())
            .border_l_1()
            .border_color(theme::border())
            .child(
                div()
                    .flex()
                    .items_center()
                    .justify_between()
                    .px_4()
                    .py_3p5()
                    .border_b_1()
                    .border_color(theme::border())
                    .child(
                        div()
                            .flex()
                            .items_center()
                            .gap_2p5()
                            .min_w_0()
                            .child(
                                div()
                                    .size(px(32.))
                                    .flex_shrink_0()
                                    .flex()
                                    .items_center()
                                    .justify_center()
                                    .rounded_lg()
                                    .bg(theme::accent_soft())
                                    .text_color(theme::accent())
                                    .child(icon(AppIcon::Sparkles, 16.)),
                            )
                            .child(
                                div()
                                    .flex()
                                    .flex_col()
                                    .min_w_0()
                                    .child(
                                        div()
                                            .text_base()
                                            .font_weight(FontWeight::SEMIBOLD)
                                            .text_color(theme::text())
                                            .child(tr(lang, "ai.title").to_owned()),
                                    )
                                    .child(
                                        div()
                                            .text_xs()
                                            .text_color(theme::muted())
                                            .truncate()
                                            .child(active_cli_label.clone()),
                                    ),
                            ),
                    )
                    .child(
                        square_icon_button("close-ai", AppIcon::Close, 28.).on_click(cx.listener(
                            |this, _, _, cx| {
                                this.ai_visible = false;
                                cx.notify();
                            },
                        )),
                    ),
            )
            .child(
                div()
                    .id("assistant-scroll")
                    .flex_1()
                    .min_h_0()
                    .overflow_y_scroll()
                    .flex()
                    .flex_col()
                    .gap_3p5()
                    .p_4()
                    .child(
                        div()
                            .flex()
                            .flex_wrap()
                            .items_center()
                            .gap_2()
                            .child(match active_isolation {
                                Some(CliIsolationLevel::Unisolated) => icon_badge(
                                    AppIcon::TriangleAlert,
                                    tr(lang, "ai.isolation_unisolated").to_owned(),
                                    theme::amber(),
                                ),
                                _ => icon_badge(
                                    AppIcon::ShieldCheck,
                                    tr(lang, "ai.isolation_verified").to_owned(),
                                    theme::green(),
                                ),
                            })
                            .child(div().flex_1())
                            .child(
                                compact_icon_button(
                                    "probe-cli",
                                    AppIcon::Plug,
                                    tr(lang, "ai.check_cli").to_owned(),
                                )
                                .on_click(cx.listener(|this, _, _, cx| this.probe_cli(cx))),
                            )
                            .child(
                                compact_icon_button(
                                    "rescan-ai-clis",
                                    AppIcon::RefreshCw,
                                    if self.assistant.scanning_clis {
                                        tr(lang, "common.scanning").to_owned()
                                    } else {
                                        tr(lang, "common.refresh").to_owned()
                                    },
                                )
                                .on_click(cx.listener(|this, _, _, cx| this.scan_ai_clis(cx))),
                            ),
                    )
                    .child(
                        div()
                            .flex()
                            .flex_col()
                            .gap_2()
                            .p_3()
                            .rounded_lg()
                            .bg(theme::background())
                            .border_1()
                            .border_color(theme::border())
                            .child(
                                div()
                                    .text_xs()
                                    .font_weight(FontWeight::MEDIUM)
                                    .text_color(theme::muted())
                                    .child(tr(lang, "ai.cli_selector").to_owned()),
                            )
                            .child(
                                div()
                                    .flex()
                                    .flex_wrap()
                                    .gap_1p5()
                                    .child(
                                        select_chip_with_icon(
                                            "ai-cli-auto",
                                            Some(AppIcon::Sparkles),
                                            tr(lang, "ai.cli_auto").to_owned(),
                                            is_auto,
                                        )
                                        .on_click(
                                            cx.listener(|this, _, window, cx| {
                                                this.select_ai_cli("auto".into(), None, window, cx);
                                            }),
                                        ),
                                    )
                                    .children(self.assistant.detected_clis.iter().enumerate().map(
                                        |(idx, cli)| {
                                            let id = cli.id.clone();
                                            let selected = active_id.eq_ignore_ascii_case(&id);
                                            let label = match &cli.version {
                                                Some(v) => format!("{} ({v})", cli.display_name),
                                                None => cli.display_name.clone(),
                                            };
                                            select_chip_with_icon(
                                                ("ai-cli-detected", idx),
                                                Some(AppIcon::Bot),
                                                label,
                                                selected,
                                            )
                                            .on_click(
                                                cx.listener(move |this, _, window, cx| {
                                                    this.select_ai_cli(
                                                        id.clone(),
                                                        None,
                                                        window,
                                                        cx,
                                                    );
                                                }),
                                            )
                                        },
                                    ))
                                    .child(
                                        select_chip_with_icon(
                                            "ai-cli-custom",
                                            Some(AppIcon::FolderOpen),
                                            tr(lang, "ai.cli_custom").to_owned(),
                                            is_custom,
                                        )
                                        .on_click(
                                            cx.listener(|this, _, window, cx| {
                                                this.choose_custom_ai_cli(window, cx);
                                            }),
                                        ),
                                    ),
                            )
                            .when(
                                self.assistant.detected_clis.is_empty()
                                    && !self.assistant.scanning_clis,
                                |box_div| {
                                    box_div.child(
                                        div()
                                            .flex()
                                            .items_center()
                                            .gap_1p5()
                                            .text_xs()
                                            .text_color(theme::amber())
                                            .child(icon(AppIcon::TriangleAlert, 13.))
                                            .child(tr(lang, "ai.no_cli_found").to_owned()),
                                    )
                                },
                            )
                            .when(
                                active_isolation == Some(CliIsolationLevel::Unisolated)
                                    && !allow_unisolated,
                                |box_div| {
                                    box_div.child(
                                        div()
                                            .flex()
                                            .items_start()
                                            .gap_1p5()
                                            .text_xs()
                                            .text_color(theme::amber())
                                            .child(icon(AppIcon::TriangleAlert, 13.))
                                            .child(
                                                tr(lang, "ai.unisolated_blocked_hint").to_owned(),
                                            ),
                                    )
                                },
                            ),
                    )
                    .child(
                        div()
                            .px_3()
                            .py_2()
                            .rounded_md()
                            .bg(theme::background())
                            .border_1()
                            .border_color(theme::subtle_border())
                            .text_xs()
                            .text_color(theme::muted())
                            .child(self.assistant.status.clone()),
                    )
                    .child(text_area(
                        tr(lang, "ai.question_label").to_owned(),
                        &self.assistant.question,
                        90.,
                    ))
                    .child(
                        div()
                            .flex()
                            .flex_wrap()
                            .gap_2()
                            .child(
                                compact_icon_button(
                                    "ai-health",
                                    AppIcon::Activity,
                                    tr(lang, "ai.quick_health").to_owned(),
                                )
                                .on_click(cx.listener(
                                    |this, _, window, cx| {
                                        let text = tr(this.lang(), "ai.health_prompt").to_owned();
                                        this.assistant.question.update(cx, |input, cx| {
                                            input.set_value(text, window, cx)
                                        });
                                    },
                                )),
                            )
                            .child(
                                compact_icon_button(
                                    "ai-error",
                                    AppIcon::TriangleAlert,
                                    tr(lang, "ai.quick_diagnose").to_owned(),
                                )
                                .on_click(cx.listener(
                                    |this, _, window, cx| {
                                        let text = tr(this.lang(), "ai.diagnose_prompt").to_owned();
                                        this.assistant.question.update(cx, |input, cx| {
                                            input.set_value(text, window, cx)
                                        });
                                    },
                                )),
                            ),
                    )
                    .child(text_area(
                        tr(lang, "ai.context_label").to_owned(),
                        &self.assistant.context,
                        136.,
                    ))
                    .child(
                        icon_button(
                            "attach-terminal",
                            AppIcon::Terminal,
                            tr(lang, "ai.attach_terminal").to_owned(),
                        )
                        .on_click(cx.listener(|this, _, window, cx| {
                            let lang = this.lang();
                            if let Some(tab) = this
                                .active_session
                                .and_then(|index| this.sessions.get(index))
                            {
                                let text = qoder_ai::redact_context(
                                    &tab.terminal.read(cx).text_snapshot(),
                                );
                                this.assistant
                                    .context
                                    .update(cx, |state, cx| state.set_value(text, window, cx));
                                this.assistant.reviewing = false;
                            } else {
                                this.message(tr(lang, "ai.no_active_terminal"), true, cx);
                            }
                        })),
                    )
                    .child(div().text_xs().text_color(theme::muted()).child(format!(
                        "{} · {} {active_cli_label}",
                        tr(lang, "ai.redact_notice"),
                        tr(lang, "ai.only_sent_prefix")
                    )))
                    .when(!busy && !self.assistant.reviewing, |body| {
                        body.child(
                            primary_icon_button(
                                "review-ai",
                                AppIcon::ArrowRight,
                                tr(lang, "ai.review_request").to_owned(),
                            )
                            .on_click(
                                cx.listener(|this, _, window, cx| this.preview_ai(window, cx)),
                            ),
                        )
                    })
                    .when(!busy && self.assistant.reviewing, |body| {
                        body.child(
                            div()
                                .p_3()
                                .rounded_lg()
                                .bg(theme::amber_soft())
                                .border_1()
                                .border_color(theme::amber())
                                .flex()
                                .flex_col()
                                .gap_3()
                                .child(div().text_xs().child(format!(
                                    "{} {active_cli_label} · {}",
                                    tr(lang, "ai.confirm_send_prefix"),
                                    tr(lang, "ai.confirm_send_suffix")
                                )))
                                .child(
                                    primary_icon_button(
                                        "approve-ai",
                                        AppIcon::Send,
                                        format!(
                                            "{} {active_cli_label}",
                                            tr(lang, "ai.approve_ask")
                                        ),
                                    )
                                    .on_click(cx.listener(|this, _, _, cx| this.ask_ai(cx))),
                                ),
                        )
                    })
                    .when(busy, |body| {
                        body.child(
                            danger_icon_button(
                                "cancel-ai",
                                AppIcon::Square,
                                tr(lang, "ai.stop").to_owned(),
                            )
                            .on_click(cx.listener(|this, _, _, cx| {
                                let lang = this.lang();
                                if let Some(mut job) = this.assistant.job.take() {
                                    match job.cancel() {
                                        Ok(()) => {
                                            this.assistant.status =
                                                tr(lang, "ai.cancelled_ok").into()
                                        }
                                        Err(error) => {
                                            this.assistant.status =
                                                format!("{}: {error}", tr(lang, "ai.cancel_failed"))
                                        }
                                    }
                                }
                                if this.assistant.launch.is_some() {
                                    if let Some(cancel) = &this.assistant.launch_cancel {
                                        cancel.store(true, Ordering::Release);
                                    }
                                    this.assistant.status =
                                        tr(lang, "ai.cancelling_startup").into();
                                }
                                cx.notify();
                            })),
                        )
                    })
                    .when(!self.assistant.response.is_empty(), |body| {
                        body.child(
                            div()
                                .flex()
                                .flex_col()
                                .gap_2p5()
                                .border_t_1()
                                .border_color(theme::border())
                                .pt_3p5()
                                .child(
                                    div()
                                        .flex()
                                        .items_center()
                                        .gap_2()
                                        .child(icon_badge(
                                            AppIcon::Sparkles,
                                            tr(lang, "ai.response_badge").to_owned(),
                                            theme::accent(),
                                        ))
                                        .child(div().flex_1())
                                        .child(
                                            compact_icon_button(
                                                "clear-ai",
                                                AppIcon::Trash2,
                                                tr(lang, "ai.clear").to_owned(),
                                            )
                                            .on_click(
                                                cx.listener(|this, _, _, cx| {
                                                    this.assistant.response.clear();
                                                    cx.notify();
                                                }),
                                            ),
                                        )
                                        .child(
                                            compact_icon_button(
                                                "copy-ai",
                                                AppIcon::Copy,
                                                tr(lang, "common.copy").to_owned(),
                                            )
                                            .on_click(
                                                cx.listener(|this, _, _, cx| {
                                                    cx.write_to_clipboard(
                                                        ClipboardItem::new_string(
                                                            this.assistant.response.clone(),
                                                        ),
                                                    )
                                                }),
                                            ),
                                        ),
                                )
                                .child(
                                    div()
                                        .p_3()
                                        .rounded_md()
                                        .bg(theme::background())
                                        .border_1()
                                        .border_color(theme::subtle_border())
                                        .text_sm()
                                        .child(self.assistant.response.clone()),
                                ),
                        )
                    })
                    .child(
                        div()
                            .border_t_1()
                            .border_color(theme::border())
                            .pt_3p5()
                            .flex()
                            .flex_col()
                            .gap_2p5()
                            .child(field(
                                tr(lang, "ai.reviewed_cmd_label").to_owned(),
                                &self.assistant.command,
                            ))
                            .child(
                                div()
                                    .text_xs()
                                    .text_color(theme::muted())
                                    .child(tr(lang, "ai.reviewed_cmd_hint").to_owned()),
                            )
                            .child(
                                icon_button(
                                    "ai-review-command",
                                    AppIcon::Send,
                                    tr(lang, "ai.review_target_cmd").to_owned(),
                                )
                                .on_click(cx.listener(
                                    |this, _, _, cx| {
                                        this.request_command(
                                            this.assistant.command.read(cx).value().to_string(),
                                            None,
                                            cx,
                                        )
                                    },
                                )),
                            ),
                    ),
            )
    }
}

#[cfg(test)]
mod tests {
    use super::{LaunchResolution, active_cli_display_name, resolve_launch_outcome};
    use core_model::i18n::Lang;
    use std::path::Path;
    use std::prelude::v1::test;

    #[test]
    fn startup_cancellation_maps_both_error_and_late_job_to_cancelled() {
        let from_err = resolve_launch_outcome::<u32>(
            Err(anyhow::anyhow!("AI request cancelled")),
            true,
            |_| Ok(()),
        );
        assert_eq!(from_err, LaunchResolution::CancelledDuringStartup);

        let from_err_text_only = resolve_launch_outcome::<u32>(
            Err(anyhow::anyhow!("AI request cancelled")),
            false,
            |_| Ok(()),
        );
        assert_eq!(from_err_text_only, LaunchResolution::CancelledDuringStartup);

        let mut cancel_invoked = false;
        let from_late_ok = resolve_launch_outcome(Ok(42), true, |_| {
            cancel_invoked = true;
            Ok(())
        });
        assert!(cancel_invoked);
        assert_eq!(from_late_ok, LaunchResolution::CancelledDuringStartup);

        let started = resolve_launch_outcome(Ok(42), false, |_| Ok(()));
        assert_eq!(started, LaunchResolution::Started(42));

        let failed =
            resolve_launch_outcome::<u32>(Err(anyhow::anyhow!("probe timed out")), false, |_| {
                Ok(())
            });
        assert_eq!(failed, LaunchResolution::Failed("probe timed out".into()));
    }

    #[test]
    fn active_cli_display_name_formats_auto_and_custom() {
        let auto_en = active_cli_display_name("auto", Path::new("qodercli"), &[], Lang::En);
        assert!(auto_en.contains("Auto"));
        let custom_zh =
            active_cli_display_name("custom", Path::new("C:\\Tools\\claude.exe"), &[], Lang::Zh);
        assert!(custom_zh.contains("claude.exe"));
    }
}
