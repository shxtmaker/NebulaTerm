use crate::{shell::Workspace, theme, widgets::*};
use gpui::{prelude::*, *};
use gpui_component::input::InputState;
use qoder_ai::{AiEvent, AiJob, AiRequest, QoderClient};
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
    launch: Option<Receiver<anyhow::Result<AiJob>>>,
    probe: Option<Receiver<anyhow::Result<String>>>,
    approved_request: Option<(String, String)>,
    launch_cancel: Option<Arc<AtomicBool>>,
}

impl AssistantState {
    pub fn new(window: &mut Window, cx: &mut App) -> Self {
        Self {
            question: cx.new(|cx| InputState::new(window, cx).multi_line(true).rows(3).placeholder("Describe the problem or maintenance task...")),
            context: cx.new(|cx| InputState::new(window, cx).multi_line(true).rows(5).placeholder("Paste logs or attach the active terminal output. Review and remove sensitive information before sending.")),
            command: input("", "Paste a reviewed command here", window, cx),
            response: String::new(), status: "Advisory mode · No tools · Approval required".into(), reviewing: false,
            job: None, launch: None, probe: None, approved_request: None, launch_cancel: None,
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

impl Workspace {
    pub fn poll_assistant(&mut self, cx: &mut Context<Self>) {
        if let Some(result) = self
            .assistant
            .probe
            .as_ref()
            .and_then(|rx| rx.try_recv().ok())
        {
            self.assistant.probe = None;
            self.assistant.status = match result {
                Ok(version) => format!("CLI available: {version}"),
                Err(error) => format!("CLI unavailable: {error:#}"),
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
            match resolve_launch_outcome(result, cancelled, |job| job.cancel()) {
                LaunchResolution::Started(job) => {
                    self.assistant.job = Some(job);
                    self.assistant.status = "Qoder is analyzing the approved context...".into();
                }
                LaunchResolution::CancelledDuringStartup => {
                    self.assistant.status =
                        "Analysis cancelled during startup. No prompt was submitted.".into();
                    self.record(None, "ai.start", "approved request", "cancelled");
                }
                LaunchResolution::CancellationFailed(error) => {
                    self.assistant.status = format!("Cancellation failed: {error}");
                    self.record(None, "ai.start", "approved request", "cancelled");
                }
                LaunchResolution::Failed(error) => {
                    self.assistant.status = format!("Could not start Qoder: {error}");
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
                        .push_str(&format!("\n\nError: {error}\n"));
                    self.assistant.status = format!("AI error: {error}");
                }
                AiEvent::Finished { success } => {
                    self.assistant.status = if success {
                        "Analysis complete · Verify every suggestion".into()
                    } else {
                        "Analysis stopped or failed · See details above".into()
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

    fn probe_cli(&mut self, cx: &mut Context<Self>) {
        if self.assistant.probe.is_some() {
            return;
        }
        let client = QoderClient::new(
            self.data.preferences.qoder_executable.clone(),
            self.data_dir.join("ai"),
        );
        let (tx, rx) = mpsc::channel();
        self.assistant.probe = Some(rx);
        self.assistant.status = "Checking configured CLI...".into();
        std::thread::spawn(move || {
            let _ = tx.send(client.probe());
        });
        cx.notify();
    }

    fn preview_ai(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        if self.assistant.busy() {
            return;
        }
        let question = self.assistant.question.read(cx).value().to_string();
        if question.trim().is_empty() {
            self.message("Describe a task before requesting an analysis.", true, cx);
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

    fn ask_qoder(&mut self, cx: &mut Context<Self>) {
        if self.assistant.busy() {
            return;
        }
        let Some((question, context)) = self.assistant.approved_request.take() else {
            return;
        };
        if question != self.assistant.question.read(cx).value().as_str()
            || context != self.assistant.context.read(cx).value().as_str()
        {
            self.assistant.reviewing = false;
            self.message(
                "The request changed. Review the updated context again before sending.",
                true,
                cx,
            );
            return;
        }
        let client = QoderClient::new(
            self.data.preferences.qoder_executable.clone(),
            self.data_dir.join("ai"),
        );
        let (tx, rx) = mpsc::channel();
        let cancel = Arc::new(AtomicBool::new(false));
        self.assistant.launch = Some(rx);
        self.assistant.launch_cancel = Some(cancel.clone());
        self.assistant.reviewing = false;
        self.assistant.response.clear();
        self.assistant.status = "Starting an isolated advisory session...".into();
        self.record(
            None,
            "ai.request",
            "user approved context transmission to Qoder",
            "starting",
        );
        std::thread::spawn(move || {
            let _ = tx.send(client.start_cancellable(AiRequest { question, context }, cancel));
        });
        cx.notify();
    }

    pub fn render_assistant(&mut self, _: &mut Window, cx: &mut Context<Self>) -> Div {
        let busy = self.assistant.busy();
        div().w(px(385.)).flex_shrink_0().h_full().flex().flex_col().bg(theme::panel()).border_l_1().border_color(theme::border())
            .child(div().flex().items_center().justify_between().p_5().border_b_1().border_color(theme::border())
                .child(div().flex().flex_col().gap_1().child(div().text_lg().font_weight(FontWeight::SEMIBOLD).text_color(theme::accent()).child("✦  AI Maintenance"))
                    .child(div().text_xs().text_color(theme::muted()).child("Powered by Qoder CLI")))
                .child(button("close-ai", "×").on_click(cx.listener(|this, _, _, cx| { this.ai_visible = false; cx.notify(); }))))
            .child(div().id("assistant-scroll").flex_1().min_h_0().overflow_y_scroll().flex().flex_col().gap_5().p_5()
                .child(div().flex().gap_2().child(badge("ADVISORY ONLY", theme::green())).child(button("probe-cli", "Check CLI").on_click(cx.listener(|this, _, _, cx| this.probe_cli(cx)))))
                .child(div().text_xs().text_color(theme::muted()).child(self.assistant.status.clone()))
                .child(text_area("WHAT CAN WE HELP WITH?", &self.assistant.question, 90.))
                .child(div().flex().flex_wrap().gap_2()
                    .child(button("ai-health", "Health check").on_click(cx.listener(|this, _, window, cx| {
                        this.assistant.question.update(cx, |input, cx| input.set_value("Help me check this server's health. Explain the evidence, propose read-only diagnostics, and list any uncertainty. Do not execute anything.", window, cx));
                    })))
                    .child(button("ai-error", "Diagnose an error").on_click(cx.listener(|this, _, window, cx| {
                        this.assistant.question.update(cx, |input, cx| input.set_value("Diagnose the error in the provided logs. Separate evidence from hypotheses, propose the smallest fix, verification steps and rollback. Do not execute anything.", window, cx));
                    }))))
                .child(text_area("CONTEXT TO SHARE (REVIEW REQUIRED)", &self.assistant.context, 150.))
                .child(button("attach-terminal", "Use active terminal output").on_click(cx.listener(|this, _, window, cx| {
                    if let Some(tab) = this.active_session.and_then(|index| this.sessions.get(index)) {
                        let text = qoder_ai::redact_context(&tab.terminal.read(cx).text_snapshot());
                        this.assistant.context.update(cx, |state, cx| state.set_value(text, window, cx));
                        this.assistant.reviewing = false;
                    } else { this.message("No active terminal to read.", true, cx); }
                })))
                .child(div().text_xs().text_color(theme::muted()).child("Only the question and context above are sent to Qoder. Redaction is heuristic: remove passwords, keys, customer data and other secrets yourself. No context is sent automatically."))
                .when(!busy && !self.assistant.reviewing, |body| body.child(primary("review-ai", "Review request  →").on_click(cx.listener(|this, _, window, cx| this.preview_ai(window, cx)))))
                .when(!busy && self.assistant.reviewing, |body| body.child(div().p_3().rounded_lg().border_1().border_color(theme::amber()).flex().flex_col().gap_3()
                    .child(div().text_xs().child("Confirm the visible question and context may be sent to Qoder. This may use your account credits. It does not authorize any terminal commands."))
                    .child(primary("approve-ai", "Approve & ask Qoder").on_click(cx.listener(|this, _, _, cx| this.ask_qoder(cx))))))
                .when(busy, |body| body.child(button("cancel-ai", "Stop analysis").on_click(cx.listener(|this, _, _, cx| {
                    if let Some(mut job) = this.assistant.job.take() {
                        match job.cancel() { Ok(()) => this.assistant.status = "Analysis cancelled. No terminal action was authorized.".into(), Err(error) => this.assistant.status = format!("Cancellation failed: {error}") }
                    }
                    if this.assistant.launch.is_some() {
                        if let Some(cancel) = &this.assistant.launch_cancel {
                            cancel.store(true, Ordering::Release);
                        }
                        this.assistant.status = "Cancellation requested; stopping startup...".into();
                    }
                    cx.notify();
                }))))
                .when(!self.assistant.response.is_empty(), |body| body.child(div().flex().flex_col().gap_3().border_t_1().border_color(theme::border()).pt_4()
                    .child(div().flex().justify_between().items_center().child(badge("QODER RESPONSE", theme::accent()))
                        .child(button("copy-ai", "Copy").on_click(cx.listener(|this, _, _, cx| cx.write_to_clipboard(ClipboardItem::new_string(this.assistant.response.clone()))))))
                    .child(div().text_sm().child(self.assistant.response.clone()))))
                .child(div().border_t_1().border_color(theme::border()).pt_5().flex().flex_col().gap_3()
                    .child(field("REVIEWED COMMAND", &self.assistant.command))
                    .child(div().text_xs().text_color(theme::muted()).child("Copy a suggestion here only after reviewing it. The next dialog shows the exact target and command. AI never runs commands itself."))
                    .child(button("ai-review-command", "Review target & command").on_click(cx.listener(|this, _, _, cx| this.request_command(this.assistant.command.read(cx).value().to_string(), None, cx))))))
    }
}

#[cfg(test)]
mod tests {
    use super::{LaunchResolution, resolve_launch_outcome};
    use std::prelude::v1::test;

    #[test]
    fn startup_cancellation_maps_both_error_and_late_job_to_cancelled() {
        let from_err = resolve_launch_outcome::<u32>(
            Err(anyhow::anyhow!("Qoder request cancelled")),
            true,
            |_| Ok(()),
        );
        assert_eq!(from_err, LaunchResolution::CancelledDuringStartup);

        let from_err_text_only = resolve_launch_outcome::<u32>(
            Err(anyhow::anyhow!("Qoder request cancelled")),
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

        let failed = resolve_launch_outcome::<u32>(
            Err(anyhow::anyhow!("probe timed out")),
            false,
            |_| Ok(()),
        );
        assert_eq!(failed, LaunchResolution::Failed("probe timed out".into()));
    }
}
