#![allow(dead_code)]
//! 实时本地/远程系统资源监控面板与远程进程管理弹窗模块。
//!
//! - `ResourceMonitorView`: 每约 1.5s 在后台线程采集 `LocalMonitorSampler` 或
//!   `RemoteMonitorSampler` 数据，维护固定容量的环形缓冲区（默认 60 个样本），
//!   使用 GPUI `canvas` + `PathBuilder` 绘制 CPU、内存/Swap、网络 Rx/Tx 与磁盘 I/O 实时图表。
//! - `RemoteProcessModal`: 按 CPU % 降序展示远程进程，支持搜索过滤、一键复制 PID，
//!   以及带显式二次确认（`SIGTERM` / `SIGKILL`）的远程进程终止操作。

use crate::{
    icons::{AppIcon, icon},
    theme,
    widgets::*,
};
use core_model::{
    Host,
    i18n::{Lang, tr},
};
use gpui::{
    App, Bounds, ClipboardItem, Context, Entity, IntoElement, ParentElement, PathBuilder, Pixels,
    Point, Render, SharedString, Styled, Task, Window, canvas, div, fill, point, prelude::*, px,
    size,
};
use gpui_component::input::{Input, InputState};
use ssh_transport::{
    AskpassSecret, LocalMonitorSampler, RemoteMonitorSampler, RemoteProcess, RemoteSignal,
    ResourceSample, SshOptions, kill_remote_process,
};
use std::{
    cmp::Ordering,
    collections::VecDeque,
    sync::{Arc, Mutex},
    time::Duration,
};

pub const DEFAULT_RING_CAPACITY: usize = 60;
const SAMPLE_INTERVAL: Duration = Duration::from_millis(1500);

/// 固定容量采样环形缓冲区（按时间顺序保留最近 `capacity` 条记录）。
#[derive(Debug, Clone)]
pub struct SampleRingBuffer<T> {
    capacity: usize,
    items: VecDeque<T>,
}

impl<T> SampleRingBuffer<T> {
    pub fn new(capacity: usize) -> Self {
        let cap = capacity.max(1);
        Self {
            capacity: cap,
            items: VecDeque::with_capacity(cap),
        }
    }

    pub fn push(&mut self, item: T) {
        if self.items.len() >= self.capacity {
            self.items.pop_front();
        }
        self.items.push_back(item);
    }

    pub fn len(&self) -> usize {
        self.items.len()
    }

    pub fn is_empty(&self) -> bool {
        self.items.is_empty()
    }

    pub fn capacity(&self) -> usize {
        self.capacity
    }

    pub fn latest(&self) -> Option<&T> {
        self.items.back()
    }

    pub fn clear(&mut self) {
        self.items.clear();
    }

    pub fn iter(&self) -> impl Iterator<Item = &T> {
        self.items.iter()
    }
}

/// 监控采样数据源模式。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum MonitorMode {
    #[default]
    Local,
    Remote,
}

/// 远程 SSH 监控目标身份键（包含主机 ID、地址、端口与用户名，用于强绑定采样与进程操作）。
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct MonitorTargetKey {
    pub host_id: String,
    pub address: String,
    pub port: u16,
    pub username: String,
}

impl MonitorTargetKey {
    pub fn from_host(host: &Host) -> Self {
        Self {
            host_id: host.id.clone(),
            address: host.address.clone(),
            port: host.port,
            username: host.username.clone(),
        }
    }
}

/// 远程 SSH 监控目标参数。
#[derive(Clone)]
pub struct RemoteMonitorTarget {
    pub host: Host,
    pub options: SshOptions,
    pub askpass: Option<AskpassSecret>,
}

/// 监控采样目标切换与在途采样代际协调器（纯逻辑状态机）。
#[derive(Debug, Clone)]
pub struct RemoteSampleCoordinator {
    pub target_generation: u64,
    pub current_key: Option<MonitorTargetKey>,
    pub sampling_in_flight: bool,
    pub resample_after_inflight: bool,
}

impl Default for RemoteSampleCoordinator {
    fn default() -> Self {
        Self {
            target_generation: 1,
            current_key: None,
            sampling_in_flight: false,
            resample_after_inflight: false,
        }
    }
}

fn next_target_generation(current: u64) -> u64 {
    let next = current.wrapping_add(1);
    if next == 0 { 1 } else { next }
}

impl RemoteSampleCoordinator {
    /// 切换远程目标；返回 `true` 表示目标身份已变化。
    pub fn switch_target(&mut self, next_key: Option<MonitorTargetKey>, want_sample: bool) -> bool {
        let changed = self.current_key != next_key;
        self.current_key = next_key;
        if changed {
            self.target_generation = next_target_generation(self.target_generation);
            if self.current_key.is_none() {
                self.resample_after_inflight = false;
            } else if self.sampling_in_flight && want_sample {
                self.resample_after_inflight = true;
            }
        }
        changed
    }

    /// 尝试发起采样；返回 `Some((generation, key_snapshot))` 表示允许发往后台，否则返回 `None`。
    pub fn begin_sample(
        &mut self,
        reschedule_if_busy: bool,
    ) -> Option<(u64, Option<MonitorTargetKey>)> {
        if self.sampling_in_flight {
            if reschedule_if_busy && self.current_key.is_some() {
                self.resample_after_inflight = true;
            }
            return None;
        }
        self.sampling_in_flight = true;
        self.resample_after_inflight = false;
        Some((self.target_generation, self.current_key.clone()))
    }

    /// 采样回调返回；返回 `(accept_remote_result, should_trigger_followup_sample)`。
    pub fn finish_sample(
        &mut self,
        sample_gen: u64,
        sample_key: &Option<MonitorTargetKey>,
    ) -> (bool, bool) {
        self.sampling_in_flight = false;
        let accept = self.target_generation == sample_gen && &self.current_key == sample_key;
        let followup =
            std::mem::take(&mut self.resample_after_inflight) && self.current_key.is_some();
        (accept, followup)
    }
}

/// 进程终止待确认项（强绑定目标主机身份与代际号）。
#[derive(Debug, Clone, PartialEq)]
pub struct PendingKill {
    pub process: RemoteProcess,
    pub target_generation: u64,
    pub target_key: MonitorTargetKey,
    pub host_label: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KillRejectReason {
    NoTarget,
    TargetChanged,
    AlreadyKilling,
}

/// 远程进程管理弹窗纯逻辑状态机（与 `RemoteProcessModal` 共享决策逻辑）。
#[derive(Debug, Clone)]
pub struct ProcessModalGuard {
    pub target_generation: u64,
    pub current_key: Option<MonitorTargetKey>,
    pub processes_generation: Option<u64>,
    pub processes: Vec<RemoteProcess>,
    pub pending_kill: Option<PendingKill>,
    pub killing: bool,
    pub killing_generation: Option<u64>,
    pub status_message: Option<(String, bool)>,
}

impl Default for ProcessModalGuard {
    fn default() -> Self {
        Self {
            target_generation: 1,
            current_key: None,
            processes_generation: None,
            processes: Vec::new(),
            pending_kill: None,
            killing: false,
            killing_generation: None,
            status_message: None,
        }
    }
}

impl ProcessModalGuard {
    pub fn set_target(&mut self, generation: u64, key: Option<MonitorTargetKey>) {
        if self.target_generation != generation || self.current_key != key {
            self.target_generation = generation;
            self.current_key = key;
            self.processes.clear();
            self.processes_generation = None;
            self.pending_kill = None;
            self.status_message = None;
            self.killing = false;
            self.killing_generation = None;
        }
    }

    pub fn set_processes(&mut self, generation: u64, mut processes: Vec<RemoteProcess>) -> bool {
        if generation != self.target_generation {
            return false;
        }
        sort_processes_by_cpu_desc(&mut processes);
        self.processes = processes;
        self.processes_generation = Some(generation);
        true
    }

    pub fn begin_kill(
        &mut self,
        pending: &PendingKill,
    ) -> Result<(u64, MonitorTargetKey, u32), KillRejectReason> {
        let Some(current_key) = self.current_key.clone() else {
            self.pending_kill = None;
            return Err(KillRejectReason::NoTarget);
        };
        if pending.target_generation != self.target_generation
            || pending.target_key != current_key
            || self.processes_generation != Some(self.target_generation)
        {
            self.pending_kill = None;
            return Err(KillRejectReason::TargetChanged);
        }
        if self.killing && self.killing_generation == Some(self.target_generation) {
            return Err(KillRejectReason::AlreadyKilling);
        }
        self.killing = true;
        self.killing_generation = Some(self.target_generation);
        self.pending_kill = None;
        Ok((self.target_generation, current_key, pending.process.pid))
    }

    pub fn finish_kill(
        &mut self,
        kill_gen: u64,
        kill_key: &MonitorTargetKey,
        pid: u32,
        ok: bool,
        message: String,
    ) -> bool {
        if self.killing_generation == Some(kill_gen) {
            self.killing = false;
            self.killing_generation = None;
        }
        if self.target_generation != kill_gen || self.current_key.as_ref() != Some(kill_key) {
            return false;
        }
        self.status_message = Some((message, !ok));
        if ok {
            self.processes.retain(|p| p.pid != pid);
        }
        true
    }
}

/// 将数据序列映射为折线图归一化点集 `(x_norm, y_norm)`，其中 `x_norm ∈ [0, 1]`，`y_norm ∈ [0, 1]`（0 为底部，1 为顶部）。
pub fn normalize_series_points(values: &[f32], max_value: f32) -> Vec<(f32, f32)> {
    if values.is_empty() {
        return Vec::new();
    }
    let ceiling = if max_value.is_finite() && max_value > 0.0 {
        max_value
    } else {
        1.0
    };
    let n = values.len();
    values
        .iter()
        .enumerate()
        .map(|(i, &val)| {
            let x = if n <= 1 {
                1.0
            } else {
                i as f32 / (n - 1) as f32
            };
            let y = if val.is_finite() {
                (val / ceiling).clamp(0.0, 1.0)
            } else {
                0.0
            };
            (x, y)
        })
        .collect()
}

/// 为速率类图表计算自适应纵轴上限（保证非零最小量程，避免全 0 时除零）。
pub fn compute_rate_ceiling(primary: &[f32], secondary: &[f32], min_floor: f32) -> f32 {
    let max_val = primary
        .iter()
        .chain(secondary.iter())
        .copied()
        .filter(|v| v.is_finite() && *v >= 0.0)
        .fold(0.0f32, f32::max);
    (max_val * 1.15).max(min_floor.max(1.0))
}

/// 计算百分比 `used / total * 100`，分母为 0 时安全返回 `0.0`。
pub fn safe_percent(used: u64, total: u64) -> f32 {
    if total == 0 {
        return 0.0;
    }
    ((used as f64 / total as f64) * 100.0).clamp(0.0, 100.0) as f32
}

/// 格式化字节数为人类可读字符串 (`B`, `KB`, `MB`, `GB`, `TB`)。
pub fn format_bytes(bytes: u64) -> String {
    const UNITS: [&str; 5] = ["B", "KB", "MB", "GB", "TB"];
    let mut val = bytes as f64;
    let mut idx = 0usize;
    while val >= 1024.0 && idx + 1 < UNITS.len() {
        val /= 1024.0;
        idx += 1;
    }
    if idx == 0 {
        format!("{bytes} B")
    } else {
        format!("{val:.1} {}", UNITS[idx])
    }
}

/// 格式化速率字符串 (`B/s`, `KB/s`, `MB/s`, `GB/s`)。
pub fn format_rate(bytes_per_sec: u64) -> String {
    format!("{}/s", format_bytes(bytes_per_sec))
}

/// 按 CPU 占用率降序排列远程进程列表（CPU 相同时按内存降序、PID 升序）。
pub fn sort_processes_by_cpu_desc(procs: &mut [RemoteProcess]) {
    procs.sort_by(|a, b| {
        let cpu_ord = b
            .cpu_percent
            .partial_cmp(&a.cpu_percent)
            .unwrap_or(Ordering::Equal);
        if cpu_ord != Ordering::Equal {
            return cpu_ord;
        }
        let mem_ord = b
            .mem_percent
            .partial_cmp(&a.mem_percent)
            .unwrap_or(Ordering::Equal);
        if mem_ord != Ordering::Equal {
            return mem_ord;
        }
        a.pid.cmp(&b.pid)
    });
}

/// 按关键词（PID、用户名或命令行，忽略大小写）筛选进程列表。
pub fn filter_processes<'a>(procs: &'a [RemoteProcess], query: &str) -> Vec<&'a RemoteProcess> {
    let q = query.trim().to_ascii_lowercase();
    if q.is_empty() {
        return procs.iter().collect();
    }
    procs
        .iter()
        .filter(|p| {
            p.pid.to_string().contains(&q)
                || p.user.to_ascii_lowercase().contains(&q)
                || p.command.to_ascii_lowercase().contains(&q)
        })
        .collect()
}

type CloseCallback = Arc<dyn Fn(&mut Window, &mut App) + Send + Sync>;
type RefreshCallback = Arc<dyn Fn(&mut App) + Send + Sync>;
type SampleBatchOutcome = (
    Option<ResourceSample>,
    Option<(ResourceSample, Vec<RemoteProcess>)>,
);

/// 独立或内嵌的远程进程管理器弹窗实体。
pub struct RemoteProcessModal {
    pub lang: Lang,
    last_placeholder_lang: Lang,
    guard: ProcessModalGuard,
    target: Option<RemoteMonitorTarget>,
    search: Option<Entity<InputState>>,
    on_close: Option<CloseCallback>,
    on_refresh_requested: Option<RefreshCallback>,
}

impl RemoteProcessModal {
    pub fn new(lang: Lang) -> Self {
        Self {
            lang,
            last_placeholder_lang: lang,
            guard: ProcessModalGuard::default(),
            target: None,
            search: None,
            on_close: None,
            on_refresh_requested: None,
        }
    }

    pub fn set_language(&mut self, lang: Lang, cx: &mut Context<Self>) {
        self.lang = lang;
        cx.notify();
    }

    pub fn set_target(
        &mut self,
        generation: u64,
        target: Option<RemoteMonitorTarget>,
        cx: &mut Context<Self>,
    ) {
        let key = target
            .as_ref()
            .map(|t| MonitorTargetKey::from_host(&t.host));
        self.guard.set_target(generation, key);
        self.target = target;
        cx.notify();
    }

    pub fn set_processes(
        &mut self,
        generation: u64,
        processes: Vec<RemoteProcess>,
        cx: &mut Context<Self>,
    ) {
        if self.guard.set_processes(generation, processes) {
            cx.notify();
        }
    }

    pub fn set_on_close(
        &mut self,
        handler: impl Fn(&mut Window, &mut App) + Send + Sync + 'static,
    ) {
        self.on_close = Some(Arc::new(handler));
    }

    pub fn set_on_refresh_requested(&mut self, handler: impl Fn(&mut App) + Send + Sync + 'static) {
        self.on_refresh_requested = Some(Arc::new(handler));
    }

    fn ensure_search_input(
        &mut self,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) -> Entity<InputState> {
        if let Some(input) = &self.search {
            return input.clone();
        }
        let placeholder = tr(self.lang, "process.search").to_owned();
        let entity = cx.new(|cx| InputState::new(window, cx).placeholder(placeholder));
        self.search = Some(entity.clone());
        entity
    }

    fn execute_kill(&mut self, pending: PendingKill, signal: RemoteSignal, cx: &mut Context<Self>) {
        let (kill_gen, kill_key, pid) = match self.guard.begin_kill(&pending) {
            Ok(tuple) => tuple,
            Err(KillRejectReason::NoTarget) => {
                self.guard.status_message =
                    Some((tr(self.lang, "monitor.unavailable").into(), true));
                cx.notify();
                return;
            }
            Err(KillRejectReason::TargetChanged) => {
                self.guard.status_message =
                    Some((tr(self.lang, "process.target_changed_aborted").into(), true));
                cx.notify();
                return;
            }
            Err(KillRejectReason::AlreadyKilling) => return,
        };
        let Some(target) = self.target.clone() else {
            self.guard.killing = false;
            self.guard.killing_generation = None;
            self.guard.status_message = Some((tr(self.lang, "monitor.unavailable").into(), true));
            cx.notify();
            return;
        };
        if MonitorTargetKey::from_host(&target.host) != kill_key {
            self.guard.killing = false;
            self.guard.killing_generation = None;
            self.guard.status_message =
                Some((tr(self.lang, "process.target_changed_aborted").into(), true));
            cx.notify();
            return;
        }
        let lang = self.lang;
        cx.spawn(async move |this, cx| {
            let outcome = smol::unblock(move || {
                kill_remote_process(
                    &target.host,
                    &target.options,
                    target.askpass.as_ref(),
                    pid,
                    signal,
                )
            })
            .await;

            let _ = this.update(cx, |view, cx| {
                let (ok, message) = match outcome {
                    Ok(()) => (
                        true,
                        format!("{} (PID {pid})", tr(lang, "process.kill_success")),
                    ),
                    Err(err) => (
                        false,
                        format!("{}: {err:#}", tr(lang, "process.kill_failed")),
                    ),
                };
                let applied = view
                    .guard
                    .finish_kill(kill_gen, &kill_key, pid, ok, message);
                if applied
                    && ok
                    && let Some(cb) = view.on_refresh_requested.clone()
                {
                    cb(cx);
                }
                cx.notify();
            });
        })
        .detach();
        cx.notify();
    }
}

impl Render for RemoteProcessModal {
    fn render(&mut self, window: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        let search_entity = self.ensure_search_input(window, cx);
        if self.last_placeholder_lang != self.lang {
            self.last_placeholder_lang = self.lang;
            let ph = tr(self.lang, "process.search").to_owned();
            search_entity.update(cx, |state, cx| state.set_placeholder(ph, window, cx));
        }
        let query = search_entity.read(cx).value().to_string();
        let filtered: Vec<RemoteProcess> = filter_processes(&self.guard.processes, &query)
            .into_iter()
            .cloned()
            .collect();

        let lang = self.lang;
        let has_target = self.target.is_some();
        let target_host_label = self
            .target
            .as_ref()
            .map(|t| format!("{} ({})", t.host.label, t.host.address));

        div()
            .id("remote-process-modal-backdrop")
            .absolute()
            .inset_0()
            .bg(gpui::rgba(0x000000aa))
            .flex()
            .items_center()
            .justify_center()
            .p_6()
            .child(
                div()
                    .id("remote-process-modal-card")
                    .w(px(800.))
                    .max_w_full()
                    .h(px(580.))
                    .max_h_full()
                    .bg(theme::panel())
                    .border_1()
                    .border_color(theme::border())
                    .rounded_xl()
                    .p_5()
                    .flex()
                    .flex_col()
                    .gap_3()
                    .on_mouse_down(gpui::MouseButton::Left, |_, _, cx| {
                        cx.stop_propagation();
                    })
                    .child(
                        div()
                            .flex()
                            .items_center()
                            .gap_2p5()
                            .child(
                                div()
                                    .text_color(theme::accent())
                                    .child(icon(AppIcon::Cpu, 18.)),
                            )
                            .child(
                                div()
                                    .text_lg()
                                    .font_weight(gpui::FontWeight::SEMIBOLD)
                                    .child(tr(lang, "process.title").to_owned()),
                            )
                            .when_some(target_host_label, |row, label| {
                                row.child(badge(label, theme::green()))
                            })
                            .child(badge(
                                format!("{} {}", filtered.len(), tr(lang, "process.procs_unit")),
                                theme::accent(),
                            ))
                            .child(div().flex_1())
                            .child(
                                compact_icon_button(
                                    "proc-refresh",
                                    AppIcon::RefreshCw,
                                    tr(lang, "common.refresh").to_owned(),
                                )
                                .on_click(cx.listener(
                                    |this, _, _, cx| {
                                        if let Some(cb) = this.on_refresh_requested.clone() {
                                            cb(cx);
                                        }
                                    },
                                )),
                            )
                            .child(
                                square_icon_button("proc-close", AppIcon::Close, 28.).on_click(
                                    cx.listener(|this, _, window, cx| {
                                        if let Some(cb) = this.on_close.clone() {
                                            cb(window, cx);
                                        }
                                    }),
                                ),
                            ),
                    )
                    .child(
                        div().w_full().flex().child(
                            Input::new(&search_entity)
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
                    .when_some(self.guard.status_message.as_ref(), |el, (msg, is_err)| {
                        el.child(
                            div()
                                .px_3()
                                .py_1p5()
                                .rounded_md()
                                .bg(if *is_err {
                                    theme::red_soft()
                                } else {
                                    theme::green_soft()
                                })
                                .text_xs()
                                .text_color(if *is_err {
                                    theme::red()
                                } else {
                                    theme::green()
                                })
                                .child(msg.clone()),
                        )
                    })
                    .when_some(self.guard.pending_kill.as_ref(), |el, pending| {
                        let pid = pending.process.pid;
                        let cmd = pending.process.command.clone();
                        let user = pending.process.user.clone();
                        let host_label = pending.host_label.clone();
                        let pending_for_term = pending.clone();
                        let pending_for_kill = pending.clone();
                        el.child(
                            div()
                                .p_3()
                                .rounded_lg()
                                .bg(theme::red_soft())
                                .border_1()
                                .border_color(theme::red())
                                .flex()
                                .flex_col()
                                .gap_2()
                                .child(
                                    div()
                                        .flex()
                                        .items_center()
                                        .gap_2()
                                        .text_sm()
                                        .font_weight(gpui::FontWeight::SEMIBOLD)
                                        .text_color(theme::red())
                                        .child(icon(AppIcon::TriangleAlert, 15.))
                                        .child(format!(
                                            "{} [{host_label}] PID {pid} ({user})",
                                            tr(lang, "process.kill_confirm")
                                        )),
                                )
                                .child(
                                    div()
                                        .text_xs()
                                        .font_family("Consolas")
                                        .text_color(theme::muted())
                                        .child(cmd),
                                )
                                .child(
                                    div()
                                        .flex()
                                        .items_center()
                                        .gap_2()
                                        .justify_end()
                                        .child(
                                            compact_icon_button(
                                                "kill-cancel",
                                                AppIcon::Close,
                                                tr(lang, "common.cancel").to_owned(),
                                            )
                                            .on_click(
                                                cx.listener(|this, _, _, cx| {
                                                    this.guard.pending_kill = None;
                                                    cx.notify();
                                                }),
                                            ),
                                        )
                                        .child(
                                            compact_icon_button(
                                                "kill-sigterm",
                                                AppIcon::Power,
                                                tr(lang, "process.sigterm").to_owned(),
                                            )
                                            .border_color(theme::amber())
                                            .text_color(theme::amber())
                                            .on_click(
                                                cx.listener(move |this, _, _, cx| {
                                                    this.execute_kill(
                                                        pending_for_term.clone(),
                                                        RemoteSignal::Term,
                                                        cx,
                                                    );
                                                }),
                                            ),
                                        )
                                        .child(
                                            compact_primary_button(
                                                "kill-sigkill",
                                                AppIcon::Power,
                                                tr(lang, "process.force_kill").to_owned(),
                                            )
                                            .bg(theme::red())
                                            .border_color(theme::red())
                                            .on_click(
                                                cx.listener(move |this, _, _, cx| {
                                                    this.execute_kill(
                                                        pending_for_kill.clone(),
                                                        RemoteSignal::Kill,
                                                        cx,
                                                    );
                                                }),
                                            ),
                                        ),
                                ),
                        )
                    })
                    .child(
                        div()
                            .h(px(30.))
                            .flex_shrink_0()
                            .flex()
                            .items_center()
                            .gap_2()
                            .px_3()
                            .bg(theme::sidebar())
                            .rounded_t_md()
                            .border_b_1()
                            .border_color(theme::border())
                            .text_xs()
                            .font_weight(gpui::FontWeight::MEDIUM)
                            .text_color(theme::muted())
                            .child(
                                div()
                                    .w(px(64.))
                                    .flex_shrink_0()
                                    .child(tr(lang, "process.pid").to_owned()),
                            )
                            .child(
                                div()
                                    .w(px(84.))
                                    .flex_shrink_0()
                                    .child(tr(lang, "process.user").to_owned()),
                            )
                            .child(
                                div()
                                    .w(px(64.))
                                    .flex_shrink_0()
                                    .child(tr(lang, "process.cpu").to_owned()),
                            )
                            .child(
                                div()
                                    .w(px(64.))
                                    .flex_shrink_0()
                                    .child(tr(lang, "process.mem").to_owned()),
                            )
                            .child(
                                div()
                                    .flex_1()
                                    .min_w_0()
                                    .child(tr(lang, "process.command").to_owned()),
                            )
                            .child(
                                div()
                                    .w(px(148.))
                                    .flex_shrink_0()
                                    .text_right()
                                    .child(tr(lang, "process.col_action").to_owned()),
                            ),
                    )
                    .child(
                        div()
                            .id("process-list-scroll")
                            .flex_1()
                            .min_h_0()
                            .overflow_y_scroll()
                            .flex()
                            .flex_col()
                            .gap_1()
                            .when(filtered.is_empty(), |list| {
                                list.child(
                                    div()
                                        .py_8()
                                        .text_center()
                                        .text_sm()
                                        .text_color(theme::muted())
                                        .child(if has_target {
                                            tr(lang, "process.no_matching")
                                        } else {
                                            tr(lang, "monitor.unavailable")
                                        }),
                                )
                            })
                            .children(filtered.into_iter().enumerate().map(|(idx, proc_item)| {
                                let pid = proc_item.pid;
                                let pid_str = pid.to_string();
                                let proc_for_kill = proc_item.clone();
                                let cmd_preview = if proc_item.command.chars().count() > 64 {
                                    let truncated: String =
                                        proc_item.command.chars().take(64).collect();
                                    format!("{truncated}…")
                                } else {
                                    proc_item.command.clone()
                                };
                                div()
                                    .id(("proc-row", idx))
                                    .h(px(36.))
                                    .flex()
                                    .items_center()
                                    .gap_2()
                                    .px_3()
                                    .rounded_md()
                                    .bg(theme::background())
                                    .hover(|s| s.bg(theme::hover()))
                                    .text_xs()
                                    .child(
                                        div()
                                            .w(px(64.))
                                            .flex_shrink_0()
                                            .font_weight(gpui::FontWeight::MEDIUM)
                                            .child(pid_str.clone()),
                                    )
                                    .child(
                                        div()
                                            .w(px(84.))
                                            .flex_shrink_0()
                                            .truncate()
                                            .text_color(theme::muted())
                                            .child(proc_item.user.clone()),
                                    )
                                    .child(
                                        div()
                                            .w(px(64.))
                                            .flex_shrink_0()
                                            .text_color(if proc_item.cpu_percent >= 50.0 {
                                                theme::red()
                                            } else if proc_item.cpu_percent >= 15.0 {
                                                theme::amber()
                                            } else {
                                                theme::green()
                                            })
                                            .child(format!("{:.1}%", proc_item.cpu_percent)),
                                    )
                                    .child(
                                        div()
                                            .w(px(64.))
                                            .flex_shrink_0()
                                            .text_color(theme::text())
                                            .child(format!("{:.1}%", proc_item.mem_percent)),
                                    )
                                    .child(
                                        div()
                                            .flex_1()
                                            .min_w_0()
                                            .truncate()
                                            .text_color(theme::text())
                                            .child(cmd_preview),
                                    )
                                    .child(
                                        div()
                                            .w(px(148.))
                                            .flex_shrink_0()
                                            .flex()
                                            .items_center()
                                            .justify_end()
                                            .gap_1p5()
                                            .child(
                                                compact_icon_button(
                                                    ("copy-pid", idx),
                                                    AppIcon::Copy,
                                                    tr(lang, "common.copy").to_owned(),
                                                )
                                                .h(px(24.))
                                                .px_2()
                                                .on_click(cx.listener(move |this, _, _, cx| {
                                                    cx.write_to_clipboard(
                                                        ClipboardItem::new_string(pid_str.clone()),
                                                    );
                                                    this.guard.status_message = Some((
                                                        format!(
                                                            "{} {pid}",
                                                            tr(this.lang, "process.pid_copied")
                                                        ),
                                                        false,
                                                    ));
                                                    cx.notify();
                                                })),
                                            )
                                            .child(
                                                compact_danger_button(
                                                    ("kill-pid", idx),
                                                    AppIcon::Power,
                                                    tr(lang, "process.kill").to_owned(),
                                                )
                                                .h(px(24.))
                                                .px_2()
                                                .on_click(cx.listener(move |this, _, _, cx| {
                                                    if let Some(target) = this.target.as_ref()
                                                        && this.guard.processes_generation
                                                            == Some(this.guard.target_generation)
                                                    {
                                                        this.guard.pending_kill =
                                                            Some(PendingKill {
                                                                process: proc_for_kill.clone(),
                                                                target_generation: this
                                                                    .guard
                                                                    .target_generation,
                                                                target_key:
                                                                    MonitorTargetKey::from_host(
                                                                        &target.host,
                                                                    ),
                                                                host_label: target
                                                                    .host
                                                                    .label
                                                                    .clone(),
                                                            });
                                                        cx.notify();
                                                    }
                                                })),
                                            ),
                                    )
                            })),
                    ),
            )
    }
}

/// 实时系统资源监控视图（本地 Win32/PDH 与活跃 SSH 远程 `/proc` 监控）。
pub struct ResourceMonitorView {
    pub lang: Lang,
    compact: bool,
    mode: MonitorMode,
    visible: bool,
    paused: bool,
    local_samples: SampleRingBuffer<ResourceSample>,
    remote_samples: SampleRingBuffer<ResourceSample>,
    remote_processes: Vec<RemoteProcess>,
    remote_processes_generation: Option<u64>,
    remote_target: Option<RemoteMonitorTarget>,
    local_sampler: Arc<Mutex<LocalMonitorSampler>>,
    remote_sampler: Arc<Mutex<RemoteMonitorSampler>>,
    sample_coord: RemoteSampleCoordinator,
    last_error: Option<String>,
    processes_modal_open: bool,
    process_modal: Entity<RemoteProcessModal>,
    _poller: Task<()>,
}

impl ResourceMonitorView {
    pub fn new(lang: Lang, cx: &mut Context<Self>) -> Self {
        let entity_weak = cx.weak_entity();
        let process_modal = cx.new(|_| {
            let mut modal = RemoteProcessModal::new(lang);
            let close_weak = entity_weak.clone();
            modal.set_on_close(move |_, cx| {
                let _ = close_weak.update(cx, |view, cx| {
                    view.processes_modal_open = false;
                    cx.notify();
                });
            });
            let refresh_weak = entity_weak;
            modal.set_on_refresh_requested(move |cx| {
                let _ = refresh_weak.update(cx, |view, cx| {
                    view.trigger_sample_with_reschedule(true, cx);
                });
            });
            modal
        });

        let poller = cx.spawn(async move |this, cx| {
            // 首次创建即刻采样一次
            let _ = this.update(cx, |view, cx| {
                if view.visible && !view.paused {
                    view.trigger_sample(cx);
                }
            });
            loop {
                smol::Timer::after(SAMPLE_INTERVAL).await;
                if this
                    .update(cx, |view, cx| {
                        if view.visible && !view.paused {
                            view.trigger_sample(cx);
                        }
                    })
                    .is_err()
                {
                    break;
                }
            }
        });

        Self {
            lang,
            compact: false,
            mode: MonitorMode::Local,
            visible: true,
            paused: false,
            local_samples: SampleRingBuffer::new(DEFAULT_RING_CAPACITY),
            remote_samples: SampleRingBuffer::new(DEFAULT_RING_CAPACITY),
            remote_processes: Vec::new(),
            remote_processes_generation: None,
            remote_target: None,
            local_sampler: Arc::new(Mutex::new(LocalMonitorSampler::new())),
            remote_sampler: Arc::new(Mutex::new(RemoteMonitorSampler::new())),
            sample_coord: RemoteSampleCoordinator::default(),
            last_error: None,
            processes_modal_open: false,
            process_modal,
            _poller: poller,
        }
    }

    pub fn set_language(&mut self, lang: Lang, cx: &mut Context<Self>) {
        self.lang = lang;
        self.process_modal
            .update(cx, |modal, cx| modal.set_language(lang, cx));
        cx.notify();
    }

    pub fn set_compact(&mut self, compact: bool, cx: &mut Context<Self>) {
        if self.compact != compact {
            self.compact = compact;
            cx.notify();
        }
    }

    pub fn set_visible(&mut self, visible: bool, cx: &mut Context<Self>) {
        if self.visible == visible {
            return;
        }
        self.visible = visible;
        if visible && !self.paused {
            self.trigger_sample(cx);
        }
        cx.notify();
    }

    pub fn set_mode(&mut self, mode: MonitorMode, cx: &mut Context<Self>) {
        if mode == MonitorMode::Remote && self.remote_target.is_none() {
            self.last_error = Some(tr(self.lang, "monitor.unavailable").into());
            cx.notify();
            return;
        }
        self.mode = mode;
        self.last_error = None;
        self.trigger_sample_with_reschedule(mode == MonitorMode::Remote, cx);
        cx.notify();
    }

    pub fn mode(&self) -> MonitorMode {
        self.mode
    }

    pub fn set_remote_target(
        &mut self,
        host: Option<Host>,
        options: SshOptions,
        askpass: Option<AskpassSecret>,
        cx: &mut Context<Self>,
    ) {
        let next_key = host.as_ref().map(MonitorTargetKey::from_host);
        let want_sample = next_key.is_some()
            && ((self.visible && self.mode == MonitorMode::Remote) || self.processes_modal_open);
        let changed = self.sample_coord.switch_target(next_key, want_sample);
        self.remote_target = host.map(|h| RemoteMonitorTarget {
            host: h,
            options,
            askpass,
        });
        if changed {
            self.remote_samples.clear();
            self.remote_processes.clear();
            self.remote_processes_generation = None;
            self.last_error = None;
            // 替换全新采样器，既避免阻塞等待在途旧采样释放锁，又隔离前后主机的计数器增量基线。
            self.remote_sampler = Arc::new(Mutex::new(RemoteMonitorSampler::new()));
        }
        if self.remote_target.is_none() && self.mode == MonitorMode::Remote {
            self.mode = MonitorMode::Local;
        }
        let target_clone = self.remote_target.clone();
        let target_gen = self.sample_coord.target_generation;
        self.process_modal.update(cx, |modal, cx| {
            modal.set_target(target_gen, target_clone, cx)
        });
        if want_sample {
            self.trigger_sample_with_reschedule(true, cx);
        }
        cx.notify();
    }

    pub fn open_processes_modal(&mut self, cx: &mut Context<Self>) {
        self.processes_modal_open = true;
        let current_gen = self.sample_coord.target_generation;
        if self.remote_processes_generation == Some(current_gen) {
            let procs = self.remote_processes.clone();
            self.process_modal
                .update(cx, |modal, cx| modal.set_processes(current_gen, procs, cx));
        }
        if self.remote_target.is_some() {
            self.trigger_sample_with_reschedule(true, cx);
        }
        cx.notify();
    }

    pub fn close_processes_modal(&mut self, cx: &mut Context<Self>) {
        self.processes_modal_open = false;
        cx.notify();
    }

    pub fn trigger_sample(&mut self, cx: &mut Context<Self>) {
        self.trigger_sample_with_reschedule(false, cx);
    }

    fn trigger_sample_with_reschedule(&mut self, reschedule_if_busy: bool, cx: &mut Context<Self>) {
        let mode = self.mode;
        let target = self.remote_target.clone();
        // 当进程弹窗打开时，即使处于 Local 图表模式也同步刷新远端进程列表
        let need_remote =
            mode == MonitorMode::Remote || (self.processes_modal_open && target.is_some());
        if mode == MonitorMode::Remote && target.is_none() {
            self.last_error = Some(tr(self.lang, "monitor.unavailable").into());
            cx.notify();
            return;
        }

        let Some((sample_gen, sample_key)) = self.sample_coord.begin_sample(reschedule_if_busy)
        else {
            return;
        };
        let local_sampler = Arc::clone(&self.local_sampler);
        let remote_sampler = Arc::clone(&self.remote_sampler);

        cx.spawn(async move |this, cx| {
            let result = smol::unblock(move || -> anyhow::Result<SampleBatchOutcome> {
                let local_res = if mode == MonitorMode::Local {
                    let mut guard = local_sampler
                        .lock()
                        .map_err(|_| anyhow::anyhow!("Local monitor lock poisoned"))?;
                    Some(guard.sample()?)
                } else {
                    None
                };

                let remote_res = if need_remote {
                    if let Some(t) = target {
                        let mut guard = remote_sampler
                            .lock()
                            .map_err(|_| anyhow::anyhow!("Remote monitor lock poisoned"))?;
                        Some(guard.sample(&t.host, &t.options, t.askpass.as_ref())?)
                    } else {
                        None
                    }
                } else {
                    None
                };

                Ok((local_res, remote_res))
            })
            .await;

            let _ = this.update(cx, |view, cx| {
                let (accept_remote, followup) =
                    view.sample_coord.finish_sample(sample_gen, &sample_key);
                match result {
                    Ok((local_sample, remote_data)) => {
                        if !need_remote || accept_remote {
                            view.last_error = None;
                        }
                        if let Some(sample) = local_sample {
                            view.local_samples.push(sample);
                        }
                        if accept_remote && let Some((sample, mut procs)) = remote_data {
                            view.remote_samples.push(sample);
                            sort_processes_by_cpu_desc(&mut procs);
                            view.remote_processes = procs.clone();
                            view.remote_processes_generation = Some(sample_gen);
                            view.process_modal
                                .update(cx, |modal, cx| modal.set_processes(sample_gen, procs, cx));
                        }
                    }
                    Err(err) => {
                        if !need_remote || accept_remote {
                            view.last_error = Some(format!("{err:#}"));
                        }
                    }
                }
                if followup
                    && view.remote_target.is_some()
                    && ((view.visible && view.mode == MonitorMode::Remote)
                        || view.processes_modal_open)
                {
                    view.trigger_sample_with_reschedule(false, cx);
                }
                cx.notify();
            });
        })
        .detach();
    }

    fn active_ring(&self) -> &SampleRingBuffer<ResourceSample> {
        match self.mode {
            MonitorMode::Local => &self.local_samples,
            MonitorMode::Remote => &self.remote_samples,
        }
    }
}

impl Render for ResourceMonitorView {
    fn render(&mut self, _: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        let lang = self.lang;
        let ring = self.active_ring();
        let latest = ring.latest().cloned().unwrap_or_default();

        let cpu_series: Vec<f32> = ring.iter().map(|s| s.cpu_percent).collect();
        let mem_series: Vec<f32> = ring
            .iter()
            .map(|s| safe_percent(s.mem_used_bytes, s.mem_total_bytes))
            .collect();
        let rx_series: Vec<f32> = ring.iter().map(|s| s.net_rx_bytes_per_sec as f32).collect();
        let tx_series: Vec<f32> = ring.iter().map(|s| s.net_tx_bytes_per_sec as f32).collect();
        let disk_r_series: Vec<f32> = ring
            .iter()
            .map(|s| s.disk_read_bytes_per_sec as f32)
            .collect();
        let disk_w_series: Vec<f32> = ring
            .iter()
            .map(|s| s.disk_write_bytes_per_sec as f32)
            .collect();

        let net_max = compute_rate_ceiling(&rx_series, &tx_series, 64.0 * 1024.0);
        let disk_max = compute_rate_ceiling(&disk_r_series, &disk_w_series, 1024.0 * 1024.0);

        let mem_pct = safe_percent(latest.mem_used_bytes, latest.mem_total_bytes);
        let swap_pct = safe_percent(latest.swap_used_bytes, latest.swap_total_bytes);
        let disk_pct = safe_percent(latest.disk_used_bytes, latest.disk_total_bytes);

        let has_remote = self.remote_target.is_some();
        let remote_label = self
            .remote_target
            .as_ref()
            .map(|t| t.host.label.clone())
            .unwrap_or_else(|| tr(lang, "monitor.no_ssh_host").into());

        let cpu_card = metric_chart_card(
            AppIcon::Cpu,
            tr(lang, "monitor.cpu"),
            format!("{:.1}%", latest.cpu_percent),
            format!(
                "{} {} · {}",
                ring.len(),
                tr(lang, "monitor.samples_unit"),
                tr(lang, "monitor.interval_1_5s")
            ),
            vec![(cpu_series, 100.0, theme::accent())],
        );
        let mem_card = metric_chart_card(
            AppIcon::MemoryStick,
            tr(lang, "monitor.memory"),
            format!("{mem_pct:.1}%"),
            format!(
                "{} / {} · {} {} / {} ({swap_pct:.0}%)",
                format_bytes(latest.mem_used_bytes),
                format_bytes(latest.mem_total_bytes),
                tr(lang, "monitor.swap_label"),
                format_bytes(latest.swap_used_bytes),
                format_bytes(latest.swap_total_bytes),
            ),
            vec![(mem_series, 100.0, theme::green())],
        );
        let net_card = metric_chart_card(
            AppIcon::Network,
            tr(lang, "monitor.network"),
            format!(
                "↓ {}  ↑ {}",
                format_rate(latest.net_rx_bytes_per_sec),
                format_rate(latest.net_tx_bytes_per_sec),
            ),
            format!(
                "{} {}/s",
                tr(lang, "monitor.peak_scale"),
                format_bytes(net_max as u64)
            ),
            vec![
                (rx_series, net_max, theme::green()),
                (tx_series, net_max, theme::amber()),
            ],
        );
        let disk_card = metric_chart_card(
            AppIcon::HardDrive,
            tr(lang, "monitor.disk"),
            format!(
                "{} {}  {} {}",
                tr(lang, "monitor.disk_read_short"),
                format_rate(latest.disk_read_bytes_per_sec),
                tr(lang, "monitor.disk_write_short"),
                format_rate(latest.disk_write_bytes_per_sec),
            ),
            format!(
                "{} {} / {} ({disk_pct:.1}%)",
                tr(lang, "monitor.root_fs"),
                format_bytes(latest.disk_used_bytes),
                format_bytes(latest.disk_total_bytes),
            ),
            vec![
                (disk_r_series, disk_max, theme::accent()),
                (disk_w_series, disk_max, theme::amber()),
            ],
        );

        let charts_container = if self.compact {
            div()
                .flex()
                .flex_col()
                .gap_3()
                .child(cpu_card)
                .child(mem_card)
                .child(net_card)
                .child(disk_card)
        } else {
            div()
                .grid()
                .grid_cols(2)
                .gap_4()
                .child(cpu_card)
                .child(mem_card)
                .child(net_card)
                .child(disk_card)
        };

        let header_controls = div()
            .flex()
            .items_center()
            .gap_2()
            .flex_wrap()
            .child(icon_badge(
                if self.mode == MonitorMode::Local {
                    AppIcon::HardDrive
                } else {
                    AppIcon::Server
                },
                if self.mode == MonitorMode::Local {
                    tr(lang, "monitor.local").to_owned()
                } else {
                    format!("{} · {remote_label}", tr(lang, "monitor.remote"))
                },
                if self.mode == MonitorMode::Local {
                    theme::green()
                } else {
                    theme::accent()
                },
            ))
            .child(
                segmented_group(COMPACT_HEIGHT + 2.)
                    .child(
                        segment_item(
                            "mon-local",
                            Some(AppIcon::HardDrive),
                            tr(lang, "monitor.local").to_owned(),
                            self.mode == MonitorMode::Local,
                            theme::accent(),
                        )
                        .on_click(cx.listener(|this, _, _, cx| {
                            this.set_mode(MonitorMode::Local, cx);
                        })),
                    )
                    .child(
                        segment_item(
                            "mon-remote",
                            Some(AppIcon::Server),
                            tr(lang, "monitor.remote").to_owned(),
                            self.mode == MonitorMode::Remote,
                            theme::accent(),
                        )
                        .when(!has_remote && self.mode != MonitorMode::Remote, |b| {
                            b.text_color(theme::muted())
                        })
                        .on_click(cx.listener(|this, _, _, cx| {
                            this.set_mode(MonitorMode::Remote, cx);
                        })),
                    ),
            )
            .child(
                compact_icon_button(
                    "mon-pause",
                    if self.paused {
                        AppIcon::Play
                    } else {
                        AppIcon::Pause
                    },
                    if self.paused {
                        tr(lang, "monitor.resume").to_owned()
                    } else {
                        tr(lang, "monitor.pause").to_owned()
                    },
                )
                .on_click(cx.listener(|this, _, _, cx| {
                    this.paused = !this.paused;
                    if !this.paused {
                        this.trigger_sample(cx);
                    }
                    cx.notify();
                })),
            )
            .child(
                compact_icon_button(
                    "mon-refresh",
                    AppIcon::RefreshCw,
                    tr(lang, "common.refresh").to_owned(),
                )
                .on_click(cx.listener(|this, _, _, cx| {
                    this.trigger_sample(cx);
                })),
            )
            .child(
                compact_primary_button(
                    "mon-processes",
                    AppIcon::Cpu,
                    tr(lang, "process.title").to_owned(),
                )
                .on_click(cx.listener(|this, _, _, cx| {
                    this.open_processes_modal(cx);
                })),
            );

        let header = if self.compact {
            div()
                .flex()
                .items_center()
                .justify_between()
                .gap_2p5()
                .flex_wrap()
                .px_4()
                .py_3()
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
                                .child(icon(AppIcon::Activity, 16.)),
                        )
                        .child(
                            div()
                                .text_sm()
                                .font_weight(gpui::FontWeight::SEMIBOLD)
                                .child(tr(lang, "monitor.title").to_owned()),
                        ),
                )
                .child(header_controls)
        } else {
            div()
                .flex()
                .items_center()
                .justify_between()
                .gap_4()
                .flex_wrap()
                .px_6()
                .py_5()
                .border_b_1()
                .border_color(theme::border())
                .child(page_header(
                    AppIcon::Activity,
                    tr(lang, "monitor.title").to_owned(),
                    tr(lang, "monitor.subtitle").to_owned(),
                ))
                .child(header_controls)
        };

        div()
            .id("resource-monitor-root")
            .relative()
            .size_full()
            .min_w_0()
            .min_h_0()
            .flex()
            .flex_col()
            .bg(theme::background())
            .child(header)
            .when_some(self.last_error.as_ref(), |el, err| {
                el.child(
                    div()
                        .mx_6()
                        .mt_4()
                        .flex()
                        .items_center()
                        .gap_2()
                        .px_3()
                        .py_2()
                        .rounded_md()
                        .bg(theme::red_soft())
                        .border_1()
                        .border_color(theme::red().opacity(0.45))
                        .text_xs()
                        .text_color(theme::red())
                        .child(icon(AppIcon::TriangleAlert, 14.))
                        .child(err.clone()),
                )
            })
            .child(
                div()
                    .id("monitor-cards-scroll")
                    .px_6()
                    .py_5()
                    .flex_1()
                    .min_h_0()
                    .overflow_y_scroll()
                    .flex()
                    .flex_col()
                    .gap_4()
                    .child(charts_container)
                    .child(
                        div()
                            .p_4()
                            .rounded_xl()
                            .bg(theme::panel())
                            .border_1()
                            .border_color(theme::border())
                            .flex()
                            .flex_col()
                            .gap_3()
                            .child(usage_bar_row(
                                tr(lang, "monitor.ram_label"),
                                mem_pct,
                                format!(
                                    "{} / {}",
                                    format_bytes(latest.mem_used_bytes),
                                    format_bytes(latest.mem_total_bytes),
                                ),
                                theme::green(),
                            ))
                            .child(usage_bar_row(
                                tr(lang, "monitor.swap_label"),
                                swap_pct,
                                format!(
                                    "{} / {}",
                                    format_bytes(latest.swap_used_bytes),
                                    format_bytes(latest.swap_total_bytes),
                                ),
                                theme::amber(),
                            ))
                            .child(usage_bar_row(
                                tr(lang, "monitor.disk_label"),
                                disk_pct,
                                format!(
                                    "{} / {}",
                                    format_bytes(latest.disk_used_bytes),
                                    format_bytes(latest.disk_total_bytes),
                                ),
                                theme::accent(),
                            )),
                    ),
            )
            .when(self.processes_modal_open, |root| {
                root.child(self.process_modal.clone())
            })
    }
}

fn metric_chart_card(
    kind: AppIcon,
    title: &str,
    primary_value: impl Into<SharedString>,
    subtitle: impl Into<SharedString>,
    series: Vec<(Vec<f32>, f32, gpui::Hsla)>,
) -> gpui::Div {
    div()
        .flex_1()
        .min_w_0()
        .p_4()
        .rounded_xl()
        .bg(theme::panel())
        .border_1()
        .border_color(theme::border())
        .flex()
        .flex_col()
        .gap_2()
        .child(
            div()
                .flex()
                .items_center()
                .justify_between()
                .gap_2()
                .child(
                    div()
                        .flex()
                        .items_center()
                        .gap_1p5()
                        .text_xs()
                        .text_color(theme::muted())
                        .child(div().text_color(theme::accent()).child(icon(kind, 14.)))
                        .child(title.to_owned()),
                )
                .child(
                    div()
                        .text_base()
                        .font_weight(gpui::FontWeight::SEMIBOLD)
                        .text_color(theme::text())
                        .child(primary_value.into()),
                ),
        )
        .child(
            div()
                .text_xs()
                .text_color(theme::muted())
                .truncate()
                .child(subtitle.into()),
        )
        .child(
            div()
                .h(px(110.))
                .w_full()
                .rounded_md()
                .bg(theme::background())
                .border_1()
                .border_color(theme::border())
                .overflow_hidden()
                .child(
                    canvas(
                        move |_, _, _| (),
                        move |bounds, _, window, _| {
                            paint_sparkline_chart(bounds, &series, window);
                        },
                    )
                    .size_full(),
                ),
        )
}

fn usage_bar_row(label: &str, percent: f32, detail: String, color: gpui::Hsla) -> gpui::Div {
    let clamped = percent.clamp(0.0, 100.0);
    div()
        .flex()
        .flex_col()
        .gap_1()
        .child(
            div()
                .flex()
                .items_center()
                .justify_between()
                .text_xs()
                .child(div().text_color(theme::text()).child(label.to_owned()))
                .child(
                    div()
                        .text_color(theme::muted())
                        .child(format!("{detail} ({clamped:.1}%)")),
                ),
        )
        .child(
            div()
                .h(px(7.))
                .w_full()
                .rounded_full()
                .bg(theme::background())
                .overflow_hidden()
                .child(
                    div()
                        .h_full()
                        .w(gpui::relative(clamped / 100.0))
                        .rounded_full()
                        .bg(color),
                ),
        )
}

fn paint_sparkline_chart(
    bounds: Bounds<Pixels>,
    series: &[(Vec<f32>, f32, gpui::Hsla)],
    window: &mut Window,
) {
    let pad = px(6.);
    if bounds.size.width <= pad * 2.0 || bounds.size.height <= pad * 2.0 {
        return;
    }
    let plot = Bounds::new(
        bounds.origin + point(pad, pad),
        size(
            bounds.size.width - pad * 2.0,
            bounds.size.height - pad * 2.0,
        ),
    );

    // 水平网格参考线 (25%, 50%, 75%)
    for frac in [0.25f32, 0.5, 0.75] {
        let y = plot.top() + plot.size.height * frac;
        window.paint_quad(fill(
            Bounds::new(point(plot.left(), y), size(plot.size.width, px(1.))),
            theme::border().opacity(0.45),
        ));
    }

    for (values, max_val, color) in series {
        let norm = normalize_series_points(values, *max_val);
        if norm.is_empty() {
            continue;
        }
        let coords: Vec<Point<Pixels>> = norm
            .into_iter()
            .map(|(xn, yn)| {
                point(
                    plot.left() + plot.size.width * xn,
                    plot.bottom() - plot.size.height * yn,
                )
            })
            .collect();

        if coords.len() == 1 {
            let dot = Bounds::new(coords[0] - point(px(2.5), px(2.5)), size(px(5.), px(5.)));
            window.paint_quad(fill(dot, *color).corner_radii(px(2.5)));
            continue;
        }

        // 填充渐变近似区域
        let mut area = PathBuilder::fill();
        area.move_to(point(coords[0].x, plot.bottom()));
        for pt in &coords {
            area.line_to(*pt);
        }
        area.line_to(point(coords[coords.len() - 1].x, plot.bottom()));
        area.close();
        if let Ok(path) = area.build() {
            window.paint_path(path, color.opacity(0.16));
        }

        // 折线主路径
        let mut stroke = PathBuilder::stroke(px(1.8));
        stroke.move_to(coords[0]);
        for pt in &coords[1..] {
            stroke.line_to(*pt);
        }
        if let Ok(path) = stroke.build() {
            window.paint_path(path, *color);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ring_buffer_evicts_oldest_beyond_capacity() {
        let mut ring = SampleRingBuffer::new(3);
        assert!(ring.is_empty());
        ring.push(10);
        ring.push(20);
        ring.push(30);
        assert_eq!(ring.len(), 3);
        ring.push(40);
        assert_eq!(ring.len(), 3);
        let collected: Vec<_> = ring.iter().copied().collect();
        assert_eq!(collected, vec![20, 30, 40]);
        assert_eq!(ring.latest(), Some(&40));
    }

    #[test]
    fn chart_normalization_and_rate_ceiling_handle_edges() {
        assert!(normalize_series_points(&[], 100.0).is_empty());
        assert_eq!(normalize_series_points(&[50.0], 100.0), vec![(1.0, 0.5)]);
        let pts = normalize_series_points(&[0.0, 50.0, 150.0, f32::NAN], 100.0);
        assert_eq!(pts.len(), 4);
        assert!((pts[0].0 - 0.0).abs() < 1e-4 && (pts[0].1 - 0.0).abs() < 1e-4);
        assert!((pts[1].1 - 0.5).abs() < 1e-4);
        assert!((pts[2].1 - 1.0).abs() < 1e-4);
        assert!((pts[3].1 - 0.0).abs() < 1e-4);

        assert_eq!(compute_rate_ceiling(&[0.0], &[0.0], 1024.0), 1024.0);
        assert!((compute_rate_ceiling(&[1000.0], &[2000.0], 100.0) - 2300.0).abs() < 1e-2);
        assert_eq!(safe_percent(50, 0), 0.0);
        assert!((safe_percent(512, 1024) - 50.0).abs() < 1e-3);
    }

    #[test]
    fn process_sorting_and_filtering_work_correctly() {
        let mut procs = vec![
            RemoteProcess {
                pid: 20,
                user: "www".into(),
                cpu_percent: 5.0,
                mem_percent: 2.0,
                rss_kb: 1024,
                command: "nginx: worker".into(),
            },
            RemoteProcess {
                pid: 10,
                user: "root".into(),
                cpu_percent: 45.2,
                mem_percent: 10.0,
                rss_kb: 4096,
                command: "/usr/bin/python3 server.py".into(),
            },
            RemoteProcess {
                pid: 15,
                user: "alice".into(),
                cpu_percent: 45.2,
                mem_percent: 12.0,
                rss_kb: 8192,
                command: "cargo build".into(),
            },
        ];
        sort_processes_by_cpu_desc(&mut procs);
        assert_eq!(
            procs.iter().map(|p| p.pid).collect::<Vec<_>>(),
            vec![15, 10, 20]
        );

        let by_user = filter_processes(&procs, "ROOT");
        assert_eq!(by_user.len(), 1);
        assert_eq!(by_user[0].pid, 10);

        let by_pid = filter_processes(&procs, "15");
        assert_eq!(by_pid.len(), 1);
        assert_eq!(by_pid[0].pid, 15);

        let by_cmd = filter_processes(&procs, "nginx");
        assert_eq!(by_cmd.len(), 1);
        assert_eq!(by_cmd[0].pid, 20);
    }

    #[test]
    fn byte_and_rate_formatting_is_human_readable() {
        assert_eq!(format_bytes(512), "512 B");
        assert_eq!(format_bytes(2048), "2.0 KB");
        assert_eq!(format_rate(1_048_576), "1.0 MB/s");
    }

    fn key_a() -> MonitorTargetKey {
        MonitorTargetKey {
            host_id: "host-a".into(),
            address: "10.0.0.1".into(),
            port: 22,
            username: "root".into(),
        }
    }

    fn key_b() -> MonitorTargetKey {
        MonitorTargetKey {
            host_id: "host-b".into(),
            address: "10.0.0.2".into(),
            port: 22,
            username: "ops".into(),
        }
    }

    fn sample_proc(pid: u32, cmd: &str) -> RemoteProcess {
        RemoteProcess {
            pid,
            user: "root".into(),
            cpu_percent: 25.0,
            mem_percent: 5.0,
            rss_kb: 4096,
            command: cmd.into(),
        }
    }

    #[test]
    fn m02_late_sample_from_host_a_is_dropped_after_switching_to_host_b() {
        let mut coord = RemoteSampleCoordinator::default();
        let mut modal = ProcessModalGuard::default();

        assert!(coord.switch_target(Some(key_a()), true));
        let gen_a = coord.target_generation;
        modal.set_target(gen_a, Some(key_a()));

        let (sample_gen_a, sample_key_a) = coord.begin_sample(false).unwrap();
        // 在 A 采样尚未返回时切到主机 B
        assert!(coord.switch_target(Some(key_b()), true));
        let gen_b = coord.target_generation;
        assert_ne!(gen_a, gen_b);
        modal.set_target(gen_b, Some(key_b()));

        // A 的迟到采样返回：必须被丢弃且触发 B 的补采
        let (accept_a, followup_b) = coord.finish_sample(sample_gen_a, &sample_key_a);
        assert!(!accept_a, "stale host A sample must be dropped");
        assert!(
            followup_b,
            "switching host while sampling in flight must trigger immediate resample for B"
        );

        // 即使错误尝试以旧代际写入弹窗，也必须被拒绝
        assert!(!modal.set_processes(sample_gen_a, vec![sample_proc(42, "host-a-daemon")]));
        assert!(modal.processes.is_empty());

        // 同地址但端口或用户名变化也必须视为目标切换
        let key_b_alt_user = MonitorTargetKey {
            username: "deploy".into(),
            ..key_b()
        };
        assert!(coord.switch_target(Some(key_b_alt_user), true));
    }

    #[test]
    fn m02_pending_kill_from_host_a_is_rejected_after_switching_to_host_b() {
        let mut modal = ProcessModalGuard::default();
        modal.set_target(10, Some(key_a()));
        assert!(modal.set_processes(10, vec![sample_proc(999, "a-worker")]));

        let stale_pending = PendingKill {
            process: sample_proc(999, "a-worker"),
            target_generation: 10,
            target_key: key_a(),
            host_label: "Host A".into(),
        };

        // 切到主机 B 并收到 B 上同名同 PID 的进程
        modal.set_target(11, Some(key_b()));
        assert!(modal.processes.is_empty());
        assert!(modal.set_processes(11, vec![sample_proc(999, "b-postgres")]));

        // 使用携带 A 代际/主机的 PendingKill 尝试在 B 激活时执行 kill：必须被硬拦截
        assert!(
            modal.begin_kill(&stale_pending).is_err(),
            "stale PendingKill bound to host A must never execute against host B"
        );
        assert!(!modal.killing);
    }

    #[test]
    fn m02_inflight_kill_callback_from_host_a_does_not_mutate_host_b_state() {
        let mut modal = ProcessModalGuard::default();
        modal.set_target(20, Some(key_a()));
        assert!(modal.set_processes(20, vec![sample_proc(777, "a-job")]));

        let pending_a = PendingKill {
            process: sample_proc(777, "a-job"),
            target_generation: 20,
            target_key: key_a(),
            host_label: "Host A".into(),
        };
        let (kill_gen, kill_key, pid) = modal.begin_kill(&pending_a).unwrap();
        assert_eq!(pid, 777);

        // kill 在途期间切到主机 B，且 B 也有 PID 777
        modal.set_target(21, Some(key_b()));
        assert!(modal.set_processes(21, vec![sample_proc(777, "b-critical-db")]));

        // A 的 kill 异步回调迟到返回：绝不能删除 B 列表中 PID 777 或污染 B 状态栏
        let applied = modal.finish_kill(kill_gen, &kill_key, 777, true, "killed 777".into());
        assert!(
            !applied,
            "stale kill completion from host A must be ignored"
        );
        assert_eq!(modal.processes.len(), 1);
        assert_eq!(modal.processes[0].command, "b-critical-db");
        assert!(modal.status_message.is_none());
    }
}
