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

/// 远程 SSH 监控目标参数。
#[derive(Clone)]
pub struct RemoteMonitorTarget {
    pub host: Host,
    pub options: SshOptions,
    pub askpass: Option<AskpassSecret>,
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

#[derive(Clone)]
struct PendingKill {
    process: RemoteProcess,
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
    processes: Vec<RemoteProcess>,
    target: Option<RemoteMonitorTarget>,
    search: Option<Entity<InputState>>,
    pending_kill: Option<PendingKill>,
    killing: bool,
    status_message: Option<(String, bool)>,
    on_close: Option<CloseCallback>,
    on_refresh_requested: Option<RefreshCallback>,
}

impl RemoteProcessModal {
    pub fn new(lang: Lang) -> Self {
        Self {
            lang,
            last_placeholder_lang: lang,
            processes: Vec::new(),
            target: None,
            search: None,
            pending_kill: None,
            killing: false,
            status_message: None,
            on_close: None,
            on_refresh_requested: None,
        }
    }

    pub fn set_language(&mut self, lang: Lang, cx: &mut Context<Self>) {
        self.lang = lang;
        cx.notify();
    }

    pub fn set_target(&mut self, target: Option<RemoteMonitorTarget>, cx: &mut Context<Self>) {
        self.target = target;
        self.pending_kill = None;
        cx.notify();
    }

    pub fn set_processes(&mut self, mut processes: Vec<RemoteProcess>, cx: &mut Context<Self>) {
        sort_processes_by_cpu_desc(&mut processes);
        self.processes = processes;
        cx.notify();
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

    fn execute_kill(&mut self, pid: u32, signal: RemoteSignal, cx: &mut Context<Self>) {
        let Some(target) = self.target.clone() else {
            self.status_message = Some((tr(self.lang, "monitor.unavailable").into(), true));
            self.pending_kill = None;
            cx.notify();
            return;
        };
        if self.killing {
            return;
        }
        self.killing = true;
        self.pending_kill = None;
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
                view.killing = false;
                match outcome {
                    Ok(()) => {
                        view.status_message = Some((
                            format!("{} (PID {pid})", tr(lang, "process.kill_success")),
                            false,
                        ));
                        view.processes.retain(|p| p.pid != pid);
                        if let Some(cb) = view.on_refresh_requested.clone() {
                            cb(cx);
                        }
                    }
                    Err(err) => {
                        view.status_message = Some((
                            format!("{}: {err:#}", tr(lang, "process.kill_failed")),
                            true,
                        ));
                    }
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
        let filtered: Vec<RemoteProcess> = filter_processes(&self.processes, &query)
            .into_iter()
            .cloned()
            .collect();

        let lang = self.lang;
        let has_target = self.target.is_some();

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
                        div().w_full().child(
                            Input::new(&search_entity)
                                .prefix(
                                    div()
                                        .text_color(theme::muted())
                                        .child(icon(AppIcon::Search, 14.)),
                                )
                                .cleanable(true),
                        ),
                    )
                    .when_some(self.status_message.as_ref(), |el, (msg, is_err)| {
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
                    .when_some(self.pending_kill.as_ref(), |el, pending| {
                        let pid = pending.process.pid;
                        let cmd = pending.process.command.clone();
                        let user = pending.process.user.clone();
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
                                            "{} PID {pid} ({user})",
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
                                                    this.pending_kill = None;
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
                                                    this.execute_kill(pid, RemoteSignal::Term, cx);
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
                                                    this.execute_kill(pid, RemoteSignal::Kill, cx);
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
                                                    this.status_message = Some((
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
                                                    this.pending_kill = Some(PendingKill {
                                                        process: proc_for_kill.clone(),
                                                    });
                                                    cx.notify();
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
    remote_target: Option<RemoteMonitorTarget>,
    local_sampler: Arc<Mutex<LocalMonitorSampler>>,
    remote_sampler: Arc<Mutex<RemoteMonitorSampler>>,
    sampling_in_flight: bool,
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
                    view.trigger_sample(cx);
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
            remote_target: None,
            local_sampler: Arc::new(Mutex::new(LocalMonitorSampler::new())),
            remote_sampler: Arc::new(Mutex::new(RemoteMonitorSampler::new())),
            sampling_in_flight: false,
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
        self.trigger_sample(cx);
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
        let changed = match (&self.remote_target, &host) {
            (Some(prev), Some(next)) => {
                prev.host.id != next.id || prev.host.address != next.address
            }
            (None, None) => false,
            _ => true,
        };
        self.remote_target = host.map(|h| RemoteMonitorTarget {
            host: h,
            options,
            askpass,
        });
        if changed {
            self.remote_samples.clear();
            self.remote_processes.clear();
            if let Ok(mut sampler) = self.remote_sampler.lock() {
                sampler.reset();
            }
        }
        if self.remote_target.is_none() && self.mode == MonitorMode::Remote {
            self.mode = MonitorMode::Local;
        }
        let target_clone = self.remote_target.clone();
        self.process_modal
            .update(cx, |modal, cx| modal.set_target(target_clone, cx));
        if self.visible && self.mode == MonitorMode::Remote {
            self.trigger_sample(cx);
        }
        cx.notify();
    }

    pub fn open_processes_modal(&mut self, cx: &mut Context<Self>) {
        self.processes_modal_open = true;
        let procs = self.remote_processes.clone();
        self.process_modal
            .update(cx, |modal, cx| modal.set_processes(procs, cx));
        if self.remote_target.is_some() {
            self.trigger_sample(cx);
        }
        cx.notify();
    }

    pub fn close_processes_modal(&mut self, cx: &mut Context<Self>) {
        self.processes_modal_open = false;
        cx.notify();
    }

    pub fn trigger_sample(&mut self, cx: &mut Context<Self>) {
        if self.sampling_in_flight {
            return;
        }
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

        self.sampling_in_flight = true;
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
                view.sampling_in_flight = false;
                match result {
                    Ok((local_sample, remote_data)) => {
                        view.last_error = None;
                        if let Some(sample) = local_sample {
                            view.local_samples.push(sample);
                        }
                        if let Some((sample, mut procs)) = remote_data {
                            view.remote_samples.push(sample);
                            sort_processes_by_cpu_desc(&mut procs);
                            view.remote_processes = procs.clone();
                            view.process_modal
                                .update(cx, |modal, cx| modal.set_processes(procs, cx));
                        }
                    }
                    Err(err) => {
                        view.last_error = Some(format!("{err:#}"));
                    }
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
}
