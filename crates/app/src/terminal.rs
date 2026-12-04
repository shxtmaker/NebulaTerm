#[path = "highlight.rs"]
pub mod highlight;
#[path = "monitor_ui.rs"]
pub mod monitor_ui;
#[path = "twemoji.rs"]
pub mod twemoji;

use crate::{
    icons::{AppIcon, icon},
    theme,
    widgets::icon_badge,
};
use anyhow::{Context as _, Result, bail};
use core_model::i18n::{Lang, tr};
use gpui::{prelude::*, *};
use ssh_transport::{
    PendingHostKeyPrompt, SerialSession, TelnetSession, TerminalSession, TerminalViewport,
    ViewportCell, ZmodemDirection, ZmodemEvent,
};
use std::{
    collections::VecDeque,
    fs::{File, OpenOptions},
    io::{BufWriter, Write},
    ops::Range,
    path::{Path, PathBuf},
    rc::Rc,
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};
use zeroize::Zeroize;

const FONT: &str = "Consolas";
const QUEUE_SETTLE_BRACKETED: Duration = Duration::from_millis(200);
const QUEUE_SETTLE_PROMPT: Duration = Duration::from_millis(450);
type CellPosition = (u16, u16);

struct TerminalKeyBindings;
impl Global for TerminalKeyBindings {}

/// 统一封装多协议终端后端（OpenSSH/本地 PTY、串口、Telnet）。
#[allow(dead_code)]
pub enum TerminalBackend {
    Pty(TerminalSession),
    Serial(SerialSession),
    Telnet(TelnetSession),
    #[cfg(test)]
    Capture(std::sync::Arc<std::sync::Mutex<Vec<u8>>>),
}

#[allow(dead_code)]
impl TerminalBackend {
    pub fn protocol_label(&self) -> &'static str {
        match self {
            Self::Pty(_) => "SSH / PTY",
            Self::Serial(_) => "Serial",
            Self::Telnet(_) => "Telnet",
            #[cfg(test)]
            Self::Capture(_) => "Test Capture",
        }
    }

    pub fn localized_protocol_label(&self, lang: Lang) -> &'static str {
        match self {
            Self::Pty(_) => tr(lang, "terminal.proto_ssh_pty"),
            Self::Serial(_) => tr(lang, "terminal.proto_serial"),
            Self::Telnet(_) => tr(lang, "terminal.proto_telnet"),
            #[cfg(test)]
            Self::Capture(_) => "Test Capture",
        }
    }

    pub fn supports_zmodem(&self) -> bool {
        matches!(self, Self::Pty(_))
    }

    pub fn write(&mut self, bytes: &[u8]) -> Result<()> {
        match self {
            Self::Pty(s) => s.write(bytes),
            Self::Serial(s) => s.write(bytes),
            Self::Telnet(s) => s.write(bytes),
            #[cfg(test)]
            Self::Capture(sink) => {
                sink.lock().unwrap().extend_from_slice(bytes);
                Ok(())
            }
        }
    }

    pub fn resize(&mut self, rows: u16, cols: u16) -> Result<()> {
        match self {
            Self::Pty(s) => s.resize(rows, cols),
            Self::Serial(s) => s.resize(rows, cols),
            Self::Telnet(s) => s.resize(rows, cols),
            #[cfg(test)]
            Self::Capture(_) => Ok(()),
        }
    }

    pub fn generation(&self) -> u64 {
        match self {
            Self::Pty(s) => s.generation(),
            Self::Serial(s) => s.generation(),
            Self::Telnet(s) => s.generation(),
            #[cfg(test)]
            Self::Capture(_) => 0,
        }
    }

    pub fn viewport(&self) -> TerminalViewport {
        match self {
            Self::Pty(s) => s.viewport(),
            Self::Serial(s) => s.viewport(),
            Self::Telnet(s) => s.viewport(),
            #[cfg(test)]
            Self::Capture(_) => TerminalViewport::empty(24, 80),
        }
    }

    pub fn viewport_if_changed(&self, last_generation: u64) -> Option<TerminalViewport> {
        match self {
            Self::Pty(s) => s.viewport_if_changed(last_generation),
            Self::Serial(s) => s.viewport_if_changed(last_generation),
            Self::Telnet(s) => s.viewport_if_changed(last_generation),
            #[cfg(test)]
            Self::Capture(_) => None,
        }
    }

    pub fn contents(&self) -> String {
        match self {
            Self::Pty(s) => s.contents(),
            Self::Serial(s) => s.contents(),
            Self::Telnet(s) => s.contents(),
            #[cfg(test)]
            Self::Capture(sink) => String::from_utf8_lossy(&sink.lock().unwrap()).into_owned(),
        }
    }

    pub fn selection_contents(&self, start: (u16, u16), end: (u16, u16)) -> String {
        match self {
            Self::Pty(s) => s.selection_contents(start, end),
            Self::Serial(s) => s.selection_contents(start, end),
            Self::Telnet(s) => s.selection_contents(start, end),
            #[cfg(test)]
            Self::Capture(_) => String::new(),
        }
    }

    pub fn scroll(&mut self, delta: isize) -> usize {
        match self {
            Self::Pty(s) => s.scroll(delta),
            Self::Serial(s) => s.scroll(delta),
            Self::Telnet(s) => s.scroll(delta),
            #[cfg(test)]
            Self::Capture(_) => 0,
        }
    }

    pub fn scroll_to_bottom(&mut self) {
        match self {
            Self::Pty(s) => s.scroll_to_bottom(),
            Self::Serial(s) => s.scroll_to_bottom(),
            Self::Telnet(s) => s.scroll_to_bottom(),
            #[cfg(test)]
            Self::Capture(_) => {}
        }
    }

    pub fn is_finished(&mut self) -> bool {
        match self {
            Self::Pty(s) => s.is_finished(),
            Self::Serial(s) => s.is_finished(),
            Self::Telnet(s) => s.is_finished(),
            #[cfg(test)]
            Self::Capture(_) => false,
        }
    }

    pub fn close(&mut self) -> Result<()> {
        match self {
            Self::Pty(s) => s.close(),
            Self::Serial(s) => s.close(),
            Self::Telnet(s) => s.close(),
            #[cfg(test)]
            Self::Capture(_) => Ok(()),
        }
    }

    pub fn take_raw_output(&self) -> Vec<u8> {
        match self {
            Self::Pty(s) => s.take_raw_output(),
            Self::Serial(s) => s.take_raw_output(),
            Self::Telnet(s) => s.take_raw_output(),
            #[cfg(test)]
            Self::Capture(_) => Vec::new(),
        }
    }

    pub fn set_zmodem_download_dir(&self, dir: Option<PathBuf>) {
        if let Self::Pty(s) = self {
            s.set_zmodem_download_dir(dir);
        }
    }

    pub fn take_zmodem_events(&self) -> Vec<ZmodemEvent> {
        match self {
            Self::Pty(s) => s.take_zmodem_events(),
            Self::Serial(_) | Self::Telnet(_) => Vec::new(),
            #[cfg(test)]
            Self::Capture(_) => Vec::new(),
        }
    }

    pub fn accept_zmodem_receive(&mut self, download_dir: PathBuf) -> Result<()> {
        match self {
            Self::Pty(s) => s.accept_zmodem_receive(download_dir),
            Self::Serial(_) | Self::Telnet(_) => {
                bail!("ZMODEM is only supported on SSH / PTY terminal sessions")
            }
            #[cfg(test)]
            Self::Capture(_) => bail!("ZMODEM is not supported on test capture backend"),
        }
    }

    pub fn start_zmodem_send(&mut self, files: Vec<PathBuf>) -> Result<()> {
        match self {
            Self::Pty(s) => s.start_zmodem_send(files),
            Self::Serial(_) | Self::Telnet(_) => {
                bail!("ZMODEM is only supported on SSH / PTY terminal sessions")
            }
            #[cfg(test)]
            Self::Capture(_) => bail!("ZMODEM is not supported on test capture backend"),
        }
    }

    pub fn cancel_zmodem(&mut self) -> Result<()> {
        match self {
            Self::Pty(s) => s.cancel_zmodem(),
            Self::Serial(_) | Self::Telnet(_) => Ok(()),
            #[cfg(test)]
            Self::Capture(_) => Ok(()),
        }
    }

    pub fn take_host_key_prompt(&self) -> Option<PendingHostKeyPrompt> {
        match self {
            Self::Pty(s) => s.take_host_key_prompt(),
            Self::Serial(_) | Self::Telnet(_) => None,
            #[cfg(test)]
            Self::Capture(_) => None,
        }
    }
}

/// 终端内联 ZMODEM 传输横幅状态。
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ZmodemUiState {
    OfferReceive,
    OfferSend,
    Transferring {
        direction: ZmodemDirection,
        filename: String,
        transferred_bytes: u64,
        total_bytes: Option<u64>,
    },
    Completed {
        direction: ZmodemDirection,
        filename: String,
        transferred_bytes: u64,
    },
    Failed {
        direction: ZmodemDirection,
        error: String,
    },
}

impl ZmodemUiState {
    pub fn apply_event(current: Option<Self>, event: ZmodemEvent) -> Option<Self> {
        match event {
            ZmodemEvent::OfferReceive => Some(Self::OfferReceive),
            ZmodemEvent::OfferSend => Some(Self::OfferSend),
            ZmodemEvent::Started {
                direction,
                filename,
                total_bytes,
            } => Some(Self::Transferring {
                direction,
                filename,
                transferred_bytes: 0,
                total_bytes,
            }),
            ZmodemEvent::Progress {
                direction,
                filename,
                transferred_bytes,
                total_bytes,
            } => Some(Self::Transferring {
                direction,
                filename,
                transferred_bytes,
                total_bytes,
            }),
            ZmodemEvent::Completed {
                direction,
                filename,
                transferred_bytes,
            } => Some(Self::Completed {
                direction,
                filename,
                transferred_bytes,
            }),
            ZmodemEvent::Failed { direction, error } => Some(Self::Failed { direction, error }),
            ZmodemEvent::Cancelled => {
                let _ = current;
                None
            }
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum StripState {
    Ground,
    Escape,
    Csi,
    Osc,
    OscEscape,
    StringSeq,
    StringEscape,
}

/// 跨分片状态机：剥离终端输出中的 ANSI/VT 转义序列并规范化换行，产出干净的 UTF-8 文本。
#[derive(Debug)]
pub struct AnsiStripper {
    state: StripState,
    utf8_pending: Vec<u8>,
}

impl Default for AnsiStripper {
    fn default() -> Self {
        Self {
            state: StripState::Ground,
            utf8_pending: Vec::new(),
        }
    }
}

impl AnsiStripper {
    pub fn new() -> Self {
        Self::default()
    }

    /// 喂入一段原始输出字节，返回已剥离控制序列的干净 UTF-8 文本。
    pub fn push_bytes(&mut self, input: &[u8]) -> String {
        let mut clean_bytes = Vec::with_capacity(input.len());
        for &b in input {
            match self.state {
                StripState::Ground => match b {
                    0x1B => self.state = StripState::Escape,
                    b'\r' => {} // 忽略 CR，保留 LF，兼容 CRLF
                    b'\n' | b'\t' => clean_bytes.push(b),
                    0x00..=0x1F | 0x7F => {}
                    _ => clean_bytes.push(b),
                },
                StripState::Escape => match b {
                    b'[' => self.state = StripState::Csi,
                    b']' => self.state = StripState::Osc,
                    b'P' | b'X' | b'^' | b'_' => self.state = StripState::StringSeq,
                    b'(' | b')' | b'*' | b'+' | b'-' | b'.' | b'/' | b'#' | b'%' | b' ' => {
                        // 2/3 字节转义引导，继续忽略下个终结字节（简化回 CSI-like 终结）
                        self.state = StripState::Escape;
                    }
                    0x40..=0x7E => self.state = StripState::Ground,
                    _ => self.state = StripState::Ground,
                },
                StripState::Csi => {
                    if (0x40..=0x7E).contains(&b) {
                        self.state = StripState::Ground;
                    }
                }
                StripState::Osc => match b {
                    0x07 => self.state = StripState::Ground,
                    0x1B => self.state = StripState::OscEscape,
                    _ => {}
                },
                StripState::OscEscape => {
                    if b == b'\\' {
                        self.state = StripState::Ground;
                    } else if b != 0x1B {
                        self.state = StripState::Osc;
                    }
                }
                StripState::StringSeq => {
                    if b == 0x1B {
                        self.state = StripState::StringEscape;
                    }
                }
                StripState::StringEscape => {
                    if b == b'\\' {
                        self.state = StripState::Ground;
                    } else if b != 0x1B {
                        self.state = StripState::StringSeq;
                    }
                }
            }
        }

        if clean_bytes.is_empty() {
            return String::new();
        }
        self.utf8_pending.extend_from_slice(&clean_bytes);
        decode_valid_utf8_prefix(&mut self.utf8_pending)
    }

    /// 刷新末尾可能残余的不完整 UTF-8 字节。
    pub fn finish(&mut self) -> String {
        if self.utf8_pending.is_empty() {
            return String::new();
        }
        let leftover = std::mem::take(&mut self.utf8_pending);
        String::from_utf8_lossy(&leftover).into_owned()
    }
}

fn decode_valid_utf8_prefix(buf: &mut Vec<u8>) -> String {
    match std::str::from_utf8(buf) {
        Ok(valid) => {
            let out = valid.to_owned();
            buf.clear();
            out
        }
        Err(err) => {
            let valid_up_to = err.valid_up_to();
            let mut out = String::from_utf8_lossy(&buf[..valid_up_to]).into_owned();
            if let Some(error_len) = err.error_len() {
                out.push('\u{FFFD}');
                buf.drain(..valid_up_to + error_len);
                if !buf.is_empty() {
                    out.push_str(&decode_valid_utf8_prefix(buf));
                }
            } else {
                buf.drain(..valid_up_to);
            }
            out
        }
    }
}

/// 带时间戳的会话日志写入器。
pub struct SessionRecorder {
    path: PathBuf,
    writer: BufWriter<File>,
    stripper: AnsiStripper,
    at_line_start: bool,
}

impl SessionRecorder {
    pub fn start(path: PathBuf) -> Result<Self> {
        if let Some(parent) = path.parent()
            && !parent.as_os_str().is_empty()
        {
            std::fs::create_dir_all(parent)
                .with_context(|| format!("Create log directory {}", parent.display()))?;
        }
        let file = OpenOptions::new()
            .create(true)
            .append(true)
            .open(&path)
            .with_context(|| format!("Open session log {}", path.display()))?;
        let mut writer = BufWriter::new(file);
        writeln!(
            writer,
            "# NebulaTerm session log started at {} UTC",
            utc_timestamp_now()
        )
        .context("Write session log header")?;
        writer.flush().context("Flush session log header")?;
        Ok(Self {
            path,
            writer,
            stripper: AnsiStripper::new(),
            at_line_start: true,
        })
    }

    pub fn path(&self) -> &PathBuf {
        &self.path
    }

    pub fn write_raw_chunk(&mut self, chunk: &[u8]) -> Result<()> {
        if chunk.is_empty() {
            return Ok(());
        }
        let clean = self.stripper.push_bytes(chunk);
        if clean.is_empty() {
            return Ok(());
        }
        self.write_clean_text(&clean)
    }

    fn write_clean_text(&mut self, clean: &str) -> Result<()> {
        let ts = utc_timestamp_now();
        for ch in clean.chars() {
            if self.at_line_start {
                write!(self.writer, "[{ts}] ")?;
                self.at_line_start = false;
            }
            self.writer
                .write_all(ch.encode_utf8(&mut [0; 4]).as_bytes())?;
            if ch == '\n' {
                self.at_line_start = true;
            }
        }
        self.writer.flush()?;
        Ok(())
    }

    pub fn finish(&mut self) -> Result<()> {
        let tail = self.stripper.finish();
        if !tail.is_empty() {
            self.write_clean_text(&tail)?;
        }
        if !self.at_line_start {
            writeln!(self.writer)?;
            self.at_line_start = true;
        }
        writeln!(
            self.writer,
            "# NebulaTerm session log stopped at {} UTC",
            utc_timestamp_now()
        )?;
        self.writer.flush()?;
        Ok(())
    }
}

/// 将当前 UTC 系统时间格式化为 `YYYY-MM-DD HH:MM:SS`（无额外第三方依赖）。
fn utc_timestamp_now() -> String {
    let secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs() as i64);
    format_utc_seconds(secs)
}

fn format_utc_seconds(unix_secs: i64) -> String {
    let days = unix_secs.div_euclid(86_400);
    let secs_of_day = unix_secs.rem_euclid(86_400);
    let hour = secs_of_day / 3600;
    let minute = (secs_of_day % 3600) / 60;
    let second = secs_of_day % 60;

    // Howard Hinnant civil_from_days 算法
    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u64;
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146_096) / 365;
    let y = (yoe as i64) + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = y + if m <= 2 { 1 } else { 0 };
    format!("{year:04}-{m:02}-{d:02} {hour:02}:{minute:02}:{second:02}")
}

fn default_downloads_dir() -> PathBuf {
    if let Some(home) = std::env::var_os("USERPROFILE").or_else(|| std::env::var_os("HOME")) {
        let dl = PathBuf::from(&home).join("Downloads");
        if dl.is_dir() {
            return dl;
        }
        return PathBuf::from(home);
    }
    std::env::current_dir().unwrap_or_else(|_| PathBuf::from("."))
}

fn default_recording_file_path(dir: Option<&Path>) -> PathBuf {
    let base = dir
        .map(Path::to_path_buf)
        .unwrap_or_else(default_downloads_dir);
    let stamp = utc_timestamp_now().replace([' ', ':'], "-");
    base.join(format!("nebulaterm-session-{stamp}.log"))
}

type FilesDroppedCallback = Rc<dyn Fn(Vec<PathBuf>, &mut Window, &mut App)>;

/// 多行交互命令队列阶段：遇到 `sudo` 等可能触发密码认证的命令时暂停后续分段，避免被误读为错误密码。
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum PendingQueuePhase {
    /// 已发出含认证命令的分段，等待密码提示或当前命令结束。
    WaitingAfterAuthCommand,
    /// 已检测到交互密码提示，暂停后续命令直到用户完成认证。
    PausedForPassword,
    /// 用户已提交密码，等待认证结果（成功回 Shell、重试提示或失败中止）。
    AwaitingAuthResult,
    /// 检测到认证失败或重试次数耗尽，停止自动继续以防误执行后续命令。
    PausedAfterAuthFailure,
}

#[derive(Debug)]
struct PendingCommandQueue {
    remaining_segments: VecDeque<String>,
    phase: PendingQueuePhase,
    last_observed_generation: u64,
    last_activity_at: Instant,
    saw_output_since_send: bool,
    saw_bracketed_paste_off: bool,
    baseline_prompt_prefix: Option<String>,
    baseline_cursor_snapshot: (u16, String),
    baseline_auth_failure_count: usize,
}

impl PendingCommandQueue {
    fn new(
        remaining_segments: VecDeque<String>,
        viewport: &TerminalViewport,
        now: Instant,
    ) -> Self {
        let (cur_row, _) = viewport.cursor_position();
        Self {
            remaining_segments,
            phase: PendingQueuePhase::WaitingAfterAuthCommand,
            last_observed_generation: viewport.generation,
            last_activity_at: now,
            saw_output_since_send: false,
            saw_bracketed_paste_off: !viewport.bracketed_paste(),
            baseline_prompt_prefix: extract_shell_prompt_prefix(viewport),
            baseline_cursor_snapshot: (cur_row, viewport.row_text(cur_row)),
            baseline_auth_failure_count: count_auth_failure_lines(viewport),
        }
    }

    fn reset_after_send(
        &mut self,
        phase: PendingQueuePhase,
        viewport: &TerminalViewport,
        now: Instant,
    ) {
        let (cur_row, _) = viewport.cursor_position();
        self.phase = phase;
        self.last_observed_generation = viewport.generation;
        self.last_activity_at = now;
        self.saw_output_since_send = false;
        self.saw_bracketed_paste_off = !viewport.bracketed_paste();
        self.baseline_cursor_snapshot = (cur_row, viewport.row_text(cur_row));
        self.baseline_auth_failure_count = count_auth_failure_lines(viewport);
    }

    fn remaining_line_count(&self) -> usize {
        let count: usize = self
            .remaining_segments
            .iter()
            .map(|seg| {
                let body = seg.strip_suffix('\r').unwrap_or(seg);
                body.split('\r')
                    .filter(|line| !line.trim().is_empty())
                    .count()
            })
            .sum();
        count.max(usize::from(!self.remaining_segments.is_empty()))
    }

    fn pop_next_single_line(&mut self) -> Option<String> {
        while let Some(front) = self.remaining_segments.front_mut() {
            let trimmed = front.trim_start_matches('\r');
            if trimmed.is_empty() {
                self.remaining_segments.pop_front();
                continue;
            }
            if let Some((first, rest)) = trimmed.split_once('\r') {
                let line = format!("{first}\r");
                if rest.trim_matches('\r').is_empty() {
                    self.remaining_segments.pop_front();
                } else {
                    *front = rest.to_owned();
                }
                return Some(line);
            }
            let line = format!("{trimmed}\r");
            self.remaining_segments.pop_front();
            return Some(line);
        }
        None
    }

    fn tick(&mut self, viewport: &TerminalViewport, now: Instant) -> QueueTickAction {
        if viewport.generation != self.last_observed_generation {
            self.last_observed_generation = viewport.generation;
            self.last_activity_at = now;
            self.saw_output_since_send = true;
        }
        if !viewport.bracketed_paste() {
            self.saw_bracketed_paste_off = true;
        }

        let at_password_prompt = detect_password_prompt(viewport).is_some();
        if at_password_prompt {
            let should_pause = match self.phase {
                PendingQueuePhase::WaitingAfterAuthCommand => true,
                PendingQueuePhase::AwaitingAuthResult => self.saw_output_since_send,
                PendingQueuePhase::PausedForPassword
                | PendingQueuePhase::PausedAfterAuthFailure => false,
            };
            if should_pause {
                self.phase = PendingQueuePhase::PausedForPassword;
                return QueueTickAction::StateChanged;
            }
            return QueueTickAction::None;
        }

        if self.saw_output_since_send
            && self.phase != PendingQueuePhase::PausedAfterAuthFailure
            && detect_new_auth_failure(
                viewport,
                self.baseline_auth_failure_count,
                &self.baseline_cursor_snapshot,
            )
        {
            self.phase = PendingQueuePhase::PausedAfterAuthFailure;
            return QueueTickAction::StateChanged;
        }

        match self.phase {
            PendingQueuePhase::PausedAfterAuthFailure => QueueTickAction::None,
            PendingQueuePhase::PausedForPassword => {
                // 光标已离开密码提示行（例如直接在终端画布提交了密码），转入等待认证结果。
                self.phase = PendingQueuePhase::AwaitingAuthResult;
                QueueTickAction::StateChanged
            }
            PendingQueuePhase::WaitingAfterAuthCommand | PendingQueuePhase::AwaitingAuthResult => {
                if !self.saw_output_since_send || viewport.alternate_screen() {
                    return QueueTickAction::None;
                }
                let quiet = now.saturating_duration_since(self.last_activity_at);
                let bracketed_returned = self.saw_bracketed_paste_off && viewport.bracketed_paste();
                let prompt_ready =
                    looks_like_shell_prompt(viewport, self.baseline_prompt_prefix.as_deref());
                let settled = if bracketed_returned && prompt_ready {
                    quiet >= QUEUE_SETTLE_BRACKETED
                } else if prompt_ready {
                    quiet >= QUEUE_SETTLE_PROMPT
                } else {
                    false
                };
                if settled {
                    QueueTickAction::SendNextSegment
                } else {
                    QueueTickAction::None
                }
            }
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum QueueTickAction {
    None,
    StateChanged,
    SendNextSegment,
}

pub struct TerminalView {
    backend: TerminalBackend,
    focus: FocusHandle,
    font_size: Pixels,
    viewport: TerminalViewport,
    visible: bool,
    finished: bool,
    lang: Lang,
    twemoji_enabled: bool,
    syntax_highlight_enabled: bool,
    twemoji_cache: twemoji::TwemojiCache,
    highlight_cache: Option<(u64, Vec<Vec<Option<Hsla>>>)>,
    recorder: Option<SessionRecorder>,
    default_log_dir: Option<PathBuf>,
    zmodem_state: Option<ZmodemUiState>,
    zmodem_download_dir: Option<PathBuf>,
    pending_command_queue: Option<PendingCommandQueue>,
    dropped_files: Vec<PathBuf>,
    on_files_dropped_cb: Option<FilesDroppedCallback>,
    error: Option<String>,
    notice: Option<String>,
    bounds: Option<Bounds<Pixels>>,
    cell_size: Size<Pixels>,
    last_resize: Option<(u16, u16)>,
    selection: Option<(CellPosition, CellPosition)>,
    selecting: bool,
    preedit: String,
    ime_selection: Range<usize>,
    ime_line: Option<ShapedLine>,
    // Context::spawn supplies a WeakEntity. Dropping this owned task cancels it;
    // neither the timer nor an input listener keeps the terminal alive.
    _refresh: Task<()>,
}

#[allow(dead_code)]
impl TerminalView {
    pub fn new(session: TerminalSession, font_size: f32, cx: &mut Context<Self>) -> Self {
        Self::from_backend(TerminalBackend::Pty(session), font_size, cx)
    }

    pub fn from_serial(session: SerialSession, font_size: f32, cx: &mut Context<Self>) -> Self {
        Self::from_backend(TerminalBackend::Serial(session), font_size, cx)
    }

    pub fn from_telnet(session: TelnetSession, font_size: f32, cx: &mut Context<Self>) -> Self {
        Self::from_backend(TerminalBackend::Telnet(session), font_size, cx)
    }

    #[cfg(test)]
    pub fn new_test_capture(
        sink: std::sync::Arc<std::sync::Mutex<Vec<u8>>>,
        cx: &mut Context<Self>,
    ) -> Self {
        Self::from_backend(TerminalBackend::Capture(sink), 14.0, cx)
    }

    fn from_backend(mut backend: TerminalBackend, font_size: f32, cx: &mut Context<Self>) -> Self {
        // GPUI resolves actions before key events. Suppress Root's focus-traversal
        // bindings only in terminals so Tab reaches the PTY instead of the UI.
        if !cx.has_global::<TerminalKeyBindings>() {
            cx.bind_keys([
                KeyBinding::new("tab", NoAction, Some("Terminal")),
                KeyBinding::new("shift-tab", NoAction, Some("Terminal")),
            ]);
            cx.set_global(TerminalKeyBindings);
        }
        let finished = backend.is_finished();
        let viewport = backend.viewport();
        let refresh = cx.spawn(async move |this, cx| {
            loop {
                smol::Timer::after(Duration::from_millis(40)).await;
                if this
                    .update(cx, |this, cx| {
                        // 标签页处于后台隐藏状态时跳过视口快照提取，但仍排空日志录制与 ZMODEM 事件。
                        if !this.visible {
                            this.drain_background_streams(cx);
                            return;
                        }
                        this.refresh_from_session(cx);
                    })
                    .is_err()
                {
                    break;
                }
            }
        });
        Self {
            backend,
            focus: cx.focus_handle(),
            font_size: px(clamp_font_size(font_size)),
            viewport,
            visible: true,
            finished,
            lang: Lang::default(),
            twemoji_enabled: true,
            syntax_highlight_enabled: true,
            twemoji_cache: twemoji::TwemojiCache::default(),
            highlight_cache: None,
            recorder: None,
            default_log_dir: None,
            zmodem_state: None,
            zmodem_download_dir: None,
            pending_command_queue: None,
            dropped_files: Vec::new(),
            on_files_dropped_cb: None,
            error: None,
            notice: None,
            bounds: None,
            cell_size: size(px(1.), px(1.)),
            last_resize: None,
            selection: None,
            selecting: false,
            preedit: String::new(),
            ime_selection: 0..0,
            ime_line: None,
            _refresh: refresh,
        }
    }

    pub fn protocol_label(&self) -> &'static str {
        self.backend.protocol_label()
    }

    pub fn localized_protocol_label(&self, lang: Lang) -> &'static str {
        self.backend.localized_protocol_label(lang)
    }

    pub fn protocol_icon(&self) -> AppIcon {
        match &self.backend {
            TerminalBackend::Pty(_) => AppIcon::Terminal,
            TerminalBackend::Serial(_) => AppIcon::Cpu,
            TerminalBackend::Telnet(_) => AppIcon::Plug,
            #[cfg(test)]
            TerminalBackend::Capture(_) => AppIcon::Terminal,
        }
    }

    pub fn is_finished(&self) -> bool {
        self.finished
    }

    pub fn take_host_key_prompt(&self) -> Option<PendingHostKeyPrompt> {
        self.backend.take_host_key_prompt()
    }

    pub fn set_language(&mut self, lang: Lang, cx: &mut Context<Self>) {
        self.lang = lang;
        cx.notify();
    }

    pub fn twemoji_enabled(&self) -> bool {
        self.twemoji_enabled
    }

    pub fn set_twemoji_enabled(&mut self, enabled: bool, cx: &mut Context<Self>) {
        if self.twemoji_enabled != enabled {
            self.twemoji_enabled = enabled;
            cx.notify();
        }
    }

    pub fn syntax_highlight_enabled(&self) -> bool {
        self.syntax_highlight_enabled
    }

    pub fn set_syntax_highlight_enabled(&mut self, enabled: bool, cx: &mut Context<Self>) {
        if self.syntax_highlight_enabled != enabled {
            self.syntax_highlight_enabled = enabled;
            self.highlight_cache = None;
            cx.notify();
        }
    }

    pub fn font_size(&self) -> f32 {
        self.font_size.into()
    }

    pub fn set_font_size(&mut self, font_size: f32, cx: &mut Context<Self>) {
        let clamped = px(clamp_font_size(font_size));
        if self.font_size != clamped {
            self.font_size = clamped;
            self.last_resize = None;
            cx.notify();
        }
    }

    pub fn set_default_log_dir(&mut self, dir: Option<PathBuf>) {
        self.default_log_dir = dir;
    }

    pub fn start_recording(&mut self, path: PathBuf) -> Result<()> {
        if self.recorder.is_some() {
            let _ = self.stop_recording();
        }
        // 丢弃开始录制前的历史缓冲，仅从此刻起记录输出
        let _ = self.backend.take_raw_output();
        let recorder = SessionRecorder::start(path)?;
        self.notice = Some(format!(
            "{}: {}",
            tr(self.lang, "terminal.recording_active"),
            recorder.path().display()
        ));
        self.recorder = Some(recorder);
        Ok(())
    }

    pub fn stop_recording(&mut self) -> Result<()> {
        if let Some(mut recorder) = self.recorder.take() {
            let raw = self.backend.take_raw_output();
            if !raw.is_empty() {
                let _ = recorder.write_raw_chunk(&raw);
            }
            recorder.finish()?;
            self.notice = Some(format!(
                "{}: {}",
                tr(self.lang, "terminal.log_saved"),
                recorder.path().display()
            ));
        }
        Ok(())
    }

    pub fn is_recording(&self) -> bool {
        self.recorder.is_some()
    }

    pub fn recording_path(&self) -> Option<&PathBuf> {
        self.recorder.as_ref().map(SessionRecorder::path)
    }

    pub fn set_zmodem_download_dir(&mut self, dir: Option<PathBuf>) {
        self.zmodem_download_dir = dir.clone();
        self.backend.set_zmodem_download_dir(dir);
    }

    pub fn zmodem_state(&self) -> Option<&ZmodemUiState> {
        self.zmodem_state.as_ref()
    }

    pub fn accept_zmodem_receive(
        &mut self,
        download_dir: PathBuf,
        cx: &mut Context<Self>,
    ) -> Result<()> {
        self.zmodem_download_dir = Some(download_dir.clone());
        self.backend.accept_zmodem_receive(download_dir)?;
        self.notice = Some(tr(self.lang, "zmodem.progress").into());
        cx.notify();
        Ok(())
    }

    pub fn start_zmodem_send(&mut self, files: Vec<PathBuf>, cx: &mut Context<Self>) -> Result<()> {
        if files.is_empty() {
            return Ok(());
        }
        self.backend.start_zmodem_send(files)?;
        self.notice = Some(tr(self.lang, "zmodem.progress").into());
        cx.notify();
        Ok(())
    }

    pub fn cancel_zmodem(&mut self, cx: &mut Context<Self>) -> Result<()> {
        self.backend.cancel_zmodem()?;
        self.zmodem_state = None;
        self.notice = Some(tr(self.lang, "zmodem.cancelled").into());
        cx.notify();
        Ok(())
    }

    /// 注册外部文件拖拽回调（供 `shell.rs` 绑定 SFTP / ZMODEM 上传）。
    pub fn on_files_dropped(
        &mut self,
        handler: impl Fn(Vec<PathBuf>, &mut Window, &mut App) + 'static,
    ) {
        self.on_files_dropped_cb = Some(Rc::new(handler));
    }

    /// `on_files_dropped` 的语义别名。
    pub fn set_on_files_dropped(
        &mut self,
        handler: impl Fn(Vec<PathBuf>, &mut Window, &mut App) + 'static,
    ) {
        self.on_files_dropped(handler);
    }

    pub fn has_dropped_files(&self) -> bool {
        !self.dropped_files.is_empty()
    }

    pub fn take_dropped_files(&mut self) -> Vec<PathBuf> {
        std::mem::take(&mut self.dropped_files)
    }

    /// 切换终端视图可见性；隐藏时后台刷新跳过视口快照，恢复可见时按需同步并通知重绘。
    #[allow(dead_code)]
    pub fn set_visible(&mut self, visible: bool, cx: &mut Context<Self>) {
        if self.visible == visible {
            return;
        }
        self.visible = visible;
        if visible {
            self.refresh_from_session(cx);
        }
    }

    fn drain_background_streams(&mut self, cx: &mut Context<Self>) -> bool {
        let mut changed = false;
        if let Some(recorder) = &mut self.recorder {
            let raw = self.backend.take_raw_output();
            if !raw.is_empty()
                && let Err(err) = recorder.write_raw_chunk(&raw)
            {
                self.error = Some(format!(
                    "{}: {err:#}",
                    tr(self.lang, "terminal.log_write_failed")
                ));
                self.recorder = None;
                changed = true;
            }
        } else {
            // 未录制时及时释放原始输出队列，避免累积内存
            let _ = self.backend.take_raw_output();
        }

        let zmodem_events = self.backend.take_zmodem_events();
        if !zmodem_events.is_empty() {
            for ev in zmodem_events {
                if let ZmodemEvent::Completed { filename, .. } = &ev {
                    self.notice =
                        Some(format!("{}: {filename}", tr(self.lang, "zmodem.completed")));
                } else if let ZmodemEvent::Failed { error, .. } = &ev {
                    self.error = Some(format!("{}: {error}", tr(self.lang, "zmodem.failed")));
                }
                self.zmodem_state = ZmodemUiState::apply_event(self.zmodem_state.take(), ev);
            }
            changed = true;
        }
        if changed {
            cx.notify();
        }
        changed
    }

    fn refresh_from_session(&mut self, cx: &mut Context<Self>) {
        let bg_changed = self.drain_background_streams(cx);
        let now_finished = self.backend.is_finished();
        let next = self.backend.viewport_if_changed(self.viewport.generation);
        let mut changed = now_finished != self.finished || next.is_some() || bg_changed;
        self.finished = now_finished;
        if let Some(viewport) = next {
            self.apply_viewport(viewport);
        }
        if self.finished {
            if self.pending_command_queue.take().is_some() {
                changed = true;
            }
        } else if self.advance_pending_command_queue() {
            changed = true;
        }
        if !changed {
            return;
        }
        // Keep reading after child exit: the PTY reader can still be
        // draining its final output. The task ends with the view.
        cx.notify();
    }

    fn advance_pending_command_queue(&mut self) -> bool {
        let now = Instant::now();
        let action = match self.pending_command_queue.as_mut() {
            Some(queue) => queue.tick(&self.viewport, now),
            None => return false,
        };
        match action {
            QueueTickAction::None => false,
            QueueTickAction::StateChanged => true,
            QueueTickAction::SendNextSegment => {
                let next_segment = self
                    .pending_command_queue
                    .as_mut()
                    .and_then(|q| q.remaining_segments.pop_front());
                let Some(segment) = next_segment else {
                    self.pending_command_queue = None;
                    return true;
                };
                if let Err(error) = self.send(segment.as_bytes()) {
                    self.error = Some(format!(
                        "{}: {error:#}",
                        tr(self.lang, "terminal.cmd_not_sent")
                    ));
                    self.pending_command_queue = None;
                    return true;
                }
                if let Some(queue) = self.pending_command_queue.as_mut() {
                    if queue.remaining_segments.is_empty() {
                        self.pending_command_queue = None;
                    } else {
                        queue.reset_after_send(
                            PendingQueuePhase::WaitingAfterAuthCommand,
                            &self.viewport,
                            now,
                        );
                    }
                }
                true
            }
        }
    }

    /// 返回当前终端光标行检测到的交互密码/口令提示文案（如 `[sudo: authenticate] Password:`）。
    pub fn password_prompt_hint(&self) -> Option<String> {
        if self.finished {
            return None;
        }
        detect_password_prompt(&self.viewport)
    }

    /// 判断当前终端是否正处于交互式密码/口令提示状态。
    pub fn is_at_password_prompt(&self) -> bool {
        self.password_prompt_hint().is_some()
    }

    /// 判断当前终端是否存在因认证命令暂停的后续待发命令队列。
    #[allow(dead_code)]
    pub fn has_pending_command_queue(&self) -> bool {
        self.pending_command_queue.is_some()
    }

    #[cfg(test)]
    pub fn set_test_viewport_for_test(
        &mut self,
        viewport: TerminalViewport,
        cx: &mut Context<Self>,
    ) {
        self.apply_viewport(viewport);
        let _ = self.advance_pending_command_queue();
        cx.notify();
    }

    fn mark_password_submitted(&mut self) {
        if let Some(queue) = self.pending_command_queue.as_mut() {
            queue.reset_after_send(
                PendingQueuePhase::AwaitingAuthResult,
                &self.viewport,
                Instant::now(),
            );
        }
    }

    /// 安全提交交互密码：仅去除首尾换行、拒绝多行与控制字符、单次附加单个 `\r` 并立即清零内存缓冲。
    pub fn send_password_input(&mut self, input: &str, cx: &mut Context<Self>) -> Result<()> {
        self.sync_viewport();
        let mut payload = format_password_payload(input, self.lang)?;
        let result = self.send(payload.as_bytes());
        payload.zeroize();
        result?;
        self.mark_password_submitted();
        cx.notify();
        Ok(())
    }

    /// 手动仅发送暂停队列中的下一行（便于逐行放行）。
    pub fn send_next_queued_line(&mut self, cx: &mut Context<Self>) -> Result<()> {
        self.sync_viewport();
        let at_password = self.is_at_password_prompt();
        let next_line = self
            .pending_command_queue
            .as_mut()
            .and_then(PendingCommandQueue::pop_next_single_line);
        let Some(line) = next_line else {
            self.pending_command_queue = None;
            cx.notify();
            return Ok(());
        };
        if let Err(error) = self.send(line.as_bytes()) {
            self.error = Some(format!(
                "{}: {error:#}",
                tr(self.lang, "terminal.cmd_not_sent")
            ));
            cx.notify();
            return Err(error);
        }
        if let Some(queue) = self.pending_command_queue.as_mut() {
            if queue.remaining_segments.is_empty() {
                self.pending_command_queue = None;
            } else {
                let next_phase = if at_password {
                    PendingQueuePhase::AwaitingAuthResult
                } else {
                    PendingQueuePhase::WaitingAfterAuthCommand
                };
                queue.reset_after_send(next_phase, &self.viewport, Instant::now());
            }
        }
        cx.notify();
        Ok(())
    }

    /// 立即发送暂停队列中的下一分段（若仍有后续认证分段将继续保持分段保护）。
    pub fn resume_queued_commands(&mut self, cx: &mut Context<Self>) -> Result<()> {
        self.sync_viewport();
        let next_segment = self
            .pending_command_queue
            .as_mut()
            .and_then(|q| q.remaining_segments.pop_front());
        let Some(segment) = next_segment else {
            self.pending_command_queue = None;
            cx.notify();
            return Ok(());
        };
        if let Err(error) = self.send(segment.as_bytes()) {
            self.error = Some(format!(
                "{}: {error:#}",
                tr(self.lang, "terminal.cmd_not_sent")
            ));
            cx.notify();
            return Err(error);
        }
        if let Some(queue) = self.pending_command_queue.as_mut() {
            if queue.remaining_segments.is_empty() {
                self.pending_command_queue = None;
            } else {
                queue.reset_after_send(
                    PendingQueuePhase::WaitingAfterAuthCommand,
                    &self.viewport,
                    Instant::now(),
                );
            }
        }
        cx.notify();
        Ok(())
    }

    /// 取消并丢弃当前暂停队列中的全部剩余命令。
    pub fn cancel_queued_commands(&mut self, cx: &mut Context<Self>) {
        if self.pending_command_queue.take().is_some() {
            self.notice = Some(tr(self.lang, "terminal.queue_cancelled").into());
            cx.notify();
        }
    }

    fn apply_viewport(&mut self, viewport: TerminalViewport) {
        // Do not silently copy different output under an old highlight.
        if (self.selection.is_some() || self.selecting)
            && !viewport.same_visible_text(&self.viewport)
        {
            self.selection = None;
            self.selecting = false;
        }
        self.viewport = viewport;
        self.highlight_cache = None;
    }

    fn sync_viewport(&mut self) {
        if let Some(viewport) = self.backend.viewport_if_changed(self.viewport.generation) {
            self.apply_viewport(viewport);
        }
    }

    // The shell's existing API uses no context argument; GPUI's trait does.
    pub fn focus_handle(&self) -> FocusHandle {
        self.focus.clone()
    }

    pub fn send(&mut self, bytes: &[u8]) -> Result<()> {
        if self.finished || self.backend.is_finished() {
            self.finished = true;
            bail!(
                "{}",
                match self.lang {
                    Lang::Zh => "终端进程已退出，未发送任何内容",
                    Lang::En => "Terminal process has exited; nothing was sent",
                }
            );
        }
        self.backend.scroll_to_bottom();
        if let Err(error) = self.backend.write(bytes) {
            self.error = Some(format!(
                "{}: {error:#}",
                tr(self.lang, "terminal.input_failed")
            ));
            return Err(error);
        }
        self.selection = None;
        self.notice = None;
        Ok(())
    }

    /// `send` 的兼容别名。
    pub fn write(&mut self, bytes: &[u8]) -> Result<()> {
        self.send(bytes)
    }

    /// 发送已预先校验并格式化好的命令字节载荷，避免多目标广播时重复校验与构造。
    /// 若载荷为包含 `sudo` / `su` / `doas` 等交互认证命令的多行脚本，自动在认证命令边界分段，
    /// 先发送首段并将后续分段暂存于队列，防止后续行被认证提示误读为错误密码。
    pub fn send_prepared_command_payload(
        &mut self,
        payload: &[u8],
        cx: &mut Context<Self>,
    ) -> Result<()> {
        self.sync_viewport();
        if let Ok(text) = std::str::from_utf8(payload) {
            let mut segments: VecDeque<String> =
                split_command_payload_for_interactive_auth(text).into();
            if let Some(first) = segments.pop_front() {
                self.send(first.as_bytes())?;
                if !segments.is_empty() {
                    let count = segments
                        .iter()
                        .map(|seg| {
                            let body = seg.strip_suffix('\r').unwrap_or(seg);
                            body.split('\r')
                                .filter(|line| !line.trim().is_empty())
                                .count()
                        })
                        .sum::<usize>()
                        .max(1);
                    self.pending_command_queue = Some(PendingCommandQueue::new(
                        segments,
                        &self.viewport,
                        Instant::now(),
                    ));
                    self.notice = Some(match self.lang {
                        Lang::Zh => format!(
                            "检测到需认证的交互命令，已暂存后续 {count} 行待认证完成后发送。"
                        ),
                        Lang::En => format!(
                            "Interactive auth command detected; queued {count} remaining line(s) until authentication completes."
                        ),
                    });
                } else if matches!(
                    self.pending_command_queue.as_ref().map(|q| q.phase),
                    Some(PendingQueuePhase::PausedAfterAuthFailure)
                ) {
                    self.pending_command_queue = None;
                }
                cx.notify();
                return Ok(());
            }
        }
        self.send(payload)?;
        cx.notify();
        Ok(())
    }

    /// 校验并发送单行或多行命令（保留原分行并附带回车 `\r`），供快捷命令、审核命令与底部输入框调用。
    pub fn send_command_line(&mut self, command: &str, cx: &mut Context<Self>) -> Result<()> {
        let payload = format_command_payload(command, self.lang)?;
        self.send_prepared_command_payload(payload.as_bytes(), cx)
    }

    pub fn text_snapshot(&self) -> String {
        self.backend.contents()
    }

    /// `text_snapshot` 的兼容别名，用于 AI 上下文采集。
    pub fn snapshot_context(&self) -> String {
        self.text_snapshot()
    }

    fn send_input(&mut self, bytes: &[u8], cx: &mut Context<Self>) {
        if let Err(error) = self.send(bytes) {
            self.error = Some(format!(
                "{}: {error:#}",
                tr(self.lang, "terminal.input_not_sent")
            ));
        }
        cx.notify();
    }

    fn paste(&mut self, cx: &mut Context<Self>) {
        let Some(text) = cx.read_from_clipboard().and_then(|item| item.text()) else {
            self.notice = Some(tr(self.lang, "terminal.clipboard_empty").into());
            cx.notify();
            return;
        };
        self.sync_viewport();
        if self.is_at_password_prompt() {
            match password_paste_bytes(&text) {
                Ok(mut bytes) if !bytes.is_empty() => {
                    self.send_input(&bytes, cx);
                    bytes.zeroize();
                }
                Ok(_) => {}
                Err(_) => {
                    self.notice = Some(tr(self.lang, "terminal.paste_blocked").into());
                    cx.notify();
                }
            }
            return;
        }
        match text_input_bytes(&text, self.viewport.bracketed_paste()) {
            Ok(bytes) if !bytes.is_empty() => self.send_input(&bytes, cx),
            Ok(_) => {}
            Err(_) => {
                self.notice = Some(tr(self.lang, "terminal.paste_blocked").into());
                cx.notify();
            }
        }
    }

    fn prompt_zmodem_receive_folder(&mut self, cx: &mut Context<Self>) {
        let initial = self
            .zmodem_download_dir
            .clone()
            .unwrap_or_else(default_downloads_dir);
        cx.spawn(async move |this, cx| {
            let picked =
                smol::unblock(move || rfd::FileDialog::new().set_directory(&initial).pick_folder())
                    .await;
            if let Some(dir) = picked {
                let _ = this.update(cx, |view, cx| {
                    if let Err(err) = view.accept_zmodem_receive(dir, cx) {
                        view.error = Some(format!(
                            "{}: {err:#}",
                            tr(view.lang, "zmodem.receive_failed")
                        ));
                        cx.notify();
                    }
                });
            }
        })
        .detach();
    }

    fn prompt_zmodem_send_files(&mut self, cx: &mut Context<Self>) {
        cx.spawn(async move |this, cx| {
            let picked = smol::unblock(|| rfd::FileDialog::new().pick_files()).await;
            if let Some(files) = picked
                && !files.is_empty()
            {
                let _ = this.update(cx, |view, cx| {
                    if let Err(err) = view.start_zmodem_send(files, cx) {
                        view.error =
                            Some(format!("{}: {err:#}", tr(view.lang, "zmodem.send_failed")));
                        cx.notify();
                    }
                });
            }
        })
        .detach();
    }

    fn toggle_recording_from_bar(&mut self, cx: &mut Context<Self>) {
        if self.is_recording() {
            if let Err(err) = self.stop_recording() {
                self.error = Some(format!(
                    "{}: {err:#}",
                    tr(self.lang, "terminal.stop_recording_failed")
                ));
            }
            cx.notify();
            return;
        }
        let suggested = default_recording_file_path(self.default_log_dir.as_deref());
        let parent = suggested
            .parent()
            .map(Path::to_path_buf)
            .unwrap_or_else(default_downloads_dir);
        let filename = suggested
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("nebulaterm-session.log")
            .to_owned();
        cx.spawn(async move |this, cx| {
            let picked = smol::unblock(move || {
                rfd::FileDialog::new()
                    .set_directory(&parent)
                    .set_file_name(&filename)
                    .save_file()
            })
            .await;
            if let Some(path) = picked {
                let _ = this.update(cx, |view, cx| {
                    if let Err(err) = view.start_recording(path) {
                        view.error = Some(format!(
                            "{}: {err:#}",
                            tr(view.lang, "terminal.start_recording_failed")
                        ));
                    }
                    cx.notify();
                });
            }
        })
        .detach();
    }

    fn on_external_paths_drop(
        &mut self,
        paths: &ExternalPaths,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        let files: Vec<PathBuf> = paths.paths().to_vec();
        if files.is_empty() {
            return;
        }
        if matches!(self.zmodem_state, Some(ZmodemUiState::OfferSend))
            && self.backend.supports_zmodem()
        {
            if let Err(err) = self.start_zmodem_send(files, cx) {
                self.error = Some(format!("{}: {err:#}", tr(self.lang, "zmodem.send_failed")));
                cx.notify();
            }
            return;
        }

        self.dropped_files.extend(files.iter().cloned());
        if let Some(cb) = self.on_files_dropped_cb.clone() {
            cb(files.clone(), window, cx);
        }
        self.notice = Some(match self.lang {
            Lang::Zh => format!("已向终端拖入 {} 个文件。", files.len()),
            Lang::En => format!("{} file(s) dropped onto terminal.", files.len()),
        });
        cx.notify();
    }

    fn on_key_down(&mut self, event: &KeyDownEvent, window: &mut Window, cx: &mut Context<Self>) {
        self.sync_viewport();
        let key = &event.keystroke;
        if key.modifiers.control
            && key.modifiers.shift
            && !key.modifiers.alt
            && !key.modifiers.platform
        {
            if key.key.eq_ignore_ascii_case("c") {
                let text = self
                    .selection
                    .map(|selection| selection_text(&self.backend, &self.viewport, selection))
                    .unwrap_or_else(|| self.text_snapshot());
                cx.write_to_clipboard(ClipboardItem::new_string(text));
                self.notice = Some(
                    if self.selection.is_some() {
                        tr(self.lang, "terminal.copied_selection")
                    } else {
                        tr(self.lang, "terminal.copied_screen")
                    }
                    .into(),
                );
                cx.stop_propagation();
                window.prevent_default();
                cx.notify();
                return;
            }
            if key.key.eq_ignore_ascii_case("v") {
                self.paste(cx);
                cx.stop_propagation();
                window.prevent_default();
                return;
            }
        }
        // Let the native input service edit/commit an active composition.
        if !self.preedit.is_empty() {
            return;
        }
        if let Some(bytes) = key_bytes(key, self.viewport.application_cursor()) {
            let at_password = self.is_at_password_prompt();
            if matches!(bytes.as_slice(), [0x03] | [0x04])
                && self.pending_command_queue.take().is_some()
            {
                self.notice = Some(tr(self.lang, "terminal.queue_cancelled").into());
            }
            self.send_input(&bytes, cx);
            if at_password && bytes.as_slice() == b"\r" {
                self.mark_password_submitted();
            }
            cx.stop_propagation();
            window.prevent_default();
        }
        // Ordinary text is delivered by EntityInputHandler, not key_char.
    }

    fn layout_grid(&mut self, bounds: Bounds<Pixels>, window: &mut Window) {
        let run = text_run("M", font(FONT), theme::text(), false);
        let sample = window
            .text_system()
            .shape_line("M".into(), self.font_size, &[run], None);
        self.cell_size = size(
            sample.width.max(px(1.)),
            (sample.ascent + sample.descent)
                .max(self.font_size * 1.25)
                .ceil(),
        );
        self.bounds = Some(bounds);
        let Some(dimensions) = grid_dimensions(bounds.size, self.cell_size) else {
            return;
        };
        if self.last_resize == Some(dimensions) || self.finished {
            return;
        }
        // A failed resize is not retried every frame; changing bounds retries it.
        self.last_resize = Some(dimensions);
        self.selection = None;
        match self.backend.resize(dimensions.0, dimensions.1) {
            Ok(()) => {
                self.viewport = self.backend.viewport();
                self.highlight_cache = None;
            }
            Err(error) => {
                self.error = Some(format!(
                    "{}: {error:#}",
                    tr(self.lang, "terminal.resize_failed")
                ));
            }
        }
    }

    fn cell_at(&self, position: Point<Pixels>) -> Option<CellPosition> {
        let bounds = self.bounds?;
        let (rows, cols) = self.viewport.size();
        let row = ((position.y - bounds.top()) / self.cell_size.height)
            .floor()
            .max(0.) as u16;
        let col = ((position.x - bounds.left()) / self.cell_size.width)
            .floor()
            .max(0.) as u16;
        Some((
            row.min(rows.saturating_sub(1)),
            col.min(cols.saturating_sub(1)),
        ))
    }

    fn cursor_bounds(&self) -> Option<Bounds<Pixels>> {
        let bounds = self.bounds?;
        let (row, col) = visible_cursor(&self.viewport);
        Some(Bounds::new(
            bounds.origin
                + point(
                    self.cell_size.width * col as f32,
                    self.cell_size.height * row as f32,
                ),
            self.cell_size,
        ))
    }

    fn on_mouse_down(
        &mut self,
        event: &MouseDownEvent,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        self.focus.focus(window);
        self.selection = None;
        if self
            .bounds
            .is_some_and(|bounds| bounds.contains(&event.position))
        {
            self.selection = self.cell_at(event.position).map(|cell| (cell, cell));
            self.selecting = true;
        }
        cx.notify();
    }

    fn on_mouse_move(&mut self, event: &MouseMoveEvent, _: &mut Window, cx: &mut Context<Self>) {
        if self.selecting
            && event.dragging()
            && let (Some((anchor, _)), Some(cell)) = (self.selection, self.cell_at(event.position))
        {
            self.selection = Some((anchor, cell));
            cx.notify();
        }
    }

    fn on_scroll(&mut self, event: &ScrollWheelEvent, _: &mut Window, cx: &mut Context<Self>) {
        let lines = (event.delta.pixel_delta(self.cell_size.height).y / self.cell_size.height)
            .round() as isize;
        if lines != 0 {
            self.backend.scroll(lines);
            if let Some(viewport) = self.backend.viewport_if_changed(self.viewport.generation) {
                self.viewport = viewport;
                self.highlight_cache = None;
                self.selection = None;
                self.selecting = false;
                cx.notify();
            }
            cx.stop_propagation();
        }
    }

    fn on_mouse_up(&mut self, _: &MouseUpEvent, _: &mut Window, cx: &mut Context<Self>) {
        self.selecting = false;
        // A simple click focuses the terminal; a drag selects inclusive cells.
        if self.selection.is_some_and(|(a, b)| a == b) {
            self.selection = None;
        }
        cx.notify();
    }

    fn ensure_highlight_rows(&mut self) {
        if !self.syntax_highlight_enabled {
            self.highlight_cache = None;
            return;
        }
        let current_gen = self.viewport.generation;
        if self
            .highlight_cache
            .as_ref()
            .is_some_and(|(g, _)| *g == current_gen)
        {
            return;
        }
        let (rows, _) = self.viewport.size();
        let mut table = Vec::with_capacity(usize::from(rows));
        for row in 0..rows {
            table.push(highlight::highlight_viewport_row(&self.viewport, row));
        }
        self.highlight_cache = Some((current_gen, table));
    }

    fn paint_grid(&mut self, bounds: Bounds<Pixels>, window: &mut Window, cx: &mut Context<Self>) {
        self.ensure_highlight_rows();
        let focused = self.focus.is_focused(window);
        let cursor = visible_cursor(&self.viewport);
        let selection = self.selection.map(|s| selection_range(&self.viewport, s));
        let (rows, cols) = self.viewport.size();
        let mut paint_error = None;

        // 预先将缓存的高亮颜色表取出借用，避免与 `&mut self.twemoji_cache` 冲突
        let highlight_rows = self.highlight_cache.take();

        window.with_content_mask(Some(ContentMask { bounds }), |window| {
            window.paint_quad(fill(bounds, theme::background()));
            for row in 0..rows {
                let row_highlights = highlight_rows
                    .as_ref()
                    .and_then(|(_, table)| table.get(usize::from(row)));

                for col in 0..cols {
                    let Some(cell) = self.viewport.cell(row, col) else {
                        continue;
                    };
                    if cell.is_wide_continuation() {
                        continue;
                    }
                    let cell_bounds = Bounds::new(
                        bounds.origin
                            + point(
                                self.cell_size.width * col as f32,
                                self.cell_size.height * row as f32,
                            ),
                        size(
                            self.cell_size.width * if cell.is_wide() { 2. } else { 1. },
                            self.cell_size.height,
                        ),
                    );
                    let (mut foreground, mut background) = cell_colors(cell);
                    if self.syntax_highlight_enabled
                        && !cell.inverse()
                        && matches!(cell.fgcolor(), vt100::Color::Default)
                        && let Some(Some(hl_color)) =
                            row_highlights.and_then(|cols| cols.get(usize::from(col)))
                    {
                        foreground = *hl_color;
                    }

                    if selection.is_some_and(|(start, end)| (row, col) >= start && (row, col) < end)
                    {
                        background = theme::accent();
                        foreground = theme::background();
                    }
                    let is_cursor = cursor == (row, col)
                        && !self.viewport.hide_cursor()
                        && !self.finished
                        && self.viewport.scrollback() == 0;
                    if is_cursor && focused {
                        foreground = theme::background();
                        background = theme::text();
                    }
                    window.paint_quad(fill(cell_bounds, background));
                    let text = cell.contents();
                    if !text.is_empty() {
                        if self.twemoji_enabled
                            && let Some(emoji) = twemoji::parse_emoji_cluster(text)
                        {
                            window.with_content_mask(
                                Some(ContentMask {
                                    bounds: cell_bounds,
                                }),
                                |window| {
                                    twemoji::paint_twemoji(
                                        &emoji,
                                        cell_bounds,
                                        foreground,
                                        &mut self.twemoji_cache,
                                        window,
                                        cx,
                                    );
                                },
                            );
                        } else {
                            let mut cell_font = font(FONT);
                            if cell.bold() {
                                cell_font.weight = FontWeight::BOLD;
                            }
                            if cell.italic() {
                                cell_font.style = FontStyle::Italic;
                            }
                            let run = text_run(text, cell_font, foreground, false);
                            let line = window.text_system().shape_line(
                                text.to_owned().into(),
                                self.font_size,
                                &[run],
                                None,
                            );
                            // Enforce the terminal grid even for fallback/wide glyphs.
                            window.with_content_mask(
                                Some(ContentMask {
                                    bounds: cell_bounds,
                                }),
                                |window| {
                                    if let Err(error) = line.paint(
                                        cell_bounds.origin,
                                        self.cell_size.height,
                                        window,
                                        cx,
                                    ) {
                                        paint_error = Some(format!(
                                            "{}: {error:#}",
                                            tr(self.lang, "terminal.draw_failed")
                                        ));
                                    }
                                },
                            );
                        }
                    }
                    if cell.underline() || (is_cursor && !focused) {
                        window.paint_quad(fill(
                            Bounds::new(
                                point(cell_bounds.left(), cell_bounds.bottom() - px(2.)),
                                size(cell_bounds.size.width, px(1.)),
                            ),
                            if is_cursor && !focused {
                                theme::text()
                            } else {
                                foreground
                            },
                        ));
                    }
                }
            }
            self.ime_line = None;
            if focused
                && !self.preedit.is_empty()
                && let Some(cursor_bounds) = self.cursor_bounds()
            {
                let run = text_run(&self.preedit, font(FONT), theme::text(), true);
                let line = window.text_system().shape_line(
                    self.preedit.clone().into(),
                    self.font_size,
                    &[run],
                    None,
                );
                window.paint_quad(fill(
                    Bounds::new(
                        cursor_bounds.origin,
                        size(line.width.max(self.cell_size.width), self.cell_size.height),
                    ),
                    theme::elevated(),
                ));
                if let Err(error) =
                    line.paint(cursor_bounds.origin, self.cell_size.height, window, cx)
                {
                    paint_error = Some(format!(
                        "{}: {error:#}",
                        tr(self.lang, "terminal.ime_draw_failed")
                    ));
                }
                self.ime_line = Some(line);
            }
        });

        self.highlight_cache = highlight_rows;
        if let Some(error) = paint_error
            && self.error.as_ref() != Some(&error)
        {
            self.error = Some(error);
            cx.notify();
        }
    }

    fn render_zmodem_banner(&self, cx: &mut Context<Self>) -> Option<Div> {
        let state = self.zmodem_state.as_ref()?;
        let lang = self.lang;
        let banner = match state {
            ZmodemUiState::OfferReceive => div()
                .flex()
                .items_center()
                .gap_2()
                .px_3()
                .py_1p5()
                .bg(theme::panel())
                .border_t_1()
                .border_color(theme::accent())
                .text_xs()
                .child(icon_badge(AppIcon::Download, "ZMODEM", theme::accent()))
                .child(
                    div()
                        .text_color(theme::text())
                        .child(tr(lang, "zmodem.receive").to_owned()),
                )
                .child(div().flex_1())
                .child(
                    banner_btn(
                        "zm-rx-default",
                        AppIcon::Download,
                        tr(lang, "zmodem.save_downloads").to_owned(),
                        true,
                    )
                    .on_click(cx.listener(|this, _, _, cx| {
                        let dir = this
                            .zmodem_download_dir
                            .clone()
                            .unwrap_or_else(default_downloads_dir);
                        if let Err(err) = this.accept_zmodem_receive(dir, cx) {
                            this.error = Some(format!(
                                "{}: {err:#}",
                                tr(this.lang, "zmodem.receive_failed")
                            ));
                            cx.notify();
                        }
                    })),
                )
                .child(
                    banner_btn(
                        "zm-rx-pick",
                        AppIcon::FolderOpen,
                        tr(lang, "zmodem.choose_folder").to_owned(),
                        false,
                    )
                    .on_click(cx.listener(|this, _, _, cx| {
                        this.prompt_zmodem_receive_folder(cx);
                    })),
                )
                .child(
                    banner_btn(
                        "zm-rx-cancel",
                        AppIcon::Close,
                        tr(lang, "common.cancel").to_owned(),
                        false,
                    )
                    .on_click(cx.listener(|this, _, _, cx| {
                        let _ = this.cancel_zmodem(cx);
                    })),
                ),
            ZmodemUiState::OfferSend => div()
                .flex()
                .items_center()
                .gap_2()
                .px_3()
                .py_1p5()
                .bg(theme::panel())
                .border_t_1()
                .border_color(theme::accent())
                .text_xs()
                .child(icon_badge(AppIcon::Upload, "ZMODEM", theme::accent()))
                .child(
                    div()
                        .text_color(theme::text())
                        .child(tr(lang, "zmodem.send").to_owned()),
                )
                .child(div().flex_1())
                .child(
                    banner_btn(
                        "zm-tx-pick",
                        AppIcon::Upload,
                        tr(lang, "zmodem.choose_files").to_owned(),
                        true,
                    )
                    .on_click(cx.listener(|this, _, _, cx| {
                        this.prompt_zmodem_send_files(cx);
                    })),
                )
                .child(
                    banner_btn(
                        "zm-tx-cancel",
                        AppIcon::Close,
                        tr(lang, "common.cancel").to_owned(),
                        false,
                    )
                    .on_click(cx.listener(|this, _, _, cx| {
                        let _ = this.cancel_zmodem(cx);
                    })),
                ),
            ZmodemUiState::Transferring {
                direction,
                filename,
                transferred_bytes,
                total_bytes,
            } => {
                let (dir_tag, dir_icon) = match direction {
                    ZmodemDirection::Send => (tr(lang, "zmodem.dir_upload"), AppIcon::Upload),
                    ZmodemDirection::Receive => {
                        (tr(lang, "zmodem.dir_download"), AppIcon::Download)
                    }
                };
                let pct = total_bytes
                    .filter(|&t| t > 0)
                    .map(|t| format!(" ({:.0}%)", (*transferred_bytes as f64 / t as f64) * 100.0))
                    .unwrap_or_default();
                let size_text = match total_bytes {
                    Some(total) => format!(
                        "{} / {}{pct}",
                        monitor_ui::format_bytes(*transferred_bytes),
                        monitor_ui::format_bytes(*total)
                    ),
                    None => monitor_ui::format_bytes(*transferred_bytes),
                };
                div()
                    .flex()
                    .items_center()
                    .gap_2()
                    .px_3()
                    .py_1p5()
                    .bg(theme::panel())
                    .border_t_1()
                    .border_color(theme::green())
                    .text_xs()
                    .child(icon_badge(
                        dir_icon,
                        format!("ZMODEM · {dir_tag}"),
                        theme::green(),
                    ))
                    .child(
                        div()
                            .text_color(theme::text())
                            .truncate()
                            .child(filename.clone()),
                    )
                    .child(div().text_color(theme::muted()).child(size_text))
                    .child(div().flex_1())
                    .child(
                        banner_btn(
                            "zm-abort",
                            AppIcon::Close,
                            tr(lang, "common.cancel").to_owned(),
                            false,
                        )
                        .on_click(cx.listener(|this, _, _, cx| {
                            let _ = this.cancel_zmodem(cx);
                        })),
                    )
            }
            ZmodemUiState::Completed {
                filename,
                transferred_bytes,
                ..
            } => div()
                .flex()
                .items_center()
                .gap_2()
                .px_3()
                .py_1p5()
                .bg(theme::panel())
                .border_t_1()
                .border_color(theme::green())
                .text_xs()
                .child(icon_badge(AppIcon::CircleCheck, "ZMODEM", theme::green()))
                .child(div().text_color(theme::green()).truncate().child(format!(
                    "{}: {filename} ({})",
                    tr(lang, "zmodem.completed"),
                    monitor_ui::format_bytes(*transferred_bytes)
                )))
                .child(div().flex_1())
                .child(
                    banner_btn(
                        "zm-done-dismiss",
                        AppIcon::Close,
                        tr(lang, "common.close").to_owned(),
                        false,
                    )
                    .on_click(cx.listener(|this, _, _, cx| {
                        this.zmodem_state = None;
                        cx.notify();
                    })),
                ),
            ZmodemUiState::Failed { error, .. } => div()
                .flex()
                .items_center()
                .gap_2()
                .px_3()
                .py_1p5()
                .bg(theme::panel())
                .border_t_1()
                .border_color(theme::red())
                .text_xs()
                .child(icon_badge(AppIcon::CircleX, "ZMODEM", theme::red()))
                .child(
                    div()
                        .text_color(theme::red())
                        .truncate()
                        .child(format!("{}: {error}", tr(lang, "zmodem.failed"))),
                )
                .child(div().flex_1())
                .child(
                    banner_btn(
                        "zm-fail-dismiss",
                        AppIcon::Close,
                        tr(lang, "common.close").to_owned(),
                        false,
                    )
                    .on_click(cx.listener(|this, _, _, cx| {
                        this.zmodem_state = None;
                        cx.notify();
                    })),
                ),
        };
        Some(banner)
    }

    fn render_command_queue_banner(&self, cx: &mut Context<Self>) -> Option<Div> {
        let queue = self.pending_command_queue.as_ref()?;
        let lang = self.lang;
        let remaining = queue.remaining_line_count();
        let (border_color, badge_icon, badge_color, message) = match queue.phase {
            PendingQueuePhase::PausedForPassword => (
                theme::amber(),
                AppIcon::Lock,
                theme::amber(),
                match lang {
                    Lang::Zh => format!("已暂停后续 {remaining} 行命令 · 等待密码认证完成"),
                    Lang::En => {
                        format!("Paused {remaining} remaining line(s) · Waiting for password auth")
                    }
                },
            ),
            PendingQueuePhase::WaitingAfterAuthCommand | PendingQueuePhase::AwaitingAuthResult => (
                theme::accent(),
                AppIcon::Pause,
                theme::accent(),
                match lang {
                    Lang::Zh => format!("待发队列剩余 {remaining} 行 · 等待当前认证命令返回"),
                    Lang::En => {
                        format!("Queued {remaining} line(s) · Waiting for auth command to finish")
                    }
                },
            ),
            PendingQueuePhase::PausedAfterAuthFailure => (
                theme::red(),
                AppIcon::TriangleAlert,
                theme::red(),
                match lang {
                    Lang::Zh => format!("认证失败，已停止自动发送后续 {remaining} 行命令"),
                    Lang::En => {
                        format!("Authentication failed · Stopped {remaining} remaining line(s)")
                    }
                },
            ),
        };
        Some(
            div()
                .flex()
                .items_center()
                .gap_2()
                .px_3()
                .py_1p5()
                .bg(theme::panel())
                .border_t_1()
                .border_color(border_color)
                .text_xs()
                .child(icon_badge(
                    badge_icon,
                    tr(lang, "terminal.queue_badge").to_owned(),
                    badge_color,
                ))
                .child(
                    div()
                        .flex_1()
                        .min_w_0()
                        .truncate()
                        .text_color(theme::text())
                        .child(message),
                )
                .child(
                    banner_btn(
                        "cmd-queue-next-line",
                        AppIcon::ArrowRight,
                        tr(lang, "terminal.queue_send_next_line").to_owned(),
                        false,
                    )
                    .on_click(cx.listener(|this, _, _, cx| {
                        let _ = this.send_next_queued_line(cx);
                    })),
                )
                .child(
                    banner_btn(
                        "cmd-queue-resume",
                        AppIcon::Play,
                        tr(lang, "terminal.queue_resume_all").to_owned(),
                        queue.phase != PendingQueuePhase::PausedForPassword,
                    )
                    .on_click(cx.listener(|this, _, _, cx| {
                        let _ = this.resume_queued_commands(cx);
                    })),
                )
                .child(
                    banner_btn(
                        "cmd-queue-cancel",
                        AppIcon::Close,
                        tr(lang, "terminal.queue_cancel_remaining").to_owned(),
                        false,
                    )
                    .on_click(cx.listener(|this, _, _, cx| {
                        this.cancel_queued_commands(cx);
                    })),
                ),
        )
    }
}

fn banner_btn(
    id: impl Into<ElementId>,
    kind: AppIcon,
    label: impl Into<SharedString>,
    accent: bool,
) -> Stateful<Div> {
    div()
        .id(id)
        .h(px(26.))
        .flex_shrink_0()
        .flex()
        .items_center()
        .gap_1()
        .px_2p5()
        .rounded_md()
        .border_1()
        .border_color(if accent {
            theme::accent()
        } else {
            theme::border()
        })
        .bg(if accent {
            theme::accent()
        } else {
            theme::elevated()
        })
        .text_color(if accent {
            rgb(0xffffff).into()
        } else {
            theme::text()
        })
        .whitespace_nowrap()
        .cursor_pointer()
        .child(icon(kind, 12.))
        .child(label.into())
}

impl Focusable for TerminalView {
    fn focus_handle(&self, _: &App) -> FocusHandle {
        self.focus.clone()
    }
}

impl Drop for TerminalView {
    fn drop(&mut self) {
        let _ = self.stop_recording();
        // Backend also guards cleanup in Drop; explicit close terminates
        // the child/socket/port when the last view/tab reference is released.
        let _ = self.backend.close();
    }
}

impl Render for TerminalView {
    fn render(&mut self, _: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        self.sync_viewport();
        let layout_view = cx.entity();
        let paint_view = cx.entity();
        let lang = self.lang;
        let (status, status_color) = if let Some(error) = &self.error {
            (error.clone(), theme::red())
        } else if self.finished {
            (
                tr(lang, "terminal.status_exited").to_owned(),
                theme::amber(),
            )
        } else if let Some(notice) = &self.notice {
            (notice.clone(), theme::amber())
        } else {
            (
                tr(lang, "terminal.status_running").to_owned(),
                theme::muted(),
            )
        };
        let zmodem_banner = self.render_zmodem_banner(cx);
        let queue_banner = self.render_command_queue_banner(cx);
        let recording = self.is_recording();
        let protocol = self.localized_protocol_label(lang);
        let proto_icon = self.protocol_icon();

        div()
            .id("terminal")
            .size_full()
            .min_w_0()
            .min_h_0()
            .flex()
            .flex_col()
            .bg(theme::background())
            .track_focus(&self.focus)
            .key_context("Terminal")
            .on_key_down(cx.listener(Self::on_key_down))
            .drag_over::<ExternalPaths>(|style, _, _, _| {
                style.border_2().border_color(theme::accent())
            })
            .on_drop::<ExternalPaths>(cx.listener(Self::on_external_paths_drop))
            .child(
                div()
                    .flex_1()
                    .min_h_0()
                    .min_w_0()
                    .overflow_hidden()
                    .cursor(CursorStyle::IBeam)
                    .on_mouse_down(MouseButton::Left, cx.listener(Self::on_mouse_down))
                    .on_mouse_move(cx.listener(Self::on_mouse_move))
                    .on_scroll_wheel(cx.listener(Self::on_scroll))
                    .on_mouse_up(MouseButton::Left, cx.listener(Self::on_mouse_up))
                    .on_mouse_up_out(MouseButton::Left, cx.listener(Self::on_mouse_up))
                    .child(
                        canvas(
                            move |bounds, window, cx| {
                                layout_view.update(cx, |view, _| view.layout_grid(bounds, window))
                            },
                            move |bounds, _, window, cx| {
                                let focus = paint_view.read(cx).focus.clone();
                                window.handle_input(
                                    &focus,
                                    ElementInputHandler::new(bounds, paint_view.clone()),
                                    cx,
                                );
                                paint_view
                                    .update(cx, |view, cx| view.paint_grid(bounds, window, cx));
                            },
                        )
                        .size_full(),
                    ),
            )
            .when_some(queue_banner, |el, banner| el.child(banner))
            .when_some(zmodem_banner, |el, banner| el.child(banner))
            .child(
                div()
                    .h(px(28.))
                    .flex_shrink_0()
                    .flex()
                    .items_center()
                    .gap_2()
                    .px_3()
                    .bg(theme::sidebar())
                    .border_t_1()
                    .border_color(theme::border())
                    .text_xs()
                    .child(icon_badge(proto_icon, protocol, theme::muted()))
                    .child(
                        div()
                            .flex_1()
                            .min_w_0()
                            .truncate()
                            .text_color(status_color)
                            .child(status),
                    )
                    .when(recording, |bar| {
                        bar.child(icon_badge(
                            AppIcon::CircleDot,
                            tr(lang, "terminal.recording_active").to_owned(),
                            theme::red(),
                        ))
                    }),
            )
    }
}

// The editable document is only the uncommitted IME buffer, never remote output.
// Once committed, text is sent exactly once and the local buffer is discarded.
impl EntityInputHandler for TerminalView {
    fn text_for_range(
        &mut self,
        range: Range<usize>,
        actual: &mut Option<Range<usize>>,
        _: &mut Window,
        _: &mut Context<Self>,
    ) -> Option<String> {
        let bytes = utf16_to_bytes(&self.preedit, range);
        *actual = Some(
            self.preedit[..bytes.start].encode_utf16().count()
                ..self.preedit[..bytes.end].encode_utf16().count(),
        );
        Some(self.preedit[bytes].to_owned())
    }

    fn selected_text_range(
        &mut self,
        _: bool,
        _: &mut Window,
        _: &mut Context<Self>,
    ) -> Option<UTF16Selection> {
        (!self.finished).then(|| UTF16Selection {
            range: self.ime_selection.clone(),
            reversed: false,
        })
    }

    fn marked_text_range(&self, _: &mut Window, _: &mut Context<Self>) -> Option<Range<usize>> {
        (!self.preedit.is_empty()).then(|| 0..self.preedit.encode_utf16().count())
    }

    fn unmark_text(&mut self, _: &mut Window, cx: &mut Context<Self>) {
        // Cancellation must not execute an uncommitted composition.
        self.preedit.clear();
        self.ime_selection = 0..0;
        self.ime_line = None;
        cx.notify();
    }

    fn replace_text_in_range(
        &mut self,
        range: Option<Range<usize>>,
        text: &str,
        _: &mut Window,
        cx: &mut Context<Self>,
    ) {
        let committed = if let Some(range) = range {
            let bytes = utf16_to_bytes(&self.preedit, range);
            let mut value = self.preedit.clone();
            value.replace_range(bytes, text);
            value
        } else {
            text.to_owned()
        };
        self.preedit.clear();
        self.ime_selection = 0..0;
        self.ime_line = None;
        match text_input_bytes(&committed, false) {
            Ok(bytes) if !bytes.is_empty() => self.send_input(&bytes, cx),
            Ok(_) => cx.notify(),
            Err(_) => {
                self.notice = Some(tr(self.lang, "terminal.paste_blocked").into());
                cx.notify();
            }
        }
    }

    fn replace_and_mark_text_in_range(
        &mut self,
        range: Option<Range<usize>>,
        text: &str,
        selected: Option<Range<usize>>,
        _: &mut Window,
        cx: &mut Context<Self>,
    ) {
        if text_input_bytes(text, false).is_err() {
            self.preedit.clear();
            self.ime_selection = 0..0;
            self.ime_line = None;
            self.notice = Some(tr(self.lang, "terminal.paste_blocked").into());
            cx.notify();
            return;
        }
        let bytes = range
            .map(|range| utf16_to_bytes(&self.preedit, range))
            .unwrap_or(0..self.preedit.len());
        let start = self.preedit[..bytes.start].encode_utf16().count();
        self.preedit.replace_range(bytes, text);
        let length = self.preedit.encode_utf16().count();
        let selected = selected
            .map(|range| (start + range.start).min(length)..(start + range.end).min(length))
            .unwrap_or(length..length);
        let bytes = utf16_to_bytes(&self.preedit, selected);
        self.ime_selection = self.preedit[..bytes.start].encode_utf16().count()
            ..self.preedit[..bytes.end].encode_utf16().count();
        self.ime_line = None;
        cx.notify();
    }

    fn bounds_for_range(
        &mut self,
        range: Range<usize>,
        _: Bounds<Pixels>,
        _: &mut Window,
        _: &mut Context<Self>,
    ) -> Option<Bounds<Pixels>> {
        let mut bounds = self.cursor_bounds()?;
        if let Some(line) = &self.ime_line {
            let bytes = utf16_to_bytes(&self.preedit, range);
            let start = line.x_for_index(bytes.start);
            let end = line.x_for_index(bytes.end);
            bounds.origin.x += start;
            bounds.size.width = (end - start).max(px(1.));
        }
        Some(bounds)
    }

    fn character_index_for_point(
        &mut self,
        position: Point<Pixels>,
        _: &mut Window,
        _: &mut Context<Self>,
    ) -> Option<usize> {
        let bounds = self.cursor_bounds()?;
        if position.y < bounds.top() || position.y > bounds.bottom() {
            return None;
        }
        let byte = self
            .ime_line
            .as_ref()
            .map(|line| line.closest_index_for_x(position.x - bounds.left()))
            .unwrap_or(0);
        Some(self.preedit[..byte].encode_utf16().count())
    }
}

fn clamp_font_size(font_size: f32) -> f32 {
    if font_size.is_finite() {
        font_size.clamp(8., 48.)
    } else {
        14.
    }
}

fn grid_dimensions(bounds: Size<Pixels>, cell: Size<Pixels>) -> Option<(u16, u16)> {
    if bounds.width <= px(0.) || bounds.height <= px(0.) {
        return None;
    }
    let rows = (bounds.height / cell.height)
        .floor()
        .clamp(1., i16::MAX as f32) as u16;
    let cols = (bounds.width / cell.width)
        .floor()
        .clamp(1., i16::MAX as f32) as u16;
    Some((rows, cols))
}

fn visible_cursor(viewport: &TerminalViewport) -> CellPosition {
    let (rows, cols) = viewport.size();
    let (row, col) = viewport.cursor_position();
    let row = row.min(rows.saturating_sub(1));
    let mut col = col.min(cols.saturating_sub(1));
    if viewport
        .cell(row, col)
        .is_some_and(ViewportCell::is_wide_continuation)
    {
        col = col.saturating_sub(1);
    }
    (row, col)
}

fn selection_range(
    viewport: &TerminalViewport,
    (a, b): (CellPosition, CellPosition),
) -> (CellPosition, CellPosition) {
    let (mut start, mut end) = if a <= b { (a, b) } else { (b, a) };
    if viewport
        .cell(start.0, start.1)
        .is_some_and(ViewportCell::is_wide_continuation)
    {
        start.1 = start.1.saturating_sub(1);
    }
    end.1 = (end.1
        + if viewport
            .cell(end.0, end.1)
            .is_some_and(ViewportCell::is_wide)
        {
            2
        } else {
            1
        })
    .min(viewport.size().1);
    (start, end)
}

fn selection_text(
    backend: &TerminalBackend,
    viewport: &TerminalViewport,
    selection: (CellPosition, CellPosition),
) -> String {
    let (start, end) = selection_range(viewport, selection);
    backend.selection_contents(start, end)
}

fn text_run(text: &str, font: Font, color: Hsla, underline: bool) -> TextRun {
    TextRun {
        len: text.len(),
        font,
        color,
        background_color: None,
        strikethrough: None,
        underline: underline.then_some(UnderlineStyle {
            color: Some(color),
            thickness: px(1.),
            wavy: false,
        }),
    }
}

fn cell_colors(cell: &ViewportCell) -> (Hsla, Hsla) {
    let foreground = ansi_color(cell.fgcolor(), theme::text());
    let background = ansi_color(cell.bgcolor(), theme::background());
    if cell.inverse() {
        (background, foreground)
    } else {
        (foreground, background)
    }
}

fn ansi_color(color: vt100::Color, default: Hsla) -> Hsla {
    match color {
        vt100::Color::Default => default,
        vt100::Color::Rgb(r, g, b) => {
            rgb((u32::from(r) << 16) | (u32::from(g) << 8) | u32::from(b)).into()
        }
        vt100::Color::Idx(index) => rgb(indexed_rgb(index)).into(),
    }
}

fn indexed_rgb(index: u8) -> u32 {
    const ANSI: [u32; 16] = [
        0x000000, 0xcd0000, 0x00cd00, 0xcdcd00, 0x0000ee, 0xcd00cd, 0x00cdcd, 0xe5e5e5, 0x7f7f7f,
        0xff0000, 0x00ff00, 0xffff00, 0x5c5cff, 0xff00ff, 0x00ffff, 0xffffff,
    ];
    match index {
        0..=15 => ANSI[index as usize],
        16..=231 => {
            let n = u32::from(index - 16);
            let channel = |n| if n == 0 { 0 } else { 55 + n * 40 };
            (channel(n / 36) << 16) | (channel(n / 6 % 6) << 8) | channel(n % 6)
        }
        _ => u32::from(8 + (index - 232) * 10) * 0x010101,
    }
}

/// 将粘贴文本中的 `\r\n` 与独立 `\r` 规范化为 `\n`，完整保留原始分行结构与空白行。
pub(crate) fn normalize_multiline_paste(text: &str) -> String {
    text.replace("\r\n", "\n").replace('\r', "\n")
}

fn is_disallowed_command_char(ch: char) -> bool {
    (ch.is_control() && !matches!(ch, '\n' | '\t')) || matches!(ch, '\u{2028}' | '\u{2029}')
}

/// 校验并构造发送至终端的命令载荷：支持单行及多行命令，
/// 完整保留原始分行、空白行与缩进，将换行规范化为 `\r` 并确保以 `\r` 结尾。
pub(crate) fn format_command_payload(command: &str, lang: Lang) -> Result<String> {
    let normalized = normalize_multiline_paste(command);
    if normalized.trim().is_empty() {
        bail!("{}", tr(lang, "terminal.enter_cmd_first"));
    }
    if normalized.chars().any(is_disallowed_command_char) {
        bail!("{}", tr(lang, "terminal.ctrl_chars_err"));
    }
    let mut payload = normalized.replace('\n', "\r");
    if !payload.ends_with('\r') {
        payload.push('\r');
    }
    Ok(payload)
}

/// 校验并构造交互式密码提交载荷：仅去除首尾误带的 `\r`/`\n`（完整保留密码内空格与符号），
/// 拒绝空密码、内部多行或终端控制字符，保证仅附加单个 `\r`。
pub(crate) fn format_password_payload(input: &str, lang: Lang) -> Result<String> {
    let trimmed = input.trim_matches(['\r', '\n']);
    if trimmed.is_empty() {
        bail!("{}", tr(lang, "terminal.enter_password_first"));
    }
    if trimmed.contains(['\r', '\n']) {
        bail!("{}", tr(lang, "terminal.password_multiline_err"));
    }
    if trimmed
        .chars()
        .any(|ch| (ch.is_control() && ch != '\t') || matches!(ch, '\u{2028}' | '\u{2029}'))
    {
        bail!("{}", tr(lang, "terminal.password_ctrl_chars_err"));
    }
    Ok(format!("{trimmed}\r"))
}

/// 密码提示态下向终端画布粘贴的字节编码：去除首尾换行且强制关闭 bracketed paste 包裹，
/// 避免 `\x1b[200~...\x1b[201~` 被 `sudo-rs` / `sudo` 误计为密码字符。
pub(crate) fn password_paste_bytes(text: &str) -> Result<Vec<u8>> {
    let trimmed = text.trim_matches(['\r', '\n']);
    if trimmed
        .chars()
        .any(|ch| ch.is_control() || matches!(ch, '\u{2028}' | '\u{2029}'))
    {
        bail!("Password paste blocked: multiline or control characters detected.");
    }
    Ok(trimmed.as_bytes().to_vec())
}

fn contains_ascii_word(haystack_lower: &str, word: &str) -> bool {
    let bytes = haystack_lower.as_bytes();
    let needle = word.as_bytes();
    if needle.is_empty() || bytes.len() < needle.len() {
        return false;
    }
    let mut offset = 0;
    while let Some(pos) = haystack_lower[offset..].find(word) {
        let start = offset + pos;
        let end = start + needle.len();
        let left_ok = start == 0 || !bytes[start - 1].is_ascii_alphanumeric();
        let right_ok = end == bytes.len() || !bytes[end].is_ascii_alphanumeric();
        if left_ok && right_ok {
            return true;
        }
        offset = start + 1;
    }
    false
}

fn looks_like_log_prefix(text: &str) -> bool {
    let trimmed = text.trim_start();
    let bytes = trimmed.as_bytes();
    // YYYY-MM-DD / HH:MM:SS 日志前缀
    let is_iso_date = bytes.len() >= 10
        && bytes[0..4].iter().all(u8::is_ascii_digit)
        && bytes[4] == b'-'
        && bytes[5..7].iter().all(u8::is_ascii_digit)
        && bytes[7] == b'-';
    let is_time = bytes.len() >= 8
        && bytes[0..2].iter().all(u8::is_ascii_digit)
        && bytes[2] == b':'
        && bytes[3..5].iter().all(u8::is_ascii_digit)
        && bytes[5] == b':';
    if is_iso_date || is_time {
        return true;
    }
    let upper = trimmed.to_ascii_uppercase();
    ["INFO ", "WARN ", "WARNING ", "ERROR ", "DEBUG ", "TRACE "]
        .iter()
        .any(|prefix| upper.starts_with(prefix))
}

fn looks_like_shell_command_line(text: &str) -> bool {
    ["$ ", "# ", "❯ ", "➜ "]
        .iter()
        .any(|delim| text.contains(delim))
}

fn match_password_prompt_candidate(candidate_raw: &str) -> Option<String> {
    let trimmed = candidate_raw.trim_end();
    if trimmed.is_empty() {
        return None;
    }
    // 兼容 sudo-rs `pwfeedback` 在提示符后回显的 `*` / `•` 掩码字符
    let without_mask = trimmed
        .trim_end_matches(|ch: char| ch == '*' || ch == '•' || ch.is_whitespace())
        .trim_end();
    let body = without_mask
        .strip_suffix(':')
        .or_else(|| without_mask.strip_suffix('：'))?
        .trim();
    if body.is_empty() || body.chars().count() > 200 {
        return None;
    }
    if looks_like_shell_command_line(body)
        || looks_like_log_prefix(body)
        || body.contains(['=', '{', '}', ';', '|'])
        || body.contains("http://")
        || body.contains("https://")
    {
        return None;
    }
    let lower = body.to_ascii_lowercase();
    if [
        "authentication failed",
        "sorry, try again",
        "incorrect",
        "permission denied",
        "failed",
        "error",
        "warning",
        "fatal",
    ]
    .iter()
    .any(|bad| lower.contains(bad))
    {
        return None;
    }
    let matched = contains_ascii_word(&lower, "password")
        || contains_ascii_word(&lower, "passphrase")
        || contains_ascii_word(&lower, "passcode")
        || contains_ascii_word(&lower, "otp")
        || lower.contains("verification code")
        || lower.contains("authenticator code")
        || lower.contains("2fa code")
        || lower.contains("enter pin")
        || lower.contains("pin code")
        || lower == "pin"
        || lower.ends_with(" pin")
        || body.contains("密码")
        || body.contains("口令");
    if matched {
        Some(without_mask.trim().to_owned())
    } else {
        None
    }
}

/// 检测终端当前光标所在行是否正处于交互式密码/口令提示状态（如 `sudo`、`sudo-rs`、`su`、`doas`、`ssh`、`passwd` 等）。
pub(crate) fn detect_password_prompt(viewport: &TerminalViewport) -> Option<String> {
    if viewport.alternate_screen() || viewport.scrollback() > 0 {
        return None;
    }
    let (cur_row, _) = viewport.cursor_position();
    let raw = viewport.row_text(cur_row);
    if let Some(matched) = match_password_prompt_candidate(&raw) {
        return Some(matched);
    }
    // 窄分屏下较长提示（如 SSH 私钥 passphrase）可能软换行到下一行：当上一行填满至右边界时拼接复检。
    let (_, cols) = viewport.size();
    if cur_row > 0
        && cols > 0
        && raw
            .trim_end()
            .trim_end_matches(|ch: char| ch == '*' || ch == '•' || ch.is_whitespace())
            .ends_with([':', '：'])
        && viewport
            .cell(cur_row - 1, cols - 1)
            .is_some_and(|cell| !cell.contents().is_empty())
    {
        let combined = format!("{}{}", viewport.row_text(cur_row - 1), raw);
        return match_password_prompt_candidate(&combined);
    }
    None
}

fn is_auth_failure_line(line: &str) -> bool {
    let trimmed = line.trim();
    if trimmed.is_empty() {
        return false;
    }
    let lower = trimmed.to_ascii_lowercase();
    // 重试提示并非最终失败（用户仍可继续输入密码）
    if lower.contains("try again") {
        return false;
    }
    lower.contains("incorrect authentication attempts")
        || lower.contains("incorrect password attempts")
        || lower.contains("authentication failure")
        || lower.contains("doas: authentication failed")
        || lower.contains("sudo: authentication failed")
        || lower.contains("timed out reading password")
        || lower.contains("permission denied (")
        || lower.contains("too many authentication failures")
        || lower.contains("kinit: preauthentication failed")
        || lower.contains("kinit: password incorrect")
        || trimmed.contains("认证失败")
        || trimmed.contains("鉴定故障")
        || trimmed.contains("次错误密码尝试")
        || trimmed.contains("密码尝试次数过多")
}

fn count_auth_failure_lines(viewport: &TerminalViewport) -> usize {
    let (rows, _) = viewport.size();
    (0..rows)
        .filter(|&row| is_auth_failure_line(&viewport.row_text(row)))
        .count()
}

fn detect_new_auth_failure(
    viewport: &TerminalViewport,
    baseline_count: usize,
    baseline_cursor_snapshot: &(u16, String),
) -> bool {
    if viewport.alternate_screen() || viewport.scrollback() > 0 {
        return false;
    }
    if count_auth_failure_lines(viewport) > baseline_count {
        return true;
    }
    // 满屏滚动场景下，旧失败行可能滚出顶部导致总数不变；检查当前光标行及紧邻上一行
    let (cur_row, _) = viewport.cursor_position();
    let cur_text = viewport.row_text(cur_row);
    if (cur_row, cur_text.as_str())
        == (
            baseline_cursor_snapshot.0,
            baseline_cursor_snapshot.1.as_str(),
        )
    {
        return false;
    }
    if is_auth_failure_line(&cur_text) {
        return true;
    }
    cur_row
        .checked_sub(1)
        .is_some_and(|prev| is_auth_failure_line(&viewport.row_text(prev)))
}

fn is_bare_shell_prompt_line(raw: &str, cur_col: u16) -> bool {
    let trimmed = raw.trim_end();
    if trimmed.is_empty() || trimmed.chars().count() > 160 {
        return false;
    }
    let Some(last) = trimmed.chars().last() else {
        return false;
    };
    let has_trailing_space =
        raw.len() > trimmed.len() || usize::from(cur_col) > trimmed.chars().count();
    match last {
        '$' | '#' | '%' | '❯' | '➜' | '»' => has_trailing_space,
        '>' => {
            // 排除 bash PS2 裸 `>` 续行提示与 HTML/XML 结尾标签
            has_trailing_space
                && trimmed.len() >= 3
                && !trimmed.ends_with("/>")
                && !trimmed.contains("</")
                && (trimmed.starts_with("PS ")
                    || trimmed.contains(":\\")
                    || trimmed.contains('@')
                    || trimmed.contains('~')
                    || trimmed.contains('/'))
        }
        _ => false,
    }
}

fn extract_shell_prompt_prefix(viewport: &TerminalViewport) -> Option<String> {
    if viewport.alternate_screen()
        || viewport.scrollback() > 0
        || detect_password_prompt(viewport).is_some()
    {
        return None;
    }
    let (cur_row, cur_col) = viewport.cursor_position();
    let raw = viewport.row_text(cur_row);
    if is_bare_shell_prompt_line(&raw, cur_col) {
        Some(raw.trim_end().to_owned())
    } else {
        None
    }
}

fn looks_like_shell_prompt(viewport: &TerminalViewport, baseline_prefix: Option<&str>) -> bool {
    if viewport.alternate_screen()
        || viewport.scrollback() > 0
        || detect_password_prompt(viewport).is_some()
    {
        return false;
    }
    let (cur_row, cur_col) = viewport.cursor_position();
    let raw = viewport.row_text(cur_row);
    let trimmed = raw.trim_end();
    if trimmed.is_empty() {
        return false;
    }
    if let Some(prefix) = baseline_prefix
        && trimmed == prefix
    {
        return true;
    }
    is_bare_shell_prompt_line(&raw, cur_col)
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum ShellBlock {
    If,
    Loop,
    Case,
    Brace,
}

fn is_env_assignment(word: &str) -> bool {
    let Some((name, _)) = word.split_once('=') else {
        return false;
    };
    let mut chars = name.chars();
    let Some(first) = chars.next() else {
        return false;
    };
    (first.is_ascii_alphabetic() || first == '_')
        && chars.all(|ch| ch.is_ascii_alphanumeric() || ch == '_')
}

fn sudo_args_disable_prompt(args: &[String]) -> bool {
    let mut i = 0;
    while i < args.len() {
        let arg = args[i].as_str();
        if arg == "--" || !arg.starts_with('-') || arg == "-" {
            break;
        }
        if matches!(
            arg,
            "-n" | "--non-interactive" | "--help" | "-V" | "--version"
        ) {
            return true;
        }
        // 带参数值的 sudo 选项，跳过其紧随参数值
        if matches!(
            arg,
            "-u" | "-g" | "-p" | "-C" | "-D" | "-R" | "-T" | "-U" | "-r" | "-t" | "-h"
        ) {
            if arg == "-h" && i + 1 == args.len() {
                return true;
            }
            i += 2;
            continue;
        }
        if !arg.starts_with("--") && arg.len() > 2 {
            // 组合短选项（如 `-kn`、`-nE`）
            let flags = &arg[1..];
            if flags.contains('n') || flags.contains('V') {
                return true;
            }
        }
        i += 1;
    }
    false
}

fn ssh_args_batch_mode(args: &[String]) -> bool {
    for (idx, arg) in args.iter().enumerate() {
        let lower = arg.to_ascii_lowercase();
        if lower == "-obatchmode=yes" || lower == "batchmode=yes" {
            return true;
        }
        if arg == "-o"
            && let Some(next) = args.get(idx + 1)
            && next.eq_ignore_ascii_case("batchmode=yes")
        {
            return true;
        }
    }
    false
}

fn clause_has_interactive_auth_command(words: &[String]) -> bool {
    let mut idx = 0;
    while idx < words.len() {
        let w = words[idx].as_str();
        if matches!(
            w,
            "if" | "then" | "elif" | "else" | "do" | "while" | "until" | "!" | "{" | "("
        ) {
            idx += 1;
            continue;
        }
        if is_env_assignment(w) {
            idx += 1;
            continue;
        }
        let base = w.rsplit('/').next().unwrap_or(w);
        match base {
            "env" => {
                idx += 1;
                while idx < words.len() {
                    let a = words[idx].as_str();
                    if a == "--" {
                        idx += 1;
                        break;
                    }
                    if matches!(a, "-u" | "-C" | "-S" | "--unset" | "--chdir") {
                        idx += 2;
                        continue;
                    }
                    if a.starts_with('-') || is_env_assignment(a) {
                        idx += 1;
                        continue;
                    }
                    break;
                }
            }
            "nohup" | "time" | "command" | "builtin" | "exec" => {
                idx += 1;
                while idx < words.len() && words[idx].starts_with('-') {
                    if words[idx] == "-a" && base == "exec" {
                        idx += 2;
                    } else if words[idx] == "--" {
                        idx += 1;
                        break;
                    } else {
                        idx += 1;
                    }
                }
            }
            "nice" => {
                idx += 1;
                while idx < words.len() && words[idx].starts_with('-') {
                    if words[idx] == "-n" {
                        idx += 2;
                    } else {
                        idx += 1;
                    }
                }
            }
            "ionice" => {
                idx += 1;
                while idx < words.len() && words[idx].starts_with('-') {
                    if matches!(words[idx].as_str(), "-c" | "-n") {
                        idx += 2;
                    } else {
                        idx += 1;
                    }
                }
            }
            "timeout" => {
                idx += 1;
                while idx < words.len() && words[idx].starts_with('-') {
                    if matches!(words[idx].as_str(), "-s" | "-k") {
                        idx += 2;
                    } else {
                        idx += 1;
                    }
                }
                // 跳过 timeout 时长参数
                if idx < words.len() {
                    idx += 1;
                }
            }
            "xargs" => {
                idx += 1;
                while idx < words.len() && words[idx].starts_with('-') {
                    if matches!(
                        words[idx].as_str(),
                        "-I" | "-n" | "-P" | "-L" | "-d" | "-E" | "-s"
                    ) {
                        idx += 2;
                    } else {
                        idx += 1;
                    }
                }
            }
            "sudo" => {
                return !sudo_args_disable_prompt(&words[idx + 1..]);
            }
            "ssh" | "scp" | "sftp" => {
                return !ssh_args_batch_mode(&words[idx + 1..]);
            }
            "su" | "doas" | "pkexec" | "runuser" | "passwd" | "chsh" | "chfn" | "visudo"
            | "sudoedit" | "kinit" | "login" => {
                return true;
            }
            _ => return false,
        }
    }
    false
}

/// 解析单行 Shell 中的命令子句，判断是否调用了 `sudo` / `su` / `doas` / `ssh` 等可能提示密码的交互命令。
pub(crate) fn line_has_interactive_auth_command(line: &str) -> bool {
    let mut clauses: Vec<Vec<String>> = Vec::new();
    let mut current_clause: Vec<String> = Vec::new();
    let mut current_word = String::new();
    let mut quote: Option<char> = None;
    let mut chars = line.chars().peekable();

    let flush_word = |word: &mut String, clause: &mut Vec<String>| {
        if !word.is_empty() {
            clause.push(std::mem::take(word));
        }
    };
    let flush_clause =
        |word: &mut String, clause: &mut Vec<String>, clauses: &mut Vec<Vec<String>>| {
            flush_word(word, clause);
            if !clause.is_empty() {
                clauses.push(std::mem::take(clause));
            }
        };

    while let Some(ch) = chars.next() {
        match quote {
            Some('\'') => {
                if ch == '\'' {
                    quote = None;
                } else {
                    current_word.push(ch);
                }
            }
            Some('"') => {
                if ch == '\\' {
                    if let Some(next) = chars.next() {
                        current_word.push(next);
                    }
                } else if ch == '"' {
                    quote = None;
                } else {
                    current_word.push(ch);
                }
            }
            None => match ch {
                '#' if current_word.is_empty() => break,
                '\'' | '"' => quote = Some(ch),
                '\\' => {
                    if let Some(next) = chars.next() {
                        current_word.push(next);
                    }
                }
                c if c.is_whitespace() => flush_word(&mut current_word, &mut current_clause),
                ';' | '|' | '&' | '`' => {
                    flush_clause(&mut current_word, &mut current_clause, &mut clauses);
                    if matches!(ch, '|' | '&') && chars.peek() == Some(&ch) {
                        chars.next();
                    }
                }
                '$' if chars.peek() == Some(&'(') => {
                    chars.next();
                    flush_clause(&mut current_word, &mut current_clause, &mut clauses);
                }
                ')' => {
                    flush_clause(&mut current_word, &mut current_clause, &mut clauses);
                }
                _ => current_word.push(ch),
            },
            _ => {}
        }
    }
    flush_clause(&mut current_word, &mut current_clause, &mut clauses);
    clauses
        .iter()
        .any(|words| clause_has_interactive_auth_command(words))
}

fn parse_heredoc_delimiter(rest: &str) -> Option<(String, bool)> {
    let (strip_tabs, after_dash) = match rest.strip_prefix('-') {
        Some(tail) => (true, tail),
        None => (false, rest),
    };
    let trimmed = after_dash.trim_start_matches([' ', '\t']);
    if trimmed.is_empty() {
        return None;
    }
    let mut delim = String::new();
    let mut chars = trimmed.chars();
    let mut quote: Option<char> = None;
    while let Some(ch) = chars.next() {
        match quote {
            Some(q) => {
                if ch == q {
                    quote = None;
                } else {
                    delim.push(ch);
                }
            }
            None => match ch {
                '\'' | '"' => quote = Some(ch),
                '\\' => {
                    if let Some(next) = chars.next() {
                        delim.push(next);
                    }
                }
                c if c.is_whitespace() || matches!(c, ';' | '|' | '&' | '<' | '>' | '(' | ')') => {
                    break;
                }
                _ => delim.push(ch),
            },
        }
    }
    if delim.is_empty() {
        None
    } else {
        Some((delim, strip_tabs))
    }
}

fn update_shell_line_state(
    line: &str,
    quote_state: &mut Option<char>,
    block_stack: &mut Vec<ShellBlock>,
    active_heredoc: &mut Option<(String, bool)>,
    prev_continued: &mut bool,
) {
    let mut at_cmd_pos = !*prev_continued;
    let mut token = String::new();
    let mut token_was_quoted = false;
    let mut trailing_backslashes = 0usize;
    let mut saw_comment = false;

    let mut apply_token = |tok: &mut String, quoted: &mut bool, cmd_pos: &mut bool| {
        if tok.is_empty() {
            return;
        }
        if !*quoted {
            match tok.as_str() {
                "if" if *cmd_pos => {
                    block_stack.push(ShellBlock::If);
                    *cmd_pos = true;
                }
                "fi" => {
                    if let Some(pos) = block_stack.iter().rposition(|b| *b == ShellBlock::If) {
                        block_stack.truncate(pos);
                    }
                    *cmd_pos = false;
                }
                "for" | "while" | "until" | "select" if *cmd_pos => {
                    block_stack.push(ShellBlock::Loop);
                    *cmd_pos = matches!(tok.as_str(), "while" | "until");
                }
                "done" => {
                    if let Some(pos) = block_stack.iter().rposition(|b| *b == ShellBlock::Loop) {
                        block_stack.truncate(pos);
                    }
                    *cmd_pos = false;
                }
                "case" if *cmd_pos => {
                    block_stack.push(ShellBlock::Case);
                    *cmd_pos = false;
                }
                "esac" => {
                    if let Some(pos) = block_stack.iter().rposition(|b| *b == ShellBlock::Case) {
                        block_stack.truncate(pos);
                    }
                    *cmd_pos = false;
                }
                "{" => {
                    block_stack.push(ShellBlock::Brace);
                    *cmd_pos = true;
                }
                "}" => {
                    if let Some(pos) = block_stack.iter().rposition(|b| *b == ShellBlock::Brace) {
                        block_stack.truncate(pos);
                    }
                    *cmd_pos = false;
                }
                "then" | "else" | "elif" | "do" | "!" => {
                    *cmd_pos = true;
                }
                t if t.ends_with("()") => {
                    *cmd_pos = true;
                }
                t if *cmd_pos && is_env_assignment(t) => {}
                _ => {
                    *cmd_pos = false;
                }
            }
        } else {
            *cmd_pos = false;
        }
        tok.clear();
        *quoted = false;
    };

    let mut iter = line.char_indices().peekable();
    while let Some((byte_idx, ch)) = iter.next() {
        match *quote_state {
            Some('\'') => {
                trailing_backslashes = 0;
                if ch == '\'' {
                    *quote_state = None;
                }
            }
            Some('"') => {
                if ch == '\\' {
                    trailing_backslashes += 1;
                    if iter.peek().is_some() {
                        iter.next();
                        trailing_backslashes = 0;
                    }
                } else {
                    trailing_backslashes = 0;
                    if ch == '"' {
                        *quote_state = None;
                    }
                }
            }
            None => match ch {
                '#' if token.is_empty() => {
                    saw_comment = true;
                    break;
                }
                '\'' | '"' => {
                    trailing_backslashes = 0;
                    *quote_state = Some(ch);
                    token_was_quoted = true;
                }
                '\\' => {
                    if iter.peek().is_some() {
                        iter.next();
                        trailing_backslashes = 0;
                    } else {
                        trailing_backslashes += 1;
                    }
                }
                c if c.is_whitespace() => {
                    trailing_backslashes = 0;
                    apply_token(&mut token, &mut token_was_quoted, &mut at_cmd_pos);
                }
                ';' | '|' | '&' => {
                    trailing_backslashes = 0;
                    apply_token(&mut token, &mut token_was_quoted, &mut at_cmd_pos);
                    if matches!(ch, '|' | '&') && iter.peek().is_some_and(|&(_, next)| next == ch) {
                        iter.next();
                    }
                    at_cmd_pos = true;
                }
                '<' => {
                    trailing_backslashes = 0;
                    apply_token(&mut token, &mut token_was_quoted, &mut at_cmd_pos);
                    if iter.peek().is_some_and(|&(_, next)| next == '<') {
                        iter.next();
                        if iter.peek().is_some_and(|&(_, next)| next == '<') {
                            // `<<<` here-string，并非 heredoc
                            iter.next();
                        } else if active_heredoc.is_none() {
                            let rest_start = byte_idx + 2;
                            if let Some(parsed) = parse_heredoc_delimiter(&line[rest_start..]) {
                                *active_heredoc = Some(parsed);
                            }
                        }
                    }
                }
                _ => {
                    trailing_backslashes = 0;
                    token.push(ch);
                }
            },
            _ => {}
        }
    }
    apply_token(&mut token, &mut token_was_quoted, &mut at_cmd_pos);
    *prev_continued = !saw_comment && *quote_state != Some('\'') && (trailing_backslashes % 2 == 1);
}

/// 将已格式化的多行命令载荷在交互认证命令（如 `sudo` / `su` / `doas` / `ssh`）顶层边界切分为多个分段。
///
/// - 不含交互认证命令的脚本保持单段原样返回，确保普通多行命令行为 100% 不变；
/// - 处于 `if..fi` / `for..done` / `case..esac` / `{..}` / 引号 / heredoc / 反斜杠续行内部的语句不会被拦腰切断；
/// - 认证命令后若仅剩空行，会抑制多余空 `\r`，防止直接被 `sudo` 消耗为空密码尝试。
pub(crate) fn split_command_payload_for_interactive_auth(payload: &str) -> Vec<String> {
    let body = payload.strip_suffix('\r').unwrap_or(payload);
    if !body.contains('\r') {
        return vec![payload.to_owned()];
    }
    let lines: Vec<&str> = body.split('\r').collect();
    let mut block_stack: Vec<ShellBlock> = Vec::new();
    let mut quote_state: Option<char> = None;
    let mut active_heredoc: Option<(String, bool)> = None;
    let mut prev_continued = false;

    let mut segments: Vec<String> = Vec::new();
    let mut current_lines: Vec<&str> = Vec::new();
    let mut current_has_auth = false;

    let emit_segment =
        |lines_buf: &mut Vec<&str>, trim_leading_blank: bool, out: &mut Vec<String>| {
            let slice: &[&str] = if trim_leading_blank {
                let first_non_empty = lines_buf
                    .iter()
                    .position(|line| !line.trim().is_empty())
                    .unwrap_or(lines_buf.len());
                &lines_buf[first_non_empty..]
            } else {
                lines_buf.as_slice()
            };
            if !slice.is_empty() {
                let mut joined = slice.join("\r");
                joined.push('\r');
                out.push(joined);
            }
            lines_buf.clear();
        };

    for line in lines {
        if let Some((ref delim, strip_tabs)) = active_heredoc {
            current_lines.push(line);
            let candidate = if strip_tabs {
                line.trim_start_matches('\t')
            } else {
                line
            };
            if candidate == delim {
                active_heredoc = None;
                if current_has_auth
                    && block_stack.is_empty()
                    && quote_state.is_none()
                    && !prev_continued
                {
                    let trim_leading = !segments.is_empty();
                    emit_segment(&mut current_lines, trim_leading, &mut segments);
                    current_has_auth = false;
                }
            }
            continue;
        }

        if quote_state.is_none() && line_has_interactive_auth_command(line) {
            current_has_auth = true;
        }
        current_lines.push(line);
        update_shell_line_state(
            line,
            &mut quote_state,
            &mut block_stack,
            &mut active_heredoc,
            &mut prev_continued,
        );
        if current_has_auth
            && active_heredoc.is_none()
            && quote_state.is_none()
            && block_stack.is_empty()
            && !prev_continued
        {
            let trim_leading = !segments.is_empty();
            emit_segment(&mut current_lines, trim_leading, &mut segments);
            current_has_auth = false;
        }
    }

    if segments.is_empty() {
        return vec![payload.to_owned()];
    }
    if current_lines.iter().any(|line| !line.trim().is_empty()) {
        emit_segment(&mut current_lines, true, &mut segments);
    }
    segments
}

fn text_input_bytes(text: &str, bracketed: bool) -> Result<Vec<u8>> {
    // Reject rather than silently transform/execute a pasted script. ESC is also
    // rejected so clipboard data cannot close a bracketed-paste envelope early.
    if text
        .chars()
        .any(|ch| ch.is_control() || ch == '\u{2028}' || ch == '\u{2029}')
    {
        bail!(
            "Paste/text blocked: multiline or control characters require review. Use the confirmed command action; nothing was sent."
        );
    }
    if text.is_empty() {
        return Ok(Vec::new());
    }
    if bracketed {
        Ok(format!("\x1b[200~{text}\x1b[201~").into_bytes())
    } else {
        Ok(text.as_bytes().to_vec())
    }
}

fn key_bytes(key: &Keystroke, application_cursor: bool) -> Option<Vec<u8>> {
    let m = key.modifiers;
    if m.platform {
        return None;
    }
    // Windows AltGr is represented as Ctrl+Alt. Printable AltGr input belongs
    // to the native text service, not the control/meta encoder.
    if m.control
        && m.alt
        && key
            .key_char
            .as_ref()
            .is_some_and(|text| !text.is_empty() && text.chars().all(|ch| !ch.is_control()))
    {
        return None;
    }
    let modifier = 1 + u8::from(m.shift) + 2 * u8::from(m.alt) + 4 * u8::from(m.control);
    let final_char = match key.key.as_str() {
        "up" => Some('A'),
        "down" => Some('B'),
        "right" => Some('C'),
        "left" => Some('D'),
        "home" => Some('H'),
        "end" => Some('F'),
        _ => None,
    };
    if let Some(final_char) = final_char {
        return Some(
            if modifier != 1 {
                format!("\x1b[1;{modifier}{final_char}")
            } else if application_cursor {
                format!("\x1bO{final_char}")
            } else {
                format!("\x1b[{final_char}")
            }
            .into_bytes(),
        );
    }
    let tilde = match key.key.as_str() {
        "insert" => Some(2),
        "delete" => Some(3),
        "pageup" => Some(5),
        "pagedown" => Some(6),
        "f5" => Some(15),
        "f6" => Some(17),
        "f7" => Some(18),
        "f8" => Some(19),
        "f9" => Some(20),
        "f10" => Some(21),
        "f11" => Some(23),
        "f12" => Some(24),
        _ => None,
    };
    if let Some(code) = tilde {
        return Some(
            if modifier == 1 {
                format!("\x1b[{code}~")
            } else {
                format!("\x1b[{code};{modifier}~")
            }
            .into_bytes(),
        );
    }
    let function = match key.key.as_str() {
        "f1" => Some('P'),
        "f2" => Some('Q'),
        "f3" => Some('R'),
        "f4" => Some('S'),
        _ => None,
    };
    if let Some(code) = function {
        return Some(
            if modifier == 1 {
                format!("\x1bO{code}")
            } else {
                format!("\x1b[1;{modifier}{code}")
            }
            .into_bytes(),
        );
    }
    if key.key == "tab" && m.shift {
        return Some(
            if !m.control && !m.alt {
                "\x1b[Z".to_owned()
            } else {
                format!("\x1b[1;{modifier}Z")
            }
            .into_bytes(),
        );
    }
    let basic = match key.key.as_str() {
        "enter" => Some(b'\r'),
        "backspace" => Some(if m.control { 0x08 } else { 0x7f }),
        "tab" => Some(b'\t'),
        "escape" => Some(0x1b),
        _ => None,
    };
    let bytes = if let Some(byte) = basic {
        vec![byte]
    } else if m.control {
        let lower = key.key.to_ascii_lowercase();
        let byte = match lower.as_str() {
            "space" | "@" | "2" => 0,
            "[" | "{" | "3" => 0x1b,
            "\\" | "|" | "4" => 0x1c,
            "]" | "}" | "5" => 0x1d,
            "^" | "6" => 0x1e,
            "_" | "-" | "/" | "7" => 0x1f,
            "?" | "8" => 0x7f,
            value if value.len() == 1 && value.as_bytes()[0].is_ascii_lowercase() => {
                value.as_bytes()[0] & 0x1f
            }
            _ => return None,
        };
        vec![byte]
    } else if m.alt {
        let text = key.key_char.clone().or_else(|| {
            if key.key == "space" {
                Some(" ".into())
            } else if key.key.chars().count() == 1 {
                Some(if m.shift {
                    key.key.to_uppercase()
                } else {
                    key.key.clone()
                })
            } else {
                None
            }
        })?;
        text.into_bytes()
    } else {
        return None;
    };
    Some(if m.alt {
        [vec![0x1b], bytes].concat()
    } else {
        bytes
    })
}

fn utf16_to_bytes(text: &str, range: Range<usize>) -> Range<usize> {
    let offset = |target: usize, round_up: bool| {
        let mut units = 0;
        for (byte, ch) in text.char_indices() {
            if target <= units {
                return byte;
            }
            units += ch.len_utf16();
            if target < units {
                return byte + if round_up { ch.len_utf8() } else { 0 };
            }
        }
        text.len()
    };
    let start = offset(range.start, false);
    if range.is_empty() {
        return start..start;
    }
    start..offset(range.end, true).max(start)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::prelude::v1::test;

    fn key(name: &str) -> Keystroke {
        Keystroke::parse(name).unwrap()
    }

    #[test]
    fn special_keys_and_application_cursor() {
        for (name, bytes) in [
            ("enter", "\r"),
            ("backspace", "\x7f"),
            ("tab", "\t"),
            ("shift-tab", "\x1b[Z"),
            ("up", "\x1b[A"),
            ("home", "\x1b[H"),
            ("end", "\x1b[F"),
            ("delete", "\x1b[3~"),
            ("pageup", "\x1b[5~"),
            ("pagedown", "\x1b[6~"),
            ("f1", "\x1bOP"),
            ("f4", "\x1bOS"),
            ("f12", "\x1b[24~"),
        ] {
            assert_eq!(
                key_bytes(&key(name), false).unwrap(),
                bytes.as_bytes(),
                "{name}"
            );
        }
        assert_eq!(key_bytes(&key("left"), true).unwrap(), b"\x1bOD");
        assert_eq!(key_bytes(&key("ctrl-up"), true).unwrap(), b"\x1b[1;5A");
        assert_eq!(
            key_bytes(&key("shift-alt-f5"), false).unwrap(),
            b"\x1b[15;4~"
        );
    }

    #[test]
    fn control_meta_and_native_text() {
        assert_eq!(key_bytes(&key("ctrl-c"), false).unwrap(), [3]);
        assert_eq!(key_bytes(&key("ctrl-z"), false).unwrap(), [26]);
        assert_eq!(key_bytes(&key("ctrl-space"), false).unwrap(), [0]);
        assert_eq!(key_bytes(&key("ctrl-backspace"), false).unwrap(), [8]);
        assert_eq!(key_bytes(&key("alt-x"), false).unwrap(), b"\x1bx");
        assert_eq!(key_bytes(&key("ctrl-alt-c"), false).unwrap(), b"\x1b\x03");
        assert!(key_bytes(&key("x"), false).is_none());
        let mut altgr = key("ctrl-alt-q");
        altgr.key_char = Some("@".into());
        assert!(key_bytes(&altgr, false).is_none());
    }

    #[test]
    fn paste_never_executes_multiline_or_escape_payloads() {
        for text in [
            "echo hi\n",
            "one\rtwo",
            "a\t",
            "\x1b[201~danger",
            "x\u{0085}y",
            "x\u{2028}y",
        ] {
            assert!(text_input_bytes(text, false).is_err());
            assert!(text_input_bytes(text, true).is_err());
        }
        assert_eq!(text_input_bytes("你好", false).unwrap(), "你好".as_bytes());
        assert_eq!(
            text_input_bytes("hello", true).unwrap(),
            b"\x1b[200~hello\x1b[201~"
        );
        assert!(text_input_bytes("", true).unwrap().is_empty());
    }

    #[test]
    fn multiline_command_paste_and_payload_preserve_original_line_breaks() {
        assert_eq!(
            normalize_multiline_paste("echo 1\r\necho 2\recho 3\n"),
            "echo 1\necho 2\necho 3\n"
        );
        assert_eq!(normalize_multiline_paste("a\r\n\r\nb"), "a\n\nb");

        assert_eq!(
            format_command_payload("ls -la", Lang::Zh).unwrap(),
            "ls -la\r"
        );
        assert_eq!(
            format_command_payload("ls -la\r\n", Lang::Zh).unwrap(),
            "ls -la\r"
        );
        assert_eq!(
            format_command_payload("cd /tmp\r\nls -la\r\npwd", Lang::En).unwrap(),
            "cd /tmp\rls -la\rpwd\r"
        );
        assert_eq!(
            format_command_payload("echo 1\n\necho 3\n", Lang::En).unwrap(),
            "echo 1\r\recho 3\r"
        );
        assert_eq!(
            format_command_payload("if true; then\n  \techo ok\nfi\n\n", Lang::En).unwrap(),
            "if true; then\r  \techo ok\rfi\r\r"
        );

        for invalid in [
            "",
            "   \n\r\n  ",
            "echo hi\x1b[31m",
            "bad\0cmd",
            "a\u{2028}b",
        ] {
            assert!(format_command_payload(invalid, Lang::Zh).is_err());
        }
    }

    #[test]
    fn dimensions_use_only_allocated_grid_bounds() {
        let cell = size(px(8.), px(20.));
        assert_eq!(
            grid_dimensions(size(px(803.), px(401.)), cell),
            Some((20, 100))
        );
        assert_eq!(
            grid_dimensions(size(px(403.), px(401.)), cell),
            Some((20, 50))
        );
        assert_eq!(grid_dimensions(size(px(0.), px(400.)), cell), None);
        assert_eq!(grid_dimensions(size(px(1.), px(1.)), cell), Some((1, 1)));
    }

    #[test]
    fn ansi_palette_attributes_and_cursor_are_preserved() {
        assert_eq!(indexed_rgb(16), 0);
        assert_eq!(indexed_rgb(196), 0xff0000);
        assert_eq!(indexed_rgb(231), 0xffffff);
        assert_eq!(indexed_rgb(232), 0x080808);
        assert_eq!(indexed_rgb(255), 0xeeeeee);
        let mut parser = vt100::Parser::new(4, 12, 0);
        parser.process(b"\x1b[1;4;38;2;10;20;30;48;5;196mX\x1b[3;5H\x1b[?25l\x1b[?1h\x1b[?2004h");
        let viewport = TerminalViewport::from_parser(&parser, 1);
        let cell = viewport.cell(0, 0).unwrap();
        assert!(cell.bold() && cell.underline());
        assert_eq!(
            cell_colors(cell),
            (rgb(0x0a141e).into(), rgb(0xff0000).into())
        );
        assert_eq!(visible_cursor(&viewport), (2, 4));
        assert!(
            viewport.hide_cursor() && viewport.application_cursor() && viewport.bracketed_paste()
        );
    }

    #[test]
    fn selection_is_direction_independent_and_includes_wide_cells() {
        let mut parser = vt100::Parser::new(3, 12, 0);
        parser.process("ab界cd\r\nsecond".as_bytes());
        let viewport = TerminalViewport::from_parser(&parser, 1);
        assert_eq!(
            selection_range(&viewport, ((0, 1), (0, 3))),
            ((0, 1), (0, 4))
        );
        assert_eq!(
            selection_range(&viewport, ((0, 3), (0, 1))),
            ((0, 1), (0, 4))
        );
        assert_eq!(
            selection_range(&viewport, ((0, 2), (0, 2))),
            ((0, 2), (0, 4))
        );
        assert_eq!(
            selection_range(&viewport, ((0, 3), (0, 3))),
            ((0, 2), (0, 4))
        );
        assert_eq!(
            selection_range(&viewport, ((0, 4), (1, 2))),
            ((0, 4), (1, 3))
        );

        // 仅光标或样式变化不应破坏可见文本一致性，内容变更时应使选区失效。
        parser.process(b"\x1b[2;1H");
        let cursor_moved = TerminalViewport::from_parser(&parser, 2);
        assert!(viewport.same_visible_text(&cursor_moved));

        parser.process(b"Z");
        let text_changed = TerminalViewport::from_parser(&parser, 3);
        assert!(!viewport.same_visible_text(&text_changed));
    }

    #[test]
    fn ime_ranges_respect_surrogates_and_utf8_boundaries() {
        let text = "a\u{1f600}界";
        assert_eq!(utf16_to_bytes(text, 1..3), 1..5);
        assert_eq!(utf16_to_bytes(text, 2..3), 1..5);
        assert_eq!(utf16_to_bytes(text, 2..2), 1..1);
        assert_eq!(utf16_to_bytes(text, 3..99), 5..8);
        assert_eq!(utf16_to_bytes(text, 99..100), 8..8);
    }

    #[test]
    fn ansi_stripper_handles_split_sequences_osc_and_utf8() {
        let mut stripper = AnsiStripper::new();
        let part1 = stripper.push_bytes(b"\x1b[31;1mERR\x1b[0");
        let part2 = stripper.push_bytes(b"m: \x1b]0;window title\x07\xe4\xb8");
        let part3 = stripper.push_bytes(b"\xad\xe6\x96\x87\r\nnext line");
        let tail = stripper.finish();
        let combined = format!("{part1}{part2}{part3}{tail}");
        assert_eq!(combined, "ERR: 中文\nnext line");
    }

    #[test]
    fn session_recorder_writes_clean_timestamped_lines_to_disk() {
        let temp_dir = std::env::temp_dir().join(format!(
            "nebulaterm-rec-test-{}",
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let log_path = temp_dir.join("nested").join("session.log");
        {
            let mut rec = SessionRecorder::start(log_path.clone()).unwrap();
            rec.write_raw_chunk(b"\x1b[32mhello\x1b[0m \xe4\xb8\xad\xe6\x96\x87\r\n")
                .unwrap();
            rec.write_raw_chunk(b"second line\r\n").unwrap();
            rec.finish().unwrap();
        }
        let saved = std::fs::read_to_string(&log_path).unwrap();
        assert!(saved.contains("# NebulaTerm session log started at"));
        assert!(saved.contains("hello 中文\n"));
        assert!(saved.contains("second line\n"));
        assert!(saved.contains("# NebulaTerm session log stopped at"));
        assert!(!saved.contains("\x1b"));
        let _ = std::fs::remove_dir_all(&temp_dir);
    }

    #[test]
    fn zmodem_ui_state_transitions_and_utc_formatting() {
        assert_eq!(format_utc_seconds(0), "1970-01-01 00:00:00");
        assert_eq!(format_utc_seconds(1_700_000_000), "2023-11-14 22:13:20");

        let s = ZmodemUiState::apply_event(None, ZmodemEvent::OfferReceive);
        assert_eq!(s, Some(ZmodemUiState::OfferReceive));
        let s = ZmodemUiState::apply_event(
            s,
            ZmodemEvent::Progress {
                direction: ZmodemDirection::Receive,
                filename: "archive.tar.gz".into(),
                transferred_bytes: 512,
                total_bytes: Some(1024),
            },
        );
        assert!(matches!(
            s,
            Some(ZmodemUiState::Transferring {
                transferred_bytes: 512,
                ..
            })
        ));
        let s = ZmodemUiState::apply_event(s, ZmodemEvent::Cancelled);
        assert_eq!(s, None);
    }

    #[test]
    fn detect_password_prompt_handles_common_prompts_and_rejects_false_positives() {
        let viewport_from = |bytes: &[u8], rows: u16, cols: u16| -> TerminalViewport {
            let mut parser = vt100::Parser::new(rows, cols, 100);
            parser.process(bytes);
            TerminalViewport::from_parser(&parser, 1)
        };

        for sample in [
            "[sudo: authenticate] Password: ",
            "[sudo: authenticate] Password: ****",
            "[sudo] password for alice: ",
            "[sudo] alice 的密码：",
            "Password: ",
            "alice@10.0.0.1's password: ",
            "Enter passphrase for key '/home/alice/.ssh/id_ed25519': ",
            "doas (alice@server) password: ",
            "New password: ",
            "Retype new password: ",
            "Verification code: ",
            "请输入口令：",
        ] {
            let vp = viewport_from(sample.as_bytes(), 8, 80);
            assert!(
                detect_password_prompt(&vp).is_some(),
                "expected password prompt for {sample:?}"
            );
        }

        // 窄分屏下较长 passphrase 提示发生软换行时也应正确识别。
        let wrapped = viewport_from(
            b"Enter passphrase for key '/home/alice/.ssh/id_ed25519': ",
            6,
            32,
        );
        assert!(detect_password_prompt(&wrapped).is_some());

        // 负例：普通 Shell 命令行、错误行、已换行等待校验、日志/JSON、备用屏幕、回滚历史均不得误触发。
        for negative in [
            "alice@ubuntu:~$ echo Password:",
            "root@ubuntu:/# grep password:",
            "sudo: Authentication failed, try again.",
            "sudo: maximum 3 incorrect authentication attempts",
            "[sudo: authenticate] Password:\r\n",
            "2026-12-05 INFO password:",
            "{\"password\":",
            "Enter username: ",
            "\x1b[?1049h[sudo: authenticate] Password: ",
        ] {
            let vp = viewport_from(negative.as_bytes(), 8, 80);
            assert_eq!(
                detect_password_prompt(&vp),
                None,
                "unexpected password prompt match for {negative:?}"
            );
        }

        // 向上回滚查看历史输出时不得误触发。
        let mut parser = vt100::Parser::new(3, 60, 20);
        parser.process(b"[sudo: authenticate] Password: \r\nline1\r\nline2\r\nline3\r\n");
        parser.set_scrollback(2);
        let scrolled = TerminalViewport::from_parser(&parser, 2);
        assert_eq!(detect_password_prompt(&scrolled), None);
    }

    #[test]
    fn split_command_payload_for_interactive_auth_protects_sudo_and_preserves_blocks() {
        // 无认证命令：原样保持单段（包含原有空行）
        assert_eq!(
            split_command_payload_for_interactive_auth("cd /tmp\rls -la\rpwd\r"),
            vec!["cd /tmp\rls -la\rpwd\r"]
        );
        assert_eq!(
            split_command_payload_for_interactive_auth("if true; then\r  \techo ok\rfi\r\r"),
            vec!["if true; then\r  \techo ok\rfi\r\r"]
        );

        // 经典复现：sudo 后跟多行命令，必须在 sudo 行切分，防止后续行被 sudo 当密码消耗 3 次失败
        assert_eq!(
            split_command_payload_for_interactive_auth(
                "sudo -k true\recho step2\recho step3\recho step4\r"
            ),
            vec!["sudo -k true\r", "echo step2\recho step3\recho step4\r"]
        );

        // sudo 后仅跟多余空行：不附带多余空 \r，防止白白消耗一次空密码尝试
        assert_eq!(
            split_command_payload_for_interactive_auth("sudo -k true\r\r"),
            vec!["sudo -k true\r"]
        );

        // 连续多个 sudo 命令分别切分
        assert_eq!(
            split_command_payload_for_interactive_auth(
                "sudo apt update\rsudo apt upgrade -y\recho done\r"
            ),
            vec!["sudo apt update\r", "sudo apt upgrade -y\r", "echo done\r"]
        );

        // 复合语句块（if..fi）内含 sudo：不拦腰切断，在 fi 闭合后切分
        assert_eq!(
            split_command_payload_for_interactive_auth(
                "if true; then\r  sudo apt update\rfi\recho done\r"
            ),
            vec!["if true; then\r  sudo apt update\rfi\r", "echo done\r"]
        );

        // Heredoc 正文里的 `sudo` 只是数据，不应触发切分
        assert_eq!(
            split_command_payload_for_interactive_auth(
                "cat <<'EOF'\rsudo not executed\rEOF\recho done\r"
            ),
            vec!["cat <<'EOF'\rsudo not executed\rEOF\recho done\r"]
        );

        // `sudo tee <<'EOF'` 本身带 heredoc：等待 heredoc 闭合后再切分
        assert_eq!(
            split_command_payload_for_interactive_auth(
                "sudo tee /etc/demo <<'EOF'\rhello\rEOF\recho done\r"
            ),
            vec!["sudo tee /etc/demo <<'EOF'\rhello\rEOF\r", "echo done\r"]
        );

        // 环境变量、包装器、绝对路径、逻辑链与反斜杠续行
        assert_eq!(
            split_command_payload_for_interactive_auth(
                "FOO=1 env BAR=2 /usr/bin/sudo -E id\rwhoami\r"
            ),
            vec!["FOO=1 env BAR=2 /usr/bin/sudo -E id\r", "whoami\r"]
        );
        assert_eq!(
            split_command_payload_for_interactive_auth("echo ok && sudo whoami\recho after\r"),
            vec!["echo ok && sudo whoami\r", "echo after\r"]
        );
        assert_eq!(
            split_command_payload_for_interactive_auth("sudo -k \\\r  true\recho after\r"),
            vec!["sudo -k \\\r  true\r", "echo after\r"]
        );

        // 非交互 `sudo -n` / `ssh -o BatchMode=yes` 不切分
        assert_eq!(
            split_command_payload_for_interactive_auth("sudo -n true\recho ok\r"),
            vec!["sudo -n true\recho ok\r"]
        );
        assert_eq!(
            split_command_payload_for_interactive_auth(
                "ssh -o BatchMode=yes host uptime\recho ok\r"
            ),
            vec!["ssh -o BatchMode=yes host uptime\recho ok\r"]
        );
    }

    #[test]
    fn format_password_payload_and_password_paste_bytes_are_strict_and_clean() {
        // 仅去首尾换行，保留密码内与首尾空格及特殊字符，单次仅附带一个 `\r`
        assert_eq!(
            format_password_payload("\n  p@ss word!  \r\n\r\n", Lang::Zh).unwrap(),
            "  p@ss word!  \r"
        );
        assert!(format_password_payload("", Lang::Zh).is_err());
        assert!(format_password_payload("\r\n\n", Lang::En).is_err());
        assert!(format_password_payload("pass1\npass2", Lang::Zh).is_err());
        assert!(format_password_payload("abc\x1b[200~", Lang::En).is_err());

        // 密码提示态粘贴：去首尾换行且不包裹 bracketed paste 转义序列、不自动附加 `\r`
        assert_eq!(password_paste_bytes("mySecret!\r\n").unwrap(), b"mySecret!");
        assert_eq!(password_paste_bytes("  spaced  \n").unwrap(), b"  spaced  ");
        assert!(password_paste_bytes("line1\nline2").is_err());
        assert!(password_paste_bytes("\x1b[201~bad").is_err());
    }

    #[test]
    fn pending_command_queue_pauses_on_password_stops_on_failure_and_resumes_on_success() {
        let mut parser = vt100::Parser::new(10, 80, 0);
        parser.process(b"\x1b[?2004halice@ubuntu:~$ ");
        let t0 = Instant::now();
        let initial_vp = TerminalViewport::from_parser(&parser, 1);

        // 1. 成功路径：暂停于密码提示 -> 重试提示继续保持暂停 -> 认证通过回 Shell 后自动放行下一段
        let mut queue = PendingCommandQueue::new(
            VecDeque::from(["echo step2\recho step3\r".to_owned()]),
            &initial_vp,
            t0,
        );
        parser.process(b"sudo -k true\r\n\x1b[?2004l[sudo: authenticate] Password: ");
        let vp_prompt = TerminalViewport::from_parser(&parser, 2);
        assert_eq!(
            queue.tick(&vp_prompt, t0 + Duration::from_millis(50)),
            QueueTickAction::StateChanged
        );
        assert_eq!(queue.phase, PendingQueuePhase::PausedForPassword);

        // 提交错误密码进入等待结果，重试提示到达后必须重新暂停而非误发后续命令
        queue.reset_after_send(
            PendingQueuePhase::AwaitingAuthResult,
            &vp_prompt,
            t0 + Duration::from_millis(100),
        );
        parser.process(
            b"\r\nsudo: Authentication failed, try again.\r\n[sudo: authenticate] Password: ",
        );
        let vp_retry = TerminalViewport::from_parser(&parser, 3);
        assert_eq!(
            queue.tick(&vp_retry, t0 + Duration::from_millis(200)),
            QueueTickAction::StateChanged
        );
        assert_eq!(queue.phase, PendingQueuePhase::PausedForPassword);

        // 提交正确密码，返回裸 Shell 提示符并恢复 bracketed paste，稳定后放行下一段
        queue.reset_after_send(
            PendingQueuePhase::AwaitingAuthResult,
            &vp_retry,
            t0 + Duration::from_millis(300),
        );
        parser.process(b"\r\n\x1b[?2004halice@ubuntu:~$ ");
        let vp_ready = TerminalViewport::from_parser(&parser, 4);
        assert_eq!(
            queue.tick(&vp_ready, t0 + Duration::from_millis(350)),
            QueueTickAction::None
        );
        assert_eq!(
            queue.tick(
                &vp_ready,
                t0 + Duration::from_millis(350) + QUEUE_SETTLE_BRACKETED
            ),
            QueueTickAction::SendNextSegment
        );

        // 2. 失败路径：3 次失败耗尽后回到 Shell 提示符，必须转入 PausedAfterAuthFailure 绝不自动执行后续命令
        let mut fail_parser = vt100::Parser::new(10, 80, 0);
        fail_parser.process(b"\x1b[?2004halice@ubuntu:~$ ");
        let vp0 = TerminalViewport::from_parser(&fail_parser, 1);
        let mut fail_queue =
            PendingCommandQueue::new(VecDeque::from(["rm -rf /tmp/demo\r".to_owned()]), &vp0, t0);
        fail_parser.process(
            b"sudo -k true\r\n\x1b[?2004l[sudo: authenticate] Password: \r\n\
              sudo: Authentication failed, try again.\r\n\
              sudo: maximum 3 incorrect authentication attempts\r\n\
              \x1b[?2004halice@ubuntu:~$ ",
        );
        let vp_failed = TerminalViewport::from_parser(&fail_parser, 2);
        assert_eq!(
            fail_queue.tick(&vp_failed, t0 + Duration::from_millis(100)),
            QueueTickAction::StateChanged
        );
        assert_eq!(fail_queue.phase, PendingQueuePhase::PausedAfterAuthFailure);
        assert_eq!(
            fail_queue.tick(&vp_failed, t0 + Duration::from_secs(5)),
            QueueTickAction::None
        );

        // 3. 逐行放行验证
        let mut step_queue = PendingCommandQueue::new(
            VecDeque::from(["echo a\recho b\r".to_owned(), "echo c\r".to_owned()]),
            &vp0,
            t0,
        );
        assert_eq!(step_queue.remaining_line_count(), 3);
        assert_eq!(
            step_queue.pop_next_single_line().as_deref(),
            Some("echo a\r")
        );
        assert_eq!(step_queue.remaining_line_count(), 2);
        assert_eq!(
            step_queue.pop_next_single_line().as_deref(),
            Some("echo b\r")
        );
        assert_eq!(
            step_queue.pop_next_single_line().as_deref(),
            Some("echo c\r")
        );
        assert_eq!(step_queue.pop_next_single_line(), None);
    }
}
