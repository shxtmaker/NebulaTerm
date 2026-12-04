use crate::args::{Mode, connection_args_with_proxy, jump_policy_with_askpass};
use crate::askpass::{AskpassSecret, AskpassSession, PendingHostKeyPrompt};
use crate::jump_proxy::JumpProxySetup;
use crate::process::lock;
use crate::zmodem::{ZmodemEngine, ZmodemEvent};
use anyhow::{Context, Result, ensure};
use core_model::Host;
use portable_pty::{Child, CommandBuilder, MasterPty, PtySize, native_pty_system};
use std::io::{ErrorKind, Read, Write};
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::thread::{self, JoinHandle};
use tempfile::TempPath;

const MAX_RAW_BUFFER_BYTES: usize = 512 * 1024;

/// A real OS pseudo-terminal (ConPTY on Windows), not a line-oriented pipe.
/// The UI sends terminal input bytes and renders the visible terminal viewport.
type TerminalWriter = Arc<Mutex<Option<Box<dyn Write + Send>>>>;

/// 单个可见终端 cell 的轻量渲染快照。
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ViewportCell {
    pub contents: String,
    pub fgcolor: vt100::Color,
    pub bgcolor: vt100::Color,
    pub bold: bool,
    pub italic: bool,
    pub underline: bool,
    pub inverse: bool,
    pub is_wide: bool,
    pub is_wide_continuation: bool,
}

impl ViewportCell {
    fn from_vt100(cell: &vt100::Cell) -> Self {
        Self {
            // 空白 cell 避免预分配字符串缓冲，减少可见网格快照的堆分配开销。
            contents: if cell.has_contents() {
                cell.contents()
            } else {
                String::new()
            },
            fgcolor: cell.fgcolor(),
            bgcolor: cell.bgcolor(),
            bold: cell.bold(),
            italic: cell.italic(),
            underline: cell.underline(),
            inverse: cell.inverse(),
            is_wide: cell.is_wide(),
            is_wide_continuation: cell.is_wide_continuation(),
        }
    }

    pub fn contents(&self) -> &str {
        &self.contents
    }

    pub fn fgcolor(&self) -> vt100::Color {
        self.fgcolor
    }

    pub fn bgcolor(&self) -> vt100::Color {
        self.bgcolor
    }

    pub fn bold(&self) -> bool {
        self.bold
    }

    pub fn italic(&self) -> bool {
        self.italic
    }

    pub fn underline(&self) -> bool {
        self.underline
    }

    pub fn inverse(&self) -> bool {
        self.inverse
    }

    pub fn is_wide(&self) -> bool {
        self.is_wide
    }

    pub fn is_wide_continuation(&self) -> bool {
        self.is_wide_continuation
    }
}

/// 仅包含当前可见区域 cell 与交互状态的终端视口快照，不克隆回滚历史。
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TerminalViewport {
    pub generation: u64,
    rows: u16,
    cols: u16,
    cursor: (u16, u16),
    hide_cursor: bool,
    scrollback: usize,
    application_cursor: bool,
    bracketed_paste: bool,
    alternate_screen: bool,
    cells: Vec<ViewportCell>,
}

impl TerminalViewport {
    /// 仅从 `vt100::Screen` 提取 `0..rows` × `0..cols` 的可见 cell，不克隆回滚历史。
    pub fn from_screen(screen: &vt100::Screen, generation: u64) -> Self {
        let (rows, cols) = screen.size();
        let mut cells = Vec::with_capacity(usize::from(rows) * usize::from(cols));
        for row in 0..rows {
            for col in 0..cols {
                let cell = screen
                    .cell(row, col)
                    .map(ViewportCell::from_vt100)
                    .unwrap_or_default();
                cells.push(cell);
            }
        }
        Self {
            generation,
            rows,
            cols,
            cursor: screen.cursor_position(),
            hide_cursor: screen.hide_cursor(),
            scrollback: screen.scrollback(),
            application_cursor: screen.application_cursor(),
            bracketed_paste: screen.bracketed_paste(),
            alternate_screen: screen.alternate_screen(),
            cells,
        }
    }

    /// 从 `vt100::Parser` 当前可见屏幕构建 `TerminalViewport`。
    pub fn from_parser(parser: &vt100::Parser, generation: u64) -> Self {
        Self::from_screen(parser.screen(), generation)
    }

    /// 构建空白终端视口快照（用于无真实进程测试后端）。
    pub fn empty(rows: u16, cols: u16) -> Self {
        Self {
            generation: 0,
            rows,
            cols,
            cursor: (0, 0),
            hide_cursor: false,
            scrollback: 0,
            application_cursor: false,
            bracketed_paste: false,
            alternate_screen: false,
            cells: vec![ViewportCell::default(); usize::from(rows) * usize::from(cols)],
        }
    }

    pub fn size(&self) -> (u16, u16) {
        (self.rows, self.cols)
    }

    pub fn cell(&self, row: u16, col: u16) -> Option<&ViewportCell> {
        if row >= self.rows || col >= self.cols {
            return None;
        }
        let index = usize::from(row) * usize::from(self.cols) + usize::from(col);
        self.cells.get(index)
    }

    pub fn cell_count(&self) -> usize {
        self.cells.len()
    }

    pub fn cursor_position(&self) -> (u16, u16) {
        self.cursor
    }

    pub fn hide_cursor(&self) -> bool {
        self.hide_cursor
    }

    pub fn scrollback(&self) -> usize {
        self.scrollback
    }

    pub fn application_cursor(&self) -> bool {
        self.application_cursor
    }

    pub fn bracketed_paste(&self) -> bool {
        self.bracketed_paste
    }

    pub fn alternate_screen(&self) -> bool {
        self.alternate_screen
    }

    /// 提取指定可见行的纯文本（去除行尾空白并跳过宽字符占位续格）。
    pub fn row_text(&self, row: u16) -> String {
        if row >= self.rows {
            return String::new();
        }
        let start = usize::from(row) * usize::from(self.cols);
        let end = start + usize::from(self.cols);
        let row_cells = &self.cells[start..end];
        let last_non_empty = row_cells
            .iter()
            .rposition(|cell| !cell.contents.is_empty())
            .map_or(0, |index| index + 1);
        let mut line = String::new();
        for cell in &row_cells[..last_non_empty] {
            if cell.is_wide_continuation {
                continue;
            }
            if cell.contents.is_empty() {
                line.push(' ');
            } else {
                line.push_str(&cell.contents);
            }
        }
        line
    }

    /// 无分配比较两个视口的尺寸与可见 cell 文本，用于选区失效检测。
    pub fn same_visible_text(&self, other: &Self) -> bool {
        self.rows == other.rows
            && self.cols == other.cols
            && self.cells.len() == other.cells.len()
            && self
                .cells
                .iter()
                .zip(&other.cells)
                .all(|(left, right)| left.contents == right.contents)
    }

    /// 提取当前可见区域按行规范化后的纯文本（去除行尾空白和末尾空行）。
    pub fn visible_text(&self) -> String {
        let mut text = String::new();
        for row in 0..self.rows {
            if row > 0 {
                text.push('\n');
            }
            let start = usize::from(row) * usize::from(self.cols);
            let end = start + usize::from(self.cols);
            let row_cells = &self.cells[start..end];
            let last_non_empty = row_cells
                .iter()
                .rposition(|cell| !cell.contents.is_empty())
                .map_or(0, |index| index + 1);
            for cell in &row_cells[..last_non_empty] {
                if cell.is_wide_continuation {
                    continue;
                }
                if cell.contents.is_empty() {
                    text.push(' ');
                } else {
                    text.push_str(&cell.contents);
                }
            }
        }
        while text.ends_with('\n') {
            text.pop();
        }
        text
    }
}

pub struct TerminalSession {
    child: Option<Box<dyn Child + Send + Sync>>,
    writer: TerminalWriter,
    master: Option<Box<dyn MasterPty + Send>>,
    parser: Arc<Mutex<vt100::Parser>>,
    generation: Arc<AtomicU64>,
    raw_output: Arc<Mutex<Vec<u8>>>,
    zmodem: Arc<Mutex<ZmodemEngine>>,
    zmodem_events: Arc<Mutex<Vec<ZmodemEvent>>>,
    reader: Option<JoinHandle<()>>,
    policy: Option<TempPath>,
    _jump_proxy: Option<Box<JumpProxySetup>>,
    askpass: Option<Box<AskpassSession>>,
}

#[cfg(unix)]
const UNIX_FALLBACK_SHELLS: &[&str] = &[
    "/bin/bash",
    "/usr/bin/bash",
    "/bin/zsh",
    "/usr/bin/zsh",
    "/bin/sh",
];

#[cfg(unix)]
fn is_usable_unix_shell(path: &std::path::Path) -> bool {
    if !path.is_absolute() || !path.is_file() {
        return false;
    }
    let Some(name) = path.file_name().and_then(|n| n.to_str()) else {
        return false;
    };
    if matches!(name, "nologin" | "false" | "true") {
        return false;
    }
    use std::os::unix::fs::PermissionsExt;
    std::fs::metadata(path)
        .map(|meta| meta.permissions().mode() & 0o111 != 0)
        .unwrap_or(false)
}

#[cfg(unix)]
fn passwd_login_shell() -> Option<String> {
    // SAFETY: geteuid/getpwuid_r 仅读写栈/局部缓冲，线程安全且检查返回值与空指针。
    unsafe {
        let uid = libc::geteuid();
        let mut pwd = std::mem::zeroed::<libc::passwd>();
        let mut buf = vec![0u8; 4096];
        let mut result: *mut libc::passwd = std::ptr::null_mut();
        let rc = libc::getpwuid_r(
            uid,
            &mut pwd,
            buf.as_mut_ptr().cast::<libc::c_char>(),
            buf.len(),
            &mut result,
        );
        if rc != 0 || result.is_null() || pwd.pw_shell.is_null() {
            return None;
        }
        std::ffi::CStr::from_ptr(pwd.pw_shell)
            .to_str()
            .ok()
            .map(str::to_owned)
    }
}

#[cfg(unix)]
fn resolve_unix_local_shell(
    shell_env: Option<&str>,
    passwd_shell: Option<&str>,
    fallbacks: &[&str],
) -> Option<PathBuf> {
    for candidate in shell_env.into_iter().chain(passwd_shell) {
        let trimmed = candidate.trim();
        if trimmed.is_empty() {
            continue;
        }
        let path = std::path::Path::new(trimmed);
        if is_usable_unix_shell(path) {
            return Some(path.to_path_buf());
        }
    }
    for fallback in fallbacks {
        let path = std::path::Path::new(fallback);
        if is_usable_unix_shell(path) {
            return Some(path.to_path_buf());
        }
    }
    None
}

fn local_shell_command() -> CommandBuilder {
    #[cfg(unix)]
    {
        let shell_env = std::env::var("SHELL").ok();
        let passwd_shell = passwd_login_shell();
        if let Some(shell) = resolve_unix_local_shell(
            shell_env.as_deref(),
            passwd_shell.as_deref(),
            UNIX_FALLBACK_SHELLS,
        ) {
            return CommandBuilder::new(shell);
        }
    }
    CommandBuilder::new_default_prog()
}

impl TerminalSession {
    /// Uses the platform's default interactive shell (skipping non-login shells
    /// such as `nologin`/`false` on Unix, using ComSpec on Windows).
    /// Windows requires Windows 10 1809+ with ConPTY available.
    pub fn local(rows: u16, cols: u16, scrollback: usize) -> Result<Self> {
        Self::spawn(
            local_shell_command(),
            rows,
            cols,
            scrollback,
            None,
            None,
            None,
        )
    }

    /// Authentication and new host-key approval take place inside the PTY.
    /// No password is stored or supplied on the command line.
    pub fn ssh(
        host: &Host,
        options: &crate::SshOptions,
        rows: u16,
        cols: u16,
        scrollback: usize,
    ) -> Result<Self> {
        Self::ssh_with_askpass(host, options, None, rows, cols, scrollback)
    }

    /// Connects an SSH PTY session, optionally providing a saved password via ephemeral `SSH_ASKPASS`.
    pub fn ssh_with_askpass(
        host: &Host,
        options: &crate::SshOptions,
        askpass: Option<&AskpassSecret>,
        rows: u16,
        cols: u16,
        scrollback: usize,
    ) -> Result<Self> {
        let askpass_enabled = askpass.is_some();
        let policy = jump_policy_with_askpass(host, Mode::Terminal, options, askpass_enabled)?;
        let jump_proxy = JumpProxySetup::prepare(host, Mode::Terminal, options, askpass_enabled)?;
        let mut command = CommandBuilder::new("ssh");
        let mut args = connection_args_with_proxy(
            host,
            Mode::Terminal,
            policy.as_deref(),
            askpass_enabled,
            jump_proxy
                .as_ref()
                .map(JumpProxySetup::proxy_command_option),
        )?;
        options.apply(&mut args)?;
        command.args(args);
        if let Some(proxy) = &jump_proxy {
            proxy.apply_to_pty(&mut command);
        }
        if let Some(known_hosts) = &options.known_hosts_file
            && let Some(parent) = known_hosts.parent()
            && !parent.as_os_str().is_empty()
        {
            let _ = std::fs::create_dir_all(parent);
        }
        let askpass_session = match askpass {
            Some(secret) => {
                let session =
                    AskpassSession::start_for_host_with_host_key_confirm(secret, &host.address)?;
                session.apply_to_pty(&mut command);
                Some(session)
            }
            None => {
                command.env("SSH_ASKPASS_REQUIRE", "never");
                None
            }
        };
        Self::spawn(
            command,
            rows,
            cols,
            scrollback,
            policy,
            jump_proxy,
            askpass_session,
        )
    }

    fn spawn(
        mut command: CommandBuilder,
        rows: u16,
        cols: u16,
        scrollback: usize,
        policy: Option<TempPath>,
        jump_proxy: Option<JumpProxySetup>,
        askpass: Option<AskpassSession>,
    ) -> Result<Self> {
        let size = size(rows, cols)?;
        command.env("TERM", "xterm-256color");
        command.env("COLORTERM", "truecolor");
        let parser = Arc::new(Mutex::new(vt100::Parser::new(rows, cols, scrollback)));
        let pair = native_pty_system()
            .openpty(size)
            .context("Open native PTY")?;
        let mut reader = pair.master.try_clone_reader().context("Open PTY reader")?;
        let writer = pair.master.take_writer().context("Open PTY writer")?;
        let child = pair
            .slave
            .spawn_command(command)
            .context("Spawn terminal child")?;
        drop(pair.slave);
        let mut session = Self {
            child: Some(child),
            writer: Arc::new(Mutex::new(Some(writer))),
            master: Some(pair.master),
            parser,
            generation: Arc::new(AtomicU64::new(1)),
            raw_output: Arc::new(Mutex::new(Vec::new())),
            zmodem: Arc::new(Mutex::new(ZmodemEngine::new())),
            zmodem_events: Arc::new(Mutex::new(Vec::new())),
            reader: None,
            policy,
            _jump_proxy: jump_proxy.map(Box::new),
            askpass: askpass.map(Box::new),
        };
        // Construct the owner before starting the thread so a spawn failure
        // still runs Drop and kills/reaps the already-started child.
        let shared = Arc::clone(&session.parser);
        let generation = Arc::clone(&session.generation);
        let writer = Arc::clone(&session.writer);
        let raw_output = Arc::clone(&session.raw_output);
        let zmodem = Arc::clone(&session.zmodem);
        let zmodem_events = Arc::clone(&session.zmodem_events);
        let (ready_tx, ready_rx) = std::sync::mpsc::sync_channel(1);
        session.reader = Some(
            thread::Builder::new()
                .name("terminal-reader".into())
                .spawn(move || {
                    let mut ready = Some(ready_tx);
                    let mut queries = Queries::default();
                    let mut bytes = [0; 8192];
                    loop {
                        match reader.read(&mut bytes) {
                            Ok(0) => break,
                            Ok(count) => {
                                let step = lock(&zmodem).feed_input(&bytes[..count]);
                                if !step.events.is_empty() {
                                    lock(&zmodem_events).extend(step.events);
                                }
                                if !step.reply_bytes.is_empty() {
                                    let mut writer = lock(&writer);
                                    if let Some(writer) = writer.as_mut() {
                                        let _ = writer
                                            .write_all(&step.reply_bytes)
                                            .and_then(|()| writer.flush());
                                    }
                                }
                                if !step.passthrough.is_empty() {
                                    let mut raw = lock(&raw_output);
                                    raw.extend_from_slice(&step.passthrough);
                                    if raw.len() > MAX_RAW_BUFFER_BYTES {
                                        let excess = raw.len() - MAX_RAW_BUFFER_BYTES;
                                        raw.drain(..excess);
                                    }
                                }
                                let (replies, cursor_query) = apply_output(
                                    &shared,
                                    &generation,
                                    &mut queries,
                                    &step.passthrough,
                                );
                                if !replies.is_empty() {
                                    let mut writer = lock(&writer);
                                    if let Some(writer) = writer.as_mut()
                                        && writer
                                            .write_all(&replies)
                                            .and_then(|()| writer.flush())
                                            .is_ok()
                                        && cursor_query
                                        && let Some(ready) = ready.take()
                                    {
                                        let _ = ready.send(());
                                    }
                                }
                            }
                            Err(error) if error.kind() == ErrorKind::Interrupted => continue,
                            // Unix PTYs commonly report EIO rather than EOF on exit.
                            Err(_) => break,
                        }
                    }
                })
                .context("Start PTY reader")?,
        );
        // portable-pty 0.9 enables PSEUDOCONSOLE_INHERIT_CURSOR. ConPTY will
        // not start producing shell output until its initial CSI 6 n query is
        // answered. Finish that handshake before accepting UI input bytes.
        #[cfg(windows)]
        ready_rx
            .recv_timeout(std::time::Duration::from_secs(5))
            .context("ConPTY cursor handshake failed")?;
        #[cfg(not(windows))]
        drop(ready_rx);
        Ok(session)
    }

    pub fn write(&mut self, bytes: &[u8]) -> Result<()> {
        let mut writer = lock(&self.writer);
        let writer = writer.as_mut().context("Terminal is closed")?;
        writer.write_all(bytes).context("Write terminal input")?;
        writer.flush().context("Flush terminal input")
    }

    pub fn write_bytes(&mut self, bytes: &[u8]) -> Result<()> {
        self.write(bytes)
    }

    pub fn snapshot(&self) -> TerminalViewport {
        self.viewport()
    }

    pub fn take_raw_output(&self) -> Vec<u8> {
        std::mem::take(&mut *lock(&self.raw_output))
    }

    pub fn set_zmodem_download_dir(&self, dir: Option<PathBuf>) {
        lock(&self.zmodem).set_download_dir(dir);
    }

    pub fn accept_zmodem_receive(&mut self, download_dir: PathBuf) -> Result<()> {
        let reply = lock(&self.zmodem).accept_receive(download_dir)?;
        if !reply.is_empty() {
            self.write(&reply)?;
        }
        Ok(())
    }

    pub fn start_zmodem_send(&mut self, files: Vec<PathBuf>) -> Result<()> {
        let initial = lock(&self.zmodem).queue_send(files)?;
        if !initial.is_empty() {
            self.write(&initial)?;
        }
        Ok(())
    }

    pub fn cancel_zmodem(&mut self) -> Result<()> {
        let abort = lock(&self.zmodem).cancel();
        self.write(&abort)
    }

    pub fn take_zmodem_events(&self) -> Vec<ZmodemEvent> {
        std::mem::take(&mut *lock(&self.zmodem_events))
    }

    pub fn is_zmodem_active(&self) -> bool {
        lock(&self.zmodem).is_active()
    }

    pub fn resize(&mut self, rows: u16, cols: u16) -> Result<()> {
        let size = size(rows, cols)?;
        // Never hold the parser lock across a ConPTY call: the OS may need
        // the output reader to drain while resizing.
        self.master
            .as_ref()
            .context("Terminal is closed")?
            .resize(size)
            .context("Resize PTY")?;
        self.resize_parser(rows, cols);
        Ok(())
    }

    fn resize_parser(&self, rows: u16, cols: u16) {
        let mut parser = lock(&self.parser);
        parser.set_size(rows, cols);
        // 在持有 parser 锁期间递增代际号，确保视口快照与代际号线性一致。
        self.generation.fetch_add(1, Ordering::Release);
    }

    /// 返回当前终端输出/视口代际号（从 1 开始）。
    pub fn generation(&self) -> u64 {
        self.generation.load(Ordering::Acquire)
    }

    /// 短暂加锁并仅提取当前可见区域 `0..rows` × `0..cols`，不克隆回滚历史。
    pub fn viewport(&self) -> TerminalViewport {
        let parser = lock(&self.parser);
        let generation = self.generation();
        TerminalViewport::from_screen(parser.screen(), generation)
    }

    /// 若代际号未变化则立即返回 `None`（不加锁 `parser`），否则返回最新可见视口。
    pub fn viewport_if_changed(&self, last_generation: u64) -> Option<TerminalViewport> {
        if self.generation() == last_generation {
            return None;
        }
        Some(self.viewport())
    }

    /// 返回当前可见屏幕纯文本内容，不克隆 `vt100::Screen`。
    pub fn contents(&self) -> String {
        lock(&self.parser).screen().contents()
    }

    /// 返回当前可见屏幕上指定起止单元格范围内的纯文本内容。
    pub fn selection_contents(&self, start: (u16, u16), end: (u16, u16)) -> String {
        let parser = lock(&self.parser);
        let screen = parser.screen();
        let (rows, cols) = screen.size();
        if rows == 0 || cols == 0 {
            return String::new();
        }
        // 对越界坐标做安全钳制，避免并发缩容时 `vt100::Screen::contents_between` 发生下溢。
        let start_row = start.0.min(rows - 1);
        let start_col = start.1.min(cols);
        let end_row = end.0.min(rows - 1);
        let end_col = end.1.min(cols);
        screen.contents_between(start_row, start_col, end_row, end_col)
    }

    pub fn screen(&self) -> vt100::Screen {
        lock(&self.parser).screen().clone()
    }

    pub fn scroll(&mut self, delta: isize) -> usize {
        let mut parser = lock(&self.parser);
        let before = parser.screen().scrollback();
        let offset = before.saturating_add_signed(delta);
        parser.set_scrollback(offset);
        let after = parser.screen().scrollback();
        if after != before {
            self.generation.fetch_add(1, Ordering::Release);
        }
        after
    }

    pub fn scroll_to_bottom(&mut self) {
        let mut parser = lock(&self.parser);
        let before = parser.screen().scrollback();
        if before != 0 {
            parser.set_scrollback(0);
            if parser.screen().scrollback() != before {
                self.generation.fetch_add(1, Ordering::Release);
            }
        }
    }

    /// A child exit is distinct from reader EOF. A failed status query is not
    /// treated as an exit; close() can still report a lifecycle error.
    pub fn is_finished(&mut self) -> bool {
        let Some(child) = &mut self.child else {
            return true;
        };
        if matches!(child.try_wait(), Ok(Some(_))) {
            // Forget the reaped PID now: never signal it from Drop later.
            self.child = None;
            true
        } else {
            false
        }
    }

    /// 非阻塞拉取当前 SSH 会话的首次主机公钥确认请求（仅在使用已保存密码时触发）。
    pub fn take_host_key_prompt(&self) -> Option<PendingHostKeyPrompt> {
        self.askpass
            .as_deref()
            .and_then(AskpassSession::take_host_key_prompt)
    }

    pub fn close(&mut self) -> Result<()> {
        // 先停止 askpass 监听，避免等待主机指纹确认的 helper 进程在终止 ssh 时残留。
        self.askpass.take();
        let result = self.stop_child();
        lock(&self.writer).take();
        // Keep draining while closing ConPTY; ClosePseudoConsole may block
        // while flushing its output. Never join a potentially blocked reader
        // (a Unix descendant may still have the slave open).
        self.master.take();
        if self.reader.as_ref().is_some_and(JoinHandle::is_finished)
            && let Some(reader) = self.reader.take()
        {
            let _ = reader.join();
        }
        if self.child.is_none() {
            self.policy.take();
        }
        result
    }

    pub fn is_alive(&mut self) -> bool {
        !self.is_finished()
    }

    fn stop_child(&mut self) -> Result<()> {
        let Some(child) = &mut self.child else {
            return Ok(());
        };
        if child.try_wait().context("Query terminal child")?.is_none() {
            if let Err(error) = child.kill()
                && child.try_wait()?.is_none()
            {
                return Err(error).context("Terminate terminal child");
            }
            child.wait().context("Reap terminal child")?;
        }
        self.child = None;
        Ok(())
    }
}

impl Drop for TerminalSession {
    fn drop(&mut self) {
        let _ = self.close();
    }
}

fn size(rows: u16, cols: u16) -> Result<PtySize> {
    ensure!(rows > 0 && cols > 0, "Terminal dimensions must be nonzero");
    // ConPTY uses signed 16-bit coordinates; use the same bounds everywhere.
    ensure!(
        rows <= i16::MAX as u16 && cols <= i16::MAX as u16,
        "Terminal dimensions exceed PTY limits"
    );
    Ok(PtySize {
        rows,
        cols,
        pixel_width: 0,
        pixel_height: 0,
    })
}

#[derive(Default)]
struct Queries {
    parser: vte::Parser,
}

struct Reply<'a> {
    screen: &'a vt100::Screen,
    bytes: &'a mut Vec<u8>,
    cursor_query: &'a mut bool,
}

impl vte::Perform for Reply<'_> {
    fn csi_dispatch(
        &mut self,
        params: &vte::Params,
        intermediates: &[u8],
        ignore: bool,
        action: char,
    ) {
        if ignore {
            return;
        }
        let argument = params
            .iter()
            .next()
            .and_then(|value| value.first())
            .copied()
            .unwrap_or(0);
        let response = match (action, argument, intermediates) {
            ('n', 6, b"") | ('n', 6, b"?") => {
                let (row, col) = self.screen.cursor_position();
                *self.cursor_query = true;
                format!(
                    "\x1b[{}{};{}R",
                    if intermediates.is_empty() { "" } else { "?" },
                    row + 1,
                    col + 1
                )
            }
            ('n', 5, b"") => "\x1b[0n".into(),
            ('c', 0, b"") => "\x1b[?1;2c".into(),
            ('c', 0, b">") => "\x1b[>0;1;0c".into(),
            ('t', 18, b"") => {
                let (rows, cols) = self.screen.size();
                format!("\x1b[8;{rows};{cols}t")
            }
            _ => return,
        };
        self.bytes.extend_from_slice(response.as_bytes());
    }
}

fn apply_output(
    parser: &Mutex<vt100::Parser>,
    generation: &AtomicU64,
    queries: &mut Queries,
    bytes: &[u8],
) -> (Vec<u8>, bool) {
    let mut parser = lock(parser);
    let result = process_output(&mut parser, queries, bytes);
    if !bytes.is_empty() {
        // 仅在处理了非空输出块之后才递增代际号。
        generation.fetch_add(1, Ordering::Release);
    }
    result
}

fn process_output(
    parser: &mut vt100::Parser,
    queries: &mut Queries,
    bytes: &[u8],
) -> (Vec<u8>, bool) {
    let mut replies = Vec::new();
    let mut cursor_query = false;
    for &byte in bytes {
        parser.process(&[byte]);
        queries.parser.advance(
            &mut Reply {
                screen: parser.screen(),
                bytes: &mut replies,
                cursor_query: &mut cursor_query,
            },
            byte,
        );
    }
    (replies, cursor_query)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::mpsc;
    use std::time::{Duration, Instant};

    fn test_session(rows: u16, cols: u16, scrollback: usize) -> TerminalSession {
        TerminalSession {
            child: None,
            writer: Arc::new(Mutex::new(None)),
            master: None,
            parser: Arc::new(Mutex::new(vt100::Parser::new(rows, cols, scrollback))),
            generation: Arc::new(AtomicU64::new(1)),
            raw_output: Arc::new(Mutex::new(Vec::new())),
            zmodem: Arc::new(Mutex::new(ZmodemEngine::new())),
            zmodem_events: Arc::new(Mutex::new(Vec::new())),
            reader: None,
            policy: None,
            _jump_proxy: None,
            askpass: None,
        }
    }

    #[test]
    fn cursor_queries_follow_vt_sequences_across_chunks() {
        let mut parser = vt100::Parser::new(24, 80, 10);
        let mut queries = Queries::default();
        assert_eq!(
            process_output(&mut parser, &mut queries, b"\x1b[3;7H\x1b[6"),
            (vec![], false)
        );
        assert_eq!(
            process_output(&mut parser, &mut queries, b"n"),
            (b"\x1b[3;7R".to_vec(), true)
        );
        assert_eq!(
            process_output(&mut parser, &mut queries, b"\x1b]0;literal [6n\x07"),
            (vec![], false)
        );
        assert_eq!(
            process_output(&mut parser, &mut queries, b"\x1b]0;cancelled\x1b[6n"),
            (b"\x1b[3;7R".to_vec(), true)
        );
        assert_eq!(
            process_output(&mut parser, &mut queries, b"\x1b[5n\x1b[18t"),
            (b"\x1b[0n\x1b[8;24;80t".to_vec(), false)
        );
    }

    #[test]
    fn invalid_dimensions_fail_before_spawning() {
        assert!(TerminalSession::local(0, 80, 10).is_err());
        assert!(size(24, 0).is_err());
        assert!(size(u16::MAX, 80).is_err());
    }

    #[test]
    fn ansi_screen_snapshot_is_independent() {
        let mut parser = vt100::Parser::new(24, 80, 100);
        parser.process(b"\x1b[2J\x1b[H\x1b[31mred\x1b[0m");
        let snapshot = parser.screen().clone();
        parser.process(b"\rnew");
        assert_eq!(snapshot.contents(), "red");
        assert_eq!(snapshot.cell(0, 0).unwrap().fgcolor(), vt100::Color::Idx(1));
        parser.process(b"\x1b[?1049hTUI\x1b[?1049l");
        assert_eq!(parser.screen().contents(), "new");
    }

    #[test]
    fn viewport_extracts_only_visible_cells_without_scrollback_history() {
        let mut parser = vt100::Parser::new(32, 110, 10_000);
        for index in 0..10_050 {
            parser.process(format!("line-{index:05}\r\n").as_bytes());
        }
        // 确认 10,000 行回滚缓冲已填满。
        parser.set_scrollback(usize::MAX);
        assert_eq!(parser.screen().scrollback(), 10_000);
        parser.set_scrollback(0);

        let viewport = TerminalViewport::from_screen(parser.screen(), 7);
        assert_eq!(viewport.generation, 7);
        assert_eq!(viewport.size(), (32, 110));
        assert_eq!(viewport.cell_count(), 32 * 110);
        assert_eq!(viewport.scrollback(), 0);
        assert!(viewport.cell(31, 109).is_some());
        assert!(viewport.cell(32, 0).is_none());
        let visible = viewport.visible_text();
        assert!(visible.contains("line-10049"));
        assert!(!visible.contains("line-00000"));

        // 向上滚动到视口行数范围内验证滚动后的视口快照同样只提取 32 * 110 单元格（规避 vt100 0.15.2 在 offset > rows 时的上游减法下溢）。
        parser.set_scrollback(32);
        let scrolled = TerminalViewport::from_screen(parser.screen(), 8);
        assert_eq!(scrolled.size(), (32, 110));
        assert_eq!(scrolled.cell_count(), 32 * 110);
        assert_eq!(scrolled.scrollback(), 32);
        let history_text = scrolled.visible_text();
        assert!(!history_text.contains("line-10049"));
        assert!(!scrolled.same_visible_text(&viewport));
    }

    #[test]
    fn viewport_if_changed_tracks_output_resize_and_scroll_generations() {
        let mut session = test_session(12, 24, 10);
        assert_eq!(session.generation(), 1);
        let initial = session.viewport();
        assert_eq!(initial.generation, 1);
        assert!(session.viewport_if_changed(initial.generation).is_none());

        // 空输出块不应递增代际号；非空输出块应递增代际号。
        let mut queries = Queries::default();
        apply_output(&session.parser, &session.generation, &mut queries, b"");
        assert!(session.viewport_if_changed(initial.generation).is_none());

        for index in 0..30 {
            let line = format!("row-{index:02}\r\n");
            apply_output(
                &session.parser,
                &session.generation,
                &mut queries,
                line.as_bytes(),
            );
        }
        let after_output = session
            .viewport_if_changed(initial.generation)
            .expect("output must bump generation");
        assert!(after_output.generation > initial.generation);
        assert!(after_output.visible_text().contains("row-29"));
        assert!(
            session
                .viewport_if_changed(after_output.generation)
                .is_none()
        );

        // resize 应递增代际号并返回新尺寸视口。
        session.resize_parser(14, 28);
        let after_resize = session
            .viewport_if_changed(after_output.generation)
            .expect("resize must bump generation");
        assert_eq!(after_resize.size(), (14, 28));
        assert_eq!(after_resize.cell_count(), 14 * 28);
        assert!(
            session
                .viewport_if_changed(after_resize.generation)
                .is_none()
        );

        // 已在底部时向下滚动或 scroll_to_bottom 不应产生无效代际号变化。
        assert_eq!(session.scroll(-3), 0);
        assert!(
            session
                .viewport_if_changed(after_resize.generation)
                .is_none()
        );
        session.scroll_to_bottom();
        assert!(
            session
                .viewport_if_changed(after_resize.generation)
                .is_none()
        );

        // 向上滚动改变 scrollback 后应触发更新；到顶后继续上滚不触发。
        assert_eq!(session.scroll(5), 5);
        let after_scroll = session
            .viewport_if_changed(after_resize.generation)
            .expect("scroll change must bump generation");
        assert_eq!(after_scroll.scrollback(), 5);
        assert!(
            session
                .viewport_if_changed(after_scroll.generation)
                .is_none()
        );

        let max_scroll = session.scroll(10_000);
        assert_eq!(max_scroll, 10);
        let at_top = session
            .viewport_if_changed(after_scroll.generation)
            .expect("scroll to top must bump generation");
        assert_eq!(session.scroll(10), max_scroll);
        assert!(session.viewport_if_changed(at_top.generation).is_none());

        // scroll_to_bottom 从非零回滚位置返回底部时应触发更新。
        session.scroll_to_bottom();
        let back_bottom = session
            .viewport_if_changed(at_top.generation)
            .expect("scroll_to_bottom from nonzero scrollback must bump generation");
        assert_eq!(back_bottom.scrollback(), 0);
    }

    #[test]
    fn viewport_if_changed_skips_parser_lock_when_generation_unchanged() {
        let session = test_session(4, 16, 10);
        let parser = Arc::clone(&session.parser);
        let generation = session.generation();
        let _held = lock(&parser);
        let (tx, rx) = mpsc::channel();
        let handle = thread::spawn(move || {
            let result = session.viewport_if_changed(generation);
            let _ = tx.send(result);
        });
        let result = rx
            .recv_timeout(Duration::from_secs(1))
            .expect("viewport_if_changed must not lock parser when generation matches");
        assert!(result.is_none());
        drop(_held);
        let _ = handle.join();
    }

    #[test]
    fn contents_and_selection_contents_match_screen_without_cloning() {
        let session = test_session(3, 12, 0);
        let mut queries = Queries::default();
        apply_output(
            &session.parser,
            &session.generation,
            &mut queries,
            "ab界cd\r\nsecond".as_bytes(),
        );
        assert_eq!(session.contents(), "ab界cd\nsecond");
        assert_eq!(session.selection_contents((0, 1), (0, 4)), "b界");
        assert_eq!(session.selection_contents((0, 2), (0, 4)), "界");
        assert_eq!(session.selection_contents((0, 4), (1, 3)), "cd\nsec");
        // 越界坐标应安全钳制而不发生算术下溢 panic。
        assert_eq!(session.selection_contents((0, 999), (1, 999)), "\nsecond");
    }

    #[cfg(unix)]
    #[test]
    fn unix_local_shell_skips_nologin_and_falls_back_to_interactive_shell() {
        let resolved = resolve_unix_local_shell(
            Some("/usr/sbin/nologin"),
            Some("/bin/false"),
            UNIX_FALLBACK_SHELLS,
        )
        .expect("fallback interactive shell must be found on Unix");
        let name = resolved.file_name().and_then(|n| n.to_str()).unwrap_or("");
        assert!(
            matches!(name, "bash" | "zsh" | "sh"),
            "expected interactive fallback shell, got {}",
            resolved.display()
        );
        assert!(
            !is_usable_unix_shell(std::path::Path::new("/usr/sbin/nologin")),
            "nologin must never be treated as an interactive shell"
        );
        assert!(
            !is_usable_unix_shell(std::path::Path::new("/bin/false")),
            "false must never be treated as an interactive shell"
        );
    }

    #[cfg(any(unix, windows))]
    #[test]
    #[ignore = "requires a local interactive PTY/ConPTY; run explicitly with --ignored"]
    fn local_pty_input_resize_and_cleanup() {
        let mut session = TerminalSession::local(24, 80, 100).unwrap();
        let initial_gen = session.generation();
        session.resize(30, 100).unwrap();
        assert!(session.generation() > initial_gen);
        assert_eq!(session.viewport().size(), (30, 100));
        assert_eq!(session.screen().size(), (30, 100));
        #[cfg(unix)]
        session
            .write(b"printf '\\033[2J\\033[H\\033[32mPTY-%s\\033[0m' OK\n")
            .unwrap();
        #[cfg(windows)]
        session.write(b"echo PTY-^O^K\r").unwrap();
        let deadline = Instant::now() + Duration::from_secs(10);
        while !session.contents().contains("PTY-OK") {
            assert!(
                Instant::now() < deadline,
                "No local shell output: {:?}; child_finished={}; reader_finished={}",
                session.contents(),
                session.is_finished(),
                session.reader.as_ref().is_some_and(JoinHandle::is_finished)
            );
            thread::sleep(Duration::from_millis(20));
        }
        assert!(session.screen().contents().contains("PTY-OK"));
        session.close().unwrap();
        session.close().unwrap();
        assert!(session.is_finished());
        assert!(session.write(b"x").is_err());
        assert!(session.resize(24, 80).is_err());
    }
}
