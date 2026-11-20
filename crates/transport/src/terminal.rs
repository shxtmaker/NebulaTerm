use crate::args::{Mode, connection_args, jump_policy};
use crate::process::lock;
use anyhow::{Context, Result, ensure};
use core_model::Host;
use portable_pty::{Child, CommandBuilder, MasterPty, PtySize, native_pty_system};
use std::io::{ErrorKind, Read, Write};
use std::sync::{Arc, Mutex};
use std::thread::{self, JoinHandle};
use tempfile::TempPath;

/// A real OS pseudo-terminal (ConPTY on Windows), not a line-oriented pipe.
/// The UI sends terminal input bytes and renders the cloned vt100 screen.
type TerminalWriter = Arc<Mutex<Option<Box<dyn Write + Send>>>>;

pub struct TerminalSession {
    child: Option<Box<dyn Child + Send + Sync>>,
    writer: TerminalWriter,
    master: Option<Box<dyn MasterPty + Send>>,
    parser: Arc<Mutex<vt100::Parser>>,
    reader: Option<JoinHandle<()>>,
    policy: Option<TempPath>,
}

impl TerminalSession {
    /// Uses the platform's default shell (SHELL/login shell on Unix, ComSpec
    /// on Windows). Windows requires Windows 10 1809+ with ConPTY available.
    pub fn local(rows: u16, cols: u16, scrollback: usize) -> Result<Self> {
        Self::spawn(
            CommandBuilder::new_default_prog(),
            rows,
            cols,
            scrollback,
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
        let policy = jump_policy(host, Mode::Terminal, options)?;
        let mut command = CommandBuilder::new("ssh");
        let mut args = connection_args(host, Mode::Terminal, policy.as_deref())?;
        options.apply(&mut args)?;
        command.args(args);
        command.env("SSH_ASKPASS_REQUIRE", "never");
        Self::spawn(command, rows, cols, scrollback, policy)
    }

    fn spawn(
        mut command: CommandBuilder,
        rows: u16,
        cols: u16,
        scrollback: usize,
        policy: Option<TempPath>,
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
            reader: None,
            policy,
        };
        // Construct the owner before starting the thread so a spawn failure
        // still runs Drop and kills/reaps the already-started child.
        let shared = Arc::clone(&session.parser);
        let writer = Arc::clone(&session.writer);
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
                                let (replies, cursor_query) = process_output(
                                    &mut lock(&shared),
                                    &mut queries,
                                    &bytes[..count],
                                );
                                if !replies.is_empty() {
                                    let mut writer = lock(&writer);
                                    if let Some(writer) = writer.as_mut() {
                                        if writer
                                            .write_all(&replies)
                                            .and_then(|()| writer.flush())
                                            .is_ok()
                                            && cursor_query
                                        {
                                            if let Some(ready) = ready.take() {
                                                let _ = ready.send(());
                                            }
                                        }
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

    pub fn resize(&mut self, rows: u16, cols: u16) -> Result<()> {
        let size = size(rows, cols)?;
        // Never hold the parser lock across a ConPTY call: the OS may need
        // the output reader to drain while resizing.
        self.master
            .as_ref()
            .context("Terminal is closed")?
            .resize(size)
            .context("Resize PTY")?;
        lock(&self.parser).set_size(rows, cols);
        Ok(())
    }

    pub fn screen(&self) -> vt100::Screen {
        lock(&self.parser).screen().clone()
    }

    pub fn scroll(&mut self, delta: isize) -> usize {
        let mut parser = lock(&self.parser);
        let offset = parser.screen().scrollback().saturating_add_signed(delta);
        parser.set_scrollback(offset);
        parser.screen().scrollback()
    }

    pub fn scroll_to_bottom(&mut self) {
        lock(&self.parser).set_scrollback(0);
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

    pub fn close(&mut self) -> Result<()> {
        let result = self.stop_child();
        lock(&self.writer).take();
        // Keep draining while closing ConPTY; ClosePseudoConsole may block
        // while flushing its output. Never join a potentially blocked reader
        // (a Unix descendant may still have the slave open).
        self.master.take();
        if self.reader.as_ref().is_some_and(JoinHandle::is_finished) {
            if let Some(reader) = self.reader.take() {
                let _ = reader.join();
            }
        }
        if self.child.is_none() {
            self.policy.take();
        }
        result
    }

    fn stop_child(&mut self) -> Result<()> {
        let Some(child) = &mut self.child else {
            return Ok(());
        };
        if child.try_wait().context("Query terminal child")?.is_none() {
            if let Err(error) = child.kill() {
                if child.try_wait()?.is_none() {
                    return Err(error).context("Terminate terminal child");
                }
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
    use std::time::{Duration, Instant};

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

    #[cfg(any(unix, windows))]
    #[test]
    #[ignore = "requires a local interactive PTY/ConPTY; run explicitly with --ignored"]
    fn local_pty_input_resize_and_cleanup() {
        let mut session = TerminalSession::local(24, 80, 100).unwrap();
        session.resize(30, 100).unwrap();
        assert_eq!(session.screen().size(), (30, 100));
        #[cfg(unix)]
        session
            .write(b"printf '\\033[2J\\033[H\\033[32mPTY-%s\\033[0m' OK\n")
            .unwrap();
        #[cfg(windows)]
        session.write(b"echo PTY-^O^K\r").unwrap();
        let deadline = Instant::now() + Duration::from_secs(10);
        while !session.screen().contents().contains("PTY-OK") {
            assert!(
                Instant::now() < deadline,
                "No local shell output: {:?}; child_finished={}; reader_finished={}",
                session.screen().contents(),
                session.is_finished(),
                session.reader.as_ref().is_some_and(JoinHandle::is_finished)
            );
            thread::sleep(Duration::from_millis(20));
        }
        session.close().unwrap();
        session.close().unwrap();
        assert!(session.is_finished());
        assert!(session.write(b"x").is_err());
        assert!(session.resize(24, 80).is_err());
    }
}
