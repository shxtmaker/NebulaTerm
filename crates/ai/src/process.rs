use anyhow::{Context, Result, bail, ensure};
use std::{
    io::{Read, Write},
    process::{Command, ExitStatus, Stdio},
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
        mpsc::{self, Receiver, SyncSender, TrySendError},
    },
    thread::{self, JoinHandle},
    time::{Duration, Instant},
};

pub(crate) const POLL: Duration = Duration::from_millis(10);
pub(crate) const DRAIN_TIMEOUT: Duration = Duration::from_secs(2);
const CHUNK: usize = 8192;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Stream {
    Stdout,
    Stderr,
}

pub(crate) enum IoEvent {
    Data(Stream, Vec<u8>),
    Eof(Stream),
    InputDone(std::result::Result<(), String>),
    Failed(String),
}

pub(crate) struct Process {
    owned: proc_tree::TreeChild,
    pub(crate) events: Receiver<IoEvent>,
    stop: Arc<AtomicBool>,
    threads: Vec<JoinHandle<()>>,
}

impl Process {
    pub(crate) fn spawn(mut command: Command, input: Option<Vec<u8>>) -> Result<Self> {
        command
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .stdin(if input.is_some() {
                Stdio::piped()
            } else {
                Stdio::null()
            });
        let owned = proc_tree::TreeChild::spawn(&mut command).context(
            "Could not launch trusted Qoder executable (select its native executable path)",
        )?;
        let (sender, events) = mpsc::sync_channel(32);
        let mut process = Self {
            owned,
            events,
            stop: Arc::new(AtomicBool::new(false)),
            threads: Vec::new(),
        };
        let stdout = process
            .owned
            .child_mut()
            .stdout
            .take()
            .context("Missing child stdout pipe")?;
        let stderr = process
            .owned
            .child_mut()
            .stderr
            .take()
            .context("Missing child stderr pipe")?;
        process.reader(stdout, Stream::Stdout, sender.clone())?;
        process.reader(stderr, Stream::Stderr, sender.clone())?;
        if let Some(input) = input {
            let mut stdin = process
                .owned
                .child_mut()
                .stdin
                .take()
                .context("Missing child stdin pipe")?;
            let stop = process.stop.clone();
            process.threads.push(
                thread::Builder::new()
                    .name("qoder-stdin".into())
                    .spawn(move || {
                        let result = stdin.write_all(&input).and_then(|_| stdin.flush());
                        drop(stdin); // EOF is required for `-p` to consume the prompt.
                        let result =
                            result.map_err(|error| format!("Could not send Qoder prompt: {error}"));
                        send(&sender, &stop, IoEvent::InputDone(result));
                    })
                    .context("Could not start Qoder stdin writer")?,
            );
        }
        Ok(process)
    }

    fn reader(
        &mut self,
        mut reader: impl Read + Send + 'static,
        stream: Stream,
        sender: SyncSender<IoEvent>,
    ) -> Result<()> {
        let stop = self.stop.clone();
        self.threads.push(
            thread::Builder::new()
                .name(format!("qoder-{stream:?}"))
                .spawn(move || {
                    let mut buffer = [0; CHUNK];
                    while !stop.load(Ordering::Acquire) {
                        let event = match reader.read(&mut buffer) {
                            Ok(0) => {
                                send(&sender, &stop, IoEvent::Eof(stream));
                                break;
                            }
                            Ok(count) => IoEvent::Data(stream, buffer[..count].to_vec()),
                            Err(error) if error.kind() == std::io::ErrorKind::Interrupted => {
                                continue;
                            }
                            Err(error) => {
                                send(
                                    &sender,
                                    &stop,
                                    IoEvent::Failed(format!(
                                        "Qoder {stream:?} read failed: {error}"
                                    )),
                                );
                                break;
                            }
                        };
                        if !send(&sender, &stop, event) {
                            break;
                        }
                    }
                })
                .context("Could not start Qoder pipe reader")?,
        );
        Ok(())
    }

    pub(crate) fn try_wait(&mut self) -> Result<Option<ExitStatus>> {
        self.owned.try_wait()
    }

    pub(crate) fn cleanup(&mut self) -> Result<()> {
        self.stop.store(true, Ordering::Release);
        self.owned.kill_tree()
    }
}

impl Drop for Process {
    fn drop(&mut self) {
        let _ = self.cleanup();
        // Never block Drop on an inherited pipe. TreeChild kills the owned tree;
        // detached readers hold bounded buffers and exit when their pipe closes
        // or send is stopped.
        for handle in self.threads.drain(..) {
            if handle.is_finished() {
                let _ = handle.join();
            }
        }
    }
}

fn send(sender: &SyncSender<IoEvent>, stop: &AtomicBool, mut event: IoEvent) -> bool {
    while !stop.load(Ordering::Acquire) {
        match sender.try_send(event) {
            Ok(()) => return true,
            Err(TrySendError::Disconnected(_)) => return false,
            Err(TrySendError::Full(returned)) => event = returned,
        }
        thread::sleep(POLL);
    }
    false
}

/// Bounded capture for --version / --help only, never a prompt.
pub(crate) fn capture(command: Command, timeout: Duration) -> Result<String> {
    const MAX_PROBE_BYTES: usize = 512 * 1024;
    let mut process = Process::spawn(command, None)?;
    let deadline = Instant::now() + timeout;
    let mut exit = None;
    let mut exited_at = None;
    let mut stdout_done = false;
    let mut stderr_done = false;
    let mut stdout = Vec::new();
    let mut stderr = Vec::new();
    loop {
        ensure!(Instant::now() < deadline, "Qoder probe timed out");
        if exit.is_none() {
            exit = process.try_wait()?;
            if exit.is_some() {
                exited_at = Some(Instant::now());
            }
        }
        if exit.is_some() && stdout_done && stderr_done {
            break;
        }
        if let Some(at) = exited_at {
            ensure!(
                at.elapsed() < DRAIN_TIMEOUT,
                "Qoder probe pipes did not close after exit"
            );
        }
        match process.events.recv_timeout(POLL) {
            Ok(IoEvent::Data(stream, bytes)) => {
                ensure!(
                    stdout.len() + stderr.len() + bytes.len() <= MAX_PROBE_BYTES,
                    "Qoder probe exceeded output limit"
                );
                match stream {
                    Stream::Stdout => stdout.extend(bytes),
                    Stream::Stderr => stderr.extend(bytes),
                }
            }
            Ok(IoEvent::Eof(Stream::Stdout)) => stdout_done = true,
            Ok(IoEvent::Eof(Stream::Stderr)) => stderr_done = true,
            Ok(IoEvent::Failed(error)) => bail!(error),
            Ok(IoEvent::InputDone(_)) => {}
            Err(mpsc::RecvTimeoutError::Timeout) => {}
            Err(mpsc::RecvTimeoutError::Disconnected) if stdout_done && stderr_done => {
                thread::sleep(POLL)
            }
            Err(mpsc::RecvTimeoutError::Disconnected) => {
                bail!("Qoder probe readers stopped unexpectedly")
            }
        }
    }
    process.cleanup()?;
    let stdout = String::from_utf8(stdout).context("Qoder probe stdout is not UTF-8")?;
    let stderr = String::from_utf8(stderr).context("Qoder probe stderr is not UTF-8")?;
    let status = exit.context("Qoder probe did not exit")?;
    ensure!(
        status.success(),
        "Qoder probe exited with {status}: {}",
        crate::redact_context(&stderr)
    );
    Ok(if stdout.trim().is_empty() {
        stderr
    } else {
        stdout
    })
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    // Only this test executable is run. No Qoder binary, shell or inference is needed.
    pub(crate) fn fixture(mode: &str) -> Command {
        let mut command = Command::new(std::env::current_exe().unwrap());
        command
            .args([
                "--ignored",
                "--exact",
                "process::tests::child_fixture",
                "--nocapture",
            ])
            .env("QODER_AI_TEST_CHILD", mode);
        command
    }

    #[test]
    #[ignore = "native subprocess fixture, invoked explicitly by other tests"]
    fn child_fixture() {
        match std::env::var("QODER_AI_TEST_CHILD").as_deref() {
            Ok("stderr") => {
                eprintln!("fixture diagnostic");
                std::process::exit(7);
            }
            Ok("flood") => loop {
                if std::io::stderr().write_all(&[b'x'; CHUNK]).is_err() {
                    break;
                }
            },
            Ok("wait") => thread::sleep(Duration::from_secs(60)),
            _ => panic!("not a standalone test"),
        }
    }

    #[test]
    fn captures_error_exit_and_concurrent_stderr() {
        let error = capture(fixture("stderr"), Duration::from_secs(5))
            .unwrap_err()
            .to_string();
        assert!(error.contains("fixture diagnostic"), "{error}");
        assert!(error.contains("exited"), "{error}");
    }

    #[test]
    fn probe_timeout_and_stderr_flood_are_bounded() {
        let start = Instant::now();
        let error = capture(fixture("wait"), Duration::from_millis(100))
            .unwrap_err()
            .to_string();
        assert!(error.contains("timed out"), "{error}");
        assert!(start.elapsed() < Duration::from_secs(15));
        let error = capture(fixture("flood"), Duration::from_secs(5))
            .unwrap_err()
            .to_string();
        assert!(error.contains("output limit"), "{error}");
    }

    #[test]
    fn cleanup_reaps_child_and_is_idempotent() {
        let mut process = Process::spawn(fixture("wait"), None).unwrap();
        process.cleanup().unwrap();
        assert!(process.try_wait().unwrap().is_some());
        process.cleanup().unwrap();
    }
}
