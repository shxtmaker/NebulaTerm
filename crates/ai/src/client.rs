use crate::process::{self, DRAIN_TIMEOUT, IoEvent, POLL, Process, Stream};
use crate::protocol::{MAX_OUTPUT_BYTES, Protocol};
use crate::{AiEvent, AiRequest, assemble_prompt, redact_context};
use anyhow::{Context, Result, bail, ensure};
use std::{
    fs,
    path::{Path, PathBuf},
    process::Command,
    sync::{
        Arc,
        atomic::{AtomicU8, Ordering},
        mpsc::{self, Receiver, Sender},
    },
    thread::{self, JoinHandle},
    time::{Duration, Instant},
};

const PROBE_TIMEOUT: Duration = Duration::from_secs(5);
const JOB_TIMEOUT: Duration = Duration::from_secs(180);
const MAX_REQUEST_BYTES: usize = 256 * 1024;
const MAX_STDERR_BYTES: usize = 512 * 1024;
const MAX_EVENTS: usize = 8192;
const RUNNING: u8 = 0;
const CANCELLED: u8 = 1;
const FINISHED: u8 = 2;

// --settings accepts inline JSON at highest priority. Use only documented fields;
// do not invent disable-hooks/plugin flags or inherit the user's normal config.
const SETTINGS: &str = r#"{"hooks":{},"enabledPlugins":{},"autoMemoryEnabled":false,"general":{"enableAutoUpdate":false},"context":{"fileName":[],"discoveryMaxDirs":0},"agentsMdExcludes":["**"]}"#;
const REQUIRED_FLAGS: &[&str] = &[
    "--config-dir",
    "--cwd",
    "--tools",
    "--disallowed-tools",
    "--strict-mcp-config",
    "--permission-mode",
    "--max-output-tokens",
    "--no-session-persistence",
    "--settings",
    "-p",
    "--output-format",
];

#[derive(Debug, Clone)]
pub struct QoderClient {
    executable: PathBuf,
    isolation_root: PathBuf,
}

struct Directories {
    config: PathBuf,
    work: PathBuf,
}

impl QoderClient {
    /// Does not launch anything or inspect credentials. `executable` must be a
    /// trusted native executable, not a shell command or a .cmd/.bat wrapper.
    pub fn new(executable: PathBuf, isolation_root: PathBuf) -> Self {
        Self {
            executable,
            isolation_root,
        }
    }

    /// Run --version and --help (five seconds and 512 KiB each), validating every
    /// required flag before allowing inference. Never sends a prompt or logs in.
    /// Creates only the dedicated config/work directories, not credential files.
    pub fn probe(&self) -> Result<String> {
        let directories = self.prepare()?;
        self.probe_in(&directories)
    }

    /// Re-probes the CLI, then starts a diagnosis. Prompt data is sent through stdin
    /// and never becomes a command-line argument, shell fragment or tool invocation.
    /// Requests are limited to 256 KiB; jobs to 180 seconds, 8 MiB combined output,
    /// 1 MiB per JSON line, 512 KiB stderr and 8192 events, excluding terminal notices.
    /// Review redacted input first. Separate login is performed manually using
    /// `qodercli --config-dir <isolation_root/config> login`; credentials are not copied.
    pub fn start(&self, request: AiRequest) -> Result<AiJob> {
        ensure!(
            !request.question.trim().is_empty(),
            "An AI question is required"
        );
        ensure!(
            request.question.len().saturating_add(request.context.len()) <= MAX_REQUEST_BYTES,
            "AI request exceeds 256 KiB input limit"
        );
        let prompt = assemble_prompt(&request);
        ensure!(
            prompt.len() <= MAX_REQUEST_BYTES,
            "Assembled AI prompt exceeds 256 KiB input limit"
        );
        let directories = self.prepare()?;
        self.probe_in(&directories)?;
        let process = Process::spawn(
            self.inference_command(&directories)?,
            Some(prompt.into_bytes()),
        )?;
        AiJob::spawn(process)
    }

    fn inference_command(&self, directories: &Directories) -> Result<Command> {
        let mut command = self.command(directories)?;
        command.args(["-p", "--output-format", "stream-json"]);
        Ok(command)
    }

    fn probe_in(&self, directories: &Directories) -> Result<String> {
        let mut version = self.command(directories)?;
        version.arg("--version");
        let version =
            process::capture(version, PROBE_TIMEOUT).context("Qoder --version probe failed")?;
        ensure!(
            !version.trim().is_empty(),
            "Qoder --version returned no version"
        );
        let mut help = self.command(directories)?;
        help.arg("--help");
        let help = process::capture(help, PROBE_TIMEOUT).context("Qoder --help probe failed")?;
        validate_help(&help)?;
        Ok(version.trim().to_owned())
    }

    fn command(&self, directories: &Directories) -> Result<Command> {
        ensure!(
            !self.executable.as_os_str().is_empty(),
            "Select a Qoder native executable"
        );
        #[cfg(windows)]
        if let Some(extension) = self.executable.extension() {
            ensure!(
                extension.to_string_lossy().eq_ignore_ascii_case("exe"),
                "Select the native Qoder .exe, not a script or shell wrapper"
            );
        }
        // Resolve relative paths before changing the child's working directory.
        // A bare executable name may use PATH (no installation is attempted).
        let executable =
            if self.executable.is_relative() && self.executable.components().count() > 1 {
                std::env::current_dir()?.join(&self.executable)
            } else {
                self.executable.clone()
            };
        let mut command = Command::new(executable);
        command
            .current_dir(&directories.work)
            .env("NO_COLOR", "1")
            .arg("--config-dir")
            .arg(&directories.config)
            .arg("--cwd")
            .arg(&directories.work)
            .args([
                "--tools",
                "",
                "--disallowed-tools",
                "*",
                "--strict-mcp-config",
                "--permission-mode",
                "dont_ask",
                "--max-output-tokens",
                "4096",
                "--no-session-persistence",
                "--settings",
                SETTINGS,
            ]);
        Ok(command)
    }

    fn prepare(&self) -> Result<Directories> {
        ensure!(
            !self.isolation_root.as_os_str().is_empty(),
            "A dedicated Qoder isolation root is required"
        );
        let root = if self.isolation_root.is_absolute() {
            self.isolation_root.clone()
        } else {
            std::env::current_dir()?.join(&self.isolation_root)
        };
        ensure!(
            root.parent().is_some(),
            "The filesystem root is not an isolation directory"
        );
        let directories = Directories {
            config: root.join("config"),
            work: root.join("work"),
        };
        for path in [&root, &directories.config, &directories.work] {
            // Reject existing links/junctions before creating anything beneath them.
            if path.try_exists()? {
                require_directory(path)?;
            }
            fs::create_dir_all(path).with_context(|| {
                format!(
                    "Could not create isolated Qoder directory {}",
                    path.display()
                )
            })?;
            require_directory(path)?;
        }
        Ok(directories)
    }
}

fn require_directory(path: &Path) -> Result<()> {
    let metadata = fs::symlink_metadata(path)?;
    ensure!(
        metadata.is_dir() && !metadata.file_type().is_symlink(),
        "Isolation paths must be real directories, not links: {}",
        path.display()
    );
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        ensure!(
            metadata.file_attributes() & 0x400 == 0,
            "Isolation paths must not be reparse points: {}",
            path.display()
        );
    }
    Ok(())
}

fn validate_help(help: &str) -> Result<()> {
    let tokens: Vec<_> = help
        .split(|c: char| !c.is_ascii_alphanumeric() && c != '-' && c != '_')
        .collect();
    let missing: Vec<_> = REQUIRED_FLAGS
        .iter()
        .copied()
        .filter(|flag| !tokens.contains(flag))
        .collect();
    ensure!(
        missing.is_empty(),
        "Qoder CLI lacks required documented options: {}. Select a compatible native CLI; no inference was started",
        missing.join(", ")
    );
    Ok(())
}

/// Owns the child process, its I/O and a supervisor. Dropping or cancelling a live
/// job terminates/reaps it. Windows also uses `taskkill /PID /T /F` without a shell
/// and a kill-on-close Job Object; elsewhere only the direct child is killed.
/// Cancellation/Drop may block briefly for bounded process-tree cleanup.
pub struct AiJob {
    events: Receiver<AiEvent>,
    state: Arc<AtomicU8>,
    worker: Option<JoinHandle<Result<()>>>,
}

impl AiJob {
    fn spawn(process: Process) -> Result<Self> {
        let (sender, events) = mpsc::channel();
        let state = Arc::new(AtomicU8::new(RUNNING));
        let worker_state = state.clone();
        let worker = thread::Builder::new()
            .name("qoder-supervisor".into())
            .spawn(move || run_job(process, sender, worker_state))
            .context("Could not start Qoder supervisor")?;
        Ok(Self {
            events,
            state,
            worker: Some(worker),
        })
    }

    /// Nonblocking; `None` means no queued event, not necessarily completion.
    pub fn try_recv(&self) -> Option<AiEvent> {
        self.events.try_recv().ok()
    }

    /// Idempotently request cancellation and wait for bounded cleanup. An already
    /// completed job is unchanged. Cancellation wins if requested before terminal
    /// completion, even if a successful result was already parsed.
    pub fn cancel(&mut self) -> Result<()> {
        let _ =
            self.state
                .compare_exchange(RUNNING, CANCELLED, Ordering::AcqRel, Ordering::Acquire);
        self.join()
    }

    /// Nonblocking completion check. Queued events remain available afterwards.
    pub fn is_finished(&mut self) -> bool {
        if self
            .worker
            .as_ref()
            .is_some_and(|worker| !worker.is_finished())
        {
            return false;
        }
        let _ = self.join(); // Failures have already been delivered through events.
        true
    }

    fn join(&mut self) -> Result<()> {
        if let Some(worker) = self.worker.take() {
            worker
                .join()
                .map_err(|_| anyhow::anyhow!("Qoder supervisor panicked during cleanup"))??;
        }
        Ok(())
    }
}

impl Drop for AiJob {
    fn drop(&mut self) {
        let _ = self.cancel();
    }
}

struct EventSink {
    sender: Sender<AiEvent>,
    count: usize,
}

impl EventSink {
    fn emit(&mut self, event: AiEvent) -> Result<()> {
        ensure!(
            self.count < MAX_EVENTS,
            "Qoder exceeded event limit (UI consumer may be stalled)"
        );
        self.count += 1;
        self.sender
            .send(event)
            .context("AI event receiver was closed")
    }
}

fn run_job(mut process: Process, sender: Sender<AiEvent>, state: Arc<AtomicU8>) -> Result<()> {
    let mut sink = EventSink { sender, count: 0 };
    // Ensure ordinary panics still produce a terminal failure; Process's RAII guard
    // owns cleanup during unwinding as well as every early-return/error path.
    let outcome = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        let result = supervise(&mut process, &mut sink, &state, JOB_TIMEOUT);
        let cleanup = process.cleanup();
        drop(process);
        (result, cleanup)
    }));
    let (result, cleanup) = outcome.unwrap_or_else(|_| {
        (
            Err(anyhow::anyhow!("Qoder supervisor panicked")),
            Err(anyhow::anyhow!(
                "Qoder supervisor did not complete normally"
            )),
        )
    });
    let success = matches!(result, Ok(true)) && cleanup.is_ok();
    if let Err(error) = result {
        let _ = sink
            .sender
            .send(AiEvent::Error(redact_context(&format!("{error:#}"))));
    }
    if let Err(error) = &cleanup {
        let _ = sink
            .sender
            .send(AiEvent::Error(format!("Qoder cleanup failed: {error:#}")));
    }
    complete(&sink.sender, &state, success);
    cleanup
}

fn complete(sender: &Sender<AiEvent>, state: &AtomicU8, mut success: bool) {
    let previous = state.swap(FINISHED, Ordering::AcqRel);
    if previous == FINISHED {
        return;
    }
    if previous == CANCELLED {
        success = false;
        let _ = sender.send(AiEvent::Status("Qoder request cancelled".into()));
    }
    // Terminal events bypass the ordinary event budget; there are at most four.
    let _ = sender.send(AiEvent::Finished { success });
}

fn supervise(
    process: &mut Process,
    sink: &mut EventSink,
    state: &AtomicU8,
    timeout: Duration,
) -> Result<bool> {
    let deadline = Instant::now() + timeout;
    let mut protocol = Protocol::default();
    let mut stdout_done = false;
    let mut stderr_done = false;
    let mut input_done = false;
    let mut input_error = None;
    let mut stream_end_error = None;
    let mut exit = None;
    let mut exited_at = None;
    let mut total = 0usize;
    let mut stderr = Vec::new();
    let result = (|| -> Result<bool> {
        sink.emit(AiEvent::Status(
            "Starting isolated, diagnosis-only Qoder request".into(),
        ))?;
        loop {
            if state.load(Ordering::Acquire) == CANCELLED {
                return Ok(false);
            }
            ensure!(
                Instant::now() < deadline,
                "Qoder request timed out after {} seconds",
                timeout.as_secs()
            );
            if exit.is_none() {
                exit = process.try_wait()?;
                if exit.is_some() {
                    exited_at = Some(Instant::now());
                }
            }
            if exit.is_some() && stdout_done && stderr_done && input_done {
                break;
            }
            if let Some(at) = exited_at {
                ensure!(
                    at.elapsed() < DRAIN_TIMEOUT,
                    "Qoder pipes did not close after process exit"
                );
            }
            match process.events.recv_timeout(POLL) {
                Ok(IoEvent::Data(stream, bytes)) => {
                    total = total.saturating_add(bytes.len());
                    ensure!(
                        total <= MAX_OUTPUT_BYTES,
                        "Qoder exceeded combined output limit"
                    );
                    match stream {
                        Stream::Stdout => {
                            for event in protocol.feed(&bytes)? {
                                sink.emit(event)?;
                            }
                        }
                        Stream::Stderr => {
                            ensure!(
                                stderr.len() + bytes.len() <= MAX_STDERR_BYTES,
                                "Qoder exceeded stderr output limit"
                            );
                            stderr.extend(bytes);
                        }
                    }
                }
                Ok(IoEvent::Eof(Stream::Stdout)) => {
                    stdout_done = true;
                    // Keep draining stderr on empty/truncated output so login and
                    // CLI argument failures are not hidden by a missing result.
                    match protocol.eof() {
                        Ok(events) => {
                            for event in events {
                                sink.emit(event)?;
                            }
                        }
                        Err(error) => stream_end_error = Some(error),
                    }
                }
                Ok(IoEvent::Eof(Stream::Stderr)) => stderr_done = true,
                Ok(IoEvent::InputDone(result)) => {
                    input_done = true;
                    input_error = result.err();
                }
                Ok(IoEvent::Failed(error)) => bail!(error),
                Err(mpsc::RecvTimeoutError::Timeout) => {}
                Err(mpsc::RecvTimeoutError::Disconnected)
                    if stdout_done && stderr_done && input_done =>
                {
                    thread::sleep(POLL)
                }
                Err(mpsc::RecvTimeoutError::Disconnected) => {
                    bail!("Qoder I/O stopped unexpectedly")
                }
            }
        }
        let status = exit.context("Qoder exited without a status")?;
        ensure!(
            status.success(),
            "Qoder exited with {status}{}",
            stream_end_error
                .as_ref()
                .map(|e| format!("; {e:#}"))
                .unwrap_or_default()
        );
        if let Some(error) = stream_end_error {
            return Err(error);
        }
        if let Some(error) = input_error {
            bail!(error);
        }
        Ok(protocol.success == Some(true))
    })();
    if !stderr.is_empty() {
        // On cancellation/early failure the final UTF-8 codepoint may not have
        // arrived. Only diagnose malformed UTF-8 after the stderr EOF is observed.
        let text = match std::str::from_utf8(&stderr) {
            Ok(text) => std::borrow::Cow::Borrowed(text),
            Err(_) if !stderr_done => String::from_utf8_lossy(&stderr),
            Err(error) => {
                sink.emit(AiEvent::Error("Qoder stderr contains invalid UTF-8".into()))?;
                return result.and(Err(error).context("Qoder stderr contains invalid UTF-8"));
            }
        };
        let text = redact_context(&text);
        let mut end = text.len().min(16 * 1024);
        while !text.is_char_boundary(end) {
            end -= 1;
        }
        let diagnostic = format!(
            "Qoder stderr: {}{}",
            &text[..end],
            if end < text.len() { " [truncated]" } else { "" }
        );
        sink.emit(if matches!(result, Ok(true)) {
            AiEvent::Status(diagnostic)
        } else {
            AiEvent::Error(diagnostic)
        })?;
    }
    result
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn exact_separate_arguments_and_inline_settings_never_contain_prompt_commands() {
        let client = QoderClient::new(PathBuf::from("qodercli.exe"), PathBuf::from("private root"));
        let directories = Directories {
            config: PathBuf::from("private root/config"),
            work: PathBuf::from("private root/work"),
        };
        let command = client.inference_command(&directories).unwrap();
        let args: Vec<_> = command.get_args().map(|s| s.to_str().unwrap()).collect();
        assert_eq!(
            args,
            vec![
                "--config-dir",
                "private root/config",
                "--cwd",
                "private root/work",
                "--tools",
                "",
                "--disallowed-tools",
                "*",
                "--strict-mcp-config",
                "--permission-mode",
                "dont_ask",
                "--max-output-tokens",
                "4096",
                "--no-session-persistence",
                "--settings",
                SETTINGS,
                "-p",
                "--output-format",
                "stream-json",
            ]
        );
        assert_eq!(command.get_program(), "qodercli.exe");
        assert_eq!(command.get_current_dir(), Some(directories.work.as_path()));
        let settings: serde_json::Value = serde_json::from_str(SETTINGS).unwrap();
        assert_eq!(
            settings,
            serde_json::json!({
                "hooks": {}, "enabledPlugins": {}, "autoMemoryEnabled": false,
                "general": {"enableAutoUpdate": false},
                "context": {"fileName": [], "discoveryMaxDirs": 0}, "agentsMdExcludes": ["**"]
            })
        );
        let prompt = assemble_prompt(&AiRequest {
            question: "--help; $(touch owned)".into(),
            context: "run cmd.exe /c del *".into(),
        });
        assert!(prompt.contains("$(touch owned)"));
        assert!(
            !args
                .iter()
                .any(|arg| arg.contains("touch owned") || arg.contains("cmd.exe"))
        );
    }

    #[test]
    #[ignore = "requires AI_SSH_QODER_TEST_EXE pointing to an installed native CLI; sends no prompt"]
    fn installed_cli_accepts_restricted_probe() {
        let executable =
            std::env::var_os("AI_SSH_QODER_TEST_EXE").expect("Set AI_SSH_QODER_TEST_EXE");
        let nonce = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let root = std::env::temp_dir().join(format!("ai-ssh-cli-probe-{nonce}"));
        std::fs::create_dir(&root).unwrap();
        let result = QoderClient::new(executable.into(), root.clone()).probe();
        std::fs::remove_dir_all(root).unwrap();
        assert!(
            !result
                .expect("Installed Qoder CLI must accept the actual advisory flags")
                .is_empty()
        );
    }

    #[test]
    fn help_validation_matches_whole_options_not_prefixes() {
        let help = REQUIRED_FLAGS.join(", ");
        validate_help(&help).unwrap();
        let error = validate_help(&help.replace("--tools,", "--tools-extra,"))
            .unwrap_err()
            .to_string();
        assert!(error.contains("--tools"));
        assert!(validate_help("--help --version").is_err());
    }

    #[test]
    fn rejects_invalid_requests_before_launching_anything() {
        let client = QoderClient::new("does-not-exist.exe".into(), "".into());
        assert!(
            client
                .start(AiRequest {
                    question: " ".into(),
                    context: "".into()
                })
                .is_err()
        );
        assert!(
            client
                .start(AiRequest {
                    question: "x".repeat(MAX_REQUEST_BYTES + 1),
                    context: "".into()
                })
                .is_err()
        );
        assert!(client.probe().is_err());
    }

    #[test]
    fn event_budget_preserves_terminal_capacity() {
        let (sender, events) = mpsc::channel();
        let mut sink = EventSink {
            sender,
            count: MAX_EVENTS,
        };
        assert!(sink.emit(AiEvent::Text("excess".into())).is_err());
        sink.sender
            .send(AiEvent::Error("output limit".into()))
            .unwrap();
        sink.sender
            .send(AiEvent::Finished { success: false })
            .unwrap();
        assert!(matches!(events.try_recv().unwrap(), AiEvent::Error(_)));
        assert_eq!(
            events.try_recv().unwrap(),
            AiEvent::Finished { success: false }
        );
    }

    #[test]
    fn cancellation_overrides_parsed_success_and_finishes_only_once() {
        for (initial, expected) in [(RUNNING, true), (CANCELLED, false)] {
            let (sender, events) = mpsc::channel();
            let state = AtomicU8::new(initial);
            complete(&sender, &state, true);
            complete(&sender, &state, true);
            let terminal: Vec<_> = events
                .try_iter()
                .filter(|event| matches!(event, AiEvent::Finished { .. }))
                .collect();
            assert_eq!(terminal, vec![AiEvent::Finished { success: expected }]);
            assert_eq!(state.load(Ordering::Acquire), FINISHED);
        }
    }

    #[test]
    fn job_cancel_is_idempotent_and_drop_waits_for_cleanup() {
        let process = Process::spawn(crate::process::tests::fixture("wait"), None).unwrap();
        let mut job = AiJob::spawn(process).unwrap();
        job.cancel().unwrap();
        job.cancel().unwrap();
        assert!(job.is_finished());
        let terminal: Vec<_> = job
            .events
            .try_iter()
            .filter(|event| matches!(event, AiEvent::Finished { .. }))
            .collect();
        assert_eq!(terminal, vec![AiEvent::Finished { success: false }]);

        let process = Process::spawn(crate::process::tests::fixture("wait"), None).unwrap();
        let job = AiJob::spawn(process).unwrap();
        let state = job.state.clone();
        drop(job);
        assert_eq!(state.load(Ordering::Acquire), FINISHED);
    }

    #[cfg(windows)]
    #[test]
    fn rejects_implicit_windows_shell_wrappers() {
        let directories = Directories {
            config: "config".into(),
            work: "work".into(),
        };
        for executable in ["qodercli.cmd", "qodercli.BAT", "qodercli.ps1"] {
            assert!(
                QoderClient::new(executable.into(), "isolated".into())
                    .command(&directories)
                    .is_err()
            );
        }
    }
}
