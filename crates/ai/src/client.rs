use crate::discovery::{
    CliAdapterKind, DetectedCli, is_bare_executable_name, resolve_bare_executable,
    validate_executable_extension,
};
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
        atomic::{AtomicBool, AtomicU8, Ordering},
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

// --settings accepts inline JSON at highest priority for Qoder CLI. Use only documented
// fields; do not invent disable-hooks/plugin flags or inherit the user's normal config.
const QODER_SETTINGS: &str = r#"{"hooks":{},"enabledPlugins":{},"autoMemoryEnabled":false,"general":{"enableAutoUpdate":false},"context":{"fileName":[],"discoveryMaxDirs":0},"agentsMdExcludes":["**"]}"#;
const QODER_REQUIRED_FLAGS: &[&str] = &[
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

/// How the assembled prompt is delivered to a plain-text or custom CLI.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub enum PromptDeliveryMode {
    /// Send the assembled prompt over stdin and close stdin (default, avoids CLI arg length limits).
    #[default]
    Stdin,
    /// Pass `<flag> <prompt>` as command-line arguments (e.g. `--print <prompt>`).
    FlagAndArg(String),
    /// Pass `<prompt>` as the final positional command-line argument.
    PositionalArg,
}

/// Diagnosis-only AI CLI client supporting Qoder, Claude Code, Codex, Gemini, OpenCode,
/// Aider, GitHub Copilot, and custom user-selected CLI executables.
#[derive(Debug, Clone)]
pub struct AiClient {
    executable: PathBuf,
    isolation_root: PathBuf,
    adapter: CliAdapterKind,
    extra_args: Vec<String>,
    prompt_mode: PromptDeliveryMode,
}

/// Backward-compatible type alias for [`AiClient`].
pub type QoderClient = AiClient;

struct Directories {
    config: PathBuf,
    work: PathBuf,
}

impl AiClient {
    /// Creates a client for `executable`, inferring the [`CliAdapterKind`] from its filename.
    /// Does not launch anything or inspect credentials.
    pub fn new(executable: PathBuf, isolation_root: PathBuf) -> Self {
        let adapter = CliAdapterKind::infer_from_executable(&executable);
        Self::with_adapter(executable, isolation_root, adapter)
    }

    /// Creates a client with an explicit [`CliAdapterKind`].
    pub fn with_adapter(
        executable: PathBuf,
        isolation_root: PathBuf,
        adapter: CliAdapterKind,
    ) -> Self {
        Self {
            executable,
            isolation_root,
            adapter,
            extra_args: Vec::new(),
            prompt_mode: PromptDeliveryMode::Stdin,
        }
    }

    /// Creates a client directly from a [`DetectedCli`] discovery/validation result.
    pub fn from_detected(cli: &DetectedCli, isolation_root: PathBuf) -> Self {
        Self::with_adapter(cli.executable.clone(), isolation_root, cli.adapter)
    }

    /// Appends extra fixed CLI arguments before prompt delivery (used mainly with [`CliAdapterKind::PlainText`]).
    pub fn with_extra_args<I, S>(mut self, args: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        self.extra_args = args.into_iter().map(Into::into).collect();
        self
    }

    /// Overrides how the prompt is delivered for [`CliAdapterKind::PlainText`] executables.
    pub fn with_prompt_mode(mut self, mode: PromptDeliveryMode) -> Self {
        self.prompt_mode = mode;
        self
    }

    pub fn adapter(&self) -> CliAdapterKind {
        self.adapter
    }

    pub fn executable(&self) -> &Path {
        &self.executable
    }

    pub fn isolation_root(&self) -> &Path {
        &self.isolation_root
    }

    /// Probes the configured CLI (`--version`, plus `--help` flag check for Qoder).
    /// Creates only the dedicated `config`/`work` isolation directories.
    pub fn probe(&self) -> Result<String> {
        let directories = self.prepare()?;
        self.probe_in(&directories, None, true)
    }

    /// Starts a diagnosis-only request using the configured CLI adapter.
    /// Requests are limited to 256 KiB; jobs to 180 seconds, 8 MiB combined output,
    /// 1 MiB per JSON line, 512 KiB stderr and 8192 events.
    pub fn start(&self, request: AiRequest) -> Result<AiJob> {
        self.start_cancellable(request, Arc::new(AtomicBool::new(false)))
    }

    /// Starts a diagnosis while respecting a shared cancellation flag across probes,
    /// process launch, stdin prompt submission, and job supervision.
    pub fn start_cancellable(&self, request: AiRequest, cancel: Arc<AtomicBool>) -> Result<AiJob> {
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
        ensure!(!cancel.load(Ordering::Acquire), "AI CLI request cancelled");
        let directories = self.prepare()?;
        ensure!(!cancel.load(Ordering::Acquire), "AI CLI request cancelled");
        if !matches!(self.adapter, CliAdapterKind::PlainText) {
            self.probe_in(&directories, Some(cancel.as_ref()), false)?;
        }
        ensure!(!cancel.load(Ordering::Acquire), "AI CLI request cancelled");

        let (command, stdin_input) = self.build_inference_invocation(&directories, &prompt, true)?;
        let expects_input = stdin_input.is_some();
        let process = Process::spawn_cancellable(command, stdin_input, Some(cancel.clone()))?;
        AiJob::spawn_with_cancel(process, cancel, self.adapter, expects_input)
    }

    #[cfg_attr(not(test), allow(dead_code))]
    fn inference_command(&self, directories: &Directories) -> Result<Command> {
        let (command, _) = self.build_inference_invocation(directories, "", false)?;
        Ok(command)
    }

    fn build_inference_invocation(
        &self,
        directories: &Directories,
        prompt: &str,
        resolve_bare_from_path: bool,
    ) -> Result<(Command, Option<Vec<u8>>)> {
        let mut command = self.build_base_command(directories, resolve_bare_from_path)?;
        let mut stdin_bytes = Some(prompt.as_bytes().to_vec());

        match self.adapter {
            CliAdapterKind::QoderStreamJson => {
                command.args(["-p", "--output-format", "stream-json"]);
            }
            CliAdapterKind::ClaudeStreamJson => {
                command.args(["-p", "--output-format", "stream-json", "--verbose"]);
                if !self.extra_args.is_empty() {
                    command.args(&self.extra_args);
                }
            }
            CliAdapterKind::CodexJson => {
                command.args(["exec", "--json", "--skip-git-repo-check", "-"]);
                if !self.extra_args.is_empty() {
                    command.args(&self.extra_args);
                }
            }
            CliAdapterKind::GeminiStreamJson => {
                command.args(["-p", "", "--output-format", "stream-json"]);
                if !self.extra_args.is_empty() {
                    command.args(&self.extra_args);
                }
            }
            CliAdapterKind::PlainText => {
                let default_args = self.default_plaintext_args();
                let args: &[String] = if self.extra_args.is_empty() {
                    &default_args
                } else {
                    &self.extra_args
                };
                command.args(args);
                match &self.prompt_mode {
                    PromptDeliveryMode::Stdin => {}
                    PromptDeliveryMode::FlagAndArg(flag) => {
                        self.ensure_arg_prompt_safe()?;
                        command.arg(flag).arg(prompt);
                        stdin_bytes = None;
                    }
                    PromptDeliveryMode::PositionalArg => {
                        self.ensure_arg_prompt_safe()?;
                        command.arg(prompt);
                        stdin_bytes = None;
                    }
                }
            }
        }

        Ok((command, stdin_bytes))
    }

    fn ensure_arg_prompt_safe(&self) -> Result<()> {
        #[cfg(windows)]
        if let Some(ext) = self.executable.extension() {
            let ext = ext.to_string_lossy();
            if ext.eq_ignore_ascii_case("cmd") || ext.eq_ignore_ascii_case("bat") {
                bail!(
                    "PromptDeliveryMode on Windows .cmd/.bat wrappers must use Stdin to avoid shell metacharacter expansion"
                );
            }
        }
        Ok(())
    }

    fn default_plaintext_args(&self) -> Vec<String> {
        let stem = self
            .executable
            .file_stem()
            .map(|s| s.to_string_lossy().to_ascii_lowercase())
            .unwrap_or_default();
        match stem.as_str() {
            "opencode" => vec!["run".into()],
            "aider" => vec!["--no-pretty".into(), "--no-git".into(), "--yes".into()],
            "copilot" => vec!["-p".into()],
            "gh" => vec!["copilot".into(), "suggest".into(), "-t".into(), "shell".into()],
            _ => Vec::new(),
        }
    }

    fn probe_in(
        &self,
        directories: &Directories,
        cancel: Option<&AtomicBool>,
        explicit_probe: bool,
    ) -> Result<String> {
        if is_cancelled(cancel) {
            bail!("AI CLI request cancelled");
        }
        let mut version_cmd = self.build_base_command(directories, true)?;
        version_cmd.arg("--version");
        let version = match process::capture_cancellable(version_cmd, PROBE_TIMEOUT, cancel) {
            Ok(output) => output,
            Err(error) if is_cancelled(cancel) => return Err(error),
            Err(error) => {
                if !explicit_probe && !matches!(self.adapter, CliAdapterKind::QoderStreamJson) {
                    return Ok(String::new());
                }
                return Err(error).with_context(|| {
                    format!("{} --version probe failed", self.adapter.display_name())
                });
            }
        };
        if matches!(self.adapter, CliAdapterKind::QoderStreamJson) {
            ensure!(
                !version.trim().is_empty(),
                "Qoder --version returned no version"
            );
            if is_cancelled(cancel) {
                bail!("AI CLI request cancelled");
            }
            let mut help_cmd = self.build_base_command(directories, true)?;
            help_cmd.arg("--help");
            let help = match process::capture_cancellable(help_cmd, PROBE_TIMEOUT, cancel) {
                Ok(output) => output,
                Err(error) if is_cancelled(cancel) => return Err(error),
                Err(error) => return Err(error).context("Qoder --help probe failed"),
            };
            validate_qoder_help(&help)?;
        }
        Ok(version.trim().to_owned())
    }

    #[cfg_attr(not(test), allow(dead_code))]
    fn command(&self, directories: &Directories) -> Result<Command> {
        self.build_base_command(directories, false)
    }

    fn build_base_command(
        &self,
        directories: &Directories,
        resolve_bare_from_path: bool,
    ) -> Result<Command> {
        validate_executable_extension(&self.executable, self.adapter)?;
        let is_bare = is_bare_executable_name(&self.executable)?;
        let executable = if is_bare && resolve_bare_from_path {
            resolve_bare_executable(&self.executable, self.adapter)?
        } else {
            self.executable.clone()
        };
        let mut command = Command::new(executable);
        command
            .current_dir(&directories.work)
            .env("NO_COLOR", "1")
            .env("NoDefaultCurrentDirectoryInExePath", "1");

        if matches!(self.adapter, CliAdapterKind::QoderStreamJson) {
            command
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
                    QODER_SETTINGS,
                ]);
        }
        Ok(command)
    }

    fn prepare(&self) -> Result<Directories> {
        ensure!(
            !self.isolation_root.as_os_str().is_empty(),
            "A dedicated AI isolation root is required"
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
                format!("Could not create isolated AI directory {}", path.display())
            })?;
            require_directory(path)?;
        }
        Ok(directories)
    }
}

fn is_cancelled(cancel: Option<&AtomicBool>) -> bool {
    cancel.is_some_and(|flag| flag.load(Ordering::Acquire))
}

fn ensure_no_reparse_point(metadata: &fs::Metadata, path: &Path, label: &str) -> Result<()> {
    ensure!(
        !metadata.file_type().is_symlink(),
        "{label} must not be links: {}",
        path.display()
    );
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        ensure!(
            metadata.file_attributes() & 0x400 == 0,
            "{label} must not be reparse points: {}",
            path.display()
        );
    }
    Ok(())
}

fn require_directory(path: &Path) -> Result<()> {
    let metadata = fs::symlink_metadata(path)?;
    ensure!(
        metadata.is_dir(),
        "Isolation paths must be real directories, not links: {}",
        path.display()
    );
    ensure_no_reparse_point(&metadata, path, "Isolation paths")
}

fn validate_qoder_help(help: &str) -> Result<()> {
    let tokens: Vec<_> = help
        .split(|c: char| !c.is_ascii_alphanumeric() && c != '-' && c != '_')
        .collect();
    let missing: Vec<_> = QODER_REQUIRED_FLAGS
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
    cancel: Arc<AtomicBool>,
    worker: Option<JoinHandle<Result<()>>>,
}

impl AiJob {
    #[cfg_attr(not(test), allow(dead_code))]
    fn spawn(process: Process) -> Result<Self> {
        Self::spawn_with_cancel(
            process,
            Arc::new(AtomicBool::new(false)),
            CliAdapterKind::QoderStreamJson,
            false,
        )
    }

    fn spawn_with_cancel(
        process: Process,
        cancel: Arc<AtomicBool>,
        adapter: CliAdapterKind,
        expects_input: bool,
    ) -> Result<Self> {
        let (sender, events) = mpsc::channel();
        let state = Arc::new(AtomicU8::new(RUNNING));
        let worker_state = state.clone();
        let worker_cancel = cancel.clone();
        let worker = thread::Builder::new()
            .name("ai-cli-supervisor".into())
            .spawn(move || {
                run_job(
                    process,
                    sender,
                    worker_state,
                    worker_cancel,
                    adapter,
                    expects_input,
                )
            })
            .context("Could not start AI CLI supervisor")?;
        Ok(Self {
            events,
            state,
            cancel,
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
        self.cancel.store(true, Ordering::Release);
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
                .map_err(|_| anyhow::anyhow!("AI CLI supervisor panicked during cleanup"))??;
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
            "AI CLI exceeded event limit (UI consumer may be stalled)"
        );
        self.count += 1;
        self.sender
            .send(event)
            .context("AI event receiver was closed")
    }
}

fn is_job_cancelled(state: &AtomicU8, cancel: &AtomicBool) -> bool {
    if cancel.load(Ordering::Acquire) {
        let _ = state.compare_exchange(RUNNING, CANCELLED, Ordering::AcqRel, Ordering::Acquire);
        return true;
    }
    state.load(Ordering::Acquire) == CANCELLED
}

fn run_job(
    mut process: Process,
    sender: Sender<AiEvent>,
    state: Arc<AtomicU8>,
    cancel: Arc<AtomicBool>,
    adapter: CliAdapterKind,
    expects_input: bool,
) -> Result<()> {
    let mut sink = EventSink { sender, count: 0 };
    // Ensure ordinary panics still produce a terminal failure; Process's RAII guard
    // owns cleanup during unwinding as well as every early-return/error path.
    let outcome = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        let result = supervise(
            &mut process,
            &mut sink,
            &state,
            &cancel,
            JOB_TIMEOUT,
            adapter,
            expects_input,
        );
        let cleanup = process.cleanup();
        drop(process);
        (result, cleanup)
    }));
    let (result, cleanup) = outcome.unwrap_or_else(|_| {
        (
            Err(anyhow::anyhow!("AI CLI supervisor panicked")),
            Err(anyhow::anyhow!(
                "AI CLI supervisor did not complete normally"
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
            .send(AiEvent::Error(format!("AI CLI cleanup failed: {error:#}")));
    }
    complete(&sink.sender, &state, &cancel, success);
    cleanup
}

fn complete(
    sender: &Sender<AiEvent>,
    state: &AtomicU8,
    cancel: &AtomicBool,
    mut success: bool,
) {
    if cancel.load(Ordering::Acquire) {
        let _ = state.compare_exchange(RUNNING, CANCELLED, Ordering::AcqRel, Ordering::Acquire);
    }
    let previous = state.swap(FINISHED, Ordering::AcqRel);
    if previous == FINISHED {
        return;
    }
    if previous == CANCELLED {
        success = false;
        let _ = sender.send(AiEvent::Status("AI CLI request cancelled".into()));
    }
    // Terminal events bypass the ordinary event budget; there are at most four.
    let _ = sender.send(AiEvent::Finished { success });
}

fn supervise(
    process: &mut Process,
    sink: &mut EventSink,
    state: &AtomicU8,
    cancel: &AtomicBool,
    timeout: Duration,
    adapter: CliAdapterKind,
    expects_input: bool,
) -> Result<bool> {
    let deadline = Instant::now() + timeout;
    let mut protocol = Protocol::for_adapter(adapter);
    let mut stdout_done = false;
    let mut stderr_done = false;
    let mut input_done = !expects_input;
    let mut input_error = None;
    let mut stream_end_error = None;
    let mut exit = None;
    let mut exited_at = None;
    let mut total = 0usize;
    let mut stderr = Vec::new();
    let result = (|| -> Result<bool> {
        sink.emit(AiEvent::Status(format!(
            "Starting isolated, diagnosis-only {} request",
            adapter.display_name()
        )))?;
        loop {
            if is_job_cancelled(state, cancel) {
                return Ok(false);
            }
            ensure!(
                Instant::now() < deadline,
                "AI CLI request timed out after {} seconds",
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
                    "AI CLI pipes did not close after process exit"
                );
            }
            match process.events.recv_timeout(POLL) {
                Ok(IoEvent::Data(stream, bytes)) => {
                    total = total.saturating_add(bytes.len());
                    ensure!(
                        total <= MAX_OUTPUT_BYTES,
                        "AI CLI exceeded combined output limit"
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
                                "AI CLI exceeded stderr output limit"
                            );
                            stderr.extend(bytes);
                        }
                    }
                }
                Ok(IoEvent::Eof(Stream::Stdout)) => {
                    stdout_done = true;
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
                    bail!("AI CLI I/O stopped unexpectedly")
                }
            }
        }
        if is_job_cancelled(state, cancel) {
            return Ok(false);
        }
        let status = exit.context("AI CLI exited without a status")?;
        ensure!(
            status.success(),
            "AI CLI exited with {status}{}",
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
        Ok(protocol.success() == Some(true))
    })();
    if !stderr.is_empty() {
        let text = match std::str::from_utf8(&stderr) {
            Ok(text) => std::borrow::Cow::Borrowed(text),
            Err(_) if !stderr_done => String::from_utf8_lossy(&stderr),
            Err(error) => {
                sink.emit(AiEvent::Error("AI CLI stderr contains invalid UTF-8".into()))?;
                return result.and(Err(error).context("AI CLI stderr contains invalid UTF-8"));
            }
        };
        let text = redact_context(&text);
        let mut end = text.len().min(16 * 1024);
        while !text.is_char_boundary(end) {
            end -= 1;
        }
        let diagnostic = format!(
            "AI CLI stderr: {}{}",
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
    use std::ffi::OsStr;

    #[test]
    fn exact_separate_arguments_and_inline_settings_never_contain_prompt_commands() {
        let client = AiClient::new(PathBuf::from("qodercli.exe"), PathBuf::from("private root"));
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
                QODER_SETTINGS,
                "-p",
                "--output-format",
                "stream-json",
            ]
        );
        assert_eq!(command.get_program(), "qodercli.exe");
        assert_eq!(command.get_current_dir(), Some(directories.work.as_path()));
        let settings: serde_json::Value = serde_json::from_str(QODER_SETTINGS).unwrap();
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
    fn adapter_command_builders_emit_expected_flags_per_cli() {
        let directories = Directories {
            config: PathBuf::from("iso/config"),
            work: PathBuf::from("iso/work"),
        };

        let claude = AiClient::new(PathBuf::from("claude"), PathBuf::from("iso"));
        assert_eq!(claude.adapter(), CliAdapterKind::ClaudeStreamJson);
        let args: Vec<_> = claude
            .inference_command(&directories)
            .unwrap()
            .get_args()
            .map(|s| s.to_str().unwrap().to_owned())
            .collect();
        assert_eq!(args, vec!["-p", "--output-format", "stream-json", "--verbose"]);

        let codex = AiClient::new(PathBuf::from("codex"), PathBuf::from("iso"));
        assert_eq!(codex.adapter(), CliAdapterKind::CodexJson);
        let args: Vec<_> = codex
            .inference_command(&directories)
            .unwrap()
            .get_args()
            .map(|s| s.to_str().unwrap().to_owned())
            .collect();
        assert_eq!(args, vec!["exec", "--json", "--skip-git-repo-check", "-"]);

        let gemini = AiClient::new(PathBuf::from("gemini"), PathBuf::from("iso"));
        assert_eq!(gemini.adapter(), CliAdapterKind::GeminiStreamJson);
        let args: Vec<_> = gemini
            .inference_command(&directories)
            .unwrap()
            .get_args()
            .map(|s| s.to_str().unwrap().to_owned())
            .collect();
        assert_eq!(args, vec!["-p", "", "--output-format", "stream-json"]);

        let custom = AiClient::new(PathBuf::from("custom-ai"), PathBuf::from("iso"))
            .with_extra_args(["--print"]);
        assert_eq!(custom.adapter(), CliAdapterKind::PlainText);
        let args: Vec<_> = custom
            .inference_command(&directories)
            .unwrap()
            .get_args()
            .map(|s| s.to_str().unwrap().to_owned())
            .collect();
        assert_eq!(args, vec!["--print"]);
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
        let result = AiClient::new(executable.into(), root.clone()).probe();
        std::fs::remove_dir_all(root).unwrap();
        assert!(
            !result
                .expect("Installed CLI must accept the probe")
                .is_empty()
        );
    }

    #[test]
    fn help_validation_matches_whole_options_not_prefixes() {
        let help = QODER_REQUIRED_FLAGS.join(", ");
        validate_qoder_help(&help).unwrap();
        let error = validate_qoder_help(&help.replace("--tools,", "--tools-extra,"))
            .unwrap_err()
            .to_string();
        assert!(error.contains("--tools"));
        assert!(validate_qoder_help("--help --version").is_err());
    }

    #[test]
    fn rejects_invalid_requests_before_launching_anything() {
        let client = AiClient::new("does-not-exist.exe".into(), "".into());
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
        for (initial, cancel_flag, expected) in [
            (RUNNING, false, true),
            (CANCELLED, false, false),
            (RUNNING, true, false),
        ] {
            let (sender, events) = mpsc::channel();
            let state = AtomicU8::new(initial);
            let cancel = AtomicBool::new(cancel_flag);
            complete(&sender, &state, &cancel, true);
            complete(&sender, &state, &cancel, true);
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

        let cancel = Arc::new(AtomicBool::new(false));
        let process = Process::spawn(crate::process::tests::fixture("wait"), None).unwrap();
        let mut job = AiJob::spawn_with_cancel(
            process,
            cancel.clone(),
            CliAdapterKind::QoderStreamJson,
            false,
        )
        .unwrap();
        cancel.store(true, Ordering::Release);
        let deadline = Instant::now() + Duration::from_secs(5);
        while !job.is_finished() {
            assert!(Instant::now() < deadline, "shared cancel did not stop AiJob");
            thread::sleep(Duration::from_millis(10));
        }
        let terminal: Vec<_> = job
            .events
            .try_iter()
            .filter(|event| matches!(event, AiEvent::Finished { .. }))
            .collect();
        assert_eq!(terminal, vec![AiEvent::Finished { success: false }]);
    }

    #[cfg(windows)]
    #[test]
    fn rejects_unsupported_windows_shell_wrappers() {
        let directories = Directories {
            config: "config".into(),
            work: "work".into(),
        };
        for executable in ["qodercli.cmd", "qodercli.BAT", "qodercli.ps1", "claude.ps1"] {
            assert!(
                AiClient::new(executable.into(), "isolated".into())
                    .command(&directories)
                    .is_err(),
                "expected {executable} to be rejected"
            );
        }
        // npm-installed .cmd shims are allowed for non-Qoder CLIs with Stdin delivery,
        // but rejected if trying to pass prompt as an arg.
        let codex_cmd = AiClient::new("codex.cmd".into(), "isolated".into());
        assert!(codex_cmd.command(&directories).is_ok());
        assert!(
            AiClient::new("custom.cmd".into(), "isolated".into())
                .with_prompt_mode(PromptDeliveryMode::PositionalArg)
                .build_inference_invocation(&directories, "prompt", false)
                .is_err()
        );
    }

    #[test]
    fn command_rejects_relative_paths_and_sets_no_default_cwd_exe_path() {
        let directories = Directories {
            config: "config".into(),
            work: "work".into(),
        };
        for relative in [
            ".tools/qoder/qodercli.exe",
            "./qodercli.exe",
            "tools/qodercli.exe",
            ".",
            "..",
        ] {
            let err = AiClient::new(relative.into(), "isolated".into())
                .command(&directories)
                .unwrap_err()
                .to_string();
            assert!(err.contains("never a relative path"), "{relative}: {err}");
        }
        let cmd = AiClient::new("qodercli.exe".into(), "isolated".into())
            .command(&directories)
            .unwrap();
        let has_guard = cmd.get_envs().any(|(k, v)| {
            k == OsStr::new("NoDefaultCurrentDirectoryInExePath") && v == Some(OsStr::new("1"))
        });
        assert!(has_guard);
    }
}
