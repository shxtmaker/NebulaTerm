use crate::discovery::{
    CliAdapterKind, CliIsolationLevel, DetectedCli, is_bare_executable_name,
    resolve_bare_executable, validate_executable_extension,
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

// Documented Claude Code CLI isolation flags (verified against Claude Code CLI reference).
const CLAUDE_REQUIRED_FLAGS: &[&str] = &[
    "-p",
    "--output-format",
    "--verbose",
    "--tools",
    "--disallowedTools",
    "--strict-mcp-config",
    "--no-session-persistence",
    "--setting-sources",
];

// Documented `codex exec --help` isolation flags matching the exact flags passed in argv.
const CODEX_REQUIRED_FLAG_GROUPS: &[&[&str]] = &[
    &["--sandbox"],
    &["--cd"],
    &["-c", "--config"],
    &["--json"],
    &["--skip-git-repo-check"],
];

const BASE_ENV_ALLOWLIST: &[&str] = &[
    "PATH",
    "LANG",
    "LC_ALL",
    "LC_CTYPE",
    "TERM",
    "TZ",
    "TEMP",
    "TMP",
    "TMPDIR",
    "SSL_CERT_FILE",
    "SSL_CERT_DIR",
    "NODE_EXTRA_CA_CERTS",
    // Windows runtime essentials
    "SystemRoot",
    "SYSTEMROOT",
    "WINDIR",
    "ComSpec",
    "COMSPEC",
    "PATHEXT",
    "OS",
    "PROCESSOR_ARCHITECTURE",
    "NUMBER_OF_PROCESSORS",
    "USERPROFILE",
    "HOMEDRIVE",
    "HOMEPATH",
    "APPDATA",
    "LOCALAPPDATA",
    "PROGRAMDATA",
    "PROGRAMFILES",
    "PROGRAMFILES(X86)",
    // Unix runtime essentials
    "HOME",
    "USER",
    "LOGNAME",
    "XDG_CONFIG_HOME",
    "XDG_CACHE_HOME",
    "XDG_DATA_HOME",
    "XDG_STATE_HOME",
    "XDG_RUNTIME_DIR",
    "SHELL",
];

const QODER_AUTH_ENV_ALLOWLIST: &[&str] = &["QODER_API_KEY", "QODER_BASE_URL", "QODER_MODEL"];
const CLAUDE_AUTH_ENV_ALLOWLIST: &[&str] = &[
    "ANTHROPIC_API_KEY",
    "ANTHROPIC_AUTH_TOKEN",
    "ANTHROPIC_BASE_URL",
    "ANTHROPIC_MODEL",
    "CLAUDE_CODE_USE_BEDROCK",
    "CLAUDE_CODE_USE_VERTEX",
    "CLAUDE_CODE_OAUTH_TOKEN",
];
const CODEX_AUTH_ENV_ALLOWLIST: &[&str] = &[
    "OPENAI_API_KEY",
    "OPENAI_BASE_URL",
    "OPENAI_ORG_ID",
    "OPENAI_PROJECT",
    "CODEX_HOME",
];
const GEMINI_AUTH_ENV_ALLOWLIST: &[&str] = &[
    "GEMINI_API_KEY",
    "GOOGLE_API_KEY",
    "GOOGLE_CLOUD_PROJECT",
    "GOOGLE_CLOUD_LOCATION",
    "GOOGLE_GENAI_USE_VERTEXAI",
];
const PLAINTEXT_AUTH_ENV_ALLOWLIST: &[&str] = &[
    "OPENAI_API_KEY",
    "OPENAI_BASE_URL",
    "ANTHROPIC_API_KEY",
    "ANTHROPIC_BASE_URL",
    "GEMINI_API_KEY",
    "OPENROUTER_API_KEY",
    "DEEPSEEK_API_KEY",
];
const GH_COPILOT_AUTH_ENV_ALLOWLIST: &[&str] = &["GH_TOKEN", "GITHUB_TOKEN"];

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
    allow_unisolated: bool,
}

/// Backward-compatible type alias for [`AiClient`].
pub type QoderClient = AiClient;

struct Directories {
    config: PathBuf,
    work: PathBuf,
}

struct ProbeOutcome {
    version: String,
    isolation_level: CliIsolationLevel,
    isolation_detail: Option<String>,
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
            allow_unisolated: false,
        }
    }

    /// Creates a client directly from a [`DetectedCli`] discovery/validation result.
    pub fn from_detected(cli: &DetectedCli, isolation_root: PathBuf) -> Self {
        Self::with_adapter(cli.executable.clone(), isolation_root, cli.adapter)
    }

    /// Explicitly opts in to running unisolated AI CLIs (default `false`).
    pub fn with_allow_unisolated(mut self, allow: bool) -> Self {
        self.allow_unisolated = allow;
        self
    }

    pub fn allows_unisolated(&self) -> bool {
        self.allow_unisolated
    }

    pub fn baseline_isolation_level(&self) -> CliIsolationLevel {
        self.adapter.baseline_isolation_level()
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

    /// Probes the configured CLI (`--version`, plus `--help` safety-flag check for
    /// verified read-only adapters). Creates only the dedicated `config`/`work` directories.
    pub fn probe(&self) -> Result<String> {
        let (version, level) = self.probe_isolation()?;
        if level == CliIsolationLevel::Unisolated && !self.allow_unisolated {
            bail!(
                "{} is classified as unisolated and blocked by default. Switch to a verified read-only CLI (Qoder / Claude / Codex) or explicitly enable 'Allow unisolated AI CLIs' in Settings",
                self.adapter.display_name()
            );
        }
        Ok(version)
    }

    /// Probes the configured CLI and returns both its version string and verified [`CliIsolationLevel`].
    pub fn probe_isolation(&self) -> Result<(String, CliIsolationLevel)> {
        self.probe_isolation_internal(None)
    }

    /// 支持取消令牌的 CLI 探测接口（在准备目录、`--version` 与 `--help` 探测阶段响应取消）。
    pub fn probe_isolation_cancellable(
        &self,
        cancel: &AtomicBool,
    ) -> Result<(String, CliIsolationLevel)> {
        self.probe_isolation_internal(Some(cancel))
    }

    fn probe_isolation_internal(
        &self,
        cancel: Option<&AtomicBool>,
    ) -> Result<(String, CliIsolationLevel)> {
        ensure!(!is_cancelled(cancel), "AI CLI request cancelled");
        let directories = self.prepare()?;
        let outcome = self.probe_in(&directories, cancel, true)?;
        if outcome.isolation_level == CliIsolationLevel::Unisolated
            && self.adapter.baseline_isolation_level() == CliIsolationLevel::VerifiedReadOnly
            && !self.allow_unisolated
        {
            let detail = outcome
                .isolation_detail
                .unwrap_or_else(|| "missing required read-only isolation flags".into());
            bail!("{detail}");
        }
        Ok((outcome.version, outcome.isolation_level))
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
        // 先校验可执行路径安全性（拒绝相对多段路径与不受支持脚本包装），再执行隔离门禁。
        validate_executable_extension(&self.executable, self.adapter)?;
        let _ = is_bare_executable_name(&self.executable)?;
        // R04: 默认阻断所有基准等级为未隔离的 CLI（PlainText / aider / Gemini / 自定义），不启动任何子进程。
        if self.adapter.baseline_isolation_level() == CliIsolationLevel::Unisolated
            && !self.allow_unisolated
        {
            bail!(
                "Refusing to start unisolated AI CLI '{}': only verified read-only CLIs are permitted by default. Enable 'Allow unisolated AI CLIs (High Risk)' in Settings to proceed",
                self.adapter.display_name()
            );
        }
        let directories = self.prepare()?;
        ensure!(!cancel.load(Ordering::Acquire), "AI CLI request cancelled");

        let effective_level = if self.adapter.baseline_isolation_level()
            == CliIsolationLevel::VerifiedReadOnly
        {
            let outcome = self.probe_in(&directories, Some(cancel.as_ref()), false)?;
            if outcome.isolation_level == CliIsolationLevel::Unisolated && !self.allow_unisolated {
                let detail = outcome
                    .isolation_detail
                    .unwrap_or_else(|| "missing required read-only isolation flags".into());
                bail!(
                    "Refusing to start {} as verified read-only: {detail}",
                    self.adapter.display_name()
                );
            }
            outcome.isolation_level
        } else {
            CliIsolationLevel::Unisolated
        };
        ensure!(!cancel.load(Ordering::Acquire), "AI CLI request cancelled");

        let (command, stdin_input) =
            self.build_inference_invocation(&directories, &prompt, true, effective_level)?;
        let expects_input = stdin_input.is_some();
        let process = Process::spawn_cancellable(command, stdin_input, Some(cancel.clone()))?;
        AiJob::spawn_with_cancel(process, cancel, self.adapter, expects_input)
    }

    #[cfg_attr(not(test), allow(dead_code))]
    fn inference_command(&self, directories: &Directories) -> Result<Command> {
        let (command, _) = self.build_inference_invocation(
            directories,
            "",
            false,
            self.adapter.baseline_isolation_level(),
        )?;
        Ok(command)
    }

    fn build_inference_invocation(
        &self,
        directories: &Directories,
        prompt: &str,
        resolve_bare_from_path: bool,
        isolation_level: CliIsolationLevel,
    ) -> Result<(Command, Option<Vec<u8>>)> {
        let mut command =
            self.build_base_command(directories, resolve_bare_from_path, isolation_level)?;
        let mut stdin_bytes = Some(prompt.as_bytes().to_vec());

        match self.adapter {
            CliAdapterKind::QoderStreamJson => {
                command.args(["-p", "--output-format", "stream-json"]);
            }
            CliAdapterKind::ClaudeStreamJson => {
                command.args(["-p", "--output-format", "stream-json", "--verbose"]);
                if isolation_level == CliIsolationLevel::VerifiedReadOnly {
                    command.args([
                        "--tools",
                        "",
                        "--disallowedTools",
                        "*",
                        "--strict-mcp-config",
                        "--no-session-persistence",
                        "--setting-sources",
                        "",
                    ]);
                } else if !self.extra_args.is_empty() {
                    command.args(&self.extra_args);
                }
            }
            CliAdapterKind::CodexJson => {
                command.arg("exec");
                if isolation_level == CliIsolationLevel::VerifiedReadOnly {
                    command
                        .args(["--sandbox", "read-only", "--cd"])
                        .arg(&directories.work)
                        .args(["-c", "mcp_servers={}"]);
                }
                command.args(["--json", "--skip-git-repo-check", "-"]);
                if isolation_level == CliIsolationLevel::Unisolated && !self.extra_args.is_empty() {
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
            // R04: 移除危险的 `--yes` 自动确认参数，禁止 aider 静默接受修改或执行命令。
            "aider" => vec!["--no-pretty".into(), "--no-git".into()],
            "copilot" => vec!["-p".into()],
            "gh" => vec![
                "copilot".into(),
                "suggest".into(),
                "-t".into(),
                "shell".into(),
            ],
            _ => Vec::new(),
        }
    }

    fn probe_in(
        &self,
        directories: &Directories,
        cancel: Option<&AtomicBool>,
        explicit_probe: bool,
    ) -> Result<ProbeOutcome> {
        if is_cancelled(cancel) {
            bail!("AI CLI request cancelled");
        }
        let mut version_cmd = self.build_probe_command(directories, true)?;
        version_cmd.arg("--version");
        let version = match process::capture_cancellable(version_cmd, PROBE_TIMEOUT, cancel) {
            Ok(output) => output,
            Err(error) if is_cancelled(cancel) => return Err(error),
            Err(error) => {
                if !explicit_probe
                    && self.adapter.baseline_isolation_level() == CliIsolationLevel::Unisolated
                {
                    return Ok(ProbeOutcome {
                        version: String::new(),
                        isolation_level: CliIsolationLevel::Unisolated,
                        isolation_detail: None,
                    });
                }
                return Err(error).with_context(|| {
                    format!("{} --version probe failed", self.adapter.display_name())
                });
            }
        };

        if self.adapter.baseline_isolation_level() == CliIsolationLevel::Unisolated {
            return Ok(ProbeOutcome {
                version: version.trim().to_owned(),
                isolation_level: CliIsolationLevel::Unisolated,
                isolation_detail: None,
            });
        }

        ensure!(
            !version.trim().is_empty(),
            "{} --version returned no version",
            self.adapter.display_name()
        );
        if is_cancelled(cancel) {
            bail!("AI CLI request cancelled");
        }
        let mut help_cmd = self.build_probe_command(directories, true)?;
        match self.adapter {
            CliAdapterKind::CodexJson => {
                help_cmd.args(["exec", "--help"]);
            }
            CliAdapterKind::QoderStreamJson | CliAdapterKind::ClaudeStreamJson => {
                help_cmd.arg("--help");
            }
            CliAdapterKind::GeminiStreamJson | CliAdapterKind::PlainText => unreachable!(),
        }
        let help = match process::capture_cancellable(help_cmd, PROBE_TIMEOUT, cancel) {
            Ok(output) => output,
            Err(error) if is_cancelled(cancel) => return Err(error),
            Err(error) => {
                return Err(error).with_context(|| {
                    format!("{} --help probe failed", self.adapter.display_name())
                });
            }
        };
        let validation = match self.adapter {
            CliAdapterKind::QoderStreamJson => validate_qoder_help(&help),
            CliAdapterKind::ClaudeStreamJson => validate_claude_help(&help),
            CliAdapterKind::CodexJson => validate_codex_exec_help(&help),
            CliAdapterKind::GeminiStreamJson | CliAdapterKind::PlainText => unreachable!(),
        };
        match validation {
            Ok(()) => Ok(ProbeOutcome {
                version: version.trim().to_owned(),
                isolation_level: CliIsolationLevel::VerifiedReadOnly,
                isolation_detail: None,
            }),
            Err(err) => Ok(ProbeOutcome {
                version: version.trim().to_owned(),
                isolation_level: CliIsolationLevel::Unisolated,
                isolation_detail: Some(err.to_string()),
            }),
        }
    }

    #[cfg_attr(not(test), allow(dead_code))]
    fn command(&self, directories: &Directories) -> Result<Command> {
        self.build_base_command(directories, false, self.adapter.baseline_isolation_level())
    }

    fn build_probe_command(
        &self,
        directories: &Directories,
        resolve_bare_from_path: bool,
    ) -> Result<Command> {
        // Qoder 沿用独立配置/工作目录标志探测，Claude/Codex 直接以干净环境探测 `--version` / `[exec] --help`。
        if matches!(self.adapter, CliAdapterKind::QoderStreamJson) {
            self.build_base_command(
                directories,
                resolve_bare_from_path,
                CliIsolationLevel::VerifiedReadOnly,
            )
        } else {
            self.build_base_command(
                directories,
                resolve_bare_from_path,
                CliIsolationLevel::Unisolated,
            )
        }
    }

    fn build_base_command(
        &self,
        directories: &Directories,
        resolve_bare_from_path: bool,
        isolation_level: CliIsolationLevel,
    ) -> Result<Command> {
        validate_executable_extension(&self.executable, self.adapter)?;
        let is_bare = is_bare_executable_name(&self.executable)?;
        let executable = if is_bare && resolve_bare_from_path {
            resolve_bare_executable(&self.executable, self.adapter)?
        } else {
            self.executable.clone()
        };
        let mut command = Command::new(&executable);
        command.current_dir(&directories.work);
        apply_sanitized_env(&mut command, self.adapter, &executable);

        if matches!(self.adapter, CliAdapterKind::QoderStreamJson)
            && isolation_level == CliIsolationLevel::VerifiedReadOnly
        {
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

fn apply_sanitized_env(command: &mut Command, adapter: CliAdapterKind, executable: &Path) {
    // R04: 清空继承环境并仅按白名单透传 OS 运行必需项与该适配器的最小认证变量，
    // 阻断 SSH_AUTH_SOCK / SSH_ASKPASS / AWS_* / 代理注入 / LD_PRELOAD / NODE_OPTIONS 泄露。
    command.env_clear();
    let allow_names = allowed_env_keys(adapter, executable);
    for (key, value) in std::env::vars_os() {
        let Some(key_str) = key.to_str() else {
            continue;
        };
        if allow_names
            .iter()
            .any(|allowed| allowed.eq_ignore_ascii_case(key_str))
        {
            command.env(key, value);
        }
    }
    command
        .env("NO_COLOR", "1")
        .env("NoDefaultCurrentDirectoryInExePath", "1");
}

fn allowed_env_keys(adapter: CliAdapterKind, executable: &Path) -> Vec<&'static str> {
    let mut keys = Vec::with_capacity(BASE_ENV_ALLOWLIST.len() + 12);
    keys.extend_from_slice(BASE_ENV_ALLOWLIST);
    match adapter {
        CliAdapterKind::QoderStreamJson => keys.extend_from_slice(QODER_AUTH_ENV_ALLOWLIST),
        CliAdapterKind::ClaudeStreamJson => keys.extend_from_slice(CLAUDE_AUTH_ENV_ALLOWLIST),
        CliAdapterKind::CodexJson => keys.extend_from_slice(CODEX_AUTH_ENV_ALLOWLIST),
        CliAdapterKind::GeminiStreamJson => keys.extend_from_slice(GEMINI_AUTH_ENV_ALLOWLIST),
        CliAdapterKind::PlainText => {
            keys.extend_from_slice(PLAINTEXT_AUTH_ENV_ALLOWLIST);
            let stem = executable
                .file_stem()
                .map(|s| s.to_string_lossy().to_ascii_lowercase())
                .unwrap_or_default();
            if matches!(stem.as_str(), "gh" | "copilot") {
                keys.extend_from_slice(GH_COPILOT_AUTH_ENV_ALLOWLIST);
            }
        }
    }
    keys
}

fn tokenize_help(help: &str) -> Vec<&str> {
    help.split(|c: char| !c.is_ascii_alphanumeric() && c != '-' && c != '_')
        .filter(|token| !token.is_empty())
        .collect()
}

fn validate_qoder_help(help: &str) -> Result<()> {
    let tokens = tokenize_help(help);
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

fn validate_claude_help(help: &str) -> Result<()> {
    let tokens = tokenize_help(help);
    let missing: Vec<_> = CLAUDE_REQUIRED_FLAGS
        .iter()
        .copied()
        .filter(|flag| !tokens.contains(flag))
        .collect();
    ensure!(
        missing.is_empty(),
        "Claude Code CLI lacks required read-only isolation options: {}. Update Claude Code or explicitly opt in to unisolated CLIs",
        missing.join(", ")
    );
    Ok(())
}

fn validate_codex_exec_help(help: &str) -> Result<()> {
    let tokens = tokenize_help(help);
    let missing: Vec<_> = CODEX_REQUIRED_FLAG_GROUPS
        .iter()
        .filter(|group| !group.iter().any(|alias| tokens.contains(alias)))
        .map(|group| group[0])
        .collect();
    ensure!(
        missing.is_empty(),
        "OpenAI Codex CLI `exec --help` lacks required read-only isolation options: {}. Update Codex or explicitly opt in to unisolated CLIs",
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

fn complete(sender: &Sender<AiEvent>, state: &AtomicU8, cancel: &AtomicBool, mut success: bool) {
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
                sink.emit(AiEvent::Error(
                    "AI CLI stderr contains invalid UTF-8".into(),
                ))?;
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
        assert_eq!(
            claude.baseline_isolation_level(),
            CliIsolationLevel::VerifiedReadOnly
        );
        let args: Vec<_> = claude
            .inference_command(&directories)
            .unwrap()
            .get_args()
            .map(|s| s.to_str().unwrap().to_owned())
            .collect();
        assert_eq!(
            args,
            vec![
                "-p",
                "--output-format",
                "stream-json",
                "--verbose",
                "--tools",
                "",
                "--disallowedTools",
                "*",
                "--strict-mcp-config",
                "--no-session-persistence",
                "--setting-sources",
                "",
            ]
        );

        let codex = AiClient::new(PathBuf::from("codex"), PathBuf::from("iso"));
        assert_eq!(codex.adapter(), CliAdapterKind::CodexJson);
        assert_eq!(
            codex.baseline_isolation_level(),
            CliIsolationLevel::VerifiedReadOnly
        );
        let args: Vec<_> = codex
            .inference_command(&directories)
            .unwrap()
            .get_args()
            .map(|s| s.to_str().unwrap().to_owned())
            .collect();
        assert_eq!(
            args,
            vec![
                "exec",
                "--sandbox",
                "read-only",
                "--cd",
                "iso/work",
                "-c",
                "mcp_servers={}",
                "--json",
                "--skip-git-repo-check",
                "-",
            ]
        );

        let gemini = AiClient::new(PathBuf::from("gemini"), PathBuf::from("iso"));
        assert_eq!(gemini.adapter(), CliAdapterKind::GeminiStreamJson);
        assert_eq!(
            gemini.baseline_isolation_level(),
            CliIsolationLevel::Unisolated
        );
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
        assert_eq!(
            custom.baseline_isolation_level(),
            CliIsolationLevel::Unisolated
        );
        let args: Vec<_> = custom
            .inference_command(&directories)
            .unwrap()
            .get_args()
            .map(|s| s.to_str().unwrap().to_owned())
            .collect();
        assert_eq!(args, vec!["--print"]);
    }

    #[test]
    fn r04_aider_default_args_never_include_yes() {
        let directories = Directories {
            config: PathBuf::from("iso/config"),
            work: PathBuf::from("iso/work"),
        };
        let aider = AiClient::new(PathBuf::from("aider"), PathBuf::from("iso"));
        let args: Vec<_> = aider
            .inference_command(&directories)
            .unwrap()
            .get_args()
            .map(|s| s.to_str().unwrap().to_owned())
            .collect();
        assert!(
            !args.iter().any(|a| a == "--yes" || a == "-y"),
            "aider must never pass --yes: {args:?}"
        );
    }

    #[test]
    fn r04_claude_and_codex_enforce_readonly_and_tool_disabled_flags() {
        let directories = Directories {
            config: PathBuf::from("iso/config"),
            work: PathBuf::from("iso/work"),
        };

        let claude = AiClient::new(PathBuf::from("claude"), PathBuf::from("iso"));
        let claude_args: Vec<_> = claude
            .inference_command(&directories)
            .unwrap()
            .get_args()
            .map(|s| s.to_str().unwrap().to_owned())
            .collect();
        assert!(
            claude_args.windows(2).any(|w| w == ["--tools", ""]),
            "{claude_args:?}"
        );
        assert!(
            claude_args
                .windows(2)
                .any(|w| w == ["--disallowedTools", "*"]),
            "{claude_args:?}"
        );
        assert!(
            claude_args.contains(&"--strict-mcp-config".into()),
            "{claude_args:?}"
        );
        assert!(
            claude_args.contains(&"--no-session-persistence".into()),
            "{claude_args:?}"
        );
        assert!(
            claude_args
                .windows(2)
                .any(|w| w == ["--setting-sources", ""]),
            "{claude_args:?}"
        );

        let codex = AiClient::new(PathBuf::from("codex"), PathBuf::from("iso"));
        let codex_args: Vec<_> = codex
            .inference_command(&directories)
            .unwrap()
            .get_args()
            .map(|s| s.to_str().unwrap().to_owned())
            .collect();
        assert!(
            codex_args
                .windows(2)
                .any(|w| w == ["--sandbox", "read-only"]),
            "{codex_args:?}"
        );
        assert!(
            codex_args.windows(2).any(|w| w == ["--cd", "iso/work"]),
            "{codex_args:?}"
        );
        assert!(
            codex_args.windows(2).any(|w| w == ["-c", "mcp_servers={}"]),
            "{codex_args:?}"
        );
    }

    #[test]
    fn r04_all_cli_commands_clear_inherited_environment_before_whitelisting() {
        let directories = Directories {
            config: PathBuf::from("iso/config"),
            work: PathBuf::from("iso/work"),
        };
        for exe in ["qodercli", "claude", "codex", "gemini", "aider"] {
            let client = AiClient::new(PathBuf::from(exe), PathBuf::from("iso"));
            let cmd = client.inference_command(&directories).unwrap();
            let has_path = cmd
                .get_envs()
                .any(|(k, v)| k.eq_ignore_ascii_case("PATH") && v.is_some());
            assert!(
                has_path,
                "{exe} command should build an explicit sanitized environment allowlist (env_clear + whitelist)"
            );
            assert!(
                cmd.get_envs()
                    .any(|(k, v)| k == "NO_COLOR" && v == Some(OsStr::new("1")))
            );
        }

        // Verify cross-adapter auth isolation & blocking of secrets/proxy/linker vars.
        let claude_keys = allowed_env_keys(CliAdapterKind::ClaudeStreamJson, Path::new("claude"));
        assert!(claude_keys.contains(&"ANTHROPIC_API_KEY"));
        assert!(!claude_keys.contains(&"OPENAI_API_KEY"));
        assert!(!claude_keys.contains(&"AWS_SECRET_ACCESS_KEY"));
        assert!(!claude_keys.contains(&"SSH_AUTH_SOCK"));
        assert!(!claude_keys.contains(&"HTTP_PROXY"));
        assert!(!claude_keys.contains(&"LD_PRELOAD"));
        assert!(!claude_keys.contains(&"NODE_OPTIONS"));

        let codex_keys = allowed_env_keys(CliAdapterKind::CodexJson, Path::new("codex"));
        assert!(codex_keys.contains(&"OPENAI_API_KEY"));
        assert!(!codex_keys.contains(&"ANTHROPIC_API_KEY"));
        assert!(!codex_keys.contains(&"GITHUB_TOKEN"));

        let aider_keys = allowed_env_keys(CliAdapterKind::PlainText, Path::new("aider"));
        assert!(!aider_keys.contains(&"GITHUB_TOKEN"));
        let gh_keys = allowed_env_keys(CliAdapterKind::PlainText, Path::new("gh"));
        assert!(gh_keys.contains(&"GH_TOKEN"));
    }

    #[test]
    fn r04_help_validators_enforce_claude_and_codex_security_flags() {
        let claude_help = CLAUDE_REQUIRED_FLAGS.join("  ");
        validate_claude_help(&claude_help).unwrap();
        let err = validate_claude_help(&claude_help.replace("--strict-mcp-config", ""))
            .unwrap_err()
            .to_string();
        assert!(err.contains("--strict-mcp-config"), "{err}");

        let codex_help = "Usage: codex exec [OPTIONS]\n  -s, --sandbox <MODE>\n  -C, --cd <DIR>\n  -c, --config <KEY=VAL>\n  --json\n  --skip-git-repo-check";
        validate_codex_exec_help(codex_help).unwrap();
        let err = validate_codex_exec_help(&codex_help.replace("--sandbox", "").replace("-s,", ""))
            .unwrap_err()
            .to_string();
        assert!(err.contains("--sandbox"), "{err}");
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
            assert!(
                Instant::now() < deadline,
                "shared cancel did not stop AiJob"
            );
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
                .build_inference_invocation(
                    &directories,
                    "prompt",
                    false,
                    CliIsolationLevel::Unisolated,
                )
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
