use crate::process;
use anyhow::{Context, Result, bail, ensure};
use std::{
    collections::HashSet,
    ffi::OsStr,
    fmt, fs,
    io::Read,
    path::{Component, Path, PathBuf},
    process::Command,
    sync::atomic::{AtomicBool, Ordering},
    time::Duration,
};

const VERSION_PROBE_TIMEOUT: Duration = Duration::from_millis(1500);
const MAX_VERSION_LEN: usize = 120;

/// Runtime security isolation tier of an AI CLI adapter.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum CliIsolationLevel {
    /// Verified read-only / tool-disabled mode (`--help` checked + strict isolation flags + sanitized env).
    VerifiedReadOnly,
    /// Unisolated mode (`PlainText`, `aider`, custom CLIs, `gemini`, or CLI versions lacking required flags).
    /// Blocked by default; only permitted when the caller explicitly opts in (`allow_unisolated = true`).
    Unisolated,
}

/// Protocol / CLI adapter kind used by [`crate::AiClient`] to invoke an AI CLI
/// and parse its stdout stream.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum CliAdapterKind {
    /// Qoder CLI (`qodercli`): `-p --output-format stream-json` with isolated config/cwd.
    QoderStreamJson,
    /// Claude Code CLI (`claude`): `-p --output-format stream-json --verbose`.
    ClaudeStreamJson,
    /// OpenAI Codex CLI (`codex`): `exec --json --skip-git-repo-check -`.
    CodexJson,
    /// Gemini CLI (`gemini`): `-p "" --output-format stream-json`.
    GeminiStreamJson,
    /// Generic plain-text CLI (`opencode`, `aider`, `copilot`, `gh`, or user custom CLI).
    PlainText,
}

impl CliAdapterKind {
    /// Returns the stable identifier for this adapter kind.
    pub fn id(self) -> &'static str {
        match self {
            Self::QoderStreamJson => "qoder",
            Self::ClaudeStreamJson => "claude",
            Self::CodexJson => "codex",
            Self::GeminiStreamJson => "gemini",
            Self::PlainText => "plaintext",
        }
    }

    /// Returns a human-friendly label for UI display.
    pub fn display_name(self) -> &'static str {
        match self {
            Self::QoderStreamJson => "Qoder CLI (stream-json)",
            Self::ClaudeStreamJson => "Claude Code (stream-json)",
            Self::CodexJson => "OpenAI Codex (json)",
            Self::GeminiStreamJson => "Gemini CLI (stream-json)",
            Self::PlainText => "Plain Text CLI",
        }
    }

    /// Infers the best adapter kind from an executable path or bare binary name.
    pub fn infer_from_executable(path: &Path) -> Self {
        match normalized_stem(path).as_deref() {
            Some("qodercli" | "qoder" | "mock_qoder_fixture") => Self::QoderStreamJson,
            Some("claude") => Self::ClaudeStreamJson,
            Some("codex") => Self::CodexJson,
            Some("gemini") => Self::GeminiStreamJson,
            _ => Self::PlainText,
        }
    }

    /// Returns the baseline isolation tier supported by this adapter.
    /// Runtime `--help` verification may still downgrade `VerifiedReadOnly` adapters
    /// to `Unisolated` if the installed CLI version lacks required isolation flags.
    pub fn baseline_isolation_level(self) -> CliIsolationLevel {
        match self {
            Self::QoderStreamJson | Self::ClaudeStreamJson | Self::CodexJson => {
                CliIsolationLevel::VerifiedReadOnly
            }
            Self::GeminiStreamJson | Self::PlainText => CliIsolationLevel::Unisolated,
        }
    }

    /// Parses an adapter kind from its stable identifier or known CLI ID.
    pub fn from_id(id: &str) -> Option<Self> {
        match id.trim().to_ascii_lowercase().as_str() {
            "qoder" | "qodercli" | "qoder_stream_json" => Some(Self::QoderStreamJson),
            "claude" | "claude_stream_json" => Some(Self::ClaudeStreamJson),
            "codex" | "codex_json" => Some(Self::CodexJson),
            "gemini" | "gemini_stream_json" => Some(Self::GeminiStreamJson),
            "opencode" | "aider" | "copilot" | "gh" | "plaintext" | "plain_text" | "custom" => {
                Some(Self::PlainText)
            }
            _ => None,
        }
    }
}

impl fmt::Display for CliAdapterKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.display_name())
    }
}

/// Metadata for a discovered or validated AI CLI executable.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DetectedCli {
    pub id: String,
    pub display_name: String,
    pub executable: PathBuf,
    pub version: Option<String>,
    pub adapter: CliAdapterKind,
}

impl DetectedCli {
    pub fn isolation_level(&self) -> CliIsolationLevel {
        self.adapter.baseline_isolation_level()
    }
}

#[derive(Clone, Copy)]
struct KnownCliSpec {
    id: &'static str,
    display_name: &'static str,
    binary_stem: &'static str,
    adapter: CliAdapterKind,
}

const KNOWN_CLIS: &[KnownCliSpec] = &[
    KnownCliSpec {
        id: "qoder",
        display_name: "Qoder CLI",
        binary_stem: "qodercli",
        adapter: CliAdapterKind::QoderStreamJson,
    },
    KnownCliSpec {
        id: "claude",
        display_name: "Claude Code",
        binary_stem: "claude",
        adapter: CliAdapterKind::ClaudeStreamJson,
    },
    KnownCliSpec {
        id: "codex",
        display_name: "OpenAI Codex CLI",
        binary_stem: "codex",
        adapter: CliAdapterKind::CodexJson,
    },
    KnownCliSpec {
        id: "gemini",
        display_name: "Gemini CLI",
        binary_stem: "gemini",
        adapter: CliAdapterKind::GeminiStreamJson,
    },
    KnownCliSpec {
        id: "opencode",
        display_name: "OpenCode",
        binary_stem: "opencode",
        adapter: CliAdapterKind::PlainText,
    },
    KnownCliSpec {
        id: "aider",
        display_name: "Aider",
        binary_stem: "aider",
        adapter: CliAdapterKind::PlainText,
    },
    KnownCliSpec {
        id: "copilot",
        display_name: "GitHub Copilot CLI",
        binary_stem: "copilot",
        adapter: CliAdapterKind::PlainText,
    },
    KnownCliSpec {
        id: "gh",
        display_name: "GitHub CLI (gh)",
        binary_stem: "gh",
        adapter: CliAdapterKind::PlainText,
    },
];

/// Scans `PATH` and common Windows/Unix user CLI install directories for supported AI CLIs.
///
/// Current working directory entries in `PATH` are ignored to avoid hijack risks.
/// Each discovered executable is probed with `--version` (1.5s bounded timeout).
pub fn discover_installed_clis() -> Vec<DetectedCli> {
    discover_installed_clis_with_data_dir(default_data_dir().as_deref())
}

/// Like [`discover_installed_clis`], additionally checking `<data_dir>/tools/qoder` if provided.
pub fn discover_installed_clis_with_data_dir(data_dir: Option<&Path>) -> Vec<DetectedCli> {
    discover_installed_clis_with_data_dir_internal(data_dir, None)
}

/// 支待取消令牌的已安装 AI CLI 发现接口（每一步与 `--version` 探测均检查取消信号）。
pub fn discover_installed_clis_with_data_dir_cancellable(
    data_dir: Option<&Path>,
    cancel: &AtomicBool,
) -> Vec<DetectedCli> {
    discover_installed_clis_with_data_dir_internal(data_dir, Some(cancel))
}

fn discover_installed_clis_with_data_dir_internal(
    data_dir: Option<&Path>,
    cancel: Option<&AtomicBool>,
) -> Vec<DetectedCli> {
    if is_cancelled(cancel) {
        return Vec::new();
    }
    let cwd = std::env::current_dir().ok();
    let path_var = std::env::var_os("PATH");
    let dirs = collect_search_dirs(data_dir, path_var.as_deref(), cwd.as_deref());
    discover_clis_in_cancellable(&dirs, true, cancel)
}

/// Validates a user-provided CLI executable path (absolute path or bare name on `PATH`/install dirs).
///
/// Rejects empty paths, relative multi-component paths (`./cli`, `dir/cli`, `.`, `..`),
/// missing files, directories, and unsupported script wrappers (`.ps1`, `.vbs`, etc.).
pub fn validate_cli_executable(path: &Path) -> Result<DetectedCli> {
    validate_cli_executable_internal(path, None)
}

/// 支持取消令牌的可执行路径校验与 `--version` 探测接口。
pub fn validate_cli_executable_cancellable(
    path: &Path,
    cancel: &AtomicBool,
) -> Result<DetectedCli> {
    validate_cli_executable_internal(path, Some(cancel))
}

fn validate_cli_executable_internal(
    path: &Path,
    cancel: Option<&AtomicBool>,
) -> Result<DetectedCli> {
    ensure!(!is_cancelled(cancel), "AI CLI request cancelled");
    let cwd = std::env::current_dir().context("Could not determine current working directory")?;
    let path_var = std::env::var_os("PATH");
    let dirs = collect_search_dirs(
        default_data_dir().as_deref(),
        path_var.as_deref(),
        Some(&cwd),
    );
    validate_cli_executable_in_cancellable(path, &dirs, true, cancel)
}

/// Resolves a user's CLI preference (`"auto"`, a known CLI `id`, or `"custom"` with path).
pub fn resolve_cli_selection(
    cli_id: &str,
    custom_executable: Option<&Path>,
    data_dir: Option<&Path>,
) -> Result<DetectedCli> {
    resolve_cli_selection_internal(cli_id, custom_executable, data_dir, None)
}

/// 支持取消令牌的 CLI 选择解析接口（贯穿发现、路径校验与版本探测全流程）。
pub fn resolve_cli_selection_cancellable(
    cli_id: &str,
    custom_executable: Option<&Path>,
    data_dir: Option<&Path>,
    cancel: &AtomicBool,
) -> Result<DetectedCli> {
    resolve_cli_selection_internal(cli_id, custom_executable, data_dir, Some(cancel))
}

fn resolve_cli_selection_internal(
    cli_id: &str,
    custom_executable: Option<&Path>,
    data_dir: Option<&Path>,
    cancel: Option<&AtomicBool>,
) -> Result<DetectedCli> {
    ensure!(!is_cancelled(cancel), "AI CLI request cancelled");
    let trimmed = cli_id.trim();
    if trimmed.eq_ignore_ascii_case("custom") {
        let path = custom_executable
            .filter(|p| !p.as_os_str().is_empty())
            .context("Select a custom AI CLI executable path")?;
        return validate_cli_executable_internal(path, cancel);
    }

    if trimmed.is_empty() || trimmed.eq_ignore_ascii_case("auto") {
        let detected = discover_installed_clis_with_data_dir_internal(data_dir, cancel);
        ensure!(!is_cancelled(cancel), "AI CLI request cancelled");
        if let Some(first) = detected.into_iter().next() {
            return Ok(first);
        }
        if let Some(path) = custom_executable.filter(|p| !p.as_os_str().is_empty())
            && let Ok(cli) = validate_cli_executable_internal(path, cancel)
        {
            return Ok(cli);
        }
        ensure!(!is_cancelled(cancel), "AI CLI request cancelled");
        bail!(
            "No supported AI CLI found on PATH or standard install directories \
             (supported: qodercli, claude, codex, gemini, opencode, aider, copilot, gh)"
        );
    }

    let detected = discover_installed_clis_with_data_dir_internal(data_dir, cancel);
    ensure!(!is_cancelled(cancel), "AI CLI request cancelled");
    let target_id = if trimmed.eq_ignore_ascii_case("qodercli") {
        "qoder"
    } else {
        trimmed
    };
    if let Some(found) = detected
        .into_iter()
        .find(|cli| cli.id.eq_ignore_ascii_case(target_id))
    {
        return Ok(found);
    }

    if let Some(path) = custom_executable.filter(|p| !p.as_os_str().is_empty()) {
        let mut cli = validate_cli_executable_internal(path, cancel)?;
        if let Some(adapter) = CliAdapterKind::from_id(target_id) {
            cli.adapter = adapter;
        }
        return Ok(cli);
    }

    bail!("Selected AI CLI '{trimmed}' was not found on PATH or standard install directories")
}

/// Backward-compatible executable resolver without pinned archive hash enforcement.
///
/// Prefer [`discover_installed_clis`] and [`resolve_cli_selection`] for new code.
pub fn resolve_controlled_qoder_cli(configured: &Path, data_dir: &Path) -> PathBuf {
    if configured == Path::new("auto") {
        return discover_installed_clis_with_data_dir(Some(data_dir))
            .into_iter()
            .next()
            .map(|cli| cli.executable)
            .unwrap_or_else(|| configured.to_path_buf());
    }
    if configured != Path::new("qodercli") {
        return configured.to_path_buf();
    }
    let local_bin = local_qoder_binary_path(data_dir);
    if fs::metadata(&local_bin).is_ok_and(|meta| meta.is_file()) {
        return local_bin;
    }
    let cwd = std::env::current_dir().ok();
    let path_var = std::env::var_os("PATH");
    let dirs = collect_search_dirs(Some(data_dir), path_var.as_deref(), cwd.as_deref());
    for dir in &dirs {
        if let Some(found) =
            find_executable_in_dir(dir, Path::new("qodercli"), CliAdapterKind::QoderStreamJson)
        {
            return found;
        }
    }
    configured.to_path_buf()
}

pub(crate) fn resolve_bare_executable(name: &Path, adapter: CliAdapterKind) -> Result<PathBuf> {
    let cwd = std::env::current_dir().context("Could not determine current working directory")?;
    let path_var = std::env::var_os("PATH");
    resolve_bare_executable_in(name, path_var.as_deref(), &cwd, adapter)
}

pub(crate) fn resolve_bare_executable_in(
    name: &Path,
    path_var: Option<&OsStr>,
    cwd: &Path,
    adapter: CliAdapterKind,
) -> Result<PathBuf> {
    let dirs = collect_search_dirs(default_data_dir().as_deref(), path_var, Some(cwd));
    for entry in &dirs {
        if let Some(candidate) = find_executable_in_dir(entry, name, adapter) {
            return Ok(candidate);
        }
    }
    bail!(
        "Could not find AI CLI executable '{}' on PATH or standard install directories (current working directory is excluded)",
        name.display()
    )
}

pub(crate) fn validate_executable_extension(path: &Path, adapter: CliAdapterKind) -> Result<()> {
    #[cfg(windows)]
    {
        if let Some(extension) = path.extension() {
            let ext = extension.to_string_lossy();
            let allowed = match adapter {
                CliAdapterKind::QoderStreamJson => {
                    ext.eq_ignore_ascii_case("exe") || ext.eq_ignore_ascii_case("com")
                }
                CliAdapterKind::ClaudeStreamJson
                | CliAdapterKind::CodexJson
                | CliAdapterKind::GeminiStreamJson
                | CliAdapterKind::PlainText => {
                    ext.eq_ignore_ascii_case("exe")
                        || ext.eq_ignore_ascii_case("com")
                        || ext.eq_ignore_ascii_case("cmd")
                        || ext.eq_ignore_ascii_case("bat")
                }
            };
            ensure!(
                allowed,
                "Unsupported Windows executable extension '.{ext}' for {}; select a native .exe or supported .cmd/.bat CLI shim",
                path.display()
            );
        }
    }
    #[cfg(not(windows))]
    {
        let _ = (path, adapter);
    }
    Ok(())
}

pub(crate) fn is_bare_executable_name(path: &Path) -> Result<bool> {
    ensure!(!path.as_os_str().is_empty(), "Select an AI CLI executable");
    if path.is_relative() {
        let mut components = path.components();
        if !matches!(
            (components.next(), components.next()),
            (Some(Component::Normal(_)), None)
        ) {
            bail!(
                "Select an absolute AI CLI executable path or bare executable name on PATH, never a relative path"
            );
        }
        Ok(true)
    } else {
        Ok(false)
    }
}

fn is_cancelled(cancel: Option<&AtomicBool>) -> bool {
    cancel.is_some_and(|flag| flag.load(Ordering::Acquire))
}

#[cfg_attr(not(test), allow(dead_code))]
pub(crate) fn validate_cli_executable_in(
    path: &Path,
    search_dirs: &[PathBuf],
    probe_version: bool,
) -> Result<DetectedCli> {
    validate_cli_executable_in_cancellable(path, search_dirs, probe_version, None)
}

pub(crate) fn validate_cli_executable_in_cancellable(
    path: &Path,
    search_dirs: &[PathBuf],
    probe_version: bool,
    cancel: Option<&AtomicBool>,
) -> Result<DetectedCli> {
    ensure!(!is_cancelled(cancel), "AI CLI request cancelled");
    let adapter = CliAdapterKind::infer_from_executable(path);
    validate_executable_extension(path, adapter)?;
    let is_bare = is_bare_executable_name(path)?;

    let resolved = if is_bare {
        search_dirs
            .iter()
            .find_map(|dir| find_executable_in_dir(dir, path, adapter))
            .with_context(|| {
                format!(
                    "Could not find AI CLI executable '{}' on PATH or standard install directories",
                    path.display()
                )
            })?
    } else {
        path.to_path_buf()
    };

    let metadata = fs::metadata(&resolved)
        .with_context(|| format!("AI CLI executable does not exist: {}", resolved.display()))?;
    ensure!(
        metadata.is_file(),
        "AI CLI executable path is not a regular file: {}",
        resolved.display()
    );
    ensure!(
        is_executable_file(&resolved, &metadata),
        "AI CLI path is not executable: {}",
        resolved.display()
    );
    validate_executable_extension(&resolved, adapter)?;

    let stem = normalized_stem(&resolved).unwrap_or_else(|| "custom".to_owned());
    let (id, display_name, matched_adapter) =
        if let Some(spec) = KNOWN_CLIS.iter().find(|spec| spec.binary_stem == stem) {
            (
                spec.id.to_owned(),
                spec.display_name.to_owned(),
                spec.adapter,
            )
        } else {
            let file_label = resolved
                .file_name()
                .map(|n| n.to_string_lossy().into_owned())
                .unwrap_or_else(|| "custom".to_owned());
            (
                "custom".to_owned(),
                format!("Custom CLI ({file_label})"),
                adapter,
            )
        };

    ensure!(!is_cancelled(cancel), "AI CLI request cancelled");
    let version = if probe_version {
        probe_cli_version(&resolved, cancel)
    } else {
        None
    };
    ensure!(!is_cancelled(cancel), "AI CLI request cancelled");

    Ok(DetectedCli {
        id,
        display_name,
        executable: resolved,
        version,
        adapter: matched_adapter,
    })
}

#[cfg_attr(not(test), allow(dead_code))]
pub(crate) fn discover_clis_in(search_dirs: &[PathBuf], probe_versions: bool) -> Vec<DetectedCli> {
    discover_clis_in_cancellable(search_dirs, probe_versions, None)
}

pub(crate) fn discover_clis_in_cancellable(
    search_dirs: &[PathBuf],
    probe_versions: bool,
    cancel: Option<&AtomicBool>,
) -> Vec<DetectedCli> {
    let mut found = Vec::new();
    let mut seen_ids = HashSet::new();
    let mut seen_paths = HashSet::new();

    for spec in KNOWN_CLIS {
        if is_cancelled(cancel) {
            break;
        }
        if seen_ids.contains(spec.id) {
            continue;
        }
        for dir in search_dirs {
            if is_cancelled(cancel) {
                break;
            }
            let Some(candidate) =
                find_executable_in_dir(dir, Path::new(spec.binary_stem), spec.adapter)
            else {
                continue;
            };
            let key = canonical_key(&candidate);
            if !seen_paths.insert(key) {
                continue;
            }
            let version = if probe_versions {
                probe_cli_version(&candidate, cancel)
            } else {
                None
            };
            if is_cancelled(cancel) {
                break;
            }
            seen_ids.insert(spec.id);
            found.push(DetectedCli {
                id: spec.id.to_owned(),
                display_name: spec.display_name.to_owned(),
                executable: candidate,
                version,
                adapter: spec.adapter,
            });
            break;
        }
    }

    found
}

fn probe_cli_version(executable: &Path, cancel: Option<&AtomicBool>) -> Option<String> {
    if is_cancelled(cancel) {
        return None;
    }
    let mut command = Command::new(executable);
    command
        .env("NO_COLOR", "1")
        .env("NoDefaultCurrentDirectoryInExePath", "1")
        .arg("--version");
    let raw = process::capture_cancellable(command, VERSION_PROBE_TIMEOUT, cancel).ok()?;
    let line = raw.lines().map(str::trim).find(|line| !line.is_empty())?;
    let mut end = line.len().min(MAX_VERSION_LEN);
    while !line.is_char_boundary(end) {
        end -= 1;
    }
    Some(line[..end].to_owned())
}

pub(crate) fn collect_search_dirs(
    data_dir: Option<&Path>,
    path_var: Option<&OsStr>,
    cwd: Option<&Path>,
) -> Vec<PathBuf> {
    let mut dirs = Vec::new();
    let mut seen = HashSet::new();
    let cwd_canon = cwd.and_then(|c| fs::canonicalize(c).ok());

    let mut push_if_safe = |dir: PathBuf| {
        if !is_safe_search_dir(&dir, cwd, cwd_canon.as_ref()) {
            return;
        }
        let key = canonical_key(&dir);
        if seen.insert(key) {
            dirs.push(dir);
        }
    };

    if let Some(data_dir) = data_dir {
        push_if_safe(data_dir.join("tools").join("qoder"));
    }

    if let Some(path_var) = path_var {
        for entry in std::env::split_paths(path_var) {
            push_if_safe(entry);
        }
    }

    for extra in standard_cli_install_dirs() {
        push_if_safe(extra);
    }

    dirs
}

fn is_safe_search_dir(dir: &Path, cwd: Option<&Path>, cwd_canon: Option<&PathBuf>) -> bool {
    if dir.as_os_str().is_empty() || !dir.is_absolute() {
        return false;
    }
    if dir
        .components()
        .any(|component| matches!(component, Component::CurDir | Component::ParentDir))
    {
        return false;
    }
    let Ok(dir_canon) = fs::canonicalize(dir) else {
        return false;
    };
    if let Some(cwd) = cwd
        && (cwd_canon == Some(&dir_canon) || paths_equal(dir, cwd))
    {
        return false;
    }
    true
}

fn standard_cli_install_dirs() -> Vec<PathBuf> {
    let mut dirs = Vec::new();
    if let Some(home) = std::env::var_os("USERPROFILE")
        .or_else(|| std::env::var_os("HOME"))
        .map(PathBuf::from)
    {
        dirs.push(home.join(".local").join("bin"));
        dirs.push(home.join(".cargo").join("bin"));
        #[cfg(windows)]
        dirs.push(home.join("scoop").join("shims"));
        #[cfg(not(windows))]
        {
            dirs.push(home.join(".npm-global").join("bin"));
            dirs.push(home.join(".pnpm-global").join("bin"));
        }
    }
    #[cfg(windows)]
    {
        if let Some(appdata) = std::env::var_os("APPDATA").map(PathBuf::from) {
            dirs.push(appdata.join("npm"));
        }
        if let Some(local_appdata) = std::env::var_os("LOCALAPPDATA").map(PathBuf::from) {
            dirs.push(local_appdata.join("pnpm"));
            dirs.push(local_appdata.join("Volta").join("bin"));
            dirs.push(local_appdata.join("Microsoft").join("WinGet").join("Links"));
            dirs.push(local_appdata.join("Programs").join("claude"));
            dirs.push(local_appdata.join("Programs").join("Qoder"));
            dirs.push(local_appdata.join("qoder"));
        }
        if let Some(program_files) = std::env::var_os("ProgramFiles").map(PathBuf::from) {
            dirs.push(program_files.join("GitHub CLI"));
        }
    }
    #[cfg(not(windows))]
    {
        dirs.push(PathBuf::from("/opt/homebrew/bin"));
        dirs.push(PathBuf::from("/usr/local/bin"));
        dirs.push(PathBuf::from("/usr/bin"));
    }
    dirs
}

fn default_data_dir() -> Option<PathBuf> {
    if let Some(dir) = std::env::var_os("NEBULATERM_DATA_DIR").filter(|v| !v.is_empty()) {
        return Some(PathBuf::from(dir));
    }
    if let Some(dir) = std::env::var_os("AI_SSH_DATA_DIR").filter(|v| !v.is_empty()) {
        return Some(PathBuf::from(dir));
    }
    let root = std::env::var_os("LOCALAPPDATA").or_else(|| std::env::var_os("HOME"))?;
    let root_path = PathBuf::from(root);
    let primary = root_path.join("NebulaTerm");
    if primary.exists() {
        return Some(primary);
    }
    let legacy = root_path.join("AI-SSH");
    if legacy.exists() {
        return Some(legacy);
    }
    Some(primary)
}

fn local_qoder_binary_path(data_dir: &Path) -> PathBuf {
    let qoder_dir = data_dir.join("tools").join("qoder");
    #[cfg(windows)]
    {
        qoder_dir.join("qodercli.exe")
    }
    #[cfg(not(windows))]
    {
        qoder_dir.join("qodercli")
    }
}

fn find_executable_in_dir(dir: &Path, name: &Path, adapter: CliAdapterKind) -> Option<PathBuf> {
    #[cfg(windows)]
    {
        if name.extension().is_some() {
            let candidate = dir.join(name);
            if validate_executable_extension(&candidate, adapter).is_ok()
                && fs::metadata(&candidate).is_ok_and(|meta| meta.is_file())
            {
                return Some(candidate);
            }
            return None;
        }
        let exts: &[&str] = match adapter {
            CliAdapterKind::QoderStreamJson => &[".exe", ".com"],
            _ => &[".exe", ".com", ".cmd", ".bat"],
        };
        for ext in exts {
            let mut os = name.as_os_str().to_os_string();
            os.push(ext);
            let candidate = dir.join(os);
            if fs::metadata(&candidate).is_ok_and(|meta| meta.is_file()) {
                return Some(candidate);
            }
        }
        None
    }
    #[cfg(not(windows))]
    {
        let _ = adapter;
        let candidate = dir.join(name);
        if fs::metadata(&candidate).is_ok_and(|meta| is_executable_file(&candidate, &meta)) {
            Some(candidate)
        } else {
            None
        }
    }
}

fn is_executable_file(path: &Path, metadata: &fs::Metadata) -> bool {
    if !metadata.is_file() {
        return false;
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = path;
        metadata.permissions().mode() & 0o111 != 0
    }
    #[cfg(not(unix))]
    {
        let _ = path;
        true
    }
}

fn normalized_stem(path: &Path) -> Option<String> {
    let raw_name = path.file_name()?.to_string_lossy();
    let file_name = raw_name
        .rsplit(['/', '\\'])
        .next()
        .filter(|segment| !segment.is_empty())?
        .to_ascii_lowercase();
    for ext in [".exe", ".cmd", ".bat", ".com"] {
        if let Some(stripped) = file_name.strip_suffix(ext) {
            return Some(stripped.to_owned());
        }
    }
    Some(file_name)
}

fn canonical_key(path: &Path) -> String {
    let target = fs::canonicalize(path).unwrap_or_else(|_| path.to_path_buf());
    #[cfg(windows)]
    {
        target.to_string_lossy().to_ascii_lowercase()
    }
    #[cfg(not(windows))]
    {
        target.to_string_lossy().into_owned()
    }
}

pub(crate) fn paths_equal(a: &Path, b: &Path) -> bool {
    #[cfg(windows)]
    {
        let mut ac = a.components();
        let mut bc = b.components();
        loop {
            match (ac.next(), bc.next()) {
                (None, None) => return true,
                (Some(x), Some(y)) => {
                    if !x
                        .as_os_str()
                        .to_string_lossy()
                        .eq_ignore_ascii_case(&y.as_os_str().to_string_lossy())
                    {
                        return false;
                    }
                }
                _ => return false,
            }
        }
    }
    #[cfg(not(windows))]
    {
        a.components().eq(b.components())
    }
}

/// Computes the lowercase hex FIPS 180-4 SHA-256 digest of a file using std-only code.
pub fn sha256_file(path: &Path) -> Result<String> {
    let mut file = fs::File::open(path)
        .with_context(|| format!("Could not open {} for SHA-256 hashing", path.display()))?;
    let mut hasher = Sha256::new();
    let mut buffer = [0u8; 64 * 1024];
    loop {
        match file.read(&mut buffer) {
            Ok(0) => break,
            Ok(count) => hasher.update(&buffer[..count]),
            Err(error) if error.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(error) => {
                return Err(error).with_context(|| {
                    format!("Could not read {} for SHA-256 hashing", path.display())
                });
            }
        }
    }
    Ok(encode_hex(&hasher.finalize()))
}

fn encode_hex(bytes: &[u8; 32]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(64);
    for &byte in bytes {
        out.push(HEX[(byte >> 4) as usize] as char);
        out.push(HEX[(byte & 0x0f) as usize] as char);
    }
    out
}

struct Sha256 {
    state: [u32; 8],
    buf: [u8; 64],
    buf_len: usize,
    total_bytes: u64,
}

impl Sha256 {
    const H0: [u32; 8] = [
        0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab,
        0x5be0cd19,
    ];

    const K: [u32; 64] = [
        0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4,
        0xab1c5ed5, 0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe,
        0x9bdc06a7, 0xc19bf174, 0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f,
        0x4a7484aa, 0x5cb0a9dc, 0x76f988da, 0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7,
        0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967, 0x27b70a85, 0x2e1b2138, 0x4d2c6dfc,
        0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85, 0xa2bfe8a1, 0xa81a664b,
        0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070, 0x19a4c116,
        0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
        0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7,
        0xc67178f2,
    ];

    fn new() -> Self {
        Self {
            state: Self::H0,
            buf: [0; 64],
            buf_len: 0,
            total_bytes: 0,
        }
    }

    fn update(&mut self, mut data: &[u8]) {
        self.total_bytes = self.total_bytes.wrapping_add(data.len() as u64);
        if self.buf_len > 0 {
            let take = (64 - self.buf_len).min(data.len());
            self.buf[self.buf_len..self.buf_len + take].copy_from_slice(&data[..take]);
            self.buf_len += take;
            data = &data[take..];
            if self.buf_len == 64 {
                let block = self.buf;
                self.compress(&block);
                self.buf_len = 0;
            }
        }
        while data.len() >= 64 {
            let block: [u8; 64] = data[..64].try_into().expect("64-byte SHA-256 block");
            self.compress(&block);
            data = &data[64..];
        }
        if !data.is_empty() {
            self.buf[..data.len()].copy_from_slice(data);
            self.buf_len = data.len();
        }
    }

    fn finalize(mut self) -> [u8; 32] {
        let bit_len = ((self.total_bytes as u128) * 8) as u64;
        self.buf[self.buf_len] = 0x80;
        self.buf_len += 1;
        if self.buf_len > 56 {
            self.buf[self.buf_len..64].fill(0);
            let block = self.buf;
            self.compress(&block);
            self.buf_len = 0;
        }
        self.buf[self.buf_len..56].fill(0);
        self.buf[56..64].copy_from_slice(&bit_len.to_be_bytes());
        let block = self.buf;
        self.compress(&block);
        let mut out = [0u8; 32];
        for (chunk, word) in out.as_chunks_mut::<4>().0.iter_mut().zip(self.state) {
            *chunk = word.to_be_bytes();
        }
        out
    }

    fn compress(&mut self, block: &[u8; 64]) {
        let mut w = [0u32; 64];
        for (idx, chunk) in block.as_chunks::<4>().0.iter().enumerate() {
            w[idx] = u32::from_be_bytes(*chunk);
        }
        for i in 16..64 {
            let s0 = w[i - 15].rotate_right(7) ^ w[i - 15].rotate_right(18) ^ (w[i - 15] >> 3);
            let s1 = w[i - 2].rotate_right(17) ^ w[i - 2].rotate_right(19) ^ (w[i - 2] >> 10);
            w[i] = w[i - 16]
                .wrapping_add(s0)
                .wrapping_add(w[i - 7])
                .wrapping_add(s1);
        }
        let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut h] = self.state;
        for (&k, &word) in Self::K.iter().zip(w.iter()) {
            let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
            let ch = (e & f) ^ ((!e) & g);
            let temp1 = h
                .wrapping_add(s1)
                .wrapping_add(ch)
                .wrapping_add(k)
                .wrapping_add(word);
            let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
            let maj = (a & b) ^ (a & c) ^ (b & c);
            let temp2 = s0.wrapping_add(maj);
            h = g;
            g = f;
            f = e;
            e = d.wrapping_add(temp1);
            d = c;
            c = b;
            b = a;
            a = temp1.wrapping_add(temp2);
        }
        for (slot, delta) in self.state.iter_mut().zip([a, b, c, d, e, f, g, h]) {
            *slot = slot.wrapping_add(delta);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicU64, Ordering};

    struct TempDir(PathBuf);

    impl TempDir {
        fn new(prefix: &str) -> Self {
            static SEQ: AtomicU64 = AtomicU64::new(0);
            let id = SEQ.fetch_add(1, Ordering::Relaxed);
            let path = std::env::temp_dir().join(format!(
                "qoder-ai-disc-{prefix}-{}-{id}",
                std::process::id()
            ));
            let _ = fs::remove_dir_all(&path);
            fs::create_dir_all(&path).unwrap();
            Self(path)
        }

        fn path(&self) -> &Path {
            &self.0
        }
    }

    impl Drop for TempDir {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    fn write_mock_exe(dir: &Path, name: &str) -> PathBuf {
        let path = dir.join(name);
        fs::write(&path, b"mock").unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mut perms = fs::metadata(&path).unwrap().permissions();
            perms.set_mode(0o755);
            fs::set_permissions(&path, perms).unwrap();
        }
        path
    }

    #[test]
    fn infers_adapter_kinds_from_executable_names() {
        assert_eq!(
            CliAdapterKind::infer_from_executable(Path::new("qodercli.exe")),
            CliAdapterKind::QoderStreamJson
        );
        assert_eq!(
            CliAdapterKind::infer_from_executable(Path::new("/usr/local/bin/claude")),
            CliAdapterKind::ClaudeStreamJson
        );
        assert_eq!(
            CliAdapterKind::infer_from_executable(Path::new("C:\\npm\\codex.cmd")),
            CliAdapterKind::CodexJson
        );
        assert_eq!(
            CliAdapterKind::infer_from_executable(Path::new("gemini.CMD")),
            CliAdapterKind::GeminiStreamJson
        );
        assert_eq!(
            CliAdapterKind::infer_from_executable(Path::new("opencode")),
            CliAdapterKind::PlainText
        );
        assert_eq!(
            CliAdapterKind::infer_from_executable(Path::new("aider.exe")),
            CliAdapterKind::PlainText
        );
        assert_eq!(
            CliAdapterKind::infer_from_executable(Path::new("my-custom-tool.exe")),
            CliAdapterKind::PlainText
        );
    }

    #[test]
    fn discovers_multiple_supported_clis_and_deduplicates_by_id() {
        let root = TempDir::new("multi-cli");
        let dir1 = root.path().join("bin1");
        let dir2 = root.path().join("bin2");
        fs::create_dir_all(&dir1).unwrap();
        fs::create_dir_all(&dir2).unwrap();

        #[cfg(windows)]
        let (qoder_name, claude_name, codex_name, gemini_name, opencode_name, aider_name) = (
            "qodercli.exe",
            "claude.exe",
            "codex.cmd",
            "gemini.cmd",
            "opencode.exe",
            "aider.exe",
        );
        #[cfg(not(windows))]
        let (qoder_name, claude_name, codex_name, gemini_name, opencode_name, aider_name) =
            ("qodercli", "claude", "codex", "gemini", "opencode", "aider");

        let qoder1 = write_mock_exe(&dir1, qoder_name);
        let _qoder2 = write_mock_exe(&dir2, qoder_name);
        let claude1 = write_mock_exe(&dir1, claude_name);
        let codex1 = write_mock_exe(&dir2, codex_name);
        let gemini1 = write_mock_exe(&dir2, gemini_name);
        let opencode1 = write_mock_exe(&dir1, opencode_name);
        let aider1 = write_mock_exe(&dir2, aider_name);

        let discovered = discover_clis_in(&[dir1, dir2], false);
        let ids: Vec<_> = discovered.iter().map(|c| c.id.as_str()).collect();
        assert_eq!(
            ids,
            vec!["qoder", "claude", "codex", "gemini", "opencode", "aider"]
        );
        assert_eq!(discovered[0].executable, qoder1);
        assert_eq!(discovered[0].adapter, CliAdapterKind::QoderStreamJson);
        assert_eq!(discovered[1].executable, claude1);
        assert_eq!(discovered[1].adapter, CliAdapterKind::ClaudeStreamJson);
        assert_eq!(discovered[2].executable, codex1);
        assert_eq!(discovered[2].adapter, CliAdapterKind::CodexJson);
        assert_eq!(discovered[3].executable, gemini1);
        assert_eq!(discovered[3].adapter, CliAdapterKind::GeminiStreamJson);
        assert_eq!(discovered[4].executable, opencode1);
        assert_eq!(discovered[4].adapter, CliAdapterKind::PlainText);
        assert_eq!(discovered[5].executable, aider1);
        assert_eq!(discovered[5].adapter, CliAdapterKind::PlainText);
    }

    #[test]
    fn validates_custom_executable_and_rejects_relative_and_script_wrappers() {
        let root = TempDir::new("validate-cli");
        let bin_dir = root.path().join("bin");
        fs::create_dir_all(&bin_dir).unwrap();

        #[cfg(windows)]
        let custom_name = "my-custom-ai.exe";
        #[cfg(not(windows))]
        let custom_name = "my-custom-ai";

        let custom_bin = write_mock_exe(&bin_dir, custom_name);
        let validated = validate_cli_executable_in(&custom_bin, &[], false).unwrap();
        assert_eq!(validated.id, "custom");
        assert_eq!(validated.adapter, CliAdapterKind::PlainText);
        assert_eq!(validated.executable, custom_bin);

        // Bare name found in search_dirs
        let bare = validate_cli_executable_in(
            Path::new(custom_name),
            std::slice::from_ref(&bin_dir),
            false,
        )
        .unwrap();
        assert_eq!(bare.executable, custom_bin);

        // Reject relative paths
        for relative in ["./claude", "bin/claude", ".", ".."] {
            assert!(
                validate_cli_executable_in(
                    Path::new(relative),
                    std::slice::from_ref(&bin_dir),
                    false
                )
                .is_err()
            );
        }

        // Reject missing file and directory
        assert!(validate_cli_executable_in(&root.path().join("missing"), &[], false).is_err());
        assert!(validate_cli_executable_in(&bin_dir, &[], false).is_err());

        #[cfg(windows)]
        {
            let ps1 = write_mock_exe(&bin_dir, "claude.ps1");
            assert!(validate_cli_executable_in(&ps1, &[], false).is_err());
            let qoder_cmd = write_mock_exe(&bin_dir, "qodercli.cmd");
            assert!(validate_cli_executable_in(&qoder_cmd, &[], false).is_err());
            let codex_cmd = write_mock_exe(&bin_dir, "codex.cmd");
            let detected_codex = validate_cli_executable_in(&codex_cmd, &[], false).unwrap();
            assert_eq!(detected_codex.adapter, CliAdapterKind::CodexJson);
        }
    }

    #[test]
    fn bare_path_resolution_excludes_cwd_empty_and_relative_entries() {
        let root = TempDir::new("path-resolve");
        let cwd = root.path().join("cwd");
        let rel = root.path().join("rel");
        let trusted = root.path().join("trusted");
        fs::create_dir_all(&cwd).unwrap();
        fs::create_dir_all(&rel).unwrap();
        fs::create_dir_all(&trusted).unwrap();

        #[cfg(windows)]
        let file_name = "qodercli.exe";
        #[cfg(not(windows))]
        let file_name = "qodercli";

        let _rogue = write_mock_exe(&cwd, file_name);
        let trusted_bin = write_mock_exe(&trusted, file_name);

        let path_only_unsafe = std::env::join_paths([
            PathBuf::from(""),
            PathBuf::from("."),
            PathBuf::from("rel"),
            cwd.clone(),
        ])
        .unwrap();
        let unsafe_dirs = collect_search_dirs(None, Some(&path_only_unsafe), Some(&cwd));
        assert!(
            !unsafe_dirs
                .iter()
                .any(|d| paths_equal(d, &cwd) || !d.is_absolute()),
            "unsafe dirs leaked into search list: {unsafe_dirs:?}"
        );

        let path_with_trusted = std::env::join_paths([
            PathBuf::from(""),
            PathBuf::from("."),
            PathBuf::from("rel"),
            cwd.clone(),
            trusted.clone(),
        ])
        .unwrap();
        let resolved = resolve_bare_executable_in(
            Path::new("qodercli"),
            Some(&path_with_trusted),
            &cwd,
            CliAdapterKind::QoderStreamJson,
        )
        .unwrap();
        assert_eq!(resolved, trusted_bin);
    }

    #[test]
    fn sha256_file_matches_nist_vectors_and_multiblock_data() {
        let dir = TempDir::new("sha256");
        let vectors: [(&str, &[u8], &str); 5] = [
            (
                "empty",
                b"",
                "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
            ),
            (
                "abc",
                b"abc",
                "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad",
            ),
            (
                "448bit",
                b"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq",
                "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1",
            ),
            (
                "896bit",
                b"abcdefghbcdefghicdefghijdefghijkefghijklfghijklmghijklmnhijklmnoijklmnopjklmnopqklmnopqrlmnopqrsmnopqrstnopqrstu",
                "cf5b16a778af8380036ce59e7b0492370b249b11e8f07a51afac45037afee9d1",
            ),
            (
                "million_a",
                &vec![b'a'; 1_000_000],
                "cdc76e5c9914fb9281a1c7e284d73e67f1809a48a497200e046d39ccc7112cd0",
            ),
        ];
        for (name, bytes, expected) in vectors {
            let file = dir.path().join(name);
            fs::write(&file, bytes).unwrap();
            assert_eq!(sha256_file(&file).unwrap(), expected, "vector {name}");
        }
    }
}
