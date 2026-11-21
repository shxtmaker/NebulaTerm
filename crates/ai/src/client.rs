use crate::process::{self, DRAIN_TIMEOUT, IoEvent, POLL, Process, Stream};
use crate::protocol::{MAX_OUTPUT_BYTES, Protocol};
use crate::{AiEvent, AiRequest, assemble_prompt, redact_context};
use anyhow::{Context, Result, bail, ensure};
use serde_json::Value;
use std::{
    ffi::OsStr,
    fs,
    io::Read,
    path::{Component, Path, PathBuf},
    process::Command,
    sync::{
        Arc,
        atomic::{AtomicBool, AtomicU8, Ordering},
        mpsc::{self, Receiver, Sender},
    },
    thread::{self, JoinHandle},
    time::{Duration, Instant},
};

pub const PINNED_QODER_ARCHIVE_SHA256: &str =
    "1c9f12cf0c57d44d87d8bc60a2a34dfc439fefb4b5884fe509c91f3e0ed0f121";

const MAX_MANIFEST_BYTES: u64 = 64 * 1024;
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
        self.probe_in(&directories, None)
    }

    /// Re-probes the CLI, then starts a diagnosis. Prompt data is sent through stdin
    /// and never becomes a command-line argument, shell fragment or tool invocation.
    /// Requests are limited to 256 KiB; jobs to 180 seconds, 8 MiB combined output,
    /// 1 MiB per JSON line, 512 KiB stderr and 8192 events, excluding terminal notices.
    /// Review redacted input first. Separate login is performed manually using
    /// `qodercli --config-dir <isolation_root/config> login`; credentials are not copied.
    pub fn start(&self, request: AiRequest) -> Result<AiJob> {
        self.start_cancellable(request, Arc::new(AtomicBool::new(false)))
    }

    /// Re-probes the CLI and starts a diagnosis while respecting a shared cancellation flag
    /// across probes, process launch, stdin prompt submission, and job supervision.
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
        ensure!(!cancel.load(Ordering::Acquire), "Qoder request cancelled");
        let directories = self.prepare()?;
        ensure!(!cancel.load(Ordering::Acquire), "Qoder request cancelled");
        self.probe_in(&directories, Some(cancel.as_ref()))?;
        ensure!(!cancel.load(Ordering::Acquire), "Qoder request cancelled");
        let mut command = self.spawn_command(&directories)?;
        command.args(["-p", "--output-format", "stream-json"]);
        let process =
            Process::spawn_cancellable(command, Some(prompt.into_bytes()), Some(cancel.clone()))?;
        AiJob::spawn_with_cancel(process, cancel)
    }

    #[cfg_attr(not(test), allow(dead_code))]
    fn inference_command(&self, directories: &Directories) -> Result<Command> {
        let mut command = self.command(directories)?;
        command.args(["-p", "--output-format", "stream-json"]);
        Ok(command)
    }

    fn probe_in(&self, directories: &Directories, cancel: Option<&AtomicBool>) -> Result<String> {
        if is_cancelled(cancel) {
            bail!("Qoder request cancelled");
        }
        let mut version = self.spawn_command(directories)?;
        version.arg("--version");
        let version = match process::capture_cancellable(version, PROBE_TIMEOUT, cancel) {
            Ok(output) => output,
            Err(error) if is_cancelled(cancel) => return Err(error),
            Err(error) => return Err(error).context("Qoder --version probe failed"),
        };
        ensure!(
            !version.trim().is_empty(),
            "Qoder --version returned no version"
        );
        if is_cancelled(cancel) {
            bail!("Qoder request cancelled");
        }
        let mut help = self.spawn_command(directories)?;
        help.arg("--help");
        let help = match process::capture_cancellable(help, PROBE_TIMEOUT, cancel) {
            Ok(output) => output,
            Err(error) if is_cancelled(cancel) => return Err(error),
            Err(error) => return Err(error).context("Qoder --help probe failed"),
        };
        validate_help(&help)?;
        Ok(version.trim().to_owned())
    }

    fn command(&self, directories: &Directories) -> Result<Command> {
        self.build_command(directories, false)
    }

    fn spawn_command(&self, directories: &Directories) -> Result<Command> {
        self.build_command(directories, true)
    }

    fn build_command(
        &self,
        directories: &Directories,
        resolve_bare_from_path: bool,
    ) -> Result<Command> {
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
        let is_bare = if self.executable.is_relative() {
            let mut components = self.executable.components();
            if !matches!(
                (components.next(), components.next()),
                (Some(Component::Normal(_)), None)
            ) {
                bail!(
                    "Select an absolute Qoder executable path or bare executable name on PATH, never a relative path"
                );
            }
            true
        } else {
            false
        };
        let executable = if is_bare && resolve_bare_from_path {
            resolve_bare_executable(&self.executable)?
        } else {
            self.executable.clone()
        };
        let mut command = Command::new(executable);
        command
            .current_dir(&directories.work)
            .env("NO_COLOR", "1")
            .env("NoDefaultCurrentDirectoryInExePath", "1")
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

fn require_regular_file(path: &Path) -> Result<fs::Metadata> {
    let metadata = fs::symlink_metadata(path)?;
    ensure!(
        metadata.is_file(),
        "Controlled paths must be regular files, not links: {}",
        path.display()
    );
    ensure_no_reparse_point(&metadata, path, "Controlled paths")?;
    Ok(metadata)
}

fn paths_equal(a: &Path, b: &Path) -> bool {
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

fn find_executable_in_dir(dir: &Path, name: &Path) -> Option<PathBuf> {
    #[cfg(windows)]
    let candidate = if name.extension().is_none() {
        let mut os = name.as_os_str().to_os_string();
        os.push(".exe");
        dir.join(os)
    } else {
        dir.join(name)
    };
    #[cfg(not(windows))]
    let candidate = dir.join(name);
    if fs::metadata(&candidate).is_ok_and(|meta| meta.is_file()) {
        Some(candidate)
    } else {
        None
    }
}

fn resolve_bare_executable(name: &Path) -> Result<PathBuf> {
    let cwd = std::env::current_dir().context("Could not determine current working directory")?;
    let path_var = std::env::var_os("PATH");
    resolve_bare_executable_in(name, path_var.as_deref(), &cwd)
}

fn resolve_bare_executable_in(
    name: &Path,
    path_var: Option<&OsStr>,
    cwd: &Path,
) -> Result<PathBuf> {
    let Some(path_var) = path_var else {
        bail!(
            "Could not find trusted Qoder executable '{}' on PATH (current working directory is excluded)",
            name.display()
        );
    };
    let cwd_canon = fs::canonicalize(cwd).ok();
    for entry in std::env::split_paths(path_var) {
        if entry.as_os_str().is_empty() || !entry.is_absolute() {
            continue;
        }
        if entry
            .components()
            .any(|component| matches!(component, Component::CurDir | Component::ParentDir))
        {
            continue;
        }
        let Ok(entry_canon) = fs::canonicalize(&entry) else {
            continue;
        };
        if cwd_canon.as_ref() == Some(&entry_canon) || paths_equal(&entry, cwd) {
            continue;
        }
        if let Some(candidate) = find_executable_in_dir(&entry, name) {
            return Ok(candidate);
        }
    }
    bail!(
        "Could not find trusted Qoder executable '{}' on PATH (current working directory is excluded)",
        name.display()
    )
}

/// Resolves the default `"qodercli"` preference to the controlled installation inside
/// `data_dir/tools/qoder` when its directory hierarchy, manifest, pinned archive digest,
/// and executable SHA-256 digest all validate cleanly. Never inspects `current_dir()`.
pub fn resolve_controlled_qoder_cli(configured: &Path, data_dir: &Path) -> PathBuf {
    if configured != Path::new("qodercli") {
        return configured.to_path_buf();
    }
    let tools_dir = data_dir.join("tools");
    let qoder_dir = tools_dir.join("qoder");
    #[cfg(windows)]
    let binary = qoder_dir.join("qodercli.exe");
    #[cfg(not(windows))]
    let binary = qoder_dir.join("qodercli");
    let manifest_path = qoder_dir.join("qodercli-manifest.json");
    if verify_controlled_qoder_cli(data_dir, &tools_dir, &qoder_dir, &binary, &manifest_path)
        .is_ok()
    {
        binary
    } else {
        configured.to_path_buf()
    }
}

fn verify_controlled_qoder_cli(
    data_dir: &Path,
    tools_dir: &Path,
    qoder_dir: &Path,
    binary: &Path,
    manifest_path: &Path,
) -> Result<()> {
    require_directory(data_dir)?;
    require_directory(tools_dir)?;
    require_directory(qoder_dir)?;
    let _ = require_regular_file(binary)?;
    let manifest_meta = require_regular_file(manifest_path)?;
    ensure!(
        manifest_meta.len() <= MAX_MANIFEST_BYTES,
        "Qoder manifest exceeds maximum allowed size"
    );
    let raw = fs::read(manifest_path)?;
    let json_bytes = raw.strip_prefix(b"\xEF\xBB\xBF").unwrap_or(&raw);
    let manifest: Value = serde_json::from_slice(json_bytes)?;
    let archive_sha256 = manifest
        .get("archive_sha256")
        .and_then(Value::as_str)
        .context("Missing archive_sha256 in Qoder manifest")?;
    ensure!(
        archive_sha256.eq_ignore_ascii_case(PINNED_QODER_ARCHIVE_SHA256),
        "Qoder archive SHA-256 mismatch"
    );
    let executable_sha256 = manifest
        .get("executable_sha256")
        .and_then(Value::as_str)
        .context("Missing executable_sha256 in Qoder manifest")?;
    ensure!(
        executable_sha256.len() == 64 && executable_sha256.bytes().all(|b| b.is_ascii_hexdigit()),
        "Invalid executable_sha256 in Qoder manifest"
    );
    let actual_sha256 = sha256_file(binary)?;
    ensure!(
        actual_sha256.eq_ignore_ascii_case(executable_sha256),
        "Qoder executable SHA-256 mismatch"
    );
    let _ = require_regular_file(binary)?;
    Ok(())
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
                return Err(error)
                    .with_context(|| format!("Could not read {} for SHA-256 hashing", path.display()));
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
        for (chunk, word) in out.chunks_exact_mut(4).zip(self.state) {
            chunk.copy_from_slice(&word.to_be_bytes());
        }
        out
    }

    fn compress(&mut self, block: &[u8; 64]) {
        let mut w = [0u32; 64];
        for (idx, chunk) in block.chunks_exact(4).enumerate() {
            w[idx] = u32::from_be_bytes([chunk[0], chunk[1], chunk[2], chunk[3]]);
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
        for i in 0..64 {
            let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
            let ch = (e & f) ^ ((!e) & g);
            let temp1 = h
                .wrapping_add(s1)
                .wrapping_add(ch)
                .wrapping_add(Self::K[i])
                .wrapping_add(w[i]);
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
    cancel: Arc<AtomicBool>,
    worker: Option<JoinHandle<Result<()>>>,
}

impl AiJob {
    #[cfg_attr(not(test), allow(dead_code))]
    fn spawn(process: Process) -> Result<Self> {
        Self::spawn_with_cancel(process, Arc::new(AtomicBool::new(false)))
    }

    fn spawn_with_cancel(process: Process, cancel: Arc<AtomicBool>) -> Result<Self> {
        let (sender, events) = mpsc::channel();
        let state = Arc::new(AtomicU8::new(RUNNING));
        let worker_state = state.clone();
        let worker_cancel = cancel.clone();
        let worker = thread::Builder::new()
            .name("qoder-supervisor".into())
            .spawn(move || run_job(process, sender, worker_state, worker_cancel))
            .context("Could not start Qoder supervisor")?;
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
) -> Result<()> {
    let mut sink = EventSink { sender, count: 0 };
    // Ensure ordinary panics still produce a terminal failure; Process's RAII guard
    // owns cleanup during unwinding as well as every early-return/error path.
    let outcome = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        let result = supervise(&mut process, &mut sink, &state, &cancel, JOB_TIMEOUT);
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
        let _ = sender.send(AiEvent::Status("Qoder request cancelled".into()));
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
            if is_job_cancelled(state, cancel) {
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
        if is_job_cancelled(state, cancel) {
            return Ok(false);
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
        let mut job = AiJob::spawn_with_cancel(process, cancel.clone()).unwrap();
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

    struct TempDir(PathBuf);

    impl TempDir {
        fn new(prefix: &str) -> Self {
            static SEQ: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
            let id = SEQ.fetch_add(1, Ordering::Relaxed);
            let path = std::env::temp_dir().join(format!(
                "qoder-ai-unit-{prefix}-{}-{id}",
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
            let err = QoderClient::new(relative.into(), "isolated".into())
                .command(&directories)
                .unwrap_err()
                .to_string();
            assert!(err.contains("never a relative path"), "{relative}: {err}");
        }
        let cmd = QoderClient::new("qodercli.exe".into(), "isolated".into())
            .command(&directories)
            .unwrap();
        let has_guard = cmd.get_envs().any(|(k, v)| {
            k == OsStr::new("NoDefaultCurrentDirectoryInExePath") && v == Some(OsStr::new("1"))
        });
        assert!(has_guard);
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

        let rogue = cwd.join(file_name);
        let trusted_bin = trusted.join(file_name);
        fs::write(&rogue, b"rogue").unwrap();
        fs::write(&trusted_bin, b"trusted").unwrap();

        // Only CWD, empty, ".", and relative entries -> must fail closed.
        let path_only_unsafe = std::env::join_paths([
            PathBuf::from(""),
            PathBuf::from("."),
            PathBuf::from("rel"),
            cwd.clone(),
        ])
        .unwrap();
        assert!(
            resolve_bare_executable_in(Path::new("qodercli"), Some(&path_only_unsafe), &cwd)
                .is_err()
        );

        // Even when CWD precedes trusted directory in PATH, CWD is skipped.
        let path_with_trusted = std::env::join_paths([
            PathBuf::from(""),
            PathBuf::from("."),
            PathBuf::from("rel"),
            cwd.clone(),
            trusted.clone(),
        ])
        .unwrap();
        assert_eq!(
            resolve_bare_executable_in(Path::new("qodercli"), Some(&path_with_trusted), &cwd)
                .unwrap(),
            trusted_bin
        );
        assert_eq!(
            resolve_bare_executable_in(Path::new(file_name), Some(&path_with_trusted), &cwd)
                .unwrap(),
            trusted_bin
        );
    }
}
