//! Ephemeral `SSH_ASKPASS` support for non-interactive OpenSSH password authentication.
//! Passwords are never placed on command lines, in environment variables, or on disk.

use anyhow::{Context, Result, bail, ensure};
use portable_pty::CommandBuilder;
use std::collections::hash_map::RandomState;
use std::ffi::OsString;
use std::fmt;
use std::hash::{BuildHasher, Hasher};
use std::io::{BufRead, BufReader, ErrorKind, Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::path::PathBuf;
use std::process::Command;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, mpsc};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

pub const ENV_HELPER_FLAG: &str = "NEBULATERM_ASKPASS_HELPER";
pub const ENV_ADDR: &str = "NEBULATERM_ASKPASS_ADDR";
pub const ENV_TOKEN: &str = "NEBULATERM_ASKPASS_TOKEN";
pub const ENV_EXPECTED_HOST: &str = "NEBULATERM_ASKPASS_EXPECTED_HOST";
pub const ENV_BIN_OVERRIDE: &str = "NEBULATERM_ASKPASS_BIN";
const LEGACY_ENV_BIN_OVERRIDE: &str = "QSHELL_ASKPASS_BIN";
const HOST_KEY_REQUEST_TAG: &str = "HOSTKEY";
const HOST_KEY_CONFIRM_TIMEOUT: Duration = Duration::from_secs(300);
const MAX_HOST_KEY_PROMPT_BYTES: usize = 4096;

static SELF_HELPER_ENABLED: AtomicBool = AtomicBool::new(false);
static HELPER_OVERRIDE: Mutex<Option<PathBuf>> = Mutex::new(None);

/// 终端首次连接未知 SSH 主机时，由 `SSH_ASKPASS` 桥接上报的交互式主机指纹确认请求。
///
/// 采用 fail-closed 策略：若调用方未显式调用 [`Self::approve`] 即丢弃该对象，
/// 会自动向 OpenSSH 回复 `no`，避免静默信任未知公钥或阻塞子进程。
#[derive(Debug)]
pub struct PendingHostKeyPrompt {
    prompt: String,
    responder: Option<mpsc::SyncSender<bool>>,
}

impl PendingHostKeyPrompt {
    pub fn prompt(&self) -> &str {
        &self.prompt
    }

    pub fn approve(mut self) {
        if let Some(tx) = self.responder.take() {
            let _ = tx.send(true);
        }
    }

    pub fn reject(mut self) {
        if let Some(tx) = self.responder.take() {
            let _ = tx.send(false);
        }
    }
}

impl Drop for PendingHostKeyPrompt {
    fn drop(&mut self) {
        if let Some(tx) = self.responder.take() {
            let _ = tx.send(false);
        }
    }
}

/// Enables using `std::env::current_exe()` as the `SSH_ASKPASS` executable.
/// The host application must call [`maybe_run_from_env`] at the very top of `main()`.
pub fn enable_self_helper() {
    SELF_HELPER_ENABLED.store(true, Ordering::Release);
}

/// Overrides the helper executable path in-process (primarily for integration tests).
pub fn set_helper_override(path: PathBuf) {
    *HELPER_OVERRIDE.lock().unwrap_or_else(|e| e.into_inner()) = Some(path);
}

/// Checks if the current process was spawned as an `SSH_ASKPASS` helper.
/// When this returns `Some(exit_code)`, the caller should immediately exit with that status.
pub fn maybe_run_from_env() -> Option<i32> {
    if std::env::var_os(ENV_HELPER_FLAG).as_deref() != Some("1".as_ref()) {
        return None;
    }
    match run_helper_from_env() {
        Ok(()) => Some(0),
        Err(error) => {
            eprintln!("nebulaterm-askpass failed: {error:#}");
            Some(1)
        }
    }
}

/// Runs the `SSH_ASKPASS` client helper using environment variables and writes
/// the response to standard output.
pub fn run_helper_from_env() -> Result<()> {
    let addr = std::env::var(ENV_ADDR).context("Missing askpass server address")?;
    let token = std::env::var(ENV_TOKEN).context("Missing askpass session token")?;
    let expected_host = std::env::var(ENV_EXPECTED_HOST)
        .ok()
        .filter(|h| !h.trim().is_empty());
    let prompt = std::env::args().nth(1);
    let mut stdout = std::io::stdout().lock();
    if let Some(prompt_text) = prompt.as_deref() {
        if is_host_key_confirmation_prompt(prompt_text) {
            return request_host_key_confirmation_into(&addr, &token, prompt_text, &mut stdout);
        }
        validate_askpass_prompt(prompt_text, expected_host.as_deref())?;
    }
    fetch_secret_into(&addr, &token, &mut stdout)
}

fn is_host_key_confirmation_prompt(prompt: &str) -> bool {
    let lower = prompt.to_ascii_lowercase();
    !lower.contains("passphrase")
        && lower.contains("continue connecting")
        && (lower.contains("(yes/no") || lower.contains("fingerprint"))
}

fn validate_askpass_prompt(prompt: &str, expected_host: Option<&str>) -> Result<()> {
    let lower = prompt.to_ascii_lowercase();
    ensure!(
        !lower.contains("passphrase"),
        "Refusing to send host password to SSH key passphrase prompt"
    );
    ensure!(
        !lower.contains("continue connecting"),
        "Refusing to send host password to SSH host-key confirmation prompt"
    );
    let Some(expected) = expected_host else {
        return Ok(());
    };
    if let Some(prompt_host) = extract_prompt_host(prompt) {
        let norm_expected = normalize_host_for_compare(expected);
        let norm_prompt = normalize_host_for_compare(prompt_host);
        ensure!(
            norm_prompt.eq_ignore_ascii_case(norm_expected),
            "Refusing to send askpass secret: prompt target {prompt_host:?} does not match expected host {expected:?}"
        );
    }
    Ok(())
}

fn normalize_host_for_compare(host: &str) -> &str {
    host.trim()
        .strip_prefix('[')
        .and_then(|s| s.strip_suffix(']'))
        .unwrap_or_else(|| host.trim())
}

fn extract_prompt_host(prompt: &str) -> Option<&str> {
    let (_, after_at) = prompt.split_once('@')?;
    let end = after_at
        .find(['\'', ')', ' ', '\t', '\r', '\n'])
        .unwrap_or(after_at.len());
    let candidate = after_at[..end].trim_end_matches(':');
    if candidate.is_empty() {
        None
    } else {
        Some(candidate)
    }
}

fn fetch_secret_into(addr: &str, token: &str, out: &mut impl Write) -> Result<()> {
    let parsed: SocketAddr = addr.parse().context("Invalid askpass server address")?;
    let mut stream =
        TcpStream::connect_timeout(&parsed, Duration::from_secs(5)).context("Connect askpass")?;
    stream.set_read_timeout(Some(Duration::from_secs(5)))?;
    stream.set_write_timeout(Some(Duration::from_secs(5)))?;
    writeln!(stream, "{token}")?;
    stream.flush()?;

    let mut secret = Vec::new();
    stream.read_to_end(&mut secret)?;
    ensure!(!secret.is_empty(), "Askpass server returned empty response");
    out.write_all(&secret)?;
    if !secret.ends_with(b"\n") {
        out.write_all(b"\n")?;
    }
    out.flush()?;
    zeroize_vec(&mut secret);
    Ok(())
}

fn request_host_key_confirmation_into(
    addr: &str,
    token: &str,
    prompt: &str,
    out: &mut impl Write,
) -> Result<()> {
    let parsed: SocketAddr = addr.parse().context("Invalid askpass server address")?;
    let mut stream =
        TcpStream::connect_timeout(&parsed, Duration::from_secs(5)).context("Connect askpass")?;
    stream.set_read_timeout(Some(HOST_KEY_CONFIRM_TIMEOUT))?;
    stream.set_write_timeout(Some(Duration::from_secs(5)))?;

    let bounded = truncate_utf8(prompt, MAX_HOST_KEY_PROMPT_BYTES);
    let encoded = encode_hex(bounded.as_bytes());
    writeln!(stream, "{token} {HOST_KEY_REQUEST_TAG} {encoded}")?;
    stream.flush()?;

    let mut response = String::new();
    BufReader::new(stream)
        .take(32)
        .read_line(&mut response)
        .context("Read host-key confirmation decision")?;
    let decision = response.trim_end_matches(['\r', '\n']);
    ensure!(
        matches!(decision, "yes" | "no"),
        "Unexpected host-key confirmation decision from askpass server"
    );
    out.write_all(decision.as_bytes())?;
    out.write_all(b"\n")?;
    out.flush()?;
    Ok(())
}

fn truncate_utf8(text: &str, max_bytes: usize) -> &str {
    if text.len() <= max_bytes {
        return text;
    }
    let mut end = max_bytes;
    while end > 0 && !text.is_char_boundary(end) {
        end -= 1;
    }
    &text[..end]
}

fn encode_hex(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}

fn decode_hex(hex: &str) -> Result<Vec<u8>> {
    let bytes = hex.as_bytes();
    let (pairs, remainder) = bytes.as_chunks::<2>();
    ensure!(remainder.is_empty(), "Invalid hex length");
    ensure!(
        bytes.len() <= MAX_HOST_KEY_PROMPT_BYTES * 2,
        "Host-key prompt payload exceeds maximum length"
    );
    let mut out = Vec::with_capacity(pairs.len());
    for pair in pairs {
        let hi = hex_nibble(pair[0])?;
        let lo = hex_nibble(pair[1])?;
        out.push((hi << 4) | lo);
    }
    Ok(out)
}

fn hex_nibble(b: u8) -> Result<u8> {
    match b {
        b'0'..=b'9' => Ok(b - b'0'),
        b'a'..=b'f' => Ok(b - b'a' + 10),
        b'A'..=b'F' => Ok(b - b'A' + 10),
        _ => bail!("Invalid hex character"),
    }
}

fn sanitize_host_key_prompt(raw: &str) -> String {
    raw.chars()
        .filter(|&c| c == '\n' || c == '\t' || !c.is_control())
        .collect::<String>()
        .trim()
        .to_owned()
}

/// In-memory password wrapper that redacts debug output and zeroes memory on drop.
#[derive(Clone, PartialEq, Eq)]
pub struct AskpassSecret {
    bytes: Vec<u8>,
}

impl AskpassSecret {
    pub fn new(password: impl Into<String>) -> Result<Self> {
        let password = password.into();
        ensure!(
            !password.contains(['\0', '\r', '\n']),
            "Askpass password cannot contain NUL or newline characters"
        );
        Ok(Self {
            bytes: password.into_bytes(),
        })
    }

    pub fn as_bytes(&self) -> &[u8] {
        &self.bytes
    }

    pub fn is_empty(&self) -> bool {
        self.bytes.is_empty()
    }
}

impl fmt::Debug for AskpassSecret {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("AskpassSecret([REDACTED])")
    }
}

impl Drop for AskpassSecret {
    fn drop(&mut self) {
        zeroize_vec(&mut self.bytes);
    }
}

/// Ephemeral loopback TCP responder serving an `AskpassSecret` to OpenSSH.
pub struct AskpassSession {
    addr: SocketAddr,
    token: String,
    helper_path: PathBuf,
    expected_host: Option<String>,
    host_key_rx: Option<Mutex<mpsc::Receiver<PendingHostKeyPrompt>>>,
    stop: Arc<AtomicBool>,
    thread: Option<JoinHandle<()>>,
}

impl AskpassSession {
    pub fn start(secret: &AskpassSecret) -> Result<Self> {
        let helper_path = resolve_helper_executable()?;
        Self::start_internal(secret, helper_path, None, false)
    }

    pub fn start_for_host(secret: &AskpassSecret, expected_host: &str) -> Result<Self> {
        let helper_path = resolve_helper_executable()?;
        let host = (!expected_host.trim().is_empty()).then(|| expected_host.trim().to_owned());
        Self::start_internal(secret, helper_path, host, false)
    }

    /// 启动面向交互式终端会话的 `AskpassSession`，允许通过 [`Self::take_host_key_prompt`]
    /// 接管 OpenSSH 首次连接时的主机指纹确认请求；非交互通道（SFTP / 隧道 / 资源监控）不得调用此方法。
    pub fn start_for_host_with_host_key_confirm(
        secret: &AskpassSecret,
        expected_host: &str,
    ) -> Result<Self> {
        let helper_path = resolve_helper_executable()?;
        let host = (!expected_host.trim().is_empty()).then(|| expected_host.trim().to_owned());
        Self::start_internal(secret, helper_path, host, true)
    }

    pub fn start_with_helper(secret: &AskpassSecret, helper_path: PathBuf) -> Result<Self> {
        Self::start_internal(secret, helper_path, None, false)
    }

    fn start_internal(
        secret: &AskpassSecret,
        helper_path: PathBuf,
        expected_host: Option<String>,
        allow_host_key_confirm: bool,
    ) -> Result<Self> {
        let listener = TcpListener::bind("127.0.0.1:0").context("Bind askpass loopback")?;
        listener
            .set_nonblocking(true)
            .context("Configure askpass listener")?;
        let addr = listener.local_addr().context("Read askpass address")?;
        let token = generate_token();
        let stop = Arc::new(AtomicBool::new(false));
        let remaining_uses = Arc::new(AtomicUsize::new(4));
        let remaining_host_key_prompts = Arc::new(AtomicUsize::new(4));

        let (host_key_tx, host_key_rx) = if allow_host_key_confirm {
            let (tx, rx) = mpsc::channel();
            (Some(tx), Some(Mutex::new(rx)))
        } else {
            (None, None)
        };

        let stop_flag = Arc::clone(&stop);
        let token_clone = token.clone();
        let secret_clone = secret.clone();
        let uses_clone = Arc::clone(&remaining_uses);
        let host_key_uses_clone = Arc::clone(&remaining_host_key_prompts);

        let thread = thread::Builder::new()
            .name("ssh-askpass".into())
            .spawn(move || {
                serve_loop(
                    listener,
                    stop_flag,
                    token_clone,
                    secret_clone,
                    uses_clone,
                    host_key_uses_clone,
                    host_key_tx,
                );
            })
            .context("Start askpass listener thread")?;

        Ok(Self {
            addr,
            token,
            helper_path,
            expected_host,
            host_key_rx,
            stop,
            thread: Some(thread),
        })
    }

    /// 非阻塞拉取一个待用户确认的 SSH 主机指纹请求（仅交互式终端会话启用）。
    pub fn take_host_key_prompt(&self) -> Option<PendingHostKeyPrompt> {
        let rx = self.host_key_rx.as_ref()?;
        rx.lock().unwrap_or_else(|e| e.into_inner()).try_recv().ok()
    }

    pub fn addr(&self) -> SocketAddr {
        self.addr
    }

    pub fn token(&self) -> &str {
        &self.token
    }

    pub fn helper_path(&self) -> &PathBuf {
        &self.helper_path
    }

    /// Returns the environment variables required for OpenSSH to invoke this askpass session.
    pub fn env_vars(&self) -> Vec<(OsString, OsString)> {
        let mut vars = vec![
            (
                "SSH_ASKPASS".into(),
                self.helper_path.as_os_str().to_owned(),
            ),
            ("SSH_ASKPASS_REQUIRE".into(), "force".into()),
            ("DISPLAY".into(), "nebulaterm:0".into()),
            (ENV_HELPER_FLAG.into(), "1".into()),
            (ENV_ADDR.into(), self.addr.to_string().into()),
            (ENV_TOKEN.into(), self.token.clone().into()),
        ];
        if let Some(expected_host) = &self.expected_host {
            vars.push((ENV_EXPECTED_HOST.into(), expected_host.clone().into()));
        }
        vars
    }

    pub fn apply_to_command(&self, command: &mut Command) {
        for (key, value) in self.env_vars() {
            command.env(key, value);
        }
    }

    pub fn apply_to_pty(&self, command: &mut CommandBuilder) {
        for (key, value) in self.env_vars() {
            command.env(key, value);
        }
    }
}

impl Drop for AskpassSession {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Release);
        if let Some(thread) = self.thread.take() {
            let _ = thread.join();
        }
        zeroize_string(&mut self.token);
    }
}

fn serve_loop(
    listener: TcpListener,
    stop: Arc<AtomicBool>,
    token: String,
    mut secret: AskpassSecret,
    remaining_uses: Arc<AtomicUsize>,
    remaining_host_key_prompts: Arc<AtomicUsize>,
    host_key_tx: Option<mpsc::Sender<PendingHostKeyPrompt>>,
) {
    while !stop.load(Ordering::Acquire) && remaining_uses.load(Ordering::Acquire) > 0 {
        match listener.accept() {
            Ok((stream, _peer)) => {
                let _ = handle_client(
                    stream,
                    &token,
                    &secret,
                    &remaining_uses,
                    &remaining_host_key_prompts,
                    host_key_tx.as_ref(),
                    &stop,
                );
            }
            Err(err) if err.kind() == ErrorKind::WouldBlock => {
                thread::sleep(Duration::from_millis(15));
            }
            Err(_) => break,
        }
    }
    zeroize_vec(&mut secret.bytes);
}

fn handle_client(
    stream: TcpStream,
    expected_token: &str,
    secret: &AskpassSecret,
    remaining_uses: &AtomicUsize,
    remaining_host_key_prompts: &AtomicUsize,
    host_key_tx: Option<&mpsc::Sender<PendingHostKeyPrompt>>,
    stop: &AtomicBool,
) -> Result<()> {
    stream.set_read_timeout(Some(Duration::from_secs(2)))?;
    stream.set_write_timeout(Some(Duration::from_secs(2)))?;
    let mut reader =
        BufReader::new(stream.try_clone()?).take((MAX_HOST_KEY_PROMPT_BYTES * 2 + 256) as u64);
    let mut line = String::new();
    reader.read_line(&mut line)?;
    let supplied = line.trim_end_matches(['\r', '\n']);

    let mut parts = supplied.splitn(3, ' ');
    let supplied_token = parts.next().unwrap_or("");
    if !constant_time_eq(supplied_token.as_bytes(), expected_token.as_bytes()) {
        bail!("Invalid askpass token");
    }

    match (parts.next(), parts.next()) {
        (None, None) => {
            if remaining_uses
                .try_update(Ordering::AcqRel, Ordering::Acquire, |n| n.checked_sub(1))
                .is_err()
            {
                bail!("Askpass secret already exhausted");
            }
            let mut writer = stream;
            writer.write_all(secret.as_bytes())?;
            writer.write_all(b"\n")?;
            writer.flush()?;
            Ok(())
        }
        (Some(HOST_KEY_REQUEST_TAG), Some(hex_prompt)) => {
            // 主机指纹确认路径严格与密码隔离：绝不触碰 secret，且仅在交互式终端会话中允许。
            let Some(tx) = host_key_tx else {
                bail!("Host-key confirmation is disabled for non-interactive askpass sessions");
            };
            if remaining_host_key_prompts
                .try_update(Ordering::AcqRel, Ordering::Acquire, |n| n.checked_sub(1))
                .is_err()
            {
                bail!("Host-key confirmation limit exhausted");
            }
            let decoded = decode_hex(hex_prompt)?;
            let prompt_utf8 =
                String::from_utf8(decoded).context("Host-key prompt must be valid UTF-8")?;
            let prompt = sanitize_host_key_prompt(&prompt_utf8);
            ensure!(!prompt.is_empty(), "Host-key prompt cannot be empty");

            let (reply_tx, reply_rx) = mpsc::sync_channel::<bool>(1);
            let pending = PendingHostKeyPrompt {
                prompt,
                responder: Some(reply_tx),
            };
            let approved = if tx.send(pending).is_ok() {
                let deadline = Instant::now() + HOST_KEY_CONFIRM_TIMEOUT;
                loop {
                    if stop.load(Ordering::Acquire) || Instant::now() >= deadline {
                        break false;
                    }
                    match reply_rx.recv_timeout(Duration::from_millis(50)) {
                        Ok(decision) => break decision,
                        Err(mpsc::RecvTimeoutError::Timeout) => continue,
                        Err(mpsc::RecvTimeoutError::Disconnected) => break false,
                    }
                }
            } else {
                false
            };

            let mut writer = stream;
            writer.write_all(if approved { b"yes\n" } else { b"no\n" })?;
            writer.flush()?;
            Ok(())
        }
        _ => bail!("Unsupported askpass request"),
    }
}

pub fn resolve_helper_executable() -> Result<PathBuf> {
    if let Some(path) = HELPER_OVERRIDE
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .clone()
        && path.is_file()
    {
        return Ok(path);
    }

    if let Some(override_bin) =
        std::env::var_os(ENV_BIN_OVERRIDE).or_else(|| std::env::var_os(LEGACY_ENV_BIN_OVERRIDE))
    {
        let path = PathBuf::from(override_bin);
        if path.is_file() {
            return Ok(path);
        }
    }

    let bin_name = if cfg!(windows) {
        "nebulaterm-askpass.exe"
    } else {
        "nebulaterm-askpass"
    };

    if let Ok(exe) = std::env::current_exe() {
        if let Some(dir) = exe.parent() {
            let sibling = dir.join(bin_name);
            if sibling.is_file() {
                return Ok(sibling);
            }
            // Support cargo test binaries located in target/debug/deps/
            if let Some(parent_dir) = dir.parent() {
                let target_bin = parent_dir.join(bin_name);
                if target_bin.is_file() {
                    return Ok(target_bin);
                }
            }
        }
        if SELF_HELPER_ENABLED.load(Ordering::Acquire) {
            return Ok(exe);
        }
    }

    bail!(
        "No SSH_ASKPASS helper executable found; call ssh_transport::askpass::enable_self_helper() in main() or build {bin_name}"
    )
}

fn generate_token() -> String {
    let mut token = String::with_capacity(64);
    for _ in 0..4 {
        let value = RandomState::new().build_hasher().finish();
        use std::fmt::Write;
        let _ = write!(token, "{value:016x}");
    }
    token
}

fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (&x, &y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

fn zeroize_vec(bytes: &mut Vec<u8>) {
    for byte in bytes.iter_mut() {
        // SAFETY: byte points to valid owned mutable memory inside the Vec.
        unsafe { std::ptr::write_volatile(byte, 0) };
    }
    std::sync::atomic::compiler_fence(Ordering::SeqCst);
    bytes.clear();
}

fn zeroize_string(text: &mut String) {
    // SAFETY: zeroing UTF-8 bytes and immediately clearing maintains valid UTF-8.
    let bytes = unsafe { text.as_bytes_mut() };
    for byte in bytes.iter_mut() {
        // SAFETY: byte points to valid owned mutable memory inside the String.
        unsafe { std::ptr::write_volatile(byte, 0) };
    }
    std::sync::atomic::compiler_fence(Ordering::SeqCst);
    text.clear();
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn secret_redacts_debug_and_rejects_control_newlines() {
        let secret = AskpassSecret::new("p@ss word!").unwrap();
        assert_eq!(format!("{secret:?}"), "AskpassSecret([REDACTED])");
        assert!(AskpassSecret::new("bad\npass").is_err());
        assert!(AskpassSecret::new("bad\rpass").is_err());
        assert!(AskpassSecret::new("bad\0pass").is_err());
    }

    #[test]
    fn loopback_askpass_serves_secret_with_valid_token_and_rejects_invalid() {
        let secret = AskpassSecret::new("s3cr3t-pa$$").unwrap();
        let session =
            AskpassSession::start_with_helper(&secret, PathBuf::from("dummy-helper.exe")).unwrap();
        let addr = session.addr().to_string();

        // Wrong token must fail.
        let mut wrong_out = Vec::new();
        assert!(fetch_secret_into(&addr, "wrong-token", &mut wrong_out).is_err());
        assert!(wrong_out.is_empty());

        // Valid token retrieves secret.
        let mut out = Vec::new();
        fetch_secret_into(&addr, session.token(), &mut out).unwrap();
        assert_eq!(out, b"s3cr3t-pa$$\n");

        // Verify env wiring never leaks password value.
        let envs = session.env_vars();
        assert!(
            envs.iter()
                .any(|(k, v)| k == "SSH_ASKPASS_REQUIRE" && v == "force")
        );
        assert!(
            envs.iter()
                .any(|(k, v)| k == "DISPLAY" && v == "nebulaterm:0")
        );
        assert!(
            !envs
                .iter()
                .any(|(_, v)| v.to_string_lossy().contains("s3cr3t-pa$$"))
        );
    }

    #[test]
    fn askpass_prompt_validation_rejects_mismatched_host_and_non_password_prompts() {
        assert!(
            validate_askpass_prompt("ops@dest.internal's password: ", Some("dest.internal"))
                .is_ok()
        );
        assert!(validate_askpass_prompt("(ops@[::1]) Password: ", Some("::1")).is_ok());
        assert!(validate_askpass_prompt("Password: ", Some("dest.internal")).is_ok());

        assert!(
            validate_askpass_prompt("ops@jump.internal's password: ", Some("dest.internal"))
                .is_err()
        );
        assert!(
            validate_askpass_prompt(
                "Enter passphrase for key '/home/ops/.ssh/id_ed25519': ",
                Some("dest.internal")
            )
            .is_err()
        );
        assert!(
            validate_askpass_prompt(
                "Are you sure you want to continue connecting (yes/no)? ",
                Some("dest.internal")
            )
            .is_err()
        );
    }

    #[test]
    fn host_key_prompt_detection_and_interactive_confirmation_flow() {
        let prompt = "The authenticity of host '[127.0.0.1]:2222 ([127.0.0.1]:2222)' can't be established.\nED25519 key fingerprint is SHA256:testfingerprint123.\nAre you sure you want to continue connecting (yes/no/[fingerprint])? ";
        assert!(is_host_key_confirmation_prompt(prompt));
        assert!(is_host_key_confirmation_prompt(
            "Are you sure you want to continue connecting (yes/no)? "
        ));
        assert!(!is_host_key_confirmation_prompt(
            "ops@dest.internal's password: "
        ));
        assert!(!is_host_key_confirmation_prompt(
            "Enter passphrase for key '/home/ops/.ssh/id_ed25519': "
        ));

        let secret = AskpassSecret::new("s3cr3t-pa$$").unwrap();
        let session = AskpassSession::start_internal(
            &secret,
            PathBuf::from("dummy-helper.exe"),
            Some("127.0.0.1".into()),
            true,
        )
        .unwrap();
        let addr = session.addr().to_string();
        let token = session.token().to_owned();

        // 1. Approve flow: returns "yes\n", never leaks password.
        let addr_approve = addr.clone();
        let token_approve = token.clone();
        let prompt_approve = prompt.to_owned();
        let client_approve = thread::spawn(move || {
            let mut out = Vec::new();
            request_host_key_confirmation_into(
                &addr_approve,
                &token_approve,
                &prompt_approve,
                &mut out,
            )
            .unwrap();
            out
        });
        let pending = wait_for_prompt(&session);
        assert!(pending.prompt().contains("SHA256:testfingerprint123"));
        pending.approve();
        let approve_out = client_approve.join().unwrap();
        assert_eq!(approve_out, b"yes\n");
        assert!(!String::from_utf8_lossy(&approve_out).contains("s3cr3t-pa$$"));

        // 2. Reject flow: returns "no\n".
        let addr_reject = addr.clone();
        let token_reject = token.clone();
        let prompt_reject = prompt.to_owned();
        let client_reject = thread::spawn(move || {
            let mut out = Vec::new();
            request_host_key_confirmation_into(
                &addr_reject,
                &token_reject,
                &prompt_reject,
                &mut out,
            )
            .unwrap();
            out
        });
        let pending = wait_for_prompt(&session);
        pending.reject();
        assert_eq!(client_reject.join().unwrap(), b"no\n");

        // 3. Drop without decision: fail-closed -> returns "no\n".
        let addr_drop = addr.clone();
        let token_drop = token.clone();
        let prompt_drop = prompt.to_owned();
        let client_drop = thread::spawn(move || {
            let mut out = Vec::new();
            request_host_key_confirmation_into(&addr_drop, &token_drop, &prompt_drop, &mut out)
                .unwrap();
            out
        });
        let pending = wait_for_prompt(&session);
        drop(pending);
        assert_eq!(client_drop.join().unwrap(), b"no\n");

        // 4. Host-key confirmations do not exhaust saved password retrieval.
        let mut secret_out = Vec::new();
        fetch_secret_into(&addr, &token, &mut secret_out).unwrap();
        assert_eq!(secret_out, b"s3cr3t-pa$$\n");
    }

    #[test]
    fn non_interactive_askpass_session_rejects_host_key_requests_and_drop_unblocks_prompt() {
        let secret = AskpassSecret::new("s3cr3t-pa$$").unwrap();
        // Non-interactive session (used by SFTP / Tunnel / Exec) must refuse HOSTKEY.
        let non_interactive =
            AskpassSession::start_with_helper(&secret, PathBuf::from("dummy-helper.exe")).unwrap();
        let mut out = Vec::new();
        assert!(
            request_host_key_confirmation_into(
                &non_interactive.addr().to_string(),
                non_interactive.token(),
                "Are you sure you want to continue connecting (yes/no/[fingerprint])? ",
                &mut out,
            )
            .is_err()
        );
        assert!(out.is_empty());

        // Dropping an interactive session while waiting on a host-key prompt unblocks promptly.
        let interactive =
            AskpassSession::start_internal(&secret, PathBuf::from("dummy-helper.exe"), None, true)
                .unwrap();
        let addr = interactive.addr().to_string();
        let token = interactive.token().to_owned();
        let client = thread::spawn(move || {
            let mut out = Vec::new();
            request_host_key_confirmation_into(
                &addr,
                &token,
                "Are you sure you want to continue connecting (yes/no/[fingerprint])? ",
                &mut out,
            )
            .unwrap();
            out
        });
        let _held_prompt = wait_for_prompt(&interactive);
        let started = Instant::now();
        drop(interactive);
        assert_eq!(client.join().unwrap(), b"no\n");
        assert!(started.elapsed() < Duration::from_secs(2));
    }

    fn wait_for_prompt(session: &AskpassSession) -> PendingHostKeyPrompt {
        let deadline = Instant::now() + Duration::from_secs(3);
        loop {
            if let Some(prompt) = session.take_host_key_prompt() {
                return prompt;
            }
            assert!(
                Instant::now() < deadline,
                "Timed out waiting for host-key confirmation prompt"
            );
            thread::sleep(Duration::from_millis(10));
        }
    }
}
