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
use std::sync::{Arc, Mutex};
use std::thread::{self, JoinHandle};
use std::time::Duration;

pub const ENV_HELPER_FLAG: &str = "NEBULATERM_ASKPASS_HELPER";
pub const ENV_ADDR: &str = "NEBULATERM_ASKPASS_ADDR";
pub const ENV_TOKEN: &str = "NEBULATERM_ASKPASS_TOKEN";
pub const ENV_EXPECTED_HOST: &str = "NEBULATERM_ASKPASS_EXPECTED_HOST";
pub const ENV_BIN_OVERRIDE: &str = "NEBULATERM_ASKPASS_BIN";
const LEGACY_ENV_BIN_OVERRIDE: &str = "QSHELL_ASKPASS_BIN";

static SELF_HELPER_ENABLED: AtomicBool = AtomicBool::new(false);
static HELPER_OVERRIDE: Mutex<Option<PathBuf>> = Mutex::new(None);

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
/// When this returns `true`, the caller should exit `main()` immediately.
pub fn maybe_run_from_env() -> bool {
    if std::env::var_os(ENV_HELPER_FLAG).as_deref() != Some("1".as_ref()) {
        return false;
    }
    let _ = run_helper_from_env();
    true
}

/// Runs the `SSH_ASKPASS` client helper using environment variables and writes
/// the secret to standard output.
pub fn run_helper_from_env() -> Result<()> {
    let addr = std::env::var(ENV_ADDR).context("Missing askpass server address")?;
    let token = std::env::var(ENV_TOKEN).context("Missing askpass session token")?;
    let expected_host = std::env::var(ENV_EXPECTED_HOST)
        .ok()
        .filter(|h| !h.trim().is_empty());
    if let Some(prompt) = std::env::args().nth(1) {
        validate_askpass_prompt(&prompt, expected_host.as_deref())?;
    }
    let mut stdout = std::io::stdout().lock();
    fetch_secret_into(&addr, &token, &mut stdout)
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
    stop: Arc<AtomicBool>,
    thread: Option<JoinHandle<()>>,
}

impl AskpassSession {
    pub fn start(secret: &AskpassSecret) -> Result<Self> {
        let helper_path = resolve_helper_executable()?;
        Self::start_with_helper_and_host(secret, helper_path, None)
    }

    pub fn start_for_host(secret: &AskpassSecret, expected_host: &str) -> Result<Self> {
        let helper_path = resolve_helper_executable()?;
        let host = (!expected_host.trim().is_empty()).then(|| expected_host.trim().to_owned());
        Self::start_with_helper_and_host(secret, helper_path, host)
    }

    pub fn start_with_helper(secret: &AskpassSecret, helper_path: PathBuf) -> Result<Self> {
        Self::start_with_helper_and_host(secret, helper_path, None)
    }

    fn start_with_helper_and_host(
        secret: &AskpassSecret,
        helper_path: PathBuf,
        expected_host: Option<String>,
    ) -> Result<Self> {
        let listener = TcpListener::bind("127.0.0.1:0").context("Bind askpass loopback")?;
        listener
            .set_nonblocking(true)
            .context("Configure askpass listener")?;
        let addr = listener.local_addr().context("Read askpass address")?;
        let token = generate_token();
        let stop = Arc::new(AtomicBool::new(false));
        let remaining_uses = Arc::new(AtomicUsize::new(4));

        let stop_flag = Arc::clone(&stop);
        let token_clone = token.clone();
        let secret_clone = secret.clone();
        let uses_clone = Arc::clone(&remaining_uses);

        let thread = thread::Builder::new()
            .name("ssh-askpass".into())
            .spawn(move || {
                serve_loop(listener, stop_flag, token_clone, secret_clone, uses_clone);
            })
            .context("Start askpass listener thread")?;

        Ok(Self {
            addr,
            token,
            helper_path,
            expected_host,
            stop,
            thread: Some(thread),
        })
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
) {
    while !stop.load(Ordering::Acquire) && remaining_uses.load(Ordering::Acquire) > 0 {
        match listener.accept() {
            Ok((stream, _peer)) => {
                let _ = handle_client(stream, &token, &secret, &remaining_uses);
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
) -> Result<()> {
    stream.set_read_timeout(Some(Duration::from_secs(2)))?;
    stream.set_write_timeout(Some(Duration::from_secs(2)))?;
    let mut reader = BufReader::new(stream.try_clone()?);
    let mut line = String::new();
    reader.read_line(&mut line)?;
    let supplied = line.trim_end_matches(['\r', '\n']);
    if !constant_time_eq(supplied.as_bytes(), expected_token.as_bytes()) {
        bail!("Invalid askpass token");
    }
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
}
