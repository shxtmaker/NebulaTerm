use crate::args::{Mode, connection_args_with_options, jump_policy_with_askpass};
use crate::askpass::AskpassSecret;
use crate::process::{Capture, OwnedChild, batch_command_with_askpass};
use anyhow::{Context, Result, bail, ensure};
use core_model::Host;
use std::collections::HashSet;
use std::io::Write;
use std::path::Path;
use std::process::Stdio;
use std::thread;
use std::time::{Duration, Instant};

const DEFAULT_METADATA_TIMEOUT: Duration = Duration::from_secs(60);
const DEFAULT_STALL_TIMEOUT: Duration = Duration::from_secs(120);
const DEFAULT_MAX_TRANSFER_DURATION: Duration = Duration::from_secs(6 * 60 * 60);
const MAX_LISTING_BYTES: usize = 16 * 1024 * 1024;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RemoteEntry {
    pub name: String,
    pub is_dir: bool,
    pub size: Option<u64>,
}

/// Blocking OpenSSH SFTP batch client (key/agent or ephemeral askpass).
/// Each operation uses a fresh process and a 15s connect timeout; metadata
/// calls use `metadata_timeout` while transfers monitor I/O progress with
/// `stall_timeout` and `max_transfer_duration`. Use on a UI worker thread. No shell is used.
#[derive(Debug, Clone)]
pub struct SftpClient {
    host: Host,
    options: crate::SshOptions,
    askpass: Option<AskpassSecret>,
    cancel: Option<std::sync::Arc<std::sync::atomic::AtomicBool>>,
    metadata_timeout: Duration,
    stall_timeout: Duration,
    max_transfer_duration: Duration,
}

enum RunPolicy<'a> {
    Metadata {
        timeout: Duration,
    },
    Transfer {
        stall_timeout: Duration,
        max_duration: Duration,
        watch_file: Option<&'a Path>,
        max_watch_bytes: Option<u64>,
    },
}

struct TransferProgress<'a> {
    last_progress: Instant,
    last_io: u64,
    last_pipe: u64,
    last_file_size: u64,
    watch_file: Option<&'a Path>,
}

impl<'a> TransferProgress<'a> {
    fn new(
        now: Instant,
        child: &OwnedChild,
        stdout: &Capture,
        stderr: &Capture,
        watch_file: Option<&'a Path>,
    ) -> Self {
        Self {
            last_progress: now,
            last_io: child.io_bytes().unwrap_or(0),
            last_pipe: stdout.total_bytes().saturating_add(stderr.total_bytes()),
            last_file_size: watch_file
                .and_then(|path| std::fs::metadata(path).ok())
                .map_or(0, |meta| meta.len()),
            watch_file,
        }
    }

    /// 轮询进程 I/O、输出字节及临时文件长度，任一增长即刷新最近进展时间戳。
    fn elapsed_without_progress(
        &mut self,
        child: &OwnedChild,
        stdout: &Capture,
        stderr: &Capture,
    ) -> Duration {
        let mut progressed = false;
        if let Some(io) = child.io_bytes()
            && io > self.last_io
        {
            self.last_io = io;
            progressed = true;
        }
        let pipe = stdout.total_bytes().saturating_add(stderr.total_bytes());
        if pipe > self.last_pipe {
            self.last_pipe = pipe;
            progressed = true;
        }
        if let Some(path) = self.watch_file
            && let Ok(meta) = std::fs::metadata(path)
        {
            let len = meta.len();
            if len > self.last_file_size {
                self.last_file_size = len;
                progressed = true;
            }
        }
        if progressed {
            self.last_progress = Instant::now();
        }
        self.last_progress.elapsed()
    }
}

impl SftpClient {
    pub fn new(host: Host, options: crate::SshOptions) -> Self {
        Self {
            host,
            options,
            askpass: None,
            cancel: None,
            metadata_timeout: DEFAULT_METADATA_TIMEOUT,
            stall_timeout: DEFAULT_STALL_TIMEOUT,
            max_transfer_duration: DEFAULT_MAX_TRANSFER_DURATION,
        }
    }

    pub fn with_askpass(mut self, secret: AskpassSecret) -> Self {
        self.askpass = Some(secret);
        self
    }

    pub fn with_optional_askpass(mut self, secret: Option<AskpassSecret>) -> Self {
        self.askpass = secret;
        self
    }

    /// The flag is polled while the owned subprocess runs; setting it stops
    /// the whole process tree and fails the operation with "cancelled".
    pub fn cancellable(mut self, flag: std::sync::Arc<std::sync::atomic::AtomicBool>) -> Self {
        self.cancel = Some(flag);
        self
    }

    /// 分别配置元数据超时、无进展停滞超时及长传输最大总时长。
    pub fn with_timeouts(
        mut self,
        metadata_timeout: Duration,
        stall_timeout: Duration,
        max_transfer_duration: Duration,
    ) -> Self {
        self.metadata_timeout = metadata_timeout;
        self.stall_timeout = stall_timeout;
        self.max_transfer_duration = max_transfer_duration;
        self
    }

    /// Lists one directory, including hidden entries, excluding . and ...
    /// Numeric OpenSSH long listings are parsed, never arbitrary shell output.
    /// Symlinks are not followed to infer is_dir. Ambiguous escaped/control or
    /// truncated names and non-UTF-8 output are rejected, not guessed.
    pub fn list(&self, remote: &str) -> Result<Vec<RemoteEntry>> {
        let cd = format!("cd {}", remote_operand(remote, false)?);
        let bytes = self.run_metadata(&[cd, "ls -lan".into()])?;
        parse_listing(std::str::from_utf8(&bytes).context("SFTP listing is not UTF-8")?)
    }

    /// Transfers one literal file; does not recursively download directories.
    /// 先写入目标同目录的 `.part` 临时文件，仅在传输成功后原子替换目标文件。
    pub fn download(&self, remote: &str, local: &Path) -> Result<()> {
        let remote = remote_operand(remote, true)?;
        ensure!(!local.as_os_str().is_empty(), "Local path must not be empty");
        ensure!(
            !local.to_string_lossy().ends_with(['/', '\\']),
            "Download destination must be a file path, not a directory"
        );
        let dest = std::path::absolute(local).context("Resolve local SFTP path")?;
        ensure!(
            !dest.is_dir(),
            "Download destination is a directory: {}",
            dest.display()
        );
        let parent = dest
            .parent()
            .context("Download destination has no parent directory")?;
        ensure!(
            parent.is_dir(),
            "Download destination parent directory does not exist: {}",
            parent.display()
        );
        if self.is_cancelled() {
            bail!("SFTP operation cancelled");
        }
        // 立即转为 TempPath 以关闭 Rust 侧文件句柄，避免原生 Windows sftp.exe 写入时发生句柄争用。
        let temp_path = tempfile::Builder::new()
            .prefix(".qshell-download-")
            .suffix(".part")
            .tempfile_in(parent)
            .context("Create temporary download file")?
            .into_temp_path();
        let local_target = local_operand(&temp_path, false)?;
        if let Err(error) =
            self.run_transfer(&[format!("get {remote} {local_target}")], Some(temp_path.as_ref()))
        {
            let _ = temp_path.close();
            return Err(error);
        }
        // 在原子替换目标前再次检查取消状态，避免子进程刚退出 0 时覆盖目标文件。
        if self.is_cancelled() {
            let _ = temp_path.close();
            bail!("SFTP operation cancelled");
        }
        temp_path.persist(&dest).map_err(|err| {
            let error = err.error;
            let _ = err.path.close();
            anyhow::Error::new(error).context("Replace downloaded destination file")
        })?;
        Ok(())
    }

    pub fn upload(&self, local: &Path, remote: &str) -> Result<()> {
        self.run_transfer(
            &[format!(
                "put {} {}",
                local_operand(local, true)?,
                remote_operand(remote, false)?
            )],
            None,
        )?;
        Ok(())
    }

    /// Recursively uploads a local directory; the remote target must not exist
    /// yet or native sftp nests the source inside it.
    pub fn upload_tree(&self, local: &Path, remote: &str) -> Result<()> {
        self.run_transfer(
            &[format!(
                "put -r {} {}",
                local_operand(local, true)?,
                remote_operand(remote, false)?
            )],
            None,
        )?;
        Ok(())
    }

    /// 递归上传本地目录至远端父目录 `<remote_parent>/<dir_name>`；
    /// 通过先 `cd` 到父目录再 `put -r <dir> "."`，避免重复上传时产生同名嵌套目录。
    pub fn upload_dir_into(&self, local: &Path, remote_parent: &str) -> Result<()> {
        ensure!(
            local.is_dir(),
            "Local upload source is not a directory: {}",
            local.display()
        );
        ensure!(
            local.file_name().is_some(),
            "Local upload directory must have a directory name: {}",
            local.display()
        );
        let cd = format!("cd {}", remote_operand(remote_parent, false)?);
        let put = format!("put -r {} \".\"", local_operand(local, true)?);
        self.run_transfer(&[cd, put], None)?;
        Ok(())
    }

    /// Recursively downloads a remote directory into an existing local folder.
    pub fn download_tree(&self, remote: &str, local: &Path) -> Result<()> {
        self.run_transfer(
            &[format!(
                "get -r {} {}",
                remote_operand(remote, true)?,
                local_operand(local, false)?
            )],
            None,
        )?;
        Ok(())
    }

    /// Creates one directory, not missing parents.
    pub fn mkdir(&self, path: &str) -> Result<()> {
        self.run_metadata(&[format!("mkdir {}", remote_operand(path, false)?)])?;
        Ok(())
    }

    pub fn rename(&self, from: &str, to: &str) -> Result<()> {
        self.run_metadata(&[format!(
            "rename {} {}",
            remote_operand(from, false)?,
            remote_operand(to, false)?
        )])?;
        Ok(())
    }

    /// Directory removal is nonrecursive and requires an empty directory.
    pub fn remove(&self, path: &str, is_dir: bool) -> Result<()> {
        let command = if is_dir { "rmdir" } else { "rm" };
        self.run_metadata(&[format!("{command} {}", remote_operand(path, !is_dir)?)])?;
        Ok(())
    }

    /// Reads a remote UTF-8 text file up to `max_bytes`, rejecting oversized or binary files.
    pub fn read_text_file(&self, remote_path: &str, max_bytes: usize) -> Result<String> {
        ensure!(max_bytes > 0, "max_bytes must be greater than zero");
        let remote = remote_operand(remote_path, true)?;
        if self.is_cancelled() {
            bail!("SFTP operation cancelled");
        }
        let temp_path = tempfile::Builder::new()
            .prefix(".qshell-edit-read-")
            .suffix(".tmp")
            .tempfile()
            .context("Create temporary text-editor file")?
            .into_temp_path();
        let local_target = local_operand(&temp_path, false)?;
        if let Err(error) = self.run_with_policy(
            &[format!("get {remote} {local_target}")],
            RunPolicy::Transfer {
                stall_timeout: self.stall_timeout,
                max_duration: self.max_transfer_duration,
                watch_file: Some(temp_path.as_ref()),
                max_watch_bytes: Some(max_bytes as u64),
            },
        ) {
            let _ = temp_path.close();
            return Err(error);
        }
        let len = std::fs::metadata(&temp_path)
            .context("Stat downloaded text file")?
            .len();
        ensure!(
            len <= max_bytes as u64,
            "Remote file size ({len} bytes) exceeds editor limit ({max_bytes} bytes)"
        );
        let bytes = std::fs::read(&temp_path).context("Read temporary text file")?;
        let _ = temp_path.close();
        validate_text_payload(&bytes, max_bytes)
    }

    /// Writes UTF-8 text content to a remote file via a local temp file upload.
    pub fn write_text_file(&self, remote_path: &str, content: &str) -> Result<()> {
        let _ = remote_operand(remote_path, false)?;
        let mut temp = tempfile::Builder::new()
            .prefix(".qshell-edit-write-")
            .suffix(".tmp")
            .tempfile()
            .context("Create temporary upload file")?;
        temp.write_all(content.as_bytes())
            .context("Write temporary text content")?;
        temp.flush().context("Flush temporary text file")?;
        let temp_path = temp.into_temp_path();
        let result = self.upload(&temp_path, remote_path);
        let _ = temp_path.close();
        result
    }

    fn is_cancelled(&self) -> bool {
        self.cancel
            .as_ref()
            .is_some_and(|flag| flag.load(std::sync::atomic::Ordering::Acquire))
    }

    fn run_metadata(&self, commands: &[String]) -> Result<Vec<u8>> {
        self.run_with_policy(
            commands,
            RunPolicy::Metadata {
                timeout: self.metadata_timeout,
            },
        )
    }

    fn run_transfer(&self, commands: &[String], watch_file: Option<&Path>) -> Result<Vec<u8>> {
        self.run_with_policy(
            commands,
            RunPolicy::Transfer {
                stall_timeout: self.stall_timeout,
                max_duration: self.max_transfer_duration,
                watch_file,
                max_watch_bytes: None,
            },
        )
    }

    fn run_with_policy(&self, commands: &[String], policy: RunPolicy<'_>) -> Result<Vec<u8>> {
        if self.is_cancelled() {
            bail!("SFTP operation cancelled");
        }
        let mut batch = String::new();
        for command in commands {
            // OpenSSH has an 8192-byte parser buffer and may expand quoted
            // glob escapes internally. Bound both input and expansion safely.
            ensure!(command.len() <= 4000, "SFTP command/path is too long");
            batch.push('@'); // suppress batch command echoes, not errors
            batch.push_str(command);
            batch.push('\n');
        }
        let askpass_enabled = self.askpass.is_some();
        let _policy =
            jump_policy_with_askpass(&self.host, Mode::Sftp, &self.options, askpass_enabled)?;
        let mut args = connection_args_with_options(
            &self.host,
            Mode::Sftp,
            _policy.as_deref(),
            askpass_enabled,
        )?;
        self.options.apply(&mut args)?;
        let (mut command, _askpass_session) =
            batch_command_with_askpass("sftp", self.askpass.as_ref())?;
        command
            .args(args)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        // Declared after _policy: the child is killed before its config is removed.
        let mut child = OwnedChild::spawn(&mut command)
            .context("Start SFTP; OpenSSH sftp must be installed")?;
        let mut stdout = Capture::start(
            child
                .child_mut()
                .stdout
                .take()
                .context("Open SFTP stdout")?,
            MAX_LISTING_BYTES,
        )?;
        let mut stderr = Capture::start(
            child
                .child_mut()
                .stderr
                .take()
                .context("Open SFTP stderr")?,
            64 * 1024,
        )?;
        let mut stdin = child.child_mut().stdin.take().context("Open SFTP stdin")?;
        // Writing can block while SSH connects. A writer thread makes the total
        // deadline cover stdin too; it never has access to the child handle.
        let writer = thread::Builder::new()
            .name("sftp-batch-input".into())
            .spawn(move || {
                stdin.write_all(batch.as_bytes())?;
                stdin.flush()
            })
            .context("Start SFTP input writer")?;
        let start = Instant::now();
        let mut progress = match &policy {
            RunPolicy::Transfer { watch_file, .. } => {
                Some(TransferProgress::new(start, &child, &stdout, &stderr, *watch_file))
            }
            RunPolicy::Metadata { .. } => None,
        };
        let status = loop {
            if self.is_cancelled() {
                child.stop().context("Stop cancelled SFTP process")?;
                bail!("SFTP operation cancelled");
            }
            if let Some(exit_status) = child.poll()?
                && stdout.is_finished()
                && stderr.is_finished()
                && writer.is_finished()
            {
                break exit_status;
            }
            if stdout.truncated() {
                child.stop()?;
                bail!("SFTP output exceeded 16 MiB: {}", stderr.text());
            }
            match (&policy, &mut progress) {
                (RunPolicy::Metadata { timeout }, _) => {
                    if start.elapsed() >= *timeout {
                        child.stop().context("Stop timed-out SFTP process")?;
                        bail!(
                            "SFTP operation timed out after {:?}: {}",
                            timeout,
                            stderr.text()
                        );
                    }
                }
                (
                    RunPolicy::Transfer {
                        stall_timeout,
                        max_duration,
                        watch_file,
                        max_watch_bytes,
                    },
                    Some(tracker),
                ) => {
                    if let (Some(path), Some(limit)) = (watch_file, max_watch_bytes)
                        && let Ok(meta) = std::fs::metadata(path)
                        && meta.len() > *limit
                    {
                        child.stop().context("Stop oversized SFTP download")?;
                        bail!(
                            "Remote file exceeded editor size limit ({} > {} bytes)",
                            meta.len(),
                            limit
                        );
                    }
                    if tracker.elapsed_without_progress(&child, &stdout, &stderr) >= *stall_timeout
                    {
                        child.stop().context("Stop stalled SFTP process")?;
                        bail!(
                            "SFTP transfer stalled after {:?} without progress (elapsed={:?}, io={}, pipe={}, file={}): {}",
                            stall_timeout,
                            start.elapsed(),
                            tracker.last_io,
                            tracker.last_pipe,
                            tracker.last_file_size,
                            stderr.text()
                        );
                    }
                    if start.elapsed() >= *max_duration {
                        child.stop().context("Stop timed-out SFTP process")?;
                        bail!(
                            "SFTP transfer timed out after {:?}: {}",
                            max_duration,
                            stderr.text()
                        );
                    }
                }
                (RunPolicy::Transfer { .. }, None) => unreachable!(),
            }
            // Polling only our owned subprocess, never scanning network ports.
            thread::sleep(Duration::from_millis(20));
        };
        let input_result = writer
            .join()
            .map_err(|_| anyhow::anyhow!("SFTP input writer panicked"))?;
        ensure!(
            status.success(),
            "SFTP failed ({status}): {}\n{}",
            stderr.text(),
            stdout.text()
        );
        input_result.with_context(|| format!("Write SFTP batch: {}", stderr.text()))?;
        let diagnostics = stderr.finish()?;
        let diagnostics = String::from_utf8_lossy(&diagnostics);
        // OpenSSH ls returns zero even when the server rejects READDIR.
        ensure!(
            !diagnostics
                .lines()
                .any(|line| line.starts_with("Couldn't read directory:")),
            "SFTP listing failed: {diagnostics}"
        );
        stdout.finish()
    }
}

pub(crate) fn validate_text_payload(bytes: &[u8], max_bytes: usize) -> Result<String> {
    ensure!(
        bytes.len() <= max_bytes,
        "Remote file size ({} bytes) exceeds editor limit ({max_bytes} bytes)",
        bytes.len()
    );
    ensure!(
        !bytes.contains(&0),
        "Cannot open binary file containing NUL bytes in text editor"
    );
    let text = std::str::from_utf8(bytes)
        .context("Cannot open non-UTF-8 binary file in text editor")?;
    Ok(text.to_owned())
}

// Unquoted one-character classes protect braces without Windows path backslashes.
fn quote_operand(path: &str, globbed: bool) -> Result<String> {
    ensure!(!path.is_empty(), "SFTP path must not be empty");
    ensure!(
        !path.chars().any(char::is_control),
        "SFTP paths cannot contain control characters (including newline/NUL)"
    );
    let mut quoted = String::from("\"");
    for ch in path.chars() {
        if globbed && matches!(ch, '{' | '}') {
            quoted.push('"');
            quoted.push('[');
            quoted.push(ch);
            quoted.push(']');
            quoted.push('"');
        } else {
            if ch == '\\' || ch == '"' {
                quoted.push('\\');
            }
            quoted.push(ch);
        }
    }
    quoted.push('"');
    Ok(quoted)
}

fn remote_operand(path: &str, globbed: bool) -> Result<String> {
    ensure!(!path.is_empty(), "SFTP path must not be empty");
    // POSIX remote paths, literal semantics: no ~ expansion, no leading option.
    let path = if path.starts_with('/') {
        path.to_owned()
    } else {
        format!("./{path}")
    };
    quote_operand(&path, globbed)
}

fn local_operand(path: &Path, globbed: bool) -> Result<String> {
    ensure!(!path.as_os_str().is_empty(), "Local path must not be empty");
    let path = std::path::absolute(path).context("Resolve local SFTP path")?;
    let path = path
        .to_str()
        .context("SFTP batch local paths must be valid UTF-8")?;
    #[cfg(windows)]
    {
        let path = path.replace('\\', "/");
        quote_operand(&path, globbed)
    }
    #[cfg(not(windows))]
    {
        quote_operand(path, globbed)
    }
}

fn parse_listing(output: &str) -> Result<Vec<RemoteEntry>> {
    let mut entries = Vec::new();
    let mut seen = HashSet::new();
    for (index, raw) in output.split('\n').enumerate() {
        let line = raw.strip_suffix('\r').unwrap_or(raw);
        if line.is_empty() {
            continue;
        }
        // Compatibility with clients that still echo batch commands or totals.
        if line.starts_with("sftp> ls ")
            || line.starts_with("sftp> @ls ")
            || line.starts_with("sftp> cd ")
            || line.starts_with("sftp> @cd ")
        {
            continue;
        }
        if let Some(total) = line.strip_prefix("total ")
            && !total.is_empty()
            && total.bytes().all(|c| c.is_ascii_digit())
        {
            continue;
        }
        let entry = parse_entry(line).with_context(|| {
            format!(
                "Unsupported or ambiguous SFTP listing at line {}",
                index + 1
            )
        })?;
        if entry.name == "." || entry.name == ".." {
            continue;
        }
        ensure!(
            seen.insert(entry.name.clone()),
            "Duplicate/ambiguous SFTP listing entry"
        );
        entries.push(entry);
    }
    Ok(entries)
}

fn parse_entry(line: &str) -> Result<RemoteEntry> {
    ensure!(
        !line.chars().any(char::is_control),
        "Control character in listing"
    );
    // OpenSSH's numeric ls formatter uses a 1024-byte buffer. Refuse a possibly
    // truncated record instead of returning a different remote filename.
    ensure!(line.len() < 1023, "Possibly truncated listing record");
    let mut remaining = line;
    let mut fields = Vec::with_capacity(8);
    for _ in 0..8 {
        remaining = remaining.trim_start_matches(' ');
        let end = remaining.find(' ').context("Missing long-listing field")?;
        fields.push(&remaining[..end]);
        remaining = &remaining[end..];
    }
    let mode = fields[0].as_bytes();
    ensure!(
        mode.len() == 10 || (mode.len() == 11 && matches!(mode[10], b'+' | b'@' | b'.')),
        "Invalid mode"
    );
    ensure!(
        matches!(mode[0], b'-' | b'd' | b'l' | b'b' | b'c' | b'p' | b's'),
        "Invalid entry type"
    );
    // Windows OpenSSH masks unsupported group/other permission bits.
    let permission_end = if &mode[4..10] == b"******" { 4 } else { 10 };
    for (i, &ch) in mode.iter().enumerate().take(permission_end).skip(1) {
        let valid = match (i - 1) % 3 {
            0 => matches!(ch, b'r' | b'-'),
            1 => matches!(ch, b'w' | b'-'),
            _ => matches!(ch, b'x' | b's' | b'S' | b't' | b'T' | b'-'),
        };
        ensure!(valid, "Invalid permission bits");
    }
    let digits = |s: &str| !s.is_empty() && s.bytes().all(|c| c.is_ascii_digit());
    ensure!(fields[1] == "?" || digits(fields[1]), "Invalid link count");
    // Some OpenSSH ports resolve names even with -n. Accept ordinary named
    // owner/group tokens too, without weakening the remaining record checks.
    let identity = |s: &str| {
        !s.is_empty()
            && s.chars()
                .all(|c| c.is_ascii_alphanumeric() || "._-\\@$".contains(c))
    };
    ensure!(
        identity(fields[2]) && identity(fields[3]),
        "Invalid owner/group fields"
    );
    let size = if fields[4] == "?" {
        None
    } else {
        ensure!(digits(fields[4]), "Invalid size");
        Some(fields[4].parse::<u64>().context("Invalid size")?)
    };
    ensure!(
        [
            "Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"
        ]
        .contains(&fields[5]),
        "Invalid month"
    );
    ensure!(
        digits(fields[6]) && (1..=31).contains(&fields[6].parse::<u8>()?),
        "Invalid day"
    );
    let time = fields[7];
    if let Some((hour, minute)) = time.split_once(':') {
        ensure!(
            hour.len() == 2
                && minute.len() == 2
                && digits(hour)
                && digits(minute)
                && hour.parse::<u8>()? < 24
                && minute.parse::<u8>()? < 60,
            "Invalid time"
        );
    } else {
        ensure!(time.len() == 4 && digits(time), "Invalid year");
    }
    // Consume exactly the formatter's one separator, preserving leading,
    // trailing and repeated spaces *inside* the filename.
    let name = remaining
        .strip_prefix(' ')
        .context("Missing filename separator")?;
    let name = name.strip_prefix("./").unwrap_or(name);
    ensure!(
        !name.is_empty() && !name.contains('/') && !name.contains('\\'),
        "Missing, escaped, or non-basename filename"
    );
    // Numeric ls_file does not append a symlink target. " -> " is literal.
    Ok(RemoteEntry {
        name: name.to_owned(),
        is_dir: mode[0] == b'd',
        size,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn operands_preserve_spaces_and_quote_without_command_injection() {
        assert_eq!(remote_operand("-rf file", true).unwrap(), "\"./-rf file\"");
        assert_eq!(
            remote_operand("~/literal", false).unwrap(),
            "\"./~/literal\""
        );
        assert_eq!(
            quote_operand("a\"b\\c $() ; ! ' #", false).unwrap(),
            "\"a\\\"b\\\\c $() ; ! ' #\""
        );
        for path in ["", "bad\nrm /file", "bad\rbye", "bad\0path", "bad\tpath"] {
            assert!(remote_operand(path, true).is_err());
        }
    }

    #[test]
    fn wildcard_and_brace_escaping_matches_openssh_makeargv() {
        // Quoting itself protects these three wildcard tokens in OpenSSH.
        assert_eq!(quote_operand("*?[abc]", true).unwrap(), "\"*?[abc]\"");
        assert_eq!(
            quote_operand("{a,b}", true).unwrap(),
            "\"\"[{]\"a,b\"[}]\"\""
        );
        assert_eq!(quote_operand("{a,b}", false).unwrap(), "\"{a,b}\"");
        assert_eq!(quote_operand("\\*", true).unwrap(), "\"\\\\*\"");
        assert_eq!(quote_operand("end\\", false).unwrap(), "\"end\\\\\"");
    }

    #[test]
    fn local_paths_with_spaces_are_one_absolute_operand() {
        let quoted = local_operand(Path::new("folder with spaces/file.txt"), false).unwrap();
        assert!(quoted.starts_with('"') && quoted.ends_with('"'));
        assert!(quoted.contains("folder with spaces/file.txt"));
        assert!(local_operand(Path::new(""), false).is_err());
    }

    #[test]
    fn numeric_listing_handles_spaces_hidden_files_dates_and_symlinks() {
        let listing = "sftp> ls -lan .\r\ntotal 4\r\n\
            drwxr-xr-x    ? 1000 1000 4096 Jan  2 12:34 ./..\n\
            drwxr-xr-x    ? 1000 1000 4096 Jan  2 12:34 ./.\n\
            drwxr-xr-x    ? 1000 1000 4096 Jan  2 12:34 ./folder name\n\
            -rw-r--r--    1 1000 1000 42 Dec 31  2025 ./  file  name \n\
            lrwxrwxrwx    ? 1000 1000 7 Nov 20 12:00 ./link -> literal\n\
            -rw-------    ? 1000 1000 0 Nov 20 12:00 .hidden\n";
        let entries = parse_listing(listing).unwrap();
        assert_eq!(entries.len(), 4);
        assert_eq!(
            entries[0],
            RemoteEntry {
                name: "folder name".into(),
                is_dir: true,
                size: Some(4096)
            }
        );
        assert_eq!(entries[1].name, "  file  name ");
        assert_eq!(entries[1].size, Some(42));
        assert_eq!(entries[2].name, "link -> literal");
        assert!(!entries[2].is_dir);
        assert_eq!(entries[3].name, ".hidden");
    }

    #[test]
    fn long_listing_with_named_owner_is_supported() {
        let entries = parse_listing(
            "-rw-r--r--    ? sissy    197609          42 Nov 21 00:00 ./file name\r\n",
        )
        .unwrap();
        assert_eq!(entries[0].name, "file name");
        assert_eq!(entries[0].size, Some(42));
    }

    #[test]
    fn windows_masked_permissions_preserve_file_type_size_and_unicode_name() {
        let entries = parse_listing(
            "drwx******    ? 0        0            4096 Nov 21 01:11 .\r\n\
             drwx******    ? 0        0               0 Nov 21 01:11 folder [ab] {red,blue}\r\n\
             -rw-******    ? 0        0              17 Nov 21 01:11 文档-é.txt\r\n",
        )
        .unwrap();
        assert_eq!(entries.len(), 2);
        assert!(entries[0].is_dir);
        assert_eq!(entries[0].name, "folder [ab] {red,blue}");
        assert!(!entries[1].is_dir);
        assert_eq!(entries[1].name, "文档-é.txt");
        assert_eq!(entries[1].size, Some(17));
        assert!(parse_listing("-rw-***--- ? 0 0 17 Nov 21 01:11 invalid").is_err());
    }

    #[test]
    fn malformed_listings_never_become_fake_entries() {
        for line in [
            "permission denied",
            "Connected to host",
            "not a long listing",
            "-badmode-- ? 0 0 1 Jan 1 12:00 file",
            "-rw-r--r-- ? bad:owner group 1 Jan 1 12:00 file",
            "-rw-r--r-- ? 0 0 nope Jan 1 12:00 file",
            "-rw-r--r-- ? 0 0 1 Jan 99 12:00 file",
            "-rw-r--r-- ? 0 0 1 Jan 1 99:00 file",
            "-rw-r--r-- ? 0 0 1 Jan 1 12:00 ",
            "-rw-r--r-- ? 0 0 1 Jan 1 12:00 dir/file",
            "-rw-r--r-- ? 0 0 1 Jan 1 12:00 escaped\\012name",
        ] {
            assert!(parse_listing(line).is_err(), "{line}");
        }
        let line = "-rw-r--r-- ? 0 0 1 Jan 1 12:00 file\n";
        assert!(parse_listing(&line.repeat(2)).is_err());
        assert!(parse_listing("").unwrap().is_empty());
    }

    #[test]
    fn download_and_upload_dir_into_validate_local_paths_before_spawning() {
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("existing.txt");
        std::fs::write(&file, b"keep").unwrap();
        let host = Host {
            address: "127.0.0.1".into(),
            ..Host::default()
        };
        let client = SftpClient::new(host, crate::SshOptions::default()).with_timeouts(
            Duration::from_millis(800),
            Duration::from_millis(1500),
            Duration::from_secs(20),
        );
        assert_eq!(client.metadata_timeout, Duration::from_millis(800));
        assert_eq!(client.stall_timeout, Duration::from_millis(1500));
        assert_eq!(client.max_transfer_duration, Duration::from_secs(20));

        assert!(client.download("/remote.bin", Path::new("")).is_err());
        assert!(client.download("/remote.bin", dir.path()).is_err());
        assert!(
            client
                .download("/remote.bin", &dir.path().join("missing-parent/out.bin"))
                .is_err()
        );
        assert!(
            client
                .download("/remote.bin", &dir.path().join("trailing/"))
                .is_err()
        );
        assert!(client.upload_dir_into(&file, "/").is_err());
        assert!(client.upload_dir_into(Path::new("."), "/").is_err());

        let parts: Vec<_> = std::fs::read_dir(dir.path())
            .unwrap()
            .filter_map(|e| e.ok())
            .filter(|e| {
                e.file_name()
                    .to_string_lossy()
                    .starts_with(".qshell-download-")
            })
            .collect();
        assert!(parts.is_empty());
    }

    #[test]
    fn text_editor_payload_rejects_binary_non_utf8_and_oversized_files() {
        assert_eq!(validate_text_payload(b"hello\nworld", 64).unwrap(), "hello\nworld");
        assert!(validate_text_payload(b"hello\0world", 64).is_err());
        assert!(validate_text_payload(&[0xFF, 0xFE, 0x00], 64).is_err());
        assert!(validate_text_payload(b"too long", 4).is_err());

        let host = Host {
            address: "127.0.0.1".into(),
            ..Host::default()
        };
        let client = SftpClient::new(host, crate::SshOptions::default());
        assert!(client.read_text_file("/etc/hosts", 0).is_err());
        assert!(client.read_text_file("", 1024).is_err());
        assert!(client.write_text_file("bad\npath", "hi").is_err());
    }
}
