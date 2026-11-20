use crate::args::{Mode, connection_args, jump_policy};
use crate::process::{Capture, OwnedChild, batch_command};
use anyhow::{Context, Result, bail, ensure};
use core_model::Host;
use std::collections::HashSet;
use std::io::Write;
use std::path::Path;
use std::process::Stdio;
use std::thread;
use std::time::{Duration, Instant};

const OPERATION_TIMEOUT: Duration = Duration::from_secs(120);
const MAX_LISTING_BYTES: usize = 16 * 1024 * 1024;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RemoteEntry {
    pub name: String,
    pub is_dir: bool,
    pub size: Option<u64>,
}

/// Blocking OpenSSH SFTP batch client for key/agent authentication only.
/// Each operation uses a fresh process, a 15s connect timeout and a 120s total
/// deadline (including transfers). Use on a UI worker thread. No shell is used.
#[derive(Debug, Clone)]
pub struct SftpClient {
    host: Host,
    options: crate::SshOptions,
    cancel: Option<std::sync::Arc<std::sync::atomic::AtomicBool>>,
}

impl SftpClient {
    pub fn new(host: Host, options: crate::SshOptions) -> Self {
        Self {
            host,
            options,
            cancel: None,
        }
    }

    /// The flag is polled while the owned subprocess runs; setting it stops
    /// the whole process tree and fails the operation with "cancelled".
    pub fn cancellable(mut self, flag: std::sync::Arc<std::sync::atomic::AtomicBool>) -> Self {
        self.cancel = Some(flag);
        self
    }

    /// Lists one directory, including hidden entries, excluding . and ...
    /// Numeric OpenSSH long listings are parsed, never arbitrary shell output.
    /// Symlinks are not followed to infer is_dir. Ambiguous escaped/control or
    /// truncated names and non-UTF-8 output are rejected, not guessed.
    pub fn list(&self, remote: &str) -> Result<Vec<RemoteEntry>> {
        let cd = format!("cd {}", remote_operand(remote, false)?);
        let bytes = self.run(&[cd, "ls -lan".into()])?;
        parse_listing(std::str::from_utf8(&bytes).context("SFTP listing is not UTF-8")?)
    }

    /// Transfers one literal file; does not recursively download directories.
    /// Existing destination files may be overwritten by native sftp.
    pub fn download(&self, remote: &str, local: &Path) -> Result<()> {
        self.run(&[format!(
            "get {} {}",
            remote_operand(remote, true)?,
            local_operand(local, false)?
        )])?;
        Ok(())
    }

    pub fn upload(&self, local: &Path, remote: &str) -> Result<()> {
        self.run(&[format!(
            "put {} {}",
            local_operand(local, true)?,
            remote_operand(remote, false)?
        )])?;
        Ok(())
    }

    /// Recursively uploads a local directory; the remote target must not exist
    /// yet or native sftp nests the source inside it.
    pub fn upload_tree(&self, local: &Path, remote: &str) -> Result<()> {
        self.run(&[format!(
            "put -r {} {}",
            local_operand(local, true)?,
            remote_operand(remote, false)?
        )])?;
        Ok(())
    }

    /// Recursively downloads a remote directory into an existing local folder.
    pub fn download_tree(&self, remote: &str, local: &Path) -> Result<()> {
        self.run(&[format!(
            "get -r {} {}",
            remote_operand(remote, true)?,
            local_operand(local, false)?
        )])?;
        Ok(())
    }

    /// Creates one directory, not missing parents.
    pub fn mkdir(&self, path: &str) -> Result<()> {
        self.run(&[format!("mkdir {}", remote_operand(path, false)?)])?;
        Ok(())
    }

    pub fn rename(&self, from: &str, to: &str) -> Result<()> {
        self.run(&[format!(
            "rename {} {}",
            remote_operand(from, false)?,
            remote_operand(to, false)?
        )])?;
        Ok(())
    }

    /// Directory removal is nonrecursive and requires an empty directory.
    pub fn remove(&self, path: &str, is_dir: bool) -> Result<()> {
        let command = if is_dir { "rmdir" } else { "rm" };
        self.run(&[format!("{command} {}", remote_operand(path, !is_dir)?)])?;
        Ok(())
    }

    fn run(&self, commands: &[String]) -> Result<Vec<u8>> {
        let mut batch = String::new();
        for command in commands {
            // OpenSSH has an 8192-byte parser buffer and may expand quoted
            // glob escapes internally. Bound both input and expansion safely.
            ensure!(command.len() <= 4000, "SFTP command/path is too long");
            batch.push('@'); // suppress batch command echoes, not errors
            batch.push_str(command);
            batch.push('\n');
        }
        let policy = jump_policy(&self.host, Mode::Sftp, &self.options)?;
        let mut args = connection_args(&self.host, Mode::Sftp, policy.as_deref())?;
        self.options.apply(&mut args)?;
        let mut command = batch_command("sftp");
        command
            .args(args)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        let deadline = Instant::now() + OPERATION_TIMEOUT;
        // Declared after policy: the child is killed before its config is removed.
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
        let status = loop {
            if self
                .cancel
                .as_ref()
                .is_some_and(|flag| flag.load(std::sync::atomic::Ordering::Acquire))
            {
                child.stop().context("Stop cancelled SFTP process")?;
                bail!("SFTP operation cancelled");
            }
            let status = child.poll()?;
            if status.is_some()
                && stdout.is_finished()
                && stderr.is_finished()
                && writer.is_finished()
            {
                break status.unwrap();
            }
            if stdout.truncated() {
                child.stop()?;
                bail!("SFTP output exceeded 16 MiB: {}", stderr.text());
            }
            if Instant::now() >= deadline {
                child.stop().context("Stop timed-out SFTP process")?;
                bail!(
                    "SFTP operation timed out after {} seconds: {}",
                    OPERATION_TIMEOUT.as_secs(),
                    stderr.text()
                );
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
    let path = path.replace('\\', "/");
    quote_operand(&path, globbed)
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
        if let Some(total) = line.strip_prefix("total ") {
            if !total.is_empty() && total.bytes().all(|c| c.is_ascii_digit()) {
                continue;
            }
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
    for i in 1..permission_end {
        let valid = match (i - 1) % 3 {
            0 => matches!(mode[i], b'r' | b'-'),
            1 => matches!(mode[i], b'w' | b'-'),
            _ => matches!(mode[i], b'x' | b's' | b'S' | b't' | b'T' | b'-'),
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
}
