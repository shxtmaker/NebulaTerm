use crate::askpass::{AskpassSecret, AskpassSession};
use anyhow::{Context, Result, ensure};
use std::io::{ErrorKind, Read};
use std::process::{Child, Command, ExitStatus};
use std::sync::{Arc, Mutex, MutexGuard};
use std::thread::{self, JoinHandle};

pub(crate) fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
}

pub(crate) fn batch_command(program: &str) -> Command {
    let mut command = Command::new(program);
    command.env("SSH_ASKPASS_REQUIRE", "never");
    // Stable English date fields without forcing filenames to ASCII.
    command
        .env_remove("LC_ALL")
        .env("LC_TIME", "C")
        .env("LC_MESSAGES", "C");
    command
}

pub(crate) fn batch_command_with_askpass(
    program: &str,
    askpass: Option<&AskpassSecret>,
    expected_host: Option<&str>,
) -> Result<(Command, Option<AskpassSession>)> {
    let mut command = batch_command(program);
    let session = match askpass {
        Some(secret) => {
            let session = match expected_host {
                Some(host) => AskpassSession::start_for_host(secret, host)?,
                None => AskpassSession::start(secret)?,
            };
            session.apply_to_command(&mut command);
            Some(session)
        }
        None => None,
    };
    Ok((command, session))
}

/// Sole owner: never hand a child/kill handle to a reader or timeout thread.
pub(crate) struct OwnedChild {
    tree: proc_tree::TreeChild,
    status: Option<ExitStatus>,
}

impl OwnedChild {
    pub(crate) fn spawn(command: &mut Command) -> Result<Self> {
        Ok(Self {
            tree: proc_tree::TreeChild::spawn(command)?,
            status: None,
        })
    }

    pub(crate) fn child_mut(&mut self) -> &mut Child {
        self.tree.child_mut()
    }

    pub(crate) fn poll(&mut self) -> Result<Option<ExitStatus>> {
        if self.status.is_none() {
            self.status = self.tree.try_wait()?;
        }
        Ok(self.status)
    }

    pub(crate) fn stop(&mut self) -> Result<()> {
        self.tree.kill_tree()
    }

    pub(crate) fn io_bytes(&self) -> Option<u64> {
        self.tree.io_bytes()
    }
}

#[derive(Default)]
struct Captured {
    bytes: Vec<u8>,
    total: u64,
    truncated: bool,
    error: Option<String>,
}

/// Always drains the pipe, but bounds retained output. No reader owns a child.
pub(crate) struct Capture {
    data: Arc<Mutex<Captured>>,
    thread: Option<JoinHandle<()>>,
}

impl Capture {
    pub(crate) fn start(mut reader: impl Read + Send + 'static, limit: usize) -> Result<Self> {
        let data = Arc::new(Mutex::new(Captured::default()));
        let shared = Arc::clone(&data);
        let thread = thread::Builder::new()
            .name("ssh-output".into())
            .spawn(move || {
                let mut buffer = [0; 8192];
                loop {
                    match reader.read(&mut buffer) {
                        Ok(0) => break,
                        Ok(count) => {
                            let mut data = lock(&shared);
                            data.total = data.total.saturating_add(count as u64);
                            data.bytes.extend_from_slice(&buffer[..count]);
                            if data.bytes.len() > limit {
                                let excess = data.bytes.len() - limit;
                                data.bytes.drain(..excess);
                                data.truncated = true;
                            }
                        }
                        Err(error) if error.kind() == ErrorKind::Interrupted => continue,
                        Err(error) => {
                            lock(&shared).error = Some(error.to_string());
                            break;
                        }
                    }
                }
            })
            .context("Start output reader")?;
        Ok(Self {
            data,
            thread: Some(thread),
        })
    }

    pub(crate) fn is_finished(&self) -> bool {
        self.thread.as_ref().is_none_or(JoinHandle::is_finished)
    }

    pub(crate) fn truncated(&self) -> bool {
        lock(&self.data).truncated
    }

    pub(crate) fn total_bytes(&self) -> u64 {
        lock(&self.data).total
    }

    pub(crate) fn text(&self) -> String {
        let data = lock(&self.data);
        let mut text = String::new();
        if data.truncated {
            text.push_str("[earlier output truncated]\n");
        }
        text.push_str(&String::from_utf8_lossy(&data.bytes));
        if let Some(error) = &data.error {
            text.push_str(&format!("\n[output read error: {error}]"));
        }
        text
    }

    pub(crate) fn finish(&mut self) -> Result<Vec<u8>> {
        ensure!(self.is_finished(), "Output reader has not reached EOF");
        if let Some(thread) = self.thread.take() {
            thread
                .join()
                .map_err(|_| anyhow::anyhow!("Output reader panicked"))?;
        }
        let data = lock(&self.data);
        ensure!(data.error.is_none(), "Output read error: {:?}", data.error);
        ensure!(!data.truncated, "Output exceeded capture limit");
        Ok(data.bytes.clone())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Cursor;
    use std::time::{Duration, Instant};

    #[test]
    fn capture_bounds_output_and_retains_diagnostics() {
        let mut capture = Capture::start(Cursor::new(b"0123456789"), 4).unwrap();
        let deadline = Instant::now() + Duration::from_secs(2);
        while !capture.is_finished() {
            assert!(Instant::now() < deadline);
            thread::yield_now();
        }
        assert!(capture.text().ends_with("6789"));
        assert!(capture.truncated());
        assert_eq!(capture.total_bytes(), 10);
        assert!(capture.finish().is_err());
    }
}
