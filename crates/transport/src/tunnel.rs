use crate::args::{Mode, jump_policy, tunnel_args};
use crate::process::{Capture, OwnedChild, batch_command};
use anyhow::{Context, Result, bail};
use core_model::{Host, PortForward};
use std::process::Stdio;
use tempfile::TempPath;

/// An owned native SSH forwarding process. A live process is not a readiness
/// probe: authentication/listener failures may be reported after start returns.
/// Remote forwarding requests loopback; the server's GatewayPorts policy can
/// override the requested bind address and must also be configured securely.
pub struct Tunnel {
    child: OwnedChild,
    stderr: Capture,
    _policy: Option<TempPath>,
    stopped: bool,
}

impl Tunnel {
    pub fn start(host: &Host, forward: &PortForward, options: &crate::SshOptions) -> Result<Self> {
        tunnel_args(host, forward, None)?;
        let policy = jump_policy(host, Mode::Tunnel, options)?;
        let mut args = tunnel_args(host, forward, policy.as_deref())?;
        options.apply(&mut args)?;
        let mut command = batch_command("ssh");
        command
            .args(args)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::piped());
        let mut child = OwnedChild::spawn(&mut command)
            .context("Start SSH tunnel; OpenSSH ssh must be installed")?;
        let stderr = Capture::start(
            child
                .child_mut()
                .stderr
                .take()
                .context("Open tunnel stderr")?,
            64 * 1024,
        )?;
        Ok(Self {
            child,
            stderr,
            _policy: policy,
            stopped: false,
        })
    }

    /// Returns an error with diagnostics for an unsuccessful exit. Does not
    /// open sockets, scan ports, or initiate another connection.
    pub fn is_running(&mut self) -> Result<bool> {
        if self.stopped {
            return Ok(false);
        }
        match self.child.poll()? {
            None => Ok(true),
            Some(status) if status.success() => Ok(false),
            Some(status) => bail!("SSH tunnel exited ({status}): {}", self.output()),
        }
    }

    /// Latest stderr, including authentication/host-key/listener failures.
    /// Retains the last 64 KiB and remains accessible after stop or failure.
    pub fn output(&self) -> String {
        self.stderr.text()
    }

    pub fn stop(&mut self) -> Result<()> {
        self.child.stop()?;
        self.stopped = true;
        Ok(())
    }
}

impl Drop for Tunnel {
    fn drop(&mut self) {
        let _ = self.stop();
    }
}
