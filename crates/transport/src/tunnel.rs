use crate::args::{Mode, jump_policy_with_askpass, tunnel_args_with_proxy};
use crate::askpass::{AskpassSecret, AskpassSession};
use crate::jump_proxy::JumpProxySetup;
use crate::process::{Capture, OwnedChild, batch_command_with_askpass};
use anyhow::{Context, Result, bail};
use core_model::{Host, PortForward};
use std::collections::HashMap;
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
    _jump_proxy: Option<JumpProxySetup>,
    _askpass: Option<AskpassSession>,
    stopped: bool,
}

impl Tunnel {
    pub fn start(host: &Host, forward: &PortForward, options: &crate::SshOptions) -> Result<Self> {
        Self::start_with_askpass(host, forward, options, None)
    }

    pub fn start_with_askpass(
        host: &Host,
        forward: &PortForward,
        options: &crate::SshOptions,
        askpass: Option<&AskpassSecret>,
    ) -> Result<Self> {
        let askpass_enabled = askpass.is_some();
        tunnel_args_with_proxy(host, forward, None, askpass_enabled, None)?;
        let policy = jump_policy_with_askpass(host, Mode::Tunnel, options, askpass_enabled)?;
        let jump_proxy = JumpProxySetup::prepare(host, Mode::Tunnel, options, askpass_enabled)?;
        let mut args = tunnel_args_with_proxy(
            host,
            forward,
            policy.as_deref(),
            askpass_enabled,
            jump_proxy
                .as_ref()
                .map(JumpProxySetup::proxy_command_option),
        )?;
        options.apply(&mut args)?;
        let (mut command, askpass_session) =
            batch_command_with_askpass("ssh", askpass, Some(&host.address))?;
        if let Some(proxy) = &jump_proxy {
            proxy.apply_to_command(&mut command);
        }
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
            _jump_proxy: jump_proxy,
            _askpass: askpass_session,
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
        self._askpass.take();
        self.stopped = true;
        Ok(())
    }
}

impl Drop for Tunnel {
    fn drop(&mut self) {
        let _ = self.stop();
    }
}

/// Port forward binding configuration aligned with `core_model::PortForward.auto_start`.
#[derive(Debug, Clone, PartialEq)]
pub struct TunnelBinding {
    pub forward: PortForward,
    pub auto_start: bool,
}

impl From<PortForward> for TunnelBinding {
    fn from(forward: PortForward) -> Self {
        let auto_start = forward.auto_start;
        Self {
            forward,
            auto_start,
        }
    }
}

impl From<&PortForward> for TunnelBinding {
    fn from(forward: &PortForward) -> Self {
        Self {
            forward: forward.clone(),
            auto_start: forward.auto_start,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TunnelStatus {
    pub forward_id: String,
    pub host_id: String,
    pub active: bool,
    pub last_error: Option<String>,
}

struct ManagedTunnel {
    host_id: String,
    forward_id: String,
    tunnel: Tunnel,
}

/// Manages active SSH tunnels and host-bound auto-start/auto-stop lifecycles.
#[derive(Default)]
pub struct TunnelManager {
    tunnels: HashMap<String, ManagedTunnel>,
}

impl TunnelManager {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn bound_forward_ids_for_host<'a>(
        host_id: &str,
        bindings: &'a [TunnelBinding],
    ) -> Vec<&'a str> {
        bindings
            .iter()
            .filter(|b| b.auto_start && b.forward.host_id == host_id)
            .map(|b| b.forward.id.as_str())
            .collect()
    }

    pub fn start_tunnel(
        &mut self,
        host: &Host,
        forward: &PortForward,
        options: &crate::SshOptions,
        askpass: Option<&AskpassSecret>,
    ) -> Result<()> {
        if let Some(existing) = self.tunnels.get_mut(&forward.id) {
            if matches!(existing.tunnel.is_running(), Ok(true)) {
                return Ok(());
            }
            let _ = existing.tunnel.stop();
            self.tunnels.remove(&forward.id);
        }
        let tunnel = Tunnel::start_with_askpass(host, forward, options, askpass)?;
        self.tunnels.insert(
            forward.id.clone(),
            ManagedTunnel {
                host_id: host.id.clone(),
                forward_id: forward.id.clone(),
                tunnel,
            },
        );
        Ok(())
    }

    pub fn stop_tunnel(&mut self, forward_id: &str) -> Result<bool> {
        let Some(mut entry) = self.tunnels.remove(forward_id) else {
            return Ok(false);
        };
        entry.tunnel.stop()?;
        Ok(true)
    }

    /// Starts all tunnels in `bindings` that belong to `host.id` and have `auto_start = true`.
    pub fn start_bound_tunnels(
        &mut self,
        host: &Host,
        bindings: &[TunnelBinding],
        options: &crate::SshOptions,
        askpass: Option<&AskpassSecret>,
    ) -> Vec<(String, Result<()>)> {
        let mut results = Vec::new();
        for binding in bindings {
            if !binding.auto_start || binding.forward.host_id != host.id {
                continue;
            }
            let id = binding.forward.id.clone();
            let res = self.start_tunnel(host, &binding.forward, options, askpass);
            results.push((id, res));
        }
        results
    }

    /// Starts all `core_model::PortForward` entries belonging to `host.id` with `auto_start = true`.
    pub fn start_auto_tunnels(
        &mut self,
        host: &Host,
        forwards: &[PortForward],
        options: &crate::SshOptions,
        askpass: Option<&AskpassSecret>,
    ) -> Vec<(String, Result<()>)> {
        let mut results = Vec::new();
        for forward in forwards {
            if !forward.auto_start || forward.host_id != host.id {
                continue;
            }
            let id = forward.id.clone();
            let res = self.start_tunnel(host, forward, options, askpass);
            results.push((id, res));
        }
        results
    }

    /// Stops all active tunnels bound to `host_id`.
    pub fn stop_bound_tunnels(&mut self, host_id: &str) -> Vec<(String, Result<()>)> {
        let ids: Vec<String> = self
            .tunnels
            .values()
            .filter(|t| t.host_id == host_id)
            .map(|t| t.forward_id.clone())
            .collect();
        let mut results = Vec::new();
        for id in ids {
            if let Some(mut entry) = self.tunnels.remove(&id) {
                results.push((id, entry.tunnel.stop()));
            }
        }
        results
    }

    pub fn stop_all(&mut self) -> Vec<(String, Result<()>)> {
        let ids: Vec<String> = self.tunnels.keys().cloned().collect();
        let mut results = Vec::new();
        for id in ids {
            if let Some(mut entry) = self.tunnels.remove(&id) {
                results.push((id, entry.tunnel.stop()));
            }
        }
        results
    }

    pub fn status(&mut self, forward_id: &str) -> Option<TunnelStatus> {
        let entry = self.tunnels.get_mut(forward_id)?;
        let (active, last_error) = match entry.tunnel.is_running() {
            Ok(running) => (running, None),
            Err(err) => (false, Some(err.to_string())),
        };
        Some(TunnelStatus {
            forward_id: entry.forward_id.clone(),
            host_id: entry.host_id.clone(),
            active,
            last_error,
        })
    }

    pub fn active_statuses(&mut self) -> Vec<TunnelStatus> {
        let ids: Vec<String> = self.tunnels.keys().cloned().collect();
        let mut out = Vec::with_capacity(ids.len());
        for id in ids {
            if let Some(status) = self.status(&id) {
                out.push(status);
            }
        }
        out
    }

    pub fn bound_statuses_for_host(&mut self, host_id: &str) -> Vec<TunnelStatus> {
        let ids: Vec<String> = self
            .tunnels
            .values()
            .filter(|t| t.host_id == host_id)
            .map(|t| t.forward_id.clone())
            .collect();
        let mut out = Vec::with_capacity(ids.len());
        for id in ids {
            if let Some(status) = self.status(&id) {
                out.push(status);
            }
        }
        out
    }

    pub fn is_active(&mut self, forward_id: &str) -> bool {
        self.status(forward_id).is_some_and(|s| s.active)
    }

    pub fn output(&self, forward_id: &str) -> Option<String> {
        self.tunnels.get(forward_id).map(|e| e.tunnel.output())
    }
}

impl Drop for TunnelManager {
    fn drop(&mut self) {
        let _ = self.stop_all();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use core_model::ForwardKind;

    fn sample_forward(id: &str, host_id: &str, auto_start: bool) -> PortForward {
        PortForward {
            id: id.into(),
            name: format!("fwd-{id}"),
            host_id: host_id.into(),
            kind: ForwardKind::Local,
            bind_port: 8080,
            target_address: "127.0.0.1".into(),
            target_port: 80,
            auto_start,
        }
    }

    #[test]
    fn tunnel_binding_filters_by_host_id_and_auto_start() {
        let forwards = vec![
            sample_forward("f1", "host-a", true),
            sample_forward("f2", "host-a", false),
            sample_forward("f3", "host-b", true),
        ];
        let bindings: Vec<TunnelBinding> = forwards.iter().map(TunnelBinding::from).collect();
        assert_eq!(
            TunnelManager::bound_forward_ids_for_host("host-a", &bindings),
            vec!["f1"]
        );
        assert_eq!(
            TunnelManager::bound_forward_ids_for_host("host-b", &bindings),
            vec!["f3"]
        );

        let mut mgr = TunnelManager::new();
        assert!(!mgr.is_active("f1"));
        assert!(mgr.status("f1").is_none());
        assert!(!mgr.stop_tunnel("f1").unwrap());
        assert!(mgr.stop_bound_tunnels("host-a").is_empty());

        let mut bad_host = Host {
            id: "host-a".into(),
            label: "Bad".into(),
            address: "-bad".into(),
            ..Host::default()
        };
        let res =
            mgr.start_bound_tunnels(&bad_host, &bindings, &crate::SshOptions::default(), None);
        assert_eq!(res.len(), 1);
        assert_eq!(res[0].0, "f1");
        assert!(res[0].1.is_err());

        let res_auto =
            mgr.start_auto_tunnels(&bad_host, &forwards, &crate::SshOptions::default(), None);
        assert_eq!(res_auto.len(), 1);
        assert_eq!(res_auto[0].0, "f1");
        assert!(res_auto[0].1.is_err());

        bad_host.id = "host-c".into();
        let res_empty =
            mgr.start_bound_tunnels(&bad_host, &bindings, &crate::SshOptions::default(), None);
        assert!(res_empty.is_empty());
    }
}
