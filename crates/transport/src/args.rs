use anyhow::{Context, Result, ensure};
use core_model::{ForwardKind, Host, PortForward};
use std::ffi::OsString;
use std::io::Write;
use std::net::Ipv6Addr;
use std::path::Path;
use tempfile::TempPath;

#[derive(Debug, Clone, Default)]
pub struct SshOptions {
    pub known_hosts_file: Option<std::path::PathBuf>,
}

impl SshOptions {
    pub(crate) fn policy_options(&self) -> Result<Vec<String>> {
        let Some(path) = &self.known_hosts_file else {
            return Ok(Vec::new());
        };
        let path = std::path::absolute(path).context("Resolve known-hosts path")?;
        let path = path
            .to_str()
            .context("Known-hosts path must be valid UTF-8")?;
        ensure!(
            !path.chars().any(char::is_control) && !path.contains('"') && !path.contains("${"),
            "Known-hosts path contains unsupported characters"
        );
        #[cfg(windows)]
        let path = path.replace('\\', "/");
        Ok(vec![
            format!("UserKnownHostsFile=\"{}\"", path.replace('%', "%%")),
            "GlobalKnownHostsFile=none".into(),
        ])
    }

    pub(crate) fn apply(&self, args: &mut Vec<OsString>) -> Result<()> {
        let options = self.policy_options()?;
        let mut additional = Vec::new();
        for value in options {
            option(&mut additional, value);
        }
        let before_destination = args.len() - 2;
        args.splice(before_destination..before_destination, additional);
        Ok(())
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum Mode {
    Terminal,
    Tunnel,
    Sftp,
    Exec,
}

fn option(args: &mut Vec<OsString>, value: impl Into<OsString>) {
    args.push("-o".into());
    args.push(value.into());
}

// In addition to core validation, reject malformed bracket/port syntax and
// percent expansion tokens. Percent signs are only accepted as IPv6 zone IDs.
pub(crate) fn endpoint(value: &str) -> Result<String> {
    core_model::validate_endpoint(value)?;
    let value = if value.starts_with('[') {
        let inner = value
            .strip_prefix('[')
            .and_then(|s| s.strip_suffix(']'))
            .context("Unbalanced IPv6 brackets")?;
        ensure!(inner.contains(':'), "Brackets require an IPv6 address");
        inner
    } else {
        value
    };
    if value.contains(':') {
        let (ip, zone) = value
            .split_once('%')
            .map_or((value, None), |(ip, zone)| (ip, Some(zone)));
        ip.parse::<Ipv6Addr>().context("Invalid IPv6 address")?;
        if let Some(zone) = zone {
            ensure!(
                !zone.is_empty()
                    && zone
                        .chars()
                        .all(|c| c.is_ascii_alphanumeric() || "._-".contains(c)),
                "Invalid IPv6 zone ID"
            );
        }
        Ok(format!("[{value}]"))
    } else {
        ensure!(
            value
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || "._-".contains(c)),
            "Invalid hostname"
        );
        ensure!(
            !value.is_empty() && !value.starts_with('-'),
            "Invalid hostname"
        );
        Ok(value.to_owned())
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct ParsedJumpHost {
    pub(crate) user: Option<String>,
    pub(crate) host: String,
    pub(crate) port: Option<u16>,
}

pub(crate) fn parse_jump_host(value: &str) -> Result<ParsedJumpHost> {
    let (user, address) = match value.split_once('@') {
        Some((user, address)) => {
            ensure!(
                !user.is_empty()
                    && !user.starts_with('-')
                    && user
                        .chars()
                        .all(|c| c.is_ascii_alphanumeric() || "._-".contains(c)),
                "Invalid jump username"
            );
            (Some(user.to_owned()), address)
        }
        None => (None, value),
    };
    let (address, port) = if address.starts_with('[') {
        let end = address.find(']').context("Unbalanced jump IPv6 brackets")?;
        let suffix = &address[end + 1..];
        let port = if suffix.is_empty() {
            None
        } else {
            Some(suffix.strip_prefix(':').context("Invalid jump port")?)
        };
        (&address[..=end], port)
    } else {
        ensure!(
            address.matches(':').count() <= 1,
            "Bracket IPv6 jump hosts, e.g. user@[::1]:22"
        );
        address
            .split_once(':')
            .map_or((address, None), |(a, p)| (a, Some(p)))
    };
    let host = endpoint(address)?;
    let port = match port {
        Some(port) => {
            ensure!(
                !port.is_empty() && port.bytes().all(|c| c.is_ascii_digit()),
                "Invalid jump port"
            );
            let port: u16 = port.parse().context("Invalid jump port")?;
            ensure!(port != 0, "Invalid jump port");
            Some(port)
        }
        None => None,
    };
    Ok(ParsedJumpHost { user, host, port })
}

pub(crate) fn jump_host(value: &str) -> Result<String> {
    let parsed = parse_jump_host(value)?;
    let user = parsed.user.map_or_else(String::new, |u| format!("{u}@"));
    let port = parsed.port.map_or_else(String::new, |p| format!(":{p}"));
    Ok(format!("{user}{}{port}", parsed.host))
}

pub(crate) fn resolve_identity_file(identity: &Path) -> Result<std::path::PathBuf> {
    if let Ok(relative) = identity.strip_prefix("~") {
        let home = std::env::var_os("USERPROFILE")
            .or_else(|| std::env::var_os("HOME"))
            .context("Cannot resolve home directory for the identity file")?;
        Ok(std::path::PathBuf::from(home).join(relative))
    } else {
        std::path::absolute(identity).context("Resolve identity file path")
    }
}

#[cfg(test)]
pub(crate) fn connection_args(
    host: &Host,
    mode: Mode,
    policy: Option<&Path>,
) -> Result<Vec<OsString>> {
    connection_args_with_options(host, mode, policy, false)
}

pub(crate) fn connection_args_with_options(
    host: &Host,
    mode: Mode,
    policy: Option<&Path>,
    askpass_enabled: bool,
) -> Result<Vec<OsString>> {
    connection_args_with_proxy(host, mode, policy, askpass_enabled, None)
}

pub(crate) fn connection_args_with_proxy(
    host: &Host,
    mode: Mode,
    policy: Option<&Path>,
    askpass_enabled: bool,
    proxy_command_option: Option<&str>,
) -> Result<Vec<OsString>> {
    host.validate()?;
    let address = endpoint(&host.address)?;
    let mut args = Vec::new();
    if let Some(policy) = policy {
        args.extend([OsString::from("-F"), policy.as_os_str().to_owned()]);
    }
    let interactive = mode == Mode::Terminal;
    for value in policy_options(interactive, askpass_enabled) {
        option(&mut args, value);
    }
    // Never reuse/detach a multiplexed process: this owner must own its child.
    if mode != Mode::Tunnel {
        option(&mut args, "ClearAllForwardings=yes");
    }
    args.extend([
        OsString::from(if mode == Mode::Sftp { "-P" } else { "-p" }),
        host.port.to_string().into(),
    ]);
    // User is an option argument, never shell text or part of a remote command.
    if !host.username.is_empty() {
        option(&mut args, format!("User={}", host.username));
    }
    if let Some(identity) = &host.identity_file {
        // Resolve relative keys before portable-pty changes to the user's home.
        let identity = resolve_identity_file(identity)?;
        args.extend([OsString::from("-i"), identity.into_os_string()]);
        option(&mut args, "IdentitiesOnly=yes");
    }
    if let Some(proxy_opt) = proxy_command_option {
        // R03: 启用目的密码 Askpass 且存在跳板机时改用物理隔离的自举 ProxyCommand，不再传 -J。
        option(&mut args, proxy_opt);
    } else if let Some(jump) = &host.jump_host {
        args.extend([OsString::from("-J"), jump_host(jump)?.into()]);
    }
    match mode {
        Mode::Terminal => args.push("-tt".into()),
        Mode::Tunnel => {
            args.extend([OsString::from("-N"), OsString::from("-T")]);
            option(&mut args, "ExitOnForwardFailure=yes");
            option(&mut args, "GatewayPorts=no");
        }
        Mode::Sftp => args.extend([OsString::from("-b"), OsString::from("-")]),
        Mode::Exec => args.push("-T".into()),
    }
    args.push("--".into());
    args.push(address.into());
    Ok(args)
}

fn policy_options(interactive: bool, askpass_enabled: bool) -> Vec<&'static str> {
    vec![
        if interactive {
            "StrictHostKeyChecking=ask"
        } else {
            "StrictHostKeyChecking=yes"
        },
        if interactive || askpass_enabled {
            "BatchMode=no"
        } else {
            "BatchMode=yes"
        },
        "ConnectTimeout=15",
        "ConnectionAttempts=1",
        "ServerAliveInterval=15",
        "ServerAliveCountMax=3",
        "ControlMaster=no",
        "ControlPath=none",
        "ControlPersist=no",
        "ForkAfterAuthentication=no",
        "PermitLocalCommand=no",
        "RemoteCommand=none",
    ]
}

// OpenSSH propagates -F to its internally spawned -J process, but not -o.
// Keep policy before the trusted user config (OpenSSH uses first value wins).
// Never change known_hosts, disable verification, or embed host data in config.
#[cfg(test)]
pub(crate) fn jump_policy(
    host: &Host,
    mode: Mode,
    options: &SshOptions,
) -> Result<Option<TempPath>> {
    jump_policy_with_askpass(host, mode, options, false)
}

pub(crate) fn jump_policy_with_askpass(
    host: &Host,
    mode: Mode,
    options: &SshOptions,
    askpass_enabled: bool,
) -> Result<Option<TempPath>> {
    // Validate *before* any file creation or child spawn.
    connection_args_with_options(host, mode, None, askpass_enabled)?;
    let trust_options = options.policy_options()?;
    if host.jump_host.is_none() && options.known_hosts_file.is_none() {
        return Ok(None);
    }
    let mut file = tempfile::Builder::new()
        .prefix("ssh-transport-")
        .suffix(".conf")
        .tempfile()?;
    writeln!(file, "Host *")?;
    for value in policy_options(mode == Mode::Terminal, askpass_enabled) {
        writeln!(file, "    {}", value.replace('=', " "))?;
    }
    for value in trust_options {
        writeln!(file, "    {}", value.replacen('=', " ", 1))?;
    }
    if options.known_hosts_file.is_none() {
        writeln!(file, "Include ~/.ssh/config")?;
    }
    file.flush()?;
    // Native Windows OpenSSH must not contend with the creator's open handle.
    Ok(Some(file.into_temp_path()))
}

#[cfg(test)]
pub(crate) fn tunnel_args(
    host: &Host,
    forward: &PortForward,
    policy: Option<&Path>,
) -> Result<Vec<OsString>> {
    tunnel_args_with_askpass(host, forward, policy, false)
}

#[cfg(test)]
pub(crate) fn tunnel_args_with_askpass(
    host: &Host,
    forward: &PortForward,
    policy: Option<&Path>,
    askpass_enabled: bool,
) -> Result<Vec<OsString>> {
    tunnel_args_with_proxy(host, forward, policy, askpass_enabled, None)
}

pub(crate) fn tunnel_args_with_proxy(
    host: &Host,
    forward: &PortForward,
    policy: Option<&Path>,
    askpass_enabled: bool,
    proxy_command_option: Option<&str>,
) -> Result<Vec<OsString>> {
    forward.validate()?;
    ensure!(
        forward.host_id == host.id,
        "Port forward belongs to a different host"
    );
    let mut args = connection_args_with_proxy(
        host,
        Mode::Tunnel,
        policy,
        askpass_enabled,
        proxy_command_option,
    )?;
    let (flag, spec) = match forward.kind {
        ForwardKind::Dynamic => ("-D", format!("127.0.0.1:{}", forward.bind_port)),
        ForwardKind::Local | ForwardKind::Remote => {
            let target = endpoint(&forward.target_address)?;
            (
                if forward.kind == ForwardKind::Local {
                    "-L"
                } else {
                    "-R"
                },
                format!(
                    "127.0.0.1:{}:{target}:{}",
                    forward.bind_port, forward.target_port
                ),
            )
        }
    };
    let end = args.len() - 2;
    args.splice(end..end, [OsString::from(flag), spec.into()]);
    Ok(args)
}

#[cfg(test)]
mod tests {
    use super::*;

    pub(super) fn host() -> Host {
        Host {
            label: "Test".into(),
            address: "example.test".into(),
            ..Host::default()
        }
    }

    #[test]
    fn injection_and_malformed_endpoints_are_rejected() {
        for address in [
            "-oProxyCommand=evil",
            "x;id",
            "$(id)",
            "x\ny",
            "x\0y",
            "user@host",
            "host:22",
            "[::1",
            "[example.test]",
            "host%h",
        ] {
            assert!(
                connection_args(
                    &Host {
                        address: address.into(),
                        ..host()
                    },
                    Mode::Terminal,
                    None
                )
                .is_err(),
                "{address}"
            );
        }
        for username in ["-root", "a b", "x\n-oProxyCommand=id", "a@b"] {
            assert!(
                connection_args(
                    &Host {
                        username: username.into(),
                        ..host()
                    },
                    Mode::Terminal,
                    None
                )
                .is_err()
            );
        }
        for jump in [
            "-oProxyCommand=id",
            "u@-host",
            "u@@host",
            "host;id",
            "host:0",
            "host:65536",
            "::1",
            "[::1]:bad",
            "[::1]junk",
        ] {
            assert!(
                connection_args(
                    &Host {
                        jump_host: Some(jump.into()),
                        ..host()
                    },
                    Mode::Sftp,
                    None
                )
                .is_err(),
                "{jump}"
            );
        }
    }

    #[test]
    fn ipv6_identity_and_jump_remain_single_arguments() {
        let host = Host {
            address: "fe80::1%eth0".into(),
            port: 2222,
            identity_file: Some("keys/key with spaces;literal".into()),
            jump_host: Some("alice@[2001:db8::2]:2200".into()),
            ..host()
        };
        let args = connection_args(&host, Mode::Terminal, None).unwrap();
        assert_eq!(args.last().unwrap(), "[fe80::1%eth0]");
        assert!(args.windows(2).any(|a| a
            == [
                OsString::from("-J"),
                OsString::from("alice@[2001:db8::2]:2200")
            ]));
        let key = args.iter().position(|a| a == "-i").unwrap();
        assert_eq!(
            args[key + 1],
            std::path::absolute(host.identity_file.unwrap())
                .unwrap()
                .into_os_string()
        );
        assert!(args.contains(&OsString::from("StrictHostKeyChecking=ask")));
        assert!(args.contains(&OsString::from("BatchMode=no")));
        assert_eq!(endpoint("[::1]").unwrap(), "[::1]");
    }

    #[test]
    fn tilde_identity_paths_expand_only_the_home_component() {
        let host = Host {
            identity_file: Some("~/.ssh/id test".into()),
            ..host()
        };
        let args = connection_args(&host, Mode::Terminal, None).unwrap();
        let index = args.iter().position(|arg| arg == "-i").unwrap();
        let home = std::env::var_os("USERPROFILE")
            .or_else(|| std::env::var_os("HOME"))
            .unwrap();
        assert_eq!(
            args[index + 1],
            std::path::PathBuf::from(home)
                .join(".ssh/id test")
                .into_os_string()
        );
    }

    #[test]
    fn sftp_is_batch_strict_and_has_separate_port() {
        let args = connection_args(&host(), Mode::Sftp, None).unwrap();
        for value in [
            "-P",
            "-b",
            "StrictHostKeyChecking=yes",
            "BatchMode=yes",
            "ConnectTimeout=15",
        ] {
            assert!(args.contains(&OsString::from(value)));
        }
        assert_eq!(args[args.len() - 2], "--");
    }

    #[test]
    fn every_forward_kind_binds_loopback() {
        let host = host();
        let mut forward = PortForward {
            id: "f".into(),
            name: "Forward".into(),
            host_id: host.id.clone(),
            kind: ForwardKind::Local,
            bind_port: 8080,
            target_address: "::1".into(),
            target_port: 80,
            auto_start: false,
        };
        for (kind, flag, spec) in [
            (ForwardKind::Local, "-L", "127.0.0.1:8080:[::1]:80"),
            (ForwardKind::Remote, "-R", "127.0.0.1:8080:[::1]:80"),
            (ForwardKind::Dynamic, "-D", "127.0.0.1:8080"),
        ] {
            forward.kind = kind;
            let args = tunnel_args(&host, &forward, None).unwrap();
            let flag_index = args.iter().position(|a| a == flag).unwrap();
            assert_eq!(args[flag_index + 1], spec);
            for value in [
                "-N",
                "-T",
                "StrictHostKeyChecking=yes",
                "ExitOnForwardFailure=yes",
                "BatchMode=yes",
                "GatewayPorts=no",
            ] {
                assert!(args.contains(&OsString::from(value)));
            }
        }
        forward.bind_port = 0;
        assert!(tunnel_args(&host, &forward, None).is_err());
        forward.bind_port = 8080;
        forward.host_id = "wrong".into();
        assert!(tunnel_args(&host, &forward, None).is_err());
    }

    #[test]
    fn isolated_known_hosts_are_quoted_without_mutating_the_file() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("trust space").join("known_hosts");
        let options = SshOptions {
            known_hosts_file: Some(path.clone()),
        };
        let mut args = connection_args(&host(), Mode::Sftp, None).unwrap();
        options.apply(&mut args).unwrap();
        assert!(!path.exists());
        let policy = jump_policy(&host(), Mode::Sftp, &options).unwrap().unwrap();
        let contents = std::fs::read_to_string(&*policy).unwrap();
        assert!(!contents.contains("Include"));
        assert!(contents.contains("GlobalKnownHostsFile none"));
        let strings: Vec<_> = args.iter().map(|value| value.to_string_lossy()).collect();
        assert!(strings.iter().any(
            |value| value.starts_with("UserKnownHostsFile=\"") && value.contains("trust space")
        ));
        assert!(
            strings
                .iter()
                .any(|value| value == "GlobalKnownHostsFile=none")
        );
        assert_eq!(args[args.len() - 2], "--");
        assert!(
            SshOptions {
                known_hosts_file: Some("bad\"path".into())
            }
            .policy_options()
            .is_err()
        );
    }

    #[test]
    fn inherited_jump_policy_precedes_user_config() {
        let host = Host {
            jump_host: Some("bastion.test".into()),
            ..host()
        };
        let file = jump_policy(&host, Mode::Sftp, &SshOptions::default())
            .unwrap()
            .unwrap();
        let text = std::fs::read_to_string(&*file).unwrap();
        assert!(text.starts_with("Host *\n    StrictHostKeyChecking yes\n    BatchMode yes\n"));
        assert!(text.ends_with("Include ~/.ssh/config\n"));
        let args = connection_args(&host, Mode::Sftp, Some(&*file)).unwrap();
        assert_eq!(args[0], "-F");
        assert_eq!(args[1], file.as_os_str());
    }

    #[test]
    fn empty_username_omits_user_option_and_explicit_username_sets_it() {
        let unspecified = host();
        assert!(unspecified.username.is_empty());
        for mode in [Mode::Terminal, Mode::Tunnel, Mode::Sftp] {
            let args = connection_args(&unspecified, mode, None).unwrap();
            assert!(
                !args
                    .iter()
                    .any(|arg| arg.to_string_lossy().starts_with("User=")),
                "Empty username should omit User= option"
            );
        }

        let explicit = Host {
            username: "deploy".into(),
            ..host()
        };
        let args = connection_args(&explicit, Mode::Terminal, None).unwrap();
        assert!(args.windows(2).any(|pair| pair == ["-o", "User=deploy"]));
    }

    #[test]
    fn askpass_enables_batch_mode_no_without_relaxing_host_key_checking() {
        for mode in [Mode::Sftp, Mode::Tunnel, Mode::Exec] {
            let args = connection_args_with_options(&host(), mode, None, true).unwrap();
            assert!(args.contains(&OsString::from("BatchMode=no")));
            assert!(args.contains(&OsString::from("StrictHostKeyChecking=yes")));
            assert!(
                !args
                    .iter()
                    .any(|arg| arg.to_string_lossy().contains("secret"))
            );
        }
        let exec_args = connection_args_with_options(&host(), Mode::Exec, None, false).unwrap();
        assert!(exec_args.contains(&OsString::from("-T")));
        assert!(exec_args.contains(&OsString::from("BatchMode=yes")));
    }
}
