//! Isolated ProxyCommand jump-host helper for OpenSSH.
//!
//! When a host uses both `jump_host` and a saved destination password (`SSH_ASKPASS`),
//! OpenSSH `-J` would propagate `SSH_ASKPASS` and `BatchMode no` to the jump subprocess,
//! leaking the destination password to the jump host. Instead, we invoke our own helper
//! executable as `ProxyCommand` with zero user-controlled arguments, immediately strip
//! all `SSH_ASKPASS*` / `NEBULATERM_ASKPASS_*` variables, and spawn `ssh -W` against the
//! jump host with a jump-only policy enforcing `BatchMode yes` and disabling password auth.

use crate::args::{Mode, SshOptions, endpoint, jump_host, parse_jump_host, resolve_identity_file};
use crate::askpass;
use anyhow::{Context, Result, ensure};
use core_model::Host;
use portable_pty::CommandBuilder;
use std::ffi::OsString;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use tempfile::TempPath;

pub const ENV_JUMP_HELPER: &str = "NEBULATERM_JUMP_HELPER";
pub const ENV_JUMP_SPEC: &str = "NEBULATERM_JUMP_SPEC";
pub const ENV_JUMP_TARGET: &str = "NEBULATERM_JUMP_TARGET";
pub const ENV_JUMP_POLICY: &str = "NEBULATERM_JUMP_POLICY";
pub const ENV_JUMP_IDENTITY: &str = "NEBULATERM_JUMP_IDENTITY";

pub const JUMP_PROXY_ARG: &str = "--nebulaterm-jump-proxy";
pub const JUMP_PROXY_END_ARG: &str = "--";

/// Checks whether the current process was launched as an isolated `ProxyCommand` jump helper.
/// Must be checked before [`askpass::maybe_run_from_env`] because the outer `ssh` process
/// passes both `NEBULATERM_JUMP_HELPER` and `NEBULATERM_ASKPASS_HELPER` into its children;
/// only `ProxyCommand` passes the static two-argument marker `["--nebulaterm-jump-proxy", "--"]`.
pub fn maybe_run_from_env() -> Option<i32> {
    if std::env::var_os(ENV_JUMP_HELPER).as_deref() != Some("1".as_ref()) {
        return None;
    }
    let args: Vec<OsString> = std::env::args_os().skip(1).collect();
    if args.len() != 2 || args[0] != JUMP_PROXY_ARG || args[1] != JUMP_PROXY_END_ARG {
        return None;
    }
    match run_helper_from_env() {
        Ok(code) => Some(code),
        Err(error) => {
            eprintln!("nebulaterm jump proxy failed: {error:#}");
            Some(1)
        }
    }
}

/// Executes the isolated jump-host `ssh -W` helper using controlled environment variables.
pub fn run_helper_from_env() -> Result<i32> {
    let jump_spec = std::env::var(ENV_JUMP_SPEC).context("Missing jump host spec")?;
    let target = std::env::var(ENV_JUMP_TARGET).context("Missing jump target endpoint")?;
    let policy_path = PathBuf::from(
        std::env::var_os(ENV_JUMP_POLICY).context("Missing jump policy config path")?,
    );
    let identity_path = std::env::var_os(ENV_JUMP_IDENTITY)
        .filter(|v| !v.is_empty())
        .map(PathBuf::from);

    let mut command =
        build_jump_ssh_command(&jump_spec, &target, &policy_path, identity_path.as_deref())?;
    command
        .stdin(Stdio::inherit())
        .stdout(Stdio::inherit())
        .stderr(Stdio::inherit());

    let status = command
        .status()
        .context("Spawn isolated OpenSSH jump process")?;
    Ok(status.code().unwrap_or(1))
}

pub(crate) fn build_jump_ssh_command(
    jump_spec: &str,
    target: &str,
    policy_path: &Path,
    identity_path: Option<&Path>,
) -> Result<Command> {
    let parsed_jump = parse_jump_host(jump_spec)?;
    let validated_target = validate_jump_target(target)?;
    ensure!(
        policy_path.is_file(),
        "Jump policy file does not exist: {}",
        policy_path.display()
    );

    let mut command = Command::new("ssh");
    // 第一步彻底移除全部 Askpass 与自举环境变量，保证跳板子进程物理隔离、绝不触碰目的密码。
    for key in [
        "SSH_ASKPASS",
        "SSH_ASKPASS_REQUIRE",
        "DISPLAY",
        askpass::ENV_HELPER_FLAG,
        askpass::ENV_ADDR,
        askpass::ENV_TOKEN,
        askpass::ENV_EXPECTED_HOST,
        ENV_JUMP_HELPER,
        ENV_JUMP_SPEC,
        ENV_JUMP_TARGET,
        ENV_JUMP_POLICY,
        ENV_JUMP_IDENTITY,
    ] {
        command.env_remove(key);
    }
    command.env("SSH_ASKPASS_REQUIRE", "never");

    command.arg("-F").arg(policy_path);
    for opt in [
        "BatchMode=yes",
        "PasswordAuthentication=no",
        "KbdInteractiveAuthentication=no",
        "ControlMaster=no",
        "ControlPath=none",
        "ControlPersist=no",
        "PermitLocalCommand=no",
        "ClearAllForwardings=yes",
    ] {
        command.arg("-o").arg(opt);
    }
    if let Some(port) = parsed_jump.port {
        command.arg("-p").arg(port.to_string());
    }
    if let Some(user) = &parsed_jump.user {
        command.arg("-o").arg(format!("User={user}"));
    }
    if let Some(identity) = identity_path {
        command.arg("-i").arg(identity);
    }
    command.arg("-W").arg(validated_target);
    let ssh_dest = parsed_jump
        .host
        .strip_prefix('[')
        .and_then(|s| s.strip_suffix(']'))
        .unwrap_or(&parsed_jump.host);
    command.arg("--").arg(ssh_dest);

    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        const CREATE_NO_WINDOW: u32 = 0x0800_0000;
        command.creation_flags(CREATE_NO_WINDOW);
    }

    Ok(command)
}

fn validate_jump_target(target: &str) -> Result<String> {
    let (host_part, port_part) = target
        .rsplit_once(':')
        .context("Jump target must be in host:port format")?;
    ensure!(
        !port_part.is_empty() && port_part.bytes().all(|b| b.is_ascii_digit()),
        "Invalid jump target port"
    );
    let port: u16 = port_part.parse().context("Invalid jump target port")?;
    ensure!(port != 0, "Jump target port must be non-zero");
    let validated_host = endpoint(host_part)?;
    Ok(format!("{validated_host}:{port}"))
}

pub(crate) fn format_proxy_command_option(helper_path: &Path) -> Result<String> {
    let abs = std::path::absolute(helper_path).context("Resolve jump helper path")?;
    let path_str = abs
        .to_str()
        .context("Jump helper executable path must be valid UTF-8")?;
    ensure!(!path_str.is_empty(), "Jump helper path must not be empty");
    ensure!(
        !path_str.chars().any(char::is_control)
            && !path_str.chars().any(|c| matches!(
                c,
                '"' | '\'' | '`' | '$' | '&' | '|' | ';' | '<' | '>' | '(' | ')' | '!' | '%'
            )),
        "Jump helper executable path contains unsafe shell or OpenSSH characters: {path_str}"
    );
    Ok(format!(
        "ProxyCommand=\"{path_str}\" {JUMP_PROXY_ARG} {JUMP_PROXY_END_ARG}"
    ))
}

fn write_jump_only_policy(mode: Mode, options: &SshOptions) -> Result<TempPath> {
    let trust_options = options.policy_options()?;
    let mut file = tempfile::Builder::new()
        .prefix("ssh-jump-policy-")
        .suffix(".conf")
        .tempfile()?;
    writeln!(file, "Host *")?;
    let strict_host_key = if mode == Mode::Terminal { "ask" } else { "yes" };
    for line in [
        format!("StrictHostKeyChecking {strict_host_key}"),
        "BatchMode yes".into(),
        "PasswordAuthentication no".into(),
        "KbdInteractiveAuthentication no".into(),
        "ConnectTimeout 15".into(),
        "ConnectionAttempts 1".into(),
        "ServerAliveInterval 15".into(),
        "ServerAliveCountMax 3".into(),
        "ControlMaster no".into(),
        "ControlPath none".into(),
        "ControlPersist no".into(),
        "ForkAfterAuthentication no".into(),
        "PermitLocalCommand no".into(),
        "RemoteCommand none".into(),
    ] {
        writeln!(file, "    {line}")?;
    }
    for value in trust_options {
        writeln!(file, "    {}", value.replacen('=', " ", 1))?;
    }
    if options.known_hosts_file.is_none() {
        writeln!(file, "Include ~/.ssh/config")?;
    }
    file.flush()?;
    Ok(file.into_temp_path())
}

/// Prepared isolated `ProxyCommand` jump configuration and its owned temporary policy file.
pub(crate) struct JumpProxySetup {
    proxy_command_option: String,
    env_vars: Vec<(OsString, OsString)>,
    _policy: TempPath,
}

impl JumpProxySetup {
    pub(crate) fn prepare(
        host: &Host,
        mode: Mode,
        options: &SshOptions,
        askpass_enabled: bool,
    ) -> Result<Option<Self>> {
        if !askpass_enabled {
            return Ok(None);
        }
        let Some(raw_jump) = host.jump_host.as_deref() else {
            return Ok(None);
        };
        host.validate()?;
        let validated_jump = jump_host(raw_jump)?;
        let validated_target = format!("{}:{}", endpoint(&host.address)?, host.port);
        let helper_path = askpass::resolve_helper_executable()?;
        let proxy_command_option = format_proxy_command_option(&helper_path)?;
        let policy = write_jump_only_policy(mode, options)?;
        let mut env_vars = vec![
            (OsString::from(ENV_JUMP_HELPER), OsString::from("1")),
            (
                OsString::from(ENV_JUMP_SPEC),
                OsString::from(validated_jump),
            ),
            (
                OsString::from(ENV_JUMP_TARGET),
                OsString::from(validated_target),
            ),
            (
                OsString::from(ENV_JUMP_POLICY),
                policy.as_os_str().to_owned(),
            ),
        ];
        if let Some(identity) = &host.identity_file {
            let resolved = resolve_identity_file(identity)?;
            env_vars.push((OsString::from(ENV_JUMP_IDENTITY), resolved.into_os_string()));
        }
        #[cfg(unix)]
        {
            // OpenSSH 通过本地 SHELL 执行 ProxyCommand（`shell -c ...`）。
            // 在系统服务账号（如 `/usr/sbin/nologin`）或非 POSIX 登录 Shell（如 fish/csh）环境下，
            // 显式指定 POSIX `/bin/sh` 防止跳板 ProxyCommand 因 nologin 退出或语法不兼容而中断；
            // 该变量仅作用于本地 ssh 客户端，不影响远端登录 Shell。
            let posix_sh = if Path::new("/bin/sh").is_file() {
                "/bin/sh"
            } else {
                "/usr/bin/sh"
            };
            env_vars.push((OsString::from("SHELL"), OsString::from(posix_sh)));
        }
        Ok(Some(Self {
            proxy_command_option,
            env_vars,
            _policy: policy,
        }))
    }

    pub(crate) fn proxy_command_option(&self) -> &str {
        &self.proxy_command_option
    }

    pub(crate) fn apply_to_command(&self, command: &mut Command) {
        for (key, value) in &self.env_vars {
            command.env(key, value);
        }
    }

    pub(crate) fn apply_to_pty(&self, command: &mut CommandBuilder) {
        for (key, value) in &self.env_vars {
            command.env(key, value);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn proxy_command_formatter_quotes_spaces_and_rejects_shell_metacharacters() {
        let safe = Path::new(if cfg!(windows) {
            r"C:\Program Files\NebulaTerm\nebulaterm.exe"
        } else {
            "/opt/Nebula Term/nebulaterm"
        });
        let formatted = format_proxy_command_option(safe).unwrap();
        assert!(formatted.starts_with("ProxyCommand=\""));
        assert!(formatted.ends_with("\" --nebulaterm-jump-proxy --"));

        for bad in [
            "helper;id",
            "helper$(whoami)",
            "helper\"quoted",
            "helper%h",
            "helper&calc",
            "helper|cat",
            "helper\nnewline",
        ] {
            assert!(
                format_proxy_command_option(Path::new(bad)).is_err(),
                "expected rejection for {bad:?}"
            );
        }
    }

    #[test]
    fn jump_ssh_command_strips_askpass_and_enforces_batch_no_password() {
        let policy = write_jump_only_policy(Mode::Sftp, &SshOptions::default()).unwrap();
        let policy_text = std::fs::read_to_string(&policy).unwrap();
        assert!(policy_text.contains("BatchMode yes"));
        assert!(policy_text.contains("PasswordAuthentication no"));
        assert!(policy_text.contains("KbdInteractiveAuthentication no"));
        assert!(policy_text.contains("ControlMaster no"));
        assert!(policy_text.contains("PermitLocalCommand no"));

        let cmd =
            build_jump_ssh_command("ops@127.0.0.1:2222", "10.0.0.5:22", &policy, None).unwrap();
        let args: Vec<String> = cmd
            .get_args()
            .map(|a| a.to_string_lossy().into_owned())
            .collect();
        assert!(args.contains(&"BatchMode=yes".into()));
        assert!(args.contains(&"PasswordAuthentication=no".into()));
        assert!(args.contains(&"KbdInteractiveAuthentication=no".into()));
        assert!(args.windows(2).any(|w| w == ["-p", "2222"]));
        assert!(args.contains(&"User=ops".into()));
        assert!(args.windows(2).any(|w| w == ["-W", "10.0.0.5:22"]));
        assert_eq!(&args[args.len() - 2..], ["--", "127.0.0.1"]);

        let envs: Vec<(String, Option<String>)> = cmd
            .get_envs()
            .map(|(k, v)| {
                (
                    k.to_string_lossy().into_owned(),
                    v.map(|val| val.to_string_lossy().into_owned()),
                )
            })
            .collect();
        assert!(envs.contains(&("SSH_ASKPASS".into(), None)));
        assert!(envs.contains(&("DISPLAY".into(), None)));
        assert!(envs.contains(&(askpass::ENV_HELPER_FLAG.into(), None)));
        assert!(envs.contains(&(askpass::ENV_TOKEN.into(), None)));
        assert!(envs.contains(&("SSH_ASKPASS_REQUIRE".into(), Some("never".into()))));
    }

    #[test]
    fn jump_target_validation_supports_ipv4_ipv6_and_rejects_injection() {
        assert_eq!(
            validate_jump_target("127.0.0.1:2222").unwrap(),
            "127.0.0.1:2222"
        );
        assert_eq!(validate_jump_target("[::1]:22").unwrap(), "[::1]:22");
        assert!(validate_jump_target("127.0.0.1:0").is_err());
        assert!(validate_jump_target("-oProxyCommand=evil:22").is_err());
        assert!(validate_jump_target("host;id:22").is_err());
    }

    #[cfg(unix)]
    #[test]
    fn jump_proxy_setup_pins_posix_shell_for_openssh_proxy_command() {
        askpass::enable_self_helper();
        let host = Host {
            id: "h-jump".into(),
            label: "Jump Target".into(),
            address: "127.0.0.1".into(),
            port: 2222,
            username: "ops".into(),
            jump_host: Some("bastion@127.0.0.1:2200".into()),
            ..Host::default()
        };
        let setup = JumpProxySetup::prepare(&host, Mode::Terminal, &SshOptions::default(), true)
            .unwrap()
            .expect("askpass + jump_host must prepare JumpProxySetup");
        let shell_env = setup
            .env_vars
            .iter()
            .find(|(k, _)| k == "SHELL")
            .map(|(_, v)| v.to_string_lossy().into_owned());
        assert!(
            matches!(shell_env.as_deref(), Some("/bin/sh") | Some("/usr/bin/sh")),
            "expected POSIX sh for OpenSSH ProxyCommand, got {shell_env:?}"
        );
    }
}
