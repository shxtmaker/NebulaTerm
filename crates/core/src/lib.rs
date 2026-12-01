use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};
use thiserror::Error;
use uuid::Uuid;

pub mod i18n;

#[derive(Debug, Error, PartialEq)]
#[error("{0}")]
pub struct ValidationError(pub String);

pub fn new_id() -> String {
    Uuid::new_v4().to_string()
}

fn is_false(value: &bool) -> bool {
    !*value
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, Default)]
pub enum HostProtocol {
    #[default]
    Ssh,
    Telnet,
    Serial,
    Rdp,
}

impl HostProtocol {
    pub fn default_port(self) -> u16 {
        match self {
            Self::Ssh => 22,
            Self::Telnet => 23,
            Self::Serial => 0,
            Self::Rdp => 3389,
        }
    }

    pub fn label(self) -> &'static str {
        match self {
            Self::Ssh => "SSH",
            Self::Telnet => "Telnet",
            Self::Serial => "Serial",
            Self::Rdp => "RDP",
        }
    }

    pub fn requires_network_endpoint(self) -> bool {
        !matches!(self, Self::Serial)
    }

    pub fn supports_sftp(self) -> bool {
        matches!(self, Self::Ssh)
    }
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, Default)]
pub enum SerialParity {
    #[default]
    None,
    Odd,
    Even,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, Default)]
pub enum SerialFlowControl {
    #[default]
    None,
    Hardware,
    Software,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(default)]
pub struct SerialConfig {
    pub port: String,
    pub baud_rate: u32,
    pub data_bits: u8,
    pub stop_bits: u8,
    pub parity: SerialParity,
    pub flow_control: SerialFlowControl,
}

impl Default for SerialConfig {
    fn default() -> Self {
        Self {
            port: String::new(),
            baud_rate: 115_200,
            data_bits: 8,
            stop_bits: 1,
            parity: SerialParity::None,
            flow_control: SerialFlowControl::None,
        }
    }
}

impl SerialConfig {
    pub fn validate(&self) -> Result<(), ValidationError> {
        let port = self.port.trim();
        if port.is_empty()
            || port.starts_with('-')
            || port.chars().any(|c| c.is_whitespace() || c.is_control())
        {
            return Err(ValidationError("Enter a valid serial port name".into()));
        }
        if self.baud_rate == 0 {
            return Err(ValidationError("Baud rate must be greater than 0".into()));
        }
        if !(5..=8).contains(&self.data_bits) {
            return Err(ValidationError("Data bits must be between 5 and 8".into()));
        }
        if !matches!(self.stop_bits, 1 | 2) {
            return Err(ValidationError("Stop bits must be 1 or 2".into()));
        }
        Ok(())
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct Host {
    pub id: String,
    pub label: String,
    pub address: String,
    pub port: u16,
    pub username: String,
    pub group: String,
    pub tags: Vec<String>,
    pub identity_file: Option<PathBuf>,
    pub jump_host: Option<String>,
    pub favorite: bool,
    #[serde(default)]
    pub protocol: HostProtocol,
    #[serde(default)]
    pub serial: Option<SerialConfig>,
    #[serde(default, skip_serializing_if = "is_false")]
    pub has_saved_password: bool,
    #[serde(default)]
    pub rdp_domain: Option<String>,
}

impl Default for Host {
    fn default() -> Self {
        Self {
            id: new_id(),
            label: String::new(),
            address: String::new(),
            port: 22,
            username: String::new(),
            group: "Personal".into(),
            tags: Vec::new(),
            identity_file: None,
            jump_host: None,
            favorite: false,
            protocol: HostProtocol::Ssh,
            serial: None,
            has_saved_password: false,
            rdp_domain: None,
        }
    }
}

impl Host {
    pub fn validate(&self) -> Result<(), ValidationError> {
        if self.label.trim().is_empty() {
            return Err(ValidationError("Host name is required".into()));
        }
        match self.protocol {
            HostProtocol::Serial => {
                let serial = self.serial.as_ref().ok_or_else(|| {
                    ValidationError("Serial port configuration is required".into())
                })?;
                serial.validate()?;
            }
            HostProtocol::Ssh | HostProtocol::Telnet | HostProtocol::Rdp => {
                validate_endpoint(&self.address)?;
                if self.port == 0 {
                    return Err(ValidationError("Port must be between 1 and 65535".into()));
                }
            }
        }
        let allow_at = self.protocol == HostProtocol::Rdp;
        if !self.username.is_empty()
            && (self.username.starts_with('-')
                || !self.username.chars().all(|c| {
                    c.is_ascii_alphanumeric() || "._-\\".contains(c) || (allow_at && c == '@')
                }))
        {
            return Err(ValidationError("Invalid username".into()));
        }
        if let Some(domain) = &self.rdp_domain
            && !domain.is_empty()
            && (domain.starts_with('-')
                || domain.chars().any(|c| c.is_whitespace() || c.is_control()))
        {
            return Err(ValidationError("Invalid RDP domain".into()));
        }
        if let Some(jump) = &self.jump_host {
            if jump.trim().is_empty()
                || jump.starts_with('-')
                || jump.chars().any(|c| c.is_whitespace() || c.is_control())
            {
                return Err(ValidationError(
                    "Invalid jump host; use user@host:port".into(),
                ));
            }
            if !jump
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || "._-@:%[]".contains(c))
            {
                return Err(ValidationError("Invalid jump host".into()));
            }
        }
        if let Some(path) = &self.identity_file
            && (path.as_os_str().is_empty() || path.to_string_lossy().contains(['\n', '\r', '\0']))
        {
            return Err(ValidationError("Invalid identity file path".into()));
        }
        Ok(())
    }

    pub fn matches(&self, query: &str) -> bool {
        let query = query.to_lowercase();
        [&self.label, &self.address, &self.username, &self.group]
            .iter()
            .any(|value| value.to_lowercase().contains(&query))
            || self.protocol.label().to_lowercase().contains(&query)
            || self
                .serial
                .as_ref()
                .is_some_and(|serial| serial.port.to_lowercase().contains(&query))
            || self
                .rdp_domain
                .as_ref()
                .is_some_and(|domain| domain.to_lowercase().contains(&query))
            || self
                .tags
                .iter()
                .any(|tag| tag.to_lowercase().contains(&query))
    }

    pub fn destination(&self) -> String {
        if self.protocol == HostProtocol::Serial {
            return self
                .serial
                .as_ref()
                .map(|serial| serial.port.clone())
                .filter(|port| !port.is_empty())
                .unwrap_or_else(|| "serial".into());
        }
        let address = if self.address.contains(':') && !self.address.starts_with('[') {
            format!("[{}]", self.address)
        } else {
            self.address.clone()
        };
        if self.username.is_empty() {
            address
        } else {
            format!("{}@{address}", self.username)
        }
    }
}

pub fn validate_endpoint(value: &str) -> Result<(), ValidationError> {
    if value.is_empty()
        || value.starts_with('-')
        || !value
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || ".-_:%[]".contains(c))
    {
        return Err(ValidationError(
            "Enter a valid hostname or IP address".into(),
        ));
    }
    Ok(())
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct Snippet {
    pub id: String,
    pub name: String,
    pub command: String,
    pub group: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct KeyReference {
    pub id: String,
    pub name: String,
    pub private_key_path: PathBuf,
}

pub fn validate_key(name: &str, path: &Path) -> Result<(), ValidationError> {
    if name.trim().is_empty() || name.chars().any(char::is_control) {
        return Err(ValidationError(
            "Key name is required and cannot contain control characters.".into(),
        ));
    }
    if !path.is_absolute() || path.to_string_lossy().chars().any(char::is_control) {
        return Err(ValidationError(
            "Choose an external private key file using an absolute path.".into(),
        ));
    }
    Ok(())
}

pub fn validate_snippet(name: &str, command: &str) -> Result<(), ValidationError> {
    if name.trim().is_empty() || name.chars().any(char::is_control) {
        return Err(ValidationError(
            "Snippet name is required and cannot contain control characters.".into(),
        ));
    }
    if command.trim().is_empty() {
        return Err(ValidationError("Enter a command to save.".into()));
    }
    if command
        .chars()
        .any(|ch| ch.is_control() && !matches!(ch, '\n' | '\r' | '\t'))
    {
        return Err(ValidationError(
            "Commands cannot contain terminal control characters.".into(),
        ));
    }
    Ok(())
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, Default)]
pub enum ForwardKind {
    #[default]
    Local,
    Remote,
    Dynamic,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Default)]
#[serde(default)]
pub struct PortForward {
    pub id: String,
    pub name: String,
    pub host_id: String,
    pub kind: ForwardKind,
    pub bind_port: u16,
    pub target_address: String,
    pub target_port: u16,
    #[serde(default)]
    pub auto_start: bool,
}

impl PortForward {
    pub fn validate(&self) -> Result<(), ValidationError> {
        if self.name.trim().is_empty() || self.host_id.is_empty() {
            return Err(ValidationError("Name and SSH host are required".into()));
        }
        if self.bind_port == 0 {
            return Err(ValidationError(
                "Bind port must be between 1 and 65535".into(),
            ));
        }
        if self.kind != ForwardKind::Dynamic {
            validate_endpoint(&self.target_address)?;
            if self.target_port == 0 {
                return Err(ValidationError(
                    "Target port must be between 1 and 65535".into(),
                ));
            }
        }
        Ok(())
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct AuditEvent {
    pub id: String,
    pub timestamp: String,
    pub host_id: Option<String>,
    pub action: String,
    pub detail: String,
    pub outcome: String,
}

impl AuditEvent {
    pub fn new(
        host_id: Option<String>,
        action: impl Into<String>,
        detail: impl Into<String>,
        outcome: impl Into<String>,
    ) -> Self {
        Self {
            id: new_id(),
            timestamp: chrono::Utc::now().to_rfc3339(),
            host_id,
            action: action.into(),
            detail: detail.into(),
            outcome: outcome.into(),
        }
    }
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, Default)]
pub enum ThemePreference {
    System,
    #[default]
    Dark,
    Light,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(default)]
pub struct WallpaperConfig {
    pub path: Option<PathBuf>,
    pub opacity: f32,
}

impl Default for WallpaperConfig {
    fn default() -> Self {
        Self {
            path: None,
            opacity: 0.18,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct AiCliPreset {
    pub id: String,
    pub display_name: String,
    pub default_executable: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(default)]
pub struct AiCliSelection {
    pub selected_id: String,
    pub custom_executable: Option<PathBuf>,
}

impl Default for AiCliSelection {
    fn default() -> Self {
        Self {
            selected_id: "auto".into(),
            custom_executable: None,
        }
    }
}

pub fn default_ai_cli_presets() -> Vec<AiCliPreset> {
    vec![
        AiCliPreset {
            id: "auto".into(),
            display_name: "Auto Detect".into(),
            default_executable: String::new(),
        },
        AiCliPreset {
            id: "qodercli".into(),
            display_name: "Qoder CLI".into(),
            default_executable: "qodercli".into(),
        },
        AiCliPreset {
            id: "claude".into(),
            display_name: "Claude Code".into(),
            default_executable: "claude".into(),
        },
        AiCliPreset {
            id: "codex".into(),
            display_name: "OpenAI Codex CLI".into(),
            default_executable: "codex".into(),
        },
        AiCliPreset {
            id: "gemini".into(),
            display_name: "Gemini CLI".into(),
            default_executable: "gemini".into(),
        },
        AiCliPreset {
            id: "opencode".into(),
            display_name: "OpenCode".into(),
            default_executable: "opencode".into(),
        },
        AiCliPreset {
            id: "aider".into(),
            display_name: "Aider".into(),
            default_executable: "aider".into(),
        },
        AiCliPreset {
            id: "custom".into(),
            display_name: "Custom Executable".into(),
            default_executable: String::new(),
        },
    ]
}

/// 旧版默认更新仓库地址（用于历史本地工作区数据的一次性无损迁移）。
pub const LEGACY_UPDATE_REPO_URL: &str = "http://192.168.3.100:3300/lqy/Qshell";

/// 默认更新仓库地址（GitHub 官方仓库）。
pub const DEFAULT_UPDATE_REPO_URL: &str = "https://github.com/shxtmaker/NebulaTerm";

/// 判断给定更新仓库地址是否为旧版内网 Gitea 默认地址（忽略首尾空白、尾斜杠与 `.git` 后缀）。
pub fn is_legacy_default_update_repo_url(url: &str) -> bool {
    let trimmed = url.trim().trim_end_matches('/');
    let without_git = trimmed
        .strip_suffix(".git")
        .or_else(|| trimmed.strip_suffix(".GIT"))
        .unwrap_or(trimmed)
        .trim_end_matches('/');
    without_git.eq_ignore_ascii_case(LEGACY_UPDATE_REPO_URL)
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(default)]
pub struct Preferences {
    pub terminal_font_size: f32,
    pub terminal_scrollback: usize,
    pub qoder_executable: PathBuf,
    pub language: String,
    pub theme_mode: ThemePreference,
    pub wallpaper: WallpaperConfig,
    pub ai_cli_id: String,
    pub ai_cli_executable: PathBuf,
    pub allow_unisolated_ai_cli: bool,
    pub tray_keep_alive: bool,
    pub terminal_twemoji: bool,
    pub terminal_syntax_highlight: bool,
    pub auto_record_logs: bool,
    pub session_log_dir: Option<PathBuf>,
    pub update_repo_url: String,
}

impl Default for Preferences {
    fn default() -> Self {
        Self {
            terminal_font_size: 14.0,
            terminal_scrollback: 10_000,
            qoder_executable: PathBuf::new(),
            language: "zh-CN".into(),
            theme_mode: ThemePreference::Dark,
            wallpaper: WallpaperConfig::default(),
            ai_cli_id: "auto".into(),
            ai_cli_executable: PathBuf::new(),
            allow_unisolated_ai_cli: false,
            tray_keep_alive: true,
            terminal_twemoji: true,
            terminal_syntax_highlight: true,
            auto_record_logs: false,
            session_log_dir: None,
            update_repo_url: DEFAULT_UPDATE_REPO_URL.into(),
        }
    }
}

impl Preferences {
    /// 返回当前生效的 AI CLI 可执行路径，兼容旧版 `qoder_executable` 字段。
    pub fn effective_ai_cli_executable(&self) -> &Path {
        if !self.ai_cli_executable.as_os_str().is_empty() {
            &self.ai_cli_executable
        } else if !self.qoder_executable.as_os_str().is_empty() {
            &self.qoder_executable
        } else {
            &self.ai_cli_executable
        }
    }

    pub fn ai_cli_selection(&self) -> AiCliSelection {
        let custom_executable = if self.ai_cli_id == "custom" {
            let effective = self.effective_ai_cli_executable();
            (!effective.as_os_str().is_empty()).then(|| effective.to_path_buf())
        } else {
            None
        };
        AiCliSelection {
            selected_id: self.ai_cli_id.clone(),
            custom_executable,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, Default, PartialEq)]
#[serde(default)]
pub struct WorkspaceData {
    pub hosts: Vec<Host>,
    pub snippets: Vec<Snippet>,
    pub keys: Vec<KeyReference>,
    pub forwards: Vec<PortForward>,
    pub groups: Vec<String>,
    pub preferences: Preferences,
}

#[cfg(test)]
mod tests {
    use super::*;

    fn host() -> Host {
        Host {
            label: "Web".into(),
            address: "example.test".into(),
            ..Host::default()
        }
    }

    #[test]
    fn rejects_ssh_option_injection() {
        for address in [
            "-oProxyCommand=evil",
            "x\ny",
            "host;whoami",
            "$(id)",
            "user@host",
        ] {
            assert!(
                Host {
                    address: address.into(),
                    ..host()
                }
                .validate()
                .is_err()
            );
        }
    }

    #[test]
    fn accepts_ipv6_and_searches_tags() {
        let host = Host {
            address: "::1".into(),
            tags: vec!["Production".into()],
            ..host()
        };
        assert!(host.username.is_empty());
        assert!(host.validate().is_ok());
        assert_eq!(host.destination(), "[::1]");
        assert!(host.matches("production"));

        let explicit = Host {
            username: "deploy".into(),
            ..host
        };
        assert!(explicit.validate().is_ok());
        assert_eq!(explicit.destination(), "deploy@[::1]");
    }

    #[test]
    fn empty_username_is_valid_and_invalid_usernames_are_rejected() {
        let default_host = host();
        assert!(default_host.username.is_empty());
        assert!(default_host.validate().is_ok());
        assert_eq!(default_host.destination(), "example.test");

        for username in ["-root", "a b", "user@host", "x\ny"] {
            assert!(
                Host {
                    username: username.into(),
                    ..host()
                }
                .validate()
                .is_err(),
                "{username}"
            );
        }
    }

    #[test]
    fn rejects_invalid_ports_and_jump_commands() {
        assert!(Host { port: 0, ..host() }.validate().is_err());
        assert!(
            Host {
                jump_host: Some("host;id".into()),
                ..host()
            }
            .validate()
            .is_err()
        );
    }

    #[test]
    fn validates_protocols_and_serial_configuration() {
        assert_eq!(HostProtocol::Ssh.default_port(), 22);
        assert_eq!(HostProtocol::Telnet.default_port(), 23);
        assert_eq!(HostProtocol::Rdp.default_port(), 3389);
        assert_eq!(HostProtocol::Serial.default_port(), 0);
        assert!(HostProtocol::Ssh.supports_sftp());
        assert!(!HostProtocol::Telnet.supports_sftp());
        assert!(!HostProtocol::Serial.requires_network_endpoint());

        let serial_host = Host {
            label: "Switch Console".into(),
            address: String::new(),
            port: 0,
            protocol: HostProtocol::Serial,
            serial: Some(SerialConfig {
                port: "COM3".into(),
                ..SerialConfig::default()
            }),
            ..Host::default()
        };
        assert!(serial_host.validate().is_ok());
        assert_eq!(serial_host.destination(), "COM3");
        assert!(serial_host.matches("com3"));
        assert!(serial_host.matches("serial"));

        assert!(
            Host {
                serial: None,
                ..serial_host.clone()
            }
            .validate()
            .is_err()
        );
        for bad_serial in [
            SerialConfig {
                port: String::new(),
                ..SerialConfig::default()
            },
            SerialConfig {
                port: "-COM1".into(),
                ..SerialConfig::default()
            },
            SerialConfig {
                port: "COM1".into(),
                baud_rate: 0,
                ..SerialConfig::default()
            },
            SerialConfig {
                port: "COM1".into(),
                data_bits: 9,
                ..SerialConfig::default()
            },
            SerialConfig {
                port: "COM1".into(),
                stop_bits: 3,
                ..SerialConfig::default()
            },
        ] {
            assert!(bad_serial.validate().is_err());
        }

        let rdp_host = Host {
            label: "Win Box".into(),
            address: "10.0.0.50".into(),
            port: 3389,
            username: "admin@corp.local".into(),
            protocol: HostProtocol::Rdp,
            rdp_domain: Some("CORP".into()),
            ..Host::default()
        };
        assert!(rdp_host.validate().is_ok());
        assert!(rdp_host.matches("corp"));
        assert!(
            Host {
                rdp_domain: Some("bad domain".into()),
                ..rdp_host
            }
            .validate()
            .is_err()
        );
    }

    #[test]
    fn deserializes_legacy_workspace_json_with_backward_compatible_defaults() {
        let legacy_json = r#"{
            "hosts": [{
                "id": "h1",
                "label": "Legacy",
                "address": "10.0.0.1",
                "port": 22,
                "username": "root",
                "group": "Personal",
                "tags": [],
                "identity_file": null,
                "jump_host": null,
                "favorite": false
            }],
            "forwards": [{
                "id": "f1",
                "name": "DB",
                "host_id": "h1",
                "kind": "Local",
                "bind_port": 15432,
                "target_address": "127.0.0.1",
                "target_port": 5432
            }],
            "preferences": {
                "terminal_font_size": 15.0,
                "terminal_scrollback": 5000,
                "qoder_executable": "C:/tools/qodercli.exe",
                "language": "zh-CN"
            }
        }"#;
        let data: WorkspaceData = serde_json::from_str(legacy_json).unwrap();
        assert_eq!(data.hosts[0].protocol, HostProtocol::Ssh);
        assert_eq!(data.hosts[0].serial, None);
        assert!(!data.hosts[0].has_saved_password);
        assert_eq!(data.hosts[0].rdp_domain, None);
        assert!(!data.forwards[0].auto_start);

        let prefs = &data.preferences;
        assert_eq!(prefs.terminal_font_size, 15.0);
        assert_eq!(prefs.theme_mode, ThemePreference::Dark);
        assert_eq!(prefs.wallpaper, WallpaperConfig::default());
        assert_eq!(prefs.ai_cli_id, "auto");
        assert_eq!(
            prefs.effective_ai_cli_executable(),
            Path::new("C:/tools/qodercli.exe")
        );
        assert!(prefs.tray_keep_alive);
        assert!(prefs.terminal_twemoji);
        assert!(prefs.terminal_syntax_highlight);
        assert!(!prefs.auto_record_logs);
        assert_eq!(prefs.session_log_dir, None);
        assert_eq!(prefs.update_repo_url, DEFAULT_UPDATE_REPO_URL);

        let serialized = serde_json::to_string(&data.hosts[0]).unwrap();
        assert!(!serialized.contains("has_saved_password"));
        assert!(!default_ai_cli_presets().is_empty());
        assert_eq!(
            DEFAULT_UPDATE_REPO_URL,
            "https://github.com/shxtmaker/NebulaTerm"
        );
        assert!(is_legacy_default_update_repo_url(
            "http://192.168.3.100:3300/lqy/Qshell"
        ));
        assert!(is_legacy_default_update_repo_url(
            " http://192.168.3.100:3300/lqy/Qshell.git/ "
        ));
        assert!(!is_legacy_default_update_repo_url(DEFAULT_UPDATE_REPO_URL));
        assert!(!is_legacy_default_update_repo_url(
            "https://gitea.example.com/team/NebulaTerm"
        ));

        let default_prefs = Preferences::default();
        assert!(default_prefs.ai_cli_executable.as_os_str().is_empty());
        assert!(default_prefs.qoder_executable.as_os_str().is_empty());
        assert!(
            default_prefs
                .effective_ai_cli_executable()
                .as_os_str()
                .is_empty()
        );
    }
}
