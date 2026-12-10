use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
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

fn is_zero_u64(value: &u64) -> bool {
    *value == 0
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
    /// 允许 MCP / 内置 AI 助手访问该主机的远端绝对根目录白名单（默认为空 = 拒绝 MCP/AI SFTP 访问）。
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub ai_sftp_allowed_roots: Vec<String>,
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
            ai_sftp_allowed_roots: Vec::new(),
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
        for root in &self.ai_sftp_allowed_roots {
            validate_sftp_allowed_root(root)?;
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

pub fn validate_sftp_allowed_root(root: &str) -> Result<(), ValidationError> {
    if root.is_empty()
        || !root.starts_with('/')
        || root.contains('\\')
        || root.chars().any(|c| c.is_control() || c == '\0')
        || root.split('/').any(|seg| seg == "..")
    {
        return Err(ValidationError(
            "Allowed SFTP root must be a POSIX absolute path without '..', '\\', or control characters."
                .into(),
        ));
    }
    Ok(())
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

/// 凭据绑定的接收端范围（用于防改 URL / 覆盖导入偷渡旧凭据）。
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct CredentialEndpointScope {
    pub scheme: String,
    pub host: String,
    pub port: u16,
    pub path_prefix: String,
}

impl CredentialEndpointScope {
    /// 从原始 HTTP/HTTPS URL 解析并规范化接收端范围；拒绝 userinfo `@`、非 http/https 协议及 `:0` 端口。
    pub fn from_url(raw: &str) -> Result<Self, ValidationError> {
        if raw.chars().any(char::is_control) {
            return Err(ValidationError(
                "Endpoint URL cannot contain control characters".into(),
            ));
        }
        let trimmed = raw.trim();
        if trimmed.is_empty() || trimmed.chars().any(char::is_whitespace) || trimmed.contains('\\')
        {
            return Err(ValidationError(
                "Enter a valid http:// or https:// endpoint URL".into(),
            ));
        }
        let Some((scheme_raw, rest)) = trimmed.split_once("://") else {
            return Err(ValidationError(
                "Endpoint URL must start with http:// or https://".into(),
            ));
        };
        let scheme = scheme_raw.to_ascii_lowercase();
        let default_port = match scheme.as_str() {
            "http" => 80,
            "https" => 443,
            _ => {
                return Err(ValidationError(
                    "Endpoint URL scheme must be http or https".into(),
                ));
            }
        };

        let auth_end = rest.find(['/', '?', '#']).unwrap_or(rest.len());
        let authority = &rest[..auth_end];
        let path_and_more = &rest[auth_end..];
        if authority.is_empty() {
            return Err(ValidationError("Endpoint URL must include a host".into()));
        }
        if authority.contains('@') {
            return Err(ValidationError(
                "Endpoint URL must not contain userinfo (@)".into(),
            ));
        }

        let (host, port) = parse_authority(authority, default_port)?;

        let path_end = path_and_more
            .find(['?', '#'])
            .unwrap_or(path_and_more.len());
        let raw_path = &path_and_more[..path_end];
        let segments: Vec<&str> = raw_path.split('/').filter(|s| !s.is_empty()).collect();
        if segments.iter().any(|seg| *seg == "." || *seg == "..") {
            return Err(ValidationError(
                "Endpoint URL path cannot contain '.' or '..' segments".into(),
            ));
        }
        let path_prefix = if segments.is_empty() {
            "/".to_string()
        } else {
            format!("/{}", segments.join("/"))
        };

        Ok(Self {
            scheme,
            host,
            port,
            path_prefix,
        })
    }

    /// 判断接收端主机是否为本机环回地址（支持 `127.0.0.1`、`localhost`、`::1`、`[::1]`）。
    pub fn is_loopback(&self) -> bool {
        let host = self.host.as_str();
        if host.eq_ignore_ascii_case("localhost") {
            return true;
        }
        if let Some(inner) = host.strip_prefix('[').and_then(|s| s.strip_suffix(']')) {
            return inner
                .parse::<std::net::Ipv6Addr>()
                .is_ok_and(|ip| ip.is_loopback());
        }
        host.parse::<std::net::IpAddr>()
            .is_ok_and(|ip| ip.is_loopback())
    }

    /// 严格比对两个接收端范围是否完全一致。
    pub fn matches(&self, other: &Self) -> bool {
        self == other
    }
}

fn parse_authority(authority: &str, default_port: u16) -> Result<(String, u16), ValidationError> {
    if authority.starts_with('[') {
        let Some(close_idx) = authority.find(']') else {
            return Err(ValidationError("Invalid IPv6 host in endpoint URL".into()));
        };
        let ipv6_raw = &authority[1..close_idx];
        let ipv6: std::net::Ipv6Addr = ipv6_raw
            .parse()
            .map_err(|_| ValidationError("Invalid IPv6 host in endpoint URL".into()))?;
        let after_bracket = &authority[close_idx + 1..];
        let port = if after_bracket.is_empty() {
            default_port
        } else if let Some(port_str) = after_bracket.strip_prefix(':') {
            parse_nonzero_port(port_str)?
        } else {
            return Err(ValidationError(
                "Invalid authority suffix after IPv6 host".into(),
            ));
        };
        return Ok((format!("[{ipv6}]"), port));
    }

    if authority.contains('[') || authority.contains(']') {
        return Err(ValidationError(
            "Invalid host brackets in endpoint URL".into(),
        ));
    }

    let (host_raw, port) = if let Some((h, port_str)) = authority.split_once(':') {
        (h, parse_nonzero_port(port_str)?)
    } else {
        (authority, default_port)
    };

    let host = host_raw.to_ascii_lowercase();
    if host.is_empty()
        || host.starts_with('-')
        || host.starts_with('.')
        || host.ends_with('.')
        || host.contains("..")
        || !host
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '_'))
    {
        return Err(ValidationError(
            "Invalid hostname or IP address in endpoint URL".into(),
        ));
    }

    Ok((host, port))
}

fn parse_nonzero_port(port_str: &str) -> Result<u16, ValidationError> {
    if port_str.is_empty() || !port_str.bytes().all(|b| b.is_ascii_digit()) {
        return Err(ValidationError(
            "Endpoint port must be between 1 and 65535".into(),
        ));
    }
    let port: u16 = port_str
        .parse()
        .map_err(|_| ValidationError("Endpoint port must be between 1 and 65535".into()))?;
    if port == 0 {
        return Err(ValidationError(
            "Endpoint port must be between 1 and 65535".into(),
        ));
    }
    Ok(port)
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(default)]
pub struct LlmConfig {
    pub base_url: String,
    pub model: String,
    pub fast_model: String,
    #[serde(default, skip_serializing_if = "is_false")]
    pub has_saved_api_key: bool,
    /// API Key 绑定确认时的接收端；与当前 `base_url` 不匹配时强制拒绝复用旧 Key。
    pub api_key_bound_scope: Option<CredentialEndpointScope>,
    pub timeout_secs: u64,
    pub max_tool_rounds: u8,
    pub max_tools_per_round: u8,
    pub max_total_tool_calls: u8,
    pub max_tool_result_bytes: usize,
    pub max_turn_duration_secs: u64,
}

impl Default for LlmConfig {
    fn default() -> Self {
        Self {
            base_url: String::new(),
            model: String::new(),
            fast_model: String::new(),
            has_saved_api_key: false,
            api_key_bound_scope: None,
            timeout_secs: 60,
            max_tool_rounds: 8,
            max_tools_per_round: 4,
            max_total_tool_calls: 16,
            max_tool_result_bytes: 65_536,
            max_turn_duration_secs: 180,
        }
    }
}

impl LlmConfig {
    pub fn validate(&self) -> Result<(), ValidationError> {
        if !self.base_url.trim().is_empty() {
            CredentialEndpointScope::from_url(&self.base_url)?;
        }
        if self.model.chars().any(char::is_control) || self.fast_model.chars().any(char::is_control)
        {
            return Err(ValidationError(
                "LLM model name cannot contain control characters".into(),
            ));
        }
        if !(5..=300).contains(&self.timeout_secs) {
            return Err(ValidationError(
                "LLM timeout must be between 5 and 300 seconds".into(),
            ));
        }
        if !(1..=20).contains(&self.max_tool_rounds) {
            return Err(ValidationError(
                "Max tool rounds must be between 1 and 20".into(),
            ));
        }
        if !(1..=10).contains(&self.max_tools_per_round) {
            return Err(ValidationError(
                "Max tools per round must be between 1 and 10".into(),
            ));
        }
        if !(1..=50).contains(&self.max_total_tool_calls) {
            return Err(ValidationError(
                "Max total tool calls must be between 1 and 50".into(),
            ));
        }
        if self.max_tool_result_bytes == 0 || self.max_tool_result_bytes > 8 * 1024 * 1024 {
            return Err(ValidationError(
                "Max tool result bytes must be between 1 and 8388608".into(),
            ));
        }
        if self.max_turn_duration_secs == 0 || self.max_turn_duration_secs > 3600 {
            return Err(ValidationError(
                "Max turn duration must be between 1 and 3600 seconds".into(),
            ));
        }
        Ok(())
    }

    pub fn is_configured(&self) -> bool {
        !self.base_url.trim().is_empty() && !self.model.trim().is_empty()
    }

    pub fn endpoint_scope(&self) -> Result<Option<CredentialEndpointScope>, ValidationError> {
        if self.base_url.trim().is_empty() {
            Ok(None)
        } else {
            CredentialEndpointScope::from_url(&self.base_url).map(Some)
        }
    }

    pub fn api_key_scope_matches(&self) -> bool {
        let Ok(Some(current)) = self.endpoint_scope() else {
            return false;
        };
        self.api_key_bound_scope
            .as_ref()
            .is_some_and(|bound| bound.matches(&current))
    }
}

/// 外部 MCP 客户端访问 NebulaTerm 本地 MCP Server 的独立策略（默认全禁用写与越界读）。
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, Default)]
#[serde(default)]
pub struct ExternalMcpServerPolicy {
    pub allow_write_tools: bool,
    pub allow_cross_session_read: bool,
    pub allow_sftp_read: bool,
    pub allow_sftp_write: bool,
    pub allow_snippet_content_read: bool,
}

/// 内置 AI 助手访问 NebulaTerm 内置工具的独立策略（与外部 MCP 策略完全隔离）。
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(default)]
pub struct BuiltinAssistantPolicy {
    pub allow_builtin_tools: bool,
    pub allow_write_tools: bool,
    pub allow_cross_host_read: bool,
    pub allow_sftp_read: bool,
    pub allow_sftp_write: bool,
    pub allow_snippet_content_read: bool,
}

impl Default for BuiltinAssistantPolicy {
    fn default() -> Self {
        Self {
            allow_builtin_tools: true,
            allow_write_tools: true,
            allow_cross_host_read: false,
            allow_sftp_read: false,
            allow_sftp_write: false,
            allow_snippet_content_read: false,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(default)]
pub struct McpServerSettings {
    pub enabled: bool,
    pub port: u16,
    pub external_policy: ExternalMcpServerPolicy,
    pub max_terminal_lines: usize,
    pub max_sftp_bytes: usize,
}

impl Default for McpServerSettings {
    fn default() -> Self {
        Self {
            enabled: false,
            port: 38420,
            external_policy: ExternalMcpServerPolicy::default(),
            max_terminal_lines: 200,
            max_sftp_bytes: 524_288,
        }
    }
}

impl McpServerSettings {
    pub fn validate(&self) -> Result<(), ValidationError> {
        if self.port == 0 {
            return Err(ValidationError(
                "MCP server port must be between 1 and 65535".into(),
            ));
        }
        if self.max_terminal_lines == 0 || self.max_terminal_lines > 1000 {
            return Err(ValidationError(
                "Max terminal lines must be between 1 and 1000".into(),
            ));
        }
        if self.max_sftp_bytes == 0 || self.max_sftp_bytes > 4_194_304 {
            return Err(ValidationError(
                "Max SFTP bytes must be between 1 and 4194304".into(),
            ));
        }
        Ok(())
    }
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, Default)]
pub enum McpClientTransport {
    #[default]
    Stdio,
    StreamableHttp,
}

/// 外部 MCP Server 已显式授权的工具指纹记录（任一字段变更自动撤销）。
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, Default)]
#[serde(default)]
pub struct ApprovedExternalToolGrant {
    pub tool_name: String,
    pub input_schema_sha256: String,
    pub target_fingerprint: String,
    pub granted_at: String,
}

/// Stdio MCP 命令行参数中已转存至凭据库的敏感位置引用（仅保存结构化索引与非敏感前缀，绝不含密文或明文凭据）。
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, Default)]
#[serde(default)]
pub struct McpSecretArgRef {
    /// 参数在 `args` 中的下标（对应凭据键 `mcp_client:{id}:arg:{index}`）。
    pub index: usize,
    /// 若凭据紧跟在同一参数前缀之后（如 `--token=`、`-u`、`-u=`、`-H`），记录该非敏感前缀；
    /// 整段参数即为凭据值时为空字符串。
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub prefix: String,
    /// 可选关联选项名（如 `--token`、`-u`、`-H`，用于展示与审计，非敏感）。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub flag: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, Default)]
#[serde(default)]
pub struct McpClientServerConfig {
    pub id: String,
    pub name: String,
    pub enabled: bool,
    pub transport: McpClientTransport,
    /// Stdio 字段（首次启动/变更后须独立启动确认，记录已确认指纹）。
    pub command: String,
    pub args: Vec<String>,
    /// Stdio 命令行参数中的敏感凭据位置引用（对应 `mcp_client:{id}:arg:{index}`）。
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub arg_secret_refs: Vec<McpSecretArgRef>,
    pub cwd: Option<PathBuf>,
    pub env: BTreeMap<String, String>,
    pub env_secret_keys: Vec<String>,
    pub launch_confirmed_fingerprint: Option<String>,
    /// Streamable HTTP 字段。
    pub url: String,
    /// Streamable HTTP URL 敏感查询字段名（或 `"userinfo"`）清单（对应 `mcp_client:{id}:url:{param}`）。
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub url_secret_params: Vec<String>,
    pub headers: BTreeMap<String, String>,
    pub header_secret_keys: Vec<String>,
    #[serde(default, skip_serializing_if = "is_false")]
    pub has_saved_auth_token: bool,
    pub auth_bound_scope: Option<CredentialEndpointScope>,
    /// 连接配置版本号（每次保存 URL/参数/请求头/令牌或轮换凭据时递增，与工具授权指纹分离）。
    #[serde(default, skip_serializing_if = "is_zero_u64")]
    pub config_version: u64,
    /// 显式逐工具授权清单（默认为空 = 所有工具每次均人工确认）。
    pub approved_tools: Vec<ApprovedExternalToolGrant>,
}

/// 命令辅助在线外发的独立授权快照（按用途、接收端、模型与已批准终端上下文行数独立记录；范围扩大时必须重新确认）。
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct CommandAssistEgressGrant {
    pub endpoint_scope: CredentialEndpointScope,
    #[serde(default)]
    pub model: String,
    #[serde(default)]
    pub include_terminal_context: bool,
    #[serde(default)]
    pub max_terminal_context_lines: usize,
}

impl CommandAssistEgressGrant {
    /// 判断当前请求（接收端、模型、是否附带终端上下文及行数）是否严格落在已批准授权范围内。
    pub fn covers(
        &self,
        endpoint_scope: &CredentialEndpointScope,
        model: &str,
        include_terminal_context: bool,
        terminal_context_lines: usize,
    ) -> bool {
        if !self.endpoint_scope.matches(endpoint_scope) {
            return false;
        }
        let granted_model = self.model.trim();
        let target_model = model.trim();
        if granted_model.is_empty() || granted_model != target_model {
            return false;
        }
        if include_terminal_context {
            self.include_terminal_context
                && self.max_terminal_context_lines > 0
                && terminal_context_lines <= self.max_terminal_context_lines
        } else {
            true
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(default)]
pub struct CommandAssistSettings {
    pub local_prediction_enabled: bool,
    pub record_command_history: bool,
    pub cross_host_history_enabled: bool,
    pub nl_local_detect_enabled: bool,
    pub nl_online_convert_enabled: bool,
    pub llm_prediction_prefix_egress_enabled: bool,
    pub llm_prediction_debounce_ms: u64,
    pub nl_include_terminal_context: bool,
    pub nl_terminal_context_lines: usize,
    pub max_history_entries: usize,
    /// 历史兼容字段：旧版命令辅助在线外发端点快照（保留以兼容旧配置反序列化）。
    pub online_egress_confirmed_scope: Option<CredentialEndpointScope>,
    /// 在线描述转命令独立外发授权快照（绑定端点、模型、是否附带终端上下文及已批准最大行数）。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub nl_egress_grant: Option<CommandAssistEgressGrant>,
    /// LLM 前缀预测独立外发授权快照（绑定端点与模型，与描述转命令严格隔离）。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub prefix_egress_grant: Option<CommandAssistEgressGrant>,
}

impl Default for CommandAssistSettings {
    fn default() -> Self {
        Self {
            local_prediction_enabled: true,
            record_command_history: true,
            cross_host_history_enabled: false,
            nl_local_detect_enabled: true,
            nl_online_convert_enabled: false,
            llm_prediction_prefix_egress_enabled: false,
            llm_prediction_debounce_ms: 600,
            nl_include_terminal_context: false,
            nl_terminal_context_lines: 20,
            max_history_entries: 2000,
            online_egress_confirmed_scope: None,
            nl_egress_grant: None,
            prefix_egress_grant: None,
        }
    }
}

impl CommandAssistSettings {
    /// 同时清空历史与分用途的命令辅助在线外发授权快照。
    pub fn clear_egress_grants(&mut self) {
        self.online_egress_confirmed_scope = None;
        self.nl_egress_grant = None;
        self.prefix_egress_grant = None;
    }

    pub fn validate(&self) -> Result<(), ValidationError> {
        if !(250..=2000).contains(&self.llm_prediction_debounce_ms) {
            return Err(ValidationError(
                "LLM prediction debounce must be between 250 and 2000 ms".into(),
            ));
        }
        if !(5..=60).contains(&self.nl_terminal_context_lines) {
            return Err(ValidationError(
                "NL terminal context lines must be between 5 and 60".into(),
            ));
        }
        if self.max_history_entries == 0 || self.max_history_entries > 50_000 {
            return Err(ValidationError(
                "Max history entries must be between 1 and 50000".into(),
            ));
        }
        Ok(())
    }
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
    pub language: String,
    pub theme_mode: ThemePreference,
    pub wallpaper: WallpaperConfig,
    pub tray_keep_alive: bool,
    pub terminal_twemoji: bool,
    pub terminal_syntax_highlight: bool,
    pub auto_record_logs: bool,
    pub session_log_dir: Option<PathBuf>,
    pub update_repo_url: String,
    pub llm: LlmConfig,
    pub builtin_assistant_policy: BuiltinAssistantPolicy,
    pub mcp_server: McpServerSettings,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub mcp_clients: Vec<McpClientServerConfig>,
    pub command_assist: CommandAssistSettings,
}

impl Default for Preferences {
    fn default() -> Self {
        Self {
            terminal_font_size: 14.0,
            terminal_scrollback: 10_000,
            language: "zh-CN".into(),
            theme_mode: ThemePreference::Dark,
            wallpaper: WallpaperConfig::default(),
            tray_keep_alive: true,
            terminal_twemoji: true,
            terminal_syntax_highlight: true,
            auto_record_logs: false,
            session_log_dir: None,
            update_repo_url: DEFAULT_UPDATE_REPO_URL.into(),
            llm: LlmConfig::default(),
            builtin_assistant_policy: BuiltinAssistantPolicy::default(),
            mcp_server: McpServerSettings::default(),
            mcp_clients: Vec::new(),
            command_assist: CommandAssistSettings::default(),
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
                "ai_cli_id": "claude",
                "ai_cli_executable": "/usr/local/bin/claude",
                "allow_unisolated_ai_cli": true,
                "language": "zh-CN"
            }
        }"#;
        let data: WorkspaceData = serde_json::from_str(legacy_json).unwrap();
        assert_eq!(data.hosts[0].protocol, HostProtocol::Ssh);
        assert_eq!(data.hosts[0].serial, None);
        assert!(!data.hosts[0].has_saved_password);
        assert_eq!(data.hosts[0].rdp_domain, None);
        assert!(data.hosts[0].ai_sftp_allowed_roots.is_empty());
        assert!(!data.forwards[0].auto_start);

        let prefs = &data.preferences;
        assert_eq!(prefs.terminal_font_size, 15.0);
        assert_eq!(prefs.terminal_scrollback, 5000);
        assert_eq!(prefs.theme_mode, ThemePreference::Dark);
        assert_eq!(prefs.wallpaper, WallpaperConfig::default());
        assert!(prefs.tray_keep_alive);
        assert!(prefs.terminal_twemoji);
        assert!(prefs.terminal_syntax_highlight);
        assert!(!prefs.auto_record_logs);
        assert_eq!(prefs.session_log_dir, None);
        assert_eq!(prefs.update_repo_url, DEFAULT_UPDATE_REPO_URL);
        assert_eq!(prefs.llm, LlmConfig::default());
        assert_eq!(
            prefs.builtin_assistant_policy,
            BuiltinAssistantPolicy::default()
        );
        assert_eq!(prefs.mcp_server, McpServerSettings::default());
        assert!(prefs.mcp_clients.is_empty());
        assert_eq!(prefs.command_assist, CommandAssistSettings::default());

        let serialized = serde_json::to_string(&data.hosts[0]).unwrap();
        assert!(!serialized.contains("has_saved_password"));
        assert!(!serialized.contains("ai_sftp_allowed_roots"));
        let serialized_prefs = serde_json::to_string(prefs).unwrap();
        assert!(!serialized_prefs.contains("mcp_clients"));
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
    }

    #[test]
    fn credential_endpoint_scope_normalizes_validates_and_checks_loopback() {
        let https = CredentialEndpointScope::from_url("HTTPS://API.OpenAI.COM/v1/?api=1#top")
            .expect("valid https url");
        assert_eq!(https.scheme, "https");
        assert_eq!(https.host, "api.openai.com");
        assert_eq!(https.port, 443);
        assert_eq!(https.path_prefix, "/v1");
        assert!(!https.is_loopback());

        let explicit_default =
            CredentialEndpointScope::from_url("https://api.openai.com:443/v1").unwrap();
        assert!(https.matches(&explicit_default));

        let root_with_query =
            CredentialEndpointScope::from_url("http://LocalHost?foo=bar#frag").unwrap();
        assert_eq!(root_with_query.scheme, "http");
        assert_eq!(root_with_query.host, "localhost");
        assert_eq!(root_with_query.port, 80);
        assert_eq!(root_with_query.path_prefix, "/");
        assert!(root_with_query.is_loopback());

        let ipv6 = CredentialEndpointScope::from_url("http://[::1]:11434/v1///chat/").unwrap();
        assert_eq!(ipv6.scheme, "http");
        assert_eq!(ipv6.host, "[::1]");
        assert_eq!(ipv6.port, 11434);
        assert_eq!(ipv6.path_prefix, "/v1/chat");
        assert!(ipv6.is_loopback());

        let ipv6_no_port = CredentialEndpointScope::from_url("https://[2001:DB8::1]/").unwrap();
        assert_eq!(ipv6_no_port.host, "[2001:db8::1]");
        assert_eq!(ipv6_no_port.port, 443);
        assert_eq!(ipv6_no_port.path_prefix, "/");
        assert!(!ipv6_no_port.is_loopback());

        let ipv4_loopback =
            CredentialEndpointScope::from_url("http://127.0.0.1:38420/mcp").unwrap();
        assert!(ipv4_loopback.is_loopback());

        let bare_ipv6_scope = CredentialEndpointScope {
            scheme: "http".into(),
            host: "::1".into(),
            port: 38420,
            path_prefix: "/mcp".into(),
        };
        assert!(bare_ipv6_scope.is_loopback());

        let non_loopback_lookalike = CredentialEndpointScope {
            scheme: "https".into(),
            host: "localhost.evil.com".into(),
            port: 443,
            path_prefix: "/".into(),
        };
        assert!(!non_loopback_lookalike.is_loopback());

        assert!(!https.matches(&ipv4_loopback));
        assert!(
            !https
                .matches(&CredentialEndpointScope::from_url("https://api.openai.com/v2").unwrap())
        );

        for invalid in [
            "",
            "api.openai.com/v1",
            "ftp://files.example.com/pub",
            "ws://127.0.0.1:8080/mcp",
            "https://user:pass@api.openai.com/v1",
            "https://token@api.openai.com/v1",
            "https://api.openai.com:0/v1",
            "http://[::1]:0/mcp",
            "https://api.openai.com:/v1",
            "https://api.openai.com:70000/v1",
            "http://::1:8080/v1",
            "http://[::1/v1",
            "https://api.openai.com/v1/../v2",
            "https://api.openai.com/v1\\v2",
            "https://api.openai.com/v1\n",
            "https://api.openai.com/v1\0",
            "https:///v1",
        ] {
            assert!(
                CredentialEndpointScope::from_url(invalid).is_err(),
                "expected error for {invalid:?}"
            );
        }
    }

    #[test]
    fn host_validates_ai_sftp_allowed_roots() {
        let valid_host = Host {
            ai_sftp_allowed_roots: vec![
                "/var/log".into(),
                "/srv/app-data/".into(),
                "/var/log..1".into(),
                "/".into(),
            ],
            ..host()
        };
        assert!(valid_host.validate().is_ok());

        for bad_root in [
            "",
            "var/log",
            "./app",
            "../etc",
            "~",
            "~/secrets",
            "/..",
            "/var/../etc",
            "/var/..",
            "/var\\log",
            "/var/log\0",
            "/var/log\n",
            " /var/log",
        ] {
            let invalid_host = Host {
                ai_sftp_allowed_roots: vec![bad_root.into()],
                ..host()
            };
            assert!(
                invalid_host.validate().is_err(),
                "expected invalid SFTP root error for {bad_root:?}"
            );
        }
    }

    #[test]
    fn v2_defaults_enforce_safe_by_default_policies_and_settings() {
        let prefs: Preferences = serde_json::from_str("{}").unwrap();
        assert_eq!(prefs, Preferences::default());

        assert!(prefs.llm.base_url.is_empty());
        assert!(prefs.llm.model.is_empty());
        assert!(prefs.llm.fast_model.is_empty());
        assert!(!prefs.llm.has_saved_api_key);
        assert_eq!(prefs.llm.api_key_bound_scope, None);
        assert_eq!(prefs.llm.timeout_secs, 60);
        assert_eq!(prefs.llm.max_tool_rounds, 8);
        assert_eq!(prefs.llm.max_tools_per_round, 4);
        assert_eq!(prefs.llm.max_total_tool_calls, 16);
        assert_eq!(prefs.llm.max_tool_result_bytes, 65_536);
        assert_eq!(prefs.llm.max_turn_duration_secs, 180);
        assert!(prefs.llm.validate().is_ok());
        assert!(!prefs.llm.is_configured());

        let ext = &prefs.mcp_server.external_policy;
        assert!(!ext.allow_write_tools);
        assert!(!ext.allow_cross_session_read);
        assert!(!ext.allow_sftp_read);
        assert!(!ext.allow_sftp_write);
        assert!(!ext.allow_snippet_content_read);

        let builtin = &prefs.builtin_assistant_policy;
        assert!(builtin.allow_builtin_tools);
        assert!(builtin.allow_write_tools);
        assert!(!builtin.allow_cross_host_read);
        assert!(!builtin.allow_sftp_read);
        assert!(!builtin.allow_sftp_write);
        assert!(!builtin.allow_snippet_content_read);

        assert!(!prefs.mcp_server.enabled);
        assert_eq!(prefs.mcp_server.port, 38420);
        assert_eq!(prefs.mcp_server.max_terminal_lines, 200);
        assert_eq!(prefs.mcp_server.max_sftp_bytes, 524_288);
        assert!(prefs.mcp_server.validate().is_ok());

        let partial_builtin: BuiltinAssistantPolicy = serde_json::from_str("{}").unwrap();
        assert_eq!(partial_builtin, BuiltinAssistantPolicy::default());

        let imported_mcp_client: McpClientServerConfig = serde_json::from_str(
            r#"{"id":"srv1","name":"External","command":"npx","args":["-y","pkg"]}"#,
        )
        .unwrap();
        assert!(!imported_mcp_client.enabled);
        assert_eq!(imported_mcp_client.transport, McpClientTransport::Stdio);
        assert!(!imported_mcp_client.has_saved_auth_token);
        assert_eq!(imported_mcp_client.auth_bound_scope, None);
        assert_eq!(imported_mcp_client.launch_confirmed_fingerprint, None);
        assert!(imported_mcp_client.arg_secret_refs.is_empty());
        assert!(imported_mcp_client.url_secret_params.is_empty());
        assert_eq!(imported_mcp_client.config_version, 0);
        assert!(imported_mcp_client.approved_tools.is_empty());

        let assist = &prefs.command_assist;
        assert!(assist.local_prediction_enabled);
        assert!(assist.record_command_history);
        assert!(!assist.cross_host_history_enabled);
        assert!(assist.nl_local_detect_enabled);
        assert!(!assist.nl_online_convert_enabled);
        assert!(!assist.llm_prediction_prefix_egress_enabled);
        assert_eq!(assist.llm_prediction_debounce_ms, 600);
        assert!(!assist.nl_include_terminal_context);
        assert_eq!(assist.nl_terminal_context_lines, 20);
        assert_eq!(assist.max_history_entries, 2000);
        assert_eq!(assist.online_egress_confirmed_scope, None);
        assert_eq!(assist.nl_egress_grant, None);
        assert_eq!(assist.prefix_egress_grant, None);
        assert!(assist.validate().is_ok());
    }

    #[test]
    fn command_assist_egress_grant_enforces_scope_model_and_context_bounds() {
        let scope_a = CredentialEndpointScope::from_url("https://api.openai.com/v1").unwrap();
        let scope_b = CredentialEndpointScope::from_url("https://api.other.com/v1").unwrap();

        let no_ctx = CommandAssistEgressGrant {
            endpoint_scope: scope_a.clone(),
            model: "gpt-4o-mini".into(),
            include_terminal_context: false,
            max_terminal_context_lines: 0,
        };
        assert!(no_ctx.covers(&scope_a, "gpt-4o-mini", false, 0));
        assert!(!no_ctx.covers(&scope_a, "gpt-4o-mini", true, 10));
        assert!(!no_ctx.covers(&scope_b, "gpt-4o-mini", false, 0));
        assert!(!no_ctx.covers(&scope_a, "gpt-4.1", false, 0));

        let with_ctx = CommandAssistEgressGrant {
            endpoint_scope: scope_a.clone(),
            model: "gpt-4o-mini".into(),
            include_terminal_context: true,
            max_terminal_context_lines: 20,
        };
        assert!(with_ctx.covers(&scope_a, "gpt-4o-mini", false, 0));
        assert!(with_ctx.covers(&scope_a, "gpt-4o-mini", true, 20));
        assert!(with_ctx.covers(&scope_a, "gpt-4o-mini", true, 10));
        assert!(!with_ctx.covers(&scope_a, "gpt-4o-mini", true, 21));

        let empty_model = CommandAssistEgressGrant {
            endpoint_scope: scope_a.clone(),
            model: "  ".into(),
            include_terminal_context: true,
            max_terminal_context_lines: 20,
        };
        assert!(!empty_model.covers(&scope_a, "", false, 0));
        assert!(!empty_model.covers(&scope_a, "gpt-4o-mini", false, 0));

        let mut settings = CommandAssistSettings {
            online_egress_confirmed_scope: Some(scope_a.clone()),
            nl_egress_grant: Some(with_ctx),
            prefix_egress_grant: Some(no_ctx),
            ..CommandAssistSettings::default()
        };
        settings.clear_egress_grants();
        assert_eq!(settings.online_egress_confirmed_scope, None);
        assert_eq!(settings.nl_egress_grant, None);
        assert_eq!(settings.prefix_egress_grant, None);
    }

    #[test]
    fn validates_llm_mcp_server_and_command_assist_bounds() {
        let scope = CredentialEndpointScope::from_url("https://api.openai.com/v1").unwrap();
        let configured_llm = LlmConfig {
            base_url: "https://api.openai.com/v1/".into(),
            model: "gpt-4o-mini".into(),
            has_saved_api_key: true,
            api_key_bound_scope: Some(scope),
            ..LlmConfig::default()
        };
        assert!(configured_llm.validate().is_ok());
        assert!(configured_llm.is_configured());
        assert!(configured_llm.api_key_scope_matches());

        let changed_llm = LlmConfig {
            base_url: "https://evil.example.com/v1".into(),
            ..configured_llm
        };
        assert!(!changed_llm.api_key_scope_matches());

        for bad_llm in [
            LlmConfig {
                base_url: "ftp://bad.example.com".into(),
                ..LlmConfig::default()
            },
            LlmConfig {
                model: "bad\nmodel".into(),
                ..LlmConfig::default()
            },
            LlmConfig {
                timeout_secs: 4,
                ..LlmConfig::default()
            },
            LlmConfig {
                timeout_secs: 301,
                ..LlmConfig::default()
            },
            LlmConfig {
                max_tool_rounds: 0,
                ..LlmConfig::default()
            },
            LlmConfig {
                max_tool_rounds: 21,
                ..LlmConfig::default()
            },
            LlmConfig {
                max_tools_per_round: 0,
                ..LlmConfig::default()
            },
            LlmConfig {
                max_tools_per_round: 11,
                ..LlmConfig::default()
            },
            LlmConfig {
                max_total_tool_calls: 0,
                ..LlmConfig::default()
            },
            LlmConfig {
                max_total_tool_calls: 51,
                ..LlmConfig::default()
            },
            LlmConfig {
                max_tool_result_bytes: 0,
                ..LlmConfig::default()
            },
            LlmConfig {
                max_turn_duration_secs: 0,
                ..LlmConfig::default()
            },
        ] {
            assert!(bad_llm.validate().is_err());
        }

        for bad_mcp in [
            McpServerSettings {
                port: 0,
                ..McpServerSettings::default()
            },
            McpServerSettings {
                max_terminal_lines: 0,
                ..McpServerSettings::default()
            },
            McpServerSettings {
                max_terminal_lines: 1001,
                ..McpServerSettings::default()
            },
            McpServerSettings {
                max_sftp_bytes: 0,
                ..McpServerSettings::default()
            },
            McpServerSettings {
                max_sftp_bytes: 4_194_305,
                ..McpServerSettings::default()
            },
        ] {
            assert!(bad_mcp.validate().is_err());
        }

        for bad_assist in [
            CommandAssistSettings {
                llm_prediction_debounce_ms: 249,
                ..CommandAssistSettings::default()
            },
            CommandAssistSettings {
                llm_prediction_debounce_ms: 2001,
                ..CommandAssistSettings::default()
            },
            CommandAssistSettings {
                nl_terminal_context_lines: 4,
                ..CommandAssistSettings::default()
            },
            CommandAssistSettings {
                nl_terminal_context_lines: 61,
                ..CommandAssistSettings::default()
            },
            CommandAssistSettings {
                max_history_entries: 0,
                ..CommandAssistSettings::default()
            },
        ] {
            assert!(bad_assist.validate().is_err());
        }
    }
}
