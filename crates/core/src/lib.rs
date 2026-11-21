use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};
use thiserror::Error;
use uuid::Uuid;

#[derive(Debug, Error, PartialEq)]
#[error("{0}")]
pub struct ValidationError(pub String);

pub fn new_id() -> String {
    Uuid::new_v4().to_string()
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
        }
    }
}

impl Host {
    pub fn validate(&self) -> Result<(), ValidationError> {
        if self.label.trim().is_empty() {
            return Err(ValidationError("Host name is required".into()));
        }
        validate_endpoint(&self.address)?;
        if self.port == 0 {
            return Err(ValidationError("Port must be between 1 and 65535".into()));
        }
        if !self.username.is_empty()
            && (self.username.starts_with('-')
                || !self
                    .username
                    .chars()
                    .all(|c| c.is_ascii_alphanumeric() || "._-\\".contains(c)))
        {
            return Err(ValidationError("Invalid SSH username".into()));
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
        if let Some(path) = &self.identity_file {
            if path.as_os_str().is_empty() || path.to_string_lossy().contains(['\n', '\r', '\0']) {
                return Err(ValidationError("Invalid identity file path".into()));
            }
        }
        Ok(())
    }

    pub fn matches(&self, query: &str) -> bool {
        let query = query.to_lowercase();
        [&self.label, &self.address, &self.username, &self.group]
            .iter()
            .any(|value| value.to_lowercase().contains(&query))
            || self
                .tags
                .iter()
                .any(|tag| tag.to_lowercase().contains(&query))
    }

    pub fn destination(&self) -> String {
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

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
pub enum ForwardKind {
    Local,
    Remote,
    Dynamic,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct PortForward {
    pub id: String,
    pub name: String,
    pub host_id: String,
    pub kind: ForwardKind,
    pub bind_port: u16,
    pub target_address: String,
    pub target_port: u16,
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

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(default)]
pub struct Preferences {
    pub terminal_font_size: f32,
    pub terminal_scrollback: usize,
    pub qoder_executable: PathBuf,
    pub language: String,
}

impl Default for Preferences {
    fn default() -> Self {
        Self {
            terminal_font_size: 14.0,
            terminal_scrollback: 10_000,
            qoder_executable: "qodercli".into(),
            language: "en".into(),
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
}
