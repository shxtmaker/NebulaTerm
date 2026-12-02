use anyhow::{Context, Result, bail, ensure};
use core_model::{HostProtocol, WorkspaceData, new_id, validate_key, validate_snippet};
use std::{
    collections::{HashMap, HashSet},
    fs::File,
    io::Read,
    path::Path,
};

pub const MAX_IMPORT_BYTES: usize = 8 * 1024 * 1024;
pub(crate) const MAX_RECORDS: usize = 10_000;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ImportCounts {
    pub hosts: usize,
    pub snippets: usize,
    pub keys: usize,
    pub forwards: usize,
    pub groups: usize,
}

#[derive(Debug, Clone)]
pub struct WorkspaceImport {
    records: WorkspaceData,
}

impl WorkspaceImport {
    pub fn read(path: &Path) -> Result<Self> {
        let mut text = String::new();
        File::open(path)
            .context("Open import file")?
            .take(MAX_IMPORT_BYTES as u64 + 1)
            .read_to_string(&mut text)
            .context("Read UTF-8 import file")?;
        Self::parse(&text)
    }

    pub fn parse(text: &str) -> Result<Self> {
        ensure!(text.len() <= MAX_IMPORT_BYTES, "Import exceeds 8 MiB");
        let text = text.trim_start_matches('\u{feff}').trim_start();
        let mut records = if text.starts_with('{') || text.starts_with('[') {
            let value: serde_json::Value =
                serde_json::from_str(text).context("Invalid workspace JSON")?;
            let object = value
                .as_object()
                .context("Workspace JSON must be an object")?;
            for key in object.keys() {
                ensure!(
                    [
                        "hosts",
                        "snippets",
                        "keys",
                        "forwards",
                        "groups",
                        "preferences"
                    ]
                    .contains(&key.as_str()),
                    "Unknown workspace field: {key}"
                );
            }
            let records: WorkspaceData =
                serde_json::from_value(value).context("Invalid workspace records")?;
            records
        } else {
            WorkspaceData {
                hosts: crate::try_import_ssh_config(text)?,
                ..WorkspaceData::default()
            }
        };
        let count = records.hosts.len()
            + records.snippets.len()
            + records.keys.len()
            + records.forwards.len()
            + records.groups.len();
        ensure!(count != 0, "No supported records found in this import");
        ensure!(count <= MAX_RECORDS, "Import exceeds 10000 records");
        for host in &mut records.hosts {
            host.validate().context("Invalid imported host")?;
            clean_text(&host.label, "Host name")?;
            if host.group.is_empty() {
                host.group = "Personal".into();
            }
            clean_text(&host.group, "Host group")?;
            for tag in &host.tags {
                clean_text(tag, "Host tag")?;
            }
        }
        for snippet in &mut records.snippets {
            validate_snippet(&snippet.name, &snippet.command)
                .context("Invalid imported snippet")?;
            if snippet.group.is_empty() {
                snippet.group = "Personal".into();
            }
            clean_text(&snippet.group, "Snippet group")?;
        }
        for key in &records.keys {
            validate_key(&key.name, &key.private_key_path)
                .context("Invalid imported key reference")?;
        }
        let _hosts = unique_ids(records.hosts.iter().map(|host| host.id.as_str()), "host")?;
        let host_protocols: HashMap<&str, HostProtocol> = records
            .hosts
            .iter()
            .map(|host| (host.id.as_str(), host.protocol))
            .collect();
        unique_ids(
            records.snippets.iter().map(|item| item.id.as_str()),
            "snippet",
        )?;
        unique_ids(records.keys.iter().map(|item| item.id.as_str()), "key")?;
        unique_ids(
            records.forwards.iter().map(|item| item.id.as_str()),
            "forward",
        )?;
        for forward in &records.forwards {
            forward
                .validate()
                .context("Invalid imported forwarding definition")?;
            clean_text(&forward.name, "Forward name")?;
            match host_protocols.get(forward.host_id.as_str()) {
                None => bail!("Forwarding definition references a host missing from the import"),
                Some(&protocol) if protocol != HostProtocol::Ssh => bail!(
                    "Forwarding definition '{}' targets non-SSH host '{}' ({})",
                    forward.name,
                    forward.host_id,
                    protocol.label()
                ),
                Some(_) => {}
            }
        }
        let mut groups = HashSet::new();
        for group in &records.groups {
            clean_text(group, "Group name")?;
        }
        records.groups.retain(|group| groups.insert(group.clone()));
        for group in records
            .hosts
            .iter()
            .map(|host| &host.group)
            .chain(records.snippets.iter().map(|snippet| &snippet.group))
        {
            if groups.insert(group.clone()) {
                records.groups.push(group.clone());
            }
        }
        records.preferences = Default::default();
        Ok(Self { records })
    }

    pub fn counts(&self) -> ImportCounts {
        ImportCounts {
            hosts: self.records.hosts.len(),
            snippets: self.records.snippets.len(),
            keys: self.records.keys.len(),
            forwards: self.records.forwards.len(),
            groups: self.records.groups.len(),
        }
    }

    pub fn unspecified_user_hosts(&self) -> usize {
        self.records
            .hosts
            .iter()
            .filter(|host| host.username.is_empty())
            .count()
    }

    pub fn merge_into(&self, current: &WorkspaceData) -> WorkspaceData {
        let mut merged = current.clone();
        let mut host_ids = HashMap::new();
        for mut host in self.records.hosts.clone() {
            let id = new_id();
            host_ids.insert(host.id.clone(), id.clone());
            host.id = id;
            host.has_saved_password = false;
            merged.hosts.push(host);
        }
        for mut snippet in self.records.snippets.clone() {
            snippet.id = new_id();
            merged.snippets.push(snippet);
        }
        for mut key in self.records.keys.clone() {
            key.id = new_id();
            merged.keys.push(key);
        }
        for mut forward in self.records.forwards.clone() {
            forward.id = new_id();
            forward.host_id = host_ids[&forward.host_id].clone();
            merged.forwards.push(forward);
        }
        let mut groups: HashSet<_> = merged.groups.iter().cloned().collect();
        for group in &self.records.groups {
            if groups.insert(group.clone()) {
                merged.groups.push(group.clone());
            }
        }
        merged
    }
}

fn clean_text(value: &str, label: &str) -> Result<()> {
    ensure!(
        !value.trim().is_empty() && !value.chars().any(char::is_control),
        "{label} is empty or contains control characters"
    );
    Ok(())
}

fn unique_ids<'a>(ids: impl Iterator<Item = &'a str>, kind: &str) -> Result<HashSet<&'a str>> {
    let mut seen = HashSet::new();
    for id in ids {
        clean_text(id, "Record ID")?;
        ensure!(seen.insert(id), "Duplicate {kind} IDs in import");
    }
    Ok(seen)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::Store;
    use core_model::{ForwardKind, Host, KeyReference, PortForward, Snippet};

    fn source() -> WorkspaceData {
        WorkspaceData {
            hosts: vec![Host {
                id: "source-host".into(),
                label: "Imported web".into(),
                address: "import.example.test".into(),
                group: "Work".into(),
                ..Host::default()
            }],
            snippets: vec![Snippet {
                id: "source-snippet".into(),
                name: "Inspect".into(),
                command: "df -h\n\tuname -a\n".into(),
                group: "Work".into(),
            }],
            keys: vec![KeyReference {
                id: "source-key".into(),
                name: "External reference".into(),
                private_key_path: std::env::temp_dir().join("not-read-by-import.key"),
            }],
            forwards: vec![PortForward {
                id: "source-forward".into(),
                name: "Database".into(),
                host_id: "source-host".into(),
                kind: ForwardKind::Local,
                bind_port: 15432,
                target_address: "127.0.0.1".into(),
                target_port: 5432,
                auto_start: false,
            }],
            groups: vec!["Work".into(), "Empty group".into()],
            ..WorkspaceData::default()
        }
    }

    #[test]
    fn config_import_and_repeated_imports_keep_independent_host_references() -> Result<()> {
        let preview = WorkspaceImport::parse(
            "\u{feff}Host loopback\n HostName 127.0.0.1\n User fixture\n Port 2222\n ProxyCommand ignored-command\n",
        )?;
        assert_eq!(preview.counts().hosts, 1);
        assert_eq!(preview.counts().groups, 1);
        assert_eq!(preview.unspecified_user_hosts(), 0);
        let first = preview.merge_into(&WorkspaceData::default());
        let second = preview.merge_into(&first);
        assert_ne!(first.hosts[0].id, second.hosts[1].id);
        assert_eq!(second.groups, vec!["Personal"]);
        assert_eq!(second.hosts[1].address, "127.0.0.1");
        assert_eq!(second.hosts[1].port, 2222);
        assert_eq!(second.hosts[1].jump_host, None);
        let json = WorkspaceImport::parse(&serde_json::to_string(&source())?)?;
        let first = json.merge_into(&second);
        let twice = json.merge_into(&first);
        assert_ne!(twice.forwards[0].host_id, twice.forwards[1].host_id);
        assert_eq!(twice.forwards[0].host_id, twice.hosts[2].id);
        assert_eq!(twice.forwards[1].host_id, twice.hosts[3].id);
        Ok(())
    }

    #[test]
    fn failed_import_save_preserves_existing_records_and_audit() -> Result<()> {
        let mut store = Store::memory()?;
        let original = source();
        store.save(&original)?;
        let event = core_model::AuditEvent::new(None, "fixture", "existing event", "saved");
        store.append_audit(&event)?;
        let import = WorkspaceImport::parse(&serde_json::to_string(&source())?)?;
        store.connection.execute_batch("CREATE TRIGGER reject_import BEFORE UPDATE ON workspace BEGIN SELECT RAISE(ABORT, 'fixture write failure'); END;")?;
        assert!(store.save(&import.merge_into(&original)).is_err());
        assert_eq!(store.load()?, original);
        assert_eq!(store.audit_events(10)?, vec![event]);
        Ok(())
    }

    #[test]
    fn malformed_imports_are_rejected_before_any_records_can_be_applied() -> Result<()> {
        let valid = serde_json::to_value(source())?;
        let mut duplicate = valid.clone();
        duplicate["hosts"]
            .as_array_mut()
            .unwrap()
            .push(valid["hosts"][0].clone());
        let mut dangling = valid.clone();
        dangling["forwards"][0]["host_id"] = "existing-host-not-in-backup".into();
        let mut bad_command = valid.clone();
        bad_command["snippets"][0]["command"] = "\u{1b}[2J".into();
        let mut bad_path = valid.clone();
        bad_path["keys"][0]["private_key_path"] = "relative-key".into();
        let mut empty_id = valid.clone();
        empty_id["keys"][0]["id"] = "".into();
        let mut invalid_host = valid.clone();
        invalid_host["hosts"][0]["address"] = "-oProxyCommand=unsafe".into();
        let mut invalid_port = valid.clone();
        invalid_port["forwards"][0]["bind_port"] = 0.into();
        for (name, value) in [
            ("duplicate IDs", duplicate),
            ("dangling forward", dangling),
            ("terminal control bytes", bad_command),
            ("relative key path", bad_path),
            ("empty ID", empty_id),
            ("invalid host", invalid_host),
            ("invalid port", invalid_port),
        ] {
            assert!(
                WorkspaceImport::parse(&value.to_string()).is_err(),
                "Accepted {name}"
            );
        }
        for text in [
            "{}",
            "[]",
            "{\"unrelated\":[]}",
            "{bad",
            "Host *\n User ignored",
        ] {
            assert!(WorkspaceImport::parse(text).is_err(), "Accepted {text}");
        }
        assert!(WorkspaceImport::parse(&" ".repeat(MAX_IMPORT_BYTES + 1)).is_err());
        let too_many = serde_json::json!({"groups": vec!["Group"; MAX_RECORDS + 1]});
        assert!(WorkspaceImport::parse(&too_many.to_string()).is_err());
        Ok(())
    }

    #[test]
    fn import_preserves_all_record_types_and_rebinds_forwards_without_overwriting_local_data()
    -> Result<()> {
        let mut store = Store::memory()?;
        let mut existing = source();
        existing.hosts[0].label = "Existing host with colliding ID".into();
        existing.preferences.qoder_executable = "trusted-local-cli.exe".into();
        existing.preferences.terminal_font_size = 19.;
        store.save(&existing)?;
        let imported = source();
        let preview = WorkspaceImport::parse(&serde_json::to_string(&imported)?)?;
        assert_eq!(
            preview.counts(),
            ImportCounts {
                hosts: 1,
                snippets: 1,
                keys: 1,
                forwards: 1,
                groups: 2
            }
        );
        assert_eq!(store.load()?, existing, "Preview must not save anything");
        let merged = preview.merge_into(&existing);
        store.save(&merged)?;
        let actual = store.load()?;
        assert_eq!(actual.hosts.len(), 2);
        assert_eq!(actual.hosts[0], existing.hosts[0]);
        assert_ne!(actual.hosts[1].id, existing.hosts[0].id);
        assert_eq!(actual.forwards[1].host_id, actual.hosts[1].id);
        assert_eq!(actual.forwards[0], existing.forwards[0]);
        assert_ne!(actual.forwards[1].id, imported.forwards[0].id);
        assert_ne!(actual.snippets[1].id, imported.snippets[0].id);
        assert_ne!(actual.keys[1].id, imported.keys[0].id);
        assert_eq!(actual.snippets[1].command, imported.snippets[0].command);
        assert_eq!(
            actual.keys[1].private_key_path,
            imported.keys[0].private_key_path
        );
        assert_eq!(actual.groups, existing.groups);
        assert_eq!(actual.preferences, existing.preferences);
        Ok(())
    }

    #[test]
    fn task23_import_rejects_forward_targeting_non_ssh_host() {
        let mut ws = source();
        ws.hosts[0].protocol = core_model::HostProtocol::Telnet;
        ws.hosts[0].port = 23;
        let json = serde_json::to_string(&ws).unwrap();
        let err = WorkspaceImport::parse(&json)
            .expect_err("Import containing a forward targeting a non-SSH host must fail");
        assert!(
            err.to_string().to_ascii_lowercase().contains("ssh"),
            "unexpected error: {err:#}"
        );
    }
}
