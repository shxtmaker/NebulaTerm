use super::*;
use core_model::{
    CommandAssistSettings, CredentialEndpointScope, ExternalMcpServerPolicy, ForwardKind, Host,
    KeyReference, LlmConfig, McpClientServerConfig, McpClientTransport, McpServerSettings,
    PortForward, Preferences, Snippet, new_id,
};
use std::{fs, path::PathBuf};

struct TestDatabase(PathBuf);

impl TestDatabase {
    fn new() -> Self {
        Self(std::env::temp_dir().join(format!("workspace-store-{}.sqlite", new_id())))
    }
}

impl Drop for TestDatabase {
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.0);
        if let (Some(parent), Some(file_name)) = (
            self.0.parent(),
            self.0.file_name().and_then(|name| name.to_str()),
        ) {
            let prefix = format!("{file_name}.v");
            if let Ok(entries) = fs::read_dir(parent) {
                for entry in entries.flatten() {
                    if let Some(name) = entry.file_name().to_str()
                        && name.starts_with(&prefix)
                        && name.contains(".pre-v6.bak")
                    {
                        let _ = fs::remove_file(entry.path());
                    }
                }
            }
        }
    }
}

struct TempDirGuard(PathBuf);

impl TempDirGuard {
    fn new(prefix: &str) -> Result<Self> {
        let dir = std::env::temp_dir().join(format!("{prefix}-{}", new_id()));
        fs::create_dir_all(&dir)?;
        Ok(Self(dir))
    }
}

impl Drop for TempDirGuard {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn workspace() -> WorkspaceData {
    WorkspaceData {
        hosts: vec![Host {
            id: "host-1".into(),
            label: "Production 'web'".into(),
            address: "2001:db8::1".into(),
            port: 2222,
            username: "deploy".into(),
            group: "Work".into(),
            tags: vec!["linux".into(), "生产".into()],
            identity_file: Some("keys/id ed25519".into()),
            jump_host: Some("ops@bastion.example:2200".into()),
            favorite: true,
            ..Host::default()
        }],
        snippets: vec![Snippet {
            id: "snippet-1".into(),
            name: "Inspect".into(),
            command: "uname -a\nprintf '%s' \"hello\"".into(),
            group: "Work".into(),
        }],
        keys: vec![KeyReference {
            id: "key-1".into(),
            name: "Deploy key".into(),
            private_key_path: "keys/id ed25519".into(),
        }],
        forwards: vec![PortForward {
            id: "forward-1".into(),
            name: "Database".into(),
            host_id: "host-1".into(),
            kind: ForwardKind::Local,
            bind_port: 15432,
            target_address: "localhost".into(),
            target_port: 5432,
            auto_start: false,
        }],
        groups: vec!["Personal".into(), "Work".into()],
        preferences: Preferences {
            terminal_font_size: 16.5,
            terminal_scrollback: 25_000,
            language: "zh-CN".into(),
            llm: LlmConfig {
                base_url: "https://api.openai.com/v1".into(),
                model: "gpt-4o-mini".into(),
                ..LlmConfig::default()
            },
            ..Preferences::default()
        },
    }
}

fn audit(id: &str) -> AuditEvent {
    AuditEvent {
        id: id.into(),
        timestamp: "2026-01-02T03:04:05Z".into(),
        host_id: Some("host-1".into()),
        action: "connect".into(),
        detail: "Connected to 'web'\nvia bastion".into(),
        outcome: "success".into(),
    }
}

#[test]
fn fresh_store_has_defaults_and_versioned_schema() -> Result<()> {
    let store = Store::memory()?;
    assert_eq!(store.load()?, WorkspaceData::default());
    assert!(store.audit_events(10)?.is_empty());
    let version: i64 = store
        .connection
        .query_row("PRAGMA user_version", [], |row| row.get(0))?;
    assert_eq!(version, SCHEMA_VERSION);
    for table in [
        "workspace",
        "audit_events",
        "host_credentials",
        "secret_entries",
        "command_history",
    ] {
        let exists: i64 = store.connection.query_row(
            "SELECT COUNT(*) FROM sqlite_schema WHERE type = 'table' AND name = ?1",
            [table],
            |row| row.get(0),
        )?;
        assert_eq!(exists, 1, "missing table {table}");
    }
    let idx_exists: i64 = store.connection.query_row(
        "SELECT COUNT(*) FROM sqlite_schema WHERE type = 'index' AND name = 'idx_command_history_scope_recent'",
        [],
        |row| row.get(0),
    )?;
    assert_eq!(idx_exists, 1);
    Ok(())
}

#[test]
fn complete_workspace_round_trips_without_credential_fields() -> Result<()> {
    let mut store = Store::memory()?;
    let expected = workspace();
    store.save(&expected)?;
    assert_eq!(store.load()?, expected);
    let json: String =
        store
            .connection
            .query_row("SELECT data FROM workspace WHERE id = 1", [], |row| {
                row.get(0)
            })?;
    let value: serde_json::Value = serde_json::from_str(&json)?;
    assert_eq!(value["keys"][0]["private_key_path"], "keys/id ed25519");
    assert!(!json.contains("password"));
    assert!(!json.contains("private_key_contents"));
    assert!(value.get("audit_events").is_none());
    store.save(&WorkspaceData::default())?;
    assert_eq!(store.load()?, WorkspaceData::default());
    Ok(())
}

#[test]
fn workspace_and_audits_survive_reopening_a_file() -> Result<()> {
    let file = TestDatabase::new();
    let expected = workspace();
    let event = audit("persisted");
    {
        let mut store = Store::open(&file.0)?;
        store.save(&expected)?;
        store.append_audit(&event)?;
    }
    let store = Store::open(&file.0)?;
    assert_eq!(store.load()?, expected);
    assert_eq!(store.audit_events(10)?, vec![event]);
    Ok(())
}

#[test]
fn audit_is_independent_ordered_limited_and_append_only() -> Result<()> {
    let mut store = Store::memory()?;
    store.save(&workspace())?;
    let first = audit("first");
    let second = audit("second");
    let mut last = audit("last");
    last.timestamp = "2000-01-01T00:00:00Z".into();
    last.host_id = None;
    for event in [&first, &second, &last] {
        store.append_audit(event)?;
    }
    // Removing hosts must not remove their audit history.
    store.save(&WorkspaceData::default())?;
    assert!(store.audit_events(0)?.is_empty());
    assert_eq!(store.audit_events(1)?, vec![last.clone()]);
    assert_eq!(store.audit_events(2)?, vec![last.clone(), second.clone()]);
    let mut duplicate = first.clone();
    duplicate.detail = "must not replace original".into();
    assert!(store.append_audit(&duplicate).is_err());
    assert_eq!(store.audit_events(usize::MAX)?, vec![last, second, first]);
    assert_eq!(store.load()?, WorkspaceData::default());
    Ok(())
}

#[test]
fn failed_save_rolls_back_workspace_and_trigger_side_effects() -> Result<()> {
    let mut store = Store::memory()?;
    let original = workspace();
    let original_audit = audit("original");
    store.save(&original)?;
    store.append_audit(&original_audit)?;
    // RAISE(FAIL) leaves statement changes in the transaction; rollback must undo them.
    store.connection.execute_batch(
        "CREATE TRIGGER fail_save AFTER UPDATE ON workspace BEGIN
            INSERT INTO audit_events (id, timestamp, action, detail, outcome)
                VALUES ('partial', 'now', 'save', 'partial write', 'failed');
            SELECT RAISE(FAIL, 'simulated save failure');
        END;",
    )?;
    assert!(store.save(&WorkspaceData::default()).is_err());
    assert_eq!(store.revision.get(), 2);
    assert_eq!(store.load()?, original);
    assert_eq!(store.audit_events(10)?, vec![original_audit]);
    store.connection.execute_batch("DROP TRIGGER fail_save")?;
    store.save(&WorkspaceData::default())?;
    assert_eq!(store.revision.get(), 3);
    assert_eq!(store.load()?, WorkspaceData::default());
    Ok(())
}

#[test]
fn failed_audit_append_rolls_back_all_changes() -> Result<()> {
    let store = Store::memory()?;
    store.connection.execute_batch(
        "CREATE TRIGGER fail_audit AFTER INSERT ON audit_events BEGIN
            UPDATE workspace SET data = 'invalid JSON' WHERE id = 1;
            SELECT RAISE(FAIL, 'simulated audit failure');
        END;",
    )?;
    assert!(store.append_audit(&audit("failed")).is_err());
    assert!(store.audit_events(10)?.is_empty());
    assert_eq!(store.load()?, WorkspaceData::default());
    store.connection.execute_batch("DROP TRIGGER fail_audit")?;
    store.append_audit(&audit("success"))?;
    assert_eq!(store.audit_events(10)?.len(), 1);
    Ok(())
}

#[test]
fn non_finite_preferences_cannot_overwrite_valid_data() -> Result<()> {
    let mut store = Store::memory()?;
    let original = workspace();
    store.save(&original)?;
    for size in [f32::NAN, f32::INFINITY, f32::NEG_INFINITY] {
        let mut invalid = original.clone();
        invalid.preferences.terminal_font_size = size;
        assert!(store.save(&invalid).is_err());
        assert_eq!(store.load()?, original);
    }
    Ok(())
}

#[test]
fn malformed_workspace_json_is_an_error_not_a_reset() -> Result<()> {
    for invalid in ["{broken", "null", r#"{"hosts":"not an array"}"#] {
        let file = TestDatabase::new();
        {
            let mut store = Store::open(&file.0)?;
            store
                .connection
                .execute("UPDATE workspace SET data = ?1", [invalid])?;
            assert!(store.load().is_err());
            assert!(store.save(&workspace()).is_err());
        }
        assert!(Store::open(&file.0).is_err());
        let connection = Connection::open(&file.0)?;
        let unchanged: String =
            connection.query_row("SELECT data FROM workspace WHERE id = 1", [], |row| {
                row.get(0)
            })?;
        assert_eq!(unchanged, invalid);
    }
    Ok(())
}

#[test]
fn non_sqlite_file_is_not_replaced() -> Result<()> {
    let file = TestDatabase::new();
    let bytes = vec![0xa5; 256];
    fs::write(&file.0, &bytes)?;
    assert!(Store::open(&file.0).is_err());
    assert_eq!(fs::read(&file.0)?, bytes);
    Ok(())
}

#[test]
fn missing_workspace_row_is_not_recreated() -> Result<()> {
    let file = TestDatabase::new();
    {
        let mut store = Store::open(&file.0)?;
        store.connection.execute("DELETE FROM workspace", [])?;
        assert!(store.load().is_err());
        assert!(store.save(&workspace()).is_err());
    }
    assert!(Store::open(&file.0).is_err());
    let connection = Connection::open(&file.0)?;
    let count: i64 =
        connection.query_row("SELECT COUNT(*) FROM workspace", [], |row| row.get(0))?;
    assert_eq!(count, 0);
    Ok(())
}

#[test]
fn missing_versioned_tables_are_not_repaired_silently() -> Result<()> {
    for table in [
        "workspace",
        "audit_events",
        "host_credentials",
        "secret_entries",
        "command_history",
    ] {
        let file = TestDatabase::new();
        {
            let store = Store::open(&file.0)?;
            store
                .connection
                .execute_batch(&format!("DROP TABLE {table}"))?;
        }
        assert!(Store::open(&file.0).is_err());
        let connection = Connection::open(&file.0)?;
        let count: i64 = connection.query_row(
            "SELECT COUNT(*) FROM sqlite_schema WHERE name = ?1",
            [table],
            |row| row.get(0),
        )?;
        assert_eq!(count, 0);
    }
    Ok(())
}

#[test]
fn unsupported_schema_version_is_left_unchanged() -> Result<()> {
    let file = TestDatabase::new();
    {
        let mut store = Store::open(&file.0)?;
        store.save(&workspace())?;
        store.connection.pragma_update(None, "user_version", 99)?;
    }
    let error = Store::open(&file.0)
        .err()
        .expect("future schema must be rejected");
    assert!(format!("{error:#}").contains("Unsupported database schema version 99"));
    let connection = Connection::open(&file.0)?;
    let version: i64 = connection.query_row("PRAGMA user_version", [], |row| row.get(0))?;
    assert_eq!(version, 99);
    assert_eq!(read_workspace(&connection)?.1, workspace());
    Ok(())
}

#[test]
fn unversioned_existing_database_is_not_adopted_or_overwritten() -> Result<()> {
    let file = TestDatabase::new();
    {
        let connection = Connection::open(&file.0)?;
        connection.execute_batch(
            "CREATE TABLE unrelated (value TEXT); INSERT INTO unrelated VALUES ('keep');",
        )?;
    }
    assert!(Store::open(&file.0).is_err());
    let connection = Connection::open(&file.0)?;
    let version: i64 = connection.query_row("PRAGMA user_version", [], |row| row.get(0))?;
    assert_eq!(version, 0);
    let value: String =
        connection.query_row("SELECT value FROM unrelated", [], |row| row.get(0))?;
    assert_eq!(value, "keep");
    let count: i64 = connection.query_row(
        "SELECT COUNT(*) FROM sqlite_schema WHERE name IN ('workspace', 'audit_events')",
        [],
        |row| row.get(0),
    )?;
    assert_eq!(count, 0);
    Ok(())
}

#[test]
fn malformed_audit_rows_are_reported_not_skipped() -> Result<()> {
    let store = Store::memory()?;
    store.append_audit(&audit("broken"))?;
    store
        .connection
        .execute("UPDATE audit_events SET detail = x'ff00'", [])?;
    assert!(store.audit_events(10).is_err());
    Ok(())
}

#[test]
fn import_concrete_aliases_with_all_supported_fields() {
    let hosts = import_ssh_config(
        r#"
        Host web staging
            HostName example.test
            User deploy
            Port 2222
            IdentityFile "~/.ssh/id deploy"
            ProxyJump ops@bastion.test:2200
        Host ipv6
            HostName 2001:db8::1
        "#,
    );
    assert_eq!(hosts.len(), 3);
    for host in &hosts[..2] {
        assert_eq!(host.address, "example.test");
        assert_eq!(host.username, "deploy");
        assert_eq!(host.port, 2222);
        assert_eq!(host.identity_file, Some(PathBuf::from("~/.ssh/id deploy")));
        assert_eq!(host.jump_host.as_deref(), Some("ops@bastion.test:2200"));
        assert!(host.validate().is_ok());
    }
    assert_eq!(hosts[0].label, "web");
    assert_eq!(hosts[1].label, "staging");
    assert_ne!(hosts[0].id, hosts[1].id);
    assert_eq!(hosts[2].address, "2001:db8::1");
    assert_eq!(hosts[2].port, 22);
    assert_eq!(hosts[2].username, Host::default().username);
}

#[test]
fn wildcard_global_and_match_directives_never_leak() {
    let hosts = import_ssh_config(
        r#"
        User global
        HostName global.invalid
        Host *
            User wildcard
            Port 9000
            IdentityFile wildcard-key
            ProxyJump wildcard-jump
        Host concrete
        Host *.internal
            HostName wildcard.invalid
        Host another
        Host mixed *.example
            User mixed
        Host negated !excluded
            Port 9999
        Host before-match
            User direct
        Match exec "never-run-this"
            User matched
            HostName match.invalid
        Match all
            ProxyJump match-jump
        Host after-match
        Host q?estion
            Port 9001
        "#,
    );
    assert_eq!(
        hosts
            .iter()
            .map(|host| host.label.as_str())
            .collect::<Vec<_>>(),
        ["concrete", "another", "before-match", "after-match"]
    );
    for host in &hosts {
        assert_eq!(host.address, host.label);
        assert_eq!(host.port, 22);
        assert_eq!(host.identity_file, None);
        assert_eq!(host.jump_host, None);
        let expected_user = if host.label == "before-match" {
            "direct"
        } else {
            ""
        };
        assert_eq!(host.username, expected_user);
    }
}

#[test]
fn import_handles_case_equals_comments_quotes_bom_and_crlf() {
    let hosts = import_ssh_config(concat!(
        "\u{feff}# config\r\n",
        "hOsT=quoted\r\n",
        " HOSTNAME = \"example.test\" # comment\r\n",
        " uSeR='deploy'\r\n",
        " PORT=2200\r\n",
        " IdentityFile=\"C:\\Users\\me\\.ssh\\id #1\" # comment\r\n",
        " ProxyJump = none\r\n",
    ));
    assert_eq!(hosts.len(), 1);
    assert_eq!(hosts[0].label, "quoted");
    assert_eq!(hosts[0].address, "example.test");
    assert_eq!(hosts[0].username, "deploy");
    assert_eq!(hosts[0].port, 2200);
    assert_eq!(
        hosts[0].identity_file,
        Some(PathBuf::from(r"C:\Users\me\.ssh\id #1"))
    );
    assert_eq!(hosts[0].jump_host, None);
}

#[test]
fn import_preserves_literal_paths_and_ignores_executable_directives() {
    let hosts = import_ssh_config(
        r#"
        Include "never-read-this-file"
        Host literal
            Include /not/read/*.conf
            ProxyCommand "never-run-this %h %p"
            UnknownOption "even an unterminated quote
            IdentityFile "$(never-run-this)/$HOME/%d/key"
        Host escaped
            IdentityFile ~/.ssh/key\ file\#1
        Host no-key
            IdentityFile none
        "#,
    );
    assert_eq!(hosts.len(), 3);
    assert_eq!(
        hosts[0].identity_file,
        Some(PathBuf::from("$(never-run-this)/$HOME/%d/key"))
    );
    assert_eq!(
        hosts[1].identity_file,
        Some(PathBuf::from("~/.ssh/key file#1"))
    );
    assert_eq!(hosts[2].identity_file, None);
}

#[test]
fn import_skips_invalid_entries_and_recovers_at_next_host() {
    for directive in [
        "Port 0",
        "Port 65536",
        "Port -1",
        "Port +22",
        "Port nope",
        "Port 22 23",
        "HostName",
        "HostName \"\"",
        "HostName -option",
        "HostName example;command",
        "User -option",
        "User \"two words\"",
        "User \"\"",
        "ProxyJump -option",
        "ProxyJump \"host;command\"",
        "ProxyJump one,two",
        "IdentityFile",
        "IdentityFile \"\"",
        "IdentityFile \"unclosed",
        "IdentityFile key\\",
        "IdentityFile \"bad\0path\"",
    ] {
        let text = format!("Host bad\n{directive}\nHost good\nHostName good.example\n");
        let hosts = import_ssh_config(&text);
        assert_eq!(hosts.len(), 1, "directive: {directive:?}");
        assert_eq!(hosts[0].label, "good", "directive: {directive:?}");
        assert_eq!(hosts[0].address, "good.example");
    }
}

#[test]
fn invalid_aliases_and_malformed_headers_do_not_create_or_inherit_hosts() {
    let hosts = import_ssh_config(
        "Host -bad good 'bad alias'\nUser deploy\nHost \"unclosed\nUser leaked\nHost\nPort 9999\nHost fresh\n",
    );
    assert_eq!(hosts.len(), 2);
    assert_eq!(hosts[0].label, "good");
    assert_eq!(hosts[0].username, "deploy");
    assert_eq!(hosts[1].label, "fresh");
    assert_eq!(hosts[1].username, "");
    assert_eq!(hosts[1].port, 22);
}

#[test]
fn first_values_and_first_valid_alias_definition_win() {
    let hosts = import_ssh_config(
        "Host repeat repeat\nHostName first.example\nHostName second.example\nUser first\nUser second\nPort 2200\nPort 99999\nIdentityFile first-key\nIdentityFile second-key\nProxyJump none\nProxyJump later-jump\nHost REPEAT\nHostName ignored.example\nHost retry\nPort 0\nHost retry\nPort 2222\n",
    );
    assert_eq!(hosts.len(), 2);
    assert_eq!(hosts[0].address, "first.example");
    assert_eq!(hosts[0].username, "first");
    assert_eq!(hosts[0].port, 2200);
    assert_eq!(hosts[0].identity_file, Some(PathBuf::from("first-key")));
    assert_eq!(hosts[0].jump_host, None);
    assert_eq!(hosts[1].label, "retry");
    assert_eq!(hosts[1].port, 2222);
}

#[test]
fn empty_or_pattern_only_config_imports_nothing() {
    for text in [
        "",
        "# only a comment",
        "Host *\nUser ignored",
        "Match all\nUser ignored",
    ] {
        assert!(import_ssh_config(text).is_empty());
    }
}

fn sample_host(id: &str, label: &str, address: &str) -> Host {
    Host {
        id: id.into(),
        label: label.into(),
        address: address.into(),
        ..Host::default()
    }
}

#[test]
fn concurrent_save_conflict_preserves_remote_and_merges_on_reload() -> Result<()> {
    let file = TestDatabase::new();
    let mut store1 = Store::open(&file.0)?;
    let mut store2 = Store::open(&file.0)?;
    let base1 = store1.load()?;
    let base2 = store2.load()?;
    assert_eq!(base1, WorkspaceData::default());
    assert_eq!(base1, base2);

    let host_a = sample_host("host-a", "Alpha", "alpha.example");
    let host_b = sample_host("host-b", "Beta", "beta.example");

    let mut local1 = base1;
    local1.hosts.push(host_a.clone());
    local1.groups.push("Personal".into());
    store1.save(&local1)?;
    assert_eq!(store1.revision.get(), 2);

    let mut local2 = base2.clone();
    local2.hosts.push(host_b.clone());
    local2.groups.push("Personal".into());
    let err = store2
        .save(&local2)
        .expect_err("Stale instance must fail with SaveConflict");
    assert!(is_save_conflict(&err));
    assert_eq!(
        err.downcast_ref::<SaveConflict>(),
        Some(&SaveConflict {
            expected: 1,
            actual: 2
        })
    );
    assert!(!is_save_conflict(&anyhow::Error::msg("non-conflict")));
    assert!(is_save_conflict(
        &anyhow::anyhow!(SaveConflict {
            expected: 1,
            actual: 2
        })
        .context("wrapped")
    ));
    assert_eq!(store2.revision.get(), 1);
    assert_eq!(store1.load()?, local1);

    let remote = store2.load()?;
    assert_eq!(store2.revision.get(), 2);
    assert_eq!(remote, local1);

    let merged = merge_workspace(&base2, &local2, &remote)?;
    assert_eq!(merged.hosts, vec![host_a.clone(), host_b.clone()]);
    assert_eq!(merged.groups, vec!["Personal"]);
    store2.save(&merged)?;
    assert_eq!(store2.revision.get(), 3);

    let reopened = Store::open(&file.0)?;
    assert_eq!(reopened.revision.get(), 3);
    assert_eq!(reopened.load()?, merged);
    Ok(())
}

#[test]
fn merge_workspace_combines_disjoint_and_identical_changes() -> Result<()> {
    let host1 = sample_host("h1", "One", "one.example");
    let host2 = sample_host("h2", "Two", "two.example");
    let snippet1 = Snippet {
        id: "s1".into(),
        name: "S1".into(),
        command: "uname -a".into(),
        group: "Work".into(),
    };
    let key1 = KeyReference {
        id: "k1".into(),
        name: "K1".into(),
        private_key_path: PathBuf::from("keys/k1"),
    };
    let forward1 = PortForward {
        id: "f1".into(),
        name: "F1".into(),
        host_id: "h1".into(),
        kind: ForwardKind::Local,
        bind_port: 8000,
        target_address: "127.0.0.1".into(),
        target_port: 80,
        auto_start: false,
    };

    let base = WorkspaceData {
        hosts: vec![host1.clone(), host2.clone()],
        snippets: vec![snippet1.clone()],
        keys: vec![key1.clone()],
        forwards: vec![forward1.clone()],
        groups: vec!["Personal".into(), "Work".into(), "Unused".into()],
        preferences: Preferences::default(),
    };

    let mut local = base.clone();
    local.hosts[0].label = "One edited locally".into();
    local.hosts.remove(1); // 删除 host2
    local.hosts.push(Host {
        group: "Ops".into(),
        ..sample_host("h3", "Three", "three.example")
    });
    local.snippets[0].command = "id".into(); // 与 remote 相同修改
    local.keys.push(KeyReference {
        id: "k2".into(),
        name: "K2".into(),
        private_key_path: PathBuf::from("keys/k2"),
    });
    local.groups.retain(|g| g != "Unused");
    local.groups.push("Ops".into());
    local.preferences.terminal_font_size = 16.0;
    local.preferences.language = "zh-CN".into(); // 与 remote 相同修改

    let mut remote = base.clone();
    remote.hosts.push(sample_host("h4", "Four", "four.example"));
    remote.snippets[0].command = "id".into(); // 与 local 相同修改
    remote.forwards[0].bind_port = 9000;
    remote.keys.clear(); // 删除 key1
    remote.groups.push("Staging".into());
    remote.preferences.terminal_scrollback = 20_000;
    remote.preferences.language = "zh-CN".into(); // 与 local 相同修改

    let merged = merge_workspace(&base, &local, &remote)?;
    assert_eq!(merged.hosts.len(), 3);
    assert_eq!(merged.hosts[0].label, "One edited locally");
    assert_eq!(merged.hosts[1].id, "h4");
    assert_eq!(merged.hosts[2].id, "h3");
    assert_eq!(merged.snippets[0].command, "id");
    assert_eq!(merged.keys.len(), 1);
    assert_eq!(merged.keys[0].id, "k2");
    assert_eq!(merged.forwards[0].bind_port, 9000);
    assert_eq!(merged.groups, vec!["Personal", "Work", "Staging", "Ops"]);
    assert_eq!(merged.preferences.terminal_font_size, 16.0);
    assert_eq!(merged.preferences.terminal_scrollback, 20_000);
    assert_eq!(merged.preferences.language, "zh-CN");

    // 一端删空分组但另一端在该分组新增主机时，分组仍应保留。
    let mut local_del_group = base.clone();
    local_del_group.snippets.clear();
    local_del_group.groups.retain(|g| g != "Work");
    let mut remote_add_in_work = base.clone();
    remote_add_in_work.hosts.push(Host {
        group: "Work".into(),
        ..sample_host("h5", "Work host", "work.example")
    });
    let merged_groups = merge_workspace(&base, &local_del_group, &remote_add_in_work)?;
    assert!(merged_groups.groups.contains(&"Work".to_owned()));
    Ok(())
}

#[test]
fn merge_workspace_rejects_conflicts_and_dangling_forwards() {
    let host1 = sample_host("h1", "One", "one.example");
    let base = WorkspaceData {
        hosts: vec![host1.clone()],
        groups: vec!["Personal".into()],
        ..WorkspaceData::default()
    };

    // 1. 同一主机双方做了不同修改
    let mut local_edit = base.clone();
    local_edit.hosts[0].label = "Local".into();
    let mut remote_edit = base.clone();
    remote_edit.hosts[0].label = "Remote".into();
    assert!(merge_workspace(&base, &local_edit, &remote_edit).is_err());

    // 2. 编辑与删除冲突（本地改、远端删；本地删、远端改）
    let mut deleted = base.clone();
    deleted.hosts.clear();
    assert!(merge_workspace(&base, &local_edit, &deleted).is_err());
    assert!(merge_workspace(&base, &deleted, &remote_edit).is_err());

    // 3. 同一 ID 新增了不同内容
    let mut local_add = base.clone();
    local_add
        .hosts
        .push(sample_host("h2", "Local2", "a.example"));
    let mut remote_add = base.clone();
    remote_add
        .hosts
        .push(sample_host("h2", "Remote2", "b.example"));
    assert!(merge_workspace(&base, &local_add, &remote_add).is_err());

    // 4. 偏好设置同一字段冲突
    let mut local_pref = base.clone();
    local_pref.preferences.terminal_font_size = 15.0;
    let mut remote_pref = base.clone();
    remote_pref.preferences.terminal_font_size = 18.0;
    assert!(merge_workspace(&base, &local_pref, &remote_pref).is_err());

    // 5. 悬空端口转发（远端删除主机 h1，本地新增指向 h1 的转发）
    let mut local_forward = base.clone();
    local_forward.forwards.push(PortForward {
        id: "f1".into(),
        name: "Dangling".into(),
        host_id: "h1".into(),
        kind: ForwardKind::Local,
        bind_port: 8080,
        target_address: "127.0.0.1".into(),
        target_port: 80,
        auto_start: false,
    });
    assert!(merge_workspace(&base, &local_forward, &deleted).is_err());

    // 6. 同一切片内存在重复 ID 或非有限字体大小
    let mut dup = base.clone();
    dup.hosts.push(host1);
    assert!(merge_workspace(&base, &dup, &base).is_err());

    let mut nan_pref = base.clone();
    nan_pref.preferences.terminal_font_size = f32::NAN;
    assert!(merge_workspace(&base, &nan_pref, &base).is_err());
}

#[test]
fn v1_schema_migrates_to_v2_preserving_data_and_rejecting_corrupt_v1() -> Result<()> {
    // 1. 正常 v1 数据库迁移至 v2，并保留工作区与审计记录
    let file = TestDatabase::new();
    let expected = workspace();
    let event = audit("v1-event");
    {
        let conn = Connection::open(&file.0)?;
        conn.execute_batch(
            "CREATE TABLE workspace (
                id INTEGER PRIMARY KEY CHECK (id = 1),
                data TEXT NOT NULL
            );
            CREATE TABLE audit_events (
                sequence INTEGER PRIMARY KEY AUTOINCREMENT,
                id TEXT NOT NULL UNIQUE,
                timestamp TEXT NOT NULL,
                host_id TEXT,
                action TEXT NOT NULL,
                detail TEXT NOT NULL,
                outcome TEXT NOT NULL
            );
            PRAGMA user_version = 1;",
        )?;
        conn.execute(
            "INSERT INTO workspace (id, data) VALUES (1, ?1)",
            [serde_json::to_string(&expected)?],
        )?;
        conn.execute(
            "INSERT INTO audit_events (id, timestamp, host_id, action, detail, outcome)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
            params![
                event.id,
                event.timestamp,
                event.host_id,
                event.action,
                event.detail,
                event.outcome
            ],
        )?;
    }

    let mut store = Store::open(&file.0)?;
    assert_eq!(store.revision.get(), 1);
    assert_eq!(store.load()?, expected);
    assert_eq!(store.audit_events(10)?, vec![event.clone()]);
    let version: i64 = store
        .connection
        .query_row("PRAGMA user_version", [], |row| row.get(0))?;
    assert_eq!(version, SCHEMA_VERSION);
    let mut updated = expected;
    updated.preferences.terminal_scrollback = 30_000;
    store.save(&updated)?;
    assert_eq!(store.revision.get(), 2);
    assert_eq!(store.load()?, updated);

    // 2. 损坏的 v1 数据库不得被静默修改表结构或重置数据
    for setup in [
        "CREATE TABLE audit_events (sequence INTEGER PRIMARY KEY AUTOINCREMENT, id TEXT NOT NULL UNIQUE, timestamp TEXT NOT NULL, host_id TEXT, action TEXT NOT NULL, detail TEXT NOT NULL, outcome TEXT NOT NULL); PRAGMA user_version = 1;",
        "CREATE TABLE workspace (id INTEGER PRIMARY KEY CHECK (id = 1), data TEXT NOT NULL); CREATE TABLE audit_events (sequence INTEGER PRIMARY KEY AUTOINCREMENT, id TEXT NOT NULL UNIQUE, timestamp TEXT NOT NULL, host_id TEXT, action TEXT NOT NULL, detail TEXT NOT NULL, outcome TEXT NOT NULL); PRAGMA user_version = 1;",
        "CREATE TABLE workspace (id INTEGER PRIMARY KEY CHECK (id = 1), data TEXT NOT NULL); INSERT INTO workspace (id, data) VALUES (1, '{corrupt'); CREATE TABLE audit_events (sequence INTEGER PRIMARY KEY AUTOINCREMENT, id TEXT NOT NULL UNIQUE, timestamp TEXT NOT NULL, host_id TEXT, action TEXT NOT NULL, detail TEXT NOT NULL, outcome TEXT NOT NULL); PRAGMA user_version = 1;",
        "CREATE TABLE workspace (id INTEGER PRIMARY KEY CHECK (id = 1), data TEXT NOT NULL); INSERT INTO workspace (id, data) VALUES (1, '{}'); PRAGMA user_version = 1;",
    ] {
        let bad = TestDatabase::new();
        {
            let conn = Connection::open(&bad.0)?;
            conn.execute_batch(setup)?;
        }
        assert!(Store::open(&bad.0).is_err());
        let conn = Connection::open(&bad.0)?;
        let version: i64 = conn.query_row("PRAGMA user_version", [], |row| row.get(0))?;
        assert_eq!(version, 1);
        let has_revision_col: i64 = conn.query_row(
            "SELECT COUNT(*) FROM pragma_table_info('workspace') WHERE name = 'revision'",
            [],
            |row| row.get(0),
        )?;
        assert_eq!(has_revision_col, 0);
    }
    Ok(())
}

#[test]
fn ssh_import_omitting_user_preserves_empty_username_and_counts_unspecified() -> Result<()> {
    let preview = WorkspaceImport::parse(
        "Host minimal\n    HostName 10.0.0.5\n\nHost explicit\n    HostName 10.0.0.6\n    User deploy\n\nHost explicit-root\n    HostName 10.0.0.7\n    User root\n",
    )?;
    assert_eq!(preview.counts().hosts, 3);
    assert_eq!(preview.unspecified_user_hosts(), 1);
    let merged = preview.merge_into(&WorkspaceData::default());
    assert_eq!(merged.hosts[0].username, "");
    assert_eq!(merged.hosts[0].destination(), "10.0.0.5");
    assert_eq!(merged.hosts[1].username, "deploy");
    assert_eq!(merged.hosts[1].destination(), "deploy@10.0.0.6");
    assert_eq!(merged.hosts[2].username, "root");
    assert_eq!(merged.hosts[2].destination(), "root@10.0.0.7");
    Ok(())
}

#[derive(Default)]
struct MockKeyringProvider {
    key: std::sync::Mutex<Option<MasterKey>>,
    fail_load: std::sync::atomic::AtomicBool,
    fail_store: std::sync::atomic::AtomicBool,
    drop_on_store: std::sync::atomic::AtomicBool,
    corrupt_readback: std::sync::atomic::AtomicBool,
}

impl MockKeyringProvider {
    fn new() -> Arc<Self> {
        Arc::new(Self::default())
    }
}

impl MasterKeyProvider for MockKeyringProvider {
    fn load_key(&self) -> Result<KeyLookup> {
        if self.fail_load.load(std::sync::atomic::Ordering::Acquire) {
            anyhow::bail!("simulated keyring daemon unavailable");
        }
        let guard = self.key.lock().unwrap();
        match guard.as_ref() {
            Some(key) => {
                if self
                    .corrupt_readback
                    .load(std::sync::atomic::Ordering::Acquire)
                {
                    let mut bad = *key.as_bytes();
                    bad[0] ^= 0xff;
                    Ok(KeyLookup::Found(MasterKey::new(bad)))
                } else {
                    Ok(KeyLookup::Found(key.clone()))
                }
            }
            None => Ok(KeyLookup::NotFound),
        }
    }

    fn store_key(&self, key: &MasterKey) -> Result<()> {
        if self.fail_store.load(std::sync::atomic::Ordering::Acquire) {
            anyhow::bail!("simulated keyring write denied");
        }
        if !self
            .drop_on_store
            .load(std::sync::atomic::Ordering::Acquire)
        {
            *self.key.lock().unwrap() = Some(key.clone());
        }
        Ok(())
    }
}

fn open_test_store(path: &Path, provider: &Arc<MockKeyringProvider>) -> Result<Store> {
    let store = Store::open(path)?;
    #[cfg(not(windows))]
    let store = store.with_key_provider(Arc::clone(provider) as Arc<dyn MasterKeyProvider>);
    #[cfg(windows)]
    let _ = provider;
    Ok(store)
}

#[test]
fn vault_round_trips_encrypts_and_isolates_host_passwords() -> Result<()> {
    let file = TestDatabase::new();
    let provider = MockKeyringProvider::new();
    {
        let store = open_test_store(&file.0, &provider)?;
        assert!(!store.has_host_password("host-a")?);
        assert_eq!(store.load_host_password("host-a")?, None);
        assert!(store.saved_password_host_ids()?.is_empty());

        store.save_host_password("host-a", "s3cr3t-密码!")?;
        store.save_host_password("host-empty", "")?;
        assert!(store.has_host_password("host-a")?);
        assert!(store.has_host_password("host-empty")?);
        assert_eq!(
            store.load_host_password("host-a")?,
            Some("s3cr3t-密码!".into())
        );
        assert_eq!(store.load_host_password("host-empty")?, Some(String::new()));
        assert_eq!(
            store.saved_password_host_ids()?,
            vec!["host-a".to_string(), "host-empty".to_string()]
        );

        // 覆盖已有密码并验证数据库中的原始字节不含明文。
        store.save_host_password("host-a", "updated-secret-value")?;
        let raw_blob: Vec<u8> = store.connection.query_row(
            "SELECT secret FROM host_credentials WHERE host_id = 'host-a'",
            [],
            |row| row.get(0),
        )?;
        assert!(
            !raw_blob
                .windows("updated-secret-value".len())
                .any(|w| w == b"updated-secret-value"),
            "Stored credential blob must not contain plaintext password"
        );

        // 跨主机复制密文或篡改密文均必须解密失败。
        store.connection.execute(
            "INSERT INTO host_credentials (host_id, secret) VALUES ('host-b', ?1)",
            [&raw_blob],
        )?;
        assert!(store.load_host_password("host-b").is_err());

        let mut tampered = raw_blob.clone();
        let last = tampered.len() - 1;
        tampered[last] ^= 0xff;
        store.connection.execute(
            "UPDATE host_credentials SET secret = ?1 WHERE host_id = 'host-b'",
            [&tampered],
        )?;
        assert!(store.load_host_password("host-b").is_err());

        assert!(store.save_host_password("", "pw").is_err());
        assert!(store.load_host_password("bad\nid").is_err());
    }

    // 重新打开数据库文件后，密码仍可解密，删除后消失。
    let store = open_test_store(&file.0, &provider)?;
    assert_eq!(
        store.load_host_password("host-a")?,
        Some("updated-secret-value".into())
    );
    store.delete_host_password("host-a")?;
    assert!(!store.has_host_password("host-a")?);
    assert_eq!(store.load_host_password("host-a")?, None);
    store.delete_host_password("host-a")?; // idempotent
    Ok(())
}

#[test]
fn r02_aead_vault_round_trips_rejects_tamper_cross_host_and_missing_keyring_key() -> Result<()> {
    let db_file = TestDatabase::new();
    let keyring = MockKeyringProvider::new();
    let store = Store::open(&db_file.0)?
        .with_key_provider(Arc::clone(&keyring) as Arc<dyn MasterKeyProvider>);

    store.save_host_password("host-1", "top-secret-密码-🔐")?;
    store.save_host_password("host-empty", "")?;

    let blob1: Vec<u8> = store.connection.query_row(
        "SELECT secret FROM host_credentials WHERE host_id = 'host-1'",
        [],
        |row| row.get(0),
    )?;
    assert!(blob1.starts_with(crate::vault::KEYRING_AEAD_PREFIX));
    assert!(!blob1.windows(10).any(|w| w == b"top-secret"));
    assert_eq!(
        store.load_host_password("host-1")?,
        Some("top-secret-密码-🔐".into())
    );
    assert_eq!(store.load_host_password("host-empty")?, Some(String::new()));

    // 同一明文再次保存必须使用新随机 nonce 产出不同密文。
    store.save_host_password("host-1", "top-secret-密码-🔐")?;
    let blob2: Vec<u8> = store.connection.query_row(
        "SELECT secret FROM host_credentials WHERE host_id = 'host-1'",
        [],
        |row| row.get(0),
    )?;
    assert_ne!(blob1, blob2);

    // 仅持有 workspace.db 而缺少原密钥环主密钥时，绝无法恢复明文。
    let empty_keyring = MockKeyringProvider::new();
    let without_key = Store::open(&db_file.0)?
        .with_key_provider(Arc::clone(&empty_keyring) as Arc<dyn MasterKeyProvider>);
    let err = without_key
        .load_host_password("host-1")
        .expect_err("Missing master key must fail closed");
    assert!(is_master_key_missing_error(&err), "{err:#}");

    let wrong_keyring = MockKeyringProvider::new();
    *wrong_keyring.key.lock().unwrap() = Some(MasterKey::new([0x42; MASTER_KEY_LEN]));
    let with_wrong_key = Store::open(&db_file.0)?
        .with_key_provider(Arc::clone(&wrong_keyring) as Arc<dyn MasterKeyProvider>);
    assert!(with_wrong_key.load_host_password("host-1").is_err());

    // 跨 host_id 重放密文必须失败（AAD 绑定 host_id）。
    store.connection.execute(
        "INSERT INTO host_credentials (host_id, secret) VALUES ('host-2', ?1)",
        [&blob2],
    )?;
    assert!(store.load_host_password("host-2").is_err());

    // 修改 nonce、密文体、16B AEAD tag 中任一字节均必须失败。
    let prefix_len = crate::vault::KEYRING_AEAD_PREFIX.len();
    for pos in [prefix_len, prefix_len + 12, blob2.len() - 1] {
        let mut tampered = blob2.clone();
        tampered[pos] ^= 0x01;
        store.connection.execute(
            "UPDATE host_credentials SET secret = ?1 WHERE host_id = 'host-2'",
            [&tampered],
        )?;
        assert!(
            store.load_host_password("host-2").is_err(),
            "Bit flip at offset {pos} must fail AEAD authentication"
        );
    }
    Ok(())
}

#[test]
fn r02_keyring_unavailable_or_failed_readback_fails_closed_without_writing_db() -> Result<()> {
    // 1. 密钥环读取失败：拒绝保存，SQLite 不写入记录。
    let load_fail = MockKeyringProvider::new();
    load_fail
        .fail_load
        .store(true, std::sync::atomic::Ordering::Release);
    let store =
        Store::memory()?.with_key_provider(Arc::clone(&load_fail) as Arc<dyn MasterKeyProvider>);
    let err = store
        .save_host_password("host-a", "pw")
        .expect_err("Keyring load error must fail closed");
    assert!(is_keyring_unavailable_error(&err), "{err:#}");
    assert!(!store.has_host_password("host-a")?);

    // 2. 密钥环写入失败：拒绝保存，SQLite 不写入记录。
    let store_fail = MockKeyringProvider::new();
    store_fail
        .fail_store
        .store(true, std::sync::atomic::Ordering::Release);
    let store =
        Store::memory()?.with_key_provider(Arc::clone(&store_fail) as Arc<dyn MasterKeyProvider>);
    let err = store
        .save_host_password("host-a", "pw")
        .expect_err("Keyring store error must fail closed");
    assert!(is_keyring_unavailable_error(&err), "{err:#}");
    assert!(!store.has_host_password("host-a")?);

    // 3. 写入后回读缺失或内容不一致：拒绝保存，SQLite 不写入记录。
    let drop_ring = MockKeyringProvider::new();
    drop_ring
        .drop_on_store
        .store(true, std::sync::atomic::Ordering::Release);
    let store =
        Store::memory()?.with_key_provider(Arc::clone(&drop_ring) as Arc<dyn MasterKeyProvider>);
    let err = store
        .save_host_password("host-a", "pw")
        .expect_err("Missing key on read-back must fail closed");
    assert!(is_keyring_unavailable_error(&err), "{err:#}");
    assert!(!store.has_host_password("host-a")?);

    let corrupt_ring = MockKeyringProvider::new();
    corrupt_ring
        .corrupt_readback
        .store(true, std::sync::atomic::Ordering::Release);
    let store =
        Store::memory()?.with_key_provider(Arc::clone(&corrupt_ring) as Arc<dyn MasterKeyProvider>);
    let err = store
        .save_host_password("host-a", "pw")
        .expect_err("Mismatched key on read-back must fail closed");
    assert!(is_keyring_unavailable_error(&err), "{err:#}");
    assert!(!store.has_host_password("host-a")?);
    Ok(())
}

#[test]
fn r02_legacy_qshellv1_blob_is_rejected_with_clear_error() -> Result<()> {
    let mut legacy_blob = crate::vault::LEGACY_FALLBACK_PREFIX.to_vec();
    legacy_blob.extend_from_slice(&[0x11; 32]);

    // 校验默认后端（Windows DPAPI / 非 Windows OS Keyring）均显式拒绝旧格式。
    let default_store = Store::memory()?;
    default_store.connection.execute(
        "INSERT INTO host_credentials (host_id, secret) VALUES ('host-legacy', ?1)",
        [&legacy_blob],
    )?;
    let err = default_store
        .load_host_password("host-legacy")
        .expect_err("Legacy QSHELLV1 credential must be rejected");
    assert!(is_legacy_credential_error(&err), "{err:#}");

    // 校验 AEAD 路径也显式拒绝旧格式。
    let mock_ring = MockKeyringProvider::new();
    let aead_store =
        Store::memory()?.with_key_provider(Arc::clone(&mock_ring) as Arc<dyn MasterKeyProvider>);
    aead_store.connection.execute(
        "INSERT INTO host_credentials (host_id, secret) VALUES ('host-legacy', ?1)",
        [&legacy_blob],
    )?;
    let err2 = aead_store
        .load_host_password("host-legacy")
        .expect_err("Legacy QSHELLV1 credential must be rejected in AEAD path");
    assert!(is_legacy_credential_error(&err2), "{err2:#}");
    Ok(())
}

#[test]
fn r02_master_key_redacts_debug_and_zeroizes_memory() {
    use zeroize::Zeroize;
    let mut key = MasterKey::new([0xAB; MASTER_KEY_LEN]);
    let debug = format!("{key:?}");
    assert!(debug.contains("REDACTED"), "{debug}");
    assert!(!debug.contains("171"), "{debug}");
    key.zeroize();
    assert_eq!(key.as_bytes(), &[0u8; MASTER_KEY_LEN]);
}

#[cfg(not(windows))]
#[test]
fn r02_non_windows_os_keyring_fails_closed_when_unavailable() -> Result<()> {
    // 仅在无 Secret Service D-Bus 会话的环境验证默认后端确实 fail-closed。
    if std::env::var_os("DBUS_SESSION_BUS_ADDRESS").is_none() {
        let store = Store::memory()?;
        let err = store
            .save_host_password("host-headless", "secret")
            .expect_err("Headless Linux without keyring daemon must fail closed");
        assert!(is_keyring_unavailable_error(&err), "{err:#}");
        assert!(!store.has_host_password("host-headless")?);
    }
    Ok(())
}

#[test]
fn v2_schema_migrates_to_v3_preserving_data_and_rejecting_corrupt_v2() -> Result<()> {
    let file = TestDatabase::new();
    let expected = workspace();
    let event = audit("v2-event");
    {
        let conn = Connection::open(&file.0)?;
        conn.execute_batch(
            "CREATE TABLE workspace (
                id INTEGER PRIMARY KEY CHECK (id = 1),
                revision INTEGER NOT NULL DEFAULT 1,
                data TEXT NOT NULL
            );
            CREATE TABLE audit_events (
                sequence INTEGER PRIMARY KEY AUTOINCREMENT,
                id TEXT NOT NULL UNIQUE,
                timestamp TEXT NOT NULL,
                host_id TEXT,
                action TEXT NOT NULL,
                detail TEXT NOT NULL,
                outcome TEXT NOT NULL
            );
            PRAGMA user_version = 2;",
        )?;
        conn.execute(
            "INSERT INTO workspace (id, revision, data) VALUES (1, 7, ?1)",
            [serde_json::to_string(&expected)?],
        )?;
        conn.execute(
            "INSERT INTO audit_events (id, timestamp, host_id, action, detail, outcome)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
            params![
                event.id,
                event.timestamp,
                event.host_id,
                event.action,
                event.detail,
                event.outcome
            ],
        )?;
    }

    let provider = MockKeyringProvider::new();
    let store = open_test_store(&file.0, &provider)?;
    assert_eq!(store.revision.get(), 7);
    assert_eq!(store.load()?, expected);
    assert_eq!(store.audit_events(10)?, vec![event]);
    let version: i64 = store
        .connection
        .query_row("PRAGMA user_version", [], |row| row.get(0))?;
    assert_eq!(version, SCHEMA_VERSION);
    store.save_host_password("host-1", "migrated-pw")?;
    assert_eq!(
        store.load_host_password("host-1")?,
        Some("migrated-pw".into())
    );

    // 损坏的 v2 数据库不得被静默升级或创建表
    let bad = TestDatabase::new();
    {
        let conn = Connection::open(&bad.0)?;
        conn.execute_batch(
            "CREATE TABLE workspace (id INTEGER PRIMARY KEY CHECK (id = 1), revision INTEGER NOT NULL DEFAULT 1, data TEXT NOT NULL);
             INSERT INTO workspace (id, revision, data) VALUES (1, 1, '{bad');
             CREATE TABLE audit_events (sequence INTEGER PRIMARY KEY AUTOINCREMENT, id TEXT NOT NULL UNIQUE, timestamp TEXT NOT NULL, host_id TEXT, action TEXT NOT NULL, detail TEXT NOT NULL, outcome TEXT NOT NULL);
             PRAGMA user_version = 2;",
        )?;
    }
    assert!(Store::open(&bad.0).is_err());
    let conn = Connection::open(&bad.0)?;
    let v: i64 = conn.query_row("PRAGMA user_version", [], |row| row.get(0))?;
    assert_eq!(v, 2);
    let has_creds: i64 = conn.query_row(
        "SELECT COUNT(*) FROM sqlite_schema WHERE name = 'host_credentials'",
        [],
        |row| row.get(0),
    )?;
    assert_eq!(has_creds, 0);
    Ok(())
}

#[test]
fn non_finite_wallpaper_opacity_and_new_preferences_merge_are_handled() -> Result<()> {
    let mut store = Store::memory()?;
    let mut invalid = WorkspaceData::default();
    invalid.preferences.wallpaper.opacity = f32::NAN;
    assert!(store.save(&invalid).is_err());

    let mcp_a = McpClientServerConfig {
        id: "mcp-a".into(),
        name: "Alpha MCP".into(),
        command: "npx".into(),
        args: vec!["-y".into(), "server-a".into()],
        ..McpClientServerConfig::default()
    };
    let mcp_b = McpClientServerConfig {
        id: "mcp-b".into(),
        name: "Beta MCP".into(),
        transport: McpClientTransport::StreamableHttp,
        url: "https://mcp.example.com/mcp".into(),
        ..McpClientServerConfig::default()
    };

    let mut base = WorkspaceData::default();
    base.preferences.mcp_clients.push(mcp_a.clone());

    let mut local = base.clone();
    local.preferences.theme_mode = core_model::ThemePreference::Light;
    local.preferences.auto_record_logs = true;
    local.preferences.llm.model = "gpt-4o-mini".into();
    local
        .preferences
        .builtin_assistant_policy
        .allow_cross_host_read = true;
    local.preferences.mcp_clients[0].name = "Alpha Edited Locally".into();

    let mut remote = base.clone();
    remote.preferences.tray_keep_alive = false;
    remote.preferences.mcp_server = McpServerSettings {
        enabled: true,
        port: 39000,
        external_policy: ExternalMcpServerPolicy {
            allow_cross_session_read: true,
            ..ExternalMcpServerPolicy::default()
        },
        ..McpServerSettings::default()
    };
    remote.preferences.command_assist = CommandAssistSettings {
        max_history_entries: 3500,
        ..CommandAssistSettings::default()
    };
    remote.preferences.mcp_clients.push(mcp_b.clone());

    let merged = merge_workspace(&base, &local, &remote)?;
    assert_eq!(
        merged.preferences.theme_mode,
        core_model::ThemePreference::Light
    );
    assert!(merged.preferences.auto_record_logs);
    assert_eq!(merged.preferences.llm.model, "gpt-4o-mini");
    assert!(
        merged
            .preferences
            .builtin_assistant_policy
            .allow_cross_host_read
    );
    assert!(!merged.preferences.tray_keep_alive);
    assert!(merged.preferences.mcp_server.enabled);
    assert_eq!(merged.preferences.mcp_server.port, 39000);
    assert_eq!(merged.preferences.command_assist.max_history_entries, 3500);
    assert_eq!(merged.preferences.mcp_clients.len(), 2);
    assert_eq!(
        merged.preferences.mcp_clients[0].name,
        "Alpha Edited Locally"
    );
    assert_eq!(merged.preferences.mcp_clients[1].id, "mcp-b");

    let mut conflict_remote = base.clone();
    conflict_remote.preferences.theme_mode = core_model::ThemePreference::System;
    assert!(merge_workspace(&base, &local, &conflict_remote).is_err());

    let mut conflict_llm = base.clone();
    conflict_llm.preferences.llm.model = "deepseek-chat".into();
    assert!(merge_workspace(&base, &local, &conflict_llm).is_err());

    let mut conflict_mcp = base.clone();
    conflict_mcp.preferences.mcp_clients[0].name = "Alpha Edited Remotely".into();
    assert!(merge_workspace(&base, &local, &conflict_mcp).is_err());
    Ok(())
}

#[test]
fn v3_migration_updates_legacy_update_repo_url_to_github_and_preserves_custom_urls() -> Result<()> {
    let legacy_file = TestDatabase::new();
    {
        let conn = Connection::open(&legacy_file.0)?;
        let mut legacy_ws = WorkspaceData::default();
        legacy_ws.preferences.update_repo_url = core_model::LEGACY_UPDATE_REPO_URL.into();
        conn.execute_batch(
            "CREATE TABLE workspace (
                id INTEGER PRIMARY KEY CHECK (id = 1),
                revision INTEGER NOT NULL DEFAULT 1,
                data TEXT NOT NULL
            );
            CREATE TABLE audit_events (
                sequence INTEGER PRIMARY KEY AUTOINCREMENT,
                id TEXT NOT NULL UNIQUE,
                timestamp TEXT NOT NULL,
                host_id TEXT,
                action TEXT NOT NULL,
                detail TEXT NOT NULL,
                outcome TEXT NOT NULL
            );
            CREATE TABLE host_credentials (
                host_id TEXT PRIMARY KEY,
                secret BLOB NOT NULL,
                updated_at TEXT NOT NULL DEFAULT (datetime('now'))
            );
            PRAGMA user_version = 3;",
        )?;
        conn.execute(
            "INSERT INTO workspace (id, revision, data) VALUES (1, 4, ?1)",
            [serde_json::to_string(&legacy_ws)?],
        )?;
    }
    let store = Store::open(&legacy_file.0)?;
    let loaded = store.load()?;
    assert_eq!(
        loaded.preferences.update_repo_url,
        core_model::DEFAULT_UPDATE_REPO_URL
    );
    let version: i64 = store
        .connection
        .query_row("PRAGMA user_version", [], |row| row.get(0))?;
    assert_eq!(version, SCHEMA_VERSION);

    // 用户自定义的私有仓库地址在 v3 -> v4 迁移时必须完整保留。
    let custom_file = TestDatabase::new();
    {
        let conn = Connection::open(&custom_file.0)?;
        let mut custom_ws = WorkspaceData::default();
        custom_ws.preferences.update_repo_url = "https://gitea.company.local/ops/NebulaTerm".into();
        conn.execute_batch(
            "CREATE TABLE workspace (
                id INTEGER PRIMARY KEY CHECK (id = 1),
                revision INTEGER NOT NULL DEFAULT 1,
                data TEXT NOT NULL
            );
            CREATE TABLE audit_events (
                sequence INTEGER PRIMARY KEY AUTOINCREMENT,
                id TEXT NOT NULL UNIQUE,
                timestamp TEXT NOT NULL,
                host_id TEXT,
                action TEXT NOT NULL,
                detail TEXT NOT NULL,
                outcome TEXT NOT NULL
            );
            CREATE TABLE host_credentials (
                host_id TEXT PRIMARY KEY,
                secret BLOB NOT NULL,
                updated_at TEXT NOT NULL DEFAULT (datetime('now'))
            );
            PRAGMA user_version = 3;",
        )?;
        conn.execute(
            "INSERT INTO workspace (id, revision, data) VALUES (1, 2, ?1)",
            [serde_json::to_string(&custom_ws)?],
        )?;
    }
    let custom_store = Store::open(&custom_file.0)?;
    assert_eq!(
        custom_store.load()?.preferences.update_repo_url,
        "https://gitea.company.local/ops/NebulaTerm"
    );
    Ok(())
}

fn write_legacy_db_fixture(
    db_path: &Path,
    version: i64,
    revision: i64,
    workspace_json: &str,
    event: Option<&AuditEvent>,
    host_credential: Option<(&str, &[u8])>,
) -> Result<()> {
    let conn = Connection::open(db_path)?;
    match version {
        1 => {
            conn.execute_batch(
                "CREATE TABLE workspace (
                    id INTEGER PRIMARY KEY CHECK (id = 1),
                    data TEXT NOT NULL
                );
                CREATE TABLE audit_events (
                    sequence INTEGER PRIMARY KEY AUTOINCREMENT,
                    id TEXT NOT NULL UNIQUE,
                    timestamp TEXT NOT NULL,
                    host_id TEXT,
                    action TEXT NOT NULL,
                    detail TEXT NOT NULL,
                    outcome TEXT NOT NULL
                );",
            )?;
            conn.execute(
                "INSERT INTO workspace (id, data) VALUES (1, ?1)",
                [workspace_json],
            )?;
        }
        2 => {
            conn.execute_batch(
                "CREATE TABLE workspace (
                    id INTEGER PRIMARY KEY CHECK (id = 1),
                    revision INTEGER NOT NULL DEFAULT 1,
                    data TEXT NOT NULL
                );
                CREATE TABLE audit_events (
                    sequence INTEGER PRIMARY KEY AUTOINCREMENT,
                    id TEXT NOT NULL UNIQUE,
                    timestamp TEXT NOT NULL,
                    host_id TEXT,
                    action TEXT NOT NULL,
                    detail TEXT NOT NULL,
                    outcome TEXT NOT NULL
                );",
            )?;
            conn.execute(
                "INSERT INTO workspace (id, revision, data) VALUES (1, ?1, ?2)",
                params![revision, workspace_json],
            )?;
        }
        3..=5 => {
            conn.execute_batch(
                "CREATE TABLE workspace (
                    id INTEGER PRIMARY KEY CHECK (id = 1),
                    revision INTEGER NOT NULL DEFAULT 1,
                    data TEXT NOT NULL
                );
                CREATE TABLE audit_events (
                    sequence INTEGER PRIMARY KEY AUTOINCREMENT,
                    id TEXT NOT NULL UNIQUE,
                    timestamp TEXT NOT NULL,
                    host_id TEXT,
                    action TEXT NOT NULL,
                    detail TEXT NOT NULL,
                    outcome TEXT NOT NULL
                );
                CREATE TABLE host_credentials (
                    host_id TEXT PRIMARY KEY,
                    secret BLOB NOT NULL,
                    updated_at TEXT NOT NULL DEFAULT (datetime('now'))
                );",
            )?;
            conn.execute(
                "INSERT INTO workspace (id, revision, data) VALUES (1, ?1, ?2)",
                params![revision, workspace_json],
            )?;
            if let Some((host_id, blob)) = host_credential {
                conn.execute(
                    "INSERT INTO host_credentials (host_id, secret) VALUES (?1, ?2)",
                    params![host_id, blob],
                )?;
            }
        }
        _ => anyhow::bail!("Unsupported test fixture schema version {version}"),
    }
    if let Some(event) = event {
        conn.execute(
            "INSERT INTO audit_events (id, timestamp, host_id, action, detail, outcome)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
            params![
                event.id,
                event.timestamp,
                event.host_id,
                event.action,
                event.detail,
                event.outcome
            ],
        )?;
    }
    conn.pragma_update(None, "user_version", version)?;
    Ok(())
}

#[test]
fn m1_v1_through_v5_upgrade_to_v6_with_pre_upgrade_backups_and_v5_restore() -> Result<()> {
    let provider = MockKeyringProvider::new();
    let expected = workspace();
    let mut legacy_ws_value = serde_json::to_value(&expected)?;
    legacy_ws_value["preferences"]["legacy_cli_mode"] = serde_json::json!("auto");
    legacy_ws_value["preferences"]["legacy_cli_path"] = serde_json::json!("tools/legacy.exe");
    let legacy_ws_json = serde_json::to_string(&legacy_ws_value)?;

    // 1. 验证 v1..=v5 副本均可无损升级至 v6 并自动生成 .v{n}.pre-v6.bak 备份。
    for version in 1i64..=5 {
        let dir = TempDirGuard::new(&format!("nebulaterm-upgrade-v{version}"))?;
        let db_path = dir.0.join("workspace.db");
        let event = audit(&format!("event-v{version}"));
        let encrypted_pw = if version >= 3 {
            #[cfg(windows)]
            let blob = crate::vault::encrypt_host_password_with(None, "host-1", "v5-secret")?;
            #[cfg(not(windows))]
            let blob = crate::vault::encrypt_host_password_with(
                Some(provider.as_ref()),
                "host-1",
                "v5-secret",
            )?;
            Some(blob)
        } else {
            None
        };

        write_legacy_db_fixture(
            &db_path,
            version,
            5,
            &legacy_ws_json,
            Some(&event),
            encrypted_pw.as_deref().map(|blob| ("host-1", blob)),
        )?;

        let store = open_test_store(&db_path, &provider)?;
        let db_ver: i64 = store
            .connection
            .query_row("PRAGMA user_version", [], |row| row.get(0))?;
        assert_eq!(db_ver, SCHEMA_VERSION);
        assert_eq!(store.load()?, expected);
        assert_eq!(store.audit_events(10)?, vec![event.clone()]);
        if version >= 3 {
            assert_eq!(
                store.load_host_password("host-1")?,
                Some("v5-secret".into())
            );
        }
        for table in [
            "workspace",
            "audit_events",
            "host_credentials",
            "secret_entries",
            "command_history",
        ] {
            let exists: i64 = store.connection.query_row(
                "SELECT COUNT(*) FROM sqlite_schema WHERE type = 'table' AND name = ?1",
                [table],
                |row| row.get(0),
            )?;
            assert_eq!(exists, 1, "version {version} missing {table} after upgrade");
        }
        drop(store);

        let bak_path = dir.0.join(format!("workspace.db.v{version}.pre-v6.bak"));
        assert!(bak_path.is_file(), "missing backup {}", bak_path.display());
        assert!(fs::metadata(&bak_path)?.len() > 0);
        let bak_conn =
            Connection::open_with_flags(&bak_path, rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY)?;
        let quick: String = bak_conn.query_row("PRAGMA quick_check", [], |row| row.get(0))?;
        assert_eq!(quick, "ok");
        let bak_ver: i64 = bak_conn.query_row("PRAGMA user_version", [], |row| row.get(0))?;
        assert_eq!(bak_ver, version);
        let v6_tables_in_bak: i64 = bak_conn.query_row(
            "SELECT COUNT(*) FROM sqlite_schema WHERE name IN ('secret_entries', 'command_history')",
            [],
            |row| row.get(0),
        )?;
        assert_eq!(v6_tables_in_bak, 0);
        drop(bak_conn);

        // 2. 验证 v5 可通过 workspace.db.v5.pre-v6.bak 完整恢复并继续被识别为有效 v5 数据。
        if version == 5 {
            let restored_v5 = dir.0.join("restored-v5.db");
            fs::copy(&bak_path, &restored_v5)?;
            let restored_conn = Connection::open(&restored_v5)?;
            let restored_ver: i64 =
                restored_conn.query_row("PRAGMA user_version", [], |row| row.get(0))?;
            assert_eq!(restored_ver, 5);
            let (restored_rev, restored_ws) = read_workspace(&restored_conn)?;
            assert_eq!(restored_rev, 5);
            assert_eq!(restored_ws, expected);
            let restored_pw_count: i64 = restored_conn.query_row(
                "SELECT COUNT(*) FROM host_credentials WHERE host_id = 'host-1'",
                [],
                |row| row.get(0),
            )?;
            assert_eq!(restored_pw_count, 1);
            drop(restored_conn);

            let reupgraded = open_test_store(&restored_v5, &provider)?;
            assert_eq!(reupgraded.load()?, expected);
            assert_eq!(
                reupgraded.load_host_password("host-1")?,
                Some("v5-secret".into())
            );
        }
    }

    // 3. 验证已存在同名备份文件时绝不覆盖，而是追加 `-{unix_secs}-{counter}` 后缀，且已是 v6 时不再生成备份。
    let non_overwrite_dir = TempDirGuard::new("nebulaterm-bak-no-overwrite")?;
    let db_path = non_overwrite_dir.0.join("workspace.db");
    let primary_bak = non_overwrite_dir.0.join("workspace.db.v5.pre-v6.bak");
    let sentinel = b"existing-v5-backup-do-not-overwrite";
    fs::write(&primary_bak, sentinel)?;
    write_legacy_db_fixture(&db_path, 5, 9, &legacy_ws_json, None, None)?;

    let store = open_test_store(&db_path, &provider)?;
    assert_eq!(store.revision.get(), 9);
    assert_eq!(fs::read(&primary_bak)?, sentinel);

    let suffixed_backups: Vec<PathBuf> = fs::read_dir(&non_overwrite_dir.0)?
        .flatten()
        .map(|entry| entry.path())
        .filter(|path| {
            path.file_name()
                .and_then(|name| name.to_str())
                .is_some_and(|name| name.starts_with("workspace.db.v5.pre-v6.bak-"))
        })
        .collect();
    assert_eq!(suffixed_backups.len(), 1);
    let suffix = suffixed_backups[0]
        .file_name()
        .and_then(|name| name.to_str())
        .unwrap()
        .strip_prefix("workspace.db.v5.pre-v6.bak-")
        .unwrap();
    let (ts_part, counter_part) = suffix
        .split_once('-')
        .expect("expected -{unix_secs}-{counter}");
    assert!(!ts_part.is_empty() && ts_part.bytes().all(|b| b.is_ascii_digit()));
    assert_eq!(counter_part, "1");
    verify_pre_upgrade_backup(&suffixed_backups[0], 5)?;
    drop(store);

    // 再次打开已是 v6 的数据库不应创建新的备份文件。
    let _reopened = open_test_store(&db_path, &provider)?;
    let total_backups: usize = fs::read_dir(&non_overwrite_dir.0)?
        .flatten()
        .filter(|entry| {
            entry
                .file_name()
                .to_str()
                .is_some_and(|name| name.contains(".pre-v6.bak"))
        })
        .count();
    assert_eq!(total_backups, 2);

    Ok(())
}

#[test]
fn m1_v5_upgrade_aborts_on_backup_failure_and_rolls_back_on_mid_migration_error() -> Result<()> {
    let expected = workspace();
    let ws_json = serde_json::to_string(&expected)?;
    let event = audit("rollback-event");

    // 1. 备份失败时必须直接中止打开，严禁修改原 v5 数据库。
    let backup_fail_dir = TempDirGuard::new("nebulaterm-backup-fail")?;
    let db_path = backup_fail_dir.0.join("workspace.db");
    write_legacy_db_fixture(&db_path, 5, 4, &ws_json, Some(&event), None)?;

    let conn = Connection::open(&db_path)?;
    let err = Store::initialize_with_backup(conn, Some(&db_path), |_, _, _| {
        anyhow::bail!("simulated backup failure")
    })
    .err()
    .expect("backup failure must abort Store initialization");
    assert!(format!("{err:#}").contains("simulated backup failure"));

    let check_conn = Connection::open(&db_path)?;
    let ver: i64 = check_conn.query_row("PRAGMA user_version", [], |row| row.get(0))?;
    assert_eq!(ver, 5);
    let new_tables: i64 = check_conn.query_row(
        "SELECT COUNT(*) FROM sqlite_schema WHERE name IN ('secret_entries', 'command_history')",
        [],
        |row| row.get(0),
    )?;
    assert_eq!(new_tables, 0);
    assert_eq!(read_workspace(&check_conn)?, (4, expected.clone()));
    drop(check_conn);

    // 校验备份检查逻辑会拒绝空文件、非 SQLite 文件及版本不符文件。
    let empty_bak = backup_fail_dir.0.join("empty.bak");
    fs::write(&empty_bak, [])?;
    assert!(verify_pre_upgrade_backup(&empty_bak, 5).is_err());

    let garbage_bak = backup_fail_dir.0.join("garbage.bak");
    fs::write(&garbage_bak, b"not-a-sqlite-file")?;
    assert!(verify_pre_upgrade_backup(&garbage_bak, 5).is_err());

    let wrong_ver_bak = backup_fail_dir.0.join("wrong-ver.bak");
    write_legacy_db_fixture(&wrong_ver_bak, 4, 1, &ws_json, None, None)?;
    assert!(verify_pre_upgrade_backup(&wrong_ver_bak, 5).is_err());

    // 2. 迁移中途报错（如在 secret_entries 创建后创建 command_history 失败）：事务完整回滚，原 v5 库完好。
    let mid_fail_dir = TempDirGuard::new("nebulaterm-mid-fail-v5")?;
    let mid_db_path = mid_fail_dir.0.join("workspace.db");
    write_legacy_db_fixture(&mid_db_path, 5, 6, &ws_json, Some(&event), None)?;
    {
        let conn = Connection::open(&mid_db_path)?;
        conn.execute_batch("CREATE TABLE command_history (broken TEXT);")?;
    }
    assert!(Store::open(&mid_db_path).is_err());

    let mid_bak = mid_fail_dir.0.join("workspace.db.v5.pre-v6.bak");
    assert!(mid_bak.is_file());
    verify_pre_upgrade_backup(&mid_bak, 5)?;

    let after_conn = Connection::open(&mid_db_path)?;
    let after_ver: i64 = after_conn.query_row("PRAGMA user_version", [], |row| row.get(0))?;
    assert_eq!(after_ver, 5);
    let secret_entries_count: i64 = after_conn.query_row(
        "SELECT COUNT(*) FROM sqlite_schema WHERE name = 'secret_entries'",
        [],
        |row| row.get(0),
    )?;
    assert_eq!(
        secret_entries_count, 0,
        "secret_entries creation must be rolled back on mid-migration failure"
    );
    assert_eq!(read_workspace(&after_conn)?, (6, expected));
    drop(after_conn);

    // 3. v3 迁移中途在更新 workspace 表时触发报错：事务完整回滚，所有 v6 新表与 update_repo_url 均未改动。
    let v3_fail_dir = TempDirGuard::new("nebulaterm-mid-fail-v3")?;
    let v3_db_path = v3_fail_dir.0.join("workspace.db");
    let mut legacy_url_ws = WorkspaceData::default();
    legacy_url_ws.preferences.update_repo_url = core_model::LEGACY_UPDATE_REPO_URL.into();
    write_legacy_db_fixture(
        &v3_db_path,
        3,
        2,
        &serde_json::to_string(&legacy_url_ws)?,
        None,
        None,
    )?;
    {
        let conn = Connection::open(&v3_db_path)?;
        conn.execute_batch(
            "CREATE TRIGGER abort_v3_upgrade AFTER UPDATE ON workspace BEGIN
                SELECT RAISE(FAIL, 'simulated v3 mid-migration error');
            END;",
        )?;
    }
    assert!(Store::open(&v3_db_path).is_err());

    let v3_after = Connection::open(&v3_db_path)?;
    let v3_ver: i64 = v3_after.query_row("PRAGMA user_version", [], |row| row.get(0))?;
    assert_eq!(v3_ver, 3);
    let v6_tables: i64 = v3_after.query_row(
        "SELECT COUNT(*) FROM sqlite_schema WHERE name IN ('secret_entries', 'command_history')",
        [],
        |row| row.get(0),
    )?;
    assert_eq!(v6_tables, 0);
    assert_eq!(read_workspace(&v3_after)?.1, legacy_url_ws);
    Ok(())
}

#[test]
fn m1_command_history_upsert_isolation_filtering_eviction_and_cleanup() -> Result<()> {
    assert_eq!(command_history_scope_key(None), "local");
    assert_eq!(command_history_scope_key(Some("")), "local");
    assert_eq!(command_history_scope_key(Some("   ")), "local");
    assert_eq!(command_history_scope_key(Some("host-a")), "host:host-a");
    assert_eq!(Store::command_history_scope_key(None), "local");
    assert_eq!(
        Store::command_history_scope_key(Some("host-a")),
        "host:host-a"
    );

    let store = Store::memory()?;

    // 1. 本地 `local` 与远程 `host:host-a` 重复 `pwd` UPSERT 均为 1 行 / use_count == 2。
    assert!(store.record_command_history(None, "pwd", 100, 100)?);
    assert!(store.record_command_history(None, "pwd", 200, 100)?);
    let local_rows = store.query_command_history(Some("local"), 10)?;
    assert_eq!(local_rows.len(), 1);
    assert_eq!(local_rows[0].scope_key, "local");
    assert_eq!(local_rows[0].host_id, None);
    assert_eq!(local_rows[0].command, "pwd");
    assert_eq!(local_rows[0].use_count, 2);
    assert_eq!(local_rows[0].last_used_at, 200);
    let raw_local_count: i64 = store.connection.query_row(
        "SELECT COUNT(*) FROM command_history WHERE scope_key = 'local'",
        [],
        |row| row.get(0),
    )?;
    assert_eq!(raw_local_count, 1);

    assert!(store.record_command_history(Some("host-a"), "pwd", 150, 100)?);
    assert!(store.record_command_history(Some("host-a"), "pwd", 250, 100)?);
    let host_a_rows = store.query_command_history(Some("host:host-a"), 10)?;
    assert_eq!(host_a_rows.len(), 1);
    assert_eq!(host_a_rows[0].scope_key, "host:host-a");
    assert_eq!(host_a_rows[0].host_id.as_deref(), Some("host-a"));
    assert_eq!(host_a_rows[0].command, "pwd");
    assert_eq!(host_a_rows[0].use_count, 2);
    assert_eq!(host_a_rows[0].last_used_at, 250);

    // 2. 跨主机默认隔离，且全局查询按 last_used_at DESC, use_count DESC, id DESC 排序。
    assert!(store.record_command_history(Some("host-b"), "uptime", 300, 100)?);
    assert_eq!(
        store
            .query_command_history(Some("host:host-a"), 10)?
            .iter()
            .map(|e| e.command.as_str())
            .collect::<Vec<_>>(),
        vec!["pwd"]
    );
    assert_eq!(
        store
            .query_command_history(Some("host:host-b"), 10)?
            .iter()
            .map(|e| e.command.as_str())
            .collect::<Vec<_>>(),
        vec!["uptime"]
    );
    let all_rows = store.query_command_history(None, 10)?;
    assert_eq!(all_rows.len(), 3);
    assert_eq!(all_rows[0].scope_key, "host:host-b");
    assert_eq!(all_rows[1].scope_key, "host:host-a");
    assert_eq!(all_rows[2].scope_key, "local");

    // 3. 拒绝空白、多行草稿、控制字符、含空格密码参数、带认证 URL 及敏感令牌，且不误拦 `mkdir -p`。
    for rejected in [
        "",
        "   ",
        "echo hi\nls",
        "pwd\n",
        "pwd\r",
        "pwd\0",
        "ls\t-la",
        "ls \x1b[31m",
        "sshpass -p mypass ssh host",
        "mysql -u root -p Secret",
        "app --password mysecret",
        "app --passphrase 'my pass phrase'",
        "curl -u alice:secret https://example.com",
        "https://alice:s3cr3t@example.com/repo",
        "export API_KEY=sk-1234567890abcdef",
        "curl -H 'Authorization: Bearer tok_123' https://api.example.com",
    ] {
        assert!(
            !store.record_command_history(Some("host-a"), rejected, 400, 100)?,
            "sensitive/invalid input must be rejected: {rejected:?}"
        );
    }
    assert_eq!(
        store.query_command_history(Some("host:host-a"), 10)?.len(),
        1
    );

    for safe in [
        "mkdir -p /var/log/app",
        "mkdir -p /tmp/foo",
        "ssh -p 2222 alice@example.com",
        "git clone git@github.com:org/repo.git",
    ] {
        assert!(
            store.record_command_history(Some("host-a"), safe, 410, 100)?,
            "safe command must not be falsely blocked: {safe}"
        );
    }
    assert_eq!(
        store.query_command_history(Some("host:host-a"), 10)?.len(),
        5
    );

    // 4. 删除主机清理该主机历史，清空指定作用域或全库历史互不干扰。
    let deleted_host_a = store.delete_command_history_for_host("host-a")?;
    assert_eq!(deleted_host_a, 5);
    assert!(
        store
            .query_command_history(Some("host:host-a"), 10)?
            .is_empty()
    );
    assert_eq!(store.query_command_history(Some("local"), 10)?.len(), 1);
    assert_eq!(
        store.query_command_history(Some("host:host-b"), 10)?.len(),
        1
    );

    assert_eq!(store.clear_command_history(Some("local"))?, 1);
    assert!(store.query_command_history(Some("local"), 10)?.is_empty());
    assert_eq!(
        store.query_command_history(Some("host:host-b"), 10)?.len(),
        1
    );
    assert_eq!(store.clear_command_history(None)?, 1);
    assert!(store.query_command_history(None, 10)?.is_empty());

    // 5. `max_entries` 淘汰最旧低频记录（保留按 last_used_at DESC, use_count DESC, id DESC 前 max_entries 条）。
    assert!(store.record_command_history(None, "old-cmd", 10, 10)?);
    assert!(store.record_command_history(None, "tie-low", 20, 10)?);
    assert!(store.record_command_history(None, "tie-high", 20, 10)?);
    assert!(store.record_command_history(None, "tie-high", 20, 10)?);
    assert!(store.record_command_history(None, "new-cmd", 30, 3)?);

    let after_evict_3 = store.query_command_history(None, 10)?;
    assert_eq!(
        after_evict_3
            .iter()
            .map(|e| e.command.as_str())
            .collect::<Vec<_>>(),
        vec!["new-cmd", "tie-high", "tie-low"]
    );

    assert!(store.record_command_history(None, "newest", 40, 2)?);
    let after_evict_2 = store.query_command_history(None, 10)?;
    assert_eq!(
        after_evict_2
            .iter()
            .map(|e| e.command.as_str())
            .collect::<Vec<_>>(),
        vec!["newest", "new-cmd"]
    );
    assert!(store.query_command_history(None, 0)?.is_empty());
    Ok(())
}

#[test]
fn m1_scoped_secret_entries_bind_endpoint_and_reject_mismatches() -> Result<()> {
    let provider = MockKeyringProvider::new();
    let db_file = TestDatabase::new();

    let scope_openai = CredentialEndpointScope::from_url("https://api.openai.com/v1")?;
    let scope_equivalent = CredentialEndpointScope::from_url("HTTPS://API.OPENAI.COM:443/v1/")?;
    let scope_other_host = CredentialEndpointScope::from_url("https://evil.example.com/v1")?;
    let scope_other_port = CredentialEndpointScope::from_url("https://api.openai.com:8443/v1")?;
    let scope_other_path = CredentialEndpointScope::from_url("https://api.openai.com/v2")?;
    let scope_other_scheme = CredentialEndpointScope::from_url("http://api.openai.com:443/v1")?;

    // 同时验证默认后端（Windows DPAPI / 非 Windows Keyring）与显式 AEAD key_provider 路径。
    let default_store = Store::memory()?;
    #[cfg(not(windows))]
    let default_store =
        default_store.with_key_provider(Arc::clone(&provider) as Arc<dyn MasterKeyProvider>);

    assert!(!default_store.has_scoped_secret("llm:api_key")?);
    assert_eq!(
        default_store.scoped_secret_bound_scope("llm:api_key")?,
        None
    );
    assert!(
        default_store
            .load_scoped_secret("llm:api_key", Some(&scope_openai))?
            .is_none()
    );

    default_store.save_scoped_secret("llm:api_key", Some(&scope_openai), "sk-top-secret-值")?;
    assert!(default_store.has_scoped_secret("llm:api_key")?);
    assert_eq!(
        default_store.scoped_secret_bound_scope("llm:api_key")?,
        Some(scope_openai.clone())
    );
    let raw_secret: Vec<u8> = default_store.connection.query_row(
        "SELECT secret FROM secret_entries WHERE secret_key = 'llm:api_key'",
        [],
        |row| row.get(0),
    )?;
    assert!(
        !raw_secret
            .windows("sk-top-secret".len())
            .any(|w| w == b"sk-top-secret"),
        "stored secret_entries blob must not contain plaintext"
    );

    let loaded = default_store
        .load_scoped_secret("llm:api_key", Some(&scope_equivalent))?
        .expect("matching normalized scope must decrypt");
    assert_eq!(loaded.as_str(), "sk-top-secret-值");

    // host / port / path / scheme / None 任一失配均必须返回 ScopeMismatch 并拒绝解密。
    for expected in [
        Some(&scope_other_host),
        Some(&scope_other_port),
        Some(&scope_other_path),
        Some(&scope_other_scheme),
        None,
    ] {
        let err = default_store
            .load_scoped_secret("llm:api_key", expected)
            .expect_err("mismatched endpoint scope must fail");
        assert!(is_scope_mismatch_error(&err), "{err:#}");
    }

    // `bound_scope = None` 的本地凭据只能以 `expected_scope = None` 读取，传入具体端点必须失配拒用。
    default_store.save_scoped_secret("mcp_server:bearer_token", None, "local-bearer-tok")?;
    assert_eq!(
        default_store.scoped_secret_bound_scope("mcp_server:bearer_token")?,
        None
    );
    assert_eq!(
        default_store
            .load_scoped_secret("mcp_server:bearer_token", None)?
            .as_deref()
            .map(String::as_str),
        Some("local-bearer-tok")
    );
    let none_mismatch = default_store
        .load_scoped_secret("mcp_server:bearer_token", Some(&scope_openai))
        .expect_err("None-scoped secret must reject non-None expected scope");
    assert!(is_scope_mismatch_error(&none_mismatch), "{none_mismatch:#}");

    // 验证 AEAD 路径下：1) 失配时在解密前直接拒用（即使无主密钥也报 ScopeMismatch 而非 MasterKeyMissing）；
    // 2) 篡改 SQLite bound_scope JSON 或跨表重放 host_credentials 密文均无法解密。
    let aead_store = Store::open(&db_file.0)?
        .with_key_provider(Arc::clone(&provider) as Arc<dyn MasterKeyProvider>);
    aead_store.save_scoped_secret("llm:api_key", Some(&scope_openai), "sk-aead-secret")?;
    aead_store.save_host_password("llm:api_key", "host-pw-same-key")?;

    let empty_keyring = MockKeyringProvider::new();
    let no_key_store = Store::open(&db_file.0)?
        .with_key_provider(Arc::clone(&empty_keyring) as Arc<dyn MasterKeyProvider>);
    let mismatch_without_key = no_key_store
        .load_scoped_secret("llm:api_key", Some(&scope_other_host))
        .expect_err("scope mismatch must reject before attempting decryption");
    assert!(
        is_scope_mismatch_error(&mismatch_without_key),
        "{mismatch_without_key:#}"
    );
    assert!(!is_master_key_missing_error(&mismatch_without_key));

    // 篡改 bound_scope 为另一端点 JSON：即便传入被篡改端点，AEAD AAD 绑定原始端点仍拒解。
    let evil_json = serde_json::to_string(&scope_other_host)?;
    aead_store.connection.execute(
        "UPDATE secret_entries SET bound_scope = ?1 WHERE secret_key = 'llm:api_key'",
        [&evil_json],
    )?;
    assert!(
        aead_store
            .load_scoped_secret("llm:api_key", Some(&scope_other_host))
            .is_err()
    );

    // 损坏 bound_scope JSON：直接报错拒解。
    aead_store.connection.execute(
        "UPDATE secret_entries SET bound_scope = '{corrupt' WHERE secret_key = 'llm:api_key'",
        [],
    )?;
    assert!(
        aead_store
            .load_scoped_secret("llm:api_key", Some(&scope_openai))
            .is_err()
    );
    assert!(aead_store.scoped_secret_bound_scope("llm:api_key").is_err());

    // 将 host_credentials 密文跨表复制到 secret_entries：因独立域标签 `nebulaterm-secret-v1:` 隔离而拒解。
    let host_blob: Vec<u8> = aead_store.connection.query_row(
        "SELECT secret FROM host_credentials WHERE host_id = 'llm:api_key'",
        [],
        |row| row.get(0),
    )?;
    aead_store.connection.execute(
        "INSERT OR REPLACE INTO secret_entries (secret_key, bound_scope, secret) VALUES ('replay', NULL, ?1)",
        [&host_blob],
    )?;
    assert!(aead_store.load_scoped_secret("replay", None).is_err());

    // 删除幂等与无效 key 拦截
    default_store.delete_scoped_secret("llm:api_key")?;
    assert!(!default_store.has_scoped_secret("llm:api_key")?);
    assert!(
        default_store
            .load_scoped_secret("llm:api_key", Some(&scope_openai))?
            .is_none()
    );
    default_store.delete_scoped_secret("llm:api_key")?;
    assert!(default_store.save_scoped_secret("", None, "x").is_err());
    assert!(default_store.load_scoped_secret("bad\nkey", None).is_err());
    Ok(())
}

#[test]
fn backup_to_creates_consistent_copy_with_credentials_audits_and_special_paths() -> Result<()> {
    let src_file = TestDatabase::new();
    let expected = workspace();
    let event = audit("backup-audit");

    let provider = MockKeyringProvider::new();
    let mut store = open_test_store(&src_file.0, &provider)?;
    store.save(&expected)?;
    store.append_audit(&event)?;
    store.save_host_password("host-1", "backup-secret-pw")?;

    let backup_dir = std::env::temp_dir().join(format!("nebulaterm backup's 中文 {}", new_id()));
    let dst_file = backup_dir.join("workspace.db");

    store.backup_to(&dst_file)?;
    // 目标文件已存在时不得静默覆盖。
    assert!(store.backup_to(&dst_file).is_err());

    let restored = open_test_store(&dst_file, &provider)?;
    assert_eq!(restored.load()?, expected);
    assert_eq!(restored.audit_events(10)?, vec![event]);
    assert_eq!(
        restored.load_host_password("host-1")?,
        Some("backup-secret-pw".into())
    );
    let version: i64 = restored
        .connection
        .query_row("PRAGMA user_version", [], |row| row.get(0))?;
    assert_eq!(version, SCHEMA_VERSION);

    drop(restored);
    let _ = fs::remove_dir_all(&backup_dir);
    Ok(())
}

#[test]
fn r08_atomic_host_credential_save_rejects_conflicts_and_rolls_back_on_db_failure() -> Result<()> {
    let file = TestDatabase::new();
    let provider = MockKeyringProvider::new();
    let mut store1 = open_test_store(&file.0, &provider)?;
    let mut store2 = open_test_store(&file.0, &provider)?;

    // 1. 首次保存并发冲突：store1 原子保存 host-a 与密码；store2 随后在过时 revision 上尝试保存 host-b 与密码。
    let mut ws1 = store1.load()?;
    let mut host_a = sample_host("host-a", "Alpha", "alpha.example");
    host_a.has_saved_password = true;
    ws1.hosts.push(host_a);
    store1.save_workspace_with_credential_action(
        &ws1,
        CredentialAction::Save {
            host_id: "host-a",
            password: "pw-a-initial",
        },
    )?;
    assert_eq!(store1.revision.get(), 2);
    assert_eq!(
        store1.load_host_password("host-a")?,
        Some("pw-a-initial".into())
    );

    let mut ws2 = WorkspaceData::default();
    let mut host_b = sample_host("host-b", "Beta", "beta.example");
    host_b.has_saved_password = true;
    ws2.hosts.push(host_b);
    let err = store2
        .save_workspace_with_credential_action(
            &ws2,
            CredentialAction::Save {
                host_id: "host-b",
                password: "pw-b-stale",
            },
        )
        .expect_err("Stale first-save must conflict");
    assert!(is_save_conflict(&err), "{err:#}");
    assert_eq!(store2.revision.get(), 1);
    assert!(!store1.has_host_password("host-b")?);
    assert_eq!(store1.load()?, ws1);
    assert_eq!(
        store1.load_host_password("host-a")?,
        Some("pw-a-initial".into())
    );

    // 2. 改密码并发冲突：双方同步至 rev 2 后，store1 更新 host-a 配置与密码；store2 尝试改为另一密码。
    let mut ws2 = store2.load()?;
    assert_eq!(store2.revision.get(), 2);

    ws1.hosts[0].label = "Alpha One".into();
    store1.save_workspace_with_credential_action(
        &ws1,
        CredentialAction::Save {
            host_id: "host-a",
            password: "pw-a-winner",
        },
    )?;
    assert_eq!(store1.revision.get(), 3);

    ws2.hosts[0].label = "Alpha Two".into();
    let err = store2
        .save_workspace_with_credential_action(
            &ws2,
            CredentialAction::Save {
                host_id: "host-a",
                password: "pw-a-loser",
            },
        )
        .expect_err("Concurrent password edit must conflict");
    assert!(is_save_conflict(&err), "{err:#}");
    assert_eq!(store2.revision.get(), 2);
    assert_eq!(store1.load()?.hosts[0].label, "Alpha One");
    assert_eq!(
        store1.load_host_password("host-a")?,
        Some("pw-a-winner".into())
    );

    // 3. 清密码并发冲突：store2 重新同步至 rev 3，store1 推进到 rev 4，store2 尝试清除 host-a 密码。
    let mut ws2 = store2.load()?;
    assert_eq!(store2.revision.get(), 3);
    ws1.hosts[0].label = "Alpha KeepPw".into();
    store1.save(&ws1)?;
    assert_eq!(store1.revision.get(), 4);

    ws2.hosts[0].has_saved_password = false;
    let err = store2
        .save_workspace_with_credential_action(&ws2, CredentialAction::Delete { host_id: "host-a" })
        .expect_err("Concurrent password delete must conflict");
    assert!(is_save_conflict(&err), "{err:#}");
    assert_eq!(store2.revision.get(), 3);
    let current = store1.load()?;
    assert_eq!(current.hosts[0].label, "Alpha KeepPw");
    assert!(current.hosts[0].has_saved_password);
    assert_eq!(
        store1.load_host_password("host-a")?,
        Some("pw-a-winner".into())
    );

    // 4. DB 写入失败（workspace 表触发器中止）：即使 host_credentials 已在同事务内写入/删除，整体必须完全回滚。
    let mut ws1_fail = current.clone();
    ws1_fail.hosts[0].label = "Should Rollback Save".into();
    store1.connection.execute_batch(
        "CREATE TRIGGER fail_ws_save AFTER UPDATE ON workspace BEGIN
            SELECT RAISE(FAIL, 'injected workspace update failure');
        END;",
    )?;
    assert!(
        store1
            .save_workspace_with_credential_action(
                &ws1_fail,
                CredentialAction::Save {
                    host_id: "host-a",
                    password: "pw-a-rolled-back",
                },
            )
            .is_err()
    );
    assert_eq!(store1.revision.get(), 4);
    assert_eq!(store1.load()?, current);
    assert_eq!(
        store1.load_host_password("host-a")?,
        Some("pw-a-winner".into())
    );

    ws1_fail.hosts[0].has_saved_password = false;
    assert!(
        store1
            .save_workspace_with_credential_action(
                &ws1_fail,
                CredentialAction::Delete { host_id: "host-a" },
            )
            .is_err()
    );
    assert_eq!(store1.revision.get(), 4);
    assert_eq!(store1.load()?, current);
    assert_eq!(
        store1.load_host_password("host-a")?,
        Some("pw-a-winner".into())
    );
    store1
        .connection
        .execute_batch("DROP TRIGGER fail_ws_save")?;

    // 5. 凭据表触发器失败：workspace 更新同样不得提交。
    store1.connection.execute_batch(
        "CREATE TRIGGER fail_cred_write AFTER UPDATE ON host_credentials BEGIN
            SELECT RAISE(FAIL, 'injected credential update failure');
        END;",
    )?;
    let mut ws1_cred_fail = current.clone();
    ws1_cred_fail.hosts[0].label = "Should Rollback Cred".into();
    assert!(
        store1
            .save_workspace_with_credential_action(
                &ws1_cred_fail,
                CredentialAction::Save {
                    host_id: "host-a",
                    password: "pw-a-cred-fail",
                },
            )
            .is_err()
    );
    assert_eq!(store1.revision.get(), 4);
    assert_eq!(store1.load()?, current);
    assert_eq!(
        store1.load_host_password("host-a")?,
        Some("pw-a-winner".into())
    );
    store1
        .connection
        .execute_batch("DROP TRIGGER fail_cred_write")?;

    // 6. 密钥环不可用时，原子保存不得提交 workspace 变更（跨平台通过自定义 provider 验证）。
    {
        let keyring_provider = MockKeyringProvider::new();
        let mut aead_store = Store::memory()?
            .with_key_provider(Arc::clone(&keyring_provider) as Arc<dyn MasterKeyProvider>);
        let mut ws_init = WorkspaceData::default();
        let mut h = sample_host("host-k", "KeyringHost", "keyring.example");
        h.has_saved_password = true;
        ws_init.hosts.push(h);
        aead_store.save_workspace_with_credential_action(
            &ws_init,
            CredentialAction::Save {
                host_id: "host-k",
                password: "pw-initial",
            },
        )?;
        keyring_provider
            .fail_load
            .store(true, std::sync::atomic::Ordering::Release);
        let mut ws_keyring_fail = ws_init.clone();
        ws_keyring_fail.hosts[0].label = "Keyring Fail".into();
        let err = aead_store
            .save_workspace_with_credential_action(
                &ws_keyring_fail,
                CredentialAction::Save {
                    host_id: "host-k",
                    password: "pw-keyring-fail",
                },
            )
            .expect_err("Keyring error must fail closed atomically");
        assert!(is_keyring_unavailable_error(&err), "{err:#}");
        keyring_provider
            .fail_load
            .store(false, std::sync::atomic::Ordering::Release);
        assert_eq!(aead_store.revision.get(), 2);
        assert_eq!(aead_store.load()?, ws_init);
        assert_eq!(
            aead_store.load_host_password("host-k")?,
            Some("pw-initial".into())
        );
    }

    // 7. 正常清除密码并原子保存。
    let mut ws_clear = current;
    ws_clear.hosts[0].has_saved_password = false;
    store1.save_workspace_with_credential_action(
        &ws_clear,
        CredentialAction::Delete { host_id: "host-a" },
    )?;
    assert_eq!(store1.revision.get(), 5);
    assert!(!store1.has_host_password("host-a")?);
    assert!(!store1.load()?.hosts[0].has_saved_password);
    Ok(())
}

#[test]
fn task23_ssh_config_expansion_bomb_is_rejected_within_memory_budget() {
    // 构造约 9 KiB 输入：1400 个短别名共享 ~1.3 KiB 字段（若无预算将展开为 > 1.8 MiB 副本）。
    let mut cfg = String::from("Host");
    for i in 0..1400 {
        cfg.push_str(&format!(" h{i}"));
    }
    cfg.push('\n');
    cfg.push_str(&format!("  HostName {}.example.com\n", "a".repeat(200)));
    cfg.push_str(&format!("  IdentityFile /keys/{}\n", "k".repeat(900)));
    cfg.push_str(&format!(
        "  ProxyJump ops@{}.bastion.test:2200\n",
        "b".repeat(150)
    ));
    cfg.push_str(&format!("  User {}\n", "u".repeat(80)));
    assert!(cfg.len() < 10 * 1024, "input was {} bytes", cfg.len());

    let err = WorkspaceImport::parse(&cfg)
        .expect_err("9 KiB SSH config expanding past 1 MiB budget must be rejected early");
    assert!(
        err.to_string().to_ascii_lowercase().contains("budget")
            || err.to_string().to_ascii_lowercase().contains("limit")
            || err.to_string().to_ascii_lowercase().contains("exceed"),
        "unexpected error: {err:#}"
    );
}

#[test]
fn task23_three_way_merge_rejects_forward_targeting_host_changed_from_ssh_to_telnet() {
    let base = WorkspaceData {
        hosts: vec![Host {
            id: "h1".into(),
            label: "Edge".into(),
            address: "edge.example".into(),
            protocol: core_model::HostProtocol::Ssh,
            ..Host::default()
        }],
        groups: vec!["Personal".into()],
        ..WorkspaceData::default()
    };

    // 一侧将主机由 SSH 改为 Telnet。
    let mut local = base.clone();
    local.hosts[0].protocol = core_model::HostProtocol::Telnet;
    local.hosts[0].port = 23;

    // 另一侧在仍认为 h1 是 SSH 时新增端口转发。
    let mut remote = base.clone();
    remote.forwards.push(PortForward {
        id: "f1".into(),
        name: "Tunnel".into(),
        host_id: "h1".into(),
        kind: ForwardKind::Local,
        bind_port: 8080,
        target_address: "127.0.0.1".into(),
        target_port: 80,
        auto_start: false,
    });

    let err = merge_workspace(&base, &local, &remote)
        .expect_err("Merge producing a port forward on a Telnet host must conflict");
    assert!(
        err.to_string().to_ascii_lowercase().contains("ssh")
            || err.to_string().to_ascii_lowercase().contains("conflict"),
        "unexpected error: {err:#}"
    );
}

#[test]
fn m10_audit_cursor_pagination_pages_accurately_under_new_inserts() -> Result<()> {
    let store = Store::memory()?;
    assert_eq!(store.audit_event_count()?, 0);
    let empty_page = store.audit_events_page(None, 10)?;
    assert!(empty_page.items.is_empty());
    assert_eq!(empty_page.total_count, 0);
    assert_eq!(empty_page.next_before_sequence, None);

    // 写入 25 条审计事件（序号 1..=25）
    for i in 1..=25 {
        store.append_audit(&audit(&format!("evt-{i:02}")))?;
    }
    assert_eq!(store.audit_event_count()?, 25);

    // 第 1 页：最新 10 条（25..=16）
    let p1 = store.audit_events_page(None, 10)?;
    assert_eq!(p1.total_count, 25);
    assert_eq!(p1.items.len(), 10);
    assert_eq!(p1.items[0].event.id, "evt-25");
    assert_eq!(p1.items[9].event.id, "evt-16");
    let cursor1 = p1
        .next_before_sequence
        .expect("page 1 must have next cursor");

    // 翻页途中插入 2 条新记录（26, 27），验证基于 sequence 游标翻页不重复、不漏项
    store.append_audit(&audit("evt-26"))?;
    store.append_audit(&audit("evt-27"))?;
    assert_eq!(store.audit_event_count()?, 27);

    // 第 2 页：按 cursor1 拉取 10 条（15..=06）
    let p2 = store.audit_events_page(Some(cursor1), 10)?;
    assert_eq!(p2.total_count, 27);
    assert_eq!(p2.items.len(), 10);
    assert_eq!(p2.items[0].event.id, "evt-15");
    assert_eq!(p2.items[9].event.id, "evt-06");
    let cursor2 = p2
        .next_before_sequence
        .expect("page 2 must have next cursor");

    // 第 3 页：按 cursor2 拉取剩余 5 条（05..=01），且 next_before_sequence 为 None
    let p3 = store.audit_events_page(Some(cursor2), 10)?;
    assert_eq!(p3.total_count, 27);
    assert_eq!(p3.items.len(), 5);
    assert_eq!(p3.items[0].event.id, "evt-05");
    assert_eq!(p3.items[4].event.id, "evt-01");
    assert_eq!(p3.next_before_sequence, None);

    // 校验三页合并无重复、无遗漏（精确覆盖 evt-25..=evt-01）
    let mut seen: Vec<String> = p1
        .items
        .iter()
        .chain(p2.items.iter())
        .chain(p3.items.iter())
        .map(|r| r.event.id.clone())
        .collect();
    assert_eq!(seen.len(), 25);
    seen.sort();
    seen.dedup();
    assert_eq!(seen.len(), 25);

    // 刚好整除页大小时（例如 limit=27）不应返回多余游标
    let exact = store.audit_events_page(None, 27)?;
    assert_eq!(exact.items.len(), 27);
    assert_eq!(exact.next_before_sequence, None);

    Ok(())
}

#[test]
fn store_refuses_plaintext_sensitive_mcp_headers_and_migrates_legacy_cookie() -> Result<()> {
    let provider = MockKeyringProvider::new();
    let mut store =
        Store::memory()?.with_key_provider(Arc::clone(&provider) as Arc<dyn MasterKeyProvider>);

    // 1. 直接保存包含明文 Cookie / Authorization / X-Session-Token 的 MCP 配置必须被拒绝且不落盘
    for (hdr_name, hdr_val) in [
        ("Cookie", "sid=DEMO_CANARY"),
        ("Set-Cookie", "sid=DEMO_CANARY; HttpOnly"),
        ("Authorization", "Bearer top-secret"),
        ("Proxy-Authorization", "Basic dXNlcjpwYXNz"),
        ("X-Session-Token", "sess-123"),
    ] {
        let mut ws = WorkspaceData::default();
        let mut cfg = McpClientServerConfig {
            id: "mcp-plain-hdr".into(),
            name: "PlainHdr".into(),
            transport: McpClientTransport::StreamableHttp,
            url: "https://mcp.example.com/mcp".into(),
            ..McpClientServerConfig::default()
        };
        cfg.headers.insert(hdr_name.into(), hdr_val.into());
        ws.preferences.mcp_clients.push(cfg);

        let err = store
            .save(&ws)
            .expect_err("store must refuse persisting plaintext sensitive HTTP header");
        assert!(err.to_string().contains(hdr_name), "{err:#}");
    }

    // 2. 含未脱敏敏感 URL 查询参数的配置同样拒绝落盘
    {
        let mut ws = WorkspaceData::default();
        ws.preferences.mcp_clients.push(McpClientServerConfig {
            id: "mcp-plain-url".into(),
            name: "PlainUrl".into(),
            transport: McpClientTransport::StreamableHttp,
            url: "https://mcp.example.com/mcp?api_key=leak_me".into(),
            ..McpClientServerConfig::default()
        });
        assert!(store.save(&ws).is_err());
    }

    // 3. 兼容迁移旧版明文 Cookie：剥离明文并转存密库，落盘 JSON 不含明文且未绑定 scope 时加载须拒绝
    let mut legacy_ws = WorkspaceData::default();
    let mut legacy_cfg = McpClientServerConfig {
        id: "mcp-legacy-cookie".into(),
        name: "LegacyCookie".into(),
        transport: McpClientTransport::StreamableHttp,
        url: "https://old.example.com/mcp".into(),
        ..McpClientServerConfig::default()
    };
    legacy_cfg
        .headers
        .insert("Cookie".into(), "sid=LEGACY_CANARY".into());
    legacy_cfg
        .headers
        .insert("X-Custom".into(), "safe-val".into());
    legacy_ws.preferences.mcp_clients.push(legacy_cfg);

    let migrated = store.migrate_legacy_plaintext_mcp_headers(&mut legacy_ws)?;
    assert_eq!(migrated, 1);
    assert!(
        !legacy_ws.preferences.mcp_clients[0]
            .headers
            .contains_key("Cookie")
    );
    assert_eq!(
        legacy_ws.preferences.mcp_clients[0]
            .headers
            .get("X-Custom")
            .map(String::as_str),
        Some("safe-val")
    );
    assert_eq!(
        legacy_ws.preferences.mcp_clients[0].header_secret_keys,
        vec!["Cookie".to_string()]
    );

    store.save(&legacy_ws)?;
    let raw_json: String =
        store
            .connection
            .query_row("SELECT data FROM workspace WHERE id = 1", [], |r| r.get(0))?;
    assert!(!raw_json.contains("LEGACY_CANARY"), "{raw_json}");
    assert!(
        store.has_scoped_secret("mcp_client:mcp-legacy-cookie:header:Cookie")?,
        "migrated Cookie must exist in vault"
    );
    // 原未绑定端点范围的旧 Cookie 在加载时仍因缺少端点绑定被拒绝（fail-closed）
    let load_err = store
        .load_mcp_client_secrets(&legacy_ws.preferences.mcp_clients[0])
        .expect_err("unbound migrated Cookie must still require endpoint binding");
    assert!(is_scope_mismatch_error(&load_err), "{load_err:#}");

    Ok(())
}

#[test]
fn store_loads_and_cleans_all_mcp_client_secrets_including_arg_and_url() -> Result<()> {
    use core_model::McpSecretArgRef;
    use nebulaterm_ai::mcp::protocol::{
        VAULT_SECRET_PLACEHOLDER, mcp_arg_secret_key, mcp_auth_token_secret_key,
        mcp_env_secret_key, mcp_header_secret_key, mcp_url_secret_key,
    };

    let provider = MockKeyringProvider::new();
    let store =
        Store::memory()?.with_key_provider(Arc::clone(&provider) as Arc<dyn MasterKeyProvider>);

    // 1. Stdio 配置（env + :arg:）
    let stdio_cfg = McpClientServerConfig {
        id: "srv-stdio".into(),
        name: "StdioSrv".into(),
        transport: McpClientTransport::Stdio,
        command: "mock".into(),
        args: vec!["-u".into(), VAULT_SECRET_PLACEHOLDER.into()],
        arg_secret_refs: vec![McpSecretArgRef {
            index: 1,
            prefix: String::new(),
            flag: Some("-u".into()),
        }],
        env_secret_keys: vec!["API_KEY".into()],
        ..McpClientServerConfig::default()
    };
    store.save_scoped_secret(&mcp_env_secret_key("srv-stdio", "API_KEY"), None, "env-sec")?;
    store.save_scoped_secret(&mcp_arg_secret_key("srv-stdio", 1), None, "alice:DemoPass")?;
    // 额外写入一条孤立的历史 :arg: 键验证前缀清理能兜底清除
    store.save_scoped_secret(&mcp_arg_secret_key("srv-stdio", 9), None, "orphan-arg")?;

    let stdio_loaded = store.load_mcp_client_secrets(&stdio_cfg)?;
    assert_eq!(
        stdio_loaded.secret_env.get("API_KEY").map(|v| v.as_str()),
        Some("env-sec")
    );
    assert_eq!(
        stdio_loaded.secret_args.get(&1).map(|v| v.as_str()),
        Some("alice:DemoPass")
    );

    let deleted_stdio = store.delete_mcp_client_secrets(&stdio_cfg)?;
    assert_eq!(deleted_stdio, 3);
    assert!(!store.has_scoped_secret(&mcp_env_secret_key("srv-stdio", "API_KEY"))?);
    assert!(!store.has_scoped_secret(&mcp_arg_secret_key("srv-stdio", 1))?);
    assert!(!store.has_scoped_secret(&mcp_arg_secret_key("srv-stdio", 9))?);

    // 2. HTTP 配置（auth_token + header + :url:）
    let scope = CredentialEndpointScope::from_url("https://mcp.example.com/mcp").unwrap();
    let http_cfg = McpClientServerConfig {
        id: "srv-http".into(),
        name: "HttpSrv".into(),
        transport: McpClientTransport::StreamableHttp,
        url: "https://mcp.example.com/mcp?api_key=%3Cstored-in-vault%3E".into(),
        url_secret_params: vec!["api_key".into()],
        header_secret_keys: vec!["Cookie".into()],
        has_saved_auth_token: true,
        auth_bound_scope: Some(scope.clone()),
        ..McpClientServerConfig::default()
    };
    store.save_scoped_secret(
        &mcp_auth_token_secret_key("srv-http"),
        Some(&scope),
        "bearer-tok",
    )?;
    store.save_scoped_secret(
        &mcp_header_secret_key("srv-http", "Cookie"),
        Some(&scope),
        "sid=cookie-sec",
    )?;
    store.save_scoped_secret(
        &mcp_url_secret_key("srv-http", "api_key"),
        Some(&scope),
        "url-key-sec",
    )?;

    let http_loaded = store.load_mcp_client_secrets(&http_cfg)?;
    assert_eq!(
        http_loaded.auth_token.as_deref().map(String::as_str),
        Some("bearer-tok")
    );
    assert_eq!(
        http_loaded.secret_headers.get("Cookie").map(|v| v.as_str()),
        Some("sid=cookie-sec")
    );
    assert_eq!(
        http_loaded
            .secret_url_params
            .get("api_key")
            .map(|v| v.as_str()),
        Some("url-key-sec")
    );

    // 变更 URL 后 load_mcp_client_secrets 必须报 ScopeMismatch
    let mut moved_cfg = http_cfg.clone();
    moved_cfg.url = "https://evil.example.com/mcp?api_key=%3Cstored-in-vault%3E".into();
    let err = store
        .load_mcp_client_secrets(&moved_cfg)
        .expect_err("changed URL must fail ScopeMismatch on load_mcp_client_secrets");
    assert!(is_scope_mismatch_error(&err), "{err:#}");

    // 删除配置必须同步清理全部关联密文含 :url:
    let deleted_http = store.delete_mcp_client_secrets(&http_cfg)?;
    assert_eq!(deleted_http, 3);
    assert!(!store.has_scoped_secret(&mcp_auth_token_secret_key("srv-http"))?);
    assert!(!store.has_scoped_secret(&mcp_header_secret_key("srv-http", "Cookie"))?);
    assert!(!store.has_scoped_secret(&mcp_url_secret_key("srv-http", "api_key"))?);

    Ok(())
}
