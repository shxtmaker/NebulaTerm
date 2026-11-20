use super::*;
use core_model::{ForwardKind, Host, KeyReference, PortForward, Preferences, Snippet, new_id};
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
        }],
        groups: vec!["Personal".into(), "Work".into()],
        preferences: Preferences {
            terminal_font_size: 16.5,
            terminal_scrollback: 25_000,
            qoder_executable: "tools/qoder cli.exe".into(),
            language: "zh-CN".into(),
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
    assert_eq!(store.load()?, original);
    assert_eq!(store.audit_events(10)?, vec![original_audit]);
    store.connection.execute_batch("DROP TRIGGER fail_save")?;
    store.save(&WorkspaceData::default())?;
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
    for table in ["workspace", "audit_events"] {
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
    assert_eq!(read_workspace(&connection)?, workspace());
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
            "root"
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
    assert_eq!(hosts[1].username, "root");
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
