use anyhow::{Context, Result, bail, ensure};
use core_model::{AuditEvent, Host, HostProtocol, Preferences, Snippet, WorkspaceData};
use rusqlite::{Connection, TransactionBehavior, params};
use std::{
    cell::Cell,
    collections::{HashMap, HashSet},
    fmt,
    path::Path,
    sync::Arc,
    time::Duration,
};

mod import;
mod ssh_config;
mod vault;

pub use import::{ImportCounts, WorkspaceImport};
pub use ssh_config::{import_ssh_config, try_import_ssh_config};
pub use vault::{
    CredentialAction, KeyLookup, MASTER_KEY_LEN, MasterKey, MasterKeyProvider,
    OwnedCredentialAction, VaultError, is_keyring_unavailable_error, is_legacy_credential_error,
    is_master_key_missing_error,
};

const SCHEMA_VERSION: i64 = 5;

/// 保存工作区时检测到并发修改冲突。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SaveConflict {
    pub expected: i64,
    pub actual: i64,
}

impl fmt::Display for SaveConflict {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "Workspace was modified by another instance (expected revision {}, actual {})",
            self.expected, self.actual
        )
    }
}

impl std::error::Error for SaveConflict {}

/// 判断错误链中是否包含 [`SaveConflict`]。
pub fn is_save_conflict(error: &anyhow::Error) -> bool {
    error
        .chain()
        .any(|cause| cause.downcast_ref::<SaveConflict>().is_some())
}

/// 带数据库单调自增序号的审计日志条目，用于游标分页。
#[derive(Debug, Clone, PartialEq)]
pub struct AuditEventRecord {
    pub sequence: i64,
    pub event: AuditEvent,
}

/// 审计日志游标分页查询结果。
#[derive(Debug, Clone, Default, PartialEq)]
pub struct AuditPage {
    pub items: Vec<AuditEventRecord>,
    pub total_count: usize,
    pub next_before_sequence: Option<i64>,
}

pub struct Store {
    connection: Connection,
    revision: Cell<i64>,
    key_provider: Option<Arc<dyn MasterKeyProvider>>,
}

impl Store {
    pub fn open(path: impl AsRef<Path>) -> Result<Self> {
        let path = path.as_ref();
        let connection = Connection::open(path)
            .with_context(|| format!("Open workspace database {}", path.display()))?;
        Self::initialize(connection)
            .with_context(|| format!("Initialize workspace database {}", path.display()))
    }

    pub fn memory() -> Result<Self> {
        Self::initialize(Connection::open_in_memory().context("Open in-memory database")?)
    }

    /// 绑定自定义主密钥提供方（供跨平台单测注入模拟密钥环，默认 `None` 走系统原生安全实现）。
    pub fn with_key_provider(mut self, provider: Arc<dyn MasterKeyProvider>) -> Self {
        self.key_provider = Some(provider);
        self
    }

    fn initialize(mut connection: Connection) -> Result<Self> {
        connection
            .busy_timeout(Duration::from_secs(5))
            .context("Configure database busy timeout")?;
        let transaction = connection
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .context("Begin schema transaction")?;
        let integrity: String = transaction
            .query_row("PRAGMA quick_check", [], |row| row.get(0))
            .context("Check database integrity")?;
        ensure!(integrity == "ok", "Corrupt workspace database: {integrity}");

        let version: i64 = transaction
            .query_row("PRAGMA user_version", [], |row| row.get(0))
            .context("Read database schema version")?;
        match version {
            0 => {
                let objects: i64 = transaction.query_row(
                    "SELECT COUNT(*) FROM sqlite_schema WHERE name NOT GLOB 'sqlite_*'",
                    [],
                    |row| row.get(0),
                )?;
                ensure!(
                    objects == 0,
                    "Unversioned database contains existing objects; refusing to overwrite it"
                );
                transaction
                    .execute_batch(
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
                    )
                    .context("Create workspace schema")?;
                transaction.execute(
                    "INSERT INTO workspace (id, revision, data) VALUES (1, 1, ?1)",
                    [serde_json::to_string(&WorkspaceData::default())?],
                )?;
                transaction
                    .pragma_update(None, "user_version", SCHEMA_VERSION)
                    .context("Set database schema version")?;
            }
            1 => {
                // 先校验 v1 的 workspace 行与 audit_events 表结构，再执行迁移，避免损坏库被静默重置。
                read_workspace_v1(&transaction)?;
                validate_audit_schema(&transaction)?;
                transaction
                    .execute_batch(
                        "ALTER TABLE workspace ADD COLUMN revision INTEGER NOT NULL DEFAULT 1;
                         CREATE TABLE host_credentials (
                             host_id TEXT PRIMARY KEY,
                             secret BLOB NOT NULL,
                             updated_at TEXT NOT NULL DEFAULT (datetime('now'))
                         );",
                    )
                    .context("Migrate workspace schema from version 1 to version 5")?;
                migrate_legacy_update_repo_url(&transaction)?;
                migrate_legacy_default_cli_executable(&transaction)?;
                transaction
                    .pragma_update(None, "user_version", SCHEMA_VERSION)
                    .context("Set database schema version")?;
            }
            2 => {
                // 先校验 v2 的 workspace 与 audit_events 表结构，再新增凭据表。
                read_workspace(&transaction)?;
                validate_audit_schema(&transaction)?;
                transaction
                    .execute_batch(
                        "CREATE TABLE host_credentials (
                             host_id TEXT PRIMARY KEY,
                             secret BLOB NOT NULL,
                             updated_at TEXT NOT NULL DEFAULT (datetime('now'))
                         );",
                    )
                    .context("Migrate workspace schema from version 2 to version 5")?;
                migrate_legacy_update_repo_url(&transaction)?;
                migrate_legacy_default_cli_executable(&transaction)?;
                transaction
                    .pragma_update(None, "user_version", SCHEMA_VERSION)
                    .context("Set database schema version")?;
            }
            3 => {
                // v3 -> v5：校验表结构、迁移旧版内网默认更新地址及旧版默认 AI CLI 路径。
                read_workspace(&transaction)?;
                validate_audit_schema(&transaction)?;
                validate_credentials_schema(&transaction)?;
                migrate_legacy_update_repo_url(&transaction)?;
                migrate_legacy_default_cli_executable(&transaction)?;
                transaction
                    .pragma_update(None, "user_version", SCHEMA_VERSION)
                    .context("Set database schema version")?;
            }
            4 => {
                // v4 -> v5：自动检测模式下将旧版默认 `qodercli` 路径清空为空，保留用户自定义路径。
                read_workspace(&transaction)?;
                validate_audit_schema(&transaction)?;
                validate_credentials_schema(&transaction)?;
                migrate_legacy_default_cli_executable(&transaction)?;
                transaction
                    .pragma_update(None, "user_version", SCHEMA_VERSION)
                    .context("Set database schema version")?;
            }
            SCHEMA_VERSION => {
                // 幂等整理可能由旧版 v4->v5 遗留的 custom 混合 CLI 路径（仅在确实命中异常组合时写库）。
                read_workspace(&transaction)?;
                validate_audit_schema(&transaction)?;
                validate_credentials_schema(&transaction)?;
                migrate_legacy_default_cli_executable(&transaction)?;
            }
            _ => bail!("Unsupported database schema version {version}; expected {SCHEMA_VERSION}"),
        }

        // Never recreate missing tables or replace malformed workspace JSON with defaults.
        let (revision, _) = read_workspace(&transaction)?;
        validate_audit_schema(&transaction)?;
        validate_credentials_schema(&transaction)?;
        transaction.commit().context("Commit schema transaction")?;
        Ok(Self {
            connection,
            revision: Cell::new(revision),
            key_provider: None,
        })
    }

    pub fn load(&self) -> Result<WorkspaceData> {
        let (revision, workspace) = read_workspace(&self.connection)?;
        self.revision.set(revision);
        Ok(workspace)
    }

    pub fn save(&mut self, workspace: &WorkspaceData) -> Result<()> {
        self.save_workspace_with_credential_action(workspace, CredentialAction::None)
    }

    /// 在单个 `IMMEDIATE` 事务内原子完成 revision 校验、主机凭据写入/删除以及工作区 JSON 更新。
    pub fn save_workspace_with_credential_action(
        &mut self,
        workspace: &WorkspaceData,
        action: CredentialAction<'_>,
    ) -> Result<()> {
        // serde_json writes non-finite floats as null, which cannot round-trip as f32.
        ensure!(
            workspace.preferences.terminal_font_size.is_finite(),
            "Terminal font size must be finite"
        );
        ensure!(
            workspace.preferences.wallpaper.opacity.is_finite(),
            "Wallpaper opacity must be finite"
        );
        vault::validate_credential_action(&action)?;
        // The core workspace contains key paths, not passwords or private key contents.
        let data = serde_json::to_string(workspace).context("Serialize workspace")?;
        let transaction = self
            .connection
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .context("Begin workspace transaction")?;
        let (current_revision, _) =
            read_workspace(&transaction).context("Check existing workspace before saving")?;
        let expected_revision = self.revision.get();
        if current_revision != expected_revision {
            return Err(SaveConflict {
                expected: expected_revision,
                actual: current_revision,
            }
            .into());
        }
        let next_revision = current_revision
            .checked_add(1)
            .context("Workspace revision overflow")?;
        let key_provider = self.key_provider.as_deref();
        vault::apply_credential_action_on(&transaction, key_provider, action)?;
        let changed = transaction
            .execute(
                "UPDATE workspace SET data = ?1, revision = ?2 WHERE id = 1 AND revision = ?3",
                params![data, next_revision, expected_revision],
            )
            .context("Save workspace")?;
        ensure!(
            changed == 1,
            "Workspace row is missing; refusing to reset it"
        );
        transaction
            .commit()
            .context("Commit workspace transaction")?;
        // 仅在事务成功提交后更新内存中的 revision，防止触发器回滚导致状态失步。
        self.revision.set(next_revision);
        Ok(())
    }

    pub fn append_audit(&self, event: &AuditEvent) -> Result<()> {
        let transaction = self
            .connection
            .unchecked_transaction()
            .context("Begin audit transaction")?;
        transaction
            .execute(
                "INSERT INTO audit_events (id, timestamp, host_id, action, detail, outcome)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
                params![
                    event.id,
                    event.timestamp,
                    event.host_id,
                    event.action,
                    event.detail,
                    event.outcome,
                ],
            )
            .context("Append audit event")?;
        transaction.commit().context("Commit audit transaction")
    }

    pub fn audit_event_count(&self) -> Result<usize> {
        let count: i64 = self
            .connection
            .query_row("SELECT COUNT(*) FROM audit_events", [], |row| row.get(0))
            .context("Count audit events")?;
        Ok(usize::try_from(count).unwrap_or(0))
    }

    /// 按单调自增 `sequence` 游标降序分页拉取审计日志（插入新事件不会导致翻页重复或漏项）。
    pub fn audit_events_page(
        &self,
        before_sequence: Option<i64>,
        limit: usize,
    ) -> Result<AuditPage> {
        let total_count = self.audit_event_count()?;
        if limit == 0 {
            return Ok(AuditPage {
                items: Vec::new(),
                total_count,
                next_before_sequence: None,
            });
        }
        let query_limit = i64::try_from(limit.saturating_add(1)).unwrap_or(i64::MAX);
        let mut records = if let Some(cursor) = before_sequence {
            let mut statement = self
                .connection
                .prepare(
                    "SELECT sequence, id, timestamp, host_id, action, detail, outcome
                     FROM audit_events
                     WHERE sequence < ?1
                     ORDER BY sequence DESC
                     LIMIT ?2",
                )
                .context("Prepare paged audit query")?;
            let rows = statement
                .query_map(params![cursor, query_limit], |row| {
                    Ok(AuditEventRecord {
                        sequence: row.get(0)?,
                        event: AuditEvent {
                            id: row.get(1)?,
                            timestamp: row.get(2)?,
                            host_id: row.get(3)?,
                            action: row.get(4)?,
                            detail: row.get(5)?,
                            outcome: row.get(6)?,
                        },
                    })
                })
                .context("Query paged audit events")?;
            rows.collect::<rusqlite::Result<Vec<_>>>()
                .context("Read paged audit events")?
        } else {
            let mut statement = self
                .connection
                .prepare(
                    "SELECT sequence, id, timestamp, host_id, action, detail, outcome
                     FROM audit_events
                     ORDER BY sequence DESC
                     LIMIT ?1",
                )
                .context("Prepare first-page audit query")?;
            let rows = statement
                .query_map([query_limit], |row| {
                    Ok(AuditEventRecord {
                        sequence: row.get(0)?,
                        event: AuditEvent {
                            id: row.get(1)?,
                            timestamp: row.get(2)?,
                            host_id: row.get(3)?,
                            action: row.get(4)?,
                            detail: row.get(5)?,
                            outcome: row.get(6)?,
                        },
                    })
                })
                .context("Query first-page audit events")?;
            rows.collect::<rusqlite::Result<Vec<_>>>()
                .context("Read first-page audit events")?
        };

        let has_more = records.len() > limit;
        if has_more {
            records.truncate(limit);
        }
        let next_before_sequence = if has_more {
            records.last().map(|r| r.sequence)
        } else {
            None
        };
        Ok(AuditPage {
            items: records,
            total_count,
            next_before_sequence,
        })
    }

    pub fn audit_events(&self, limit: usize) -> Result<Vec<AuditEvent>> {
        // Insertion order is stable even for equal or out-of-order timestamps.
        let limit = i64::try_from(limit).unwrap_or(i64::MAX);
        let mut statement = self
            .connection
            .prepare(
                "SELECT id, timestamp, host_id, action, detail, outcome
                 FROM audit_events ORDER BY sequence DESC LIMIT ?1",
            )
            .context("Prepare audit query")?;
        let rows = statement
            .query_map([limit], |row| {
                Ok(AuditEvent {
                    id: row.get(0)?,
                    timestamp: row.get(1)?,
                    host_id: row.get(2)?,
                    action: row.get(3)?,
                    detail: row.get(4)?,
                    outcome: row.get(5)?,
                })
            })
            .context("Query audit events")?;
        rows.collect::<rusqlite::Result<Vec<_>>>()
            .context("Read audit events")
    }

    /// 使用 SQLite 原生 `VACUUM INTO` 导出一致的独立数据库快照（不覆盖已存在的目标文件）。
    pub fn backup_to(&self, dest_path: impl AsRef<Path>) -> Result<()> {
        let dest_path = dest_path.as_ref();
        ensure!(
            !dest_path.exists(),
            "Refusing to overwrite existing database at {}",
            dest_path.display()
        );
        if let Some(parent) = dest_path.parent()
            && !parent.as_os_str().is_empty()
        {
            std::fs::create_dir_all(parent)
                .with_context(|| format!("Create parent directory {}", parent.display()))?;
        }
        let dest_str = dest_path
            .to_str()
            .context("Destination database path must be valid UTF-8")?;
        self.connection
            .execute("VACUUM INTO ?1", params![dest_str])
            .with_context(|| format!("Backup workspace database to {}", dest_path.display()))?;
        Ok(())
    }
}

/// 对工作区数据执行确定性三方合并（`base`、`local`、`remote`）。
pub fn merge_workspace(
    base: &WorkspaceData,
    local: &WorkspaceData,
    remote: &WorkspaceData,
) -> Result<WorkspaceData> {
    let hosts = merge_records("host", &base.hosts, &local.hosts, &remote.hosts, |item| {
        &item.id
    })?;
    let snippets = merge_records(
        "snippet",
        &base.snippets,
        &local.snippets,
        &remote.snippets,
        |item| &item.id,
    )?;
    let keys = merge_records("key", &base.keys, &local.keys, &remote.keys, |item| {
        &item.id
    })?;
    let forwards = merge_records(
        "forward",
        &base.forwards,
        &local.forwards,
        &remote.forwards,
        |item| &item.id,
    )?;

    let host_protocols: HashMap<&str, HostProtocol> = hosts
        .iter()
        .map(|host| (host.id.as_str(), host.protocol))
        .collect();
    for forward in &forwards {
        match host_protocols.get(forward.host_id.as_str()) {
            None => bail!(
                "Merge conflict on forward '{}': references missing host '{}'",
                forward.name,
                forward.host_id
            ),
            Some(&protocol) if protocol != HostProtocol::Ssh => bail!(
                "Merge conflict on forward '{}': target host '{}' uses {} protocol (port forwarding requires SSH)",
                forward.name,
                forward.host_id,
                protocol.label()
            ),
            Some(_) => {}
        }
    }

    let groups = merge_groups(
        &base.groups,
        &local.groups,
        &remote.groups,
        &hosts,
        &snippets,
    );
    let preferences =
        merge_preferences(&base.preferences, &local.preferences, &remote.preferences)?;

    Ok(WorkspaceData {
        hosts,
        snippets,
        keys,
        forwards,
        groups,
        preferences,
    })
}

fn index_by_id<'a, T>(
    kind: &str,
    side: &str,
    items: &'a [T],
    id_of: &impl Fn(&T) -> &str,
) -> Result<HashMap<&'a str, &'a T>> {
    let mut map = HashMap::with_capacity(items.len());
    for item in items {
        let id = id_of(item);
        ensure!(
            map.insert(id, item).is_none(),
            "Duplicate {kind} ID '{id}' in {side} workspace"
        );
    }
    Ok(map)
}

fn merge_records<T: Clone + PartialEq>(
    kind: &str,
    base: &[T],
    local: &[T],
    remote: &[T],
    id_of: impl Fn(&T) -> &str,
) -> Result<Vec<T>> {
    let base_map = index_by_id(kind, "base", base, &id_of)?;
    let local_map = index_by_id(kind, "local", local, &id_of)?;
    let remote_map = index_by_id(kind, "remote", remote, &id_of)?;

    let mut merged = Vec::new();
    for item in remote {
        let id = id_of(item);
        match (base_map.get(id).copied(), local_map.get(id).copied()) {
            (None, None) => merged.push(item.clone()),
            (None, Some(local_item)) => {
                ensure!(
                    local_item == item,
                    "Merge conflict on {kind} '{id}': added differently in local and remote"
                );
                merged.push(item.clone());
            }
            (Some(base_item), None) => {
                ensure!(
                    item == base_item,
                    "Merge conflict on {kind} '{id}': modified remotely and deleted locally"
                );
            }
            (Some(base_item), Some(local_item)) => {
                if local_item == item || local_item == base_item {
                    merged.push(item.clone());
                } else if item == base_item {
                    merged.push(local_item.clone());
                } else {
                    bail!("Merge conflict on {kind} '{id}': modified in both local and remote");
                }
            }
        }
    }

    for item in local {
        let id = id_of(item);
        if remote_map.contains_key(id) {
            continue;
        }
        match base_map.get(id).copied() {
            None => merged.push(item.clone()),
            Some(base_item) => {
                ensure!(
                    item == base_item,
                    "Merge conflict on {kind} '{id}': modified locally and deleted remotely"
                );
            }
        }
    }

    Ok(merged)
}

fn merge_groups(
    base: &[String],
    local: &[String],
    remote: &[String],
    hosts: &[Host],
    snippets: &[Snippet],
) -> Vec<String> {
    let base_set: HashSet<&str> = base.iter().map(String::as_str).collect();
    let local_set: HashSet<&str> = local.iter().map(String::as_str).collect();
    let remote_set: HashSet<&str> = remote.iter().map(String::as_str).collect();

    let mut merged = Vec::new();
    let mut seen = HashSet::new();
    let mut push_unique = |group: &str| {
        if !group.is_empty() && seen.insert(group.to_owned()) {
            merged.push(group.to_owned());
        }
    };

    for group in remote {
        if !base_set.contains(group.as_str()) || local_set.contains(group.as_str()) {
            push_unique(group);
        }
    }
    for group in local {
        if !base_set.contains(group.as_str()) && !remote_set.contains(group.as_str()) {
            push_unique(group);
        }
    }
    // 保留合并后主机和命令片段仍引用的分组，避免一端删空分组时出现孤立引用。
    for group in hosts
        .iter()
        .map(|host| host.group.as_str())
        .chain(snippets.iter().map(|snippet| snippet.group.as_str()))
    {
        push_unique(group);
    }
    merged
}

fn merge_preferences(
    base: &Preferences,
    local: &Preferences,
    remote: &Preferences,
) -> Result<Preferences> {
    ensure!(
        base.terminal_font_size.is_finite()
            && local.terminal_font_size.is_finite()
            && remote.terminal_font_size.is_finite(),
        "Terminal font size must be finite"
    );
    ensure!(
        base.wallpaper.opacity.is_finite()
            && local.wallpaper.opacity.is_finite()
            && remote.wallpaper.opacity.is_finite(),
        "Wallpaper opacity must be finite"
    );
    Ok(Preferences {
        terminal_font_size: merge_preference(
            "terminal_font_size",
            &base.terminal_font_size,
            &local.terminal_font_size,
            &remote.terminal_font_size,
        )?,
        terminal_scrollback: merge_preference(
            "terminal_scrollback",
            &base.terminal_scrollback,
            &local.terminal_scrollback,
            &remote.terminal_scrollback,
        )?,
        qoder_executable: merge_preference(
            "qoder_executable",
            &base.qoder_executable,
            &local.qoder_executable,
            &remote.qoder_executable,
        )?,
        language: merge_preference(
            "language",
            &base.language,
            &local.language,
            &remote.language,
        )?,
        theme_mode: merge_preference(
            "theme_mode",
            &base.theme_mode,
            &local.theme_mode,
            &remote.theme_mode,
        )?,
        wallpaper: merge_preference(
            "wallpaper",
            &base.wallpaper,
            &local.wallpaper,
            &remote.wallpaper,
        )?,
        ai_cli_id: merge_preference(
            "ai_cli_id",
            &base.ai_cli_id,
            &local.ai_cli_id,
            &remote.ai_cli_id,
        )?,
        ai_cli_executable: merge_preference(
            "ai_cli_executable",
            &base.ai_cli_executable,
            &local.ai_cli_executable,
            &remote.ai_cli_executable,
        )?,
        allow_unisolated_ai_cli: merge_preference(
            "allow_unisolated_ai_cli",
            &base.allow_unisolated_ai_cli,
            &local.allow_unisolated_ai_cli,
            &remote.allow_unisolated_ai_cli,
        )?,
        tray_keep_alive: merge_preference(
            "tray_keep_alive",
            &base.tray_keep_alive,
            &local.tray_keep_alive,
            &remote.tray_keep_alive,
        )?,
        terminal_twemoji: merge_preference(
            "terminal_twemoji",
            &base.terminal_twemoji,
            &local.terminal_twemoji,
            &remote.terminal_twemoji,
        )?,
        terminal_syntax_highlight: merge_preference(
            "terminal_syntax_highlight",
            &base.terminal_syntax_highlight,
            &local.terminal_syntax_highlight,
            &remote.terminal_syntax_highlight,
        )?,
        auto_record_logs: merge_preference(
            "auto_record_logs",
            &base.auto_record_logs,
            &local.auto_record_logs,
            &remote.auto_record_logs,
        )?,
        session_log_dir: merge_preference(
            "session_log_dir",
            &base.session_log_dir,
            &local.session_log_dir,
            &remote.session_log_dir,
        )?,
        update_repo_url: merge_preference(
            "update_repo_url",
            &base.update_repo_url,
            &local.update_repo_url,
            &remote.update_repo_url,
        )?,
    })
}

fn merge_preference<T: Clone + PartialEq>(
    field: &str,
    base: &T,
    local: &T,
    remote: &T,
) -> Result<T> {
    if local == remote || local == base {
        Ok(remote.clone())
    } else if remote == base {
        Ok(local.clone())
    } else {
        bail!("Merge conflict on preference '{field}'")
    }
}

fn validate_audit_schema(connection: &Connection) -> Result<()> {
    connection
        .prepare(
            "SELECT sequence, id, timestamp, host_id, action, detail, outcome
             FROM audit_events LIMIT 0",
        )
        .context("Validate audit schema")?;
    Ok(())
}

fn validate_credentials_schema(connection: &Connection) -> Result<()> {
    connection
        .prepare("SELECT host_id, secret, updated_at FROM host_credentials LIMIT 0")
        .context("Validate host_credentials schema")?;
    Ok(())
}

fn migrate_legacy_update_repo_url(connection: &Connection) -> Result<()> {
    let (_, mut workspace) = read_workspace(connection)?;
    let url = workspace.preferences.update_repo_url.trim();
    if url.is_empty() || core_model::is_legacy_default_update_repo_url(url) {
        workspace.preferences.update_repo_url = core_model::DEFAULT_UPDATE_REPO_URL.to_owned();
        let data = serde_json::to_string(&workspace).context("Serialize migrated workspace")?;
        connection
            .execute("UPDATE workspace SET data = ?1 WHERE id = 1", [data])
            .context("Persist migrated update_repo_url")?;
    }
    Ok(())
}

fn migrate_legacy_default_cli_executable(connection: &Connection) -> Result<()> {
    let (_, mut workspace) = read_workspace(connection)?;
    let is_auto = workspace.preferences.ai_cli_id.trim().is_empty()
        || workspace.preferences.ai_cli_id.eq_ignore_ascii_case("auto");
    let is_custom = workspace
        .preferences
        .ai_cli_id
        .trim()
        .eq_ignore_ascii_case("custom");
    let is_legacy_or_empty =
        |path: &Path| path.as_os_str().is_empty() || path == Path::new("qodercli");

    let mut changed = false;
    if is_auto
        && is_legacy_or_empty(&workspace.preferences.ai_cli_executable)
        && is_legacy_or_empty(&workspace.preferences.qoder_executable)
        && (!workspace
            .preferences
            .ai_cli_executable
            .as_os_str()
            .is_empty()
            || !workspace
                .preferences
                .qoder_executable
                .as_os_str()
                .is_empty())
    {
        workspace.preferences.ai_cli_executable = std::path::PathBuf::new();
        workspace.preferences.qoder_executable = std::path::PathBuf::new();
        changed = true;
    } else if is_custom
        && is_legacy_or_empty(&workspace.preferences.ai_cli_executable)
        && !is_legacy_or_empty(&workspace.preferences.qoder_executable)
    {
        // custom 模式下新字段留有旧默认值 `"qodercli"` 或为空、而旧字段保存了用户自定义路径：回填自定义路径并清空旧字段。
        workspace.preferences.ai_cli_executable =
            std::mem::take(&mut workspace.preferences.qoder_executable);
        changed = true;
    }

    if changed {
        let data = serde_json::to_string(&workspace).context("Serialize migrated workspace")?;
        connection
            .execute("UPDATE workspace SET data = ?1 WHERE id = 1", [data])
            .context("Persist migrated ai_cli_executable")?;
    }
    Ok(())
}

fn read_workspace_v1(connection: &Connection) -> Result<WorkspaceData> {
    let data: String = connection
        .query_row("SELECT data FROM workspace WHERE id = 1", [], |row| {
            row.get(0)
        })
        .context("Read workspace row")?;
    serde_json::from_str(&data).context("Corrupt workspace JSON")
}

fn read_workspace(connection: &Connection) -> Result<(i64, WorkspaceData)> {
    let (revision, data): (i64, String) = connection
        .query_row(
            "SELECT revision, data FROM workspace WHERE id = 1",
            [],
            |row| Ok((row.get(0)?, row.get(1)?)),
        )
        .context("Read workspace row")?;
    let workspace = serde_json::from_str(&data).context("Corrupt workspace JSON")?;
    Ok((revision, workspace))
}

#[cfg(test)]
mod tests;
