use anyhow::{Context, Result, bail, ensure};
use core_model::{
    AuditEvent, CredentialEndpointScope, Host, HostProtocol, McpClientServerConfig,
    McpClientTransport, Preferences, Snippet, WorkspaceData,
};
use nebulaterm_ai::mcp::protocol::{
    VAULT_SECRET_PLACEHOLDER, collect_mcp_client_secret_keys, is_sensitive_header_entry,
    mcp_arg_secret_key, mcp_auth_token_secret_key, mcp_client_secret_key_prefix,
    mcp_env_secret_key, mcp_header_secret_key, mcp_url_secret_key,
    url_has_plaintext_sensitive_material,
};
use rusqlite::{Connection, TransactionBehavior, params};
use std::{
    cell::Cell,
    collections::{BTreeMap, HashMap, HashSet},
    fmt,
    path::{Path, PathBuf},
    sync::Arc,
    time::{Duration, SystemTime, UNIX_EPOCH},
};
use zeroize::Zeroizing;

mod import;
mod ssh_config;
mod vault;

pub use import::{ImportCounts, WorkspaceImport};
pub use ssh_config::{import_ssh_config, try_import_ssh_config};
pub use vault::{
    CredentialAction, KeyLookup, MASTER_KEY_LEN, MasterKey, MasterKeyProvider,
    OwnedCredentialAction, VaultError, is_keyring_unavailable_error, is_legacy_credential_error,
    is_master_key_missing_error, is_scope_mismatch_error,
};

const SCHEMA_VERSION: i64 = 6;

const HOST_CREDENTIALS_TABLE_SQL: &str = "
CREATE TABLE host_credentials (
    host_id TEXT PRIMARY KEY,
    secret BLOB NOT NULL,
    updated_at TEXT NOT NULL DEFAULT (datetime('now'))
);";

const V6_NEW_TABLES_SQL: &str = "
CREATE TABLE secret_entries (
    secret_key TEXT PRIMARY KEY,
    bound_scope TEXT,
    secret BLOB NOT NULL,
    updated_at TEXT NOT NULL DEFAULT (datetime('now'))
);
CREATE TABLE command_history (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    scope_key TEXT NOT NULL,
    host_id TEXT,
    command TEXT NOT NULL,
    use_count INTEGER NOT NULL DEFAULT 1,
    last_used_at INTEGER NOT NULL,
    UNIQUE(scope_key, command)
);
CREATE INDEX idx_command_history_scope_recent
    ON command_history (scope_key, last_used_at DESC, use_count DESC, id DESC);";

const SCHEMA_V6_ALL_TABLES_SQL: &str = "
CREATE TABLE workspace (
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
CREATE TABLE secret_entries (
    secret_key TEXT PRIMARY KEY,
    bound_scope TEXT,
    secret BLOB NOT NULL,
    updated_at TEXT NOT NULL DEFAULT (datetime('now'))
);
CREATE TABLE command_history (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    scope_key TEXT NOT NULL,
    host_id TEXT,
    command TEXT NOT NULL,
    use_count INTEGER NOT NULL DEFAULT 1,
    last_used_at INTEGER NOT NULL,
    UNIQUE(scope_key, command)
);
CREATE INDEX idx_command_history_scope_recent
    ON command_history (scope_key, last_used_at DESC, use_count DESC, id DESC);";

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

/// 单条命令历史记录（按非空 `scope_key` 隔离本地与各远程主机历史）。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CommandHistoryEntry {
    pub id: i64,
    pub scope_key: String,
    pub host_id: Option<String>,
    pub command: String,
    pub use_count: i64,
    pub last_used_at: i64,
}

/// 从加密凭据库按目标绑定范围统一加载的外部 MCP Server 全部密文凭据（Drop 自动清零）。
#[derive(Debug, Default)]
pub struct LoadedMcpClientSecrets {
    pub secret_env: BTreeMap<String, Zeroizing<String>>,
    pub secret_args: BTreeMap<usize, Zeroizing<String>>,
    pub auth_token: Option<Zeroizing<String>>,
    pub secret_headers: BTreeMap<String, Zeroizing<String>>,
    pub secret_url_params: BTreeMap<String, Zeroizing<String>>,
}

/// 将可选主机 ID 规范化为非空 `command_history.scope_key`（`local` 或 `host:<id>`）。
pub fn command_history_scope_key(host_id: Option<&str>) -> String {
    match host_id.map(str::trim).filter(|id| !id.is_empty()) {
        Some(id) => format!("host:{id}"),
        None => "local".to_owned(),
    }
}

fn normalize_history_scope(host_id: Option<&str>) -> (String, Option<String>) {
    match host_id.map(str::trim).filter(|id| !id.is_empty()) {
        Some(id) => (format!("host:{id}"), Some(id.to_owned())),
        None => ("local".to_owned(), None),
    }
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
        Self::initialize(connection, Some(path))
            .with_context(|| format!("Initialize workspace database {}", path.display()))
    }

    pub fn memory() -> Result<Self> {
        Self::initialize(
            Connection::open_in_memory().context("Open in-memory database")?,
            None,
        )
    }

    /// 绑定自定义主密钥提供方（供跨平台单测注入模拟密钥环，默认 `None` 走系统原生安全实现）。
    pub fn with_key_provider(mut self, provider: Arc<dyn MasterKeyProvider>) -> Self {
        self.key_provider = Some(provider);
        self
    }

    fn initialize(connection: Connection, db_path: Option<&Path>) -> Result<Self> {
        Self::initialize_with_backup(connection, db_path, create_pre_upgrade_backup)
    }

    fn initialize_with_backup<F>(
        mut connection: Connection,
        db_path: Option<&Path>,
        backup_fn: F,
    ) -> Result<Self>
    where
        F: FnOnce(&Connection, &Path, i64) -> Result<PathBuf>,
    {
        connection
            .busy_timeout(Duration::from_secs(5))
            .context("Configure database busy timeout")?;
        let integrity: String = connection
            .query_row("PRAGMA quick_check", [], |row| row.get(0))
            .context("Check database integrity")?;
        ensure!(integrity == "ok", "Corrupt workspace database: {integrity}");

        let pre_tx_version: i64 = connection
            .query_row("PRAGMA user_version", [], |row| row.get(0))
            .context("Read database schema version")?;
        if let Some(path) = db_path
            && pre_tx_version > 0
            && pre_tx_version < SCHEMA_VERSION
        {
            backup_fn(&connection, path, pre_tx_version).with_context(|| {
                format!(
                    "Create pre-v{SCHEMA_VERSION} backup before upgrading v{pre_tx_version} database {}",
                    path.display()
                )
            })?;
        }

        let transaction = connection
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .context("Begin schema transaction")?;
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
                    .execute_batch(SCHEMA_V6_ALL_TABLES_SQL)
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
                        "ALTER TABLE workspace ADD COLUMN revision INTEGER NOT NULL DEFAULT 1;",
                    )
                    .context("Add revision column during v1 migration")?;
                transaction
                    .execute_batch(HOST_CREDENTIALS_TABLE_SQL)
                    .context("Create host_credentials table during v1 migration")?;
                transaction
                    .execute_batch(V6_NEW_TABLES_SQL)
                    .context("Migrate workspace schema from version 1 to version 6")?;
                migrate_legacy_update_repo_url(&transaction)?;
                transaction
                    .pragma_update(None, "user_version", SCHEMA_VERSION)
                    .context("Set database schema version")?;
            }
            2 => {
                // 先校验 v2 的 workspace 与 audit_events 表结构，再新增凭据表与 v6 新表。
                read_workspace(&transaction)?;
                validate_audit_schema(&transaction)?;
                transaction
                    .execute_batch(HOST_CREDENTIALS_TABLE_SQL)
                    .context("Create host_credentials table during v2 migration")?;
                transaction
                    .execute_batch(V6_NEW_TABLES_SQL)
                    .context("Migrate workspace schema from version 2 to version 6")?;
                migrate_legacy_update_repo_url(&transaction)?;
                transaction
                    .pragma_update(None, "user_version", SCHEMA_VERSION)
                    .context("Set database schema version")?;
            }
            3 => {
                // v3 -> v6：校验已有表结构、新建 v6 表并迁移旧版内网默认更新地址。
                read_workspace(&transaction)?;
                validate_audit_schema(&transaction)?;
                validate_credentials_schema(&transaction)?;
                transaction
                    .execute_batch(V6_NEW_TABLES_SQL)
                    .context("Migrate workspace schema from version 3 to version 6")?;
                migrate_legacy_update_repo_url(&transaction)?;
                transaction
                    .pragma_update(None, "user_version", SCHEMA_VERSION)
                    .context("Set database schema version")?;
            }
            4 | 5 => {
                // v4/v5 -> v6：校验已有表结构并新建 secret_entries 与 command_history 表（旧 CLI 字段由 serde 静默忽略）。
                read_workspace(&transaction)?;
                validate_audit_schema(&transaction)?;
                validate_credentials_schema(&transaction)?;
                transaction
                    .execute_batch(V6_NEW_TABLES_SQL)
                    .with_context(|| {
                        format!(
                            "Migrate workspace schema from version {version} to version {SCHEMA_VERSION}"
                        )
                    })?;
                transaction
                    .pragma_update(None, "user_version", SCHEMA_VERSION)
                    .context("Set database schema version")?;
            }
            SCHEMA_VERSION => {
                read_workspace(&transaction)?;
                validate_audit_schema(&transaction)?;
                validate_credentials_schema(&transaction)?;
                validate_secret_entries_schema(&transaction)?;
                validate_command_history_schema(&transaction)?;
            }
            _ => bail!("Unsupported database schema version {version}; expected {SCHEMA_VERSION}"),
        }

        // Never recreate missing tables or replace malformed workspace JSON with defaults.
        let (revision, _) = read_workspace(&transaction)?;
        validate_audit_schema(&transaction)?;
        validate_credentials_schema(&transaction)?;
        validate_secret_entries_schema(&transaction)?;
        validate_command_history_schema(&transaction)?;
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
        validate_workspace_no_plaintext_mcp_secrets(workspace)?;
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

    /// 将可选主机 ID 规范化为非空 `command_history.scope_key`（`local` 或 `host:<id>`）。
    pub fn command_history_scope_key(host_id: Option<&str>) -> String {
        crate::command_history_scope_key(host_id)
    }

    /// 记录单行非敏感命令至 `command_history`（按 `scope_key` UPSERT 去重，并按 `max_entries` 淘汰最旧低频记录）。
    ///
    /// 若命令为空白、包含换行/`\0`/控制字符、或命中敏感凭据过滤，直接返回 `Ok(false)` 拒绝入库。
    pub fn record_command_history(
        &self,
        host_id: Option<&str>,
        command: &str,
        last_used_at: i64,
        max_entries: usize,
    ) -> Result<bool> {
        if command.trim().is_empty()
            || command
                .chars()
                .any(|ch| ch == '\n' || ch == '\r' || ch == '\0' || ch.is_control())
        {
            return Ok(false);
        }
        let cmd = command.trim();
        if nebulaterm_ai::contains_sensitive_cli_input(cmd) {
            return Ok(false);
        }
        if max_entries == 0 {
            return Ok(false);
        }

        ensure!(
            host_id.is_none_or(|id| !id.chars().any(char::is_control)),
            "Host ID cannot contain control characters"
        );
        let (scope_key, normalized_host_id) = normalize_history_scope(host_id);
        let keep_limit = i64::try_from(max_entries).unwrap_or(i64::MAX);
        let transaction = self
            .connection
            .unchecked_transaction()
            .context("Begin command history transaction")?;
        transaction
            .execute(
                "INSERT INTO command_history (scope_key, host_id, command, use_count, last_used_at)
                 VALUES (?1, ?2, ?3, 1, ?4)
                 ON CONFLICT(scope_key, command) DO UPDATE SET
                    use_count = command_history.use_count + 1,
                    last_used_at = excluded.last_used_at",
                params![scope_key, normalized_host_id, cmd, last_used_at],
            )
            .context("Upsert command history")?;
        transaction
            .execute(
                "DELETE FROM command_history
                 WHERE id NOT IN (
                     SELECT id FROM command_history
                     ORDER BY last_used_at DESC, use_count DESC, id DESC
                     LIMIT ?1
                 )",
                [keep_limit],
            )
            .context("Evict excess command history")?;
        transaction
            .commit()
            .context("Commit command history transaction")?;
        Ok(true)
    }

    /// 按最近使用时间与频次降序查询命令历史（`scope_key` 为 `Some` 时仅查询指定作用域，`None` 时查询全部作用域）。
    pub fn query_command_history(
        &self,
        scope_key: Option<&str>,
        limit: usize,
    ) -> Result<Vec<CommandHistoryEntry>> {
        if limit == 0 {
            return Ok(Vec::new());
        }
        let limit = i64::try_from(limit).unwrap_or(i64::MAX);
        let map_row = |row: &rusqlite::Row<'_>| {
            Ok(CommandHistoryEntry {
                id: row.get(0)?,
                scope_key: row.get(1)?,
                host_id: row.get(2)?,
                command: row.get(3)?,
                use_count: row.get(4)?,
                last_used_at: row.get(5)?,
            })
        };
        if let Some(scope_key) = scope_key {
            let mut statement = self
                .connection
                .prepare(
                    "SELECT id, scope_key, host_id, command, use_count, last_used_at
                     FROM command_history
                     WHERE scope_key = ?1
                     ORDER BY last_used_at DESC, use_count DESC, id DESC
                     LIMIT ?2",
                )
                .context("Prepare scoped command history query")?;
            let rows = statement
                .query_map(params![scope_key, limit], map_row)
                .context("Query scoped command history")?;
            rows.collect::<rusqlite::Result<Vec<_>>>()
                .context("Read scoped command history")
        } else {
            let mut statement = self
                .connection
                .prepare(
                    "SELECT id, scope_key, host_id, command, use_count, last_used_at
                     FROM command_history
                     ORDER BY last_used_at DESC, use_count DESC, id DESC
                     LIMIT ?1",
                )
                .context("Prepare global command history query")?;
            let rows = statement
                .query_map([limit], map_row)
                .context("Query global command history")?;
            rows.collect::<rusqlite::Result<Vec<_>>>()
                .context("Read global command history")
        }
    }

    /// 删除指定主机对应的全部命令历史记录（删除主机时同步清理）。
    pub fn delete_command_history_for_host(&self, host_id: &str) -> Result<usize> {
        let trimmed = host_id.trim();
        if trimmed.is_empty() {
            return Ok(0);
        }
        ensure!(
            !trimmed.chars().any(char::is_control),
            "Host ID cannot contain control characters"
        );
        let scope_key = command_history_scope_key(Some(trimmed));
        self.connection
            .execute(
                "DELETE FROM command_history WHERE scope_key = ?1 OR host_id = ?2",
                params![scope_key, trimmed],
            )
            .context("Delete command history for host")
    }

    /// 清空命令历史记录（`scope_key` 为 `Some` 时仅清空指定作用域，`None` 时清空全部作用域）。
    pub fn clear_command_history(&self, scope_key: Option<&str>) -> Result<usize> {
        match scope_key {
            Some(scope_key) => self
                .connection
                .execute(
                    "DELETE FROM command_history WHERE scope_key = ?1",
                    [scope_key],
                )
                .context("Clear scoped command history"),
            None => self
                .connection
                .execute("DELETE FROM command_history", [])
                .context("Clear all command history"),
        }
    }

    /// 按统一目标绑定规则从凭据库加载外部 MCP Server 的全部关联密文（含 `env`、`auth_token`、`header`、`:arg:` 与 `:url:`）。
    pub fn load_mcp_client_secrets(
        &self,
        config: &McpClientServerConfig,
    ) -> Result<LoadedMcpClientSecrets> {
        let mut loaded = LoadedMcpClientSecrets::default();
        match config.transport {
            McpClientTransport::Stdio => {
                for env_key in &config.env_secret_keys {
                    let key = mcp_env_secret_key(&config.id, env_key);
                    let Some(val) = self.load_scoped_secret(&key, None)? else {
                        bail!(
                            "Missing vault secret env '{env_key}' for external MCP server '{}'",
                            config.name
                        );
                    };
                    loaded.secret_env.insert(env_key.clone(), val);
                }
                for arg_ref in &config.arg_secret_refs {
                    let key = mcp_arg_secret_key(&config.id, arg_ref.index);
                    let Some(val) = self.load_scoped_secret(&key, None)? else {
                        bail!(
                            "Missing vault secret arg[{}] for external MCP server '{}'",
                            arg_ref.index,
                            config.name
                        );
                    };
                    loaded.secret_args.insert(arg_ref.index, val);
                }
            }
            McpClientTransport::StreamableHttp => {
                let scope = CredentialEndpointScope::from_url(&config.url)
                    .map_err(|err| anyhow::anyhow!("Invalid HTTP MCP endpoint URL: {err}"))?;
                let has_plain_sensitive_header = config
                    .headers
                    .iter()
                    .any(|(k, v)| is_sensitive_header_entry(k, v));
                let has_creds = config.has_saved_auth_token
                    || !config.header_secret_keys.is_empty()
                    || !config.url_secret_params.is_empty()
                    || has_plain_sensitive_header
                    || url_has_plaintext_sensitive_material(&config.url);
                if has_creds
                    && config
                        .auth_bound_scope
                        .as_ref()
                        .is_none_or(|bound| !bound.matches(&scope))
                {
                    return Err(VaultError::ScopeMismatch {
                        secret_key: mcp_client_secret_key_prefix(&config.id),
                        expected: format!(
                            "{}://{}:{}{}",
                            scope.scheme, scope.host, scope.port, scope.path_prefix
                        ),
                        actual: config.auth_bound_scope.as_ref().map(|b| {
                            format!("{}://{}:{}{}", b.scheme, b.host, b.port, b.path_prefix)
                        }),
                    }
                    .into());
                }

                if config.has_saved_auth_token {
                    let key = mcp_auth_token_secret_key(&config.id);
                    let Some(tok) = self.load_scoped_secret(&key, Some(&scope))? else {
                        bail!(
                            "Saved HTTP auth token missing for external MCP server '{}'",
                            config.name
                        );
                    };
                    loaded.auth_token = Some(tok);
                }
                for hdr in &config.header_secret_keys {
                    let key = mcp_header_secret_key(&config.id, hdr);
                    let Some(val) = self.load_scoped_secret(&key, Some(&scope))? else {
                        bail!(
                            "Missing vault HTTP header '{hdr}' for external MCP server '{}'",
                            config.name
                        );
                    };
                    loaded.secret_headers.insert(hdr.clone(), val);
                }
                for param in &config.url_secret_params {
                    let key = mcp_url_secret_key(&config.id, param);
                    let Some(val) = self.load_scoped_secret(&key, Some(&scope))? else {
                        bail!(
                            "Missing vault URL secret '{param}' for external MCP server '{}'",
                            config.name
                        );
                    };
                    loaded.secret_url_params.insert(param.clone(), val);
                }
            }
        }
        Ok(loaded)
    }

    /// 按前缀批量删除 `secret_entries` 中的通用凭据（严格转义 SQLite `LIKE` 通配符）。
    pub fn delete_scoped_secrets_by_prefix(&self, prefix: &str) -> Result<usize> {
        ensure!(
            !prefix.trim().is_empty() && !prefix.chars().any(char::is_control),
            "Secret key prefix is required and cannot contain control characters"
        );
        let mut escaped = String::with_capacity(prefix.len() + 4);
        for ch in prefix.chars() {
            match ch {
                '\\' | '%' | '_' => {
                    escaped.push('\\');
                    escaped.push(ch);
                }
                _ => escaped.push(ch),
            }
        }
        escaped.push('%');
        self.connection
            .execute(
                "DELETE FROM secret_entries WHERE secret_key LIKE ?1 ESCAPE '\\'",
                [escaped],
            )
            .context("Delete scoped secrets by prefix")
    }

    /// 清理单个外部 MCP Server 关联的全部凭据（覆盖 `auth_token`、`env`、`header`、`:arg:`、`:url:` 及历史残留键）。
    pub fn delete_mcp_client_secrets(&self, config: &McpClientServerConfig) -> Result<usize> {
        let mut deleted = 0usize;
        for key in collect_mcp_client_secret_keys(config) {
            deleted += self
                .connection
                .execute("DELETE FROM secret_entries WHERE secret_key = ?1", [key])
                .context("Delete MCP client secret entry")?;
        }
        if !config.id.trim().is_empty() {
            deleted +=
                self.delete_scoped_secrets_by_prefix(&mcp_client_secret_key_prefix(&config.id))?;
        }
        Ok(deleted)
    }

    /// 按外部 MCP Server ID 一次性清理 `mcp_client:{server_id}:` 前缀下的全部密文凭据。
    pub fn delete_mcp_client_secrets_by_id(&self, server_id: &str) -> Result<usize> {
        let trimmed = server_id.trim();
        ensure!(
            !trimmed.is_empty() && !trimmed.chars().any(char::is_control),
            "MCP server ID is required and cannot contain control characters"
        );
        self.delete_scoped_secrets_by_prefix(&mcp_client_secret_key_prefix(trimmed))
    }

    /// 将旧版工作区中残留在 `mcp_clients[*].headers` 里的明文敏感头迁移至加密凭据库并从明文配置剥离。
    ///
    /// 安全语义：若旧配置原本未绑定端点范围（`auth_bound_scope == None`），迁移入库时保持 `bound_scope = None`，
    /// 确保旧版未绑定 Cookie 在更换 URL 后仍无法跳过绑定校验发送，必须由用户重新确认绑定。
    pub fn migrate_legacy_plaintext_mcp_headers(
        &mut self,
        workspace: &mut WorkspaceData,
    ) -> Result<usize> {
        let mut migrated = 0usize;
        for client in &mut workspace.preferences.mcp_clients {
            if client.transport != McpClientTransport::StreamableHttp || client.headers.is_empty() {
                continue;
            }
            let sensitive_keys: Vec<String> = client
                .headers
                .iter()
                .filter(|(k, v)| is_sensitive_header_entry(k, v))
                .map(|(k, _)| k.clone())
                .collect();
            for key_name in sensitive_keys {
                let Some(raw_val) = client.headers.remove(&key_name) else {
                    continue;
                };
                if raw_val.trim() == VAULT_SECRET_PLACEHOLDER {
                    if key_name.eq_ignore_ascii_case("authorization") {
                        client.has_saved_auth_token = true;
                    } else if !client
                        .header_secret_keys
                        .iter()
                        .any(|h| h.eq_ignore_ascii_case(&key_name))
                    {
                        client.header_secret_keys.push(key_name);
                    }
                    migrated += 1;
                    continue;
                }
                let bound = client.auth_bound_scope.as_ref();
                let trimmed_val = raw_val.trim();
                let is_bearer_auth = key_name.eq_ignore_ascii_case("authorization")
                    && (trimmed_val
                        .get(..7)
                        .is_some_and(|p| p.eq_ignore_ascii_case("bearer "))
                        || !trimmed_val.chars().any(char::is_whitespace));
                if is_bearer_auth {
                    let token = if trimmed_val
                        .get(..7)
                        .is_some_and(|p| p.eq_ignore_ascii_case("bearer "))
                    {
                        trimmed_val[7..].trim()
                    } else {
                        trimmed_val
                    };
                    self.save_scoped_secret(&mcp_auth_token_secret_key(&client.id), bound, token)?;
                    client.has_saved_auth_token = true;
                } else {
                    self.save_scoped_secret(
                        &mcp_header_secret_key(&client.id, &key_name),
                        bound,
                        trimmed_val,
                    )?;
                    if !client
                        .header_secret_keys
                        .iter()
                        .any(|h| h.eq_ignore_ascii_case(&key_name))
                    {
                        client.header_secret_keys.push(key_name);
                    }
                }
                migrated += 1;
            }
        }
        Ok(migrated)
    }

    /// 使用 SQLite 原生 `VACUUM INTO` 导出一致的独立数据库快照（不覆盖已存在的目标文件）。
    pub fn backup_to(&self, dest_path: impl AsRef<Path>) -> Result<()> {
        vacuum_into_snapshot(&self.connection, dest_path.as_ref())
    }
}

fn validate_workspace_no_plaintext_mcp_secrets(workspace: &WorkspaceData) -> Result<()> {
    for client in &workspace.preferences.mcp_clients {
        for (header_name, header_val) in &client.headers {
            if is_sensitive_header_entry(header_name, header_val) {
                bail!(
                    "Refusing to persist plaintext sensitive HTTP header '{header_name}' in MCP client '{}'; store it in the encrypted vault instead",
                    client.name
                );
            }
        }
        if client.transport == McpClientTransport::StreamableHttp
            && url_has_plaintext_sensitive_material(&client.url)
        {
            bail!(
                "Refusing to persist plaintext sensitive URL credentials in MCP client '{}'; store them in the encrypted vault instead",
                client.name
            );
        }
    }
    Ok(())
}

fn path_exists(path: &Path) -> bool {
    path.exists() || std::fs::symlink_metadata(path).is_ok()
}

fn next_pre_upgrade_backup_path(db_path: &Path, version: i64) -> Result<PathBuf> {
    let file_name = db_path
        .file_name()
        .and_then(|name| name.to_str())
        .context("Workspace database path must have a valid UTF-8 file name")?;
    let base_name = format!("{file_name}.v{version}.pre-v6.bak");
    let primary = db_path.with_file_name(&base_name);
    if !path_exists(&primary) {
        return Ok(primary);
    }
    let unix_secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    for counter in 1u64..=10_000 {
        let candidate = db_path.with_file_name(format!("{base_name}-{unix_secs}-{counter}"));
        if !path_exists(&candidate) {
            return Ok(candidate);
        }
    }
    bail!(
        "Unable to allocate unique pre-upgrade backup path for {}",
        db_path.display()
    );
}

fn vacuum_into_snapshot(connection: &Connection, dest_path: &Path) -> Result<()> {
    ensure!(
        !path_exists(dest_path),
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
    connection
        .execute("VACUUM INTO ?1", params![dest_str])
        .with_context(|| format!("Backup workspace database to {}", dest_path.display()))?;
    Ok(())
}

fn verify_pre_upgrade_backup(backup_path: &Path, expected_version: i64) -> Result<()> {
    let meta = std::fs::metadata(backup_path).with_context(|| {
        format!(
            "Verify pre-upgrade backup exists at {}",
            backup_path.display()
        )
    })?;
    ensure!(
        meta.is_file() && meta.len() > 0,
        "Pre-upgrade backup at {} is missing or empty",
        backup_path.display()
    );
    let conn = Connection::open_with_flags(backup_path, rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY)
        .with_context(|| {
            format!(
                "Open pre-upgrade backup for verification at {}",
                backup_path.display()
            )
        })?;
    let integrity: String = conn
        .query_row("PRAGMA quick_check", [], |row| row.get(0))
        .context("Check pre-upgrade backup integrity")?;
    ensure!(
        integrity == "ok",
        "Corrupt pre-upgrade backup at {}: {integrity}",
        backup_path.display()
    );
    let backup_version: i64 = conn
        .query_row("PRAGMA user_version", [], |row| row.get(0))
        .context("Read pre-upgrade backup schema version")?;
    ensure!(
        backup_version == expected_version,
        "Pre-upgrade backup version mismatch at {}: expected {expected_version}, got {backup_version}",
        backup_path.display()
    );
    Ok(())
}

fn create_pre_upgrade_backup(
    connection: &Connection,
    db_path: &Path,
    expected_version: i64,
) -> Result<PathBuf> {
    let backup_path = next_pre_upgrade_backup_path(db_path, expected_version)?;
    vacuum_into_snapshot(connection, &backup_path)?;
    if let Err(err) = verify_pre_upgrade_backup(&backup_path, expected_version) {
        let _ = std::fs::remove_file(&backup_path);
        return Err(err);
    }
    Ok(backup_path)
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
        llm: merge_preference("llm", &base.llm, &local.llm, &remote.llm)?,
        builtin_assistant_policy: merge_preference(
            "builtin_assistant_policy",
            &base.builtin_assistant_policy,
            &local.builtin_assistant_policy,
            &remote.builtin_assistant_policy,
        )?,
        mcp_server: merge_preference(
            "mcp_server",
            &base.mcp_server,
            &local.mcp_server,
            &remote.mcp_server,
        )?,
        mcp_clients: merge_records(
            "mcp_client",
            &base.mcp_clients,
            &local.mcp_clients,
            &remote.mcp_clients,
            |client| &client.id,
        )?,
        command_assist: merge_preference(
            "command_assist",
            &base.command_assist,
            &local.command_assist,
            &remote.command_assist,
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

fn validate_secret_entries_schema(connection: &Connection) -> Result<()> {
    connection
        .prepare("SELECT secret_key, bound_scope, secret, updated_at FROM secret_entries LIMIT 0")
        .context("Validate secret_entries schema")?;
    Ok(())
}

fn validate_command_history_schema(connection: &Connection) -> Result<()> {
    connection
        .prepare(
            "SELECT id, scope_key, host_id, command, use_count, last_used_at
             FROM command_history LIMIT 0",
        )
        .context("Validate command_history schema")?;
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
