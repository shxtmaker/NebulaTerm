use anyhow::{Context, Result, bail, ensure};
use core_model::{AuditEvent, WorkspaceData};
use rusqlite::{Connection, TransactionBehavior, params};
use std::{path::Path, time::Duration};

mod import;
mod ssh_config;

pub use import::{ImportCounts, WorkspaceImport};
pub use ssh_config::import_ssh_config;

const SCHEMA_VERSION: i64 = 1;

pub struct Store {
    connection: Connection,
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
                    )
                    .context("Create workspace schema")?;
                transaction.execute(
                    "INSERT INTO workspace (id, data) VALUES (1, ?1)",
                    [serde_json::to_string(&WorkspaceData::default())?],
                )?;
                transaction
                    .pragma_update(None, "user_version", SCHEMA_VERSION)
                    .context("Set database schema version")?;
            }
            SCHEMA_VERSION => {}
            _ => bail!("Unsupported database schema version {version}; expected {SCHEMA_VERSION}"),
        }

        // Never recreate missing tables or replace malformed workspace JSON with defaults.
        read_workspace(&transaction)?;
        transaction
            .prepare(
                "SELECT sequence, id, timestamp, host_id, action, detail, outcome
                 FROM audit_events LIMIT 0",
            )
            .context("Validate audit schema")?;
        transaction.commit().context("Commit schema transaction")?;
        Ok(Self { connection })
    }

    pub fn load(&self) -> Result<WorkspaceData> {
        read_workspace(&self.connection)
    }

    pub fn save(&mut self, workspace: &WorkspaceData) -> Result<()> {
        // serde_json writes non-finite floats as null, which cannot round-trip as f32.
        ensure!(
            workspace.preferences.terminal_font_size.is_finite(),
            "Terminal font size must be finite"
        );
        // The core workspace contains key paths, not passwords or private key contents.
        let data = serde_json::to_string(workspace).context("Serialize workspace")?;
        let transaction = self
            .connection
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .context("Begin workspace transaction")?;
        read_workspace(&transaction).context("Check existing workspace before saving")?;
        let changed = transaction
            .execute("UPDATE workspace SET data = ?1 WHERE id = 1", [data])
            .context("Save workspace")?;
        ensure!(
            changed == 1,
            "Workspace row is missing; refusing to reset it"
        );
        transaction.commit().context("Commit workspace transaction")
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
}

fn read_workspace(connection: &Connection) -> Result<WorkspaceData> {
    let data: String = connection
        .query_row("SELECT data FROM workspace WHERE id = 1", [], |row| {
            row.get(0)
        })
        .context("Read workspace row")?;
    serde_json::from_str(&data).context("Corrupt workspace JSON")
}

#[cfg(test)]
mod tests;
