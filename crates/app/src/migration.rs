use anyhow::{Context, Result, bail, ensure};
use core_model::i18n::Lang;
use std::fs;
use std::path::Path;
use std::sync::{
    Arc,
    atomic::{AtomicBool, Ordering},
};
use std::time::{SystemTime, UNIX_EPOCH};
use workspace_store::Store;

pub const STAGING_DIR_NAME: &str = ".nebulaterm-migration-staging";
pub const STAGING_STATE_FILE: &str = "state.json";
pub const INCOMPLETE_MARKER_NAME: &str = ".nebulaterm-migration-in-progress.json";
pub const COMPLETE_MARKER_NAME: &str = ".nebulaterm-migration-complete.json";
pub const WORKSPACE_DB_NAME: &str = "workspace.db";
pub const KNOWN_HOSTS_NAME: &str = "known_hosts";
pub const MIGRATED_SUBDIRS: [&str; 6] = ["ai", "logs", "tools", "twemoji", "wallpapers", "updates"];

/// 单个窗口当前的活跃状态快照，用于判断数据目录是否处于空闲可迁移状态。
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct WindowActivitySnapshot {
    pub active_recordings: usize,
    pub active_sftp_transfers: usize,
    pub active_ai_tasks: usize,
    pub dirty_remote_editors: usize,
}

/// 跨全部受管窗口聚合后的活跃任务报告。
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct MigrationActivityReport {
    pub total_recordings: usize,
    pub total_sftp_transfers: usize,
    pub total_ai_tasks: usize,
    pub total_dirty_editors: usize,
}

impl MigrationActivityReport {
    pub fn record_window(&mut self, snapshot: WindowActivitySnapshot) {
        self.total_recordings = self
            .total_recordings
            .saturating_add(snapshot.active_recordings);
        self.total_sftp_transfers = self
            .total_sftp_transfers
            .saturating_add(snapshot.active_sftp_transfers);
        self.total_ai_tasks = self.total_ai_tasks.saturating_add(snapshot.active_ai_tasks);
        self.total_dirty_editors = self
            .total_dirty_editors
            .saturating_add(snapshot.dirty_remote_editors);
    }

    pub fn has_blockers(&self) -> bool {
        self.total_recordings > 0
            || self.total_sftp_transfers > 0
            || self.total_ai_tasks > 0
            || self.total_dirty_editors > 0
    }

    pub fn format_blocker_message(&self, lang: Lang) -> String {
        let mut items = Vec::new();
        if self.total_recordings > 0 {
            items.push(match lang {
                Lang::Zh => format!("终端日志录制（{}）", self.total_recordings),
                Lang::En => format!("terminal log recording ({})", self.total_recordings),
            });
        }
        if self.total_sftp_transfers > 0 {
            items.push(match lang {
                Lang::Zh => format!("SFTP 传输/文件操作（{}）", self.total_sftp_transfers),
                Lang::En => format!(
                    "SFTP transfer/file operations ({})",
                    self.total_sftp_transfers
                ),
            });
        }
        if self.total_ai_tasks > 0 {
            items.push(match lang {
                Lang::Zh => format!("AI 助手任务（{}）", self.total_ai_tasks),
                Lang::En => format!("AI assistant tasks ({})", self.total_ai_tasks),
            });
        }
        if self.total_dirty_editors > 0 {
            items.push(match lang {
                Lang::Zh => format!("未保存的远程文件编辑（{}）", self.total_dirty_editors),
                Lang::En => format!("unsaved remote file edits ({})", self.total_dirty_editors),
            });
        }
        let joined = items.join(match lang {
            Lang::Zh => "、",
            Lang::En => ", ",
        });
        match lang {
            Lang::Zh => format!("当前存在活跃任务，请先结束或保存后再迁移数据目录：{joined}。"),
            Lang::En => format!(
                "Cannot migrate data directory while active tasks or unsaved edits exist: {joined}. Finish or save them first."
            ),
        }
    }
}

/// 跨窗口迁移写锁协调器：确保任意时刻最多只有一个迁移进行，并在迁移期间禁止写入工作区数据库。
#[derive(Clone, Default)]
pub struct MigrationCoordinator {
    in_progress: Arc<AtomicBool>,
}

/// 持有跨窗口迁移写锁的 RAII 守卫，Drop 时自动释放锁。
pub struct MigrationWriteGuard {
    in_progress: Arc<AtomicBool>,
}

impl Drop for MigrationWriteGuard {
    fn drop(&mut self) {
        self.in_progress.store(false, Ordering::Release);
    }
}

impl MigrationCoordinator {
    pub fn is_locked(&self) -> bool {
        self.in_progress.load(Ordering::Acquire)
    }

    pub fn try_begin(
        &self,
        activity: &MigrationActivityReport,
        lang: Lang,
    ) -> std::result::Result<MigrationWriteGuard, String> {
        if activity.has_blockers() {
            return Err(activity.format_blocker_message(lang));
        }
        if self
            .in_progress
            .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
            .is_err()
        {
            return Err(match lang {
                Lang::Zh => "数据目录迁移正在后台执行，请等待当前迁移完成。".into(),
                Lang::En => {
                    "A data directory migration is already in progress. Wait for it to finish."
                        .into()
                }
            });
        }
        Ok(MigrationWriteGuard {
            in_progress: Arc::clone(&self.in_progress),
        })
    }
}

/// 目标数据目录状态分类：严格区分“真正已有工作区”与“上次失败残留”。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TargetWorkspaceState {
    Clean,
    ExistingWorkspace,
    IncompleteLeftover,
}

pub fn inspect_target_dir(target_dir: &Path) -> TargetWorkspaceState {
    let has_staging = fs::symlink_metadata(target_dir.join(STAGING_DIR_NAME)).is_ok();
    let has_incomplete_marker =
        fs::symlink_metadata(target_dir.join(INCOMPLETE_MARKER_NAME)).is_ok();
    if has_staging || has_incomplete_marker {
        return TargetWorkspaceState::IncompleteLeftover;
    }
    if target_dir.join(WORKSPACE_DB_NAME).exists() {
        TargetWorkspaceState::ExistingWorkspace
    } else {
        TargetWorkspaceState::Clean
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MigrationOutcome {
    Migrated,
    ReusedExisting,
}

fn unix_timestamp_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

fn write_json_marker(path: &Path, value: &serde_json::Value) -> Result<()> {
    let bytes = serde_json::to_vec_pretty(value)?;
    let file_name = path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("marker.json");
    let tmp_path = path.with_file_name(format!("{file_name}.tmp"));
    fs::write(&tmp_path, &bytes)
        .with_context(|| format!("Write migration marker {}", tmp_path.display()))?;
    if path.exists() {
        let _ = fs::remove_file(path);
    }
    if fs::rename(&tmp_path, path).is_err() {
        fs::write(path, &bytes)
            .with_context(|| format!("Write migration marker {}", path.display()))?;
        let _ = fs::remove_file(&tmp_path);
    }
    Ok(())
}

fn validate_store_db(db_path: &Path) -> Result<()> {
    let store =
        Store::open(db_path).with_context(|| format!("Open workspace DB {}", db_path.display()))?;
    let _ = store
        .load()
        .with_context(|| format!("Validate workspace JSON in {}", db_path.display()))?;
    let _ = store
        .audit_events(1)
        .with_context(|| format!("Validate audit table in {}", db_path.display()))?;
    let _ = store
        .saved_password_host_ids()
        .with_context(|| format!("Validate credentials table in {}", db_path.display()))?;
    Ok(())
}

/// 将旧版或源目录内容非破坏性复制到目标目录（忽略符号链接，遇错立即返回）。
pub(crate) fn copy_dir_non_destructive(src: &Path, dst: &Path) -> std::io::Result<()> {
    fs::create_dir_all(dst)?;
    for entry in fs::read_dir(src)? {
        let entry = entry?;
        let file_type = entry.file_type()?;
        if file_type.is_symlink() {
            continue;
        }
        let target_path = dst.join(entry.file_name());
        if file_type.is_dir() {
            copy_dir_non_destructive(&entry.path(), &target_path)?;
        } else if file_type.is_file() && !target_path.exists() {
            fs::copy(entry.path(), target_path)?;
        }
    }
    Ok(())
}

fn ensure_dir_entries_present(src: &Path, dst: &Path, rel_label: &str) -> Result<()> {
    let dst_meta = fs::symlink_metadata(dst).with_context(|| {
        format!(
            "Missing migrated directory {rel_label} at {}",
            dst.display()
        )
    })?;
    ensure!(
        dst_meta.file_type().is_dir(),
        "Migrated path {rel_label} at {} is not a directory",
        dst.display()
    );
    for entry in
        fs::read_dir(src).with_context(|| format!("Read source directory {}", src.display()))?
    {
        let entry = entry?;
        let file_type = entry.file_type()?;
        if file_type.is_symlink() {
            continue;
        }
        let name = entry.file_name();
        let child_label = format!("{rel_label}/{}", name.to_string_lossy());
        let src_child = entry.path();
        let dst_child = dst.join(&name);
        if file_type.is_dir() {
            ensure_dir_entries_present(&src_child, &dst_child, &child_label)?;
        } else if file_type.is_file() {
            let src_len = fs::metadata(&src_child)?.len();
            let dst_meta = fs::symlink_metadata(&dst_child).with_context(|| {
                format!(
                    "Missing migrated file {child_label} at {}",
                    dst_child.display()
                )
            })?;
            ensure!(
                dst_meta.file_type().is_file(),
                "Migrated entry {child_label} at {} is not a regular file",
                dst_child.display()
            );
            ensure!(
                dst_meta.len() == src_len,
                "Migrated file {child_label} size mismatch (expected {src_len}, got {})",
                dst_meta.len()
            );
        }
    }
    Ok(())
}

fn check_merge_conflicts(staged: &Path, dst: &Path, rel_label: &str) -> Result<()> {
    match fs::symlink_metadata(dst) {
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(err) => {
            return Err(err)
                .with_context(|| format!("Inspect destination {rel_label} at {}", dst.display()));
        }
        Ok(meta) => {
            ensure!(
                !meta.file_type().is_symlink() && meta.file_type().is_dir(),
                "Destination directory '{rel_label}' at {} is blocked by an existing non-directory entry",
                dst.display()
            );
        }
    }
    for entry in fs::read_dir(staged)? {
        let entry = entry?;
        let file_type = entry.file_type()?;
        if file_type.is_symlink() {
            continue;
        }
        let name = entry.file_name();
        let child_label = format!("{rel_label}/{}", name.to_string_lossy());
        let dst_child = dst.join(&name);
        if file_type.is_dir() {
            check_merge_conflicts(&entry.path(), &dst_child, &child_label)?;
        } else if file_type.is_file()
            && let Ok(meta) = fs::symlink_metadata(&dst_child)
        {
            ensure!(
                !meta.file_type().is_symlink() && meta.file_type().is_file(),
                "Destination file '{child_label}' at {} is blocked by an existing non-file entry",
                dst_child.display()
            );
        }
    }
    Ok(())
}

fn promote_dir_from_staging(staged: &Path, dst: &Path, overwrite_existing: bool) -> Result<()> {
    if fs::symlink_metadata(dst).is_err() && fs::rename(staged, dst).is_ok() {
        return Ok(());
    }
    fs::create_dir_all(dst)
        .with_context(|| format!("Create destination directory {}", dst.display()))?;
    for entry in fs::read_dir(staged)? {
        let entry = entry?;
        let file_type = entry.file_type()?;
        if file_type.is_symlink() {
            continue;
        }
        let src_child = entry.path();
        let dst_child = dst.join(entry.file_name());
        if file_type.is_dir() {
            promote_dir_from_staging(&src_child, &dst_child, overwrite_existing)?;
        } else if file_type.is_file() {
            let exists = fs::symlink_metadata(&dst_child).is_ok();
            if exists && !overwrite_existing {
                continue;
            }
            if exists {
                let _ = fs::remove_file(&dst_child);
            }
            if fs::rename(&src_child, &dst_child).is_err() {
                fs::copy(&src_child, &dst_child).with_context(|| {
                    format!(
                        "Copy staged file {} -> {}",
                        src_child.display(),
                        dst_child.display()
                    )
                })?;
                let _ = fs::remove_file(&src_child);
            }
        }
    }
    Ok(())
}

fn replace_file_from_staging(staged: &Path, dst: &Path) -> Result<()> {
    if fs::symlink_metadata(dst).is_ok() {
        fs::remove_file(dst)
            .with_context(|| format!("Remove incomplete target file {}", dst.display()))?;
    }
    if fs::rename(staged, dst).is_err() {
        fs::copy(staged, dst).with_context(|| {
            format!(
                "Promote staged file {} -> {}",
                staged.display(),
                dst.display()
            )
        })?;
        let _ = fs::remove_file(staged);
    }
    Ok(())
}

/// 使用独立暂存区、状态标记与全量校验执行数据目录安全迁移。
/// - 目标目录若已是完整既有工作区（无暂存区与未完成标记），校验通过后返回 `MigrationOutcome::ReusedExisting`。
/// - 若存在上次失败残留（暂存区或未完成标记），将清理暂存区并从源目录完整续迁/重迁，绝不误报复用。
pub fn migrate_workspace_data_dir_staged(
    store: &Store,
    source_dir: &Path,
    target_dir: &Path,
) -> Result<MigrationOutcome> {
    fs::create_dir_all(target_dir)
        .with_context(|| format!("Create target data directory {}", target_dir.display()))?;

    let target_state = inspect_target_dir(target_dir);
    let target_db = target_dir.join(WORKSPACE_DB_NAME);
    if target_state == TargetWorkspaceState::ExistingWorkspace {
        validate_store_db(&target_db)?;
        return Ok(MigrationOutcome::ReusedExisting);
    }
    let resuming_incomplete = target_state == TargetWorkspaceState::IncompleteLeftover;

    let staging_dir = target_dir.join(STAGING_DIR_NAME);
    let incomplete_marker = target_dir.join(INCOMPLETE_MARKER_NAME);
    let complete_marker = target_dir.join(COMPLETE_MARKER_NAME);
    let started_at = unix_timestamp_secs();

    if complete_marker.exists() {
        let _ = fs::remove_file(&complete_marker);
    }

    write_json_marker(
        &incomplete_marker,
        &serde_json::json!({
            "version": 1,
            "phase": "staging",
            "source_dir": source_dir.to_string_lossy().as_ref(),
            "started_at": started_at,
        }),
    )?;

    if staging_dir.exists() {
        fs::remove_dir_all(&staging_dir).with_context(|| {
            format!(
                "Reset previous migration staging directory {}",
                staging_dir.display()
            )
        })?;
    }
    fs::create_dir_all(&staging_dir).with_context(|| {
        format!(
            "Create migration staging directory {}",
            staging_dir.display()
        )
    })?;

    let state_path = staging_dir.join(STAGING_STATE_FILE);
    write_json_marker(
        &state_path,
        &serde_json::json!({
            "version": 1,
            "phase": "staging",
            "source_dir": source_dir.to_string_lossy().as_ref(),
            "started_at": started_at,
        }),
    )?;

    // 1. 暂存导出并校验数据库快照。
    let staged_db = staging_dir.join(WORKSPACE_DB_NAME);
    store
        .backup_to(&staged_db)
        .context("Export workspace database snapshot to staging")?;
    validate_store_db(&staged_db).context("Validate staged workspace database")?;

    // 2. 暂存 known_hosts。
    let known_hosts_src = source_dir.join(KNOWN_HOSTS_NAME);
    let has_known_hosts = fs::symlink_metadata(&known_hosts_src)
        .map(|m| m.file_type().is_file())
        .unwrap_or(false);
    let staged_known_hosts = staging_dir.join(KNOWN_HOSTS_NAME);
    if has_known_hosts {
        fs::copy(&known_hosts_src, &staged_known_hosts).with_context(|| {
            format!(
                "Stage known_hosts from {} to {}",
                known_hosts_src.display(),
                staged_known_hosts.display()
            )
        })?;
        let src_len = fs::metadata(&known_hosts_src)?.len();
        let staged_len = fs::metadata(&staged_known_hosts)?.len();
        ensure!(
            src_len == staged_len,
            "Staged known_hosts size mismatch (expected {src_len}, got {staged_len})"
        );
    }

    // 3. 暂存全部有效子目录并校验完整落盘。
    let mut staged_subdirs = Vec::new();
    for dir_name in MIGRATED_SUBDIRS {
        let src_sub = source_dir.join(dir_name);
        if fs::symlink_metadata(&src_sub)
            .map(|m| m.file_type().is_dir())
            .unwrap_or(false)
        {
            let staged_sub = staging_dir.join(dir_name);
            copy_dir_non_destructive(&src_sub, &staged_sub).with_context(|| {
                format!(
                    "Stage directory '{dir_name}' from {} to {}",
                    src_sub.display(),
                    staged_sub.display()
                )
            })?;
            ensure_dir_entries_present(&src_sub, &staged_sub, dir_name)?;
            staged_subdirs.push(dir_name);
        }
    }

    // 4. 晋升前目标冲突检查（如 `logs` 被同名普通文件阻挡），避免先写 DB 造成半残目录。
    if has_known_hosts && let Ok(meta) = fs::symlink_metadata(target_dir.join(KNOWN_HOSTS_NAME)) {
        ensure!(
            !meta.file_type().is_symlink() && meta.file_type().is_file(),
            "Destination '{KNOWN_HOSTS_NAME}' at {} is blocked by a non-file entry",
            target_dir.join(KNOWN_HOSTS_NAME).display()
        );
    }
    if let Ok(meta) = fs::symlink_metadata(&target_db) {
        if !resuming_incomplete {
            bail!(
                "Destination '{}' already exists unexpectedly",
                target_db.display()
            );
        }
        ensure!(
            !meta.file_type().is_symlink() && meta.file_type().is_file(),
            "Destination '{WORKSPACE_DB_NAME}' at {} is blocked by a non-file entry",
            target_db.display()
        );
    }
    for dir_name in &staged_subdirs {
        check_merge_conflicts(
            &staging_dir.join(dir_name),
            &target_dir.join(dir_name),
            dir_name,
        )?;
    }

    // 5. 晋升至目标目录（子目录与 known_hosts 先落位，workspace.db 最后原子替换）。
    write_json_marker(
        &state_path,
        &serde_json::json!({
            "version": 1,
            "phase": "promoting",
            "source_dir": source_dir.to_string_lossy().as_ref(),
            "subdirs": staged_subdirs,
        }),
    )?;
    for dir_name in &staged_subdirs {
        promote_dir_from_staging(
            &staging_dir.join(dir_name),
            &target_dir.join(dir_name),
            resuming_incomplete,
        )?;
    }
    if has_known_hosts {
        let target_kh = target_dir.join(KNOWN_HOSTS_NAME);
        if resuming_incomplete || !target_kh.exists() {
            replace_file_from_staging(&staged_known_hosts, &target_kh)?;
        }
    }
    replace_file_from_staging(&staged_db, &target_db)?;

    // 6. 晋升后整目录严格校验：DB + known_hosts + 全部源子目录不得缺失。
    validate_store_db(&target_db).context("Verify migrated workspace database")?;
    if has_known_hosts {
        let target_kh = target_dir.join(KNOWN_HOSTS_NAME);
        let kh_meta = fs::symlink_metadata(&target_kh)
            .with_context(|| format!("Missing migrated known_hosts at {}", target_kh.display()))?;
        ensure!(
            kh_meta.file_type().is_file(),
            "Migrated known_hosts at {} is not a regular file",
            target_kh.display()
        );
        if resuming_incomplete {
            let expected_len = fs::metadata(&known_hosts_src)?.len();
            ensure!(
                kh_meta.len() == expected_len,
                "Migrated known_hosts size mismatch (expected {expected_len}, got {})",
                kh_meta.len()
            );
        }
    }
    for dir_name in &staged_subdirs {
        ensure_dir_entries_present(
            &source_dir.join(dir_name),
            &target_dir.join(dir_name),
            dir_name,
        )?;
    }

    // 7. 写入完成标记，移除未完成标记与暂存区。
    write_json_marker(
        &complete_marker,
        &serde_json::json!({
            "version": 1,
            "phase": "complete",
            "source_dir": source_dir.to_string_lossy().as_ref(),
            "verified_subdirs": staged_subdirs,
            "completed_at": unix_timestamp_secs(),
        }),
    )?;
    if incomplete_marker.exists() {
        let _ = fs::remove_file(&incomplete_marker);
    }
    if staging_dir.exists() {
        let _ = fs::remove_dir_all(&staging_dir);
    }

    Ok(MigrationOutcome::Migrated)
}

/// 供后台线程使用的无 GUI 数据目录迁移入口：通过源数据库路径打开独立连接导出并完成迁移。
pub fn migrate_workspace_data_dir_from_db_path(
    source_db: &Path,
    source_dir: &Path,
    target_dir: &Path,
) -> Result<MigrationOutcome> {
    let store = Store::open(source_db)
        .with_context(|| format!("Open source workspace DB {}", source_db.display()))?;
    migrate_workspace_data_dir_staged(&store, source_dir, target_dir)
}

#[cfg(test)]
mod tests {
    use super::*;
    use core_model::{AuditEvent, Host, WorkspaceData};

    #[test]
    fn activity_report_blocks_active_tasks_and_coordinator_serializes_migrations() {
        let coordinator = MigrationCoordinator::default();
        assert!(!coordinator.is_locked());

        let mut recording_report = MigrationActivityReport::default();
        recording_report.record_window(WindowActivitySnapshot {
            active_recordings: 1,
            ..Default::default()
        });
        let err = coordinator
            .try_begin(&recording_report, Lang::Zh)
            .err()
            .expect("Active terminal recording must block migration");
        assert!(err.contains("终端日志录制"), "{err}");
        assert!(!coordinator.is_locked());

        let mut sftp_report = MigrationActivityReport::default();
        sftp_report.record_window(WindowActivitySnapshot {
            active_sftp_transfers: 2,
            ..Default::default()
        });
        assert!(coordinator.try_begin(&sftp_report, Lang::En).is_err());

        let mut ai_report = MigrationActivityReport::default();
        ai_report.record_window(WindowActivitySnapshot {
            active_ai_tasks: 1,
            ..Default::default()
        });
        assert!(coordinator.try_begin(&ai_report, Lang::En).is_err());

        let mut editor_report = MigrationActivityReport::default();
        editor_report.record_window(WindowActivitySnapshot {
            dirty_remote_editors: 1,
            ..Default::default()
        });
        assert!(coordinator.try_begin(&editor_report, Lang::En).is_err());

        let idle = MigrationActivityReport::default();
        let guard = coordinator.try_begin(&idle, Lang::En).unwrap();
        assert!(coordinator.is_locked());
        assert!(coordinator.try_begin(&idle, Lang::En).is_err());
        drop(guard);
        assert!(!coordinator.is_locked());
        assert!(coordinator.try_begin(&idle, Lang::En).is_ok());
    }

    #[test]
    fn staged_migration_distinguishes_existing_workspace_from_failed_leftover() {
        let base =
            std::env::temp_dir().join(format!("nebulaterm-r09-state-{}", core_model::new_id()));
        let source_dir = base.join("Source");
        let target_dir = base.join("Target");
        fs::create_dir_all(source_dir.join("logs")).unwrap();
        fs::create_dir_all(source_dir.join("ai")).unwrap();
        fs::write(source_dir.join("logs").join("s1.log"), b"log-payload").unwrap();
        fs::write(source_dir.join("ai").join("history.json"), b"{\"ok\":true}").unwrap();
        fs::write(source_dir.join("known_hosts"), b"host ssh-ed25519 AAAA\n").unwrap();

        let mut store = Store::open(source_dir.join("workspace.db")).unwrap();
        let mut ws = WorkspaceData::default();
        ws.hosts.push(Host {
            id: "h-1".into(),
            label: "Migrated".into(),
            address: "10.0.0.1".into(),
            ..Host::default()
        });
        store.save(&ws).unwrap();
        store
            .append_audit(&AuditEvent::new(
                Some("h-1".into()),
                "host.add",
                "Migrated",
                "ok",
            ))
            .unwrap();

        // 1. 模拟“上一次在晋升阶段写出了 workspace.db 但尚未复制 logs 就崩掉/失败”的残留状态。
        fs::create_dir_all(&target_dir).unwrap();
        store.backup_to(target_dir.join("workspace.db")).unwrap();
        write_json_marker(
            &target_dir.join(INCOMPLETE_MARKER_NAME),
            &serde_json::json!({"version": 1, "phase": "promoting"}),
        )
        .unwrap();
        assert_eq!(
            inspect_target_dir(&target_dir),
            TargetWorkspaceState::IncompleteLeftover
        );

        let outcome = migrate_workspace_data_dir_staged(&store, &source_dir, &target_dir).unwrap();
        assert_eq!(outcome, MigrationOutcome::Migrated);
        assert_eq!(
            inspect_target_dir(&target_dir),
            TargetWorkspaceState::ExistingWorkspace
        );
        assert!(target_dir.join(COMPLETE_MARKER_NAME).is_file());
        assert!(!target_dir.join(INCOMPLETE_MARKER_NAME).exists());
        assert!(!target_dir.join(STAGING_DIR_NAME).exists());
        assert_eq!(
            fs::read(target_dir.join("logs").join("s1.log")).unwrap(),
            b"log-payload"
        );
        assert_eq!(
            fs::read(target_dir.join("ai").join("history.json")).unwrap(),
            b"{\"ok\":true}"
        );

        // 2. 完成后再次迁移到同一目标，此时应准确识别为真正已有工作区。
        let second = migrate_workspace_data_dir_staged(&store, &source_dir, &target_dir).unwrap();
        assert_eq!(second, MigrationOutcome::ReusedExisting);

        drop(store);
        let _ = fs::remove_dir_all(&base);
    }
}
