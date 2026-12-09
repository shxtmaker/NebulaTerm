use anyhow::{Context, Result, bail, ensure};
use core_model::i18n::Lang;
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, HashSet};
use std::fs;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::sync::{
    Arc,
    atomic::{AtomicBool, Ordering},
};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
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
    pub active_mcp_requests: usize,
    pub dirty_remote_editors: usize,
    pub open_config_editors: usize,
    pub pending_conflicts: usize,
}

/// 跨全部受管窗口聚合后的活跃任务报告。
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct MigrationActivityReport {
    pub total_recordings: usize,
    pub total_sftp_transfers: usize,
    pub total_ai_tasks: usize,
    pub total_mcp_requests: usize,
    pub total_dirty_editors: usize,
    pub total_open_config_editors: usize,
    pub total_pending_conflicts: usize,
}

/// 二次归属校验：确认打开编辑器草稿时绑定的工作区目录与当前生效目录一致，防止旧工作区草稿写入新库。
pub fn ensure_draft_workspace_matches(
    editor_workspace_dir: &Path,
    current_data_dir: &Path,
    lang: Lang,
) -> Result<()> {
    if !crate::is_same_data_dir(editor_workspace_dir, current_data_dir) {
        bail!(
            "{}",
            core_model::i18n::tr(lang, "workspace.draft_workspace_changed")
        );
    }
    Ok(())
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
        self.total_mcp_requests = self
            .total_mcp_requests
            .saturating_add(snapshot.active_mcp_requests);
        self.total_dirty_editors = self
            .total_dirty_editors
            .saturating_add(snapshot.dirty_remote_editors);
        self.total_open_config_editors = self
            .total_open_config_editors
            .saturating_add(snapshot.open_config_editors);
        self.total_pending_conflicts = self
            .total_pending_conflicts
            .saturating_add(snapshot.pending_conflicts);
    }

    pub fn has_blockers(&self) -> bool {
        self.total_recordings > 0
            || self.total_sftp_transfers > 0
            || self.total_ai_tasks > 0
            || self.total_mcp_requests > 0
            || self.total_dirty_editors > 0
            || self.total_open_config_editors > 0
            || self.total_pending_conflicts > 0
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
        if self.total_mcp_requests > 0 {
            items.push(match lang {
                Lang::Zh => format!("MCP / AI 工具请求（{}）", self.total_mcp_requests),
                Lang::En => format!("MCP / AI tool requests ({})", self.total_mcp_requests),
            });
        }
        if self.total_dirty_editors > 0 {
            items.push(match lang {
                Lang::Zh => format!("未保存的远程文件编辑（{}）", self.total_dirty_editors),
                Lang::En => format!("unsaved remote file edits ({})", self.total_dirty_editors),
            });
        }
        if self.total_open_config_editors > 0 {
            items.push(match lang {
                Lang::Zh => format!("已打开的配置编辑表单（{}）", self.total_open_config_editors),
                Lang::En => format!(
                    "open configuration editor forms ({})",
                    self.total_open_config_editors
                ),
            });
        }
        if self.total_pending_conflicts > 0 {
            items.push(match lang {
                Lang::Zh => format!("未解决的保存冲突（{}）", self.total_pending_conflicts),
                Lang::En => format!(
                    "unresolved save conflicts ({})",
                    self.total_pending_conflicts
                ),
            });
        }
        let joined = items.join(match lang {
            Lang::Zh => "、",
            Lang::En => ", ",
        });
        match lang {
            Lang::Zh => format!(
                "当前存在活跃任务或未关闭的配置表单/冲突，请先处理后再迁移数据目录：{joined}。"
            ),
            Lang::En => format!(
                "Cannot migrate data directory while active tasks, open editors, or conflicts exist: {joined}. Finish, save, or close them first."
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

/// MCP Server 迁移排空阶段状态机。
#[allow(dead_code)] // M4a 排空状态机，将于 M4b 接入 AppShellController 迁移钩子
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum McpDrainPhase {
    /// 正常服务中（接受新 MCP 请求）。
    Serving,
    /// 正在排空（拒绝新请求，等待在途请求与未决审批退出）。
    Draining,
    /// 在途请求已清零，允许进入目录迁移。
    Drained,
}

/// 纯状态 MCP 迁移排空协调器（与具体服务句柄解耦，便于单元测试与迁移流程状态跟踪）。
#[allow(dead_code)]
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct McpDrainStateMachine {
    phase: McpDrainPhase,
    observed_in_flight: usize,
}

#[allow(dead_code)]
impl McpDrainStateMachine {
    pub fn new() -> Self {
        Self {
            phase: McpDrainPhase::Serving,
            observed_in_flight: 0,
        }
    }

    pub fn phase(&self) -> McpDrainPhase {
        self.phase
    }

    pub fn observed_in_flight(&self) -> usize {
        self.observed_in_flight
    }

    /// 进入排空态：立即拒收新请求，并根据当前在途数决定是否已排空。
    pub fn begin_drain(&mut self, current_in_flight: usize) -> McpDrainPhase {
        self.observed_in_flight = current_in_flight;
        self.phase = if current_in_flight == 0 {
            McpDrainPhase::Drained
        } else {
            McpDrainPhase::Draining
        };
        self.phase
    }

    /// 轮询刷新在途请求计数：仅当处于 `Draining` 且计数归零时推进至 `Drained`。
    pub fn poll_in_flight(&mut self, current_in_flight: usize) -> McpDrainPhase {
        self.observed_in_flight = current_in_flight;
        if self.phase == McpDrainPhase::Draining && current_in_flight == 0 {
            self.phase = McpDrainPhase::Drained;
        }
        self.phase
    }

    /// 迁移完成或中止后恢复服务态。
    pub fn resume_serving(&mut self) {
        self.phase = McpDrainPhase::Serving;
        self.observed_in_flight = 0;
    }
}

impl Default for McpDrainStateMachine {
    fn default() -> Self {
        Self::new()
    }
}

/// 绑定 [`nebulaterm_ai::mcp::server::McpServerHandle`] 的迁移排空 RAII 守卫。
///
/// 进入时调用 `set_draining(true)` 拒新请求；退出时若未显式 `resume()`，在 `Drop` 时自动恢复 `set_draining(false)`。
#[allow(dead_code)]
pub struct McpServerDrainGuard<'a> {
    server: &'a nebulaterm_ai::mcp::server::McpServerHandle,
    machine: McpDrainStateMachine,
    resumed: bool,
}

#[allow(dead_code)]
impl<'a> McpServerDrainGuard<'a> {
    pub fn begin(server: &'a nebulaterm_ai::mcp::server::McpServerHandle) -> Self {
        server.set_draining(true);
        let mut machine = McpDrainStateMachine::new();
        machine.begin_drain(server.in_flight_requests());
        Self {
            server,
            machine,
            resumed: false,
        }
    }

    pub fn phase(&mut self, extra_in_flight: usize) -> McpDrainPhase {
        let total = self
            .server
            .in_flight_requests()
            .saturating_add(extra_in_flight);
        self.machine.poll_in_flight(total)
    }

    /// 在指定超时内等待全部在途 MCP 与网关请求归零；超时返回剩余在途数。
    pub fn wait_until_drained(
        &mut self,
        extra_in_flight: impl Fn() -> usize,
        timeout: Duration,
    ) -> std::result::Result<(), usize> {
        let deadline = Instant::now() + timeout;
        loop {
            let total = self
                .server
                .in_flight_requests()
                .saturating_add(extra_in_flight());
            if self.machine.poll_in_flight(total) == McpDrainPhase::Drained {
                return Ok(());
            }
            if Instant::now() >= deadline {
                return Err(total);
            }
            std::thread::sleep(Duration::from_millis(5));
        }
    }

    /// 显式恢复 MCP Server 正常接收请求。
    pub fn resume(mut self) {
        self.server.set_draining(false);
        self.machine.resume_serving();
        self.resumed = true;
    }
}

impl Drop for McpServerDrainGuard<'_> {
    fn drop(&mut self) {
        if !self.resumed {
            self.server.set_draining(false);
            self.machine.resume_serving();
            self.resumed = true;
        }
    }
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

/// 流式计算文件 SHA-256 十六进制摘要（小写），用于迁移冲突检测与全量完整性验收。
pub(crate) fn sha256_file(path: &Path) -> Result<String> {
    let mut file = fs::File::open(path)
        .with_context(|| format!("Open file for SHA-256 {}", path.display()))?;
    let mut hasher = Sha256::new();
    let mut buf = [0u8; 64 * 1024];
    loop {
        let n = file
            .read(&mut buf)
            .with_context(|| format!("Read file for SHA-256 {}", path.display()))?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
    }
    let digest = hasher.finalize();
    let mut hex = String::with_capacity(digest.len() * 2);
    for byte in digest {
        use std::fmt::Write as _;
        let _ = write!(&mut hex, "{byte:02x}");
    }
    Ok(hex)
}

#[derive(Debug, Clone)]
pub(crate) struct ManifestFileEntry {
    /// 统一使用 `/` 分隔的相对路径（例如 `known_hosts`、`logs/s1.log`）。
    pub rel_path: String,
    pub src_path: PathBuf,
    pub sha256: String,
}

#[derive(Debug, Default)]
pub(crate) struct SourceManifest {
    pub dirs: Vec<String>,
    pub files: Vec<ManifestFileEntry>,
    pub subdirs_present: Vec<&'static str>,
}

pub(crate) fn rel_to_path(rel_posix: &str) -> PathBuf {
    let mut path = PathBuf::new();
    for segment in rel_posix.split('/') {
        if !segment.is_empty() {
            path.push(segment);
        }
    }
    path
}

fn collect_subdir_manifest(
    src_dir: &Path,
    rel_prefix: &str,
    out_dirs: &mut Vec<String>,
    out_files: &mut Vec<ManifestFileEntry>,
) -> Result<()> {
    out_dirs.push(rel_prefix.to_owned());
    let mut entries: Vec<_> = fs::read_dir(src_dir)
        .with_context(|| format!("Read source directory {}", src_dir.display()))?
        .collect::<std::io::Result<Vec<_>>>()
        .with_context(|| format!("Iterate source directory {}", src_dir.display()))?;
    entries.sort_by_key(|e| e.file_name());

    for entry in entries {
        let file_type = entry.file_type()?;
        if file_type.is_symlink() {
            continue;
        }
        let name = entry.file_name().to_string_lossy().into_owned();
        let rel_child = format!("{rel_prefix}/{name}");
        let path = entry.path();
        if file_type.is_dir() {
            collect_subdir_manifest(&path, &rel_child, out_dirs, out_files)?;
        } else if file_type.is_file() {
            let sha256 = sha256_file(&path)?;
            out_files.push(ManifestFileEntry {
                rel_path: rel_child,
                src_path: path,
                sha256,
            });
        }
    }
    Ok(())
}

pub(crate) fn collect_source_manifest(
    source_dir: &Path,
    subdirs: &[&'static str],
) -> Result<SourceManifest> {
    let mut manifest = SourceManifest::default();

    let known_hosts_src = source_dir.join(KNOWN_HOSTS_NAME);
    if fs::symlink_metadata(&known_hosts_src)
        .map(|m| m.file_type().is_file())
        .unwrap_or(false)
    {
        let sha256 = sha256_file(&known_hosts_src)?;
        manifest.files.push(ManifestFileEntry {
            rel_path: KNOWN_HOSTS_NAME.to_owned(),
            src_path: known_hosts_src,
            sha256,
        });
    }

    for &dir_name in subdirs {
        let src_sub = source_dir.join(dir_name);
        if fs::symlink_metadata(&src_sub)
            .map(|m| m.file_type().is_dir())
            .unwrap_or(false)
        {
            manifest.subdirs_present.push(dir_name);
            collect_subdir_manifest(&src_sub, dir_name, &mut manifest.dirs, &mut manifest.files)?;
        }
    }
    Ok(manifest)
}

/// 从未完成标记中读取上次迁移认领的文件相对路径集合；若标记缺失、损坏或为旧版无清单格式，则保守返回空集。
pub(crate) fn load_owned_files_from_marker(marker_path: &Path) -> HashSet<String> {
    let Ok(raw) = fs::read_to_string(marker_path) else {
        return HashSet::new();
    };
    let Ok(json) = serde_json::from_str::<serde_json::Value>(&raw) else {
        return HashSet::new();
    };
    let mut owned = HashSet::new();
    if let Some(map) = json.get("owned_files").and_then(|v| v.as_object()) {
        for key in map.keys() {
            owned.insert(key.replace('\\', "/"));
        }
    } else if let Some(arr) = json.get("owned_files").and_then(|v| v.as_array()) {
        for val in arr {
            if let Some(key) = val.as_str() {
                owned.insert(key.replace('\\', "/"));
            }
        }
    }
    owned
}

pub(crate) struct PlannedPromotion {
    pub to_promote: Vec<ManifestFileEntry>,
    pub owned_files: BTreeMap<String, String>,
}

/// 晋升前对目标目录执行只读 SHA-256 冲突预检（绝不修改目标目录）：
/// - 内容完全一致（SHA-256 相等）的既有文件跳过且不纳入 `owned_files`（除非上轮本就归属本次迁移）；
/// - 内容不同但属于上轮 `prior_owned_files` 的半成品允许在重试时替换；
/// - 内容不同且不属于 `prior_owned_files` 的既有文件，或非普通文件/符号链接阻挡，立即收集并 Fail-closed 拒绝。
pub(crate) fn plan_target_promotion_with_sha256(
    manifest: &SourceManifest,
    target_dir: &Path,
    resuming_incomplete: bool,
    prior_owned_files: &HashSet<String>,
) -> Result<PlannedPromotion> {
    let mut conflicts: Vec<String> = Vec::new();
    let mut to_promote: Vec<ManifestFileEntry> = Vec::new();
    let mut owned_files: BTreeMap<String, String> = BTreeMap::new();

    // 1. 先检查目录类型冲突（如 logs 被同名普通文件或符号链接阻挡）
    for rel_dir in &manifest.dirs {
        let dst_dir = target_dir.join(rel_to_path(rel_dir));
        match fs::symlink_metadata(&dst_dir) {
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
            Err(err) => {
                return Err(err).with_context(|| {
                    format!(
                        "Inspect destination directory '{rel_dir}' at {}",
                        dst_dir.display()
                    )
                });
            }
            Ok(meta) => {
                if meta.file_type().is_symlink() || !meta.file_type().is_dir() {
                    conflicts.push(format!("{rel_dir} (blocked by non-directory entry)"));
                }
            }
        }
    }

    // 2. 逐文件校验 SHA-256 与归属清单
    for entry in &manifest.files {
        let dst_path = target_dir.join(rel_to_path(&entry.rel_path));
        match fs::symlink_metadata(&dst_path) {
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
                owned_files.insert(entry.rel_path.clone(), entry.sha256.clone());
                to_promote.push(entry.clone());
            }
            Err(err) => {
                // 若父目录被同名文件阻挡（已在上方记录为目录冲突），避免重复报低层 ENOTDIR 错误。
                if !conflicts.is_empty() {
                    continue;
                }
                return Err(err).with_context(|| {
                    format!(
                        "Inspect destination file '{}' at {}",
                        entry.rel_path,
                        dst_path.display()
                    )
                });
            }
            Ok(meta) => {
                if meta.file_type().is_symlink() || !meta.file_type().is_file() {
                    conflicts.push(format!("{} (non-regular/symlink entry)", entry.rel_path));
                    continue;
                }
                let dst_hash = sha256_file(&dst_path)?;
                if dst_hash == entry.sha256 {
                    // 内容完全一致：跳过落位，且仅当它原本就属于上轮迁移清单时才保留归属。
                    if resuming_incomplete && prior_owned_files.contains(&entry.rel_path) {
                        owned_files.insert(entry.rel_path.clone(), entry.sha256.clone());
                    }
                } else if resuming_incomplete && prior_owned_files.contains(&entry.rel_path) {
                    // 上轮迁移中途中断留下的归属文件：允许在重试中精确替换。
                    owned_files.insert(entry.rel_path.clone(), entry.sha256.clone());
                    to_promote.push(entry.clone());
                } else {
                    conflicts.push(entry.rel_path.clone());
                }
            }
        }
    }

    if !conflicts.is_empty() {
        let total = conflicts.len();
        let preview: Vec<&str> = conflicts.iter().take(10).map(String::as_str).collect();
        let suffix = if total > 10 {
            format!(" ... (and {} more, total {total})", total - 10)
        } else {
            format!(" (total {total})")
        };
        bail!(
            "Target directory already contains conflicting files with different content: {}{suffix}. Choose an empty directory or resolve these files manually before migrating.",
            preview.join(", ")
        );
    }

    Ok(PlannedPromotion {
        to_promote,
        owned_files,
    })
}

pub(crate) fn verify_target_manifest_sha256(
    manifest: &SourceManifest,
    target_dir: &Path,
) -> Result<()> {
    for rel_dir in &manifest.dirs {
        let dst_dir = target_dir.join(rel_to_path(rel_dir));
        let meta = fs::symlink_metadata(&dst_dir).with_context(|| {
            format!(
                "Missing migrated directory {rel_dir} at {}",
                dst_dir.display()
            )
        })?;
        ensure!(
            !meta.file_type().is_symlink() && meta.file_type().is_dir(),
            "Migrated path {rel_dir} at {} is not a directory",
            dst_dir.display()
        );
    }
    for entry in &manifest.files {
        let dst_path = target_dir.join(rel_to_path(&entry.rel_path));
        let meta = fs::symlink_metadata(&dst_path).with_context(|| {
            format!(
                "Missing migrated file {} at {}",
                entry.rel_path,
                dst_path.display()
            )
        })?;
        ensure!(
            !meta.file_type().is_symlink() && meta.file_type().is_file(),
            "Migrated entry {} at {} is not a regular file",
            entry.rel_path,
            dst_path.display()
        );
        let actual_hash = sha256_file(&dst_path)?;
        ensure!(
            actual_hash == entry.sha256,
            "Migrated file {} SHA-256 mismatch (expected {}, got {actual_hash})",
            entry.rel_path,
            entry.sha256
        );
    }
    Ok(())
}

pub(crate) fn replace_file_from_staging(staged: &Path, dst: &Path) -> Result<()> {
    if let Some(parent) = dst.parent() {
        fs::create_dir_all(parent)
            .with_context(|| format!("Create parent directory {}", parent.display()))?;
    }
    if fs::symlink_metadata(dst).is_ok() {
        fs::remove_file(dst).with_context(|| format!("Remove target file {}", dst.display()))?;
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

/// 使用独立暂存区、SHA-256 冲突预检、归属清单持久化与全量 SHA-256 验收执行数据目录安全迁移。
/// - 目标目录若已是完整既有工作区（无暂存区与未完成标记），校验通过后返回 `MigrationOutcome::ReusedExisting`。
/// - 在向目标目录写入任何标记或文件前完成全量冲突预检：同名异内容（含等长异内容）立即拒绝且目标零污染。
/// - 若存在上次失败残留（暂存区或未完成标记），重试仅允许替换 `owned_files` 清单内归属文件，绝不覆盖目标原本就有的文件。
pub fn migrate_workspace_data_dir_staged(
    store: &Store,
    source_dir: &Path,
    target_dir: &Path,
) -> Result<MigrationOutcome> {
    let target_state = inspect_target_dir(target_dir);
    let target_db = target_dir.join(WORKSPACE_DB_NAME);
    if target_state == TargetWorkspaceState::ExistingWorkspace {
        validate_store_db(&target_db)?;
        return Ok(MigrationOutcome::ReusedExisting);
    }
    let resuming_incomplete = target_state == TargetWorkspaceState::IncompleteLeftover;

    // 1. 先在系统临时目录导出数据库快照并收集源清单与 SHA-256（此时绝不修改 target_dir）。
    let precheck_staging = tempfile::Builder::new()
        .prefix(".nebulaterm-migrate-pre-")
        .tempdir()
        .context("Create precheck migration staging directory")?;
    let pre_db = precheck_staging.path().join(WORKSPACE_DB_NAME);
    store
        .backup_to(&pre_db)
        .context("Export workspace database snapshot to staging")?;
    validate_store_db(&pre_db).context("Validate staged workspace database")?;
    let db_sha256 = sha256_file(&pre_db)?;

    let manifest = collect_source_manifest(source_dir, &MIGRATED_SUBDIRS)?;

    // 2. 晋升前目标冲突与内容 SHA-256 预检（Fail-closed；失败时 target_dir 零修改、零残留标记）。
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

    let incomplete_marker = target_dir.join(INCOMPLETE_MARKER_NAME);
    let prior_owned_files = if resuming_incomplete {
        load_owned_files_from_marker(&incomplete_marker)
    } else {
        HashSet::new()
    };
    let plan = plan_target_promotion_with_sha256(
        &manifest,
        target_dir,
        resuming_incomplete,
        &prior_owned_files,
    )?;

    // 3. 预检全部通过：创建目标目录、目标暂存区，并先将本次归属清单持久化到未完成标记。
    fs::create_dir_all(target_dir)
        .with_context(|| format!("Create target data directory {}", target_dir.display()))?;
    let staging_dir = target_dir.join(STAGING_DIR_NAME);
    let complete_marker = target_dir.join(COMPLETE_MARKER_NAME);
    let started_at = unix_timestamp_secs();

    if complete_marker.exists() {
        let _ = fs::remove_file(&complete_marker);
    }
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

    // 将待落位文件与数据库快照暂存至目标同卷暂存区并校验 SHA-256
    let staged_db = staging_dir.join(WORKSPACE_DB_NAME);
    fs::copy(&pre_db, &staged_db).with_context(|| {
        format!(
            "Stage workspace database from {} to {}",
            pre_db.display(),
            staged_db.display()
        )
    })?;
    ensure!(
        sha256_file(&staged_db)? == db_sha256,
        "Staged workspace database SHA-256 verification failed"
    );

    for entry in &plan.to_promote {
        let staged_file = staging_dir.join(rel_to_path(&entry.rel_path));
        if let Some(parent) = staged_file.parent() {
            fs::create_dir_all(parent)
                .with_context(|| format!("Create staging directory {}", parent.display()))?;
        }
        fs::copy(&entry.src_path, &staged_file).with_context(|| {
            format!(
                "Stage file '{}' from {} to {}",
                entry.rel_path,
                entry.src_path.display(),
                staged_file.display()
            )
        })?;
        let staged_hash = sha256_file(&staged_file)?;
        ensure!(
            staged_hash == entry.sha256,
            "Staged file '{}' SHA-256 mismatch (expected {}, got {staged_hash})",
            entry.rel_path,
            entry.sha256
        );
    }

    // 4. 在修改任何目标文件前原子写入含 owned_files 清单的未完成标记。
    let marker_payload = serde_json::json!({
        "version": 2,
        "phase": "promoting",
        "source_dir": source_dir.to_string_lossy().as_ref(),
        "started_at": started_at,
        "subdirs": manifest.subdirs_present,
        "owned_files": plan.owned_files,
    });
    write_json_marker(&incomplete_marker, &marker_payload)?;
    write_json_marker(&staging_dir.join(STAGING_STATE_FILE), &marker_payload)?;

    // 5. 晋升至目标目录（目录、子目录文件与 known_hosts 先落位，workspace.db 最后替换）。
    for rel_dir in &manifest.dirs {
        let dst_dir = target_dir.join(rel_to_path(rel_dir));
        fs::create_dir_all(&dst_dir)
            .with_context(|| format!("Create destination directory {}", dst_dir.display()))?;
    }
    for entry in &plan.to_promote {
        let staged_file = staging_dir.join(rel_to_path(&entry.rel_path));
        let dst_file = target_dir.join(rel_to_path(&entry.rel_path));
        replace_file_from_staging(&staged_file, &dst_file)?;
    }
    replace_file_from_staging(&staged_db, &target_db)?;

    // 6. 晋升后全量 SHA-256 验收与数据库可用性校验。
    let actual_db_sha = sha256_file(&target_db)?;
    ensure!(
        actual_db_sha == db_sha256,
        "Migrated workspace database SHA-256 mismatch (expected {db_sha256}, got {actual_db_sha})"
    );
    validate_store_db(&target_db).context("Verify migrated workspace database")?;
    verify_target_manifest_sha256(&manifest, target_dir)?;

    // 7. 写入完成标记，移除未完成标记与暂存区。
    write_json_marker(
        &complete_marker,
        &serde_json::json!({
            "version": 2,
            "phase": "complete",
            "source_dir": source_dir.to_string_lossy().as_ref(),
            "verified_subdirs": manifest.subdirs_present,
            "verified_files": manifest.files.len(),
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

/// 旧版 `AI-SSH` 启动期暂存迁移：
/// - 若目标已是完整工作区（无未完成标记与暂存区），跳过返回 `Ok(false)`；
/// - 若存在上次中途中断残留（`INCOMPLETE_MARKER_NAME` / `STAGING_DIR_NAME`），自动续迁补齐全部子目录与 `known_hosts`；
/// - 先暂存并校验全部子目录与 `known_hosts`，落位后再原子替换 `workspace.db`（及可选 `-wal`/`-shm`），最后写入完成标记并清理未完成标记。
pub fn migrate_legacy_ai_ssh_dir_staged(legacy_dir: &Path, target_dir: &Path) -> Result<bool> {
    const LEGACY_SUBDIRS: [&str; 5] = ["ai", "logs", "tools", "twemoji", "wallpapers"];
    let legacy_db = legacy_dir.join(WORKSPACE_DB_NAME);
    if !fs::symlink_metadata(&legacy_db)
        .map(|m| m.file_type().is_file())
        .unwrap_or(false)
    {
        return Ok(false);
    }

    let target_state = inspect_target_dir(target_dir);
    if target_state == TargetWorkspaceState::ExistingWorkspace {
        return Ok(false);
    }
    let resuming_incomplete = target_state == TargetWorkspaceState::IncompleteLeftover;

    let db_sha256 = sha256_file(&legacy_db)?;
    let mut db_sidecars: Vec<(String, PathBuf, String)> = Vec::new();
    for sidecar in ["workspace.db-wal", "workspace.db-shm"] {
        let src = legacy_dir.join(sidecar);
        if fs::symlink_metadata(&src)
            .map(|m| m.file_type().is_file())
            .unwrap_or(false)
        {
            db_sidecars.push((sidecar.to_owned(), src.clone(), sha256_file(&src)?));
        }
    }

    let manifest = collect_source_manifest(legacy_dir, &LEGACY_SUBDIRS)?;
    let incomplete_marker = target_dir.join(INCOMPLETE_MARKER_NAME);
    let prior_owned_files = if resuming_incomplete {
        load_owned_files_from_marker(&incomplete_marker)
    } else {
        HashSet::new()
    };
    let plan = plan_target_promotion_with_sha256(
        &manifest,
        target_dir,
        resuming_incomplete,
        &prior_owned_files,
    )?;

    fs::create_dir_all(target_dir)
        .with_context(|| format!("Create legacy migration target {}", target_dir.display()))?;
    let staging_dir = target_dir.join(STAGING_DIR_NAME);
    let complete_marker = target_dir.join(COMPLETE_MARKER_NAME);
    let started_at = unix_timestamp_secs();

    if complete_marker.exists() {
        let _ = fs::remove_file(&complete_marker);
    }
    if staging_dir.exists() {
        fs::remove_dir_all(&staging_dir)?;
    }
    fs::create_dir_all(&staging_dir)?;

    // 1. 暂存全部待落位子目录文件与 known_hosts，并校验 SHA-256。
    for entry in &plan.to_promote {
        let staged_file = staging_dir.join(rel_to_path(&entry.rel_path));
        if let Some(parent) = staged_file.parent() {
            fs::create_dir_all(parent)?;
        }
        fs::copy(&entry.src_path, &staged_file)?;
        ensure!(
            sha256_file(&staged_file)? == entry.sha256,
            "Staged legacy file '{}' SHA-256 mismatch",
            entry.rel_path
        );
    }

    // 2. 暂存 workspace.db 及可选 WAL/SHM 伴随文件。
    let staged_db = staging_dir.join(WORKSPACE_DB_NAME);
    fs::copy(&legacy_db, &staged_db)?;
    ensure!(
        sha256_file(&staged_db)? == db_sha256,
        "Staged legacy workspace.db SHA-256 mismatch"
    );
    for (name, src, sha) in &db_sidecars {
        let staged_sc = staging_dir.join(name);
        fs::copy(src, &staged_sc)?;
        ensure!(
            sha256_file(&staged_sc)? == *sha,
            "Staged legacy sidecar '{name}' SHA-256 mismatch"
        );
    }

    // 3. 落位前持久化未完成标记与 owned_files 清单。
    let marker_payload = serde_json::json!({
        "version": 2,
        "phase": "promoting_legacy",
        "source_dir": legacy_dir.to_string_lossy().as_ref(),
        "started_at": started_at,
        "subdirs": manifest.subdirs_present,
        "owned_files": plan.owned_files,
    });
    write_json_marker(&incomplete_marker, &marker_payload)?;
    write_json_marker(&staging_dir.join(STAGING_STATE_FILE), &marker_payload)?;

    // 4. 先落位全部子目录与 known_hosts，最后落位 workspace.db 与 WAL/SHM。
    for rel_dir in &manifest.dirs {
        fs::create_dir_all(target_dir.join(rel_to_path(rel_dir)))?;
    }
    for entry in &plan.to_promote {
        let staged_file = staging_dir.join(rel_to_path(&entry.rel_path));
        let dst_file = target_dir.join(rel_to_path(&entry.rel_path));
        replace_file_from_staging(&staged_file, &dst_file)?;
    }
    for (name, _, _) in &db_sidecars {
        replace_file_from_staging(&staging_dir.join(name), &target_dir.join(name))?;
    }
    replace_file_from_staging(&staged_db, &target_dir.join(WORKSPACE_DB_NAME))?;

    // 5. 全量 SHA-256 校验通过后写入完成标记并清理未完成标记与暂存区。
    ensure!(
        sha256_file(&target_dir.join(WORKSPACE_DB_NAME))? == db_sha256,
        "Migrated legacy workspace.db SHA-256 mismatch"
    );
    verify_target_manifest_sha256(&manifest, target_dir)?;
    write_json_marker(
        &complete_marker,
        &serde_json::json!({
            "version": 2,
            "phase": "complete",
            "source_dir": legacy_dir.to_string_lossy().as_ref(),
            "verified_subdirs": manifest.subdirs_present,
            "completed_at": unix_timestamp_secs(),
        }),
    )?;
    if incomplete_marker.exists() {
        let _ = fs::remove_file(&incomplete_marker);
    }
    if staging_dir.exists() {
        let _ = fs::remove_dir_all(&staging_dir);
    }
    Ok(true)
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

    #[test]
    fn m05_open_config_editors_and_conflicts_block_migration_and_ownership_rejects_stale_draft() {
        // 1. 另一窗口存在打开的主机/资源配置编辑器时，必须阻断迁移并给出中英文提示
        let mut draft_report = MigrationActivityReport::default();
        draft_report.record_window(WindowActivitySnapshot {
            open_config_editors: 1,
            ..Default::default()
        });
        assert!(draft_report.has_blockers());
        let zh_draft = draft_report.format_blocker_message(Lang::Zh);
        let en_draft = draft_report.format_blocker_message(Lang::En);
        assert!(zh_draft.contains("配置编辑"), "{zh_draft}");
        assert!(
            en_draft.to_lowercase().contains("configuration editor"),
            "{en_draft}"
        );

        // 2. 存在未解决的保存冲突时，必须阻断迁移
        let mut conflict_report = MigrationActivityReport::default();
        conflict_report.record_window(WindowActivitySnapshot {
            pending_conflicts: 1,
            ..Default::default()
        });
        assert!(conflict_report.has_blockers());
        let zh_conflict = conflict_report.format_blocker_message(Lang::Zh);
        let en_conflict = conflict_report.format_blocker_message(Lang::En);
        assert!(zh_conflict.contains("冲突"), "{zh_conflict}");
        assert!(
            en_conflict.to_lowercase().contains("conflict"),
            "{en_conflict}"
        );

        // 3. 归属双保险：目录切换后，绑定旧目录的草稿提交被拒绝，新数据库主机表与凭据表零写入
        let base = std::env::temp_dir().join(format!("nebulaterm-m05-{}", core_model::new_id()));
        let dir_a = base.join("ws-a");
        let dir_b = base.join("ws-b");
        fs::create_dir_all(&dir_a).unwrap();
        fs::create_dir_all(&dir_b).unwrap();

        let mut store_b = Store::open(dir_b.join("workspace.db")).unwrap();
        assert!(ensure_draft_workspace_matches(&dir_a, &dir_a, Lang::Zh).is_ok());
        let reject = ensure_draft_workspace_matches(&dir_a, &dir_b, Lang::Zh)
            .expect_err("draft bound to old workspace dir must be rejected after switch");
        assert!(!reject.to_string().is_empty());

        // 若未通过归属校验则绝不写入新库
        if ensure_draft_workspace_matches(&dir_a, &dir_b, Lang::En).is_ok() {
            let mut data = store_b.load().unwrap();
            data.hosts.push(Host {
                id: "stale-host".into(),
                label: "Stale".into(),
                address: "10.0.0.99".into(),
                ..Host::default()
            });
            store_b.save(&data).unwrap();
            store_b.save_host_password("stale-host", "leak").unwrap();
        }
        assert!(store_b.load().unwrap().hosts.is_empty());
        assert_eq!(store_b.load_host_password("stale-host").unwrap(), None);

        drop(store_b);
        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn m06_equal_length_different_content_conflict_is_rejected_without_polluting_target() {
        let base =
            std::env::temp_dir().join(format!("nebulaterm-m06-eqlen-{}", core_model::new_id()));
        let source_dir = base.join("Source");
        let target_dir = base.join("Target");
        fs::create_dir_all(source_dir.join("logs")).unwrap();
        fs::create_dir_all(target_dir.join("logs")).unwrap();
        fs::write(source_dir.join("logs").join("a.log"), b"AAAA1111").unwrap();
        fs::write(source_dir.join("known_hosts"), b"host-a ssh-ed25519 AAAA\n").unwrap();

        // 目标目录存在等长但不同内容的 logs/a.log 与 known_hosts
        fs::write(target_dir.join("logs").join("a.log"), b"BBBB2222").unwrap();
        fs::write(target_dir.join("known_hosts"), b"host-b ssh-ed25519 BBBB\n").unwrap();

        let store = Store::open(source_dir.join("workspace.db")).unwrap();
        let err = migrate_workspace_data_dir_staged(&store, &source_dir, &target_dir)
            .expect_err("equal-length different-content files must be rejected");
        let msg = format!("{err:#}");
        assert!(msg.contains("logs/a.log"), "conflict path missing: {msg}");
        assert!(msg.contains("known_hosts"), "conflict path missing: {msg}");

        // 目标原件必须 100% 保持原样，且不留任何迁移标记或 workspace.db
        assert_eq!(
            fs::read(target_dir.join("logs").join("a.log")).unwrap(),
            b"BBBB2222"
        );
        assert_eq!(
            fs::read(target_dir.join("known_hosts")).unwrap(),
            b"host-b ssh-ed25519 BBBB\n"
        );
        assert!(!target_dir.join(WORKSPACE_DB_NAME).exists());
        assert!(!target_dir.join(INCOMPLETE_MARKER_NAME).exists());
        assert!(!target_dir.join(STAGING_DIR_NAME).exists());

        drop(store);
        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn m06_different_length_conflict_rejects_repeated_retries_and_preserves_target_file() {
        let base =
            std::env::temp_dir().join(format!("nebulaterm-m06-difflen-{}", core_model::new_id()));
        let source_dir = base.join("Source");
        let target_dir = base.join("Target");
        fs::create_dir_all(source_dir.join("logs")).unwrap();
        fs::create_dir_all(target_dir.join("logs")).unwrap();
        fs::write(
            source_dir.join("logs").join("a.log"),
            b"source-content-longer",
        )
        .unwrap();
        fs::write(target_dir.join("logs").join("a.log"), b"orig").unwrap();

        let store = Store::open(source_dir.join("workspace.db")).unwrap();
        // 首次失败
        assert!(migrate_workspace_data_dir_staged(&store, &source_dir, &target_dir).is_err());
        assert_eq!(
            fs::read(target_dir.join("logs").join("a.log")).unwrap(),
            b"orig"
        );
        assert!(!target_dir.join(WORKSPACE_DB_NAME).exists());
        assert!(!target_dir.join(INCOMPLETE_MARKER_NAME).exists());

        // 二次重试依然拒绝，绝不覆盖目标原件
        assert!(migrate_workspace_data_dir_staged(&store, &source_dir, &target_dir).is_err());
        assert_eq!(
            fs::read(target_dir.join("logs").join("a.log")).unwrap(),
            b"orig"
        );
        assert!(!target_dir.join(WORKSPACE_DB_NAME).exists());

        drop(store);
        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn m06_identical_existing_file_is_skipped_and_retry_only_replaces_owned_files() {
        let base =
            std::env::temp_dir().join(format!("nebulaterm-m06-owned-{}", core_model::new_id()));
        let source_dir = base.join("Source");
        let target_dir = base.join("Target");
        fs::create_dir_all(source_dir.join("logs")).unwrap();
        fs::create_dir_all(target_dir.join("logs")).unwrap();

        fs::write(source_dir.join("logs").join("same.log"), b"IDENTICAL-DATA").unwrap();
        fs::write(source_dir.join("logs").join("migrated.log"), b"FROM-SOURCE").unwrap();
        fs::write(target_dir.join("logs").join("same.log"), b"IDENTICAL-DATA").unwrap();

        let store = Store::open(source_dir.join("workspace.db")).unwrap();

        // 1. 正常场景：目标存在内容完全一致的 same.log -> 跳过并成功迁移
        let outcome = migrate_workspace_data_dir_staged(&store, &source_dir, &target_dir).unwrap();
        assert_eq!(outcome, MigrationOutcome::Migrated);
        assert_eq!(
            fs::read(target_dir.join("logs").join("same.log")).unwrap(),
            b"IDENTICAL-DATA"
        );
        assert_eq!(
            fs::read(target_dir.join("logs").join("migrated.log")).unwrap(),
            b"FROM-SOURCE"
        );

        // 2. 模拟中断重试：same.log 原本就属于目标目录（不在 owned_files 清单内），
        //    migrated.log 属于上次中断写入的半成品（在 owned_files 清单内）。
        let target_retry = base.join("TargetRetry");
        fs::create_dir_all(target_retry.join("logs")).unwrap();
        fs::write(
            target_retry.join("logs").join("same.log"),
            b"IDENTICAL-DATA",
        )
        .unwrap();
        fs::write(
            target_retry.join("logs").join("migrated.log"),
            b"CORRUPT-HALF",
        )
        .unwrap();
        write_json_marker(
            &target_retry.join(INCOMPLETE_MARKER_NAME),
            &serde_json::json!({
                "version": 2,
                "phase": "promoting",
                "owned_files": {
                    "logs/migrated.log": "dummy-hash"
                }
            }),
        )
        .unwrap();

        // 若用户在中断后改写了原本属于目标的 same.log，重试必须拒绝覆盖它
        fs::write(
            target_retry.join("logs").join("same.log"),
            b"USER-MODIFIED!",
        )
        .unwrap();
        let err = migrate_workspace_data_dir_staged(&store, &source_dir, &target_retry)
            .expect_err("retry must not overwrite unowned pre-existing target file");
        assert!(format!("{err:#}").contains("logs/same.log"), "{err:#}");
        assert_eq!(
            fs::read(target_retry.join("logs").join("same.log")).unwrap(),
            b"USER-MODIFIED!"
        );

        // 若 same.log 恢复一致，重试仅替换 owned_files 内的 logs/migrated.log 并成功完成
        fs::write(
            target_retry.join("logs").join("same.log"),
            b"IDENTICAL-DATA",
        )
        .unwrap();
        let outcome =
            migrate_workspace_data_dir_staged(&store, &source_dir, &target_retry).unwrap();
        assert_eq!(outcome, MigrationOutcome::Migrated);
        assert_eq!(
            fs::read(target_retry.join("logs").join("migrated.log")).unwrap(),
            b"FROM-SOURCE"
        );

        drop(store);
        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn mcp_requests_block_migration_and_drain_state_machine_transitions_cleanly() {
        let coordinator = MigrationCoordinator::default();
        let mut mcp_report = MigrationActivityReport::default();
        mcp_report.record_window(WindowActivitySnapshot {
            active_mcp_requests: 2,
            ..Default::default()
        });
        assert!(mcp_report.has_blockers());
        let zh_err = coordinator
            .try_begin(&mcp_report, Lang::Zh)
            .err()
            .expect("Active MCP requests must block migration");
        assert!(zh_err.contains("MCP / AI 工具请求（2）"), "{zh_err}");
        let en_err = coordinator
            .try_begin(&mcp_report, Lang::En)
            .err()
            .expect("Active MCP requests must block migration");
        assert!(en_err.contains("MCP / AI tool requests (2)"), "{en_err}");

        let mut machine = McpDrainStateMachine::new();
        assert_eq!(machine.phase(), McpDrainPhase::Serving);
        assert_eq!(machine.begin_drain(2), McpDrainPhase::Draining);
        assert_eq!(machine.observed_in_flight(), 2);
        assert_eq!(machine.poll_in_flight(1), McpDrainPhase::Draining);
        assert_eq!(machine.poll_in_flight(0), McpDrainPhase::Drained);
        machine.resume_serving();
        assert_eq!(machine.phase(), McpDrainPhase::Serving);

        let mut immediate = McpDrainStateMachine::new();
        assert_eq!(immediate.begin_drain(0), McpDrainPhase::Drained);
    }
}
