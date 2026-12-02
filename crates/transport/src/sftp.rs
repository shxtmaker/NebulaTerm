use crate::args::{Mode, connection_args_with_proxy, jump_policy_with_askpass};
use crate::askpass::AskpassSecret;
use crate::jump_proxy::JumpProxySetup;
use crate::process::{Capture, OwnedChild, batch_command_with_askpass};
use anyhow::{Context, Result, bail, ensure};
use core_model::Host;
use std::collections::{HashMap, HashSet};
use std::io::{ErrorKind, Write};
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::thread;
use std::time::{Duration, Instant};

const DEFAULT_METADATA_TIMEOUT: Duration = Duration::from_secs(60);
const DEFAULT_STALL_TIMEOUT: Duration = Duration::from_secs(120);
const DEFAULT_MAX_TRANSFER_DURATION: Duration = Duration::from_secs(6 * 60 * 60);
const CLEANUP_TIMEOUT: Duration = Duration::from_secs(10);
const MAX_LISTING_BYTES: usize = 16 * 1024 * 1024;
const MAX_TREE_DEPTH: usize = 64;
const MAX_TREE_ENTRIES: usize = 20_000;
const TRANSFER_BATCH_SIZE: usize = 32;
const DIR_BATCH_SIZE: usize = 64;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RemoteEntry {
    pub name: String,
    pub is_dir: bool,
    pub size: Option<u64>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct DetailedRemoteEntry {
    entry: RemoteEntry,
    is_symlink: bool,
    is_regular: bool,
}

/// Blocking OpenSSH SFTP batch client (key/agent or ephemeral askpass).
/// Each operation uses a fresh process and a 15s connect timeout; metadata
/// calls use `metadata_timeout` while transfers monitor I/O progress with
/// `stall_timeout` and `max_transfer_duration`. Use on a UI worker thread. No shell is used.
#[derive(Debug, Clone)]
pub struct SftpClient {
    host: Host,
    options: crate::SshOptions,
    askpass: Option<AskpassSecret>,
    cancel: Option<std::sync::Arc<std::sync::atomic::AtomicBool>>,
    metadata_timeout: Duration,
    stall_timeout: Duration,
    max_transfer_duration: Duration,
}

enum RunPolicy<'a> {
    Metadata {
        timeout: Duration,
    },
    Transfer {
        stall_timeout: Duration,
        max_duration: Duration,
        watch_file: Option<&'a Path>,
        max_watch_bytes: Option<u64>,
    },
}

struct TransferProgress<'a> {
    last_progress: Instant,
    last_io: u64,
    last_pipe: u64,
    last_file_size: u64,
    watch_file: Option<&'a Path>,
}

impl<'a> TransferProgress<'a> {
    fn new(
        now: Instant,
        child: &OwnedChild,
        stdout: &Capture,
        stderr: &Capture,
        watch_file: Option<&'a Path>,
    ) -> Self {
        Self {
            last_progress: now,
            last_io: child.io_bytes().unwrap_or(0),
            last_pipe: stdout.total_bytes().saturating_add(stderr.total_bytes()),
            last_file_size: watch_file
                .and_then(|path| std::fs::metadata(path).ok())
                .map_or(0, |meta| meta.len()),
            watch_file,
        }
    }

    /// 轮询进程 I/O、输出字节及临时文件长度，任一增长即刷新最近进展时间戳。
    fn elapsed_without_progress(
        &mut self,
        child: &OwnedChild,
        stdout: &Capture,
        stderr: &Capture,
    ) -> Duration {
        let mut progressed = false;
        if let Some(io) = child.io_bytes()
            && io > self.last_io
        {
            self.last_io = io;
            progressed = true;
        }
        let pipe = stdout.total_bytes().saturating_add(stderr.total_bytes());
        if pipe > self.last_pipe {
            self.last_pipe = pipe;
            progressed = true;
        }
        if let Some(path) = self.watch_file
            && let Ok(meta) = std::fs::metadata(path)
        {
            let len = meta.len();
            if len > self.last_file_size {
                self.last_file_size = len;
                progressed = true;
            }
        }
        if progressed {
            self.last_progress = Instant::now();
        }
        self.last_progress.elapsed()
    }
}

impl SftpClient {
    pub fn new(host: Host, options: crate::SshOptions) -> Self {
        Self {
            host,
            options,
            askpass: None,
            cancel: None,
            metadata_timeout: DEFAULT_METADATA_TIMEOUT,
            stall_timeout: DEFAULT_STALL_TIMEOUT,
            max_transfer_duration: DEFAULT_MAX_TRANSFER_DURATION,
        }
    }

    pub fn with_askpass(mut self, secret: AskpassSecret) -> Self {
        self.askpass = Some(secret);
        self
    }

    pub fn with_optional_askpass(mut self, secret: Option<AskpassSecret>) -> Self {
        self.askpass = secret;
        self
    }

    /// The flag is polled while the owned subprocess runs; setting it stops
    /// the whole process tree and fails the operation with "cancelled".
    pub fn cancellable(mut self, flag: std::sync::Arc<std::sync::atomic::AtomicBool>) -> Self {
        self.cancel = Some(flag);
        self
    }

    /// 分别配置元数据超时、无进展停滞超时及长传输最大总时长。
    pub fn with_timeouts(
        mut self,
        metadata_timeout: Duration,
        stall_timeout: Duration,
        max_transfer_duration: Duration,
    ) -> Self {
        self.metadata_timeout = metadata_timeout;
        self.stall_timeout = stall_timeout;
        self.max_transfer_duration = max_transfer_duration;
        self
    }

    /// Lists one directory, including hidden entries, excluding . and ...
    /// Numeric OpenSSH long listings are parsed, never arbitrary shell output.
    /// Symlinks are not followed to infer is_dir. Ambiguous escaped/control or
    /// truncated names and non-UTF-8 output are rejected, not guessed.
    pub fn list(&self, remote: &str) -> Result<Vec<RemoteEntry>> {
        Ok(self
            .list_detailed(remote)?
            .into_iter()
            .map(|item| item.entry)
            .collect())
    }

    fn list_detailed(&self, remote: &str) -> Result<Vec<DetailedRemoteEntry>> {
        let cd = format!("cd {}", remote_operand(remote, false)?);
        let bytes = self.run_metadata(&[cd, "ls -lan".into()])?;
        parse_detailed_listing(std::str::from_utf8(&bytes).context("SFTP listing is not UTF-8")?)
    }

    /// Transfers one literal file; does not recursively download directories.
    /// 先写入目标同目录的 `.part` 临时文件，仅在传输成功后原子替换目标文件。
    pub fn download(&self, remote: &str, local: &Path) -> Result<()> {
        let remote = remote_operand(remote, true)?;
        ensure!(
            !local.as_os_str().is_empty(),
            "Local path must not be empty"
        );
        ensure!(
            !local.to_string_lossy().ends_with(['/', '\\']),
            "Download destination must be a file path, not a directory"
        );
        let dest = std::path::absolute(local).context("Resolve local SFTP path")?;
        validate_local_file_destination(&dest)?;
        let parent = dest
            .parent()
            .context("Download destination has no parent directory")?;
        validate_local_safe_dir(parent)?;
        if self.is_cancelled() {
            bail!("SFTP operation cancelled");
        }
        // 立即转为 TempPath 以关闭 Rust 侧文件句柄，避免原生 Windows sftp.exe 写入时发生句柄争用。
        let temp_path = tempfile::Builder::new()
            .prefix(".qshell-download-")
            .suffix(".part")
            .tempfile_in(parent)
            .context("Create temporary download file")?
            .into_temp_path();
        let local_target = local_operand(&temp_path, false)?;
        if let Err(error) = self.run_transfer(
            &[format!("get {remote} {local_target}")],
            Some(temp_path.as_ref()),
        ) {
            let _ = temp_path.close();
            return Err(error);
        }
        // 在原子替换目标前再次检查取消状态，避免子进程刚退出 0 时覆盖目标文件。
        if self.is_cancelled() {
            let _ = temp_path.close();
            bail!("SFTP operation cancelled");
        }
        validate_local_file_destination(&dest)?;
        temp_path.persist(&dest).map_err(|err| {
            let error = err.error;
            let _ = err.path.close();
            anyhow::Error::new(error).context("Replace downloaded destination file")
        })?;
        Ok(())
    }

    /// 单文件失败安全上传：先上传至远端同目录 `.nebulaterm-upload-<id>.part`，
    /// 传输完成且未取消后再安全替换目标（兼容 SFTP v3 的 `.bak` 交换与回滚）。
    pub fn upload(&self, local: &Path, remote: &str) -> Result<()> {
        ensure!(
            local.is_file(),
            "Local upload source is not a file: {}",
            local.display()
        );
        let local_op = local_operand(local, true)?;
        let (remote_tmp, remote_bak) = remote_temp_and_backup_paths(remote)?;
        let tmp_op = remote_operand(&remote_tmp, false)?;
        if self.is_cancelled() {
            bail!("SFTP operation cancelled");
        }
        if let Err(error) = self.run_transfer(&[format!("put {local_op} {tmp_op}")], None) {
            self.best_effort_remove_remotes(&[remote_tmp]);
            return Err(error);
        }
        if self.is_cancelled() {
            self.best_effort_remove_remotes(&[remote_tmp]);
            bail!("SFTP operation cancelled");
        }
        self.commit_single_upload(&remote_tmp, remote, &remote_bak)
    }

    /// 递归上传本地目录至指定远端目录（弃用 `put -r`）：
    /// 安全遍历本地目录树（拒绝符号链接/重解析点），分批通过 `.part` 临时文件上传并安全替换。
    pub fn upload_tree(&self, local: &Path, remote: &str) -> Result<()> {
        let (remote_parent, _) = split_remote_parent_and_name(remote)?;
        self.upload_tree_with_parent(local, &remote_parent, remote)
    }

    /// 递归上传本地目录至远端父目录 `<remote_parent>/<dir_name>`（弃用 `put -r`）；
    /// 校验父目录存在并逐文件通过 `.part` 临时落盘安全替换，避免重复上传嵌套或破坏旧文件。
    pub fn upload_dir_into(&self, local: &Path, remote_parent: &str) -> Result<()> {
        let meta = std::fs::symlink_metadata(local)
            .with_context(|| format!("Local upload source does not exist: {}", local.display()))?;
        ensure!(
            !is_symlink_or_reparse_point(&meta),
            "Refusing SFTP recursive upload: local source is a symlink or reparse point: {}",
            local.display()
        );
        ensure!(
            meta.is_dir(),
            "Local upload source is not a directory: {}",
            local.display()
        );
        let dir_name = local
            .file_name()
            .and_then(|name| name.to_str())
            .with_context(|| {
                format!(
                    "Local upload directory must have a valid UTF-8 name: {}",
                    local.display()
                )
            })?;
        validate_remote_segment(dir_name)?;
        let _ = remote_operand(remote_parent, false)?;
        let remote_target = join_remote_path(remote_parent, dir_name);
        self.upload_tree_with_parent(local, remote_parent, &remote_target)
    }

    /// 递归下载远端目录至已存在的本地目录（弃用 `get -r`）：
    /// 先通过 `list_detailed` 枚举目录树（拒绝符号链接），再分批下载至 `.part` 临时文件并原子替换。
    pub fn download_tree(&self, remote: &str, local: &Path) -> Result<()> {
        validate_local_safe_dir(local)?;
        let (_, root_name) = split_remote_parent_and_name(remote)?;
        validate_local_segment(&root_name)?;
        if self.is_cancelled() {
            bail!("SFTP operation cancelled");
        }

        let local_root = std::path::absolute(local)
            .context("Resolve local SFTP directory")?
            .join(&root_name);
        let mut local_dirs = vec![local_root.clone()];
        let mut file_tasks: Vec<(String, PathBuf)> = Vec::new();
        let mut stack: Vec<(String, PathBuf, usize)> = vec![(remote.to_owned(), local_root, 0)];
        let mut total_entries: usize = 0;

        while let Some((cur_remote, cur_local, depth)) = stack.pop() {
            if self.is_cancelled() {
                bail!("SFTP operation cancelled");
            }
            ensure!(
                depth <= MAX_TREE_DEPTH,
                "Remote SFTP directory tree exceeded maximum depth ({MAX_TREE_DEPTH}): {cur_remote}"
            );
            let entries = self.list_detailed(&cur_remote)?;
            for item in entries {
                total_entries += 1;
                ensure!(
                    total_entries <= MAX_TREE_ENTRIES,
                    "Remote SFTP directory tree exceeded maximum entries ({MAX_TREE_ENTRIES})"
                );
                let name = &item.entry.name;
                validate_local_segment(name)?;
                let child_remote = join_remote_path(&cur_remote, name);
                let child_local = cur_local.join(name);
                if item.is_symlink {
                    bail!("Refusing SFTP recursive download of symlink: {child_remote}");
                }
                if item.entry.is_dir {
                    local_dirs.push(child_local.clone());
                    stack.push((child_remote, child_local, depth + 1));
                } else if item.is_regular {
                    file_tasks.push((child_remote, child_local));
                } else {
                    bail!("Refusing SFTP recursive download of non-regular entry: {child_remote}");
                }
            }
        }

        // 先按父到子顺序校验并创建本地目录（拒绝任何符号链接/重解析点）。
        for dir in &local_dirs {
            ensure_local_dir_created_safely(dir)?;
        }
        // 预先校验所有目标文件路径非符号链接/目录。
        for (_, dest_path) in &file_tasks {
            validate_local_file_destination(dest_path)?;
        }

        for batch in file_tasks.chunks(TRANSFER_BATCH_SIZE) {
            if self.is_cancelled() {
                bail!("SFTP operation cancelled");
            }
            let mut staged: Vec<(tempfile::TempPath, PathBuf)> = Vec::with_capacity(batch.len());
            let mut commands: Vec<String> = Vec::with_capacity(batch.len());
            for (remote_file, dest_path) in batch {
                let parent = dest_path
                    .parent()
                    .context("Download destination has no parent directory")?;
                let temp_path = tempfile::Builder::new()
                    .prefix(".qshell-download-")
                    .suffix(".part")
                    .tempfile_in(parent)
                    .context("Create temporary recursive download file")?
                    .into_temp_path();
                let remote_op = remote_operand(remote_file, true)?;
                let local_op = local_operand(&temp_path, false)?;
                commands.push(format!("get {remote_op} {local_op}"));
                staged.push((temp_path, dest_path.clone()));
            }

            let watch_file = staged.first().map(|(tmp, _)| tmp.as_ref());
            if let Err(error) = self.run_transfer(&commands, watch_file) {
                close_all_temp_paths(staged);
                return Err(error);
            }
            if self.is_cancelled() {
                close_all_temp_paths(staged);
                bail!("SFTP operation cancelled");
            }

            let mut iter = staged.into_iter();
            while let Some((temp_path, dest_path)) = iter.next() {
                if self.is_cancelled() {
                    let _ = temp_path.close();
                    close_all_temp_paths(iter);
                    bail!("SFTP operation cancelled");
                }
                if let Err(err) = validate_local_file_destination(&dest_path) {
                    let _ = temp_path.close();
                    close_all_temp_paths(iter);
                    return Err(err);
                }
                if let Err(err) = temp_path.persist(&dest_path) {
                    let error = err.error;
                    let _ = err.path.close();
                    close_all_temp_paths(iter);
                    return Err(anyhow::Error::new(error)
                        .context(format!("Replace downloaded file {}", dest_path.display())));
                }
            }
        }
        Ok(())
    }

    fn upload_tree_with_parent(
        &self,
        local: &Path,
        remote_parent: &str,
        remote_root: &str,
    ) -> Result<()> {
        let LocalTree {
            dirs: rel_dirs,
            files: rel_files,
        } = collect_local_tree(local)?;
        if self.is_cancelled() {
            bail!("SFTP operation cancelled");
        }

        // 先校验远端父目录存在并按父到子顺序确保全部目标目录已创建且确为目录。
        let mut dir_commands = Vec::with_capacity(3 + rel_dirs.len() * 2);
        dir_commands.push(format!("cd {}", remote_operand(remote_parent, false)?));
        let root_op = remote_operand(remote_root, false)?;
        dir_commands.push(format!("-mkdir {root_op}"));
        dir_commands.push(format!("cd {root_op}"));
        for rel_dir in &rel_dirs {
            let full_dir = join_remote_path(remote_root, rel_dir);
            let dir_op = remote_operand(&full_dir, false)?;
            dir_commands.push(format!("-mkdir {dir_op}"));
            dir_commands.push(format!("cd {dir_op}"));
        }
        for chunk in dir_commands.chunks(DIR_BATCH_SIZE) {
            if self.is_cancelled() {
                bail!("SFTP operation cancelled");
            }
            self.run_metadata(chunk)?;
        }

        let mut all_staged: Vec<(String, String, String)> = Vec::with_capacity(rel_files.len());
        for batch in rel_files.chunks(TRANSFER_BATCH_SIZE) {
            if self.is_cancelled() {
                let all_tmps: Vec<String> =
                    all_staged.iter().map(|(_, tmp, _)| tmp.clone()).collect();
                self.best_effort_remove_remotes(&all_tmps);
                bail!("SFTP operation cancelled");
            }
            let mut put_commands = Vec::with_capacity(batch.len());
            for (local_file, rel_posix) in batch {
                let remote_target = join_remote_path(remote_root, rel_posix);
                let (remote_tmp, remote_bak) = remote_temp_and_backup_paths(&remote_target)?;
                let local_op = local_operand(local_file, true)?;
                let tmp_op = remote_operand(&remote_tmp, false)?;
                put_commands.push(format!("put {local_op} {tmp_op}"));
                all_staged.push((remote_target, remote_tmp, remote_bak));
            }

            if let Err(error) = self.run_transfer(&put_commands, None) {
                let all_tmps: Vec<String> =
                    all_staged.iter().map(|(_, tmp, _)| tmp.clone()).collect();
                self.best_effort_remove_remotes(&all_tmps);
                return Err(error);
            }
            if self.is_cancelled() {
                let all_tmps: Vec<String> =
                    all_staged.iter().map(|(_, tmp, _)| tmp.clone()).collect();
                self.best_effort_remove_remotes(&all_tmps);
                bail!("SFTP operation cancelled");
            }
        }

        self.commit_upload_batch(&all_staged)?;
        Ok(())
    }

    fn cleanup_client(&self) -> Self {
        let mut client = self.clone();
        client.cancel = None;
        client.metadata_timeout = client.metadata_timeout.min(CLEANUP_TIMEOUT);
        client
    }

    fn best_effort_remove_remotes(&self, paths: &[String]) {
        if paths.is_empty() {
            return;
        }
        let commands: Vec<String> = paths
            .iter()
            .filter_map(|path| {
                remote_operand(path, true)
                    .ok()
                    .map(|op| format!("-rm {op}"))
            })
            .collect();
        let cleanup = self.cleanup_client();
        for chunk in commands.chunks(DIR_BATCH_SIZE) {
            let _ = cleanup.run_metadata(chunk);
        }
    }

    fn commit_single_upload(
        &self,
        remote_tmp: &str,
        remote_target: &str,
        remote_bak: &str,
    ) -> Result<()> {
        let commit_client = self.cleanup_client();
        let tmp_op = remote_operand(remote_tmp, false)?;
        let target_op = remote_operand(remote_target, false)?;
        let bak_op = remote_operand(remote_bak, false)?;
        let tmp_rm_op = remote_operand(remote_tmp, true)?;
        let bak_rm_op = remote_operand(remote_bak, true)?;

        // 优先尝试直接原子 rename（目标不存在或服务端支持覆盖 rename 时一次完成）。
        let direct_err = match commit_client.run_metadata(&[format!("rename {tmp_op} {target_op}")])
        {
            Ok(_) => return Ok(()),
            Err(err) => err,
        };

        // 严禁把既有远端目录重命名为备份文件。
        if commit_client
            .run_metadata(&[format!("cd {target_op}")])
            .is_ok()
        {
            let _ = commit_client.run_metadata(&[format!("-rm {tmp_rm_op}")]);
            bail!("Cannot overwrite remote directory with file: {remote_target}");
        }

        // SFTP v3 不支持覆盖 rename 时：执行 backup-swap 并在第二步失败时回滚原文件。
        let swap_cmds = vec![
            format!("rename {target_op} {bak_op}"),
            format!("rename {tmp_op} {target_op}"),
            format!("-rm {bak_rm_op}"),
        ];
        if let Err(swap_err) = commit_client.run_metadata(&swap_cmds) {
            let _ = commit_client.run_metadata(&[
                format!("-rename {bak_op} {target_op}"),
                format!("-rm {tmp_rm_op}"),
            ]);
            return Err(swap_err).with_context(|| {
                format!(
                    "Failed to replace remote file {remote_target} safely (initial rename failed: {direct_err:#})"
                )
            });
        }
        Ok(())
    }

    fn promote_single_keep_backup(
        &self,
        commit_client: &Self,
        remote_tmp: &str,
        remote_target: &str,
        remote_bak: &str,
    ) -> Result<bool> {
        let tmp_op = remote_operand(remote_tmp, false)?;
        let target_op = remote_operand(remote_target, false)?;
        let bak_op = remote_operand(remote_bak, false)?;
        let tmp_rm_op = remote_operand(remote_tmp, true)?;

        // 严禁把既有远端目录重命名为备份文件。
        if commit_client
            .run_metadata(&[format!("cd {target_op}")])
            .is_ok()
        {
            let _ = commit_client.run_metadata(&[format!("-rm {tmp_rm_op}")]);
            bail!("Cannot overwrite remote directory with file: {remote_target}");
        }

        // 先尝试将可能存在的原目标移至 .bak（保留备份直至整批 Phase 1 全部成功）。
        if commit_client
            .run_metadata(&[format!("rename {target_op} {bak_op}")])
            .is_ok()
        {
            if let Err(promote_err) =
                commit_client.run_metadata(&[format!("rename {tmp_op} {target_op}")])
            {
                let mut restore_errors = Vec::new();
                if let Err(err) =
                    commit_client.run_metadata(&[format!("rename {bak_op} {target_op}")])
                {
                    restore_errors.push(format!("restore {remote_target} from backup: {err:#}"));
                }
                if let Err(err) = commit_client.run_metadata(&[format!("rm {tmp_rm_op}")]) {
                    restore_errors.push(format!("remove temp {remote_tmp}: {err:#}"));
                }
                if restore_errors.is_empty() {
                    return Err(promote_err).with_context(|| {
                        format!("Promote staged SFTP file {remote_target} (original restored)")
                    });
                }
                return Err(promote_err).with_context(|| {
                    format!(
                        "Promote staged SFTP file {remote_target} failed AND rollback errors occurred: {}",
                        restore_errors.join("; ")
                    )
                });
            }
            return Ok(true);
        }

        // 原目标不存在时直接晋升 .part，失败则清理当前 .part。
        if let Err(promote_err) =
            commit_client.run_metadata(&[format!("rename {tmp_op} {target_op}")])
        {
            let mut cleanup_errors = Vec::new();
            if let Err(err) = commit_client.run_metadata(&[format!("rm {tmp_rm_op}")]) {
                cleanup_errors.push(format!("remove temp {remote_tmp}: {err:#}"));
            }
            if cleanup_errors.is_empty() {
                return Err(promote_err)
                    .with_context(|| format!("Promote new SFTP file {remote_target}"));
            }
            return Err(promote_err).with_context(|| {
                format!(
                    "Promote new SFTP file {remote_target} failed AND temp cleanup failed: {}",
                    cleanup_errors.join("; ")
                )
            });
        }
        Ok(false)
    }

    fn rollback_fallback_steps(
        &self,
        commit_client: &Self,
        committed: &[CommittedStep],
    ) -> Vec<String> {
        let mut errors = Vec::new();
        for step in committed.iter().rev() {
            let target_rm = match remote_operand(&step.target, true) {
                Ok(op) => op,
                Err(err) => {
                    errors.push(format!("encode rollback target {}: {err:#}", step.target));
                    continue;
                }
            };
            if step.swapped_existing {
                let bak_op = match remote_operand(&step.bak, false) {
                    Ok(op) => op,
                    Err(err) => {
                        errors.push(format!("encode rollback backup {}: {err:#}", step.bak));
                        continue;
                    }
                };
                let target_op = match remote_operand(&step.target, false) {
                    Ok(op) => op,
                    Err(err) => {
                        errors.push(format!("encode rollback target {}: {err:#}", step.target));
                        continue;
                    }
                };
                if let Err(err) = commit_client.run_metadata(&[
                    format!("rm {target_rm}"),
                    format!("rename {bak_op} {target_op}"),
                ]) {
                    errors.push(format!(
                        "restore {} from {}: {err:#}",
                        step.target, step.bak
                    ));
                }
            } else if let Err(err) = commit_client.run_metadata(&[format!("rm {target_rm}")]) {
                errors.push(format!("remove newly promoted {}: {err:#}", step.target));
            }
        }
        errors
    }

    fn commit_upload_batch_fallback(&self, staged: &[(String, String, String)]) -> Result<()> {
        let commit_client = self.cleanup_client();
        let mut committed: Vec<CommittedStep> = Vec::with_capacity(staged.len());

        // Phase 1：逐文件备份原件（若有）并晋升 .part，暂不删除任何 .bak。
        for (index, (target, tmp, bak)) in staged.iter().enumerate() {
            if self.is_cancelled() {
                let remaining: Vec<String> =
                    staged[index..].iter().map(|(_, t, _)| t.clone()).collect();
                self.best_effort_remove_remotes(&remaining);
                let rb_errors = self.rollback_fallback_steps(&commit_client, &committed);
                if rb_errors.is_empty() {
                    bail!("SFTP operation cancelled (earlier committed files rolled back)");
                }
                bail!(
                    "SFTP operation cancelled; rollback errors: {}",
                    rb_errors.join("; ")
                );
            }
            match self.promote_single_keep_backup(&commit_client, tmp, target, bak) {
                Ok(swapped_existing) => {
                    committed.push(CommittedStep {
                        target: target.clone(),
                        bak: bak.clone(),
                        swapped_existing,
                    });
                }
                Err(err) => {
                    let remaining: Vec<String> = staged[index + 1..]
                        .iter()
                        .map(|(_, t, _)| t.clone())
                        .collect();
                    self.best_effort_remove_remotes(&remaining);
                    let rb_errors = self.rollback_fallback_steps(&commit_client, &committed);
                    if rb_errors.is_empty() {
                        return Err(err);
                    }
                    return Err(err).with_context(|| {
                        format!(
                            "Fallback batch rollback encountered errors: {}",
                            rb_errors.join("; ")
                        )
                    });
                }
            }
        }

        // Phase 2：整批全部晋升成功后统一清理所有 .bak。
        let mut cleanup_bak_cmds = Vec::new();
        for step in &committed {
            if step.swapped_existing {
                cleanup_bak_cmds.push(format!("rm {}", remote_operand(&step.bak, true)?));
            }
        }
        for chunk in cleanup_bak_cmds.chunks(DIR_BATCH_SIZE) {
            commit_client.run_metadata(chunk).context(
                "SFTP upload batch committed, but failed to clean up temporary backup files",
            )?;
        }
        Ok(())
    }

    fn commit_upload_batch(&self, staged: &[(String, String, String)]) -> Result<()> {
        if staged.is_empty() {
            return Ok(());
        }
        // 预先检查各父目录现有条目，避免把远端目录误当作文件做 backup-swap，同时可单会话批量提交。
        let mut dir_entries: HashMap<String, HashMap<String, bool>> = HashMap::new();
        let mut parent_dirs: Vec<String> = Vec::new();
        let mut all_listed = true;
        for (target, _, _) in staged {
            let (parent, _) = split_remote_parent_and_name(target)?;
            if dir_entries.contains_key(&parent) {
                continue;
            }
            match self.list_detailed(&parent) {
                Ok(items) => {
                    let map = items
                        .into_iter()
                        .map(|item| (item.entry.name, item.entry.is_dir))
                        .collect();
                    dir_entries.insert(parent.clone(), map);
                    parent_dirs.push(parent);
                }
                Err(_) => {
                    all_listed = false;
                    break;
                }
            }
        }

        if !all_listed {
            return self.commit_upload_batch_fallback(staged);
        }

        let all_tmps: Vec<String> = staged.iter().map(|(_, tmp, _)| tmp.clone()).collect();
        let mut items: Vec<StagedCommitItem> = Vec::with_capacity(staged.len());
        for (target, tmp, bak) in staged {
            let (parent, name) = split_remote_parent_and_name(target)?;
            let existing_is_dir = dir_entries
                .get(&parent)
                .and_then(|map| map.get(&name))
                .copied();
            if existing_is_dir == Some(true) {
                self.best_effort_remove_remotes(&all_tmps);
                bail!("Cannot overwrite remote directory with file: {target}");
            }
            items.push(StagedCommitItem {
                target: target.clone(),
                tmp: tmp.clone(),
                bak: bak.clone(),
                had_existing_file: existing_is_dir == Some(false),
            });
        }

        if self.is_cancelled() {
            self.best_effort_remove_remotes(&all_tmps);
            bail!("SFTP operation cancelled");
        }

        // Phase 1：全量晋升并保留所有 .bak（绝不在 Phase 1 夹杂删除 .bak）。
        let (promote_chunks, cleanup_bak_cmds) =
            build_phase1_promote_and_cleanup_cmds(&items, DIR_BATCH_SIZE)?;
        let commit_client = self.cleanup_client();
        for chunk in &promote_chunks {
            if let Err(err) = commit_client.run_metadata(chunk) {
                let rollback_errors =
                    self.rollback_listed_batch(&commit_client, &items, &parent_dirs);
                if rollback_errors.is_empty() {
                    return Err(err).context("Commit staged SFTP upload batch safely");
                }
                return Err(err).with_context(|| {
                    format!(
                        "Commit staged SFTP upload batch failed AND rollback errors occurred: {}",
                        rollback_errors.join("; ")
                    )
                });
            }
        }

        // Phase 2：仅当 Phase 1 整批全部成功后统一清理全部 .bak。
        for chunk in cleanup_bak_cmds.chunks(DIR_BATCH_SIZE) {
            commit_client.run_metadata(chunk).context(
                "SFTP upload batch committed, but failed to clean up temporary backup files",
            )?;
        }
        Ok(())
    }

    fn rollback_listed_batch(
        &self,
        commit_client: &Self,
        items: &[StagedCommitItem],
        parent_dirs: &[String],
    ) -> Vec<String> {
        let mut errors = Vec::new();
        let mut current_names: HashMap<String, HashSet<String>> = HashMap::new();
        for parent in parent_dirs {
            match commit_client.list_detailed(parent) {
                Ok(entries) => {
                    let set = entries.into_iter().map(|e| e.entry.name).collect();
                    current_names.insert(parent.clone(), set);
                }
                Err(err) => {
                    errors.push(format!(
                        "inspect directory {parent} during rollback: {err:#}"
                    ));
                }
            }
        }

        if !errors.is_empty() {
            // 无法可靠盘点部分父目录时，不对未知目录盲目删目标文件，仅尽量清理残余 .part 并向上汇报。
            let all_tmps: Vec<String> = items.iter().map(|i| i.tmp.clone()).collect();
            self.best_effort_remove_remotes(&all_tmps);
            return errors;
        }

        let plan = match build_verified_rollback_plan(items, &current_names) {
            Ok(plan) => plan,
            Err(err) => {
                errors.push(format!("build rollback plan: {err:#}"));
                return errors;
            }
        };

        let flat_cmds: Vec<String> = plan.iter().flat_map(|(_, cmds)| cmds.clone()).collect();
        if flat_cmds.is_empty() {
            return errors;
        }

        let mut fast_ok = true;
        for chunk in flat_cmds.chunks(DIR_BATCH_SIZE) {
            if commit_client.run_metadata(chunk).is_err() {
                fast_ok = false;
                break;
            }
        }
        if fast_ok {
            return errors;
        }

        // 批量回滚若发生单文件错误，回退到逐项回滚，尽量恢复其余文件并汇总全部受影响路径错误。
        for (target, cmds) in &plan {
            if let Err(err) = commit_client.run_metadata(cmds) {
                errors.push(format!("rollback {target}: {err:#}"));
            }
        }
        errors
    }

    /// Creates one directory, not missing parents.
    pub fn mkdir(&self, path: &str) -> Result<()> {
        self.run_metadata(&[format!("mkdir {}", remote_operand(path, false)?)])?;
        Ok(())
    }

    pub fn rename(&self, from: &str, to: &str) -> Result<()> {
        self.run_metadata(&[format!(
            "rename {} {}",
            remote_operand(from, false)?,
            remote_operand(to, false)?
        )])?;
        Ok(())
    }

    /// Directory removal is nonrecursive and requires an empty directory.
    pub fn remove(&self, path: &str, is_dir: bool) -> Result<()> {
        let command = if is_dir { "rmdir" } else { "rm" };
        self.run_metadata(&[format!("{command} {}", remote_operand(path, !is_dir)?)])?;
        Ok(())
    }

    /// Reads a remote UTF-8 text file up to `max_bytes`, rejecting oversized or binary files.
    pub fn read_text_file(&self, remote_path: &str, max_bytes: usize) -> Result<String> {
        ensure!(max_bytes > 0, "max_bytes must be greater than zero");
        let remote = remote_operand(remote_path, true)?;
        if self.is_cancelled() {
            bail!("SFTP operation cancelled");
        }
        let temp_path = tempfile::Builder::new()
            .prefix(".qshell-edit-read-")
            .suffix(".tmp")
            .tempfile()
            .context("Create temporary text-editor file")?
            .into_temp_path();
        let local_target = local_operand(&temp_path, false)?;
        if let Err(error) = self.run_with_policy(
            &[format!("get {remote} {local_target}")],
            RunPolicy::Transfer {
                stall_timeout: self.stall_timeout,
                max_duration: self.max_transfer_duration,
                watch_file: Some(temp_path.as_ref()),
                max_watch_bytes: Some(max_bytes as u64),
            },
        ) {
            let _ = temp_path.close();
            return Err(error);
        }
        let len = std::fs::metadata(&temp_path)
            .context("Stat downloaded text file")?
            .len();
        ensure!(
            len <= max_bytes as u64,
            "Remote file size ({len} bytes) exceeds editor limit ({max_bytes} bytes)"
        );
        let bytes = std::fs::read(&temp_path).context("Read temporary text file")?;
        let _ = temp_path.close();
        validate_text_payload(&bytes, max_bytes)
    }

    /// Writes UTF-8 text content to a remote file via a local temp file upload.
    pub fn write_text_file(&self, remote_path: &str, content: &str) -> Result<()> {
        let _ = remote_operand(remote_path, false)?;
        let mut temp = tempfile::Builder::new()
            .prefix(".qshell-edit-write-")
            .suffix(".tmp")
            .tempfile()
            .context("Create temporary upload file")?;
        temp.write_all(content.as_bytes())
            .context("Write temporary text content")?;
        temp.flush().context("Flush temporary text file")?;
        let temp_path = temp.into_temp_path();
        let result = self.upload(&temp_path, remote_path);
        let _ = temp_path.close();
        result
    }

    fn is_cancelled(&self) -> bool {
        self.cancel
            .as_ref()
            .is_some_and(|flag| flag.load(std::sync::atomic::Ordering::Acquire))
    }

    fn run_metadata(&self, commands: &[String]) -> Result<Vec<u8>> {
        self.run_with_policy(
            commands,
            RunPolicy::Metadata {
                timeout: self.metadata_timeout,
            },
        )
    }

    fn run_transfer(&self, commands: &[String], watch_file: Option<&Path>) -> Result<Vec<u8>> {
        self.run_with_policy(
            commands,
            RunPolicy::Transfer {
                stall_timeout: self.stall_timeout,
                max_duration: self.max_transfer_duration,
                watch_file,
                max_watch_bytes: None,
            },
        )
    }

    fn run_with_policy(&self, commands: &[String], policy: RunPolicy<'_>) -> Result<Vec<u8>> {
        if self.is_cancelled() {
            bail!("SFTP operation cancelled");
        }
        let mut batch = String::new();
        for command in commands {
            // OpenSSH has an 8192-byte parser buffer and may expand quoted
            // glob escapes internally. Bound both input and expansion safely.
            ensure!(command.len() <= 4000, "SFTP command/path is too long");
            if !command.starts_with('-') {
                batch.push('@'); // suppress batch command echoes, not errors
            }
            batch.push_str(command);
            batch.push('\n');
        }
        let askpass_enabled = self.askpass.is_some();
        let _policy =
            jump_policy_with_askpass(&self.host, Mode::Sftp, &self.options, askpass_enabled)?;
        let _jump_proxy =
            JumpProxySetup::prepare(&self.host, Mode::Sftp, &self.options, askpass_enabled)?;
        let mut args = connection_args_with_proxy(
            &self.host,
            Mode::Sftp,
            _policy.as_deref(),
            askpass_enabled,
            _jump_proxy
                .as_ref()
                .map(JumpProxySetup::proxy_command_option),
        )?;
        self.options.apply(&mut args)?;
        let (mut command, _askpass_session) =
            batch_command_with_askpass("sftp", self.askpass.as_ref(), Some(&self.host.address))?;
        if let Some(proxy) = &_jump_proxy {
            proxy.apply_to_command(&mut command);
        }
        command
            .args(args)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        // Declared after _policy: the child is killed before its config is removed.
        let mut child = OwnedChild::spawn(&mut command)
            .context("Start SFTP; OpenSSH sftp must be installed")?;
        let mut stdout = Capture::start(
            child
                .child_mut()
                .stdout
                .take()
                .context("Open SFTP stdout")?,
            MAX_LISTING_BYTES,
        )?;
        let mut stderr = Capture::start(
            child
                .child_mut()
                .stderr
                .take()
                .context("Open SFTP stderr")?,
            64 * 1024,
        )?;
        let mut stdin = child.child_mut().stdin.take().context("Open SFTP stdin")?;
        // Writing can block while SSH connects. A writer thread makes the total
        // deadline cover stdin too; it never has access to the child handle.
        let writer = thread::Builder::new()
            .name("sftp-batch-input".into())
            .spawn(move || {
                stdin.write_all(batch.as_bytes())?;
                stdin.flush()
            })
            .context("Start SFTP input writer")?;
        let start = Instant::now();
        let mut progress = match &policy {
            RunPolicy::Transfer { watch_file, .. } => Some(TransferProgress::new(
                start,
                &child,
                &stdout,
                &stderr,
                *watch_file,
            )),
            RunPolicy::Metadata { .. } => None,
        };
        let status = loop {
            if self.is_cancelled() {
                child.stop().context("Stop cancelled SFTP process")?;
                bail!("SFTP operation cancelled");
            }
            if let Some(exit_status) = child.poll()?
                && stdout.is_finished()
                && stderr.is_finished()
                && writer.is_finished()
            {
                break exit_status;
            }
            if stdout.truncated() {
                child.stop()?;
                bail!("SFTP output exceeded 16 MiB: {}", stderr.text());
            }
            match (&policy, &mut progress) {
                (RunPolicy::Metadata { timeout }, _) => {
                    if start.elapsed() >= *timeout {
                        child.stop().context("Stop timed-out SFTP process")?;
                        bail!(
                            "SFTP operation timed out after {:?}: {}",
                            timeout,
                            stderr.text()
                        );
                    }
                }
                (
                    RunPolicy::Transfer {
                        stall_timeout,
                        max_duration,
                        watch_file,
                        max_watch_bytes,
                    },
                    Some(tracker),
                ) => {
                    if let (Some(path), Some(limit)) = (watch_file, max_watch_bytes)
                        && let Ok(meta) = std::fs::metadata(path)
                        && meta.len() > *limit
                    {
                        child.stop().context("Stop oversized SFTP download")?;
                        bail!(
                            "Remote file exceeded editor size limit ({} > {} bytes)",
                            meta.len(),
                            limit
                        );
                    }
                    if tracker.elapsed_without_progress(&child, &stdout, &stderr) >= *stall_timeout
                    {
                        child.stop().context("Stop stalled SFTP process")?;
                        bail!(
                            "SFTP transfer stalled after {:?} without progress (elapsed={:?}, io={}, pipe={}, file={}): {}",
                            stall_timeout,
                            start.elapsed(),
                            tracker.last_io,
                            tracker.last_pipe,
                            tracker.last_file_size,
                            stderr.text()
                        );
                    }
                    if start.elapsed() >= *max_duration {
                        child.stop().context("Stop timed-out SFTP process")?;
                        bail!(
                            "SFTP transfer timed out after {:?}: {}",
                            max_duration,
                            stderr.text()
                        );
                    }
                }
                (RunPolicy::Transfer { .. }, None) => unreachable!(),
            }
            // Polling only our owned subprocess, never scanning network ports.
            thread::sleep(Duration::from_millis(20));
        };
        let input_result = writer
            .join()
            .map_err(|_| anyhow::anyhow!("SFTP input writer panicked"))?;
        ensure!(
            status.success(),
            "SFTP failed ({status}): {}\n{}",
            stderr.text(),
            stdout.text()
        );
        input_result.with_context(|| format!("Write SFTP batch: {}", stderr.text()))?;
        let diagnostics = stderr.finish()?;
        let diagnostics = String::from_utf8_lossy(&diagnostics);
        // OpenSSH ls returns zero even when the server rejects READDIR.
        ensure!(
            !diagnostics
                .lines()
                .any(|line| line.starts_with("Couldn't read directory:")),
            "SFTP listing failed: {diagnostics}"
        );
        stdout.finish()
    }
}

pub(crate) fn validate_text_payload(bytes: &[u8], max_bytes: usize) -> Result<String> {
    ensure!(
        bytes.len() <= max_bytes,
        "Remote file size ({} bytes) exceeds editor limit ({max_bytes} bytes)",
        bytes.len()
    );
    ensure!(
        !bytes.contains(&0),
        "Cannot open binary file containing NUL bytes in text editor"
    );
    let text =
        std::str::from_utf8(bytes).context("Cannot open non-UTF-8 binary file in text editor")?;
    Ok(text.to_owned())
}

// Unquoted one-character classes protect braces without Windows path backslashes.
fn quote_operand(path: &str, globbed: bool) -> Result<String> {
    ensure!(!path.is_empty(), "SFTP path must not be empty");
    ensure!(
        !path.chars().any(char::is_control),
        "SFTP paths cannot contain control characters (including newline/NUL)"
    );
    let mut quoted = String::from("\"");
    for ch in path.chars() {
        if globbed && matches!(ch, '{' | '}') {
            quoted.push('"');
            quoted.push('[');
            quoted.push(ch);
            quoted.push(']');
            quoted.push('"');
        } else {
            if ch == '\\' || ch == '"' {
                quoted.push('\\');
            }
            quoted.push(ch);
        }
    }
    quoted.push('"');
    Ok(quoted)
}

fn remote_operand(path: &str, globbed: bool) -> Result<String> {
    ensure!(!path.is_empty(), "SFTP path must not be empty");
    // POSIX remote paths, literal semantics: no ~ expansion, no leading option.
    let path = if path.starts_with('/') {
        path.to_owned()
    } else {
        format!("./{path}")
    };
    quote_operand(&path, globbed)
}

fn local_operand(path: &Path, globbed: bool) -> Result<String> {
    ensure!(!path.as_os_str().is_empty(), "Local path must not be empty");
    let path = std::path::absolute(path).context("Resolve local SFTP path")?;
    let path = path
        .to_str()
        .context("SFTP batch local paths must be valid UTF-8")?;
    #[cfg(windows)]
    {
        let path = path.replace('\\', "/");
        quote_operand(&path, globbed)
    }
    #[cfg(not(windows))]
    {
        quote_operand(path, globbed)
    }
}

fn is_symlink_or_reparse_point(meta: &std::fs::Metadata) -> bool {
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0000_0400;
        meta.file_type().is_symlink()
            || (meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT) != 0
    }
    #[cfg(not(windows))]
    {
        meta.file_type().is_symlink()
    }
}

fn validate_local_safe_dir(path: &Path) -> Result<()> {
    let meta = std::fs::symlink_metadata(path)
        .with_context(|| format!("Local SFTP directory does not exist: {}", path.display()))?;
    ensure!(
        !is_symlink_or_reparse_point(&meta),
        "Refusing SFTP operation on symlink or reparse directory: {}",
        path.display()
    );
    ensure!(
        meta.is_dir(),
        "Local SFTP path is not a directory: {}",
        path.display()
    );
    Ok(())
}

fn ensure_local_dir_created_safely(dir: &Path) -> Result<()> {
    match std::fs::symlink_metadata(dir) {
        Ok(meta) => {
            ensure!(
                !is_symlink_or_reparse_point(&meta),
                "Refusing SFTP download into symlink or reparse directory: {}",
                dir.display()
            );
            ensure!(
                meta.is_dir(),
                "Local download path exists and is not a directory: {}",
                dir.display()
            );
            Ok(())
        }
        Err(err) if err.kind() == ErrorKind::NotFound => {
            std::fs::create_dir(dir)
                .with_context(|| format!("Create local download directory {}", dir.display()))?;
            Ok(())
        }
        Err(err) => {
            Err(err).with_context(|| format!("Inspect local download directory {}", dir.display()))
        }
    }
}

fn validate_local_file_destination(dest: &Path) -> Result<()> {
    match std::fs::symlink_metadata(dest) {
        Ok(meta) => {
            ensure!(
                !is_symlink_or_reparse_point(&meta),
                "Refusing SFTP download overwrite on symlink or reparse path: {}",
                dest.display()
            );
            ensure!(
                !meta.is_dir(),
                "Download destination is a directory: {}",
                dest.display()
            );
            Ok(())
        }
        Err(err) if err.kind() == ErrorKind::NotFound => Ok(()),
        Err(err) => {
            Err(err).with_context(|| format!("Inspect download destination {}", dest.display()))
        }
    }
}

fn close_all_temp_paths(items: impl IntoIterator<Item = (tempfile::TempPath, PathBuf)>) {
    for (temp_path, _) in items {
        let _ = temp_path.close();
    }
}

fn unique_transfer_id() -> String {
    use std::collections::hash_map::RandomState;
    use std::hash::{BuildHasher, Hasher};
    use std::sync::atomic::{AtomicU64, Ordering};

    static COUNTER: AtomicU64 = AtomicU64::new(1);
    let seq = COUNTER.fetch_add(1, Ordering::Relaxed);
    let mut h1 = RandomState::new().build_hasher();
    h1.write_u64(seq);
    h1.write_u32(std::process::id());
    let a = h1.finish();
    let mut h2 = RandomState::new().build_hasher();
    h2.write_u64(a);
    h2.write_u64(seq.wrapping_mul(0x9E37_79B9_7F4A_7C15));
    let b = h2.finish();
    format!("{a:016x}{b:016x}")
}

fn validate_remote_segment(name: &str) -> Result<()> {
    ensure!(
        !name.is_empty()
            && name != "."
            && name != ".."
            && !name.contains('/')
            && !name.contains('\\')
            && !name.chars().any(char::is_control),
        "Unsafe SFTP path segment: {name:?}"
    );
    Ok(())
}

fn validate_local_segment(name: &str) -> Result<()> {
    validate_remote_segment(name)?;
    #[cfg(windows)]
    ensure!(
        !name.contains(':'),
        "Unsafe Windows SFTP filename segment: {name:?}"
    );
    Ok(())
}

fn split_remote_parent_and_name(remote: &str) -> Result<(String, String)> {
    ensure!(!remote.is_empty(), "SFTP path must not be empty");
    ensure!(
        !remote.chars().any(char::is_control),
        "SFTP paths cannot contain control characters (including newline/NUL)"
    );
    ensure!(
        !remote.ends_with('/'),
        "SFTP target path must not end with '/': {remote:?}"
    );
    if let Some((parent, name)) = remote.rsplit_once('/') {
        validate_remote_segment(name)?;
        let parent_dir = if parent.is_empty() {
            "/".to_owned()
        } else {
            parent.to_owned()
        };
        Ok((parent_dir, name.to_owned()))
    } else {
        validate_remote_segment(remote)?;
        Ok((".".to_owned(), remote.to_owned()))
    }
}

fn join_remote_path(parent: &str, child: &str) -> String {
    if parent == "/" {
        format!("/{child}")
    } else if parent == "." {
        child.to_owned()
    } else {
        format!("{}/{child}", parent.trim_end_matches('/'))
    }
}

fn remote_temp_and_backup_paths(remote: &str) -> Result<(String, String)> {
    let (parent, name) = split_remote_parent_and_name(remote)?;
    let id = unique_transfer_id();
    let tmp = join_remote_path(&parent, &format!(".nebulaterm-upload-{id}.part"));
    let bak = join_remote_path(&parent, &format!("{name}.nebulaterm-bak-{id}"));
    // 提前校验所有操作数均可合法编码。
    let _ = remote_operand(remote, false)?;
    let _ = remote_operand(&tmp, false)?;
    let _ = remote_operand(&bak, false)?;
    let _ = remote_operand(&tmp, true)?;
    let _ = remote_operand(&bak, true)?;
    Ok((tmp, bak))
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct StagedCommitItem {
    target: String,
    tmp: String,
    bak: String,
    had_existing_file: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct CommittedStep {
    target: String,
    bak: String,
    swapped_existing: bool,
}

/// 构造两阶段提交的 Phase 1 晋升批次与 Phase 2 备份清理命令：
/// - Phase 1 仅包含 `rename target bak`（若原文件存在）与 `rename tmp target`，严禁夹杂删除 `.bak`；
/// - Phase 2 仅在整批 Phase 1 全部成功后统一删除全部 `.bak`。
fn build_phase1_promote_and_cleanup_cmds(
    items: &[StagedCommitItem],
    max_chunk_cmds: usize,
) -> Result<(Vec<Vec<String>>, Vec<String>)> {
    let chunk_limit = max_chunk_cmds.max(2);
    let mut promote_chunks: Vec<Vec<String>> = Vec::new();
    let mut current_chunk: Vec<String> = Vec::new();
    let mut cleanup_bak_cmds: Vec<String> = Vec::new();

    for item in items {
        let tmp_op = remote_operand(&item.tmp, false)?;
        let target_op = remote_operand(&item.target, false)?;
        let needed = if item.had_existing_file { 2 } else { 1 };
        if !current_chunk.is_empty() && current_chunk.len() + needed > chunk_limit {
            promote_chunks.push(std::mem::take(&mut current_chunk));
        }
        if item.had_existing_file {
            let bak_op = remote_operand(&item.bak, false)?;
            let bak_rm_op = remote_operand(&item.bak, true)?;
            current_chunk.push(format!("rename {target_op} {bak_op}"));
            current_chunk.push(format!("rename {tmp_op} {target_op}"));
            cleanup_bak_cmds.push(format!("rm {bak_rm_op}"));
        } else {
            current_chunk.push(format!("rename {tmp_op} {target_op}"));
        }
    }
    if !current_chunk.is_empty() {
        promote_chunks.push(current_chunk);
    }
    Ok((promote_chunks, cleanup_bak_cmds))
}

/// 基于失败后远端各父目录的真实文件集合，按逆序构造精准回滚计划：
/// - 原文件已移至 `.bak` 时：若新 `target` 已落位则先 `rm target`，再 `rename bak target`；
/// - 原文件从未动过（无 `.bak`）时：绝不触碰原 `target`，仅清理残余 `.tmp`；
/// - 原本不存在的新文件若已晋升（`target` 存在且 `.tmp` 已消失）：`rm target` 回滚删除。
fn build_verified_rollback_plan(
    items: &[StagedCommitItem],
    current_names: &HashMap<String, HashSet<String>>,
) -> Result<Vec<(String, Vec<String>)>> {
    let mut plan = Vec::new();
    for item in items.iter().rev() {
        let (parent, target_name) = split_remote_parent_and_name(&item.target)?;
        let (_, tmp_name) = split_remote_parent_and_name(&item.tmp)?;
        let (_, bak_name) = split_remote_parent_and_name(&item.bak)?;
        let names = current_names.get(&parent);
        let target_exists = names.is_some_and(|set| set.contains(&target_name));
        let tmp_exists = names.is_some_and(|set| set.contains(&tmp_name));
        let bak_exists = names.is_some_and(|set| set.contains(&bak_name));

        let mut cmds = Vec::new();
        if item.had_existing_file {
            if bak_exists {
                if target_exists {
                    cmds.push(format!("rm {}", remote_operand(&item.target, true)?));
                }
                cmds.push(format!(
                    "rename {} {}",
                    remote_operand(&item.bak, false)?,
                    remote_operand(&item.target, false)?
                ));
            }
            if tmp_exists {
                cmds.push(format!("rm {}", remote_operand(&item.tmp, true)?));
            }
        } else {
            if target_exists && !tmp_exists {
                cmds.push(format!("rm {}", remote_operand(&item.target, true)?));
            }
            if tmp_exists {
                cmds.push(format!("rm {}", remote_operand(&item.tmp, true)?));
            }
        }
        if !cmds.is_empty() {
            plan.push((item.target.clone(), cmds));
        }
    }
    Ok(plan)
}

#[derive(Debug)]
struct LocalTree {
    dirs: Vec<String>,
    files: Vec<(PathBuf, String)>,
}

fn collect_local_tree(root: &Path) -> Result<LocalTree> {
    validate_local_safe_dir(root)?;
    let mut dirs = Vec::new();
    let mut files = Vec::new();
    let mut stack: Vec<(PathBuf, String, usize)> = vec![(root.to_path_buf(), String::new(), 0)];
    let mut total_entries: usize = 0;

    while let Some((cur_dir, rel_prefix, depth)) = stack.pop() {
        ensure!(
            depth <= MAX_TREE_DEPTH,
            "Local upload directory exceeded maximum depth ({MAX_TREE_DEPTH}): {}",
            cur_dir.display()
        );
        let mut children: Vec<_> = std::fs::read_dir(&cur_dir)
            .with_context(|| format!("Read local directory {}", cur_dir.display()))?
            .collect::<std::io::Result<Vec<_>>>()
            .with_context(|| format!("Iterate local directory {}", cur_dir.display()))?;
        children.sort_by_key(|entry| entry.file_name());

        for entry in children {
            total_entries += 1;
            ensure!(
                total_entries <= MAX_TREE_ENTRIES,
                "Local upload directory exceeded maximum entries ({MAX_TREE_ENTRIES})"
            );
            let path = entry.path();
            let meta = std::fs::symlink_metadata(&path)
                .with_context(|| format!("Inspect local upload entry {}", path.display()))?;
            ensure!(
                !is_symlink_or_reparse_point(&meta),
                "Refusing SFTP recursive upload: symlink or reparse point detected: {}",
                path.display()
            );
            let name = entry.file_name().into_string().map_err(|_| {
                anyhow::anyhow!(
                    "Local upload filename must be valid UTF-8: {}",
                    path.display()
                )
            })?;
            validate_remote_segment(&name)?;
            let rel_posix = if rel_prefix.is_empty() {
                name
            } else {
                format!("{rel_prefix}/{name}")
            };
            if meta.is_dir() {
                dirs.push(rel_posix.clone());
                stack.push((path, rel_posix, depth + 1));
            } else if meta.is_file() {
                files.push((path, rel_posix));
            } else {
                bail!(
                    "Refusing SFTP recursive upload of non-regular file: {}",
                    path.display()
                );
            }
        }
    }
    Ok(LocalTree { dirs, files })
}

#[cfg(test)]
fn parse_listing(output: &str) -> Result<Vec<RemoteEntry>> {
    Ok(parse_detailed_listing(output)?
        .into_iter()
        .map(|item| item.entry)
        .collect())
}

fn parse_detailed_listing(output: &str) -> Result<Vec<DetailedRemoteEntry>> {
    let mut entries = Vec::new();
    let mut seen = HashSet::new();
    for (index, raw) in output.split('\n').enumerate() {
        let line = raw.strip_suffix('\r').unwrap_or(raw);
        if line.is_empty() {
            continue;
        }
        // Compatibility with clients that still echo batch commands or totals.
        if line.starts_with("sftp> ls ")
            || line.starts_with("sftp> @ls ")
            || line.starts_with("sftp> cd ")
            || line.starts_with("sftp> @cd ")
        {
            continue;
        }
        if let Some(total) = line.strip_prefix("total ")
            && !total.is_empty()
            && total.bytes().all(|c| c.is_ascii_digit())
        {
            continue;
        }
        let item = parse_detailed_entry(line).with_context(|| {
            format!(
                "Unsupported or ambiguous SFTP listing at line {}",
                index + 1
            )
        })?;
        if item.entry.name == "." || item.entry.name == ".." {
            continue;
        }
        ensure!(
            seen.insert(item.entry.name.clone()),
            "Duplicate/ambiguous SFTP listing entry"
        );
        entries.push(item);
    }
    Ok(entries)
}

fn parse_detailed_entry(line: &str) -> Result<DetailedRemoteEntry> {
    ensure!(
        !line.chars().any(char::is_control),
        "Control character in listing"
    );
    // OpenSSH's numeric ls formatter uses a 1024-byte buffer. Refuse a possibly
    // truncated record instead of returning a different remote filename.
    ensure!(line.len() < 1023, "Possibly truncated listing record");
    let mut remaining = line;
    let mut fields = Vec::with_capacity(8);
    for _ in 0..8 {
        remaining = remaining.trim_start_matches(' ');
        let end = remaining.find(' ').context("Missing long-listing field")?;
        fields.push(&remaining[..end]);
        remaining = &remaining[end..];
    }
    let mode = fields[0].as_bytes();
    ensure!(
        mode.len() == 10 || (mode.len() == 11 && matches!(mode[10], b'+' | b'@' | b'.')),
        "Invalid mode"
    );
    ensure!(
        matches!(mode[0], b'-' | b'd' | b'l' | b'b' | b'c' | b'p' | b's'),
        "Invalid entry type"
    );
    // Windows OpenSSH masks unsupported group/other permission bits.
    let permission_end = if &mode[4..10] == b"******" { 4 } else { 10 };
    for (i, &ch) in mode.iter().enumerate().take(permission_end).skip(1) {
        let valid = match (i - 1) % 3 {
            0 => matches!(ch, b'r' | b'-'),
            1 => matches!(ch, b'w' | b'-'),
            _ => matches!(ch, b'x' | b's' | b'S' | b't' | b'T' | b'-'),
        };
        ensure!(valid, "Invalid permission bits");
    }
    let digits = |s: &str| !s.is_empty() && s.bytes().all(|c| c.is_ascii_digit());
    ensure!(fields[1] == "?" || digits(fields[1]), "Invalid link count");
    // Some OpenSSH ports resolve names even with -n. Accept ordinary named
    // owner/group tokens too, without weakening the remaining record checks.
    let identity = |s: &str| {
        !s.is_empty()
            && s.chars()
                .all(|c| c.is_ascii_alphanumeric() || "._-\\@$".contains(c))
    };
    ensure!(
        identity(fields[2]) && identity(fields[3]),
        "Invalid owner/group fields"
    );
    let size = if fields[4] == "?" {
        None
    } else {
        ensure!(digits(fields[4]), "Invalid size");
        Some(fields[4].parse::<u64>().context("Invalid size")?)
    };
    ensure!(
        [
            "Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"
        ]
        .contains(&fields[5]),
        "Invalid month"
    );
    ensure!(
        digits(fields[6]) && (1..=31).contains(&fields[6].parse::<u8>()?),
        "Invalid day"
    );
    let time = fields[7];
    if let Some((hour, minute)) = time.split_once(':') {
        ensure!(
            hour.len() == 2
                && minute.len() == 2
                && digits(hour)
                && digits(minute)
                && hour.parse::<u8>()? < 24
                && minute.parse::<u8>()? < 60,
            "Invalid time"
        );
    } else {
        ensure!(time.len() == 4 && digits(time), "Invalid year");
    }
    // Consume exactly the formatter's one separator, preserving leading,
    // trailing and repeated spaces *inside* the filename.
    let name = remaining
        .strip_prefix(' ')
        .context("Missing filename separator")?;
    let name = name.strip_prefix("./").unwrap_or(name);
    ensure!(
        !name.is_empty() && !name.contains('/') && !name.contains('\\'),
        "Missing, escaped, or non-basename filename"
    );
    // Numeric ls_file does not append a symlink target. " -> " is literal.
    Ok(DetailedRemoteEntry {
        entry: RemoteEntry {
            name: name.to_owned(),
            is_dir: mode[0] == b'd',
            size,
        },
        is_symlink: mode[0] == b'l',
        is_regular: mode[0] == b'-',
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn operands_preserve_spaces_and_quote_without_command_injection() {
        assert_eq!(remote_operand("-rf file", true).unwrap(), "\"./-rf file\"");
        assert_eq!(
            remote_operand("~/literal", false).unwrap(),
            "\"./~/literal\""
        );
        assert_eq!(
            quote_operand("a\"b\\c $() ; ! ' #", false).unwrap(),
            "\"a\\\"b\\\\c $() ; ! ' #\""
        );
        for path in ["", "bad\nrm /file", "bad\rbye", "bad\0path", "bad\tpath"] {
            assert!(remote_operand(path, true).is_err());
        }
    }

    #[test]
    fn wildcard_and_brace_escaping_matches_openssh_makeargv() {
        // Quoting itself protects these three wildcard tokens in OpenSSH.
        assert_eq!(quote_operand("*?[abc]", true).unwrap(), "\"*?[abc]\"");
        assert_eq!(
            quote_operand("{a,b}", true).unwrap(),
            "\"\"[{]\"a,b\"[}]\"\""
        );
        assert_eq!(quote_operand("{a,b}", false).unwrap(), "\"{a,b}\"");
        assert_eq!(quote_operand("\\*", true).unwrap(), "\"\\\\*\"");
        assert_eq!(quote_operand("end\\", false).unwrap(), "\"end\\\\\"");
    }

    #[test]
    fn local_paths_with_spaces_are_one_absolute_operand() {
        let quoted = local_operand(Path::new("folder with spaces/file.txt"), false).unwrap();
        assert!(quoted.starts_with('"') && quoted.ends_with('"'));
        assert!(quoted.contains("folder with spaces/file.txt"));
        assert!(local_operand(Path::new(""), false).is_err());
    }

    #[test]
    fn numeric_listing_handles_spaces_hidden_files_dates_and_symlinks() {
        let listing = "sftp> ls -lan .\r\ntotal 4\r\n\
            drwxr-xr-x    ? 1000 1000 4096 Jan  2 12:34 ./..\n\
            drwxr-xr-x    ? 1000 1000 4096 Jan  2 12:34 ./.\n\
            drwxr-xr-x    ? 1000 1000 4096 Jan  2 12:34 ./folder name\n\
            -rw-r--r--    1 1000 1000 42 Dec 31  2025 ./  file  name \n\
            lrwxrwxrwx    ? 1000 1000 7 Nov 20 12:00 ./link -> literal\n\
            -rw-------    ? 1000 1000 0 Nov 20 12:00 .hidden\n";
        let entries = parse_listing(listing).unwrap();
        assert_eq!(entries.len(), 4);
        assert_eq!(
            entries[0],
            RemoteEntry {
                name: "folder name".into(),
                is_dir: true,
                size: Some(4096)
            }
        );
        assert_eq!(entries[1].name, "  file  name ");
        assert_eq!(entries[1].size, Some(42));
        assert_eq!(entries[2].name, "link -> literal");
        assert!(!entries[2].is_dir);
        assert_eq!(entries[3].name, ".hidden");
    }

    #[test]
    fn long_listing_with_named_owner_is_supported() {
        let entries = parse_listing(
            "-rw-r--r--    ? sissy    197609          42 Nov 21 00:00 ./file name\r\n",
        )
        .unwrap();
        assert_eq!(entries[0].name, "file name");
        assert_eq!(entries[0].size, Some(42));
    }

    #[test]
    fn windows_masked_permissions_preserve_file_type_size_and_unicode_name() {
        let entries = parse_listing(
            "drwx******    ? 0        0            4096 Nov 21 01:11 .\r\n\
             drwx******    ? 0        0               0 Nov 21 01:11 folder [ab] {red,blue}\r\n\
             -rw-******    ? 0        0              17 Nov 21 01:11 文档-é.txt\r\n",
        )
        .unwrap();
        assert_eq!(entries.len(), 2);
        assert!(entries[0].is_dir);
        assert_eq!(entries[0].name, "folder [ab] {red,blue}");
        assert!(!entries[1].is_dir);
        assert_eq!(entries[1].name, "文档-é.txt");
        assert_eq!(entries[1].size, Some(17));
        assert!(parse_listing("-rw-***--- ? 0 0 17 Nov 21 01:11 invalid").is_err());
    }

    #[test]
    fn malformed_listings_never_become_fake_entries() {
        for line in [
            "permission denied",
            "Connected to host",
            "not a long listing",
            "-badmode-- ? 0 0 1 Jan 1 12:00 file",
            "-rw-r--r-- ? bad:owner group 1 Jan 1 12:00 file",
            "-rw-r--r-- ? 0 0 nope Jan 1 12:00 file",
            "-rw-r--r-- ? 0 0 1 Jan 99 12:00 file",
            "-rw-r--r-- ? 0 0 1 Jan 1 99:00 file",
            "-rw-r--r-- ? 0 0 1 Jan 1 12:00 ",
            "-rw-r--r-- ? 0 0 1 Jan 1 12:00 dir/file",
            "-rw-r--r-- ? 0 0 1 Jan 1 12:00 escaped\\012name",
        ] {
            assert!(parse_listing(line).is_err(), "{line}");
        }
        let line = "-rw-r--r-- ? 0 0 1 Jan 1 12:00 file\n";
        assert!(parse_listing(&line.repeat(2)).is_err());
        assert!(parse_listing("").unwrap().is_empty());
    }

    #[test]
    fn download_and_upload_dir_into_validate_local_paths_before_spawning() {
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("existing.txt");
        std::fs::write(&file, b"keep").unwrap();
        let host = Host {
            address: "127.0.0.1".into(),
            ..Host::default()
        };
        let client = SftpClient::new(host, crate::SshOptions::default()).with_timeouts(
            Duration::from_millis(800),
            Duration::from_millis(1500),
            Duration::from_secs(20),
        );
        assert_eq!(client.metadata_timeout, Duration::from_millis(800));
        assert_eq!(client.stall_timeout, Duration::from_millis(1500));
        assert_eq!(client.max_transfer_duration, Duration::from_secs(20));

        assert!(client.download("/remote.bin", Path::new("")).is_err());
        assert!(client.download("/remote.bin", dir.path()).is_err());
        assert!(
            client
                .download("/remote.bin", &dir.path().join("missing-parent/out.bin"))
                .is_err()
        );
        assert!(
            client
                .download("/remote.bin", &dir.path().join("trailing/"))
                .is_err()
        );
        assert!(client.upload_dir_into(&file, "/").is_err());
        assert!(client.upload_dir_into(Path::new("."), "/").is_err());

        let parts: Vec<_> = std::fs::read_dir(dir.path())
            .unwrap()
            .filter_map(|e| e.ok())
            .filter(|e| {
                e.file_name()
                    .to_string_lossy()
                    .starts_with(".qshell-download-")
            })
            .collect();
        assert!(parts.is_empty());
    }

    #[test]
    fn text_editor_payload_rejects_binary_non_utf8_and_oversized_files() {
        assert_eq!(
            validate_text_payload(b"hello\nworld", 64).unwrap(),
            "hello\nworld"
        );
        assert!(validate_text_payload(b"hello\0world", 64).is_err());
        assert!(validate_text_payload(&[0xFF, 0xFE, 0x00], 64).is_err());
        assert!(validate_text_payload(b"too long", 4).is_err());

        let host = Host {
            address: "127.0.0.1".into(),
            ..Host::default()
        };
        let client = SftpClient::new(host, crate::SshOptions::default());
        assert!(client.read_text_file("/etc/hosts", 0).is_err());
        assert!(client.read_text_file("", 1024).is_err());
        assert!(client.write_text_file("bad\npath", "hi").is_err());
    }

    #[test]
    fn remote_temp_and_backup_paths_stay_in_same_directory_and_reject_invalid() {
        let (tmp, bak) = remote_temp_and_backup_paths("/dir/sub/file.txt").unwrap();
        assert!(tmp.starts_with("/dir/sub/.nebulaterm-upload-") && tmp.ends_with(".part"));
        assert!(bak.starts_with("/dir/sub/file.txt.nebulaterm-bak-"));

        let (tmp_root, bak_root) = remote_temp_and_backup_paths("/top.bin").unwrap();
        assert!(tmp_root.starts_with("/.nebulaterm-upload-") && tmp_root.ends_with(".part"));
        assert!(bak_root.starts_with("/top.bin.nebulaterm-bak-"));

        let (tmp_rel, bak_rel) = remote_temp_and_backup_paths("plain.txt").unwrap();
        assert!(tmp_rel.starts_with(".nebulaterm-upload-") && tmp_rel.ends_with(".part"));
        assert!(bak_rel.starts_with("plain.txt.nebulaterm-bak-"));

        for bad in ["", "/", "/dir/", ".", "..", "/dir/..", "bad\nname"] {
            assert!(remote_temp_and_backup_paths(bad).is_err(), "{bad:?}");
        }
    }

    #[test]
    fn collect_local_tree_rejects_symlinks_and_reparse_points() {
        let root = tempfile::tempdir().unwrap();
        let outside = tempfile::tempdir().unwrap();
        std::fs::write(outside.path().join("secret.txt"), b"secret").unwrap();
        let src = root.path().join("src");
        std::fs::create_dir_all(&src).unwrap();
        std::fs::write(src.join("ok.txt"), b"ok").unwrap();
        let link = src.join("escape");

        #[cfg(unix)]
        std::os::unix::fs::symlink(outside.path(), &link).unwrap();
        #[cfg(windows)]
        {
            let status = std::process::Command::new("cmd")
                .args(["/C", "mklink", "/J"])
                .arg(&link)
                .arg(outside.path())
                .status()
                .unwrap();
            assert!(status.success(), "mklink /J failed");
        }

        let err =
            collect_local_tree(&src).expect_err("symlink/reparse inside tree must be rejected");
        let msg = format!("{err:#}").to_lowercase();
        assert!(msg.contains("symlink") || msg.contains("reparse"), "{msg}");
    }

    #[test]
    fn phase1_commit_never_deletes_backups_and_verified_rollback_preserves_untouched_files() {
        let items = vec![
            StagedCommitItem {
                target: "/dir/a.txt".into(),
                tmp: "/dir/.tmp-a.part".into(),
                bak: "/dir/a.txt.bak".into(),
                had_existing_file: true,
            },
            StagedCommitItem {
                target: "/dir/b-new.txt".into(),
                tmp: "/dir/.tmp-b.part".into(),
                bak: "/dir/b-new.txt.bak".into(),
                had_existing_file: false,
            },
            StagedCommitItem {
                target: "/dir/c-fail.txt".into(),
                tmp: "/dir/.tmp-c.part".into(),
                bak: "/dir/c-fail.txt.bak".into(),
                had_existing_file: true,
            },
            StagedCommitItem {
                target: "/dir/d-untouched.txt".into(),
                tmp: "/dir/.tmp-d.part".into(),
                bak: "/dir/d-untouched.txt.bak".into(),
                had_existing_file: true,
            },
        ];

        let (promote_chunks, cleanup_bak_cmds) =
            build_phase1_promote_and_cleanup_cmds(&items, 64).unwrap();
        assert_eq!(promote_chunks.len(), 1);
        let phase1 = &promote_chunks[0];
        assert!(
            phase1.iter().all(|cmd| !cmd.contains("rm ")),
            "Phase 1 must never delete any backup file: {phase1:?}"
        );
        assert_eq!(cleanup_bak_cmds.len(), 3);
        assert!(cleanup_bak_cmds.iter().all(|cmd| cmd.starts_with("rm ")));

        // 模拟 c-fail.txt 在 rename target->bak 后、rename tmp->target 时失败的远端现场
        let mut dir_names = HashMap::new();
        dir_names.insert(
            "/dir".to_owned(),
            HashSet::from([
                "a.txt".to_owned(),
                "a.txt.bak".to_owned(),
                "b-new.txt".to_owned(),
                "c-fail.txt.bak".to_owned(),
                ".tmp-c.part".to_owned(),
                "d-untouched.txt".to_owned(),
                ".tmp-d.part".to_owned(),
            ]),
        );

        let plan = build_verified_rollback_plan(&items, &dir_names).unwrap();
        assert_eq!(
            plan.iter().map(|(t, _)| t.as_str()).collect::<Vec<_>>(),
            vec![
                "/dir/d-untouched.txt",
                "/dir/c-fail.txt",
                "/dir/b-new.txt",
                "/dir/a.txt",
            ]
        );
        // d-untouched.txt 绝不能被删除，仅清理 .tmp-d.part
        assert_eq!(plan[0].1.len(), 1);
        assert!(plan[0].1[0].contains(".tmp-d.part"));
        assert!(!plan[0].1[0].contains("d-untouched.txt"));

        // c-fail.txt：从 .bak 恢复原件并清理 .tmp-c.part
        assert_eq!(plan[1].1.len(), 2);
        assert!(plan[1].1[0].starts_with("rename ") && plan[1].1[0].contains("c-fail.txt.bak"));
        assert!(plan[1].1[1].starts_with("rm ") && plan[1].1[1].contains(".tmp-c.part"));

        // b-new.txt：新文件回滚删除
        assert_eq!(plan[2].1.len(), 1);
        assert!(plan[2].1[0].starts_with("rm ") && plan[2].1[0].contains("b-new.txt"));

        // a.txt：先删新落位的 a.txt，再从 a.txt.bak 恢复原件
        assert_eq!(plan[3].1.len(), 2);
        assert!(plan[3].1[0].starts_with("rm ") && plan[3].1[0].contains("a.txt"));
        assert!(plan[3].1[1].starts_with("rename ") && plan[3].1[1].contains("a.txt.bak"));
    }
}
