#[path = "editor.rs"]
pub mod editor;

use crate::{icons::AppIcon, shell::Workspace, theme, widgets::*};
use core_model::i18n::{Lang, tr};
use gpui::{prelude::*, *};
use gpui_component::input::{Input, InputState};
use ssh_transport::{AskpassSecret, RemoteEntry, SftpClient};
use std::{
    path::PathBuf,
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
        mpsc::{self, Receiver},
    },
};

/// 绑定到已加载远端目录与异步任务结果的具体主机连接配置，避免编辑主机后对旧目录列表误操作。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SftpHostBinding {
    pub id: String,
    pub address: String,
    pub port: u16,
    pub username: String,
    pub identity_file: Option<PathBuf>,
    pub jump_host: Option<String>,
}

impl SftpHostBinding {
    pub fn from_host(host: &core_model::Host) -> Self {
        Self {
            id: host.id.clone(),
            address: host.address.clone(),
            port: host.port,
            username: host.username.clone(),
            identity_file: host.identity_file.clone(),
            jump_host: host.jump_host.clone(),
        }
    }
}

#[derive(Clone)]
struct LocalEntry {
    name: String,
    path: PathBuf,
    is_dir: bool,
    size: u64,
}

enum SftpJobOutcome {
    List(anyhow::Result<Vec<RemoteEntry>>),
    Action {
        action: anyhow::Result<()>,
        refresh: Option<anyhow::Result<Vec<RemoteEntry>>>,
        changes_remote: bool,
    },
}

struct FileResult {
    outcome: SftpJobOutcome,
    host_binding: SftpHostBinding,
    path: String,
    operation: String,
}

struct JobResult {
    job_id: u64,
    result: FileResult,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum JobStatus {
    Queued,
    Running,
    Done,
    DoneWithRefreshIssue,
    Failed,
    Cancelled,
}

impl JobStatus {
    #[allow(dead_code)]
    fn label(self) -> &'static str {
        match self {
            Self::Queued => "queued",
            Self::Running => "working...",
            Self::Done => "completed",
            Self::DoneWithRefreshIssue => "completed (refresh issue)",
            Self::Failed => "failed",
            Self::Cancelled => "cancelled",
        }
    }

    fn display_label(self, lang: Lang) -> &'static str {
        match self {
            Self::Queued => tr(lang, "files.job_queued"),
            Self::Running => tr(lang, "files.job_running"),
            Self::Done => tr(lang, "files.job_done"),
            Self::DoneWithRefreshIssue => tr(lang, "files.job_done_refresh_issue"),
            Self::Failed => tr(lang, "files.job_failed"),
            Self::Cancelled => tr(lang, "files.job_cancelled"),
        }
    }

    fn color(self) -> gpui::Hsla {
        match self {
            Self::Queued => theme::muted(),
            Self::Running => theme::accent(),
            Self::Done => theme::green(),
            Self::DoneWithRefreshIssue => theme::amber(),
            Self::Failed => theme::red(),
            Self::Cancelled => theme::amber(),
        }
    }

    fn finished(self) -> bool {
        matches!(
            self,
            Self::Done | Self::DoneWithRefreshIssue | Self::Failed | Self::Cancelled
        )
    }
}

type SftpRunFn = Box<dyn FnOnce(&SftpClient) -> anyhow::Result<()> + Send>;

enum JobAction {
    List,
    Transfer {
        changes_remote: bool,
        run: SftpRunFn,
    },
}

struct TransferJob {
    id: u64,
    label: String,
    status: JobStatus,
    detail: String,
    cancel: Arc<AtomicBool>,
    host: core_model::Host,
    path: String,
    action: Option<JobAction>,
}

#[derive(PartialEq)]
struct SftpTarget {
    host: core_model::Host,
    path: String,
}

pub struct FilesState {
    host_id: Option<String>,
    remote_path: Entity<InputState>,
    local_path: PathBuf,
    local_entries: Vec<LocalEntry>,
    remote_entries: Vec<RemoteEntry>,
    selected_local: Option<usize>,
    selected_remote: Option<usize>,
    name: Entity<InputState>,
    loaded_remote_path: String,
    loaded_host: Option<SftpHostBinding>,
    status: String,
    rx: Option<Receiver<JobResult>>,
    queue: Vec<TransferJob>,
    next_job: u64,
    pub editor: Option<editor::RemoteFileEditor>,
    pub(crate) editor_seq: u64,
}

impl FilesState {
    pub fn new(lang: Lang, window: &mut Window, cx: &mut App) -> Self {
        let local_path = std::env::var_os("USERPROFILE")
            .or_else(|| std::env::var_os("HOME"))
            .map(PathBuf::from)
            .unwrap_or_else(|| PathBuf::from("."));
        let mut state = Self {
            host_id: None,
            remote_path: input(".", tr(lang, "files.remote_dir_placeholder"), window, cx),
            local_path,
            local_entries: Vec::new(),
            remote_entries: Vec::new(),
            selected_local: None,
            selected_remote: None,
            name: input("", tr(lang, "files.new_name_placeholder"), window, cx),
            loaded_remote_path: String::new(),
            loaded_host: None,
            status: tr(lang, "files.initial_status").into(),
            rx: None,
            queue: Vec::new(),
            next_job: 0,
            editor: None,
            editor_seq: 0,
        };
        if let Err(error) = state.refresh_local() {
            state.status = error.to_string();
        }
        state
    }

    pub fn active_transfer_count(&self) -> usize {
        let queued_or_running = self
            .queue
            .iter()
            .filter(|job| !job.status.finished())
            .count();
        let editor_io = usize::from(
            self.editor
                .as_ref()
                .is_some_and(|editor| editor.loading || editor.saving),
        );
        queued_or_running.max(usize::from(self.rx.is_some())) + editor_io
    }

    pub fn set_language(&mut self, lang: Lang, window: &mut Window, cx: &mut App) {
        let remote_ph = tr(lang, "files.remote_dir_placeholder").to_owned();
        let name_ph = tr(lang, "files.new_name_placeholder").to_owned();
        self.remote_path
            .update(cx, |s, cx| s.set_placeholder(remote_ph, window, cx));
        self.name
            .update(cx, |s, cx| s.set_placeholder(name_ph, window, cx));
        if self.status == tr(Lang::En, "files.initial_status")
            || self.status == tr(Lang::Zh, "files.initial_status")
        {
            self.status = tr(lang, "files.initial_status").into();
        }
    }

    fn refresh_local(&mut self) -> anyhow::Result<()> {
        let mut entries = Vec::new();
        for entry in std::fs::read_dir(&self.local_path)? {
            let entry = entry?;
            let metadata = entry.metadata()?;
            entries.push(LocalEntry {
                name: entry.file_name().to_string_lossy().into_owned(),
                path: entry.path(),
                is_dir: metadata.is_dir(),
                size: metadata.len(),
            });
        }
        entries.sort_by(|a, b| {
            b.is_dir
                .cmp(&a.is_dir)
                .then_with(|| a.name.to_lowercase().cmp(&b.name.to_lowercase()))
        });
        self.local_entries = entries;
        self.selected_local = None;
        Ok(())
    }
}

fn remote_join(parent: &str, name: &str) -> String {
    format!("{}/{}", parent.trim_end_matches('/'), name)
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct DroppedUploadPlan {
    local_path: PathBuf,
    name: String,
    is_dir: bool,
    remote_target: String,
}

fn plan_dropped_uploads(paths: &[PathBuf], remote_dir: &str) -> Vec<DroppedUploadPlan> {
    let mut plans = Vec::new();
    for path in paths {
        let Some(name) = path
            .file_name()
            .map(|n| n.to_string_lossy().into_owned())
            .filter(|n| !n.is_empty() && !n.contains(['/', '\\', '\n', '\r', '\0']))
        else {
            continue;
        };
        if path.is_dir() {
            plans.push(DroppedUploadPlan {
                local_path: path.clone(),
                name,
                is_dir: true,
                remote_target: remote_dir.to_owned(),
            });
        } else if path.is_file() {
            let remote_target = remote_join(remote_dir, &name);
            plans.push(DroppedUploadPlan {
                local_path: path.clone(),
                name,
                is_dir: false,
                remote_target,
            });
        }
    }
    plans
}

pub(crate) fn load_host_askpass(
    store: &workspace_store::Store,
    host_id: &str,
) -> anyhow::Result<Option<AskpassSecret>> {
    match store.load_host_password(host_id)? {
        Some(pw) if !pw.is_empty() => Ok(Some(AskpassSecret::new(pw)?)),
        _ => Ok(None),
    }
}

fn is_cancelled_error(error: &anyhow::Error) -> bool {
    format!("{error:#}")
        .to_ascii_lowercase()
        .contains("cancelled")
}

struct FileViewState<'a> {
    host_id: &'a Option<String>,
    hosts: &'a [core_model::Host],
    remote_entries: &'a mut Vec<RemoteEntry>,
    loaded_remote_path: &'a mut String,
    loaded_host: &'a mut Option<SftpHostBinding>,
    selected_remote: &'a mut Option<usize>,
    status: &'a mut String,
}

/// 将异步 SFTP 结果拆分为主操作与目录刷新状态，统一更新队列、视图缓存与审计结果。
fn apply_file_result_for_lang(
    queue: &mut [TransferJob],
    job_id: u64,
    view: FileViewState<'_>,
    result: FileResult,
    lang: Lang,
) -> (&'static str, bool) {
    let selected_matches = view
        .host_id
        .as_ref()
        .and_then(|id| view.hosts.iter().find(|host| &host.id == id))
        .is_some_and(|host| SftpHostBinding::from_host(host) == result.host_binding);
    let job = queue.iter_mut().find(|job| job.id == job_id);

    match result.outcome {
        SftpJobOutcome::List(Ok(entries)) => {
            if let Some(job) = job {
                job.status = JobStatus::Done;
                job.detail.clear();
            }
            if selected_matches {
                *view.remote_entries = entries;
                *view.loaded_remote_path = result.path;
                *view.loaded_host = Some(result.host_binding);
                *view.selected_remote = None;
                *view.status = match lang {
                    Lang::Zh => format!(
                        "{} 已完成 · 共 {} 项",
                        result.operation,
                        view.remote_entries.len()
                    ),
                    Lang::En => format!(
                        "{} completed · {} entries",
                        result.operation,
                        view.remote_entries.len()
                    ),
                };
            } else {
                *view.selected_remote = None;
                *view.status = match lang {
                    Lang::Zh => format!(
                        "{} 已完成，但当前主机已切换，旧目录列表已忽略",
                        result.operation
                    ),
                    Lang::En => format!(
                        "{} completed for an outdated host; directory listing discarded",
                        result.operation
                    ),
                };
            }
            ("completed", true)
        }
        SftpJobOutcome::List(Err(error)) => {
            if is_cancelled_error(&error) {
                if let Some(job) = job {
                    job.status = JobStatus::Cancelled;
                    job.detail = match lang {
                        Lang::Zh => "已被用户中止，后台传输进程已终止。".into(),
                        Lang::En => "Stopped by user; the process tree was terminated.".into(),
                    };
                }
                *view.status = match lang {
                    Lang::Zh => format!("{} 已取消", result.operation),
                    Lang::En => format!("{} cancelled", result.operation),
                };
                ("cancelled", false)
            } else {
                if let Some(job) = job {
                    job.status = JobStatus::Failed;
                    job.detail = format!("{error:#}");
                }
                *view.status = match lang {
                    Lang::Zh => format!("{} 失败：{error:#}", result.operation),
                    Lang::En => format!("{} failed: {error:#}", result.operation),
                };
                ("failed", false)
            }
        }
        SftpJobOutcome::Action {
            action: Ok(()),
            refresh: Some(Ok(entries)),
            ..
        } => {
            if let Some(job) = job {
                job.status = JobStatus::Done;
                job.detail.clear();
            }
            if selected_matches {
                *view.remote_entries = entries;
                *view.loaded_remote_path = result.path;
                *view.loaded_host = Some(result.host_binding);
                *view.selected_remote = None;
                *view.status = match lang {
                    Lang::Zh => format!(
                        "{} 已完成 · 共 {} 项",
                        result.operation,
                        view.remote_entries.len()
                    ),
                    Lang::En => format!(
                        "{} completed · {} entries",
                        result.operation,
                        view.remote_entries.len()
                    ),
                };
            } else {
                *view.selected_remote = None;
                *view.status = match lang {
                    Lang::Zh => format!(
                        "{} 已完成 · 所选主机已切换，目录列表未覆盖",
                        result.operation
                    ),
                    Lang::En => format!(
                        "{} completed · remote listing discarded because selected host changed",
                        result.operation
                    ),
                };
            }
            ("completed", true)
        }
        SftpJobOutcome::Action {
            action: Ok(()),
            refresh: Some(Err(refresh_err)),
            changes_remote,
        } => {
            let refresh_cancelled = is_cancelled_error(&refresh_err);
            let audit_outcome = if refresh_cancelled {
                "completed; refresh cancelled"
            } else {
                "completed; refresh failed"
            };
            if let Some(job) = job {
                job.status = JobStatus::DoneWithRefreshIssue;
                job.detail = if refresh_cancelled {
                    match lang {
                        Lang::Zh => "操作已完成；目录刷新已取消".into(),
                        Lang::En => "completed; refresh cancelled".into(),
                    }
                } else {
                    match lang {
                        Lang::Zh => format!("操作已完成；目录刷新失败：{refresh_err:#}"),
                        Lang::En => format!("completed; refresh failed: {refresh_err:#}"),
                    }
                };
            }
            *view.status = if refresh_cancelled {
                match lang {
                    Lang::Zh => format!("{} 已完成；目录刷新已取消", result.operation),
                    Lang::En => format!("{} completed; refresh cancelled", result.operation),
                }
            } else {
                match lang {
                    Lang::Zh => {
                        format!("{} 已完成；目录刷新失败：{refresh_err:#}", result.operation)
                    }
                    Lang::En => format!(
                        "{} completed; refresh failed: {refresh_err:#}",
                        result.operation
                    ),
                }
            };
            if changes_remote {
                view.remote_entries.clear();
                view.loaded_remote_path.clear();
                *view.loaded_host = None;
                *view.selected_remote = None;
            }
            (audit_outcome, true)
        }
        SftpJobOutcome::Action {
            action: Ok(()),
            refresh: None,
            changes_remote,
        } => {
            if let Some(job) = job {
                job.status = JobStatus::Done;
                job.detail.clear();
            }
            *view.status = match lang {
                Lang::Zh => format!("{} 已完成", result.operation),
                Lang::En => format!("{} completed", result.operation),
            };
            if changes_remote {
                view.remote_entries.clear();
                view.loaded_remote_path.clear();
                *view.loaded_host = None;
                *view.selected_remote = None;
            }
            ("completed", true)
        }
        SftpJobOutcome::Action {
            action: Err(error), ..
        } => {
            if is_cancelled_error(&error) {
                if let Some(job) = job {
                    job.status = JobStatus::Cancelled;
                    job.detail = match lang {
                        Lang::Zh => "已被用户中止，后台传输进程已终止。".into(),
                        Lang::En => "Stopped by user; the process tree was terminated.".into(),
                    };
                }
                *view.status = match lang {
                    Lang::Zh => format!("{} 已取消", result.operation),
                    Lang::En => format!("{} cancelled", result.operation),
                };
                ("cancelled", false)
            } else {
                if let Some(job) = job {
                    job.status = JobStatus::Failed;
                    job.detail = format!("{error:#}");
                }
                *view.status = match lang {
                    Lang::Zh => format!("{} 失败：{error:#}", result.operation),
                    Lang::En => format!("{} failed: {error:#}", result.operation),
                };
                ("failed", false)
            }
        }
    }
}

#[allow(dead_code)]
fn apply_file_result(
    queue: &mut [TransferJob],
    job_id: u64,
    view: FileViewState<'_>,
    result: FileResult,
) -> (&'static str, bool) {
    apply_file_result_for_lang(queue, job_id, view, result, Lang::En)
}

/// 同步已加载的 SFTP 主机绑定与当前工作区主机列表；配置变化或删除时清除过期列表并取消失效队列任务。
#[allow(clippy::too_many_arguments)]
fn sync_sftp_host_state_for_lang(
    hosts: &[core_model::Host],
    host_id: &mut Option<String>,
    loaded_host: &mut Option<SftpHostBinding>,
    loaded_remote_path: &mut String,
    remote_entries: &mut Vec<RemoteEntry>,
    selected_remote: &mut Option<usize>,
    queue: &mut [TransferJob],
    status: &mut String,
    lang: Lang,
) {
    let mut invalidated = false;
    if let Some(binding) = loaded_host.as_ref() {
        let still_matches = hosts
            .iter()
            .any(|host| SftpHostBinding::from_host(host) == *binding)
            && host_id.as_ref() == Some(&binding.id);
        if !still_matches {
            remote_entries.clear();
            *loaded_host = None;
            loaded_remote_path.clear();
            *selected_remote = None;
            invalidated = true;
        }
    }
    let mut removed_selected = false;
    if let Some(selected_id) = host_id.as_ref()
        && !hosts.iter().any(|host| &host.id == selected_id)
    {
        *host_id = None;
        removed_selected = true;
    }
    for job in queue.iter_mut() {
        if job.status == JobStatus::Queued && !hosts.iter().any(|host| host.id == job.host.id) {
            job.status = JobStatus::Cancelled;
            job.detail = match lang {
                Lang::Zh => "任务启动前目标主机已被删除。".into(),
                Lang::En => "Host was removed before start.".into(),
            };
        }
    }
    if removed_selected {
        *status = match lang {
            Lang::Zh => "当前选中的 SFTP 主机已被移除，请选择其他主机并重新加载。".into(),
            Lang::En => "Selected SFTP host was removed. Choose another host and reload.".into(),
        };
    } else if invalidated {
        *status = match lang {
            Lang::Zh => "主机连接配置已变更，请重新加载远程目录后再访问文件。".into(),
            Lang::En => {
                "Host configuration changed. Reload the remote directory before accessing files."
                    .into()
            }
        };
    }
}

#[allow(clippy::too_many_arguments, dead_code)]
fn sync_sftp_host_state(
    hosts: &[core_model::Host],
    host_id: &mut Option<String>,
    loaded_host: &mut Option<SftpHostBinding>,
    loaded_remote_path: &mut String,
    remote_entries: &mut Vec<RemoteEntry>,
    selected_remote: &mut Option<usize>,
    queue: &mut [TransferJob],
    status: &mut String,
) {
    sync_sftp_host_state_for_lang(
        hosts,
        host_id,
        loaded_host,
        loaded_remote_path,
        remote_entries,
        selected_remote,
        queue,
        status,
        Lang::En,
    );
}

impl Workspace {
    pub fn host_askpass(&self, host: &core_model::Host) -> anyhow::Result<Option<AskpassSecret>> {
        load_host_askpass(&self.store, &host.id)
    }

    pub(crate) fn refresh_current_remote_if_matching(
        &mut self,
        host: &core_model::Host,
        saved_remote_path: &str,
        cx: &mut Context<Self>,
    ) {
        let matches = self.files.loaded_host.as_ref() == Some(&SftpHostBinding::from_host(host))
            && !self.files.loaded_remote_path.is_empty()
            && saved_remote_path.starts_with(&self.files.loaded_remote_path);
        if matches && !self.running_job() {
            self.run_sftp_list(cx);
        }
    }

    pub fn sync_sftp_host_config(&mut self) {
        let lang = self.lang();
        sync_sftp_host_state_for_lang(
            &self.data.hosts,
            &mut self.files.host_id,
            &mut self.files.loaded_host,
            &mut self.files.loaded_remote_path,
            &mut self.files.remote_entries,
            &mut self.files.selected_remote,
            &mut self.files.queue,
            &mut self.files.status,
            lang,
        );
    }

    /// 将文件管理面板绑定到当前活跃的 SSH 会话主机；若主机变化或尚未加载远端目录则自动刷新。
    pub(crate) fn bind_files_to_active_session(
        &mut self,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        self.sync_sftp_host_config();
        let active_sftp_host = self
            .active_session
            .and_then(|idx| self.sessions.get(idx))
            .and_then(|tab| tab.host.as_ref())
            .filter(|host| host.protocol.supports_sftp())
            .cloned();
        let Some(host) = active_sftp_host else {
            return;
        };
        if !self.data.hosts.iter().any(|item| item.id == host.id) {
            return;
        }
        let target_binding = SftpHostBinding::from_host(&host);
        let host_changed = self.files.host_id.as_deref() != Some(host.id.as_str());
        if host_changed {
            if self.running_job() {
                return;
            }
            self.files.host_id = Some(host.id);
            self.files.remote_entries.clear();
            self.files.loaded_host = None;
            self.files.loaded_remote_path.clear();
            self.files.selected_remote = None;
            self.files
                .remote_path
                .update(cx, |state, cx| state.set_value(".", window, cx));
        } else if self.files.remote_path.read(cx).value().trim().is_empty() {
            self.files
                .remote_path
                .update(cx, |state, cx| state.set_value(".", window, cx));
        }
        if self.files.loaded_host.as_ref() != Some(&target_binding) && !self.running_job() {
            self.run_sftp_list(cx);
        }
    }

    pub fn poll_files(&mut self, cx: &mut Context<Self>) {
        if let Some(job_result) = self.files.rx.as_ref().and_then(|rx| rx.try_recv().ok()) {
            let lang = self.lang();
            self.files.rx = None;
            let result = job_result.result;
            let host_id = result.host_binding.id.clone();
            let operation = result.operation.clone();
            let (audit_outcome, refresh_local) = apply_file_result_for_lang(
                &mut self.files.queue,
                job_result.job_id,
                FileViewState {
                    host_id: &self.files.host_id,
                    hosts: &self.data.hosts,
                    remote_entries: &mut self.files.remote_entries,
                    loaded_remote_path: &mut self.files.loaded_remote_path,
                    loaded_host: &mut self.files.loaded_host,
                    selected_remote: &mut self.files.selected_remote,
                    status: &mut self.files.status,
                },
                result,
                lang,
            );
            if refresh_local && let Err(error) = self.files.refresh_local() {
                self.files.status.push_str(&match lang {
                    Lang::Zh => format!(" · 本地目录刷新失败：{error}"),
                    Lang::En => format!(" · Local refresh failed: {error}"),
                });
            }
            self.record(Some(host_id), "sftp", &operation, audit_outcome);
            self.sync_sftp_host_config();
            self.pump_queue(cx);
            cx.notify();
        }
    }

    fn running_job(&self) -> bool {
        self.files
            .queue
            .iter()
            .any(|job| job.status == JobStatus::Running)
    }

    fn pump_queue(&mut self, cx: &mut Context<Self>) {
        if self.files.rx.is_some() {
            return;
        }
        let lang = self.lang();
        let Some(job) = self
            .files
            .queue
            .iter_mut()
            .find(|job| job.status == JobStatus::Queued)
        else {
            return;
        };
        let job_id = job.id;
        let cancel = job.cancel.clone();
        let operation = job.label.clone();
        let host = job.host.clone();
        let host_binding = SftpHostBinding::from_host(&host);
        let path = job.path.clone();
        let askpass = match load_host_askpass(&self.store, &host.id) {
            Ok(secret) => secret,
            Err(error) => {
                let detail = crate::hosts::format_vault_error(lang, &error);
                job.status = JobStatus::Failed;
                job.detail = match lang {
                    Lang::Zh => format!("读取已保存密码失败：{detail}"),
                    Lang::En => format!("Failed to load saved password: {detail}"),
                };
                self.files.status = match lang {
                    Lang::Zh => format!("{operation} 失败：{detail}"),
                    Lang::En => format!("{operation} failed: {detail}"),
                };
                self.record(Some(host.id), "sftp", &operation, "failed");
                self.pump_queue(cx);
                cx.notify();
                return;
            }
        };
        job.status = JobStatus::Running;
        let action = job.action.take().unwrap_or(JobAction::List);
        let (tx, rx) = mpsc::channel();
        self.files.rx = Some(rx);
        self.files.status = format!(
            "{operation} · {} · {}",
            host.label,
            tr(lang, "files.job_running")
        );
        let options = self.transport_options();
        std::thread::spawn(move || {
            let client = SftpClient::new(host, options)
                .with_optional_askpass(askpass)
                .cancellable(cancel.clone());
            let outcome = match action {
                JobAction::List => SftpJobOutcome::List(client.list(&path)),
                JobAction::Transfer {
                    changes_remote,
                    run,
                } => match run(&client) {
                    Ok(()) => {
                        let refresh = if cancel.load(Ordering::Acquire) {
                            Some(Err(anyhow::anyhow!("SFTP operation cancelled")))
                        } else {
                            Some(client.list(&path))
                        };
                        SftpJobOutcome::Action {
                            action: Ok(()),
                            refresh,
                            changes_remote,
                        }
                    }
                    Err(error) => SftpJobOutcome::Action {
                        action: Err(error),
                        refresh: None,
                        changes_remote,
                    },
                },
            };
            let _ = tx.send(JobResult {
                job_id,
                result: FileResult {
                    outcome,
                    host_binding,
                    path,
                    operation,
                },
            });
        });
        cx.notify();
    }

    fn enqueue_sftp(&mut self, operation: String, action: JobAction, cx: &mut Context<Self>) {
        let lang = self.lang();
        let Some(host) = self
            .files
            .host_id
            .as_ref()
            .and_then(|id| self.data.hosts.iter().find(|host| &host.id == id))
            .cloned()
        else {
            self.message(tr(lang, "files.select_host_first"), true, cx);
            return;
        };
        let path = self.files.remote_path.read(cx).value().to_string();
        if path.trim().is_empty() {
            self.message(tr(lang, "files.enter_remote_dir"), true, cx);
            return;
        }
        self.files.next_job += 1;
        self.files.queue.push(TransferJob {
            id: self.files.next_job,
            label: operation,
            status: JobStatus::Queued,
            detail: String::new(),
            cancel: Arc::new(AtomicBool::new(false)),
            host,
            path,
            action: Some(action),
        });
        self.pump_queue(cx);
    }

    fn run_sftp_list(&mut self, cx: &mut Context<Self>) {
        let label = match self.lang() {
            Lang::Zh => "列出远程目录",
            Lang::En => "List directory",
        };
        self.enqueue_sftp(label.into(), JobAction::List, cx);
    }

    fn run_sftp(
        &mut self,
        operation: String,
        changes_remote: bool,
        action: impl FnOnce(&SftpClient) -> anyhow::Result<()> + Send + 'static,
        cx: &mut Context<Self>,
    ) {
        self.enqueue_sftp(
            operation,
            JobAction::Transfer {
                changes_remote,
                run: Box::new(action),
            },
            cx,
        );
    }

    fn remote_ready(&mut self, cx: &mut Context<Self>) -> Option<SftpTarget> {
        let lang = self.lang();
        let Some(host) = self
            .files
            .host_id
            .as_ref()
            .and_then(|id| self.data.hosts.iter().find(|host| &host.id == id))
            .cloned()
        else {
            self.message(tr(lang, "files.select_host_first"), true, cx);
            return None;
        };
        if self.files.loaded_host.as_ref() != Some(&SftpHostBinding::from_host(&host))
            || self.files.loaded_remote_path != self.files.remote_path.read(cx).value().as_str()
        {
            self.message(tr(lang, "files.wait_directory_load"), true, cx);
            None
        } else {
            Some(SftpTarget {
                host,
                path: self.files.loaded_remote_path.clone(),
            })
        }
    }

    fn sftp_target_ready(&mut self, target: &SftpTarget, cx: &mut Context<Self>) -> bool {
        let lang = self.lang();
        let Some(current) = self.remote_ready(cx) else {
            return false;
        };
        // A different, fully loaded directory must not inherit an earlier confirmation.
        if current != *target {
            self.message(tr(lang, "files.host_changed_retry"), true, cx);
            false
        } else {
            true
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn confirm_transfer(
        &mut self,
        target: SftpTarget,
        operation: String,
        changes_remote: bool,
        description: &str,
        action: impl FnOnce(&SftpClient) -> anyhow::Result<()> + Send + 'static,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        if !self.sftp_target_ready(&target, cx) {
            return;
        }
        let lang = self.lang();
        let host_prefix = match lang {
            Lang::Zh => "目标主机",
            Lang::En => "Host",
        };
        let description = format!(
            "{host_prefix}: {} · {}:{}\n\n{description}",
            target.host.label,
            target.host.destination(),
            target.host.port
        );
        let confirmed = confirm_dialog(lang, window, cx, &description);
        cx.spawn_in(window, async move |this, cx| {
            if confirmed.await {
                let _ = this.update(cx, |this, cx| {
                    if this.sftp_target_ready(&target, cx) {
                        this.run_sftp(operation, changes_remote, action, cx);
                    }
                });
            }
        })
        .detach();
    }

    fn upload_file(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let lang = self.lang();
        let Some(target) = self.remote_ready(cx) else {
            return;
        };
        let Some(entry) = self
            .files
            .selected_local
            .and_then(|i| self.files.local_entries.get(i))
            .cloned()
        else {
            self.message(tr(lang, "files.select_local_first"), true, cx);
            return;
        };
        if entry.is_dir {
            let remote = remote_join(&target.path, &entry.name);
            let remote_parent = target.path.clone();
            let op = match lang {
                Lang::Zh => format!("上传文件夹 {}", entry.name),
                Lang::En => format!("Upload folder {}", entry.name),
            };
            let desc = match lang {
                Lang::Zh => format!(
                    "确定将本地目录 {} 及其全部子目录递归上传到远程路径 {}？已存在的同名文件将被覆盖。",
                    entry.path.display(),
                    remote
                ),
                Lang::En => format!(
                    "Recursively upload {} including all subfolders to {} on the selected host? Existing destination files will be overwritten.",
                    entry.path.display(),
                    remote
                ),
            };
            self.confirm_transfer(
                target,
                op,
                true,
                &desc,
                move |client| client.upload_dir_into(&entry.path, &remote_parent),
                window,
                cx,
            );
            return;
        }
        let remote = remote_join(&target.path, &entry.name);
        let op = match lang {
            Lang::Zh => format!("上传 {}", entry.name),
            Lang::En => format!("Upload {}", entry.name),
        };
        let desc = match lang {
            Lang::Zh => format!(
                "确定将本地文件 {} 上传到远程路径 {}？已存在的同名文件将被覆盖。",
                entry.path.display(),
                remote
            ),
            Lang::En => format!(
                "Upload {} to {} on the selected host? An existing destination file will be overwritten.",
                entry.path.display(),
                remote
            ),
        };
        self.confirm_transfer(
            target,
            op,
            true,
            &desc,
            move |client| client.upload(&entry.path, &remote),
            window,
            cx,
        );
    }

    fn download_file(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let lang = self.lang();
        let Some(target) = self.remote_ready(cx) else {
            return;
        };
        let Some(entry) = self
            .files
            .selected_remote
            .and_then(|i| self.files.remote_entries.get(i))
        else {
            self.message(tr(lang, "files.select_remote_first"), true, cx);
            return;
        };
        if entry.is_dir {
            let name = entry.name.clone();
            let remote = remote_join(&target.path, &name);
            let operation = match lang {
                Lang::Zh => format!("下载文件夹 {name}"),
                Lang::En => format!("Download folder {name}"),
            };
            let selected = pick_path(cx, tr(lang, "files.download_dest_prompt"), true);
            cx.spawn_in(window, async move |this, cx| match selected.await {
                Ok(Some(local)) => {
                    let _ = this.update_in(cx, |this, window, cx| {
                        let desc = match this.lang() {
                            Lang::Zh => format!(
                                "确定将远程目录 {remote} 递归下载到本地目录 {}？将在目标目录中创建 {name} 子目录，已存在的文件可能被覆盖。",
                                local.display()
                            ),
                            Lang::En => format!(
                                "Recursively download {remote} into {}? A subfolder named {name} will be created and existing destination files may be overwritten.",
                                local.display()
                            ),
                        };
                        this.confirm_transfer(
                            target,
                            operation,
                            false,
                            &desc,
                            move |client| client.download_tree(&remote, &local),
                            window,
                            cx,
                        );
                    });
                }
                Ok(None) => {}
                Err(error) => {
                    let _ = this.update(cx, |this, cx| {
                        let lang = this.lang();
                        this.message(
                            match lang {
                                Lang::Zh => format!("选择下载保存目录失败：{error:#}"),
                                Lang::En => format!("Could not choose a download destination: {error:#}"),
                            },
                            true,
                            cx,
                        );
                    });
                }
            })
            .detach();
            return;
        }
        let name = entry.name.clone();
        let remote = remote_join(&target.path, &name);
        let operation = match lang {
            Lang::Zh => format!("下载 {name}"),
            Lang::En => format!("Download {name}"),
        };
        let selected = save_path(cx, &self.files.local_path, &name);
        cx.spawn_in(window, async move |this, cx| {
            match selected.await {
                Ok(Some(local)) => {
                    let _ = this.update_in(cx, |this, window, cx| {
                        let desc = match this.lang() {
                            Lang::Zh => format!(
                                "确定从所选主机下载 {remote} 到本地路径 {}？已存在的同名文件将被覆盖。",
                                local.display()
                            ),
                            Lang::En => format!(
                                "Download {remote} from the selected host to {}? An existing destination file will be overwritten.",
                                local.display()
                            ),
                        };
                        this.confirm_transfer(
                            target,
                            operation,
                            false,
                            &desc,
                            move |client| client.download(&remote, &local),
                            window,
                            cx,
                        );
                    });
                }
                Ok(None) => {}
                Err(error) => {
                    let _ = this.update(cx, |this, cx| {
                        let lang = this.lang();
                        this.message(
                            match lang {
                                Lang::Zh => format!("选择下载保存路径失败：{error:#}"),
                                Lang::En => format!("Could not choose a download destination: {error:#}"),
                            },
                            true,
                            cx,
                        );
                    });
                }
            }
        }).detach();
    }

    fn modify_remote(
        &mut self,
        rename: bool,
        delete: bool,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        let lang = self.lang();
        let Some(target) = self.remote_ready(cx) else {
            return;
        };
        let name = self.files.name.read(cx).value().to_string();
        if !delete
            && (name.trim().is_empty()
                || name.contains(['/', '\\', '\n', '\r', '\0'])
                || matches!(name.as_str(), "." | ".."))
        {
            self.message(tr(lang, "files.enter_valid_name"), true, cx);
            return;
        }
        let destination = remote_join(&target.path, &name);
        if rename || delete {
            let Some(entry) = self
                .files
                .selected_remote
                .and_then(|i| self.files.remote_entries.get(i))
            else {
                self.message(tr(lang, "files.select_remote_item"), true, cx);
                return;
            };
            let source = remote_join(&target.path, &entry.name);
            let is_dir = entry.is_dir;
            if delete {
                let op = match lang {
                    Lang::Zh => format!("删除 {source}"),
                    Lang::En => format!("Remove {source}"),
                };
                let desc = match lang {
                    Lang::Zh => format!("确定从远程主机永久删除 {source}？（若是目录须为空目录）"),
                    Lang::En => format!(
                        "Permanently remove {source} from the remote host? Directories must be empty."
                    ),
                };
                self.confirm_transfer(
                    target,
                    op,
                    true,
                    &desc,
                    move |client| client.remove(&source, is_dir),
                    window,
                    cx,
                );
            } else {
                let op = match lang {
                    Lang::Zh => format!("重命名 {source}"),
                    Lang::En => format!("Rename {source}"),
                };
                let desc = match lang {
                    Lang::Zh => format!("确定在远程主机上将 {source} 重命名为 {destination}？"),
                    Lang::En => format!("Rename {source} to {destination} on the remote host?"),
                };
                self.confirm_transfer(
                    target,
                    op,
                    true,
                    &desc,
                    move |client| client.rename(&source, &destination),
                    window,
                    cx,
                );
            }
        } else {
            let op = match lang {
                Lang::Zh => format!("创建目录 {destination}"),
                Lang::En => format!("Create {destination}"),
            };
            let desc = match lang {
                Lang::Zh => format!("确定在远程主机上创建目录 {destination}？"),
                Lang::En => format!("Create directory {destination} on the remote host?"),
            };
            self.confirm_transfer(
                target,
                op,
                true,
                &desc,
                move |client| client.mkdir(&destination),
                window,
                cx,
            );
        }
    }

    fn choose_local_folder(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let lang = self.lang();
        let selected = pick_path(cx, tr(lang, "files.choose_folder_prompt"), true);
        cx.spawn_in(window, async move |this, cx| match selected.await {
            Ok(Some(path)) => {
                let _ = this.update(cx, |this, cx| {
                    this.files.local_path = path;
                    if let Err(error) = this.files.refresh_local() {
                        this.message(error.to_string(), true, cx);
                    }
                    cx.notify();
                });
            }
            Ok(None) => {}
            Err(error) => {
                let _ = this.update(cx, |this, cx| {
                    let lang = this.lang();
                    this.message(
                        match lang {
                            Lang::Zh => format!("选择本地文件夹失败：{error:#}"),
                            Lang::En => format!("Could not choose a local folder: {error:#}"),
                        },
                        true,
                        cx,
                    );
                });
            }
        })
        .detach();
    }

    fn handle_external_drop(&mut self, paths: &[PathBuf], cx: &mut Context<Self>) {
        let lang = self.lang();
        let Some(target) = self.remote_ready(cx) else {
            return;
        };
        let plans = plan_dropped_uploads(paths, &target.path);
        if plans.is_empty() {
            self.message(tr(lang, "files.no_valid_drop"), true, cx);
            return;
        }
        let count = plans.len();
        for plan in plans {
            let local_path = plan.local_path;
            let remote_target = plan.remote_target;
            if plan.is_dir {
                let op = match lang {
                    Lang::Zh => format!("上传文件夹 {}", plan.name),
                    Lang::En => format!("Upload folder {}", plan.name),
                };
                self.run_sftp(
                    op,
                    true,
                    move |client| client.upload_dir_into(&local_path, &remote_target),
                    cx,
                );
            } else {
                let op = match lang {
                    Lang::Zh => format!("上传 {}", plan.name),
                    Lang::En => format!("Upload {}", plan.name),
                };
                self.run_sftp(
                    op,
                    true,
                    move |client| client.upload(&local_path, &remote_target),
                    cx,
                );
            }
        }
        self.files.status = match lang {
            Lang::Zh => format!(
                "已将 {count} 个拖入条目加入上传队列，目标路径：{}",
                target.path
            ),
            Lang::En => format!(
                "Queued {count} dropped item(s) for upload to {}",
                target.path
            ),
        };
        cx.notify();
    }

    pub fn render_files(&mut self, _: &mut Window, cx: &mut Context<Self>) -> Div {
        self.sync_sftp_host_config();
        let lang = self.lang();
        let sftp_hosts: Vec<_> = self
            .data
            .hosts
            .iter()
            .filter(|host| host.protocol.supports_sftp())
            .cloned()
            .collect();

        let table_header = |col_name: &str, col_size: &str, col_action: &str| {
            div()
                .h(px(30.))
                .flex_shrink_0()
                .flex()
                .items_center()
                .gap_2()
                .px_3()
                .bg(theme::sidebar())
                .border_b_1()
                .border_color(theme::border())
                .text_xs()
                .font_weight(FontWeight::MEDIUM)
                .text_color(theme::muted())
                .child(div().flex_1().min_w_0().child(col_name.to_owned()))
                .child(
                    div()
                        .w(px(88.))
                        .flex_shrink_0()
                        .text_right()
                        .child(col_size.to_owned()),
                )
                .child(
                    div()
                        .w(px(84.))
                        .flex_shrink_0()
                        .text_right()
                        .child(col_action.to_owned()),
                )
        };

        div()
            .relative()
            .flex()
            .flex_col()
            .size_full()
            .child(
                div()
                    .px_6()
                    .py_5()
                    .border_b_1()
                    .border_color(theme::border())
                    .child(page_header(
                        AppIcon::FolderOpen,
                        tr(lang, "files.title").to_owned(),
                        tr(lang, "files.subtitle").to_owned(),
                    )),
            )
            .when(!sftp_hosts.is_empty(), |root| {
                root.child(
                    div().px_6().py_3().flex().flex_wrap().gap_2().children(
                        sftp_hosts.iter().enumerate().map(|(index, host)| {
                            let id = host.id.clone();
                            let active = self.files.host_id.as_ref() == Some(&host.id);
                            select_chip_with_icon(
                                ("sftp-host", index),
                                Some(AppIcon::Server),
                                host.label.clone(),
                                active,
                            )
                            .on_click(cx.listener(move |this, _, _, cx| {
                                if !this.running_job() {
                                    this.files.host_id = Some(id.clone());
                                    this.files.remote_entries.clear();
                                    this.files.loaded_host = None;
                                    this.files.loaded_remote_path.clear();
                                    this.files.selected_remote = None;
                                    cx.notify();
                                }
                            }))
                        }),
                    ),
                )
            })
            .when(sftp_hosts.is_empty(), |body| {
                body.child(empty_with_icon(
                    AppIcon::Server,
                    tr(lang, "files.no_ssh_hosts").to_owned(),
                    tr(lang, "files.no_ssh_hosts_detail").to_owned(),
                ))
            })
            .child(
                div()
                    .flex()
                    .flex_1()
                    .min_h_0()
                    .border_t_1()
                    .border_color(theme::border())
                    .child(
                        div()
                            .w(relative(0.5))
                            .flex()
                            .flex_col()
                            .min_w_0()
                            .child(
                                div()
                                    .p_4()
                                    .flex()
                                    .flex_col()
                                    .gap_2p5()
                                    .border_b_1()
                                    .border_color(theme::border())
                                    .child(
                                        div()
                                            .h(px(32.))
                                            .flex()
                                            .items_center()
                                            .justify_between()
                                            .gap_2()
                                            .child(icon_badge(
                                                AppIcon::HardDrive,
                                                tr(lang, "files.local_pane").to_owned(),
                                                theme::muted(),
                                            ))
                                            .child(
                                                div()
                                                    .flex()
                                                    .items_center()
                                                    .gap_1p5()
                                                    .child(
                                                        compact_icon_button(
                                                            "local-parent",
                                                            AppIcon::FolderUp,
                                                            tr(lang, "files.parent_dir").to_owned(),
                                                        )
                                                        .on_click(cx.listener(|this, _, _, cx| {
                                                            if let Some(parent) = this.files.local_path.parent() {
                                                                this.files.local_path = parent.to_path_buf();
                                                                if let Err(error) = this.files.refresh_local() {
                                                                    this.message(error.to_string(), true, cx);
                                                                }
                                                                cx.notify();
                                                            }
                                                        })),
                                                    )
                                                    .child(
                                                        compact_icon_button(
                                                            "choose-local-folder",
                                                            AppIcon::FolderOpen,
                                                            tr(lang, "files.choose_folder").to_owned(),
                                                        )
                                                        .on_click(cx.listener(|this, _, window, cx| {
                                                            this.choose_local_folder(window, cx)
                                                        })),
                                                    ),
                                            ),
                                    )
                                    .child(
                                        div()
                                            .h(px(34.))
                                            .px_3()
                                            .rounded_md()
                                            .bg(theme::panel())
                                            .border_1()
                                            .border_color(theme::border())
                                            .flex()
                                            .items_center()
                                            .child(
                                                div()
                                                    .text_xs()
                                                    .font_family("Consolas")
                                                    .text_color(theme::text())
                                                    .truncate()
                                                    .child(
                                                        self.files
                                                            .local_path
                                                            .to_string_lossy()
                                                            .into_owned(),
                                                    ),
                                            ),
                                    ),
                            )
                            .child(table_header(
                                tr(lang, "files.col_name"),
                                tr(lang, "files.col_size"),
                                tr(lang, "files.col_action"),
                            ))
                            .child(
                                div()
                                    .id("local-files-scroll")
                                    .overflow_y_scroll()
                                    .flex_1()
                                    .min_h_0()
                                    .children(self.files.local_entries.iter().enumerate().map(
                                        |(index, entry)| {
                                            let path = entry.path.clone();
                                            let is_dir = entry.is_dir;
                                            let selected = self.files.selected_local == Some(index);
                                            div()
                                                .id(("local-file", index))
                                                .h(px(38.))
                                                .flex()
                                                .items_center()
                                                .gap_2()
                                                .px_3()
                                                .border_b_1()
                                                .border_color(theme::subtle_border())
                                                .cursor_pointer()
                                                .bg(if selected {
                                                    theme::elevated()
                                                } else {
                                                    theme::background()
                                                })
                                                .hover(|s| s.bg(theme::panel()))
                                                .child(
                                                    div()
                                                        .flex_shrink_0()
                                                        .text_color(if is_dir {
                                                            theme::accent()
                                                        } else {
                                                            theme::muted()
                                                        })
                                                        .child(crate::icons::icon(
                                                            if is_dir {
                                                                AppIcon::Folder
                                                            } else {
                                                                AppIcon::File
                                                            },
                                                            15.,
                                                        )),
                                                )
                                                .child(
                                                    div()
                                                        .flex_1()
                                                        .min_w_0()
                                                        .truncate()
                                                        .text_sm()
                                                        .child(entry.name.clone()),
                                                )
                                                .child(
                                                    div()
                                                        .w(px(88.))
                                                        .flex_shrink_0()
                                                        .text_right()
                                                        .text_xs()
                                                        .text_color(theme::muted())
                                                        .child(if is_dir {
                                                            tr(lang, "files.folder_type").to_owned()
                                                        } else {
                                                            editor::format_byte_size(entry.size as usize)
                                                        }),
                                                )
                                                .child(
                                                    div()
                                                        .w(px(84.))
                                                        .flex_shrink_0()
                                                        .flex()
                                                        .justify_end()
                                                        .when(is_dir, |cell| {
                                                            cell.child(
                                                                compact_icon_button(
                                                                    ("local-open", index),
                                                                    AppIcon::FolderOpen,
                                                                    tr(lang, "common.open").to_owned(),
                                                                )
                                                                .on_click(cx.listener(
                                                                    move |this, _, _, cx| {
                                                                        cx.stop_propagation();
                                                                        this.files.local_path = path.clone();
                                                                        if let Err(error) =
                                                                            this.files.refresh_local()
                                                                        {
                                                                            this.message(
                                                                                error.to_string(),
                                                                                true,
                                                                                cx,
                                                                            );
                                                                        }
                                                                        cx.notify();
                                                                    },
                                                                )),
                                                            )
                                                        }),
                                                )
                                                .on_click(cx.listener(move |this, _, _, cx| {
                                                    this.files.selected_local = Some(index);
                                                    cx.notify();
                                                }))
                                        },
                                    )),
                            ),
                    )
                    .child(
                        div()
                            .id("remote-drop-zone")
                            .w(relative(0.5))
                            .flex()
                            .flex_col()
                            .min_w_0()
                            .border_l_1()
                            .border_color(theme::border())
                            .drag_over::<ExternalPaths>(|style, _, _, _| {
                                style
                                    .border_2()
                                    .border_color(theme::accent())
                                    .bg(theme::elevated())
                            })
                            .on_drop(cx.listener(|this, paths: &ExternalPaths, _, cx| {
                                this.handle_external_drop(paths.paths(), cx);
                            }))
                            .child(
                                div()
                                    .p_4()
                                    .flex()
                                    .flex_col()
                                    .gap_2p5()
                                    .border_b_1()
                                    .border_color(theme::border())
                                    .child(
                                        div()
                                            .h(px(32.))
                                            .flex()
                                            .items_center()
                                            .justify_between()
                                            .gap_2()
                                            .child(icon_badge(
                                                AppIcon::Server,
                                                tr(lang, "files.remote_pane").to_owned(),
                                                theme::accent(),
                                            ))
                                            .child(
                                                div()
                                                    .flex_1()
                                                    .min_w_0()
                                                    .truncate()
                                                    .text_right()
                                                    .text_xs()
                                                    .text_color(theme::muted())
                                                    .child(tr(lang, "files.drop_hint").to_owned()),
                                            )
                                            .child(
                                                compact_icon_button(
                                                    "remote-parent",
                                                    AppIcon::FolderUp,
                                                    tr(lang, "files.parent_dir").to_owned(),
                                                )
                                                .on_click(cx.listener(
                                                    |this, _, window, cx| {
                                                        if this.running_job() {
                                                            return;
                                                        }
                                                        let current =
                                                            this.files.remote_path.read(cx).value().to_string();
                                                        let parent = if current == "/" {
                                                            "/".into()
                                                        } else {
                                                            remote_join(&current, "..")
                                                        };
                                                        this.files.remote_path.update(cx, |state, cx| {
                                                            state.set_value(parent, window, cx)
                                                        });
                                                        this.run_sftp_list(cx);
                                                    },
                                                )),
                                            ),
                                    )
                                    .child(
                                        div()
                                            .h(px(34.))
                                            .flex()
                                            .items_center()
                                            .gap_2()
                                            .child(
                                                div()
                                                    .flex()
                                                    .flex_1()
                                                    .min_w_0()
                                                    .child(
                                                        Input::new(&self.files.remote_path)
                                                            .flex_1()
                                                            .min_w_0(),
                                                    ),
                                            )
                                            .child(
                                                primary_icon_button(
                                                    "remote-go",
                                                    AppIcon::ArrowRight,
                                                    tr(lang, "common.go").to_owned(),
                                                )
                                                .on_click(cx.listener(|this, _, _, cx| {
                                                    this.run_sftp_list(cx)
                                                })),
                                            ),
                                    ),
                            )
                            .child(table_header(
                                tr(lang, "files.col_name"),
                                tr(lang, "files.col_size"),
                                tr(lang, "files.col_action"),
                            ))
                            .child(
                                div()
                                    .id("remote-files-scroll")
                                    .overflow_y_scroll()
                                    .flex_1()
                                    .min_h_0()
                                    .children(self.files.remote_entries.iter().enumerate().map(
                                        |(index, entry)| {
                                            let path =
                                                remote_join(&self.files.loaded_remote_path, &entry.name);
                                            let edit_path = path.clone();
                                            let edit_label = tr(lang, "files.edit_file").to_owned();
                                            let open_label = tr(lang, "common.open").to_owned();
                                            let selected = self.files.selected_remote == Some(index);
                                            div()
                                                .id(("remote-file", index))
                                                .h(px(38.))
                                                .flex()
                                                .items_center()
                                                .gap_2()
                                                .px_3()
                                                .border_b_1()
                                                .border_color(theme::subtle_border())
                                                .cursor_pointer()
                                                .bg(if selected {
                                                    theme::elevated()
                                                } else {
                                                    theme::background()
                                                })
                                                .hover(|s| s.bg(theme::panel()))
                                                .child(
                                                    div()
                                                        .flex_shrink_0()
                                                        .text_color(if entry.is_dir {
                                                            theme::accent()
                                                        } else {
                                                            theme::muted()
                                                        })
                                                        .child(crate::icons::icon(
                                                            if entry.is_dir {
                                                                AppIcon::Folder
                                                            } else {
                                                                AppIcon::File
                                                            },
                                                            15.,
                                                        )),
                                                )
                                                .child(
                                                    div()
                                                        .flex_1()
                                                        .min_w_0()
                                                        .truncate()
                                                        .text_sm()
                                                        .child(entry.name.clone()),
                                                )
                                                .child(
                                                    div()
                                                        .w(px(88.))
                                                        .flex_shrink_0()
                                                        .text_right()
                                                        .text_xs()
                                                        .text_color(theme::muted())
                                                        .child(if entry.is_dir {
                                                            tr(lang, "files.folder_type").to_owned()
                                                        } else {
                                                            entry
                                                                .size
                                                                .map(|size| {
                                                                    editor::format_byte_size(
                                                                        size as usize,
                                                                    )
                                                                })
                                                                .unwrap_or_default()
                                                        }),
                                                )
                                                .child(
                                                    div()
                                                        .w(px(84.))
                                                        .flex_shrink_0()
                                                        .flex()
                                                        .justify_end()
                                                        .when(!entry.is_dir, |cell| {
                                                            cell.child(
                                                                compact_icon_button(
                                                                    ("remote-edit", index),
                                                                    AppIcon::FileCode,
                                                                    edit_label,
                                                                )
                                                                .on_click(cx.listener(
                                                                    move |this, _, window, cx| {
                                                                        cx.stop_propagation();
                                                                        if let Some(target) =
                                                                            this.remote_ready(cx)
                                                                        {
                                                                            this.open_remote_file_editor(
                                                                                target.host,
                                                                                edit_path.clone(),
                                                                                window,
                                                                                cx,
                                                                            );
                                                                        }
                                                                    },
                                                                )),
                                                            )
                                                        })
                                                        .when(entry.is_dir, |cell| {
                                                            cell.child(
                                                                compact_icon_button(
                                                                    ("remote-open", index),
                                                                    AppIcon::FolderOpen,
                                                                    open_label,
                                                                )
                                                                .on_click(cx.listener(
                                                                    move |this, _, window, cx| {
                                                                        cx.stop_propagation();
                                                                        if this.running_job() {
                                                                            return;
                                                                        }
                                                                        this.files.remote_path.update(
                                                                            cx,
                                                                            |state, cx| {
                                                                                state.set_value(
                                                                                    path.clone(),
                                                                                    window,
                                                                                    cx,
                                                                                )
                                                                            },
                                                                        );
                                                                        this.run_sftp_list(cx);
                                                                    },
                                                                )),
                                                            )
                                                        }),
                                                )
                                                .on_click(cx.listener(move |this, _, _, cx| {
                                                    this.files.selected_remote = Some(index);
                                                    cx.notify();
                                                }))
                                        },
                                    )),
                            ),
                    ),
            )
            .child(
                div()
                    .p_4()
                    .flex()
                    .flex_col()
                    .gap_2p5()
                    .bg(theme::sidebar())
                    .border_t_1()
                    .border_color(theme::border())
                    .child(
                        div()
                            .flex()
                            .flex_wrap()
                            .items_center()
                            .gap_2()
                            .child(
                                primary_icon_button(
                                    "upload-file",
                                    AppIcon::Upload,
                                    tr(lang, "files.upload").to_owned(),
                                )
                                .on_click(cx.listener(|this, _, window, cx| {
                                    this.upload_file(window, cx)
                                })),
                            )
                            .child(
                                icon_button(
                                    "download-file",
                                    AppIcon::Download,
                                    tr(lang, "files.download").to_owned(),
                                )
                                .on_click(cx.listener(|this, _, window, cx| {
                                    this.download_file(window, cx)
                                })),
                            )
                            .child(div().w(px(1.)).h(px(20.)).mx_1().bg(theme::border()))
                            .child(
                                div()
                                    .w(px(190.))
                                    .flex()
                                    .child(Input::new(&self.files.name).flex_1().min_w_0()),
                            )
                            .child(
                                icon_button(
                                    "remote-mkdir",
                                    AppIcon::FolderPlus,
                                    tr(lang, "files.new_folder").to_owned(),
                                )
                                .on_click(cx.listener(|this, _, window, cx| {
                                    this.modify_remote(false, false, window, cx)
                                })),
                            )
                            .child(
                                icon_button(
                                    "remote-rename",
                                    AppIcon::Pencil,
                                    tr(lang, "files.rename").to_owned(),
                                )
                                .on_click(cx.listener(|this, _, window, cx| {
                                    this.modify_remote(true, false, window, cx)
                                })),
                            )
                            .child(
                                danger_icon_button(
                                    "remote-delete",
                                    AppIcon::Trash2,
                                    tr(lang, "files.delete").to_owned(),
                                )
                                .on_click(cx.listener(|this, _, window, cx| {
                                    this.modify_remote(false, true, window, cx)
                                })),
                            ),
                    )
                    .when(!self.files.queue.is_empty(), |body| {
                        body.child(self.render_transfer_queue(cx))
                    })
                    .child(
                        div()
                            .text_xs()
                            .text_color(theme::muted())
                            .child(self.files.status.clone()),
                    ),
            )
            .when_some(self.files.editor.as_ref(), |body, editor| {
                body.child(self.render_remote_file_editor(editor, cx))
            })
    }

    fn render_transfer_queue(&self, cx: &mut Context<Self>) -> Div {
        let lang = self.lang();
        let rows = self.files.queue.iter().enumerate().map(|(index, job)| {
            let id = job.id;
            let cancellable = matches!(job.status, JobStatus::Queued | JobStatus::Running);
            div()
                .flex()
                .items_center()
                .gap_2()
                .px_2p5()
                .py_1p5()
                .rounded_md()
                .bg(theme::panel())
                .border_1()
                .border_color(theme::subtle_border())
                .child(
                    div()
                        .flex_1()
                        .min_w_0()
                        .truncate()
                        .text_xs()
                        .child(job.label.clone()),
                )
                .child(badge(job.status.display_label(lang), job.status.color()))
                .when(!job.detail.is_empty(), |row| {
                    row.child(
                        div()
                            .text_xs()
                            .text_color(theme::muted())
                            .max_w(px(260.))
                            .truncate()
                            .child(job.detail.clone()),
                    )
                })
                .when(cancellable, |row| {
                    row.child(
                        compact_icon_button(
                            ("cancel-transfer", index),
                            AppIcon::Close,
                            tr(lang, "common.cancel").to_owned(),
                        )
                        .on_click(cx.listener(move |this, _, _, cx| {
                            let lang = this.lang();
                            if let Some(job) = this.files.queue.iter_mut().find(|job| job.id == id)
                            {
                                match job.status {
                                    JobStatus::Queued => {
                                        job.status = JobStatus::Cancelled;
                                        job.detail = match lang {
                                            Lang::Zh => "在启动前从队列中移除。".into(),
                                            Lang::En => "Removed from queue before start.".into(),
                                        };
                                    }
                                    JobStatus::Running => {
                                        job.cancel.store(true, Ordering::Release);
                                    }
                                    _ => {}
                                }
                            }
                            cx.notify();
                        })),
                    )
                })
        });
        div()
            .flex()
            .flex_col()
            .gap_1p5()
            .child(
                div()
                    .flex()
                    .items_center()
                    .justify_between()
                    .child(
                        div()
                            .text_xs()
                            .font_weight(FontWeight::MEDIUM)
                            .text_color(theme::muted())
                            .child(format!(
                                "{} · {}",
                                tr(lang, "files.transfers_title"),
                                self.files.queue.len()
                            )),
                    )
                    .child(
                        compact_icon_button(
                            "clear-finished-transfers",
                            AppIcon::Trash2,
                            tr(lang, "files.clear_finished").to_owned(),
                        )
                        .on_click(cx.listener(|this, _, _, cx| {
                            this.files.queue.retain(|job| !job.status.finished());
                            cx.notify();
                        })),
                    ),
            )
            .child(
                div()
                    .id("transfer-queue")
                    .max_h(px(132.))
                    .overflow_y_scroll()
                    .flex()
                    .flex_col()
                    .gap_1()
                    .children(rows),
            )
    }
}

#[cfg(test)]
mod tests {
    use super::{
        FileResult, FileViewState, JobStatus, SftpHostBinding, SftpJobOutcome, TransferJob,
        apply_file_result, load_host_askpass, plan_dropped_uploads, sync_sftp_host_state,
    };
    use core_model::Host;
    use ssh_transport::RemoteEntry;
    use std::{
        path::PathBuf,
        prelude::v1::test,
        sync::{Arc, atomic::AtomicBool},
    };
    use workspace_store::Store;

    fn sample_host() -> Host {
        Host {
            id: "host-1".into(),
            label: "Alpha".into(),
            address: "10.0.0.10".into(),
            port: 22,
            username: "deploy".into(),
            group: "Prod".into(),
            tags: vec!["web".into()],
            identity_file: Some(PathBuf::from("C:\\keys\\id_ed25519")),
            jump_host: Some("jump@bastion:22".into()),
            favorite: false,
            ..Host::default()
        }
    }

    fn make_job(id: u64, host: Host, status: JobStatus) -> TransferJob {
        TransferJob {
            id,
            label: format!("Job {id}"),
            status,
            detail: String::new(),
            cancel: Arc::new(AtomicBool::new(false)),
            host,
            path: "/srv".into(),
            action: None,
        }
    }

    #[test]
    fn host_binding_detects_connection_field_changes() {
        let base = sample_host();
        let binding = SftpHostBinding::from_host(&base);

        let mut cosmetic = base.clone();
        cosmetic.label = "Renamed".into();
        cosmetic.group = "Other".into();
        cosmetic.favorite = true;
        assert_eq!(SftpHostBinding::from_host(&cosmetic), binding);

        let mut addr = base.clone();
        addr.address = "10.0.0.11".into();
        assert_ne!(SftpHostBinding::from_host(&addr), binding);

        let mut port = base.clone();
        port.port = 2222;
        assert_ne!(SftpHostBinding::from_host(&port), binding);

        let mut user = base.clone();
        user.username = "root".into();
        assert_ne!(SftpHostBinding::from_host(&user), binding);

        let mut key = base.clone();
        key.identity_file = Some(PathBuf::from("C:\\keys\\other"));
        assert_ne!(SftpHostBinding::from_host(&key), binding);

        let mut jump = base;
        jump.jump_host = None;
        assert_ne!(SftpHostBinding::from_host(&jump), binding);
    }

    #[test]
    fn action_and_refresh_outcomes_are_reported_consistently() {
        let host = sample_host();
        let hosts = vec![host.clone()];
        let host_id = Some(host.id.clone());
        let binding = SftpHostBinding::from_host(&host);

        // 1. Action(Ok, Err(failed)) 且会改动远端内容（上传）
        let mut queue = vec![make_job(1, host.clone(), JobStatus::Running)];
        let mut remote_entries = vec![RemoteEntry {
            name: "old.txt".into(),
            is_dir: false,
            size: Some(12),
        }];
        let mut loaded_remote_path = "/srv".to_string();
        let mut loaded_host = Some(binding.clone());
        let mut selected_remote = Some(0);
        let mut status = String::new();
        let (audit, refresh_local) = apply_file_result(
            &mut queue,
            1,
            FileViewState {
                host_id: &host_id,
                hosts: &hosts,
                remote_entries: &mut remote_entries,
                loaded_remote_path: &mut loaded_remote_path,
                loaded_host: &mut loaded_host,
                selected_remote: &mut selected_remote,
                status: &mut status,
            },
            FileResult {
                outcome: SftpJobOutcome::Action {
                    action: Ok(()),
                    refresh: Some(Err(anyhow::anyhow!("listing timed out"))),
                    changes_remote: true,
                },
                host_binding: binding.clone(),
                path: "/srv".into(),
                operation: "Upload report.txt".into(),
            },
        );
        assert_eq!(queue[0].status, JobStatus::DoneWithRefreshIssue);
        assert!(queue[0].status.finished());
        assert_eq!(queue[0].status.label(), "completed (refresh issue)");
        assert!(queue[0].detail.contains("completed; refresh failed"));
        assert!(status.contains("completed; refresh failed"));
        assert_eq!(audit, "completed; refresh failed");
        assert!(refresh_local);
        assert!(loaded_host.is_none());
        assert!(selected_remote.is_none());
        assert!(remote_entries.is_empty());

        // 2. Action(Ok, Err(cancelled)) 且不改动远端内容（下载）
        let mut queue = vec![make_job(2, host.clone(), JobStatus::Running)];
        let mut remote_entries = vec![RemoteEntry {
            name: "keep.txt".into(),
            is_dir: false,
            size: Some(34),
        }];
        let mut loaded_remote_path = "/srv".to_string();
        let mut loaded_host = Some(binding.clone());
        let mut selected_remote = Some(0);
        let mut status = String::new();
        let (audit, refresh_local) = apply_file_result(
            &mut queue,
            2,
            FileViewState {
                host_id: &host_id,
                hosts: &hosts,
                remote_entries: &mut remote_entries,
                loaded_remote_path: &mut loaded_remote_path,
                loaded_host: &mut loaded_host,
                selected_remote: &mut selected_remote,
                status: &mut status,
            },
            FileResult {
                outcome: SftpJobOutcome::Action {
                    action: Ok(()),
                    refresh: Some(Err(anyhow::anyhow!("SFTP operation cancelled"))),
                    changes_remote: false,
                },
                host_binding: binding.clone(),
                path: "/srv".into(),
                operation: "Download keep.txt".into(),
            },
        );
        assert_eq!(queue[0].status, JobStatus::DoneWithRefreshIssue);
        assert!(queue[0].status.finished());
        assert_eq!(queue[0].detail, "completed; refresh cancelled");
        assert!(status.contains("completed; refresh cancelled"));
        assert_eq!(audit, "completed; refresh cancelled");
        assert!(refresh_local);
        assert_eq!(loaded_host.as_ref(), Some(&binding));

        // 3. Action(Err(failed), None)
        let mut queue = vec![make_job(3, host.clone(), JobStatus::Running)];
        let (audit, refresh_local) = apply_file_result(
            &mut queue,
            3,
            FileViewState {
                host_id: &host_id,
                hosts: &hosts,
                remote_entries: &mut remote_entries,
                loaded_remote_path: &mut loaded_remote_path,
                loaded_host: &mut loaded_host,
                selected_remote: &mut selected_remote,
                status: &mut status,
            },
            FileResult {
                outcome: SftpJobOutcome::Action {
                    action: Err(anyhow::anyhow!("permission denied")),
                    refresh: None,
                    changes_remote: true,
                },
                host_binding: binding.clone(),
                path: "/srv".into(),
                operation: "Upload secret.txt".into(),
            },
        );
        assert_eq!(queue[0].status, JobStatus::Failed);
        assert_eq!(queue[0].detail, "permission denied");
        assert!(status.contains("failed: permission denied"));
        assert_eq!(audit, "failed");
        assert!(!refresh_local);

        // 4. Action(Err(cancelled), None)
        let mut queue = vec![make_job(4, host, JobStatus::Running)];
        let (audit, refresh_local) = apply_file_result(
            &mut queue,
            4,
            FileViewState {
                host_id: &host_id,
                hosts: &hosts,
                remote_entries: &mut remote_entries,
                loaded_remote_path: &mut loaded_remote_path,
                loaded_host: &mut loaded_host,
                selected_remote: &mut selected_remote,
                status: &mut status,
            },
            FileResult {
                outcome: SftpJobOutcome::Action {
                    action: Err(anyhow::anyhow!("SFTP operation cancelled")),
                    refresh: None,
                    changes_remote: false,
                },
                host_binding: binding,
                path: "/srv".into(),
                operation: "Download big.bin".into(),
            },
        );
        assert_eq!(queue[0].status, JobStatus::Cancelled);
        assert_eq!(
            queue[0].detail,
            "Stopped by user; the process tree was terminated."
        );
        assert_eq!(status, "Download big.bin cancelled");
        assert_eq!(audit, "cancelled");
        assert!(!refresh_local);
    }

    #[test]
    fn stale_results_are_discarded_and_host_edits_invalidate_loaded_view() {
        let original = sample_host();
        let old_binding = SftpHostBinding::from_host(&original);
        let mut edited = original.clone();
        edited.address = "10.0.0.99".into();

        // 主机地址被修改后，异步返回的旧主机目录结果必须被丢弃
        let mut queue = vec![make_job(1, original.clone(), JobStatus::Running)];
        let hosts = vec![edited.clone()];
        let mut host_id = Some(edited.id.clone());
        let mut remote_entries = Vec::new();
        let mut loaded_remote_path = String::new();
        let mut loaded_host = None;
        let mut selected_remote = Some(0);
        let mut status = String::new();
        let (audit, _) = apply_file_result(
            &mut queue,
            1,
            FileViewState {
                host_id: &host_id,
                hosts: &hosts,
                remote_entries: &mut remote_entries,
                loaded_remote_path: &mut loaded_remote_path,
                loaded_host: &mut loaded_host,
                selected_remote: &mut selected_remote,
                status: &mut status,
            },
            FileResult {
                outcome: SftpJobOutcome::List(Ok(vec![RemoteEntry {
                    name: "stale.txt".into(),
                    is_dir: false,
                    size: Some(1),
                }])),
                host_binding: old_binding.clone(),
                path: "/srv".into(),
                operation: "List directory".into(),
            },
        );
        assert_eq!(audit, "completed");
        assert!(remote_entries.is_empty());
        assert!(loaded_host.is_none());
        assert!(selected_remote.is_none());

        // sync_sftp_host_state 在主机配置变更时清空旧列表
        loaded_host = Some(old_binding);
        loaded_remote_path = "/srv".into();
        remote_entries.push(RemoteEntry {
            name: "old.txt".into(),
            is_dir: false,
            size: Some(10),
        });
        selected_remote = Some(0);
        let mut queue = vec![make_job(2, original, JobStatus::Queued)];
        sync_sftp_host_state(
            &hosts,
            &mut host_id,
            &mut loaded_host,
            &mut loaded_remote_path,
            &mut remote_entries,
            &mut selected_remote,
            &mut queue,
            &mut status,
        );
        assert!(loaded_host.is_none());
        assert!(remote_entries.is_empty());
        assert!(loaded_remote_path.is_empty());
        assert!(selected_remote.is_none());
        assert_eq!(host_id.as_deref(), Some("host-1"));

        // 删除主机时清空 host_id 并取消该主机的排队任务
        sync_sftp_host_state(
            &[],
            &mut host_id,
            &mut loaded_host,
            &mut loaded_remote_path,
            &mut remote_entries,
            &mut selected_remote,
            &mut queue,
            &mut status,
        );
        assert!(host_id.is_none());
        assert_eq!(queue[0].status, JobStatus::Cancelled);
    }

    #[test]
    fn plans_dropped_files_and_directories_and_loads_host_askpass() {
        let dir = std::env::temp_dir().join(format!("qshell-drop-test-{}", core_model::new_id()));
        let sub = dir.join("bundle");
        std::fs::create_dir_all(&sub).unwrap();
        let file = dir.join("notes.txt");
        std::fs::write(&file, b"hello").unwrap();
        let missing = dir.join("missing.txt");

        let plans = plan_dropped_uploads(&[file.clone(), sub.clone(), missing], "/srv/app/");
        assert_eq!(plans.len(), 2);
        assert!(!plans[0].is_dir);
        assert_eq!(plans[0].name, "notes.txt");
        assert_eq!(plans[0].remote_target, "/srv/app/notes.txt");
        assert!(plans[1].is_dir);
        assert_eq!(plans[1].name, "bundle");
        assert_eq!(plans[1].remote_target, "/srv/app/");

        let _ = std::fs::remove_dir_all(&dir);

        let store = {
            let store = Store::memory().unwrap();
            #[cfg(not(windows))]
            let store = {
                use std::sync::{Arc, Mutex};
                use workspace_store::{KeyLookup, MasterKey, MasterKeyProvider};
                #[derive(Default)]
                struct TestKeyring(Mutex<Option<MasterKey>>);
                impl MasterKeyProvider for TestKeyring {
                    fn load_key(&self) -> anyhow::Result<KeyLookup> {
                        Ok(self
                            .0
                            .lock()
                            .unwrap()
                            .clone()
                            .map_or(KeyLookup::NotFound, KeyLookup::Found))
                    }
                    fn store_key(&self, key: &MasterKey) -> anyhow::Result<()> {
                        *self.0.lock().unwrap() = Some(key.clone());
                        Ok(())
                    }
                }
                store.with_key_provider(Arc::new(TestKeyring::default()))
            };
            store
        };
        assert!(load_host_askpass(&store, "host-1").unwrap().is_none());
        store.save_host_password("host-1", "s3cr3t").unwrap();
        let secret = load_host_askpass(&store, "host-1").unwrap().unwrap();
        assert_eq!(secret.as_bytes(), b"s3cr3t");
    }
}
