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

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum JobKind {
    List,
    Transfer,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct PendingFileBind {
    pub host_id: String,
    pub host_label: String,
    pub expected_binding: SftpHostBinding,
    /// true 表示由活跃终端自动绑定触发（需核对会话快照）；false 表示用户手动点击主机标签。
    pub from_active_session: bool,
}

#[derive(Debug, Clone, PartialEq)]
pub(crate) enum FileBindUnavailableReason {
    ConfigDrifted {
        session_snapshot: Box<core_model::Host>,
        current_host: Box<core_model::Host>,
    },
    ProtocolChanged {
        session_snapshot: Box<core_model::Host>,
        current_protocol: core_model::HostProtocol,
    },
    HostDeleted {
        session_snapshot: Box<core_model::Host>,
    },
}

#[derive(Debug, Clone, PartialEq, Default)]
pub(crate) enum FileBindState {
    #[default]
    Idle,
    PendingBind(PendingFileBind),
    Bound(SftpHostBinding),
    Unavailable(Box<FileBindUnavailableReason>),
}

#[derive(Debug, Clone, PartialEq)]
pub(crate) enum SessionFileBindCheck {
    Matched(Box<core_model::Host>),
    Unavailable(Box<FileBindUnavailableReason>),
}

/// 完整比对会话建立时快照与主机库最新记录的 SFTP 绑定与协议支持；仅允许非连接元数据变更自动通过。
pub(crate) fn evaluate_session_file_binding(
    session_host: &core_model::Host,
    current_hosts: &[core_model::Host],
) -> SessionFileBindCheck {
    let Some(current) = current_hosts.iter().find(|item| item.id == session_host.id) else {
        return SessionFileBindCheck::Unavailable(Box::new(
            FileBindUnavailableReason::HostDeleted {
                session_snapshot: Box::new(session_host.clone()),
            },
        ));
    };
    if !current.protocol.supports_sftp() {
        return SessionFileBindCheck::Unavailable(Box::new(
            FileBindUnavailableReason::ProtocolChanged {
                session_snapshot: Box::new(session_host.clone()),
                current_protocol: current.protocol,
            },
        ));
    }
    if SftpHostBinding::from_host(current) != SftpHostBinding::from_host(session_host) {
        return SessionFileBindCheck::Unavailable(Box::new(
            FileBindUnavailableReason::ConfigDrifted {
                session_snapshot: Box::new(session_host.clone()),
                current_host: Box::new(current.clone()),
            },
        ));
    }
    SessionFileBindCheck::Matched(Box::new(current.clone()))
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum RemotePathAction {
    Keep,
    ResetToDot,
    DefaultToDotIfEmpty,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct HostSwitchPlan {
    path_action: RemotePathAction,
    enqueue_list_now: bool,
}

enum JobAction {
    List,
    Transfer {
        changes_remote: bool,
        run: SftpRunFn,
    },
}

impl JobAction {
    fn kind(&self) -> JobKind {
        match self {
            Self::List => JobKind::List,
            Self::Transfer { .. } => JobKind::Transfer,
        }
    }
}

struct TransferJob {
    id: u64,
    kind: JobKind,
    label: String,
    status: JobStatus,
    detail: String,
    cancel: Arc<AtomicBool>,
    host: core_model::Host,
    path: String,
    action: Option<JobAction>,
}

#[derive(Debug, PartialEq)]
struct SftpTarget {
    host: core_model::Host,
    path: String,
}

/// 纯远端文件面板状态机，负责主机绑定、在途任务分级处置、挂起切换与目录就绪门禁。
struct RemoteFileState {
    host_id: Option<String>,
    remote_entries: Vec<RemoteEntry>,
    selected_remote: Option<usize>,
    loaded_remote_path: String,
    loaded_host: Option<SftpHostBinding>,
    bind_state: FileBindState,
    /// 为 true 时表示用户已通过顶部主机标签手动显式接管目标，避免渲染期漂移检查反复覆盖。
    manual_override: bool,
    status: String,
    queue: Vec<TransferJob>,
    next_job: u64,
}

impl RemoteFileState {
    fn new(lang: Lang) -> Self {
        Self {
            host_id: None,
            remote_entries: Vec::new(),
            selected_remote: None,
            loaded_remote_path: String::new(),
            loaded_host: None,
            bind_state: FileBindState::Idle,
            manual_override: false,
            status: tr(lang, "files.initial_status").into(),
            queue: Vec::new(),
            next_job: 0,
        }
    }

    pub(crate) fn clear_remote_listing(&mut self) {
        self.remote_entries.clear();
        self.loaded_host = None;
        self.loaded_remote_path.clear();
        self.selected_remote = None;
    }

    fn select_host_target(&mut self, next_host_id: Option<String>) {
        self.host_id = next_host_id;
        self.clear_remote_listing();
    }

    fn running_job(&self) -> bool {
        self.queue
            .iter()
            .any(|job| job.status == JobStatus::Running)
    }

    /// 切主机时按任务类型分级处置：只读 List 立即取消以加速切换，实质 Transfer 绝不中断。
    fn triage_in_flight_for_host_switch(&mut self, lang: Lang) {
        for job in &mut self.queue {
            if job.kind != JobKind::List {
                continue;
            }
            match job.status {
                JobStatus::Running => {
                    job.cancel.store(true, Ordering::Release);
                }
                JobStatus::Queued => {
                    job.status = JobStatus::Cancelled;
                    job.detail = tr(lang, "files.job_cancelled_host_switch").into();
                }
                _ => {}
            }
        }
    }

    fn list_operation_label(lang: Lang) -> String {
        match lang {
            Lang::Zh => "列出远程目录".into(),
            Lang::En => "List directory".into(),
        }
    }

    fn enqueue_job(
        &mut self,
        host: core_model::Host,
        path: String,
        operation: String,
        action: JobAction,
        prioritize_before_queued: bool,
    ) -> u64 {
        self.next_job += 1;
        let id = self.next_job;
        let job = TransferJob {
            id,
            kind: action.kind(),
            label: operation,
            status: JobStatus::Queued,
            detail: String::new(),
            cancel: Arc::new(AtomicBool::new(false)),
            host,
            path,
            action: Some(action),
        };
        if prioritize_before_queued {
            let insert_at = self
                .queue
                .iter()
                .position(|existing| existing.status == JobStatus::Queued)
                .unwrap_or(self.queue.len());
            self.queue.insert(insert_at, job);
        } else {
            self.queue.push(job);
        }
        id
    }

    fn unavailable_status_text(reason: &FileBindUnavailableReason, lang: Lang) -> String {
        match reason {
            FileBindUnavailableReason::ConfigDrifted { .. } => {
                tr(lang, "files.drift_detail").into()
            }
            FileBindUnavailableReason::ProtocolChanged {
                current_protocol, ..
            } => format!(
                "{} {} · {}",
                tr(lang, "files.protocol_changed_detail_prefix"),
                current_protocol.label(),
                tr(lang, "files.protocol_changed_detail_suffix")
            ),
            FileBindUnavailableReason::HostDeleted { .. } => {
                tr(lang, "files.host_deleted_detail").into()
            }
        }
    }

    fn enter_unavailable(&mut self, reason: Box<FileBindUnavailableReason>, lang: Lang) {
        self.select_host_target(None);
        self.triage_in_flight_for_host_switch(lang);
        self.status = Self::unavailable_status_text(&reason, lang);
        self.bind_state = FileBindState::Unavailable(reason);
    }

    fn request_auto_bind(
        &mut self,
        active_session_host: Option<&core_model::Host>,
        current_hosts: &[core_model::Host],
        lang: Lang,
    ) -> HostSwitchPlan {
        self.manual_override = false;
        let Some(session_host) = active_session_host.filter(|host| host.protocol.supports_sftp())
        else {
            if matches!(
                self.bind_state,
                FileBindState::PendingBind(_) | FileBindState::Unavailable(_)
            ) {
                self.bind_state = FileBindState::Idle;
            }
            return HostSwitchPlan {
                path_action: RemotePathAction::Keep,
                enqueue_list_now: false,
            };
        };
        let target_host = match evaluate_session_file_binding(session_host, current_hosts) {
            SessionFileBindCheck::Matched(current) => current,
            SessionFileBindCheck::Unavailable(reason) => {
                self.enter_unavailable(reason, lang);
                return HostSwitchPlan {
                    path_action: RemotePathAction::Keep,
                    enqueue_list_now: false,
                };
            }
        };
        let target_binding = SftpHostBinding::from_host(&target_host);
        let host_changed = self.host_id.as_deref() != Some(target_host.id.as_str());
        let already_bound = self.loaded_host.as_ref() == Some(&target_binding)
            && self.bind_state == FileBindState::Bound(target_binding.clone());
        let target_list_already_running = !host_changed
            && matches!(self.bind_state, FileBindState::Idle)
            && self.queue.iter().any(|job| {
                job.status == JobStatus::Running
                    && job.kind == JobKind::List
                    && SftpHostBinding::from_host(&job.host) == target_binding
            });
        if already_bound || target_list_already_running {
            return HostSwitchPlan {
                path_action: RemotePathAction::DefaultToDotIfEmpty,
                enqueue_list_now: false,
            };
        }
        if self.running_job() {
            self.select_host_target(Some(target_host.id.clone()));
            self.triage_in_flight_for_host_switch(lang);
            self.bind_state = FileBindState::PendingBind(PendingFileBind {
                host_id: target_host.id.clone(),
                host_label: target_host.label.clone(),
                expected_binding: target_binding,
                from_active_session: true,
            });
            self.status = format!(
                "{} {}",
                tr(lang, "files.pending_bind_prefix"),
                target_host.label
            );
            return HostSwitchPlan {
                path_action: RemotePathAction::ResetToDot,
                enqueue_list_now: false,
            };
        }
        let reset_path = host_changed
            || matches!(
                self.bind_state,
                FileBindState::PendingBind(_) | FileBindState::Unavailable(_)
            );
        if reset_path {
            self.select_host_target(Some(target_host.id.clone()));
        }
        self.triage_in_flight_for_host_switch(lang);
        self.bind_state = FileBindState::Idle;
        HostSwitchPlan {
            path_action: if reset_path {
                RemotePathAction::ResetToDot
            } else {
                RemotePathAction::DefaultToDotIfEmpty
            },
            enqueue_list_now: true,
        }
    }

    fn request_manual_host_select(
        &mut self,
        target_host: &core_model::Host,
        lang: Lang,
    ) -> HostSwitchPlan {
        self.manual_override = true;
        self.select_host_target(Some(target_host.id.clone()));
        self.triage_in_flight_for_host_switch(lang);
        if self.running_job() {
            self.bind_state = FileBindState::PendingBind(PendingFileBind {
                host_id: target_host.id.clone(),
                host_label: target_host.label.clone(),
                expected_binding: SftpHostBinding::from_host(target_host),
                from_active_session: false,
            });
            self.status = format!(
                "{} {}",
                tr(lang, "files.pending_bind_prefix"),
                target_host.label
            );
        } else {
            self.bind_state = FileBindState::Idle;
        }
        HostSwitchPlan {
            path_action: RemotePathAction::DefaultToDotIfEmpty,
            enqueue_list_now: false,
        }
    }

    fn resolve_pending_bind(
        &mut self,
        active_session_host: Option<&core_model::Host>,
        current_hosts: &[core_model::Host],
        remote_path: &str,
        lang: Lang,
    ) -> bool {
        if self.running_job() {
            return false;
        }
        let FileBindState::PendingBind(pending) =
            std::mem::replace(&mut self.bind_state, FileBindState::Idle)
        else {
            return false;
        };
        let resolved_host = if pending.from_active_session {
            let Some(session_host) = active_session_host.filter(|session_host| {
                session_host.id == pending.host_id && session_host.protocol.supports_sftp()
            }) else {
                self.clear_remote_listing();
                return false;
            };
            match evaluate_session_file_binding(session_host, current_hosts) {
                SessionFileBindCheck::Matched(current)
                    if SftpHostBinding::from_host(&current) == pending.expected_binding =>
                {
                    Some(*current)
                }
                SessionFileBindCheck::Unavailable(reason) => {
                    self.enter_unavailable(reason, lang);
                    return false;
                }
                SessionFileBindCheck::Matched(_) => None,
            }
        } else {
            current_hosts
                .iter()
                .find(|host| host.id == pending.host_id && host.protocol.supports_sftp())
                .cloned()
        };
        let Some(host) = resolved_host else {
            self.select_host_target(None);
            self.status = tr(lang, "files.host_unavailable_before_switch").into();
            return false;
        };
        let path = if remote_path.trim().is_empty() {
            ".".to_owned()
        } else {
            remote_path.to_owned()
        };
        self.host_id = Some(host.id.clone());
        self.enqueue_job(
            host,
            path,
            Self::list_operation_label(lang),
            JobAction::List,
            true,
        );
        true
    }

    fn sync_active_session_drift(
        &mut self,
        files_view_visible: bool,
        active_session_host: Option<&core_model::Host>,
        current_hosts: &[core_model::Host],
        lang: Lang,
    ) {
        if !files_view_visible || self.manual_override {
            return;
        }
        let Some(session_host) = active_session_host.filter(|host| host.protocol.supports_sftp())
        else {
            return;
        };
        match evaluate_session_file_binding(session_host, current_hosts) {
            SessionFileBindCheck::Unavailable(reason) => {
                let already_same_unavailable = matches!(&self.bind_state, FileBindState::Unavailable(existing) if existing == &reason);
                if !already_same_unavailable
                    || self.host_id.is_some()
                    || self.loaded_host.is_some()
                    || !self.remote_entries.is_empty()
                {
                    self.enter_unavailable(reason, lang);
                }
            }
            SessionFileBindCheck::Matched(_) => {
                if matches!(self.bind_state, FileBindState::Unavailable(_)) {
                    self.bind_state = FileBindState::Idle;
                }
            }
        }
    }

    fn check_remote_ready(
        &self,
        hosts: &[core_model::Host],
        input_remote_path: &str,
    ) -> Result<SftpTarget, &'static str> {
        if matches!(
            self.bind_state,
            FileBindState::PendingBind(_) | FileBindState::Unavailable(_)
        ) {
            return Err("files.wait_directory_load");
        }
        let Some(host) = self
            .host_id
            .as_ref()
            .and_then(|id| hosts.iter().find(|host| &host.id == id))
            .filter(|host| host.protocol.supports_sftp())
            .cloned()
        else {
            return Err("files.select_host_first");
        };
        let binding = SftpHostBinding::from_host(&host);
        let bound_matches = matches!(self.bind_state, FileBindState::Bound(ref b) if b == &binding);
        if !bound_matches
            || self.loaded_host.as_ref() != Some(&binding)
            || self.loaded_remote_path != input_remote_path
        {
            Err("files.wait_directory_load")
        } else {
            Ok(SftpTarget {
                host,
                path: self.loaded_remote_path.clone(),
            })
        }
    }
}

pub struct FilesState {
    remote: RemoteFileState,
    remote_path: Entity<InputState>,
    local_path: PathBuf,
    local_entries: Vec<LocalEntry>,
    selected_local: Option<usize>,
    name: Entity<InputState>,
    rx: Option<Receiver<JobResult>>,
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
            remote: RemoteFileState::new(lang),
            remote_path: input(".", tr(lang, "files.remote_dir_placeholder"), window, cx),
            local_path,
            local_entries: Vec::new(),
            selected_local: None,
            name: input("", tr(lang, "files.new_name_placeholder"), window, cx),
            rx: None,
            editor: None,
            editor_seq: 0,
        };
        if let Err(error) = state.refresh_local() {
            state.remote.status = error.to_string();
        }
        state
    }

    pub fn active_transfer_count(&self) -> usize {
        let queued_or_running = self
            .remote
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
        if self.remote.status == tr(Lang::En, "files.initial_status")
            || self.remote.status == tr(Lang::Zh, "files.initial_status")
        {
            self.remote.status = tr(lang, "files.initial_status").into();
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
    bind_state: &'a mut FileBindState,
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
    let bind_accepts_result = !matches!(
        view.bind_state,
        FileBindState::PendingBind(_) | FileBindState::Unavailable(_)
    );
    let selected_matches = bind_accepts_result
        && view
            .host_id
            .as_ref()
            .and_then(|id| view.hosts.iter().find(|host| &host.id == id))
            .is_some_and(|host| {
                host.protocol.supports_sftp()
                    && SftpHostBinding::from_host(host) == result.host_binding
            });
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
                *view.loaded_host = Some(result.host_binding.clone());
                *view.bind_state = FileBindState::Bound(result.host_binding);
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
                *view.loaded_host = Some(result.host_binding.clone());
                *view.bind_state = FileBindState::Bound(result.host_binding);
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
            if changes_remote
                && view
                    .loaded_host
                    .as_ref()
                    .is_none_or(|binding| *binding == result.host_binding)
            {
                view.remote_entries.clear();
                view.loaded_remote_path.clear();
                *view.loaded_host = None;
                *view.selected_remote = None;
                if matches!(view.bind_state, FileBindState::Bound(b) if *b == result.host_binding) {
                    *view.bind_state = FileBindState::Idle;
                }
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
            if changes_remote
                && view
                    .loaded_host
                    .as_ref()
                    .is_none_or(|binding| *binding == result.host_binding)
            {
                view.remote_entries.clear();
                view.loaded_remote_path.clear();
                *view.loaded_host = None;
                *view.selected_remote = None;
                if matches!(view.bind_state, FileBindState::Bound(b) if *b == result.host_binding) {
                    *view.bind_state = FileBindState::Idle;
                }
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
    bind_state: &mut FileBindState,
    queue: &mut [TransferJob],
    status: &mut String,
    lang: Lang,
) {
    let mut invalidated = false;
    if let Some(binding) = loaded_host.as_ref() {
        let still_matches = hosts.iter().any(|host| {
            host.protocol.supports_sftp() && SftpHostBinding::from_host(host) == *binding
        }) && host_id.as_ref() == Some(&binding.id);
        if !still_matches {
            remote_entries.clear();
            *loaded_host = None;
            loaded_remote_path.clear();
            *selected_remote = None;
            if matches!(bind_state, FileBindState::Bound(_)) {
                *bind_state = FileBindState::Idle;
            }
            invalidated = true;
        }
    } else if matches!(bind_state, FileBindState::Bound(_)) {
        *bind_state = FileBindState::Idle;
    }
    let mut removed_selected = false;
    if let Some(selected_id) = host_id.as_ref()
        && !hosts
            .iter()
            .any(|host| &host.id == selected_id && host.protocol.supports_sftp())
    {
        *host_id = None;
        removed_selected = true;
    }
    for job in queue.iter_mut() {
        if job.status == JobStatus::Queued
            && !hosts
                .iter()
                .any(|host| host.id == job.host.id && host.protocol.supports_sftp())
        {
            job.status = JobStatus::Cancelled;
            job.detail = match lang {
                Lang::Zh => "任务启动前目标主机已被删除或不再支持 SFTP。".into(),
                Lang::En => "Host was removed or no longer supports SFTP before start.".into(),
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
    bind_state: &mut FileBindState,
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
        bind_state,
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
        let binding = SftpHostBinding::from_host(host);
        let matches = self.files.remote.loaded_host.as_ref() == Some(&binding)
            && self.files.remote.bind_state == FileBindState::Bound(binding)
            && !self.files.remote.loaded_remote_path.is_empty()
            && saved_remote_path.starts_with(&self.files.remote.loaded_remote_path);
        if matches && !self.running_job() {
            self.run_sftp_list(cx);
        }
    }

    pub fn sync_sftp_host_config(&mut self) {
        let lang = self.lang();
        sync_sftp_host_state_for_lang(
            &self.data.hosts,
            &mut self.files.remote.host_id,
            &mut self.files.remote.loaded_host,
            &mut self.files.remote.loaded_remote_path,
            &mut self.files.remote.remote_entries,
            &mut self.files.remote.selected_remote,
            &mut self.files.remote.bind_state,
            &mut self.files.remote.queue,
            &mut self.files.remote.status,
            lang,
        );
        let active_host = self.active_session_host();
        self.files.remote.sync_active_session_drift(
            self.files_view_visible,
            active_host.as_ref(),
            &self.data.hosts,
            lang,
        );
    }

    fn apply_host_switch_plan(
        &mut self,
        plan: HostSwitchPlan,
        window: Option<&mut Window>,
        cx: &mut Context<Self>,
    ) {
        self.apply_remote_path_action(plan.path_action, window, cx);
        if plan.enqueue_list_now {
            self.run_sftp_list(cx);
        }
    }

    /// 统一的 SFTP 主机切换入口，供自动绑定与手动点击主机标签共用。
    fn select_sftp_host_target(
        &mut self,
        target_host: &core_model::Host,
        window: Option<&mut Window>,
        cx: &mut Context<Self>,
    ) {
        let lang = self.lang();
        let plan = self
            .files
            .remote
            .request_manual_host_select(target_host, lang);
        self.apply_host_switch_plan(plan, window, cx);
        cx.notify();
    }

    fn apply_remote_path_action(
        &mut self,
        action: RemotePathAction,
        window: Option<&mut Window>,
        cx: &mut Context<Self>,
    ) {
        let Some(window) = window else {
            return;
        };
        match action {
            RemotePathAction::Keep => {}
            RemotePathAction::ResetToDot => {
                self.files
                    .remote_path
                    .update(cx, |state, cx| state.set_value(".", window, cx));
            }
            RemotePathAction::DefaultToDotIfEmpty => {
                if self.files.remote_path.read(cx).value().trim().is_empty() {
                    self.files
                        .remote_path
                        .update(cx, |state, cx| state.set_value(".", window, cx));
                }
            }
        }
    }

    fn active_session_host(&self) -> Option<core_model::Host> {
        self.active_session
            .and_then(|idx| self.sessions.get(idx))
            .and_then(|tab| tab.host.clone())
    }

    /// 将文件管理面板绑定到当前活跃的 SSH 会话主机；若主机变化或尚未加载远端目录则自动刷新。
    pub(crate) fn bind_files_to_active_session(
        &mut self,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        self.sync_sftp_host_config();
        let active_host = self.active_session_host();
        let lang = self.lang();
        let plan =
            self.files
                .remote
                .request_auto_bind(active_host.as_ref(), &self.data.hosts, lang);
        self.apply_host_switch_plan(plan, Some(window), cx);
    }

    pub fn poll_files(&mut self, cx: &mut Context<Self>) {
        if let Some(job_result) = self.files.rx.as_ref().and_then(|rx| rx.try_recv().ok()) {
            let lang = self.lang();
            self.files.rx = None;
            let result = job_result.result;
            let host_id = result.host_binding.id.clone();
            let operation = result.operation.clone();
            let (audit_outcome, refresh_local) = apply_file_result_for_lang(
                &mut self.files.remote.queue,
                job_result.job_id,
                FileViewState {
                    host_id: &self.files.remote.host_id,
                    hosts: &self.data.hosts,
                    remote_entries: &mut self.files.remote.remote_entries,
                    loaded_remote_path: &mut self.files.remote.loaded_remote_path,
                    loaded_host: &mut self.files.remote.loaded_host,
                    selected_remote: &mut self.files.remote.selected_remote,
                    bind_state: &mut self.files.remote.bind_state,
                    status: &mut self.files.remote.status,
                },
                result,
                lang,
            );
            if refresh_local && let Err(error) = self.files.refresh_local() {
                self.files.remote.status.push_str(&match lang {
                    Lang::Zh => format!(" · 本地目录刷新失败：{error}"),
                    Lang::En => format!(" · Local refresh failed: {error}"),
                });
            }
            self.record(Some(host_id), "sftp", &operation, audit_outcome);
            self.sync_sftp_host_config();
            let active_host = self.active_session_host();
            let remote_path = self.files.remote_path.read(cx).value().to_string();
            self.files.remote.resolve_pending_bind(
                active_host.as_ref(),
                &self.data.hosts,
                &remote_path,
                lang,
            );
            self.pump_queue(cx);
            cx.notify();
        }
    }

    fn running_job(&self) -> bool {
        self.files.remote.running_job()
    }

    fn pump_queue(&mut self, cx: &mut Context<Self>) {
        if self.files.rx.is_some() {
            return;
        }
        let lang = self.lang();
        let Some(job) = self
            .files
            .remote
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
                self.files.remote.status = match lang {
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
        self.files.remote.status = format!(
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
            .remote
            .host_id
            .as_ref()
            .and_then(|id| self.data.hosts.iter().find(|host| &host.id == id))
            .cloned()
        else {
            self.message(tr(lang, "files.select_host_first"), true, cx);
            return;
        };
        if !host.protocol.supports_sftp() {
            self.message(tr(lang, "files.host_not_sftp"), true, cx);
            return;
        }
        let path = self.files.remote_path.read(cx).value().to_string();
        if path.trim().is_empty() {
            self.message(tr(lang, "files.enter_remote_dir"), true, cx);
            return;
        }
        self.files
            .remote
            .enqueue_job(host, path, operation, action, false);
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
        let input_path = self.files.remote_path.read(cx).value().to_string();
        match self
            .files
            .remote
            .check_remote_ready(&self.data.hosts, &input_path)
        {
            Ok(target) => Some(target),
            Err(key) => {
                self.message(tr(lang, key), true, cx);
                None
            }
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
            .remote
            .selected_remote
            .and_then(|i| self.files.remote.remote_entries.get(i))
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
                .remote
                .selected_remote
                .and_then(|i| self.files.remote.remote_entries.get(i))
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
        self.files.remote.status = match lang {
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
                            let host_for_click = host.clone();
                            let active = self.files.remote.host_id.as_ref() == Some(&host.id);
                            select_chip_with_icon(
                                ("sftp-host", index),
                                Some(AppIcon::Server),
                                host.label.clone(),
                                active,
                            )
                            .on_click(cx.listener(move |this, _, window, cx| {
                                this.select_sftp_host_target(&host_for_click, Some(window), cx);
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
            .when_some(
                match &self.files.remote.bind_state {
                    FileBindState::Unavailable(reason) => Some((**reason).clone()),
                    _ => None,
                },
                |root, reason| root.child(self.render_bind_unavailable_banner(reason, lang, cx)),
            )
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
                                    .children(self.files.remote.remote_entries.iter().enumerate().map(
                                        |(index, entry)| {
                                            let path = remote_join(
                                                &self.files.remote.loaded_remote_path,
                                                &entry.name,
                                            );
                                            let edit_path = path.clone();
                                            let edit_label = tr(lang, "files.edit_file").to_owned();
                                            let open_label = tr(lang, "common.open").to_owned();
                                            let selected =
                                                self.files.remote.selected_remote == Some(index);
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
                                                    this.files.remote.selected_remote = Some(index);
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
                    .when(!self.files.remote.queue.is_empty(), |body| {
                        body.child(self.render_transfer_queue(cx))
                    })
                    .child(
                        div()
                            .text_xs()
                            .text_color(theme::muted())
                            .child(self.files.remote.status.clone()),
                    ),
            )
            .when_some(self.files.editor.as_ref(), |body, editor| {
                body.child(self.render_remote_file_editor(editor, cx))
            })
    }

    fn render_bind_unavailable_banner(
        &self,
        reason: FileBindUnavailableReason,
        lang: Lang,
        cx: &mut Context<Self>,
    ) -> Stateful<Div> {
        let (title, endpoint_line, detail, reconnect_host) = match reason {
            FileBindUnavailableReason::ConfigDrifted {
                session_snapshot,
                current_host,
            } => (
                tr(lang, "files.drift_title").to_owned(),
                Some(format!(
                    "{}: {}:{}  →  {}: {}:{}",
                    tr(lang, "files.drift_session_endpoint"),
                    session_snapshot.destination(),
                    session_snapshot.port,
                    tr(lang, "files.drift_current_endpoint"),
                    current_host.destination(),
                    current_host.port
                )),
                tr(lang, "files.drift_detail").to_owned(),
                Some(*current_host),
            ),
            FileBindUnavailableReason::ProtocolChanged {
                session_snapshot,
                current_protocol,
            } => (
                tr(lang, "files.protocol_changed_title").to_owned(),
                Some(format!(
                    "{} ({}:{})  →  {}",
                    session_snapshot.label,
                    session_snapshot.destination(),
                    session_snapshot.port,
                    current_protocol.label()
                )),
                format!(
                    "{} {} · {}",
                    tr(lang, "files.protocol_changed_detail_prefix"),
                    current_protocol.label(),
                    tr(lang, "files.protocol_changed_detail_suffix")
                ),
                None,
            ),
            FileBindUnavailableReason::HostDeleted { session_snapshot } => (
                tr(lang, "files.host_deleted_title").to_owned(),
                Some(format!(
                    "{} ({}:{})",
                    session_snapshot.label,
                    session_snapshot.destination(),
                    session_snapshot.port
                )),
                tr(lang, "files.host_deleted_detail").to_owned(),
                None,
            ),
        };

        div()
            .id("files-bind-unavailable-banner")
            .mx_6()
            .mb_3()
            .px_4()
            .py_3()
            .rounded_lg()
            .bg(theme::amber_soft())
            .border_1()
            .border_color(theme::amber())
            .flex()
            .items_center()
            .justify_between()
            .gap_3()
            .child(
                div()
                    .flex()
                    .items_start()
                    .gap_2p5()
                    .flex_1()
                    .min_w_0()
                    .child(
                        div()
                            .mt(px(2.))
                            .flex_shrink_0()
                            .text_color(theme::amber())
                            .child(crate::icons::icon(AppIcon::TriangleAlert, 16.)),
                    )
                    .child(
                        div()
                            .flex()
                            .flex_col()
                            .gap_1()
                            .flex_1()
                            .min_w_0()
                            .child(
                                div()
                                    .text_sm()
                                    .font_weight(FontWeight::SEMIBOLD)
                                    .text_color(theme::amber())
                                    .child(title),
                            )
                            .when_some(endpoint_line, |col, line| {
                                col.child(
                                    div()
                                        .text_xs()
                                        .font_family("Consolas")
                                        .text_color(theme::text())
                                        .child(line),
                                )
                            })
                            .child(div().text_xs().text_color(theme::muted()).child(detail)),
                    ),
            )
            .when_some(reconnect_host, |row, host| {
                row.child(
                    primary_icon_button(
                        "files-reconnect-latest",
                        AppIcon::Plug,
                        tr(lang, "files.drift_reconnect_btn").to_owned(),
                    )
                    .on_click(cx.listener(move |this, _, window, cx| {
                        this.connect(Some(host.clone()), window, cx);
                    })),
                )
            })
    }

    fn render_transfer_queue(&self, cx: &mut Context<Self>) -> Div {
        let lang = self.lang();
        let rows = self
            .files
            .remote
            .queue
            .iter()
            .enumerate()
            .map(|(index, job)| {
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
                            .on_click(cx.listener(
                                move |this, _, _, cx| {
                                    let lang = this.lang();
                                    if let Some(job) =
                                        this.files.remote.queue.iter_mut().find(|job| job.id == id)
                                    {
                                        match job.status {
                                            JobStatus::Queued => {
                                                job.status = JobStatus::Cancelled;
                                                job.detail = match lang {
                                                    Lang::Zh => "在启动前从队列中移除。".into(),
                                                    Lang::En => {
                                                        "Removed from queue before start.".into()
                                                    }
                                                };
                                            }
                                            JobStatus::Running => {
                                                job.cancel.store(true, Ordering::Release);
                                            }
                                            _ => {}
                                        }
                                    }
                                    cx.notify();
                                },
                            )),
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
                                self.files.remote.queue.len()
                            )),
                    )
                    .child(
                        compact_icon_button(
                            "clear-finished-transfers",
                            AppIcon::Trash2,
                            tr(lang, "files.clear_finished").to_owned(),
                        )
                        .on_click(cx.listener(|this, _, _, cx| {
                            this.files.remote.queue.retain(|job| !job.status.finished());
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
        FileBindState, FileBindUnavailableReason, FileResult, FileViewState, JobAction, JobKind,
        JobStatus, RemoteFileState, RemotePathAction, SessionFileBindCheck, SftpHostBinding,
        SftpJobOutcome, TransferJob, apply_file_result, apply_file_result_for_lang,
        evaluate_session_file_binding, load_host_askpass, plan_dropped_uploads,
        sync_sftp_host_state, sync_sftp_host_state_for_lang,
    };
    use core_model::{Host, HostProtocol, i18n::Lang};
    use ssh_transport::RemoteEntry;
    use std::{
        path::PathBuf,
        prelude::v1::test,
        sync::{
            Arc,
            atomic::{AtomicBool, Ordering},
        },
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

    fn make_host(id: &str, label: &str, address: &str) -> Host {
        Host {
            id: id.into(),
            label: label.into(),
            address: address.into(),
            port: 22,
            username: "deploy".into(),
            ..Host::default()
        }
    }

    fn make_job(id: u64, host: Host, status: JobStatus) -> TransferJob {
        make_job_with_kind(id, host, status, JobKind::Transfer)
    }

    fn make_job_with_kind(id: u64, host: Host, status: JobStatus, kind: JobKind) -> TransferJob {
        TransferJob {
            id,
            kind,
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
        let mut bind_state = FileBindState::Bound(binding.clone());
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
                bind_state: &mut bind_state,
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
        let mut bind_state = FileBindState::Bound(binding.clone());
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
                bind_state: &mut bind_state,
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
                bind_state: &mut bind_state,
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
                bind_state: &mut bind_state,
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
        let mut bind_state = FileBindState::Idle;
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
                bind_state: &mut bind_state,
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
        loaded_host = Some(old_binding.clone());
        bind_state = FileBindState::Bound(old_binding);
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
            &mut bind_state,
            &mut queue,
            &mut status,
        );
        assert!(loaded_host.is_none());
        assert_eq!(bind_state, FileBindState::Idle);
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
            &mut bind_state,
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

    #[test]
    fn t01_list_in_flight_cancelled_and_rebound_on_host_switch() {
        let host_a = make_host("host-a", "Alpha", "a.invalid");
        let host_b = make_host("host-b", "Beta", "b.invalid");
        let hosts = vec![host_a.clone(), host_b.clone()];
        let binding_a = SftpHostBinding::from_host(&host_a);
        let binding_b = SftpHostBinding::from_host(&host_b);

        for outcome_case in ["ok", "err", "cancelled"] {
            let mut state = RemoteFileState::new(Lang::En);
            state.host_id = Some(host_a.id.clone());
            state.loaded_host = Some(binding_a.clone());
            state.loaded_remote_path = ".".into();
            state.bind_state = FileBindState::Bound(binding_a.clone());
            state.remote_entries = vec![RemoteEntry {
                name: "from-a.txt".into(),
                is_dir: false,
                size: Some(10),
            }];
            state.queue.push(make_job_with_kind(
                1,
                host_a.clone(),
                JobStatus::Running,
                JobKind::List,
            ));
            state.next_job = 1;

            // 会话 A 正在列目录时切到会话 B 打开文件
            let plan = state.request_auto_bind(Some(&host_b), &hosts, Lang::En);
            assert_eq!(plan.path_action, RemotePathAction::ResetToDot);
            assert!(!plan.enqueue_list_now);
            assert!(
                state.queue[0].cancel.load(Ordering::Acquire),
                "case {outcome_case}: in-flight List for A must be cancelled"
            );
            assert!(
                state.remote_entries.is_empty() && state.loaded_host.is_none(),
                "case {outcome_case}: stale listing of A must be cleared immediately"
            );
            assert!(
                state.check_remote_ready(&hosts, ".").is_err(),
                "case {outcome_case}: remote_ready must be unavailable before B loads"
            );
            assert!(matches!(
                &state.bind_state,
                FileBindState::PendingBind(p) if p.host_id == host_b.id && p.from_active_session
            ));

            // A 的旧任务无论成功/失败/取消返回，都不允许回填 A 的目录，且必须自动为 B 排入 List
            let outcome = match outcome_case {
                "ok" => SftpJobOutcome::List(Ok(vec![RemoteEntry {
                    name: "late-a.txt".into(),
                    is_dir: false,
                    size: Some(42),
                }])),
                "err" => SftpJobOutcome::List(Err(anyhow::anyhow!("network timeout"))),
                _ => SftpJobOutcome::List(Err(anyhow::anyhow!("SFTP operation cancelled"))),
            };
            apply_file_result_for_lang(
                &mut state.queue,
                1,
                FileViewState {
                    host_id: &state.host_id,
                    hosts: &hosts,
                    remote_entries: &mut state.remote_entries,
                    loaded_remote_path: &mut state.loaded_remote_path,
                    loaded_host: &mut state.loaded_host,
                    selected_remote: &mut state.selected_remote,
                    bind_state: &mut state.bind_state,
                    status: &mut state.status,
                },
                FileResult {
                    outcome,
                    host_binding: binding_a.clone(),
                    path: ".".into(),
                    operation: "List directory".into(),
                },
                Lang::En,
            );
            assert!(
                state.remote_entries.is_empty() && state.loaded_host.is_none(),
                "case {outcome_case}: A result must be discarded"
            );
            assert!(state.check_remote_ready(&hosts, ".").is_err());

            let enqueued = state.resolve_pending_bind(Some(&host_b), &hosts, ".", Lang::En);
            assert!(enqueued, "case {outcome_case}: must enqueue List for B");
            let b_job = state
                .queue
                .iter()
                .find(|j| j.status == JobStatus::Queued)
                .expect("B list job must be queued");
            assert_eq!(b_job.kind, JobKind::List);
            assert_eq!(b_job.host.id, host_b.id);
            let b_job_id = b_job.id;

            // B 的 List 执行成功前仍不可操作
            state
                .queue
                .iter_mut()
                .find(|j| j.id == b_job_id)
                .unwrap()
                .status = JobStatus::Running;
            assert!(state.check_remote_ready(&hosts, ".").is_err());

            apply_file_result_for_lang(
                &mut state.queue,
                b_job_id,
                FileViewState {
                    host_id: &state.host_id,
                    hosts: &hosts,
                    remote_entries: &mut state.remote_entries,
                    loaded_remote_path: &mut state.loaded_remote_path,
                    loaded_host: &mut state.loaded_host,
                    selected_remote: &mut state.selected_remote,
                    bind_state: &mut state.bind_state,
                    status: &mut state.status,
                },
                FileResult {
                    outcome: SftpJobOutcome::List(Ok(vec![RemoteEntry {
                        name: "from-b.txt".into(),
                        is_dir: false,
                        size: Some(7),
                    }])),
                    host_binding: binding_b.clone(),
                    path: ".".into(),
                    operation: "List directory".into(),
                },
                Lang::En,
            );
            let ready = state
                .check_remote_ready(&hosts, ".")
                .expect("remote_ready must point to B once B List succeeds");
            assert_eq!(ready.host.id, host_b.id);
            assert_eq!(state.bind_state, FileBindState::Bound(binding_b.clone()));
            assert_eq!(state.remote_entries.len(), 1);
            assert_eq!(state.remote_entries[0].name, "from-b.txt");
        }
    }

    #[test]
    fn t01_transfer_in_flight_preserved_and_pending_list_prioritized() {
        let host_a = make_host("host-a", "Alpha", "a.invalid");
        let host_b = make_host("host-b", "Beta", "b.invalid");
        let hosts = vec![host_a.clone(), host_b.clone()];
        let binding_a = SftpHostBinding::from_host(&host_a);

        let mut state = RemoteFileState::new(Lang::En);
        state.host_id = Some(host_a.id.clone());
        state.loaded_host = Some(binding_a.clone());
        state.loaded_remote_path = "/srv".into();
        state.bind_state = FileBindState::Bound(binding_a.clone());
        state.remote_entries = vec![RemoteEntry {
            name: "a.bin".into(),
            is_dir: false,
            size: Some(100),
        }];
        // A 有一个运行中的 Transfer 与一个排队中的 Transfer
        state.queue.push(make_job_with_kind(
            1,
            host_a.clone(),
            JobStatus::Running,
            JobKind::Transfer,
        ));
        state.queue.push(make_job_with_kind(
            2,
            host_a.clone(),
            JobStatus::Queued,
            JobKind::Transfer,
        ));
        state.next_job = 2;

        // 切到 B 打开文件：绝不取消 A 的 Transfer，但立刻清空旧列表并阻断 remote_ready
        let plan = state.request_auto_bind(Some(&host_b), &hosts, Lang::En);
        assert_eq!(plan.path_action, RemotePathAction::ResetToDot);
        assert!(!plan.enqueue_list_now);
        assert!(!state.queue[0].cancel.load(Ordering::Acquire));
        assert_eq!(state.queue[0].status, JobStatus::Running);
        assert_eq!(state.queue[1].status, JobStatus::Queued);
        assert!(state.remote_entries.is_empty());
        assert!(state.check_remote_ready(&hosts, ".").is_err());

        // A 的第一个传输完成并返回刷新列表：旧刷新列表必须被丢弃
        apply_file_result_for_lang(
            &mut state.queue,
            1,
            FileViewState {
                host_id: &state.host_id,
                hosts: &hosts,
                remote_entries: &mut state.remote_entries,
                loaded_remote_path: &mut state.loaded_remote_path,
                loaded_host: &mut state.loaded_host,
                selected_remote: &mut state.selected_remote,
                bind_state: &mut state.bind_state,
                status: &mut state.status,
            },
            FileResult {
                outcome: SftpJobOutcome::Action {
                    action: Ok(()),
                    refresh: Some(Ok(vec![RemoteEntry {
                        name: "after-upload-a.bin".into(),
                        is_dir: false,
                        size: Some(200),
                    }])),
                    changes_remote: true,
                },
                host_binding: binding_a,
                path: "/srv".into(),
                operation: "Upload a.bin".into(),
            },
            Lang::En,
        );
        assert_eq!(state.queue[0].status, JobStatus::Done);
        assert!(state.remote_entries.is_empty());
        assert!(state.loaded_host.is_none());

        // B 的列目录任务必须插到 A 剩余排队 Transfer 之前优先执行
        assert!(state.resolve_pending_bind(Some(&host_b), &hosts, ".", Lang::En));
        let queued: Vec<_> = state
            .queue
            .iter()
            .filter(|job| job.status == JobStatus::Queued)
            .collect();
        assert_eq!(queued.len(), 2);
        assert_eq!(queued[0].kind, JobKind::List);
        assert_eq!(queued[0].host.id, host_b.id);
        assert_eq!(queued[1].kind, JobKind::Transfer);
        assert_eq!(queued[1].host.id, host_a.id);
    }

    #[test]
    fn t01_latest_wins_pending_bind_b_overwritten_by_c() {
        let host_a = make_host("host-a", "Alpha", "a.invalid");
        let host_b = make_host("host-b", "Beta", "b.invalid");
        let host_c = make_host("host-c", "Gamma", "c.invalid");
        let hosts = vec![host_a.clone(), host_b.clone(), host_c.clone()];
        let binding_a = SftpHostBinding::from_host(&host_a);
        let binding_c = SftpHostBinding::from_host(&host_c);

        for a_ok in [true, false] {
            let mut state = RemoteFileState::new(Lang::En);
            state.host_id = Some(host_a.id.clone());
            state.loaded_host = Some(binding_a.clone());
            state.loaded_remote_path = ".".into();
            state.bind_state = FileBindState::Bound(binding_a.clone());
            state.queue.push(make_job_with_kind(
                1,
                host_a.clone(),
                JobStatus::Running,
                JobKind::Transfer,
            ));
            state.next_job = 1;

            // A 忙时先切 B 再切 C：仅保留 C
            state.request_auto_bind(Some(&host_b), &hosts, Lang::En);
            state.request_auto_bind(Some(&host_c), &hosts, Lang::En);
            assert!(matches!(
                &state.bind_state,
                FileBindState::PendingBind(p) if p.host_id == host_c.id
            ));
            assert!(state.check_remote_ready(&hosts, ".").is_err());

            let outcome = if a_ok {
                SftpJobOutcome::Action {
                    action: Ok(()),
                    refresh: Some(Ok(vec![])),
                    changes_remote: false,
                }
            } else {
                SftpJobOutcome::Action {
                    action: Err(anyhow::anyhow!("transfer failed")),
                    refresh: None,
                    changes_remote: false,
                }
            };
            apply_file_result_for_lang(
                &mut state.queue,
                1,
                FileViewState {
                    host_id: &state.host_id,
                    hosts: &hosts,
                    remote_entries: &mut state.remote_entries,
                    loaded_remote_path: &mut state.loaded_remote_path,
                    loaded_host: &mut state.loaded_host,
                    selected_remote: &mut state.selected_remote,
                    bind_state: &mut state.bind_state,
                    status: &mut state.status,
                },
                FileResult {
                    outcome,
                    host_binding: binding_a.clone(),
                    path: ".".into(),
                    operation: "Download a.bin".into(),
                },
                Lang::En,
            );

            assert!(state.resolve_pending_bind(Some(&host_c), &hosts, ".", Lang::En));
            // 队列中绝不能出现指向 B 的任务，且仅向 C 发起 List
            assert!(!state.queue.iter().any(|j| j.host.id == host_b.id));
            let c_job = state
                .queue
                .iter()
                .find(|j| j.status == JobStatus::Queued)
                .expect("C list job must be queued");
            assert_eq!(c_job.host.id, host_c.id);
            assert_eq!(c_job.kind, JobKind::List);
            assert!(state.check_remote_ready(&hosts, ".").is_err());

            // C 完成后方可用
            let c_id = c_job.id;
            state
                .queue
                .iter_mut()
                .find(|j| j.id == c_id)
                .unwrap()
                .status = JobStatus::Running;
            apply_file_result_for_lang(
                &mut state.queue,
                c_id,
                FileViewState {
                    host_id: &state.host_id,
                    hosts: &hosts,
                    remote_entries: &mut state.remote_entries,
                    loaded_remote_path: &mut state.loaded_remote_path,
                    loaded_host: &mut state.loaded_host,
                    selected_remote: &mut state.selected_remote,
                    bind_state: &mut state.bind_state,
                    status: &mut state.status,
                },
                FileResult {
                    outcome: SftpJobOutcome::List(Ok(vec![])),
                    host_binding: binding_c.clone(),
                    path: ".".into(),
                    operation: "List directory".into(),
                },
                Lang::En,
            );
            assert_eq!(
                state.check_remote_ready(&hosts, ".").unwrap().host.id,
                host_c.id
            );
        }
    }

    #[test]
    fn t01_manual_host_click_cancels_pending_auto_bind_and_non_ssh_clears_pending() {
        let host_a = make_host("host-a", "Alpha", "a.invalid");
        let host_b = make_host("host-b", "Beta", "b.invalid");
        let host_c = make_host("host-c", "Gamma", "c.invalid");
        let hosts = vec![host_a.clone(), host_b.clone(), host_c.clone()];

        let mut state = RemoteFileState::new(Lang::En);
        state.host_id = Some(host_a.id.clone());
        state.queue.push(make_job_with_kind(
            1,
            host_a.clone(),
            JobStatus::Running,
            JobKind::Transfer,
        ));
        state.next_job = 1;

        // 活跃会话自动绑定到 B（挂起）
        state.request_auto_bind(Some(&host_b), &hosts, Lang::En);
        assert!(matches!(
            &state.bind_state,
            FileBindState::PendingBind(p) if p.host_id == host_b.id && p.from_active_session
        ));

        // 用户手动点击主机标签 C：覆盖挂起的自动绑定，且标记为手动触发
        state.request_manual_host_select(&host_c, Lang::En);
        assert_eq!(state.host_id.as_deref(), Some(host_c.id.as_str()));
        assert!(matches!(
            &state.bind_state,
            FileBindState::PendingBind(p) if p.host_id == host_c.id && !p.from_active_session
        ));

        // 任务结束后自动切到手动选择的 C，而不是旧的 B
        state.queue[0].status = JobStatus::Done;
        assert!(state.resolve_pending_bind(Some(&host_b), &hosts, "/data", Lang::En));
        let queued: Vec<_> = state
            .queue
            .iter()
            .filter(|j| j.status == JobStatus::Queued)
            .collect();
        assert_eq!(queued.len(), 1);
        assert_eq!(queued[0].host.id, host_c.id);
        assert_eq!(queued[0].path, "/data");

        // 切到非 SSH 会话时清除残留 PendingBind
        state.enqueue_job(
            host_a.clone(),
            ".".into(),
            "List directory".into(),
            JobAction::List,
            false,
        );
        state.queue.last_mut().unwrap().status = JobStatus::Running;
        state.request_auto_bind(Some(&host_b), &hosts, Lang::En);
        assert!(matches!(state.bind_state, FileBindState::PendingBind(_)));
        state.request_auto_bind(None, &hosts, Lang::En);
        assert_eq!(state.bind_state, FileBindState::Idle);
    }

    #[test]
    fn t02_metadata_only_host_edits_still_auto_bind_and_match() {
        let session_snapshot = sample_host();
        let mut edited = session_snapshot.clone();
        edited.label = "Alpha Renamed".into();
        edited.group = "Staging".into();
        edited.tags = vec!["api".into(), "blue".into()];
        edited.favorite = true;
        let hosts = vec![edited.clone()];

        assert_eq!(
            evaluate_session_file_binding(&session_snapshot, &hosts),
            SessionFileBindCheck::Matched(Box::new(edited.clone()))
        );

        let mut state = RemoteFileState::new(Lang::En);
        let plan = state.request_auto_bind(Some(&session_snapshot), &hosts, Lang::En);
        assert!(plan.enqueue_list_now);
        assert_eq!(plan.path_action, RemotePathAction::ResetToDot);
        assert_eq!(state.host_id.as_deref(), Some(session_snapshot.id.as_str()));
        assert_eq!(state.bind_state, FileBindState::Idle);
    }

    #[test]
    fn t02_connection_field_drift_blocks_auto_bind_fail_closed() {
        let base = sample_host();
        let base_binding = SftpHostBinding::from_host(&base);
        type HostMutator = fn(&mut Host);
        let cases: [(&str, HostMutator); 5] = [
            ("address", |h| h.address = "edited.invalid".into()),
            ("port", |h| h.port = 2222),
            ("username", |h| h.username = "root".into()),
            ("identity_file", |h| {
                h.identity_file = Some(PathBuf::from("C:\\keys\\other_key"));
            }),
            ("jump_host", |h| {
                h.jump_host = Some("other@bastion:2222".into());
            }),
        ];

        for (field_name, mutate) in cases {
            let mut edited = base.clone();
            mutate(&mut edited);
            let hosts = vec![edited.clone()];

            assert_eq!(
                evaluate_session_file_binding(&base, &hosts),
                SessionFileBindCheck::Unavailable(Box::new(
                    FileBindUnavailableReason::ConfigDrifted {
                        session_snapshot: Box::new(base.clone()),
                        current_host: Box::new(edited.clone()),
                    }
                )),
                "field {field_name} drift must return ConfigDrifted"
            );

            // 旧会话已加载旧目录，配置漂移后再打开文件面板必须 fail-closed
            let mut state = RemoteFileState::new(Lang::En);
            state.host_id = Some(base.id.clone());
            state.loaded_host = Some(base_binding.clone());
            state.loaded_remote_path = ".".into();
            state.bind_state = FileBindState::Bound(base_binding.clone());
            state.remote_entries = vec![RemoteEntry {
                name: "old.txt".into(),
                is_dir: false,
                size: Some(12),
            }];

            let plan = state.request_auto_bind(Some(&base), &hosts, Lang::En);
            assert!(
                !plan.enqueue_list_now,
                "field {field_name}: must not auto-enqueue SFTP list for drifted host"
            );
            assert!(state.queue.is_empty());
            assert!(state.host_id.is_none());
            assert!(state.remote_entries.is_empty());
            assert!(state.loaded_host.is_none());
            assert!(state.check_remote_ready(&hosts, ".").is_err());
            assert!(matches!(
                &state.bind_state,
                FileBindState::Unavailable(reason)
                    if matches!(
                        reason.as_ref(),
                        FileBindUnavailableReason::ConfigDrifted {
                            session_snapshot,
                            current_host,
                        } if session_snapshot.address == base.address
                            && current_host.as_ref() == &edited
                    )
            ));
        }

        // 在文件视图可见期间主机配置被编辑：sync_active_session_drift 立刻转入 Unavailable；
        // 但若用户手动点选主机标签接管，则不得被后续 sync 覆盖回 Unavailable。
        let mut edited = base.clone();
        edited.address = "edited.invalid".into();
        let hosts = vec![edited.clone()];
        let mut state = RemoteFileState::new(Lang::En);
        state.host_id = Some(base.id.clone());
        state.loaded_host = Some(base_binding.clone());
        state.loaded_remote_path = ".".into();
        state.bind_state = FileBindState::Bound(base_binding);
        state.remote_entries.push(RemoteEntry {
            name: "stale.txt".into(),
            is_dir: false,
            size: Some(3),
        });
        state.sync_active_session_drift(true, Some(&base), &hosts, Lang::En);
        assert!(state.remote_entries.is_empty());
        assert!(state.host_id.is_none());
        assert!(matches!(
            &state.bind_state,
            FileBindState::Unavailable(reason)
                if matches!(
                    reason.as_ref(),
                    FileBindUnavailableReason::ConfigDrifted { .. }
                )
        ));

        // 用户手动点击主机 Chip 接管后，sync 不应把手动选择覆盖回 Unavailable
        state.request_manual_host_select(&edited, Lang::En);
        assert_eq!(state.host_id.as_deref(), Some(edited.id.as_str()));
        assert_eq!(state.bind_state, FileBindState::Idle);
        state.sync_active_session_drift(true, Some(&base), &hosts, Lang::En);
        assert_eq!(state.host_id.as_deref(), Some(edited.id.as_str()));
        assert_eq!(state.bind_state, FileBindState::Idle);

        // 等待挂起绑定期间目标主机发生漂移：resolve_pending_bind 必须 fail-closed 转入 Unavailable 且零入队
        let host_a = make_host("host-a", "Alpha", "a.invalid");
        let mut pending_state = RemoteFileState::new(Lang::En);
        pending_state.host_id = Some(host_a.id.clone());
        pending_state.queue.push(make_job_with_kind(
            1,
            host_a.clone(),
            JobStatus::Running,
            JobKind::Transfer,
        ));
        pending_state.next_job = 1;
        pending_state.request_auto_bind(Some(&base), &[host_a.clone(), base.clone()], Lang::En);
        assert!(matches!(
            pending_state.bind_state,
            FileBindState::PendingBind(_)
        ));
        pending_state.queue[0].status = JobStatus::Done;
        let enqueued = pending_state.resolve_pending_bind(
            Some(&base),
            &[host_a, edited.clone()],
            ".",
            Lang::En,
        );
        assert!(!enqueued);
        assert_eq!(pending_state.queue.len(), 1);
        assert!(pending_state.host_id.is_none());
        assert_eq!(
            pending_state.bind_state,
            FileBindState::Unavailable(Box::new(FileBindUnavailableReason::ConfigDrifted {
                session_snapshot: Box::new(base),
                current_host: Box::new(edited),
            }))
        );
    }

    #[test]
    fn t02_protocol_changed_to_non_sftp_blocks_auto_bind() {
        let base = sample_host();
        for protocol in [
            HostProtocol::Telnet,
            HostProtocol::Serial,
            HostProtocol::Rdp,
        ] {
            let mut edited = base.clone();
            edited.protocol = protocol;
            let hosts = vec![edited];

            assert_eq!(
                evaluate_session_file_binding(&base, &hosts),
                SessionFileBindCheck::Unavailable(Box::new(
                    FileBindUnavailableReason::ProtocolChanged {
                        session_snapshot: Box::new(base.clone()),
                        current_protocol: protocol,
                    }
                ))
            );

            let mut state = RemoteFileState::new(Lang::En);
            let plan = state.request_auto_bind(Some(&base), &hosts, Lang::En);
            assert!(!plan.enqueue_list_now);
            assert!(state.queue.is_empty());
            assert!(state.host_id.is_none());
            assert_eq!(
                state.bind_state,
                FileBindState::Unavailable(Box::new(FileBindUnavailableReason::ProtocolChanged {
                    session_snapshot: Box::new(base.clone()),
                    current_protocol: protocol,
                }))
            );
            assert!(state.check_remote_ready(&hosts, ".").is_err());
        }
    }

    #[test]
    fn t02_host_deleted_blocks_auto_bind_and_cancels_queued_jobs() {
        let base = sample_host();
        let binding = SftpHostBinding::from_host(&base);
        assert_eq!(
            evaluate_session_file_binding(&base, &[]),
            SessionFileBindCheck::Unavailable(Box::new(FileBindUnavailableReason::HostDeleted {
                session_snapshot: Box::new(base.clone()),
            }))
        );

        let mut state = RemoteFileState::new(Lang::En);
        state.host_id = Some(base.id.clone());
        state.loaded_host = Some(binding.clone());
        state.loaded_remote_path = ".".into();
        state.bind_state = FileBindState::Bound(binding);
        state.queue.push(make_job_with_kind(
            1,
            base.clone(),
            JobStatus::Queued,
            JobKind::Transfer,
        ));
        state.next_job = 1;

        sync_sftp_host_state_for_lang(
            &[],
            &mut state.host_id,
            &mut state.loaded_host,
            &mut state.loaded_remote_path,
            &mut state.remote_entries,
            &mut state.selected_remote,
            &mut state.bind_state,
            &mut state.queue,
            &mut state.status,
            Lang::En,
        );
        assert_eq!(state.queue[0].status, JobStatus::Cancelled);

        let plan = state.request_auto_bind(Some(&base), &[], Lang::En);
        assert!(!plan.enqueue_list_now);
        assert_eq!(state.queue.len(), 1);
        assert!(state.host_id.is_none());
        assert_eq!(
            state.bind_state,
            FileBindState::Unavailable(Box::new(FileBindUnavailableReason::HostDeleted {
                session_snapshot: Box::new(base),
            }))
        );
        assert!(state.check_remote_ready(&[], ".").is_err());
    }
}
