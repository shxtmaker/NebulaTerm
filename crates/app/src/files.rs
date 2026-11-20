use crate::{shell::Workspace, theme, widgets::*};
use gpui::{prelude::*, *};
use gpui_component::input::{Input, InputState};
use ssh_transport::{RemoteEntry, SftpClient};
use std::{
    path::PathBuf,
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
        mpsc::{self, Receiver},
    },
};

#[derive(Clone)]
struct LocalEntry {
    name: String,
    path: PathBuf,
    is_dir: bool,
    size: u64,
}

struct FileResult {
    entries: anyhow::Result<Vec<RemoteEntry>>,
    host_id: String,
    path: String,
    operation: String,
    action_succeeded: bool,
}

struct JobResult {
    job_id: u64,
    result: FileResult,
}

#[derive(Clone, Copy, PartialEq)]
enum JobStatus {
    Queued,
    Running,
    Done,
    Failed,
    Cancelled,
}

impl JobStatus {
    fn label(self) -> &'static str {
        match self {
            Self::Queued => "queued",
            Self::Running => "working...",
            Self::Done => "completed",
            Self::Failed => "failed",
            Self::Cancelled => "cancelled",
        }
    }

    fn color(self) -> gpui::Hsla {
        match self {
            Self::Queued => theme::muted(),
            Self::Running => theme::accent(),
            Self::Done => theme::green(),
            Self::Failed => theme::red(),
            Self::Cancelled => theme::amber(),
        }
    }

    fn finished(self) -> bool {
        matches!(self, Self::Done | Self::Failed | Self::Cancelled)
    }
}

struct TransferJob {
    id: u64,
    label: String,
    status: JobStatus,
    detail: String,
    cancel: Arc<AtomicBool>,
    host: core_model::Host,
    path: String,
    action: Option<Box<dyn FnOnce(&SftpClient) -> anyhow::Result<()> + Send>>,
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
    loaded_host_id: Option<String>,
    status: String,
    rx: Option<Receiver<JobResult>>,
    queue: Vec<TransferJob>,
    next_job: u64,
}

impl FilesState {
    pub fn new(window: &mut Window, cx: &mut App) -> Self {
        let local_path = std::env::var_os("USERPROFILE")
            .or_else(|| std::env::var_os("HOME"))
            .map(PathBuf::from)
            .unwrap_or_else(|| PathBuf::from("."));
        let mut state = Self {
            host_id: None, remote_path: input(".", "Remote directory", window, cx), local_path,
            local_entries: Vec::new(), remote_entries: Vec::new(), selected_local: None, selected_remote: None,
            name: input("", "New name", window, cx), loaded_remote_path: String::new(), loaded_host_id: None,
            status: "Select a host and open a directory. SFTP uses verified host keys and key/agent authentication.".into(), rx: None,
            queue: Vec::new(), next_job: 0,
        };
        if let Err(error) = state.refresh_local() {
            state.status = error.to_string();
        }
        state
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

impl Workspace {
    pub fn poll_files(&mut self, cx: &mut Context<Self>) {
        if let Some(job_result) = self.files.rx.as_ref().and_then(|rx| rx.try_recv().ok()) {
            self.files.rx = None;
            let result = job_result.result;
            let cancelled = result
                .entries
                .as_ref()
                .err()
                .is_some_and(|error| format!("{error:#}").contains("cancelled"));
            if let Some(job) = self
                .files
                .queue
                .iter_mut()
                .find(|job| job.id == job_result.job_id)
            {
                job.status = match &result.entries {
                    Ok(_) => JobStatus::Done,
                    Err(_) if cancelled => JobStatus::Cancelled,
                    Err(error) => {
                        job.detail = format!("{error:#}");
                        JobStatus::Failed
                    }
                };
                if cancelled {
                    job.detail = "Stopped by user; the process tree was terminated.".into();
                }
            }
            match result.entries {
                Ok(entries) => {
                    self.files.remote_entries = entries;
                    self.files.loaded_remote_path = result.path;
                    self.files.loaded_host_id = Some(result.host_id.clone());
                    self.files.selected_remote = None;
                    self.files.status = format!(
                        "{} completed · {} entries",
                        result.operation,
                        self.files.remote_entries.len()
                    );
                    if let Err(error) = self.files.refresh_local() {
                        self.files
                            .status
                            .push_str(&format!(" · Local refresh failed: {error}"));
                    }
                    self.record(Some(result.host_id), "sftp", &result.operation, "completed");
                }
                Err(error) => {
                    if cancelled {
                        self.files.status = format!("{} cancelled", result.operation);
                        self.record(Some(result.host_id), "sftp", &result.operation, "cancelled");
                    } else if result.action_succeeded {
                        self.files.status = format!(
                            "{} completed, but directory refresh failed: {error:#}",
                            result.operation
                        );
                        self.record(
                            Some(result.host_id),
                            "sftp",
                            &result.operation,
                            "completed; refresh failed",
                        );
                    } else {
                        self.files.status = format!("{} failed: {error:#}", result.operation);
                        self.record(Some(result.host_id), "sftp", &result.operation, "failed");
                    }
                }
            }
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
        let Some(job) = self
            .files
            .queue
            .iter_mut()
            .find(|job| job.status == JobStatus::Queued)
        else {
            return;
        };
        job.status = JobStatus::Running;
        let job_id = job.id;
        let cancel = job.cancel.clone();
        let operation = job.label.clone();
        let host = job.host.clone();
        let path = job.path.clone();
        let action = job.action.take();
        let (tx, rx) = mpsc::channel();
        self.files.rx = Some(rx);
        self.files.status = format!("{operation} · {} · working...", host.label);
        let options = self.transport_options();
        std::thread::spawn(move || {
            let client = SftpClient::new(host.clone(), options).cancellable(cancel);
            let action_result = match action {
                Some(action) => action(&client),
                None => Ok(()),
            };
            let action_succeeded = operation != "List directory" && action_result.is_ok();
            let entries = action_result.and_then(|()| client.list(&path));
            let _ = tx.send(JobResult {
                job_id,
                result: FileResult {
                    entries,
                    host_id: host.id,
                    path,
                    operation,
                    action_succeeded,
                },
            });
        });
        cx.notify();
    }

    fn run_sftp(
        &mut self,
        operation: String,
        action: impl FnOnce(&SftpClient) -> anyhow::Result<()> + Send + 'static,
        cx: &mut Context<Self>,
    ) {
        let Some(host) = self
            .files
            .host_id
            .as_ref()
            .and_then(|id| self.data.hosts.iter().find(|host| &host.id == id))
            .cloned()
        else {
            self.message("Select an SFTP host first.", true, cx);
            return;
        };
        let path = self.files.remote_path.read(cx).value().to_string();
        if path.trim().is_empty() {
            self.message("Enter a remote directory.", true, cx);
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
            action: Some(Box::new(action)),
        });
        self.pump_queue(cx);
    }

    fn remote_ready(&mut self, cx: &mut Context<Self>) -> Option<SftpTarget> {
        let Some(host) = self
            .files
            .host_id
            .as_ref()
            .and_then(|id| self.data.hosts.iter().find(|host| &host.id == id))
            .cloned()
        else {
            self.message("Select an existing SFTP host first.", true, cx);
            return None;
        };
        if self.files.loaded_host_id != self.files.host_id
            || self.files.loaded_remote_path != self.files.remote_path.read(cx).value().as_str()
        {
            self.message("Open the selected remote directory and wait for it to load before modifying files.", true, cx);
            None
        } else {
            Some(SftpTarget {
                host,
                path: self.files.loaded_remote_path.clone(),
            })
        }
    }

    fn sftp_target_ready(&mut self, target: &SftpTarget, cx: &mut Context<Self>) -> bool {
        let Some(current) = self.remote_ready(cx) else {
            return false;
        };
        // A different, fully loaded directory must not inherit an earlier confirmation.
        if current != *target {
            self.message("The SFTP host or directory changed while the dialog was open. Retry the operation.", true, cx);
            false
        } else {
            true
        }
    }

    fn confirm_transfer(
        &mut self,
        target: SftpTarget,
        operation: String,
        description: &str,
        action: impl FnOnce(&SftpClient) -> anyhow::Result<()> + Send + 'static,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        if !self.sftp_target_ready(&target, cx) {
            return;
        }
        let description = format!(
            "Host: {} · {}:{}\n\n{description}",
            target.host.label,
            target.host.destination(),
            target.host.port
        );
        let confirmed = confirm_dialog(window, cx, &description);
        cx.spawn_in(window, async move |this, cx| {
            if confirmed.await {
                let _ = this.update(cx, |this, cx| {
                    if this.sftp_target_ready(&target, cx) {
                        this.run_sftp(operation, action, cx);
                    }
                });
            }
        })
        .detach();
    }

    fn upload_file(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let Some(target) = self.remote_ready(cx) else {
            return;
        };
        let Some(entry) = self
            .files
            .selected_local
            .and_then(|i| self.files.local_entries.get(i))
            .cloned()
        else {
            self.message("Select a local file first.", true, cx);
            return;
        };
        if entry.is_dir {
            let remote = remote_join(&target.path, &entry.name);
            self.confirm_transfer(
                target,
                format!("Upload folder {}", entry.name),
                &format!(
                    "Recursively upload {} including all subfolders to {} on the selected host? Existing destination files will be overwritten.",
                    entry.path.display(),
                    remote
                ),
                move |client| client.upload_tree(&entry.path, &remote),
                window,
                cx,
            );
            return;
        }
        let remote = remote_join(&target.path, &entry.name);
        self.confirm_transfer(
            target,
            format!("Upload {}", entry.name),
            &format!(
                "Upload {} to {} on the selected host? An existing destination file will be overwritten.",
                entry.path.display(),
                remote
            ),
            move |client| client.upload(&entry.path, &remote),
            window,
            cx,
        );
    }

    fn download_file(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let Some(target) = self.remote_ready(cx) else {
            return;
        };
        let Some(entry) = self
            .files
            .selected_remote
            .and_then(|i| self.files.remote_entries.get(i))
        else {
            self.message("Select a remote file first.", true, cx);
            return;
        };
        if entry.is_dir {
            let name = entry.name.clone();
            let remote = remote_join(&target.path, &name);
            let operation = format!("Download folder {name}");
            let selected = pick_path(cx, "Choose download destination folder", true);
            cx.spawn_in(window, async move |this, cx| match selected.await {
                Ok(Some(local)) => {
                    let _ = this.update_in(cx, |this, window, cx| {
                        this.confirm_transfer(
                            target,
                            operation,
                            &format!(
                                "Recursively download {remote} into {}? A subfolder named {name} will be created and existing destination files may be overwritten.",
                                local.display()
                            ),
                            move |client| client.download_tree(&remote, &local),
                            window,
                            cx,
                        );
                    });
                }
                Ok(None) => {}
                Err(error) => {
                    let _ = this.update(cx, |this, cx| {
                        this.message(format!("Could not choose a download destination: {error:#}"), true, cx);
                    });
                }
            })
            .detach();
            return;
        }
        let name = entry.name.clone();
        let remote = remote_join(&target.path, &name);
        let operation = format!("Download {name}");
        // Keep this target across both the save chooser and the confirmation.
        let selected = save_path(cx, &self.files.local_path, &name);
        cx.spawn_in(window, async move |this, cx| {
            match selected.await {
                Ok(Some(local)) => {
                    let _ = this.update_in(cx, |this, window, cx| {
                        this.confirm_transfer(
                            target,
                            operation,
                            &format!(
                                "Download {remote} from the selected host to {}? An existing destination file will be overwritten.",
                                local.display()
                            ),
                            move |client| client.download(&remote, &local),
                            window,
                            cx,
                        );
                    });
                }
                Ok(None) => {}
                Err(error) => {
                    let _ = this.update(cx, |this, cx| {
                        this.message(format!("Could not choose a download destination: {error:#}"), true, cx);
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
        let Some(target) = self.remote_ready(cx) else {
            return;
        };
        let name = self.files.name.read(cx).value().to_string();
        if !delete
            && (name.trim().is_empty()
                || name.contains(['/', '\\', '\n', '\r', '\0'])
                || matches!(name.as_str(), "." | ".."))
        {
            self.message("Enter a single valid file or directory name.", true, cx);
            return;
        }
        let destination = remote_join(&target.path, &name);
        if rename || delete {
            let Some(entry) = self
                .files
                .selected_remote
                .and_then(|i| self.files.remote_entries.get(i))
            else {
                self.message("Select a remote item first.", true, cx);
                return;
            };
            let source = remote_join(&target.path, &entry.name);
            let is_dir = entry.is_dir;
            if delete {
                self.confirm_transfer(
                    target,
                    format!("Remove {source}"),
                    &format!("Permanently remove {source} from the remote host? Directories must be empty."),
                    move |client| client.remove(&source, is_dir),
                    window,
                    cx,
                );
            } else {
                self.confirm_transfer(
                    target,
                    format!("Rename {source}"),
                    &format!("Rename {source} to {destination} on the remote host?"),
                    move |client| client.rename(&source, &destination),
                    window,
                    cx,
                );
            }
        } else {
            self.confirm_transfer(
                target,
                format!("Create {destination}"),
                &format!("Create directory {destination} on the remote host?"),
                move |client| client.mkdir(&destination),
                window,
                cx,
            );
        }
    }

    fn choose_local_folder(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let selected = pick_path(cx, "Choose a local folder", true);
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
                    this.message(
                        format!("Could not choose a local folder: {error:#}"),
                        true,
                        cx,
                    );
                });
            }
        })
        .detach();
    }

    pub fn render_files(&mut self, _: &mut Window, cx: &mut Context<Self>) -> Div {
        div().flex().flex_col().size_full()
            .child(div().p_6().child(section_title("SFTP", "Move files between your computer and your infrastructure.")))
            .child(div().px_6().pb_4().flex().flex_wrap().gap_2()
                .children(self.data.hosts.iter().enumerate().map(|(index, host)| {
                    let id = host.id.clone();
                    button(("sftp-host", index), host.label.clone()).when(self.files.host_id.as_ref() == Some(&host.id), |b| b.border_color(theme::accent()).text_color(theme::accent()))
                        .on_click(cx.listener(move |this, _, _, cx| {
                            if !this.running_job() { this.files.host_id = Some(id.clone()); this.files.remote_entries.clear(); this.files.loaded_host_id = None; this.files.selected_remote = None; cx.notify(); }
                        }))
                })))
            .when(self.data.hosts.is_empty(), |body| body.child(empty("No saved hosts", "Add a host in Vaults first. Connect once in the terminal to verify its fingerprint before using SFTP.")))
            .child(div().flex().flex_1().min_h_0().border_t_1().border_color(theme::border())
                .child(div().w(relative(0.5)).flex().flex_col().min_w_0()
                    .child(div().p_4().flex().flex_col().gap_3().border_b_1().border_color(theme::border())
                        .child(div().flex().justify_between().child(badge("LOCAL", theme::muted()))
                            .child(button("choose-local-folder", "Choose folder").on_click(cx.listener(|this, _, window, cx| this.choose_local_folder(window, cx)))))
                        .child(div().text_xs().text_color(theme::muted()).truncate().child(self.files.local_path.to_string_lossy().into_owned())))
                    .child(button("local-parent", "↑ Parent directory").on_click(cx.listener(|this, _, _, cx| {
                        if let Some(parent) = this.files.local_path.parent() { this.files.local_path = parent.to_path_buf(); if let Err(error) = this.files.refresh_local() { this.message(error.to_string(), true, cx); } cx.notify(); }
                    })))
                    .child(div().id("local-files-scroll").overflow_y_scroll().flex_1().min_h_0().children(self.files.local_entries.iter().enumerate().map(|(index, entry)| {
                        let path = entry.path.clone();
                        let is_dir = entry.is_dir;
                        div().id(("local-file", index)).flex().items_center().gap_2().p_3().cursor_pointer()
                            .bg(if self.files.selected_local == Some(index) { theme::elevated() } else { theme::background() }).hover(|s| s.bg(theme::panel()))
                            .child(div().text_color(if is_dir { theme::accent() } else { theme::muted() }).child(if is_dir { "□" } else { "·" }))
                            .child(div().flex_1().truncate().child(entry.name.clone()))
                            .child(div().text_xs().text_color(theme::muted()).child(if is_dir { "Folder".into() } else { format!("{} B", entry.size) }))
                            .when(is_dir, |body| body.child(button(("local-open", index), "Open").on_click(cx.listener(move |this, _, _, cx| {
                                cx.stop_propagation(); this.files.local_path = path.clone(); if let Err(error) = this.files.refresh_local() { this.message(error.to_string(), true, cx); } cx.notify();
                            }))))
                            .on_click(cx.listener(move |this, _, _, cx| { this.files.selected_local = Some(index); cx.notify(); }))
                    }))))
                .child(div().w(relative(0.5)).flex().flex_col().min_w_0().border_l_1().border_color(theme::border())
                    .child(div().p_4().flex().flex_col().gap_3().border_b_1().border_color(theme::border())
                        .child(badge("REMOTE", theme::accent()))
                        .child(div().flex().gap_2().child(div().flex_1().child(Input::new(&self.files.remote_path))).child(primary("remote-go", "Go").on_click(cx.listener(|this, _, _, cx| this.run_sftp("List directory".into(), |_| Ok(()), cx))))))
                    .child(button("remote-parent", "↑ Parent directory").on_click(cx.listener(|this, _, window, cx| {
                        if this.running_job() { return; }
                        let current = this.files.remote_path.read(cx).value().to_string();
                        let parent = if current == "/" { "/".into() } else { remote_join(&current, "..") };
                        this.files.remote_path.update(cx, |state, cx| state.set_value(parent, window, cx));
                        this.run_sftp("List directory".into(), |_| Ok(()), cx);
                    })))
                    .child(div().id("remote-files-scroll").overflow_y_scroll().flex_1().min_h_0().children(self.files.remote_entries.iter().enumerate().map(|(index, entry)| {
                        let path = remote_join(&self.files.loaded_remote_path, &entry.name);
                        div().id(("remote-file", index)).flex().items_center().gap_2().p_3().cursor_pointer()
                            .bg(if self.files.selected_remote == Some(index) { theme::elevated() } else { theme::background() }).hover(|s| s.bg(theme::panel()))
                            .child(div().text_color(if entry.is_dir { theme::accent() } else { theme::muted() }).child(if entry.is_dir { "□" } else { "·" }))
                            .child(div().flex_1().truncate().child(entry.name.clone()))
                            .child(div().text_xs().text_color(theme::muted()).child(entry.size.map(|size| format!("{size} B")).unwrap_or_default()))
                            .when(entry.is_dir, |body| body.child(button(("remote-open", index), "Open").on_click(cx.listener(move |this, _, window, cx| {
                                cx.stop_propagation(); if this.running_job() { return; }
                                this.files.remote_path.update(cx, |state, cx| state.set_value(path.clone(), window, cx)); this.run_sftp("List directory".into(), |_| Ok(()), cx);
                            }))))
                            .on_click(cx.listener(move |this, _, _, cx| { this.files.selected_remote = Some(index); cx.notify(); }))
                    })))))
            .child(div().p_4().flex().flex_col().gap_3().border_t_1().border_color(theme::border())
                .child(div().flex().flex_wrap().items_center().gap_2()
                    .child(primary("upload-file", "Upload  →").on_click(cx.listener(|this, _, window, cx| this.upload_file(window, cx))))
                    .child(button("download-file", "←  Download").on_click(cx.listener(|this, _, window, cx| this.download_file(window, cx))))
                    .child(div().w(px(155.)).child(Input::new(&self.files.name)))
                    .child(button("remote-mkdir", "New folder").on_click(cx.listener(|this, _, window, cx| this.modify_remote(false, false, window, cx))))
                    .child(button("remote-rename", "Rename").on_click(cx.listener(|this, _, window, cx| this.modify_remote(true, false, window, cx))))
                    .child(button("remote-delete", "Remove").text_color(theme::red()).on_click(cx.listener(|this, _, window, cx| this.modify_remote(false, true, window, cx)))))
                .when(!self.files.queue.is_empty(), |body| body.child(self.render_transfer_queue(cx)))
                .child(div().text_xs().text_color(theme::muted()).child(self.files.status.clone())))
    }

    fn render_transfer_queue(&self, cx: &mut Context<Self>) -> Div {
        let rows =
            self.files.queue.iter().enumerate().map(|(index, job)| {
                let id = job.id;
                let cancellable = matches!(job.status, JobStatus::Queued | JobStatus::Running);
                div()
                    .flex()
                    .items_center()
                    .gap_2()
                    .px_2()
                    .py_1()
                    .rounded_md()
                    .bg(theme::panel())
                    .child(
                        div()
                            .flex_1()
                            .min_w_0()
                            .truncate()
                            .text_sm()
                            .child(job.label.clone()),
                    )
                    .child(
                        div()
                            .text_xs()
                            .text_color(job.status.color())
                            .child(job.status.label()),
                    )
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
                        row.child(button(("cancel-transfer", index), "Cancel").on_click(
                            cx.listener(move |this, _, _, cx| {
                                if let Some(job) =
                                    this.files.queue.iter_mut().find(|job| job.id == id)
                                {
                                    match job.status {
                                        JobStatus::Queued => {
                                            job.status = JobStatus::Cancelled;
                                            job.detail = "Removed from queue before start.".into();
                                        }
                                        JobStatus::Running => {
                                            job.cancel.store(true, Ordering::Release);
                                        }
                                        _ => {}
                                    }
                                }
                                cx.notify();
                            }),
                        ))
                    })
            });
        div()
            .flex()
            .flex_col()
            .gap_2()
            .child(
                div()
                    .flex()
                    .items_center()
                    .justify_between()
                    .child(
                        div()
                            .text_xs()
                            .text_color(theme::muted())
                            .child(format!("TRANSFERS · {}", self.files.queue.len())),
                    )
                    .child(
                        button("clear-finished-transfers", "Clear finished").on_click(cx.listener(
                            |this, _, _, cx| {
                                this.files.queue.retain(|job| !job.status.finished());
                                cx.notify();
                            },
                        )),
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
