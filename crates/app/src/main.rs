#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

mod assistant;
mod command_assist;
mod exit_guard;
mod files;
mod hosts;
mod icons;
mod library;
mod mcp_bridge;
mod migration;
mod settings_mcp;
mod shell;
mod terminal;
mod theme;
mod tray;
mod updater;
mod widgets;

use core_model::i18n::{Lang, tr};
use gpui::{prelude::*, *};
use gpui_component::Root;
use std::cell::{Cell, RefCell};
use std::path::PathBuf;
use std::rc::Rc;
use std::sync::Arc;
use tray::{TrayCommand, TrayController};
use workspace_store::Store;

struct ManagedWindow {
    id: u64,
    handle: AnyWindowHandle,
    hwnd: Option<isize>,
    workspace: WeakEntity<shell::Workspace>,
    hidden: bool,
}

struct AppShellState {
    data_dir: PathBuf,
    tray: Option<Rc<TrayController>>,
    windows: Vec<ManagedWindow>,
    next_window_id: u64,
    tray_keep_alive: bool,
    exit_guard: exit_guard::ExitCoordinator,
    pending_update_installer: Option<updater::VerifiedDownload>,
    migration: migration::MigrationCoordinator,
    mcp_host: mcp_bridge::McpRuntimeHost,
}

/// 可参与跨窗口数据目录迁移协调的窗口实体接口（用于生产 `Workspace` 与无头 GPUI 测试共用同一套无重入调度）。
pub(crate) trait MigrationWindowParticipant: Sized + 'static {
    fn migration_lang(&self) -> Lang;
    fn migration_activity(&self, cx: &App) -> migration::WindowActivitySnapshot;
    fn set_migration_busy(&mut self, active: bool, cx: &mut Context<Self>);
    fn notify_migration_already_busy(&mut self, cx: &mut Context<Self>);
    fn apply_migration_request(
        &mut self,
        target_dir: PathBuf,
        activity: migration::MigrationActivityReport,
        cx: &mut Context<Self>,
    );
    fn notify_migration_begin_error(&mut self, msg: String, cx: &mut Context<Self>);
}

fn collect_migration_activity_for<T: MigrationWindowParticipant>(
    windows: &[WeakEntity<T>],
    cx: &App,
) -> migration::MigrationActivityReport {
    let mut report = migration::MigrationActivityReport::default();
    for ws in windows {
        if let Ok(snapshot) = ws.read_with(cx, |ws, cx| ws.migration_activity(cx)) {
            report.record_window(snapshot);
        }
    }
    report
}

fn request_migration_for<T: MigrationWindowParticipant>(
    coordinator: &migration::MigrationCoordinator,
    windows: &[WeakEntity<T>],
    source_ws: EntityId,
    target_dir: PathBuf,
    cx: &mut App,
) {
    let Some(target_ws) = windows
        .iter()
        .find(|ws| ws.entity_id() == source_ws)
        .cloned()
    else {
        return;
    };
    if coordinator.is_locked() {
        let _ = target_ws.update(cx, |ws, cx| ws.notify_migration_already_busy(cx));
        return;
    }
    let activity = collect_migration_activity_for(windows, cx);
    let _ = target_ws.update(cx, |ws, cx| {
        ws.apply_migration_request(target_dir, activity, cx);
    });
}

fn try_begin_migration_for<T: MigrationWindowParticipant>(
    coordinator: &migration::MigrationCoordinator,
    windows: &[WeakEntity<T>],
    source_ws: EntityId,
    cx: &mut App,
) -> Option<(WeakEntity<T>, migration::MigrationWriteGuard)> {
    let target_ws = windows
        .iter()
        .find(|ws| ws.entity_id() == source_ws)
        .cloned()?;
    let lang = target_ws
        .read_with(cx, |ws, _| ws.migration_lang())
        .unwrap_or_default();
    let activity = collect_migration_activity_for(windows, cx);
    let guard = match coordinator.try_begin(&activity, lang) {
        Ok(guard) => guard,
        Err(msg) => {
            let _ = target_ws.update(cx, |ws, cx| ws.notify_migration_begin_error(msg, cx));
            return None;
        }
    };
    for ws in windows {
        let _ = ws.update(cx, |ws, cx| ws.set_migration_busy(true, cx));
    }
    Some((target_ws, guard))
}

fn finish_migration_unlock_for<T: MigrationWindowParticipant>(
    windows: &[WeakEntity<T>],
    guard: migration::MigrationWriteGuard,
    cx: &mut App,
) {
    for ws in windows {
        let _ = ws.update(cx, |ws, cx| ws.set_migration_busy(false, cx));
    }
    drop(guard);
}

/// 跨窗口共享的桌面壳层控制器（注册为 GPUI Global）。
#[derive(Clone)]
pub struct AppShellController {
    inner: Rc<RefCell<AppShellState>>,
}

impl Global for AppShellController {}

impl AppShellController {
    pub fn open_new_window(&self, cx: &mut App) {
        if let Err(error) = open_workspace_window(&self.inner, cx) {
            eprintln!("Could not open new NebulaTerm window: {error:#}");
        }
    }

    pub fn set_tray_keep_alive(&self, enabled: bool) {
        self.inner.borrow_mut().tray_keep_alive = enabled;
    }

    pub fn set_tray_language(&self, lang: Lang) {
        if let Some(tray) = &self.inner.borrow().tray {
            tray.set_language(lang);
        }
    }

    pub fn set_windows_dark_mode(&self, is_dark: bool) {
        for win in &self.inner.borrow().windows {
            if let Some(hwnd) = win.hwnd {
                tray::apply_window_theme(hwnd, is_dark);
            }
        }
    }

    pub fn start_window_move(&self, handle: AnyWindowHandle) {
        let hwnd = self
            .inner
            .borrow()
            .windows
            .iter()
            .find(|w| w.handle == handle)
            .and_then(|w| w.hwnd);
        if let Some(hwnd) = hwnd {
            tray::start_window_move(hwnd);
        }
    }

    pub fn is_migration_in_progress(&self) -> bool {
        self.inner.borrow().migration.is_locked()
    }

    pub fn mcp_in_flight_requests(&self) -> usize {
        self.inner.borrow().mcp_host.in_flight_requests()
    }

    pub fn mcp_is_draining(&self) -> bool {
        self.inner.borrow().mcp_host.is_draining()
    }

    pub fn mcp_server_status(&self) -> (bool, Option<String>, Option<String>) {
        let state = self.inner.borrow();
        (
            state.mcp_host.is_running(),
            state.mcp_host.bound_url().map(str::to_string),
            state.mcp_host.last_error().map(str::to_string),
        )
    }

    pub fn mcp_ensure_bearer_token(
        &self,
        store: &Store,
    ) -> anyhow::Result<zeroize::Zeroizing<String>> {
        self.inner.borrow().mcp_host.ensure_bearer_token(store)
    }

    pub fn reconcile_mcp_settings(
        &self,
        store: &Store,
        settings: &core_model::McpServerSettings,
        builtin: core_model::BuiltinAssistantPolicy,
    ) -> anyhow::Result<()> {
        self.inner
            .borrow_mut()
            .mcp_host
            .reconcile_settings(store, settings, builtin)
    }

    pub fn rotate_mcp_bearer_token(
        &self,
        store: &Store,
    ) -> anyhow::Result<zeroize::Zeroizing<String>> {
        self.inner.borrow_mut().mcp_host.rotate_bearer_token(store)
    }

    pub fn sync_mcp_workspace_data(&self, data: &core_model::WorkspaceData) {
        self.inner
            .borrow()
            .mcp_host
            .backend()
            .sync_workspace_data(data);
    }

    /// 在顶层 `App` 上下文（无任何 `Workspace` 活跃借用）检查跨窗口活跃状态并向发起窗口弹出迁移确认。
    pub fn request_data_dir_migration_from(
        &self,
        source_ws: EntityId,
        target_dir: PathBuf,
        cx: &mut App,
    ) {
        let (coordinator, workspaces, mcp_in_flight) = {
            let state = self.inner.borrow();
            (
                state.migration.clone(),
                state
                    .windows
                    .iter()
                    .map(|w| w.workspace.clone())
                    .collect::<Vec<_>>(),
                state.mcp_host.in_flight_requests(),
            )
        };
        if mcp_in_flight > 0 {
            if let Some(target_ws) = workspaces
                .iter()
                .find(|ws| ws.entity_id() == source_ws)
                .cloned()
            {
                let mut activity = collect_migration_activity_for(&workspaces, cx);
                activity.total_mcp_requests = activity.total_mcp_requests.max(mcp_in_flight);
                let _ = target_ws.update(cx, |ws, cx| {
                    ws.apply_migration_request(target_dir, activity, cx);
                });
            }
            return;
        }
        request_migration_for(&coordinator, &workspaces, source_ws, target_dir, cx);
    }

    /// 在顶层 `App` 上下文（无任何 `Workspace` 活跃借用）校验空闲、获取跨窗口写锁并启动后台迁移任务。
    pub fn begin_data_dir_migration_from(
        &self,
        source_ws: EntityId,
        source_handle: AnyWindowHandle,
        target_dir: PathBuf,
        cx: &mut App,
    ) {
        // 先令本地 MCP Server 进入 Draining 阻断新请求，再核验在途 MCP 请求是否已归零。
        let (coordinator, workspaces, mcp_in_flight) = {
            let state = self.inner.borrow();
            state.mcp_host.set_draining(true);
            (
                state.migration.clone(),
                state
                    .windows
                    .iter()
                    .map(|w| w.workspace.clone())
                    .collect::<Vec<_>>(),
                state.mcp_host.in_flight_requests(),
            )
        };
        if mcp_in_flight > 0 {
            self.inner.borrow().mcp_host.set_draining(false);
            if let Some(target_ws) = workspaces
                .iter()
                .find(|ws| ws.entity_id() == source_ws)
                .cloned()
            {
                let _ = target_ws.update(cx, |ws, cx| {
                    let lang = ws.migration_lang();
                    let report = migration::MigrationActivityReport {
                        total_mcp_requests: mcp_in_flight,
                        ..Default::default()
                    };
                    ws.notify_migration_begin_error(report.format_blocker_message(lang), cx);
                });
            }
            return;
        }
        if let Some((target_ws, guard)) =
            try_begin_migration_for(&coordinator, &workspaces, source_ws, cx)
        {
            let ctrl = self.clone();
            let _ = target_ws.update(cx, |ws, cx| {
                ws.start_background_data_dir_migration(
                    target_dir,
                    source_handle,
                    Some(ctrl),
                    Some(guard),
                    cx,
                );
            });
        } else {
            self.inner.borrow().mcp_host.set_draining(false);
        }
    }

    /// 结束跨窗口迁移：若切换目录则通知其余窗口热切换，并释放写锁、恢复可写与 MCP 接单状态。
    pub fn finish_migration(
        &self,
        guard: migration::MigrationWriteGuard,
        switched_dir: Option<(PathBuf, AnyWindowHandle)>,
        cx: &mut App,
    ) {
        if let Some((new_dir, source_handle)) = switched_dir {
            self.update_data_dir(new_dir, source_handle, cx);
        }
        self.inner.borrow().mcp_host.set_draining(false);
        let workspaces: Vec<_> = self
            .inner
            .borrow()
            .windows
            .iter()
            .map(|w| w.workspace.clone())
            .collect();
        finish_migration_unlock_for(&workspaces, guard, cx);
    }

    /// 切换数据存储目录后，同步更新壳层状态、MCP 宿主工作区目录与其他已打开窗口的数据目录与存储句柄。
    pub fn update_data_dir(&self, new_dir: PathBuf, source_handle: AnyWindowHandle, cx: &mut App) {
        let other_windows: Vec<(AnyWindowHandle, WeakEntity<shell::Workspace>)> = {
            let mut state = self.inner.borrow_mut();
            state.data_dir = new_dir.clone();
            state
                .windows
                .iter()
                .filter(|w| w.handle != source_handle)
                .map(|w| (w.handle, w.workspace.clone()))
                .collect()
        };
        if let Ok(store) = Store::open(new_dir.join("workspace.db"))
            && let Ok(loaded) = store.load()
        {
            let mut state = self.inner.borrow_mut();
            state.mcp_host.backend().sync_workspace_data(&loaded);
            if let Err(err) = state.mcp_host.update_workspace_dir(
                new_dir.clone(),
                &store,
                &loaded.preferences.mcp_server,
                loaded.preferences.builtin_assistant_policy.clone(),
            ) {
                eprintln!("Warning: failed updating local MCP server after migration: {err:#}");
            }
        } else {
            let state = self.inner.borrow();
            state.mcp_host.backend().set_workspace_dir(new_dir.clone());
            state.mcp_host.gateway().on_workspace_dir_changed();
        }
        for (handle, ws) in other_windows {
            let dir_for_win = new_dir.clone();
            let ws_for_win = ws.clone();
            let updated_with_window = handle
                .update(cx, |_, window, cx| {
                    let _ = ws_for_win.update(cx, |ws, cx| {
                        ws.adopt_migrated_data_dir(dir_for_win, Some(window), cx);
                    });
                })
                .is_ok();
            if !updated_with_window {
                let dir_fallback = new_dir.clone();
                let _ = ws.update(cx, |ws, cx| {
                    ws.adopt_migrated_data_dir(dir_fallback, None, cx);
                });
            }
        }
    }

    fn collect_dirty_editors(&self, cx: &App) -> Vec<exit_guard::DirtyEditorRef> {
        let snapshots: Vec<(u64, bool, WeakEntity<shell::Workspace>)> = self
            .inner
            .borrow()
            .windows
            .iter()
            .map(|w| (w.id, w.hidden, w.workspace.clone()))
            .collect();
        let mut dirty = Vec::new();
        for (window_id, hidden, ws) in snapshots {
            if let Ok(Some(info)) = ws.read_with(cx, |ws, cx| {
                ws.dirty_remote_editor_info(window_id, hidden, cx)
            }) {
                dirty.push(info);
            }
        }
        dirty
    }

    fn clear_exit_prompts(&self, cx: &mut App) {
        let windows: Vec<_> = self
            .inner
            .borrow()
            .windows
            .iter()
            .map(|w| (w.handle, w.workspace.clone()))
            .collect();
        for (handle, ws) in windows {
            let ws_for_win = ws.clone();
            let updated = handle
                .update(cx, |_, window, cx| {
                    let _ = ws_for_win.update(cx, |ws, cx| {
                        ws.set_exit_overlay(None, Some(window), cx);
                    });
                })
                .is_ok();
            if !updated {
                let _ = ws.update(cx, |ws, cx| ws.set_exit_overlay(None, None, cx));
            }
        }
    }

    pub fn focus_window_by_id(&self, window_id: u64, cx: &mut App) {
        self.restore_and_focus_window(window_id, cx);
    }

    fn restore_and_focus_window(&self, window_id: u64, cx: &mut App) {
        let target = {
            let mut state = self.inner.borrow_mut();
            let Some(entry) = state.windows.iter_mut().find(|w| w.id == window_id) else {
                return;
            };
            let was_hidden = entry.hidden;
            entry.hidden = false;
            (
                entry.handle,
                entry.hwnd,
                entry.workspace.clone(),
                was_hidden,
            )
        };
        let (handle, hwnd, workspace, was_hidden) = target;
        if was_hidden {
            if let Some(hwnd) = hwnd {
                tray::show_window(hwnd);
            }
            let _ = workspace.update(cx, |ws, cx| ws.set_window_hidden(false, cx));
        }
        let _ = handle.update(cx, |_, window, _| {
            window.activate_window();
        });
    }

    fn sync_exit_prompt_ui(&self, cx: &mut App) {
        let prompt_window_id = {
            let state = self.inner.borrow();
            state.exit_guard.prompt_window_id()
        };
        let Some(prompt_window_id) = prompt_window_id else {
            self.clear_exit_prompts(cx);
            return;
        };
        let dirty = self.collect_dirty_editors(cx);
        let primary = dirty
            .iter()
            .find(|d| d.window_id == prompt_window_id)
            .cloned()
            .or_else(|| dirty.first().cloned());
        self.restore_and_focus_window(prompt_window_id, cx);
        let window_overlays: Vec<_> = {
            let state = self.inner.borrow();
            state
                .windows
                .iter()
                .map(|w| {
                    let overlay = state.exit_guard.window_overlay(w.id).map(|ov| match ov {
                        exit_guard::ExitWindowOverlay::PrimaryPrompt {
                            is_single_window,
                            is_update_install,
                            saving,
                        } => shell::ExitOverlayState::PrimaryPrompt(shell::ExitPromptState {
                            dirty_count: dirty.len().max(1),
                            file_name: primary
                                .as_ref()
                                .map(|p| p.file_name.clone())
                                .unwrap_or_default(),
                            host_label: primary
                                .as_ref()
                                .map(|p| p.host_label.clone())
                                .unwrap_or_default(),
                            remote_path: primary
                                .as_ref()
                                .map(|p| p.remote_path.clone())
                                .unwrap_or_default(),
                            is_single_window,
                            is_update_install,
                            saving,
                        }),
                        exit_guard::ExitWindowOverlay::FrozenWaiting {
                            primary_window_id,
                            is_update_install,
                            saving,
                        } => shell::ExitOverlayState::FrozenWaiting {
                            primary_window_id,
                            is_update_install,
                            saving,
                        },
                    });
                    (w.handle, w.workspace.clone(), overlay)
                })
                .collect()
        };
        for (handle, ws, overlay) in window_overlays {
            let ws_for_win = ws.clone();
            let overlay_for_win = overlay.clone();
            let updated = handle
                .update(cx, |_, window, cx| {
                    let _ = ws_for_win.update(cx, |ws, cx| {
                        ws.set_exit_overlay(overlay_for_win, Some(window), cx);
                    });
                })
                .is_ok();
            if !updated {
                let _ = ws.update(cx, |ws, cx| ws.set_exit_overlay(overlay, None, cx));
            }
        }
    }

    fn focus_active_exit_window(&self, cx: &mut App) {
        let window_id = self.inner.borrow().exit_guard.prompt_window_id();
        if let Some(id) = window_id {
            self.restore_and_focus_window(id, cx);
        }
    }

    fn handle_window_should_close(
        &self,
        any_handle: AnyWindowHandle,
        fallback_hwnd: Option<isize>,
        window: &mut Window,
        cx: &mut App,
    ) -> bool {
        let (is_proceeding, visible_count, total_windows, has_tray, fallback_keep_alive, win_info) = {
            let state = self.inner.borrow();
            let win_info = state
                .windows
                .iter()
                .find(|w| w.handle == any_handle)
                .map(|w| (w.id, w.hidden, w.hwnd, w.workspace.clone()));
            (
                state.exit_guard.is_proceeding(),
                state.windows.iter().filter(|w| !w.hidden).count(),
                state.windows.len(),
                state.tray.is_some(),
                state.tray_keep_alive,
                win_info,
            )
        };
        let Some((window_id, was_hidden, cached_hwnd, weak_ws)) = win_info else {
            return true;
        };
        if is_proceeding {
            let _ = weak_ws.update(cx, |ws, cx| ws.shutdown_cleanup(cx));
            self.inner
                .borrow_mut()
                .windows
                .retain(|w| w.handle != any_handle);
            return true;
        }
        let keep_alive = weak_ws
            .read_with(cx, |ws, _| ws.data.preferences.tray_keep_alive)
            .unwrap_or(fallback_keep_alive);
        match exit_guard::ExitCoordinator::route_window_close(
            keep_alive,
            has_tray,
            visible_count,
            total_windows,
            window_id,
        ) {
            exit_guard::WindowCloseRouting::MinimizeToTray => {
                if let Some(hwnd) = cached_hwnd
                    .or(fallback_hwnd)
                    .or_else(|| window_hwnd(window))
                {
                    tray::hide_window(hwnd);
                    if let Some(entry) = self
                        .inner
                        .borrow_mut()
                        .windows
                        .iter_mut()
                        .find(|w| w.handle == any_handle)
                    {
                        entry.hidden = true;
                    }
                    let _ = weak_ws.update(cx, |ws, cx| ws.set_window_hidden(true, cx));
                    return false;
                }
                // 无原生 HWND 的平台（如非 Windows 托盘不可隐藏时）走正常关闭流程。
                let dirty_editor = weak_ws
                    .read_with(cx, |ws, cx| {
                        ws.dirty_remote_editor_info(window_id, was_hidden, cx)
                    })
                    .ok()
                    .flatten();
                let decision = self
                    .inner
                    .borrow_mut()
                    .exit_guard
                    .begin_single_window_close(window_id, dirty_editor);
                self.finish_close_decision(decision, any_handle, &weak_ws, cx)
            }
            exit_guard::WindowCloseRouting::CloseSingleWindow { window_id } => {
                let dirty_editor = weak_ws
                    .read_with(cx, |ws, cx| {
                        ws.dirty_remote_editor_info(window_id, was_hidden, cx)
                    })
                    .ok()
                    .flatten();
                let decision = self
                    .inner
                    .borrow_mut()
                    .exit_guard
                    .begin_single_window_close(window_id, dirty_editor);
                self.finish_close_decision(decision, any_handle, &weak_ws, cx)
            }
            exit_guard::WindowCloseRouting::QuitApp => {
                let dirty_editors = self.collect_dirty_editors(cx);
                let decision = self.inner.borrow_mut().exit_guard.begin_app_exit(
                    exit_guard::ExitTrigger::WindowClose { window_id },
                    dirty_editors,
                );
                self.finish_close_decision(decision, any_handle, &weak_ws, cx)
            }
        }
    }

    fn finish_close_decision(
        &self,
        decision: exit_guard::ExitDecision,
        any_handle: AnyWindowHandle,
        weak_ws: &WeakEntity<shell::Workspace>,
        cx: &mut App,
    ) -> bool {
        match decision {
            exit_guard::ExitDecision::Proceed => {
                let _ = weak_ws.update(cx, |ws, cx| ws.shutdown_cleanup(cx));
                self.inner
                    .borrow_mut()
                    .windows
                    .retain(|w| w.handle != any_handle);
                true
            }
            exit_guard::ExitDecision::PromptUser { .. } => {
                let ctrl = self.clone();
                cx.defer(move |cx| ctrl.sync_exit_prompt_ui(cx));
                false
            }
            exit_guard::ExitDecision::Busy => {
                let ctrl = self.clone();
                cx.defer(move |cx| ctrl.focus_active_exit_window(cx));
                false
            }
        }
    }

    pub fn should_close_window_from_ui(&self, window: &mut Window, cx: &mut App) -> bool {
        self.handle_window_should_close(window.window_handle(), None, window, cx)
    }

    /// 统一应用退出入口（覆盖托盘菜单退出与更新安装前退出）。
    pub fn request_app_exit(
        &self,
        trigger: exit_guard::ExitTrigger,
        pending_installer: Option<updater::VerifiedDownload>,
        cx: &mut App,
    ) {
        if let Some(installer) = pending_installer {
            let mut state = self.inner.borrow_mut();
            if !state.exit_guard.is_busy() {
                state.pending_update_installer = Some(installer);
            }
        }
        let dirty_editors = self.collect_dirty_editors(cx);
        let decision = self
            .inner
            .borrow_mut()
            .exit_guard
            .begin_app_exit(trigger, dirty_editors);
        match decision {
            exit_guard::ExitDecision::Proceed => {
                self.execute_exit_target(exit_guard::ExitTarget::AllWindows { trigger }, cx);
            }
            exit_guard::ExitDecision::PromptUser { .. } => {
                self.sync_exit_prompt_ui(cx);
            }
            exit_guard::ExitDecision::Busy => {
                self.focus_active_exit_window(cx);
            }
        }
    }

    pub fn resolve_exit_choice(&self, choice: exit_guard::ExitChoice, cx: &mut App) {
        let step = self.inner.borrow_mut().exit_guard.handle_choice(choice);
        if let Some(step) = step {
            self.apply_exit_step(step, cx);
        }
    }

    pub fn on_exit_editor_save_finished(
        &self,
        ws_entity: EntityId,
        result: Result<(), String>,
        cx: &mut App,
    ) {
        let window_id = self
            .inner
            .borrow()
            .windows
            .iter()
            .find(|w| w.workspace.entity_id() == ws_entity)
            .map(|w| w.id);
        let Some(window_id) = window_id else {
            return;
        };
        let step = self
            .inner
            .borrow_mut()
            .exit_guard
            .on_save_finished(window_id, result);
        if let Some(step) = step {
            self.apply_exit_step(step, cx);
        }
    }

    fn apply_exit_step(&self, step: exit_guard::ExitStep, cx: &mut App) {
        match step {
            exit_guard::ExitStep::Proceed(target) => {
                // 放行前再次全量重扫目标范围内全部窗口的脏态/保存态（DiscardAndProceed 在 try_finalize 内放行）。
                let fresh_dirty = self.collect_dirty_editors(cx);
                let final_decision = self
                    .inner
                    .borrow_mut()
                    .exit_guard
                    .try_finalize(target, fresh_dirty);
                match final_decision {
                    exit_guard::ExitDecision::Proceed => {
                        self.clear_exit_prompts(cx);
                        self.execute_exit_target(target, cx);
                    }
                    exit_guard::ExitDecision::PromptUser { .. } => {
                        self.sync_exit_prompt_ui(cx);
                    }
                    exit_guard::ExitDecision::Busy => {
                        self.focus_active_exit_window(cx);
                    }
                }
            }
            exit_guard::ExitStep::SaveWindow {
                window_id,
                restore_hidden: _,
            } => {
                // 同步全窗口遮罩：主保存窗口展示保存中状态，其余窗口继续保持只读冻结遮罩。
                self.sync_exit_prompt_ui(cx);
                let target_ws = self
                    .inner
                    .borrow()
                    .windows
                    .iter()
                    .find(|w| w.id == window_id)
                    .map(|w| w.workspace.clone());
                if let Some(ws) = target_ws {
                    let started = ws
                        .update(cx, |ws, cx| ws.trigger_exit_editor_save(cx))
                        .unwrap_or(false);
                    if !started {
                        let next = self
                            .inner
                            .borrow_mut()
                            .exit_guard
                            .on_save_finished(window_id, Ok(()));
                        if let Some(next_step) = next {
                            self.apply_exit_step(next_step, cx);
                        }
                    }
                }
            }
            exit_guard::ExitStep::Aborted {
                focus_window_id,
                error,
            } => {
                self.inner.borrow_mut().pending_update_installer = None;
                self.clear_exit_prompts(cx);
                if let Some(window_id) = focus_window_id {
                    self.restore_and_focus_window(window_id, cx);
                    if let Some(err_msg) = error
                        && let Some(ws) = self
                            .inner
                            .borrow()
                            .windows
                            .iter()
                            .find(|w| w.id == window_id)
                            .map(|w| w.workspace.clone())
                    {
                        let _ = ws.update(cx, |ws, cx| {
                            let lang = ws.lang();
                            ws.message(
                                match lang {
                                    Lang::Zh => format!("保存失败，已中止退出：{err_msg}"),
                                    Lang::En => format!("Save failed; exit aborted: {err_msg}"),
                                },
                                true,
                                cx,
                            );
                        });
                    }
                }
            }
        }
    }

    fn execute_exit_target(&self, target: exit_guard::ExitTarget, cx: &mut App) {
        match target {
            exit_guard::ExitTarget::SingleWindow { window_id } => {
                let removed = {
                    let mut state = self.inner.borrow_mut();
                    state
                        .windows
                        .iter()
                        .position(|w| w.id == window_id)
                        .map(|idx| state.windows.remove(idx))
                };
                if let Some(win) = removed {
                    let _ = win.workspace.update(cx, |ws, cx| {
                        ws.force_close_remote_file_editor(cx);
                        ws.shutdown_cleanup(cx);
                    });
                    let _ = win.handle.update(cx, |_, window, _| {
                        window.remove_window();
                    });
                }
            }
            exit_guard::ExitTarget::AllWindows { trigger } => {
                if trigger == exit_guard::ExitTrigger::UpdateInstall {
                    let verified = self.inner.borrow_mut().pending_update_installer.take();
                    if let Some(verified) = verified
                        && let Err(err) = updater::launch_verified_installer(&verified)
                    {
                        let active_ws = {
                            let mut state = self.inner.borrow_mut();
                            state.exit_guard.reset();
                            state.windows.first().map(|w| w.workspace.clone())
                        };
                        if let Some(ws) = active_ws {
                            let _ = ws.update(cx, |ws, cx| {
                                ws.message(format!("{err:#}"), true, cx);
                            });
                        }
                        return;
                    }
                } else {
                    self.inner.borrow_mut().pending_update_installer = None;
                }
                self.quit_app(cx);
            }
        }
    }

    pub fn quit_app(&self, cx: &mut App) {
        let (workspaces, tray) = {
            let state = self.inner.borrow();
            let workspaces: Vec<_> = state.windows.iter().map(|w| w.workspace.clone()).collect();
            (workspaces, state.tray.clone())
        };
        for ws in workspaces {
            let _ = ws.update(cx, |ws, cx| {
                ws.force_close_remote_file_editor(cx);
                ws.shutdown_cleanup(cx);
            });
        }
        self.inner.borrow_mut().mcp_host.shutdown();
        if let Some(tray) = tray {
            tray.shutdown();
        }
        cx.quit();
    }
}

/// 从 GPUI `Window` 直接读取底层 Windows 句柄（HWND），避免依赖可见窗口枚举猜值。
pub fn window_hwnd(window: &Window) -> Option<isize> {
    #[cfg(windows)]
    {
        use raw_window_handle::{HasWindowHandle, RawWindowHandle};
        match HasWindowHandle::window_handle(window).ok()?.as_raw() {
            RawWindowHandle::Win32(handle) => Some(handle.hwnd.get()),
            _ => None,
        }
    }
    #[cfg(not(windows))]
    {
        let _ = window;
        None
    }
}

fn open_workspace_window(shared: &Rc<RefCell<AppShellState>>, cx: &mut App) -> anyhow::Result<()> {
    let (data_dir, window_index, window_id, mcp_backend, mcp_gateway) = {
        let mut state = shared.borrow_mut();
        let id = state.next_window_id;
        state.next_window_id = state.next_window_id.saturating_add(1);
        (
            state.data_dir.clone(),
            state.windows.len(),
            id,
            Arc::clone(state.mcp_host.backend()),
            Arc::clone(state.mcp_host.gateway()),
        )
    };
    let store = Store::open(data_dir.join("workspace.db"))?;
    let data = store.load()?;
    mcp_backend.sync_workspace_data(&data);

    theme::apply_theme(data.preferences.theme_mode, None, cx);
    let has_wallpaper = data
        .preferences
        .wallpaper
        .path
        .as_ref()
        .is_some_and(|p| p.is_file());
    theme::set_wallpaper_state(has_wallpaper, data.preferences.wallpaper.opacity);
    shared.borrow_mut().tray_keep_alive = data.preferences.tray_keep_alive;

    let offset = px((window_index % 6) as f32 * 26.0);
    let mut bounds = Bounds::centered(None, size(px(1440.), px(920.)), cx);
    bounds.origin.x += offset;
    bounds.origin.y += offset;

    let before_hwnds = tray::snapshot_visible_thread_windows();
    let hwnd_cell = Rc::new(Cell::new(None::<isize>));
    let workspace_cell: Rc<RefCell<Option<WeakEntity<shell::Workspace>>>> =
        Rc::new(RefCell::new(None));

    let hwnd_for_close = Rc::clone(&hwnd_cell);
    let workspace_for_init = Rc::clone(&workspace_cell);
    let shared_for_close = Rc::clone(shared);

    let window_lang = Lang::from_code(&data.preferences.language);
    let mcp_backend_for_win = Arc::clone(&mcp_backend);
    let mcp_gateway_for_win = Arc::clone(&mcp_gateway);
    let window_handle = match cx.open_window(
        WindowOptions {
            window_bounds: Some(WindowBounds::Windowed(bounds)),
            window_min_size: Some(size(px(960.), px(640.))),
            titlebar: Some(TitlebarOptions {
                title: Some(tr(window_lang, "app.window_title").into()),
                appears_transparent: true,
                traffic_light_position: Some(point(px(12.), px(14.))),
            }),
            ..Default::default()
        },
        move |window, cx| {
            if let Some(hwnd) = window_hwnd(window) {
                hwnd_for_close.set(Some(hwnd));
            }
            theme::apply_theme(data.preferences.theme_mode, Some(window), cx);
            let view = cx.new(|cx| {
                let mut ws = shell::Workspace::new(store, data, data_dir, window, cx);
                ws.attach_mcp_runtime(window_id, mcp_backend_for_win, mcp_gateway_for_win);
                ws
            });
            let weak_ws = view.downgrade();
            *workspace_for_init.borrow_mut() = Some(weak_ws.clone());

            let any_handle = window.window_handle();
            let shared_close = Rc::clone(&shared_for_close);
            let hwnd_close = Rc::clone(&hwnd_for_close);

            window.on_window_should_close(cx, move |window, cx| {
                let ctrl = AppShellController {
                    inner: Rc::clone(&shared_close),
                };
                ctrl.handle_window_should_close(any_handle, hwnd_close.get(), window, cx)
            });

            cx.new(|cx| Root::new(view, window, cx))
        },
    ) {
        Ok(handle) => handle,
        Err(err) => {
            mcp_backend.unregister_window(window_id);
            return Err(err);
        }
    };

    let after_hwnds = tray::snapshot_visible_thread_windows();
    let captured_hwnd = hwnd_cell
        .get()
        .or_else(|| after_hwnds.difference(&before_hwnds).next().copied());
    if let Some(hwnd) = captured_hwnd {
        tray::apply_window_icon(hwnd);
        tray::apply_window_theme(hwnd, !theme::is_light_mode());
    }
    hwnd_cell.set(captured_hwnd);

    if let Some(workspace) = workspace_cell.borrow_mut().take() {
        let mut state = shared.borrow_mut();
        state.windows.push(ManagedWindow {
            id: window_id,
            handle: window_handle.into(),
            hwnd: captured_hwnd,
            workspace,
            hidden: false,
        });
    } else {
        mcp_backend.unregister_window(window_id);
    }

    Ok(())
}

fn restore_or_open_window(shared: &Rc<RefCell<AppShellState>>, cx: &mut App) {
    let targets: Vec<(
        AnyWindowHandle,
        Option<isize>,
        WeakEntity<shell::Workspace>,
        bool,
    )> = {
        let mut state = shared.borrow_mut();
        let mut items = Vec::with_capacity(state.windows.len());
        for entry in &mut state.windows {
            let was_hidden = entry.hidden;
            entry.hidden = false;
            items.push((
                entry.handle,
                entry.hwnd,
                entry.workspace.clone(),
                was_hidden,
            ));
        }
        items
    };

    if targets.is_empty() {
        let _ = open_workspace_window(shared, cx);
        return;
    }

    for (handle, hwnd, workspace, _was_hidden) in targets {
        if let Some(hwnd) = hwnd {
            tray::show_window(hwnd);
        }
        let _ = workspace.update(cx, |ws, cx| ws.set_window_hidden(false, cx));
        let _ = handle.update(cx, |_, window, _| {
            window.activate_window();
        });
    }
}

fn main() {
    if let Some(code) = nebulaterm_ai::mcp::stdio_bridge::maybe_run_from_env() {
        std::process::exit(code);
    }
    if let Some(code) = ssh_transport::jump_proxy::maybe_run_from_env() {
        std::process::exit(code);
    }
    if let Some(code) = ssh_transport::askpass::maybe_run_from_env() {
        std::process::exit(code);
    }
    ssh_transport::askpass::enable_self_helper();

    if let Err(error) = run() {
        eprintln!("NebulaTerm could not start: {error:#}");
        rfd::MessageDialog::new()
            .set_title(tr(Lang::default(), "app.startup_error"))
            .set_description(format!("{error:#}"))
            .set_level(rfd::MessageLevel::Error)
            .show();
    }
}

const DATA_DIR_CONFIG_FILE: &str = "data-dir.json";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DataDirTargetError {
    SameAsCurrent,
    InsideCurrent,
    AncestorOfCurrent,
}

/// 返回 NebulaTerm 默认用户数据根目录（不受环境变量或自定义目录覆盖）。
pub fn default_data_dir() -> PathBuf {
    let root = std::env::var_os("LOCALAPPDATA")
        .or_else(|| std::env::var_os("HOME"))
        .unwrap_or_else(|| ".".into());
    PathBuf::from(root).join("NebulaTerm")
}

/// 判断是否通过环境变量强制覆盖了数据存储目录。
pub fn data_dir_env_override_active() -> bool {
    std::env::var_os("NEBULATERM_DATA_DIR").is_some_and(|v| !v.is_empty())
        || std::env::var_os("AI_SSH_DATA_DIR").is_some_and(|v| !v.is_empty())
}

fn strip_windows_verbatim_prefix(path: PathBuf) -> PathBuf {
    #[cfg(windows)]
    {
        let raw = path.to_string_lossy();
        if let Some(stripped) = raw.strip_prefix(r"\\?\UNC\") {
            return PathBuf::from(format!(r"\\{stripped}"));
        }
        if let Some(stripped) = raw.strip_prefix(r"\\?\") {
            return PathBuf::from(stripped);
        }
    }
    path
}

fn normalize_path_for_compare(path: &std::path::Path) -> PathBuf {
    let resolved = std::fs::canonicalize(path)
        .or_else(|_| std::path::absolute(path))
        .unwrap_or_else(|_| path.to_path_buf());
    strip_windows_verbatim_prefix(resolved)
}

fn path_components_equal(a: &std::path::Path, b: &std::path::Path) -> bool {
    #[cfg(windows)]
    {
        let mut ac = a.components();
        let mut bc = b.components();
        loop {
            match (ac.next(), bc.next()) {
                (None, None) => return true,
                (Some(x), Some(y)) => {
                    if !x
                        .as_os_str()
                        .to_string_lossy()
                        .eq_ignore_ascii_case(&y.as_os_str().to_string_lossy())
                    {
                        return false;
                    }
                }
                _ => return false,
            }
        }
    }
    #[cfg(not(windows))]
    {
        a.components().eq(b.components())
    }
}

fn path_starts_with_ci(path: &std::path::Path, prefix: &std::path::Path) -> bool {
    #[cfg(windows)]
    {
        let mut pc = path.components();
        for expected in prefix.components() {
            let Some(actual) = pc.next() else {
                return false;
            };
            if !actual
                .as_os_str()
                .to_string_lossy()
                .eq_ignore_ascii_case(&expected.as_os_str().to_string_lossy())
            {
                return false;
            }
        }
        true
    }
    #[cfg(not(windows))]
    {
        path.starts_with(prefix)
    }
}

/// 判断两个目录路径是否指向同一位置（Windows 下忽略大小写与 `\\?\` 前缀）。
pub fn is_same_data_dir(a: &std::path::Path, b: &std::path::Path) -> bool {
    let na = normalize_path_for_compare(a);
    let nb = normalize_path_for_compare(b);
    path_components_equal(&na, &nb)
}

/// 校验目标数据存储目录是否允许执行迁移/切换，并返回规范化后的绝对路径。
pub fn validate_data_dir_target(
    current_dir: &std::path::Path,
    target_dir: &std::path::Path,
) -> Result<PathBuf, DataDirTargetError> {
    let current = normalize_path_for_compare(current_dir);
    let target = normalize_path_for_compare(target_dir);
    if path_components_equal(&current, &target) {
        return Err(DataDirTargetError::SameAsCurrent);
    }
    if path_starts_with_ci(&target, &current) {
        return Err(DataDirTargetError::InsideCurrent);
    }
    if path_starts_with_ci(&current, &target) {
        return Err(DataDirTargetError::AncestorOfCurrent);
    }
    Ok(target)
}

fn load_configured_data_dir_from(base_dir: &std::path::Path) -> Option<PathBuf> {
    let config_path = base_dir.join(DATA_DIR_CONFIG_FILE);
    let raw = std::fs::read_to_string(&config_path).ok()?;
    let json: serde_json::Value = serde_json::from_str(&raw).ok()?;
    let dir = json.get("data_dir")?.as_str()?.trim();
    if dir.is_empty() {
        return None;
    }
    Some(PathBuf::from(dir))
}

fn save_configured_data_dir_in(
    base_dir: &std::path::Path,
    target_dir: &std::path::Path,
) -> anyhow::Result<()> {
    let config_path = base_dir.join(DATA_DIR_CONFIG_FILE);
    if is_same_data_dir(base_dir, target_dir) {
        if config_path.exists() {
            std::fs::remove_file(&config_path)?;
        }
        return Ok(());
    }
    std::fs::create_dir_all(base_dir)?;
    let normalized = normalize_path_for_compare(target_dir);
    let payload = serde_json::json!({
        "data_dir": normalized.to_string_lossy().as_ref(),
    });
    let bytes = serde_json::to_vec_pretty(&payload)?;
    let tmp_path = base_dir.join(format!("{DATA_DIR_CONFIG_FILE}.tmp"));
    std::fs::write(&tmp_path, &bytes)?;
    if config_path.exists() {
        let _ = std::fs::remove_file(&config_path);
    }
    if std::fs::rename(&tmp_path, &config_path).is_err() {
        std::fs::write(&config_path, &bytes)?;
        let _ = std::fs::remove_file(&tmp_path);
    }
    Ok(())
}

fn save_configured_data_dir_with_env_guard(
    base_dir: &std::path::Path,
    target_dir: &std::path::Path,
    env_override_active: bool,
) -> anyhow::Result<()> {
    if env_override_active {
        anyhow::bail!(
            "Refusing to modify default data-dir.json while NEBULATERM_DATA_DIR / AI_SSH_DATA_DIR override is active"
        );
    }
    save_configured_data_dir_in(base_dir, target_dir)
}

/// 将用户选择的数据存储目录持久化到默认配置引导文件，供下次启动自动加载。
pub fn save_configured_data_dir(target_dir: &std::path::Path) -> anyhow::Result<()> {
    save_configured_data_dir_with_env_guard(
        &default_data_dir(),
        target_dir,
        data_dir_env_override_active(),
    )
}

/// 将当前工作区数据无损迁移至新目录；若目标目录已存在完整的既有 `workspace.db`（非上次失败残留），则校验并复用而不覆盖。
/// 返回 `Ok(true)` 表示执行了数据迁移，返回 `Ok(false)` 表示复用目标目录已有工作区。
pub fn migrate_workspace_data_dir(
    store: &Store,
    source_dir: &std::path::Path,
    target_dir: &std::path::Path,
) -> anyhow::Result<bool> {
    let outcome = migration::migrate_workspace_data_dir_staged(store, source_dir, target_dir)?;
    Ok(matches!(outcome, migration::MigrationOutcome::Migrated))
}

/// 解析 NebulaTerm 用户数据目录，优先尊重环境变量与用户自定义迁移目录，并在首次升级时无损迁移旧版 `AI-SSH` 目录数据。
fn resolve_and_migrate_data_dir() -> anyhow::Result<PathBuf> {
    if let Some(dir) = std::env::var_os("NEBULATERM_DATA_DIR").filter(|v| !v.is_empty()) {
        let path = PathBuf::from(dir);
        std::fs::create_dir_all(&path)?;
        return Ok(path);
    }
    if let Some(dir) = std::env::var_os("AI_SSH_DATA_DIR").filter(|v| !v.is_empty()) {
        let path = PathBuf::from(dir);
        std::fs::create_dir_all(&path)?;
        return Ok(path);
    }

    let root = std::env::var_os("LOCALAPPDATA")
        .or_else(|| std::env::var_os("HOME"))
        .unwrap_or_else(|| ".".into());
    let root_path = PathBuf::from(root);
    let target_dir = root_path.join("NebulaTerm");

    if let Some(custom_dir) = load_configured_data_dir_from(&target_dir) {
        std::fs::create_dir_all(&custom_dir)?;
        return Ok(custom_dir);
    }

    let legacy_dir = root_path.join("AI-SSH");

    if let Err(err) = migrate_legacy_data_dir_if_needed(&legacy_dir, &target_dir) {
        eprintln!("Warning: legacy AI-SSH data migration skipped: {err:#}");
    }
    std::fs::create_dir_all(&target_dir)?;
    Ok(target_dir)
}

/// 当新数据目录尚无完整工作区且旧版 `AI-SSH` 目录存在数据时，执行暂存化无损复制迁移（支持中断后续迁）。
fn migrate_legacy_data_dir_if_needed(
    legacy_dir: &std::path::Path,
    target_dir: &std::path::Path,
) -> anyhow::Result<bool> {
    migration::migrate_legacy_ai_ssh_dir_staged(legacy_dir, target_dir)
}

fn run() -> anyhow::Result<()> {
    let data_dir = resolve_and_migrate_data_dir()?;
    let store = Store::open(data_dir.join("workspace.db"))?;
    let initial_data = store.load()?;
    let mut mcp_host = mcp_bridge::McpRuntimeHost::new(
        data_dir.clone(),
        &initial_data.preferences.mcp_server,
        initial_data.preferences.builtin_assistant_policy.clone(),
    );
    mcp_host.backend().sync_workspace_data(&initial_data);
    if let Err(err) = mcp_host.reconcile_settings(
        &store,
        &initial_data.preferences.mcp_server,
        initial_data.preferences.builtin_assistant_policy.clone(),
    ) {
        eprintln!("Warning: failed starting local MCP server on startup: {err:#}");
    }
    drop(store);

    let initial_lang = Lang::from_code(&initial_data.preferences.language);
    let tray = TrayController::start(initial_lang).ok().map(Rc::new);

    let shared = Rc::new(RefCell::new(AppShellState {
        data_dir,
        tray: tray.clone(),
        windows: Vec::new(),
        next_window_id: 1,
        tray_keep_alive: initial_data.preferences.tray_keep_alive,
        exit_guard: exit_guard::ExitCoordinator::default(),
        pending_update_installer: None,
        migration: migration::MigrationCoordinator::default(),
        mcp_host,
    }));

    Application::new()
        .with_assets(icons::AppAssets)
        .run(move |cx: &mut App| {
            gpui_component::init(cx);
            cx.set_global(AppShellController {
                inner: Rc::clone(&shared),
            });

            let shared_closed = Rc::clone(&shared);
            cx.on_window_closed(move |cx| {
                let open = cx.windows();
                let (should_quit, reset_orphaned_prompt) = {
                    let mut state = shared_closed.borrow_mut();
                    state.windows.retain(|w| open.contains(&w.handle));
                    let prompt_missing = state
                        .exit_guard
                        .prompt_window_id()
                        .is_some_and(|id| !state.windows.iter().any(|w| w.id == id));
                    if prompt_missing && !state.exit_guard.is_proceeding() {
                        state.exit_guard.reset();
                        state.pending_update_installer = None;
                    }
                    let quit = open.is_empty()
                        && (state.exit_guard.is_proceeding()
                            || !state.tray_keep_alive
                            || state.tray.is_none());
                    (quit, prompt_missing)
                };
                if reset_orphaned_prompt {
                    AppShellController {
                        inner: Rc::clone(&shared_closed),
                    }
                    .clear_exit_prompts(cx);
                }
                if should_quit {
                    shared_closed.borrow_mut().mcp_host.shutdown();
                    if let Some(tray) = &shared_closed.borrow().tray {
                        tray.shutdown();
                    }
                    cx.quit();
                }
            })
            .detach();

            open_workspace_window(&shared, cx).expect("Cannot open a GPU-accelerated window");

            if let Some(tray) = tray {
                let shared_tray = Rc::clone(&shared);
                cx.spawn(async move |cx| {
                    loop {
                        smol::Timer::after(std::time::Duration::from_millis(80)).await;
                        let mut exit_triggered = false;
                        while let Some(cmd) = tray.try_recv() {
                            match cmd {
                                TrayCommand::Show => {
                                    let _ = cx.update(|cx| {
                                        restore_or_open_window(&shared_tray, cx);
                                    });
                                }
                                TrayCommand::NewWindow => {
                                    let _ = cx.update(|cx| {
                                        let _ = open_workspace_window(&shared_tray, cx);
                                    });
                                }
                                TrayCommand::Quit => {
                                    exit_triggered = true;
                                    break;
                                }
                            }
                        }
                        if exit_triggered {
                            let ctrl = AppShellController {
                                inner: Rc::clone(&shared_tray),
                            };
                            let _ = cx.update(|cx| {
                                ctrl.request_app_exit(exit_guard::ExitTrigger::TrayQuit, None, cx);
                            });
                            if shared_tray.borrow().exit_guard.is_proceeding() {
                                break;
                            }
                        }
                    }
                })
                .detach();
            }

            cx.activate(true);
        });
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::{
        DataDirTargetError, load_configured_data_dir_from, migrate_legacy_data_dir_if_needed,
        migrate_workspace_data_dir, save_configured_data_dir_in, validate_data_dir_target,
    };
    use core_model::{AuditEvent, Host, WorkspaceData};
    use workspace_store::Store;

    #[test]
    fn migrates_legacy_ai_ssh_data_dir_non_destructively_and_never_overwrites() {
        let base =
            std::env::temp_dir().join(format!("nebulaterm-migrate-test-{}", core_model::new_id()));
        let legacy = base.join("AI-SSH");
        let target = base.join("NebulaTerm");

        std::fs::create_dir_all(legacy.join("ai")).unwrap();
        std::fs::create_dir_all(legacy.join("tools").join("legacy")).unwrap();
        std::fs::write(legacy.join("workspace.db"), b"legacy-sqlite-data").unwrap();
        std::fs::write(
            legacy.join("known_hosts"),
            b"example.com ssh-ed25519 AAAA\n",
        )
        .unwrap();
        std::fs::write(legacy.join("ai").join("history.json"), b"{\"ok\":true}").unwrap();
        std::fs::write(legacy.join("tools").join("legacy").join("flag.txt"), b"v1").unwrap();

        // 首次启动：目标目录尚无 workspace.db，应自动无损迁移并保留旧目录。
        let migrated = migrate_legacy_data_dir_if_needed(&legacy, &target).unwrap();
        assert!(migrated);
        assert_eq!(
            std::fs::read(target.join("workspace.db")).unwrap(),
            b"legacy-sqlite-data"
        );
        assert_eq!(
            std::fs::read(target.join("known_hosts")).unwrap(),
            b"example.com ssh-ed25519 AAAA\n"
        );
        assert_eq!(
            std::fs::read(target.join("ai").join("history.json")).unwrap(),
            b"{\"ok\":true}"
        );
        assert_eq!(
            std::fs::read(target.join("tools").join("legacy").join("flag.txt")).unwrap(),
            b"v1"
        );
        assert!(
            legacy.join("workspace.db").is_file(),
            "旧目录文件必须无损保留"
        );

        // 二次启动：目标目录已存在 workspace.db，绝不覆盖新数据。
        std::fs::write(target.join("workspace.db"), b"new-nebulaterm-data").unwrap();
        let migrated_again = migrate_legacy_data_dir_if_needed(&legacy, &target).unwrap();
        assert!(!migrated_again);
        assert_eq!(
            std::fs::read(target.join("workspace.db")).unwrap(),
            b"new-nebulaterm-data"
        );

        let _ = std::fs::remove_dir_all(&base);
    }

    #[test]
    fn data_dir_config_validation_and_auto_migration_round_trip() {
        let base =
            std::env::temp_dir().join(format!("nebulaterm-datadir-test-{}", core_model::new_id()));
        let default_dir = base.join("NebulaTerm");
        let target_dir = base.join("CustomVault");
        let nested_dir = default_dir.join("child");

        std::fs::create_dir_all(&default_dir).unwrap();
        std::fs::create_dir_all(&nested_dir).unwrap();

        // 1. 路径合法性校验：同目录、子目录、父目录均被拒绝。
        assert_eq!(
            validate_data_dir_target(&default_dir, &default_dir),
            Err(DataDirTargetError::SameAsCurrent)
        );
        assert_eq!(
            validate_data_dir_target(&default_dir, &nested_dir),
            Err(DataDirTargetError::InsideCurrent)
        );
        assert_eq!(
            validate_data_dir_target(&nested_dir, &default_dir),
            Err(DataDirTargetError::AncestorOfCurrent)
        );
        assert!(validate_data_dir_target(&default_dir, &target_dir).is_ok());

        // 2. 引导配置持久化：保存自定义目录、加载回读、恢复默认后清理引导文件。
        assert_eq!(load_configured_data_dir_from(&default_dir), None);
        save_configured_data_dir_in(&default_dir, &target_dir).unwrap();
        let expected_target = super::normalize_path_for_compare(&target_dir);
        assert_eq!(
            load_configured_data_dir_from(&default_dir).as_deref(),
            Some(expected_target.as_path())
        );

        // 3. 完整自动迁移：数据库、凭据、审计记录、known_hosts 与子目录无损复制，不复制 data-dir.json。
        #[cfg(not(windows))]
        let test_keyring = {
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
            Arc::new(TestKeyring::default()) as Arc<dyn MasterKeyProvider>
        };
        let store = Store::open(default_dir.join("workspace.db")).unwrap();
        #[cfg(not(windows))]
        let store = store.with_key_provider(std::sync::Arc::clone(&test_keyring));
        let mut store = store;
        let mut ws = WorkspaceData::default();
        ws.hosts.push(Host {
            id: "h-mig".into(),
            label: "Migrated Box".into(),
            address: "10.1.2.3".into(),
            has_saved_password: true,
            ..Host::default()
        });
        ws.groups = vec!["Personal".into(), "Prod".into()];
        store.save(&ws).unwrap();
        store.save_host_password("h-mig", "super-secret").unwrap();
        store
            .append_audit(&AuditEvent::new(
                Some("h-mig".into()),
                "session.open",
                "Migrated Box",
                "started",
            ))
            .unwrap();
        std::fs::write(
            default_dir.join("known_hosts"),
            b"10.1.2.3 ssh-ed25519 AAAA\n",
        )
        .unwrap();
        std::fs::create_dir_all(default_dir.join("logs")).unwrap();
        std::fs::write(default_dir.join("logs").join("s1.log"), b"hello log").unwrap();

        let did_migrate = migrate_workspace_data_dir(&store, &default_dir, &target_dir).unwrap();
        assert!(did_migrate);
        assert!(!target_dir.join("data-dir.json").exists());
        assert_eq!(
            std::fs::read(target_dir.join("known_hosts")).unwrap(),
            b"10.1.2.3 ssh-ed25519 AAAA\n"
        );
        assert_eq!(
            std::fs::read(target_dir.join("logs").join("s1.log")).unwrap(),
            b"hello log"
        );

        let migrated_store = Store::open(target_dir.join("workspace.db")).unwrap();
        #[cfg(not(windows))]
        let migrated_store = migrated_store.with_key_provider(test_keyring);
        assert_eq!(migrated_store.load().unwrap().hosts.len(), 1);
        assert_eq!(
            migrated_store.load_host_password("h-mig").unwrap(),
            Some("super-secret".into())
        );
        assert_eq!(migrated_store.audit_events(10).unwrap().len(), 1);
        drop(migrated_store);

        // 4. 目标目录已存在 workspace.db 时复用而不覆盖。
        let reused = migrate_workspace_data_dir(&store, &default_dir, &target_dir).unwrap();
        assert!(!reused);

        // 5. 恢复默认目录时自动清除 data-dir.json。
        save_configured_data_dir_in(&default_dir, &default_dir).unwrap();
        assert_eq!(load_configured_data_dir_from(&default_dir), None);

        drop(store);
        let _ = std::fs::remove_dir_all(&base);
    }

    #[test]
    fn r09_failed_subdir_copy_retry_completes_all_data_without_misreporting_reuse() {
        let base =
            std::env::temp_dir().join(format!("nebulaterm-r09-repro-{}", core_model::new_id()));
        let source_dir = base.join("Source");
        let target_dir = base.join("Target");
        std::fs::create_dir_all(source_dir.join("logs")).unwrap();
        std::fs::create_dir_all(source_dir.join("ai")).unwrap();
        std::fs::write(source_dir.join("known_hosts"), b"host ssh-ed25519 AAAA\n").unwrap();
        std::fs::write(source_dir.join("logs").join("s1.log"), b"session-log").unwrap();
        std::fs::write(source_dir.join("ai").join("history.json"), b"[]").unwrap();

        let mut store = Store::open(source_dir.join("workspace.db")).unwrap();
        let mut ws = WorkspaceData::default();
        ws.hosts.push(Host {
            id: "h-r09".into(),
            label: "R09 Host".into(),
            address: "10.0.0.9".into(),
            ..Host::default()
        });
        store.save(&ws).unwrap();

        // 注入障碍：在目标目录放置与 logs 同名的普通文件阻断子目录迁移。
        std::fs::create_dir_all(&target_dir).unwrap();
        std::fs::write(target_dir.join("logs"), b"blocking-file").unwrap();
        assert!(migrate_workspace_data_dir(&store, &source_dir, &target_dir).is_err());

        // 排除障碍后重试迁移：绝不能误报“复用已有工作区”，且必须补齐所有数据。
        std::fs::remove_file(target_dir.join("logs")).unwrap();
        let did_migrate = migrate_workspace_data_dir(&store, &source_dir, &target_dir).unwrap();
        assert!(
            did_migrate,
            "Retry after failed migration must report migrated=true, not reuse existing"
        );
        assert_eq!(
            std::fs::read(target_dir.join("logs").join("s1.log")).unwrap(),
            b"session-log"
        );
        assert_eq!(
            std::fs::read(target_dir.join("ai").join("history.json")).unwrap(),
            b"[]"
        );
        assert_eq!(
            std::fs::read(target_dir.join("known_hosts")).unwrap(),
            b"host ssh-ed25519 AAAA\n"
        );

        drop(store);
        let _ = std::fs::remove_dir_all(&base);
    }

    #[test]
    fn m04_settings_migration_entrypoints_never_double_lease_in_single_or_dual_windows() {
        use super::{
            MigrationWindowParticipant, finish_migration_unlock_for, request_migration_for,
            try_begin_migration_for,
        };
        use core_model::i18n::Lang;
        use gpui::{App, AppContext, Context, EntityId, Global, WeakEntity};
        use std::cell::{Cell, RefCell};
        use std::path::PathBuf;
        use std::rc::Rc;

        struct FakeWorkspace {
            migration_in_progress: bool,
            confirmation: Option<PathBuf>,
            last_error: Option<String>,
            activity: crate::migration::WindowActivitySnapshot,
        }

        impl MigrationWindowParticipant for FakeWorkspace {
            fn migration_lang(&self) -> Lang {
                Lang::Zh
            }

            fn migration_activity(&self, _cx: &App) -> crate::migration::WindowActivitySnapshot {
                self.activity.clone()
            }

            fn set_migration_busy(&mut self, active: bool, _cx: &mut Context<Self>) {
                self.migration_in_progress = active;
            }

            fn notify_migration_already_busy(&mut self, _cx: &mut Context<Self>) {
                self.last_error = Some("busy".into());
            }

            fn apply_migration_request(
                &mut self,
                target_dir: PathBuf,
                activity: crate::migration::MigrationActivityReport,
                _cx: &mut Context<Self>,
            ) {
                if activity.has_blockers() {
                    self.confirmation = None;
                    self.last_error = Some(activity.format_blocker_message(Lang::Zh));
                } else {
                    self.confirmation = Some(target_dir);
                    self.last_error = None;
                }
            }

            fn notify_migration_begin_error(&mut self, msg: String, _cx: &mut Context<Self>) {
                self.last_error = Some(msg);
            }
        }

        #[derive(Clone)]
        struct FakeController {
            windows: Rc<RefCell<Vec<WeakEntity<FakeWorkspace>>>>,
            coordinator: crate::migration::MigrationCoordinator,
        }

        impl Global for FakeController {}

        impl FakeController {
            fn request_from(&self, source_ws: EntityId, target: PathBuf, cx: &mut App) {
                let list = self.windows.borrow().clone();
                request_migration_for(&self.coordinator, &list, source_ws, target, cx);
            }

            fn begin_and_finish_from(&self, source_ws: EntityId, cx: &mut App) -> bool {
                let list = self.windows.borrow().clone();
                if let Some((_ws, guard)) =
                    try_begin_migration_for(&self.coordinator, &list, source_ws, cx)
                {
                    // 确认加锁期间所有窗口均进入 migration_in_progress 态
                    for w in &list {
                        assert!(w.read_with(cx, |ws, _| ws.migration_in_progress).unwrap());
                    }
                    finish_migration_unlock_for(&list, guard, cx);
                    for w in &list {
                        assert!(!w.read_with(cx, |ws, _| ws.migration_in_progress).unwrap());
                    }
                    true
                } else {
                    false
                }
            }
        }

        let completed = Rc::new(Cell::new(false));
        let completed_clone = Rc::clone(&completed);
        gpui::Application::headless().run(move |cx| {
            // 1. 单窗口场景：选择目录 -> 弹出确认 -> 取消；恢复默认目录 -> 确认执行
            let single = cx.new(|_| FakeWorkspace {
                migration_in_progress: false,
                confirmation: None,
                last_error: None,
                activity: crate::migration::WindowActivitySnapshot::default(),
            });
            let ctrl_single = FakeController {
                windows: Rc::new(RefCell::new(vec![single.downgrade()])),
                coordinator: crate::migration::MigrationCoordinator::default(),
            };
            cx.set_global(ctrl_single);

            // 模拟选择目录后在顶层 cx.update 调用 request_from
            let single_id = single.entity_id();
            cx.global::<FakeController>().clone().request_from(
                single_id,
                PathBuf::from("/tmp/chosen-single"),
                cx,
            );
            assert_eq!(
                single.read(cx).confirmation.as_deref(),
                Some(std::path::Path::new("/tmp/chosen-single"))
            );
            // 用户取消确认
            single.update(cx, |ws, _| ws.confirmation = None);

            // 模拟设置页点击“恢复默认目录”在 Workspace update 闭包内通过 cx.defer 调度
            single.update(cx, |_, cx| {
                let ctrl = cx.global::<FakeController>().clone();
                let id = cx.entity_id();
                cx.defer(move |cx| {
                    ctrl.request_from(id, PathBuf::from("/tmp/default-single"), cx);
                });
            });

            // 2. 双窗口场景：恢复默认目录（defer）-> 确认迁移（defer）-> 零 double_lease_panic
            let ws1 = cx.new(|_| FakeWorkspace {
                migration_in_progress: false,
                confirmation: None,
                last_error: None,
                activity: crate::migration::WindowActivitySnapshot::default(),
            });
            let ws2 = cx.new(|_| FakeWorkspace {
                migration_in_progress: false,
                confirmation: None,
                last_error: None,
                activity: crate::migration::WindowActivitySnapshot::default(),
            });
            let ctrl_dual = FakeController {
                windows: Rc::new(RefCell::new(vec![ws1.downgrade(), ws2.downgrade()])),
                coordinator: crate::migration::MigrationCoordinator::default(),
            };
            cx.set_global(ctrl_dual);

            let ws1_for_assert = ws1.clone();
            let ws2_for_assert = ws2.clone();
            // 先验证 M05 跨窗口阻断：窗口 2 存在打开的配置编辑器时，窗口 1 触发迁移必须被拦截
            ws2.update(cx, |ws, _| ws.activity.open_config_editors = 1);
            let ws1_id = ws1.entity_id();
            cx.global::<FakeController>().clone().request_from(
                ws1_id,
                PathBuf::from("/tmp/dual-blocked"),
                cx,
            );
            assert!(ws1.read(cx).confirmation.is_none());
            assert!(
                ws1.read(cx)
                    .last_error
                    .as_deref()
                    .is_some_and(|m| m.contains("配置编辑"))
            );
            ws2.update(cx, |ws, _| ws.activity.open_config_editors = 0);

            ws1.update(cx, |_, cx| {
                let ctrl = cx.global::<FakeController>().clone();
                let id = cx.entity_id();
                cx.defer(move |cx| {
                    ctrl.request_from(id, PathBuf::from("/tmp/dual-target"), cx);
                    assert_eq!(
                        ws1_for_assert.read(cx).confirmation.as_deref(),
                        Some(std::path::Path::new("/tmp/dual-target"))
                    );
                    // 接着在 ws1.update 确认弹窗回调内通过 cx.defer 触发执行（与 Confirmation::MigrateDataDir 完全同构）
                    ws1_for_assert.update(cx, |ws, cx| {
                        let target = ws.confirmation.take().unwrap();
                        assert_eq!(target, PathBuf::from("/tmp/dual-target"));
                        let ctrl2 = cx.global::<FakeController>().clone();
                        let id2 = cx.entity_id();
                        let ws2_inner = ws2_for_assert.clone();
                        let done_flag = Rc::clone(&completed_clone);
                        cx.defer(move |cx| {
                            assert!(ctrl2.begin_and_finish_from(id2, cx));
                            assert!(!ws2_inner.read(cx).migration_in_progress);
                            done_flag.set(true);
                            // Linux HeadlessClient 的 calloop::EventLoop::run 在入口会重置 stop_signal，
                            // 因此通过前景任务投递 cx.quit()，确保在事件循环启动后立即退出（跨 Windows/Linux/macOS 通用）。
                            cx.spawn(async move |cx| {
                                let _ = cx.update(|cx| cx.quit());
                            })
                            .detach();
                        });
                    });
                });
            });
        });
        assert!(
            completed.get(),
            "all deferred GPUI migration flows must complete cleanly"
        );
    }

    #[test]
    fn m12_isolated_env_override_forbids_writing_default_data_dir_config() {
        use super::save_configured_data_dir_with_env_guard;

        let base =
            std::env::temp_dir().join(format!("nebulaterm-m12-env-{}", core_model::new_id()));
        let default_dir = base.join("NebulaTerm");
        let existing_custom = base.join("ExistingCustom");
        let isolated_dir = base.join("Isolated");
        std::fs::create_dir_all(&default_dir).unwrap();
        std::fs::create_dir_all(&existing_custom).unwrap();
        std::fs::create_dir_all(&isolated_dir).unwrap();

        // 预设普通启动时的自定义目录引导文件（使用规范化路径比对，兼容 Windows 8.3 短路径 TEMP 如 NEBULA~1）
        let expected_custom = super::normalize_path_for_compare(&existing_custom);
        save_configured_data_dir_in(&default_dir, &existing_custom).unwrap();
        assert_eq!(
            load_configured_data_dir_from(&default_dir).as_deref(),
            Some(expected_custom.as_path())
        );

        // 隔离模式（env_override_active = true）下严禁改写或清除默认目录的 data-dir.json
        assert!(
            save_configured_data_dir_with_env_guard(&default_dir, &isolated_dir, true).is_err(),
            "env-isolated workspace must refuse writing default data-dir.json"
        );
        assert!(
            save_configured_data_dir_with_env_guard(&default_dir, &default_dir, true).is_err(),
            "env-isolated workspace must refuse resetting default data-dir.json"
        );
        assert_eq!(
            load_configured_data_dir_from(&default_dir).as_deref(),
            Some(expected_custom.as_path()),
            "default data-dir.json must remain untouched"
        );

        let _ = std::fs::remove_dir_all(&base);
    }

    #[test]
    fn m12_legacy_ai_ssh_migration_resumes_after_interruption_and_completes_all_subdirs() {
        let base =
            std::env::temp_dir().join(format!("nebulaterm-m12-legacy-{}", core_model::new_id()));
        let legacy = base.join("AI-SSH");
        let target = base.join("NebulaTerm");

        std::fs::create_dir_all(legacy.join("ai")).unwrap();
        std::fs::create_dir_all(legacy.join("logs")).unwrap();
        std::fs::create_dir_all(legacy.join("tools").join("legacy")).unwrap();
        std::fs::write(legacy.join("workspace.db"), b"legacy-db-bytes").unwrap();
        std::fs::write(legacy.join("known_hosts"), b"host ssh-ed25519 AAAA\n").unwrap();
        std::fs::write(legacy.join("ai").join("history.json"), b"[1,2,3]").unwrap();
        std::fs::write(legacy.join("logs").join("s1.log"), b"log-1").unwrap();
        std::fs::write(legacy.join("tools").join("legacy").join("bin.txt"), b"ok").unwrap();

        // 模拟上次旧版启动迁移中途中断：目标已有未完成标记与半残 workspace.db/logs，漏掉了 ai 与 tools
        std::fs::create_dir_all(target.join("logs")).unwrap();
        std::fs::write(target.join("workspace.db"), b"partial-db").unwrap();
        std::fs::write(target.join("logs").join("s1.log"), b"bad").unwrap();
        std::fs::write(
            target.join(crate::migration::INCOMPLETE_MARKER_NAME),
            serde_json::to_vec_pretty(&serde_json::json!({
                "version": 2,
                "phase": "promoting",
                "owned_files": {
                    "logs/s1.log": "old-hash"
                }
            }))
            .unwrap(),
        )
        .unwrap();

        // 重启后再次执行旧版迁移：绝不能被半残 workspace.db 误判跳过，必须续迁补齐全部子目录并清理未完成标记
        let migrated = migrate_legacy_data_dir_if_needed(&legacy, &target).unwrap();
        assert!(
            migrated,
            "interrupted legacy AI-SSH migration must resume instead of skipping"
        );
        assert_eq!(
            std::fs::read(target.join("workspace.db")).unwrap(),
            b"legacy-db-bytes"
        );
        assert_eq!(
            std::fs::read(target.join("known_hosts")).unwrap(),
            b"host ssh-ed25519 AAAA\n"
        );
        assert_eq!(
            std::fs::read(target.join("ai").join("history.json")).unwrap(),
            b"[1,2,3]"
        );
        assert_eq!(
            std::fs::read(target.join("logs").join("s1.log")).unwrap(),
            b"log-1"
        );
        assert_eq!(
            std::fs::read(target.join("tools").join("legacy").join("bin.txt")).unwrap(),
            b"ok"
        );
        assert!(
            !target
                .join(crate::migration::INCOMPLETE_MARKER_NAME)
                .exists()
        );
        assert!(!target.join(crate::migration::STAGING_DIR_NAME).exists());
        assert!(
            target
                .join(crate::migration::COMPLETE_MARKER_NAME)
                .is_file()
        );

        // 完成后再次启动不再重复迁移
        assert!(!migrate_legacy_data_dir_if_needed(&legacy, &target).unwrap());

        let _ = std::fs::remove_dir_all(&base);
    }
}
