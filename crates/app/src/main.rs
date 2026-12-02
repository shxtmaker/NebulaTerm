#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

mod assistant;
mod exit_guard;
mod files;
mod hosts;
mod icons;
mod library;
mod migration;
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

    /// 汇总全部受管窗口当前的活跃录制/SFTP/AI/未保存编辑状态，用于迁移前置校验。
    pub fn collect_migration_activity(&self, cx: &App) -> migration::MigrationActivityReport {
        let workspaces: Vec<_> = self
            .inner
            .borrow()
            .windows
            .iter()
            .map(|w| w.workspace.clone())
            .collect();
        let mut report = migration::MigrationActivityReport::default();
        for ws in workspaces {
            if let Ok(snapshot) = ws.read_with(cx, |ws, cx| ws.migration_activity_snapshot(cx)) {
                report.record_window(snapshot);
            }
        }
        report
    }

    pub fn is_migration_in_progress(&self) -> bool {
        self.inner.borrow().migration.is_locked()
    }

    /// 检测全部窗口空闲后加跨窗口迁移写锁，并通知全部窗口禁用写入与显示迁移中状态。
    pub fn try_begin_migration(
        &self,
        lang: Lang,
        cx: &mut App,
    ) -> Result<migration::MigrationWriteGuard, String> {
        let activity = self.collect_migration_activity(cx);
        let guard = {
            let state = self.inner.borrow();
            state.migration.try_begin(&activity, lang)?
        };
        let workspaces: Vec<_> = self
            .inner
            .borrow()
            .windows
            .iter()
            .map(|w| w.workspace.clone())
            .collect();
        for ws in workspaces {
            let _ = ws.update(cx, |ws, cx| ws.set_migration_in_progress(true, cx));
        }
        Ok(guard)
    }

    /// 结束跨窗口迁移：若切换目录则通知其余窗口热切换，并释放写锁与恢复可写状态。
    pub fn finish_migration(
        &self,
        guard: migration::MigrationWriteGuard,
        switched_dir: Option<(PathBuf, AnyWindowHandle)>,
        cx: &mut App,
    ) {
        if let Some((new_dir, source_handle)) = switched_dir {
            self.update_data_dir(new_dir, source_handle, cx);
        }
        let workspaces: Vec<_> = self
            .inner
            .borrow()
            .windows
            .iter()
            .map(|w| w.workspace.clone())
            .collect();
        for ws in workspaces {
            let _ = ws.update(cx, |ws, cx| ws.set_migration_in_progress(false, cx));
        }
        drop(guard);
    }

    /// 切换数据存储目录后，同步更新壳层状态与其他已打开窗口的数据目录与存储句柄。
    pub fn update_data_dir(&self, new_dir: PathBuf, source_handle: AnyWindowHandle, cx: &mut App) {
        let other_windows: Vec<WeakEntity<shell::Workspace>> = {
            let mut state = self.inner.borrow_mut();
            state.data_dir = new_dir.clone();
            state
                .windows
                .iter()
                .filter(|w| w.handle != source_handle)
                .map(|w| w.workspace.clone())
                .collect()
        };
        for ws in other_windows {
            let dir = new_dir.clone();
            let _ = ws.update(cx, |ws, cx| {
                ws.adopt_migrated_data_dir(dir, cx);
            });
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
        let workspaces: Vec<_> = self
            .inner
            .borrow()
            .windows
            .iter()
            .map(|w| w.workspace.clone())
            .collect();
        for ws in workspaces {
            let _ = ws.update(cx, |ws, cx| ws.set_exit_prompt(None, cx));
        }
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
        let (prompt_window_id, prompt_state) = {
            let state = self.inner.borrow();
            let Some(window_id) = state.exit_guard.prompt_window_id() else {
                drop(state);
                self.clear_exit_prompts(cx);
                return;
            };
            let target = state.exit_guard.prompt_target();
            let is_single_window =
                matches!(target, Some(exit_guard::ExitTarget::SingleWindow { .. }));
            let is_update_install = matches!(
                target,
                Some(exit_guard::ExitTarget::AllWindows {
                    trigger: exit_guard::ExitTrigger::UpdateInstall
                })
            );
            (window_id, (is_single_window, is_update_install))
        };
        let dirty = self.collect_dirty_editors(cx);
        let primary = dirty
            .iter()
            .find(|d| d.window_id == prompt_window_id)
            .cloned()
            .or_else(|| dirty.first().cloned());
        let Some(primary) = primary else {
            return;
        };
        let prompt = shell::ExitPromptState {
            dirty_count: dirty.len().max(1),
            file_name: primary.file_name,
            host_label: primary.host_label,
            remote_path: primary.remote_path,
            is_single_window: prompt_state.0,
            is_update_install: prompt_state.1,
            saving: false,
        };
        self.restore_and_focus_window(prompt_window_id, cx);
        let windows: Vec<_> = self
            .inner
            .borrow()
            .windows
            .iter()
            .map(|w| (w.id, w.workspace.clone()))
            .collect();
        for (id, ws) in windows {
            let value = if id == prompt_window_id {
                Some(prompt.clone())
            } else {
                None
            };
            let _ = ws.update(cx, |ws, cx| ws.set_exit_prompt(value, cx));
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
                self.clear_exit_prompts(cx);
                self.execute_exit_target(target, cx);
            }
            exit_guard::ExitStep::SaveWindow {
                window_id,
                restore_hidden: _,
            } => {
                self.restore_and_focus_window(window_id, cx);
                let windows: Vec<_> = self
                    .inner
                    .borrow()
                    .windows
                    .iter()
                    .map(|w| (w.id, w.workspace.clone()))
                    .collect();
                let mut target_ws = None;
                for (id, ws) in windows {
                    if id == window_id {
                        target_ws = Some(ws.clone());
                        let _ = ws.update(cx, |ws, cx| {
                            if let Some(prompt) = &mut ws.exit_prompt {
                                prompt.saving = true;
                            } else {
                                ws.exit_prompt = Some(shell::ExitPromptState {
                                    dirty_count: 1,
                                    file_name: String::new(),
                                    host_label: String::new(),
                                    remote_path: String::new(),
                                    is_single_window: false,
                                    is_update_install: false,
                                    saving: true,
                                });
                            }
                            cx.notify();
                        });
                    } else {
                        let _ = ws.update(cx, |ws, cx| ws.set_exit_prompt(None, cx));
                    }
                }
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
    let (data_dir, window_index) = {
        let state = shared.borrow();
        (state.data_dir.clone(), state.windows.len())
    };
    let store = Store::open(data_dir.join("workspace.db"))?;
    let data = store.load()?;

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
    let window_handle = cx.open_window(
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
            let view = cx.new(|cx| shell::Workspace::new(store, data, data_dir, window, cx));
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
    )?;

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
        let id = state.next_window_id;
        state.next_window_id = state.next_window_id.saturating_add(1);
        state.windows.push(ManagedWindow {
            id,
            handle: window_handle.into(),
            hwnd: captured_hwnd,
            workspace,
            hidden: false,
        });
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
    if let Some(code) = ssh_transport::jump_proxy::maybe_run_from_env() {
        std::process::exit(code);
    }
    if ssh_transport::askpass::maybe_run_from_env() {
        return;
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

/// 将用户选择的数据存储目录持久化到默认配置引导文件，供下次启动自动加载。
pub fn save_configured_data_dir(target_dir: &std::path::Path) -> anyhow::Result<()> {
    save_configured_data_dir_in(&default_data_dir(), target_dir)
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

/// 当新数据目录尚无 `workspace.db` 且旧版 `AI-SSH` 目录存在数据时，执行无损复制迁移。
fn migrate_legacy_data_dir_if_needed(
    legacy_dir: &std::path::Path,
    target_dir: &std::path::Path,
) -> std::io::Result<bool> {
    if target_dir.join("workspace.db").exists() || !legacy_dir.join("workspace.db").is_file() {
        return Ok(false);
    }

    std::fs::create_dir_all(target_dir)?;
    for file_name in [
        "workspace.db",
        "workspace.db-wal",
        "workspace.db-shm",
        "known_hosts",
    ] {
        let src = legacy_dir.join(file_name);
        let dst = target_dir.join(file_name);
        if !dst.exists()
            && std::fs::symlink_metadata(&src)
                .map(|m| m.file_type().is_file())
                .unwrap_or(false)
        {
            std::fs::copy(&src, &dst)?;
        }
    }

    for dir_name in ["ai", "logs", "tools", "twemoji", "wallpapers"] {
        let src = legacy_dir.join(dir_name);
        let dst = target_dir.join(dir_name);
        if std::fs::symlink_metadata(&src)
            .map(|m| m.file_type().is_dir())
            .unwrap_or(false)
        {
            migration::copy_dir_non_destructive(&src, &dst)?;
        }
    }

    Ok(true)
}

fn run() -> anyhow::Result<()> {
    let data_dir = resolve_and_migrate_data_dir()?;
    let store = Store::open(data_dir.join("workspace.db"))?;
    let initial_data = store.load()?;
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
        std::fs::create_dir_all(legacy.join("tools").join("qoder")).unwrap();
        std::fs::write(legacy.join("workspace.db"), b"legacy-sqlite-data").unwrap();
        std::fs::write(
            legacy.join("known_hosts"),
            b"example.com ssh-ed25519 AAAA\n",
        )
        .unwrap();
        std::fs::write(legacy.join("ai").join("history.json"), b"{\"ok\":true}").unwrap();
        std::fs::write(legacy.join("tools").join("qoder").join("flag.txt"), b"v1").unwrap();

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
            std::fs::read(target.join("tools").join("qoder").join("flag.txt")).unwrap(),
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
        assert_eq!(
            load_configured_data_dir_from(&default_dir).as_deref(),
            Some(target_dir.as_path())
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
}
