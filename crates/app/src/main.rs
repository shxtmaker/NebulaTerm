#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

mod assistant;
mod files;
mod hosts;
mod icons;
mod library;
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
    handle: AnyWindowHandle,
    hwnd: Option<isize>,
    workspace: WeakEntity<shell::Workspace>,
    hidden: bool,
}

struct AppShellState {
    data_dir: PathBuf,
    tray: Option<Rc<TrayController>>,
    windows: Vec<ManagedWindow>,
    tray_keep_alive: bool,
    quit_requested: bool,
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

    pub fn quit_app(&self, cx: &mut App) {
        let (workspaces, tray) = {
            let mut state = self.inner.borrow_mut();
            state.quit_requested = true;
            let workspaces: Vec<_> = state.windows.iter().map(|w| w.workspace.clone()).collect();
            (workspaces, state.tray.clone())
        };
        for ws in workspaces {
            let _ = ws.update(cx, |ws, cx| ws.shutdown_cleanup(cx));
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
            let weak_close = weak_ws;
            let shared_close = Rc::clone(&shared_for_close);
            let hwnd_close = Rc::clone(&hwnd_for_close);

            window.on_window_should_close(cx, move |window, cx| {
                let (quit_requested, visible_count, has_tray, fallback_keep_alive) = {
                    let state = shared_close.borrow();
                    (
                        state.quit_requested,
                        state.windows.iter().filter(|w| !w.hidden).count(),
                        state.tray.is_some(),
                        state.tray_keep_alive,
                    )
                };
                if quit_requested {
                    let _ = weak_close.update(cx, |ws, cx| ws.shutdown_cleanup(cx));
                    shared_close
                        .borrow_mut()
                        .windows
                        .retain(|w| w.handle != any_handle);
                    return true;
                }
                let keep_alive = weak_close
                    .read_with(cx, |ws, _| ws.data.preferences.tray_keep_alive)
                    .unwrap_or(fallback_keep_alive);
                let target_hwnd = hwnd_close.get().or_else(|| window_hwnd(window));
                if keep_alive
                    && has_tray
                    && visible_count <= 1
                    && let Some(hwnd) = target_hwnd
                {
                    tray::hide_window(hwnd);
                    if let Some(entry) = shared_close
                        .borrow_mut()
                        .windows
                        .iter_mut()
                        .find(|w| w.handle == any_handle)
                    {
                        entry.hidden = true;
                    }
                    let _ = weak_close.update(cx, |ws, cx| ws.set_window_hidden(true, cx));
                    return false;
                }
                let _ = weak_close.update(cx, |ws, cx| ws.shutdown_cleanup(cx));
                shared_close
                    .borrow_mut()
                    .windows
                    .retain(|w| w.handle != any_handle);
                true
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
        shared.borrow_mut().windows.push(ManagedWindow {
            handle: window_handle.into(),
            hwnd: captured_hwnd,
            workspace,
            hidden: false,
        });
    }

    Ok(())
}

fn restore_or_open_window(shared: &Rc<RefCell<AppShellState>>, cx: &mut App) {
    let targets: Vec<(AnyWindowHandle, Option<isize>, WeakEntity<shell::Workspace>, bool)> = {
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

/// 解析 NebulaTerm 用户数据目录，并在首次升级时无损迁移旧版 `AI-SSH` 目录数据。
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
            copy_dir_non_destructive(&src, &dst)?;
        }
    }

    Ok(true)
}

fn copy_dir_non_destructive(
    src: &std::path::Path,
    dst: &std::path::Path,
) -> std::io::Result<()> {
    std::fs::create_dir_all(dst)?;
    for entry in std::fs::read_dir(src)? {
        let entry = entry?;
        let file_type = entry.file_type()?;
        if file_type.is_symlink() {
            continue;
        }
        let target_path = dst.join(entry.file_name());
        if file_type.is_dir() {
            copy_dir_non_destructive(&entry.path(), &target_path)?;
        } else if file_type.is_file() && !target_path.exists() {
            std::fs::copy(entry.path(), target_path)?;
        }
    }
    Ok(())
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
        tray_keep_alive: initial_data.preferences.tray_keep_alive,
        quit_requested: false,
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
                let should_quit = {
                    let mut state = shared_closed.borrow_mut();
                    state.windows.retain(|w| open.contains(&w.handle));
                    open.is_empty()
                        && (state.quit_requested || !state.tray_keep_alive || state.tray.is_none())
                };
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
                        let mut quit_now = false;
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
                                    quit_now = true;
                                    break;
                                }
                            }
                        }
                        if quit_now {
                            let _ = cx.update(|cx| {
                                let workspaces: Vec<_> = {
                                    let mut state = shared_tray.borrow_mut();
                                    state.quit_requested = true;
                                    state
                                        .windows
                                        .iter()
                                        .map(|w| w.workspace.clone())
                                        .collect()
                                };
                                for ws in workspaces {
                                    let _ = ws.update(cx, |ws, cx| ws.shutdown_cleanup(cx));
                                }
                                tray.shutdown();
                                cx.quit();
                            });
                            break;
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
    use super::migrate_legacy_data_dir_if_needed;

    #[test]
    fn migrates_legacy_ai_ssh_data_dir_non_destructively_and_never_overwrites() {
        let base = std::env::temp_dir().join(format!(
            "nebulaterm-migrate-test-{}",
            core_model::new_id()
        ));
        let legacy = base.join("AI-SSH");
        let target = base.join("NebulaTerm");

        std::fs::create_dir_all(legacy.join("ai")).unwrap();
        std::fs::create_dir_all(legacy.join("tools").join("qoder")).unwrap();
        std::fs::write(legacy.join("workspace.db"), b"legacy-sqlite-data").unwrap();
        std::fs::write(legacy.join("known_hosts"), b"example.com ssh-ed25519 AAAA\n").unwrap();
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
        assert!(legacy.join("workspace.db").is_file(), "旧目录文件必须无损保留");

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
}
