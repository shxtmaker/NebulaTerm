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
            eprintln!("Could not open new Qshell window: {error:#}");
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
                ..Default::default()
            }),
            ..Default::default()
        },
        move |window, cx| {
            theme::apply_theme(data.preferences.theme_mode, Some(window), cx);
            let view = cx.new(|cx| shell::Workspace::new(store, data, data_dir, window, cx));
            let weak_ws = view.downgrade();
            *workspace_for_init.borrow_mut() = Some(weak_ws.clone());

            let any_handle = window.window_handle();
            let weak_close = weak_ws;
            let shared_close = Rc::clone(&shared_for_close);
            let hwnd_close = Rc::clone(&hwnd_for_close);

            window.on_window_should_close(cx, move |_window, cx| {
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
                if keep_alive
                    && has_tray
                    && visible_count <= 1
                    && let Some(hwnd) = hwnd_close.get()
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
    let captured_hwnd = after_hwnds.difference(&before_hwnds).next().copied();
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
        eprintln!("Qshell could not start: {error:#}");
        rfd::MessageDialog::new()
            .set_title(tr(Lang::default(), "app.startup_error"))
            .set_description(format!("{error:#}"))
            .set_level(rfd::MessageLevel::Error)
            .show();
    }
}

fn run() -> anyhow::Result<()> {
    let data_dir = std::env::var_os("AI_SSH_DATA_DIR")
        .map(PathBuf::from)
        .unwrap_or_else(|| {
            let root = std::env::var_os("LOCALAPPDATA")
                .or_else(|| std::env::var_os("HOME"))
                .unwrap_or_else(|| ".".into());
            PathBuf::from(root).join("AI-SSH")
        });
    std::fs::create_dir_all(&data_dir)?;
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
