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

    /// 切换数据存储目录后，同步更新壳层状态与其他已打开窗口的数据目录与存储句柄。
    pub fn update_data_dir(
        &self,
        new_dir: PathBuf,
        source_handle: AnyWindowHandle,
        cx: &mut App,
    ) {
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

/// 将当前工作区数据无损迁移至新目录；若目标目录已存在有效的 `workspace.db`，则直接校验并复用而不覆盖。
/// 返回 `Ok(true)` 表示执行了数据迁移，返回 `Ok(false)` 表示复用目标目录已有工作区。
pub fn migrate_workspace_data_dir(
    store: &Store,
    source_dir: &std::path::Path,
    target_dir: &std::path::Path,
) -> anyhow::Result<bool> {
    std::fs::create_dir_all(target_dir)?;
    let target_db = target_dir.join("workspace.db");
    if target_db.exists() {
        // 目标目录已有数据库时仅验证其完整性，绝不静默覆盖。
        let existing = Store::open(&target_db)?;
        let _ = existing.load()?;
        return Ok(false);
    }

    store.backup_to(&target_db)?;
    // 校验新库完整性与数据结构，失败时清理半成品文件。
    if let Err(err) = Store::open(&target_db).and_then(|s| s.load()) {
        let _ = std::fs::remove_file(&target_db);
        return Err(err);
    }

    let known_hosts_src = source_dir.join("known_hosts");
    let known_hosts_dst = target_dir.join("known_hosts");
    if !known_hosts_dst.exists()
        && std::fs::symlink_metadata(&known_hosts_src)
            .map(|m| m.file_type().is_file())
            .unwrap_or(false)
    {
        std::fs::copy(&known_hosts_src, &known_hosts_dst)?;
    }

    for dir_name in ["ai", "logs", "tools", "twemoji", "wallpapers", "updates"] {
        let src = source_dir.join(dir_name);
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
    use super::{
        DataDirTargetError, load_configured_data_dir_from, migrate_legacy_data_dir_if_needed,
        migrate_workspace_data_dir, save_configured_data_dir_in, validate_data_dir_target,
    };
    use core_model::{AuditEvent, Host, WorkspaceData};
    use workspace_store::Store;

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

    #[test]
    fn data_dir_config_validation_and_auto_migration_round_trip() {
        let base = std::env::temp_dir().join(format!(
            "nebulaterm-datadir-test-{}",
            core_model::new_id()
        ));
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
        std::fs::write(default_dir.join("known_hosts"), b"10.1.2.3 ssh-ed25519 AAAA\n").unwrap();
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
}
