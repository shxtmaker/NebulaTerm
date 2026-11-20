#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

mod assistant;
mod files;
mod hosts;
mod library;
mod shell;
mod terminal;
mod theme;
mod widgets;

use gpui::{prelude::*, *};
use gpui_component::{Root, Theme, ThemeMode};
use std::path::PathBuf;
use workspace_store::Store;

fn main() {
    if let Err(error) = run() {
        eprintln!("AI SSH could not start: {error:#}");
        rfd::MessageDialog::new()
            .set_title("AI SSH — startup error")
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
    let mut data = store.load()?;
    let bundled_cli = std::env::current_dir()?.join(".tools/qoder/qodercli.exe");
    if data.preferences.qoder_executable == PathBuf::from("qodercli") && bundled_cli.is_file() {
        data.preferences.qoder_executable = bundled_cli;
    }
    Application::new()
        .with_assets(gpui_component_assets::Assets)
        .run(move |cx: &mut App| {
            gpui_component::init(cx);
            Theme::change(ThemeMode::Dark, None, cx);
            cx.on_window_closed(|cx| {
                if cx.windows().is_empty() {
                    cx.quit();
                }
            })
            .detach();
            let bounds = Bounds::centered(None, size(px(1440.), px(920.)), cx);
            cx.open_window(
                WindowOptions {
                    window_bounds: Some(WindowBounds::Windowed(bounds)),
                    window_min_size: Some(size(px(960.), px(640.))),
                    titlebar: Some(TitlebarOptions {
                        title: Some("AI SSH".into()),
                        ..Default::default()
                    }),
                    ..Default::default()
                },
                move |window, cx| {
                    let view =
                        cx.new(|cx| shell::Workspace::new(store, data, data_dir, window, cx));
                    cx.new(|cx| Root::new(view, window, cx))
                },
            )
            .expect("Cannot open a GPU-accelerated window");
            cx.activate(true);
        });
    Ok(())
}
