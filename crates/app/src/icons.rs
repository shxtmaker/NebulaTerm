//! 应用程序矢量图标库与混合资源加载器。
//!
//! 封装 `gpui_component_assets::Assets` 并内嵌补充的 Lucide 24×24 描边 SVG 图标，
//! 使所有页面、导航、按钮与状态标签都拥有一致的矢量图标体系。

use gpui::{AssetSource, Result, SharedString, Styled, px};
use gpui_component::{Icon, IconName, IconNamed};
use std::borrow::Cow;

macro_rules! lucide_svg {
    ($body:expr) => {
        concat!(
            r#"<svg xmlns="http://www.w3.org/2000/svg" width="24" height="24" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round">"#,
            $body,
            r#"</svg>"#
        )
        .as_bytes()
    };
}

const CUSTOM_ICONS: &[(&str, &[u8])] = &[
    (
        "icons/nebulaterm/server.svg",
        lucide_svg!(
            r#"<rect width="20" height="8" x="2" y="2" rx="2" ry="2"/><rect width="20" height="8" x="2" y="14" rx="2" ry="2"/><line x1="6" x2="6.01" y1="6" y2="6"/><line x1="6" x2="6.01" y1="18" y2="18"/>"#
        ),
    ),
    (
        "icons/nebulaterm/key-round.svg",
        lucide_svg!(
            r#"<path d="M2.586 17.414A2 2 0 0 0 2 18.828V21a1 1 0 0 0 1 1h3a1 1 0 0 0 1-1v-1a1 1 0 0 1 1-1h1a1 1 0 0 0 1-1v-1a1 1 0 0 1 1-1h.172a2 2 0 0 0 1.414-.586l.814-.814a6.5 6.5 0 1 0-4-4z"/><circle cx="16.5" cy="7.5" r=".5" fill="currentColor"/>"#
        ),
    ),
    (
        "icons/nebulaterm/zap.svg",
        lucide_svg!(
            r#"<path d="M4 14a1 1 0 0 1-.78-1.63l9.9-10.2a.5.5 0 0 1 .86.46l-1.92 6.02A1 1 0 0 0 13 10h7a1 1 0 0 1 .78 1.63l-9.9 10.2a.5.5 0 0 1-.86-.46l1.92-6.02A1 1 0 0 0 11 14z"/>"#
        ),
    ),
    (
        "icons/nebulaterm/network.svg",
        lucide_svg!(
            r#"<rect x="16" y="16" width="6" height="6" rx="1"/><rect x="2" y="16" width="6" height="6" rx="1"/><rect x="9" y="2" width="6" height="6" rx="1"/><path d="M5 16v-3a1 1 0 0 1 1-1h12a1 1 0 0 1 1 1v3"/><path d="M12 12V8"/>"#
        ),
    ),
    (
        "icons/nebulaterm/activity.svg",
        lucide_svg!(
            r#"<path d="M22 12h-2.48a2 2 0 0 0-1.93 1.46l-2.35 8.36a.25.25 0 0 1-.48 0L9.24 2.18a.25.25 0 0 0-.48 0l-2.35 8.36A2 2 0 0 1 4.49 12H2"/>"#
        ),
    ),
    (
        "icons/nebulaterm/shield-check.svg",
        lucide_svg!(
            r#"<path d="M20 13c0 5-3.5 7.5-7.66 8.95a1 1 0 0 1-.67-.01C7.5 20.5 4 18 4 13V6a1 1 0 0 1 1-1c2 0 4.5-1.2 6.24-2.72a1.17 1.17 0 0 1 1.52 0C14.51 3.81 17 5 19 5a1 1 0 0 1 1 1z"/><path d="m9 12 2 2 4-4"/>"#
        ),
    ),
    (
        "icons/nebulaterm/sparkles.svg",
        lucide_svg!(
            r#"<path d="M9.937 15.5A2 2 0 0 0 8.5 14.063l-6.135-1.582a.5.5 0 0 1 0-.962L8.5 9.936A2 2 0 0 0 9.937 8.5l1.582-6.135a.5.5 0 0 1 .963 0L14.063 8.5A2 2 0 0 0 15.5 9.937l6.135 1.581a.5.5 0 0 1 0 .964L15.5 14.063a2 2 0 0 0-1.437 1.437l-1.582 6.135a.5.5 0 0 1-.963 0z"/><path d="M20 3v4"/><path d="M22 5h-4"/><path d="M4 17v2"/><path d="M5 18H3"/>"#
        ),
    ),
    (
        "icons/nebulaterm/upload.svg",
        lucide_svg!(
            r#"<path d="M21 15v4a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2v-4"/><polyline points="17 8 12 3 7 8"/><line x1="12" x2="12" y1="3" y2="15"/>"#
        ),
    ),
    (
        "icons/nebulaterm/download.svg",
        lucide_svg!(
            r#"<path d="M21 15v4a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2v-4"/><polyline points="7 10 12 15 17 10"/><line x1="12" x2="12" y1="15" y2="3"/>"#
        ),
    ),
    (
        "icons/nebulaterm/refresh-cw.svg",
        lucide_svg!(
            r#"<path d="M3 12a9 9 0 0 1 9-9 9.75 9.75 0 0 1 6.74 2.74L21 8"/><path d="M21 3v5h-5"/><path d="M21 12a9 9 0 0 1-9 9 9.75 9.75 0 0 1-6.74-2.74L3 16"/><path d="M8 16H3v5"/>"#
        ),
    ),
    (
        "icons/nebulaterm/trash-2.svg",
        lucide_svg!(
            r#"<path d="M3 6h18"/><path d="M19 6v14c0 1-1 2-2 2H7c-1 0-2-1-2-2V6"/><path d="M8 6V4c0-1 1-2 2-2h4c1 0 2 1 2 2v2"/><line x1="10" x2="10" y1="11" y2="17"/><line x1="14" x2="14" y1="11" y2="17"/>"#
        ),
    ),
    (
        "icons/nebulaterm/pencil.svg",
        lucide_svg!(
            r#"<path d="M21.174 6.812a1 1 0 0 0-3.986-3.987L3.842 16.174a2 2 0 0 0-.5.83l-1.321 4.352a.5.5 0 0 0 .623.622l4.353-1.32a2 2 0 0 0 .83-.497z"/><path d="m15 5 4 4"/>"#
        ),
    ),
    (
        "icons/nebulaterm/play.svg",
        lucide_svg!(r#"<polygon points="6 3 20 12 6 21 6 3"/>"#),
    ),
    (
        "icons/nebulaterm/square.svg",
        lucide_svg!(r#"<rect width="16" height="16" x="4" y="4" rx="2"/>"#),
    ),
    (
        "icons/nebulaterm/pause.svg",
        lucide_svg!(
            r#"<rect x="14" y="4" width="4" height="16" rx="1"/><rect x="6" y="4" width="4" height="16" rx="1"/>"#
        ),
    ),
    (
        "icons/nebulaterm/save.svg",
        lucide_svg!(
            r#"<path d="M15.2 3a2 2 0 0 1 1.4.6l3.8 3.8a2 2 0 0 1 .6 1.4V19a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2V5a2 2 0 0 1 2-2z"/><path d="M17 21v-7a1 1 0 0 0-1-1H8a1 1 0 0 0-1 1v7"/><path d="M7 3v4a1 1 0 0 0 1 1h7"/>"#
        ),
    ),
    (
        "icons/nebulaterm/columns-2.svg",
        lucide_svg!(r#"<rect width="18" height="18" x="3" y="3" rx="2"/><path d="M12 3v18"/>"#),
    ),
    (
        "icons/nebulaterm/radio.svg",
        lucide_svg!(
            r#"<path d="M4.9 19.1C1 15.2 1 8.8 4.9 4.9"/><path d="M7.8 16.2c-2.3-2.3-2.3-6.1 0-8.5"/><circle cx="12" cy="12" r="2"/><path d="M16.2 7.8c2.3 2.3 2.3 6.1 0 8.5"/><path d="M19.1 4.9C23 8.8 23 15.1 19.1 19"/>"#
        ),
    ),
    (
        "icons/nebulaterm/monitor.svg",
        lucide_svg!(
            r#"<rect width="20" height="14" x="2" y="3" rx="2"/><line x1="8" x2="16" y1="21" y2="21"/><line x1="12" x2="12" y1="17" y2="21"/>"#
        ),
    ),
    (
        "icons/nebulaterm/cpu.svg",
        lucide_svg!(
            r#"<rect width="16" height="16" x="4" y="4" rx="2"/><rect width="6" height="6" x="9" y="9" rx="1"/><path d="M15 2v2"/><path d="M15 20v2"/><path d="M2 15h2"/><path d="M2 9h2"/><path d="M20 15h2"/><path d="M20 9h2"/><path d="M9 2v2"/><path d="M9 20v2"/>"#
        ),
    ),
    (
        "icons/nebulaterm/hard-drive.svg",
        lucide_svg!(
            r#"<line x1="22" x2="2" y1="12" y2="12"/><path d="M5.45 5.11 2 12v6a2 2 0 0 0 2 2h16a2 2 0 0 0 2-2v-6l-3.45-6.89A2 2 0 0 0 16.76 4H7.24a2 2 0 0 0-1.79 1.11z"/><line x1="6" x2="6.01" y1="16" y2="16"/><line x1="10" x2="10.01" y1="16" y2="16"/>"#
        ),
    ),
    (
        "icons/nebulaterm/memory-stick.svg",
        lucide_svg!(
            r#"<path d="M6 19v-3"/><path d="M10 19v-3"/><path d="M14 19v-3"/><path d="M18 19v-3"/><path d="M8 11V9"/><path d="M16 11V9"/><path d="M12 11V9"/><path d="M2 15h20"/><path d="M2 7a2 2 0 0 1 2-2h16a2 2 0 0 1 2 2v1.1a2 2 0 0 0 0 3.837V17a2 2 0 0 1-2 2H4a2 2 0 0 1-2-2v-5.1a2 2 0 0 0 0-3.837Z"/>"#
        ),
    ),
    (
        "icons/nebulaterm/languages.svg",
        lucide_svg!(
            r#"<path d="m5 8 6 6"/><path d="m4 14 6-6 2-3"/><path d="M2 5h12"/><path d="M7 2h1"/><path d="m22 22-5-10-5 10"/><path d="M14 18h6"/>"#
        ),
    ),
    (
        "icons/nebulaterm/image.svg",
        lucide_svg!(
            r#"<rect width="18" height="18" x="3" y="3" rx="2" ry="2"/><circle cx="9" cy="9" r="2"/><path d="m21 15-3.086-3.086a2 2 0 0 0-2.828 0L6 21"/>"#
        ),
    ),
    (
        "icons/nebulaterm/folder-plus.svg",
        lucide_svg!(
            r#"<path d="M12 10v6"/><path d="M9 13h6"/><path d="M20 20a2 2 0 0 0 2-2V8a2 2 0 0 0-2-2h-7.9a2 2 0 0 1-1.69-.9L9.6 3.9A2 2 0 0 0 7.93 3H4a2 2 0 0 0-2 2v13a2 2 0 0 0 2 2Z"/>"#
        ),
    ),
    (
        "icons/nebulaterm/folder-up.svg",
        lucide_svg!(
            r#"<path d="M20 20a2 2 0 0 0 2-2V8a2 2 0 0 0-2-2h-7.9a2 2 0 0 1-1.69-.9L9.6 3.9A2 2 0 0 0 7.93 3H4a2 2 0 0 0-2 2v13a2 2 0 0 0 2 2Z"/><path d="M12 10v6"/><path d="m9 13 3-3 3 3"/>"#
        ),
    ),
    (
        "icons/nebulaterm/file-code.svg",
        lucide_svg!(
            r#"<path d="M10 12.5 8 15l2 2.5"/><path d="m14 12.5 2 2.5-2 2.5"/><path d="M14 2v4a2 2 0 0 0 2 2h4"/><path d="M15 2H6a2 2 0 0 0-2 2v16a2 2 0 0 0 2 2h12a2 2 0 0 0 2-2V7z"/>"#
        ),
    ),
    (
        "icons/nebulaterm/send.svg",
        lucide_svg!(
            r#"<path d="M14.536 21.686a.5.5 0 0 0 .937-.024l6.5-19a.496.496 0 0 0-.635-.635l-19 6.5a.5.5 0 0 0-.024.937l7.93 3.18a2 2 0 0 1 1.112 1.11z"/><path d="m21.854 2.147-10.94 10.939"/>"#
        ),
    ),
    (
        "icons/nebulaterm/circle-dot.svg",
        lucide_svg!(r#"<circle cx="12" cy="12" r="10"/><circle cx="12" cy="12" r="3"/>"#),
    ),
    (
        "icons/nebulaterm/app-window.svg",
        lucide_svg!(
            r#"<rect x="2" y="4" width="20" height="16" rx="2"/><path d="M10 4v4"/><path d="M2 8h20"/><path d="M6 4v4"/>"#
        ),
    ),
    (
        "icons/nebulaterm/grid-2x2.svg",
        lucide_svg!(
            r#"<rect width="18" height="18" x="3" y="3" rx="2"/><path d="M3 12h18"/><path d="M12 3v18"/>"#
        ),
    ),
    (
        "icons/nebulaterm/list.svg",
        lucide_svg!(
            r#"<path d="M3 12h.01"/><path d="M3 18h.01"/><path d="M3 6h.01"/><path d="M8 12h13"/><path d="M8 18h13"/><path d="M8 6h13"/>"#
        ),
    ),
    (
        "icons/nebulaterm/lock.svg",
        lucide_svg!(
            r#"<rect width="18" height="11" x="3" y="11" rx="2" ry="2"/><path d="M7 11V7a5 5 0 0 1 10 0v4"/>"#
        ),
    ),
    (
        "icons/nebulaterm/plug.svg",
        lucide_svg!(
            r#"<path d="M12 22v-5"/><path d="M9 8V2"/><path d="M15 8V2"/><path d="M18 8v5a4 4 0 0 1-4 4h-4a4 4 0 0 1-4-4V8Z"/>"#
        ),
    ),
    (
        "icons/nebulaterm/smile.svg",
        lucide_svg!(
            r#"<circle cx="12" cy="12" r="10"/><path d="M8 14s1.5 2 4 2 4-2 4-2"/><line x1="9" x2="9.01" y1="9" y2="9"/><line x1="15" x2="15.01" y1="9" y2="9"/>"#
        ),
    ),
    (
        "icons/nebulaterm/code.svg",
        lucide_svg!(
            r#"<polyline points="16 18 22 12 16 6"/><polyline points="8 6 2 12 8 18"/>"#
        ),
    ),
    (
        "icons/nebulaterm/power.svg",
        lucide_svg!(
            r#"<path d="M12 2v10"/><path d="M18.4 6.6a9 9 0 1 1-12.77.04"/>"#
        ),
    ),
    (
        "icons/nebulaterm/keyboard.svg",
        lucide_svg!(
            r#"<path d="M10 8h.01"/><path d="M12 12h.01"/><path d="M14 8h.01"/><path d="M16 12h.01"/><path d="M18 8h.01"/><path d="M6 8h.01"/><path d="M7 16h10"/><path d="M8 12h.01"/><rect width="20" height="16" x="2" y="4" rx="2"/>"#
        ),
    ),
    (
        "icons/nebulaterm/cloud-download.svg",
        lucide_svg!(
            r#"<path d="M12 13v8l-4-4"/><path d="m12 21 4-4"/><path d="M4.393 15.269A7 7 0 1 1 15.71 8h1.79a4.5 4.5 0 0 1 2.436 8.284"/>"#
        ),
    ),
    (
        "icons/nebulaterm/star-filled.svg",
        r#"<svg xmlns="http://www.w3.org/2000/svg" width="24" height="24" viewBox="0 0 24 24" fill="currentColor" stroke="currentColor" stroke-width="1.5" stroke-linecap="round" stroke-linejoin="round"><polygon points="12 2 15.09 8.26 22 9.27 17 14.14 18.18 21.02 12 17.77 5.82 21.02 7 14.14 2 9.27 8.91 8.26 12 2"/></svg>"#.as_bytes(),
    ),
];

/// NebulaTerm 应用主品牌图标在 `AppAssets` 中的内嵌路径。
pub const BRAND_LOGO_PATH: &str = "branding/nebulaterm-256.png";

const BRAND_LOGO_BYTES: &[u8] = include_bytes!("../assets/branding/nebulaterm-256.png");

/// 复合资源提供器：优先加载 NebulaTerm 内置品牌图与矢量图标，其余资源回退至 `gpui_component_assets::Assets`。
pub struct AppAssets;

impl AssetSource for AppAssets {
    fn load(&self, path: &str) -> Result<Option<Cow<'static, [u8]>>> {
        if path.is_empty() {
            return Ok(None);
        }
        if path == BRAND_LOGO_PATH {
            return Ok(Some(Cow::Borrowed(BRAND_LOGO_BYTES)));
        }
        if let Some((_, bytes)) = CUSTOM_ICONS.iter().find(|(p, _)| *p == path) {
            return Ok(Some(Cow::Borrowed(bytes)));
        }
        gpui_component_assets::Assets.load(path)
    }

    fn list(&self, path: &str) -> Result<Vec<SharedString>> {
        let mut items = gpui_component_assets::Assets.list(path)?;
        if BRAND_LOGO_PATH.starts_with(path) {
            items.push(BRAND_LOGO_PATH.into());
        }
        for (icon_path, _) in CUSTOM_ICONS {
            if icon_path.starts_with(path) {
                items.push((*icon_path).into());
            }
        }
        Ok(items)
    }
}

/// 全应用统一矢量图标枚举。
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum AppIcon {
    // 导航与页面标识
    Server,
    Terminal,
    Folder,
    FolderOpen,
    File,
    FileCode,
    KeyRound,
    Zap,
    Network,
    Activity,
    ShieldCheck,
    Settings,
    Sparkles,
    Bot,
    // 常见操作与状态
    Plus,
    Close,
    Search,
    Star,
    StarFilled,
    Copy,
    Check,
    Pencil,
    Trash2,
    Upload,
    Download,
    RefreshCw,
    Play,
    Pause,
    Square,
    Save,
    Send,
    // 终端、视图与设置
    Columns2,
    Radio,
    CircleDot,
    Monitor,
    Cpu,
    HardDrive,
    MemoryStick,
    Languages,
    Palette,
    Image,
    FolderPlus,
    FolderUp,
    AppWindow,
    Grid2x2,
    List,
    Lock,
    Plug,
    Smile,
    Code,
    Power,
    Keyboard,
    CloudDownload,
    // 方向与状态指示
    Sun,
    Moon,
    Eye,
    EyeOff,
    ExternalLink,
    ArrowLeft,
    ArrowRight,
    ChevronDown,
    ChevronUp,
    TriangleAlert,
    Info,
    CircleCheck,
    CircleX,
    // 窗口控制图标
    WindowMinimize,
    WindowMaximize,
    WindowRestore,
    WindowClose,
}

impl AppIcon {
    #[cfg(test)]
    pub const ALL: &'static [Self] = &[
        Self::Server,
        Self::Terminal,
        Self::Folder,
        Self::FolderOpen,
        Self::File,
        Self::FileCode,
        Self::KeyRound,
        Self::Zap,
        Self::Network,
        Self::Activity,
        Self::ShieldCheck,
        Self::Settings,
        Self::Sparkles,
        Self::Bot,
        Self::Plus,
        Self::Close,
        Self::Search,
        Self::Star,
        Self::StarFilled,
        Self::Copy,
        Self::Check,
        Self::Pencil,
        Self::Trash2,
        Self::Upload,
        Self::Download,
        Self::RefreshCw,
        Self::Play,
        Self::Pause,
        Self::Square,
        Self::Save,
        Self::Send,
        Self::Columns2,
        Self::Radio,
        Self::CircleDot,
        Self::Monitor,
        Self::Cpu,
        Self::HardDrive,
        Self::MemoryStick,
        Self::Languages,
        Self::Palette,
        Self::Image,
        Self::FolderPlus,
        Self::FolderUp,
        Self::AppWindow,
        Self::Grid2x2,
        Self::List,
        Self::Lock,
        Self::Plug,
        Self::Smile,
        Self::Code,
        Self::Power,
        Self::Keyboard,
        Self::CloudDownload,
        Self::Sun,
        Self::Moon,
        Self::Eye,
        Self::EyeOff,
        Self::ExternalLink,
        Self::ArrowLeft,
        Self::ArrowRight,
        Self::ChevronDown,
        Self::ChevronUp,
        Self::TriangleAlert,
        Self::Info,
        Self::CircleCheck,
        Self::CircleX,
        Self::WindowMinimize,
        Self::WindowMaximize,
        Self::WindowRestore,
        Self::WindowClose,
    ];
}

impl IconNamed for AppIcon {
    fn path(self) -> SharedString {
        match self {
            Self::Server => "icons/nebulaterm/server.svg".into(),
            Self::KeyRound => "icons/nebulaterm/key-round.svg".into(),
            Self::Zap => "icons/nebulaterm/zap.svg".into(),
            Self::Network => "icons/nebulaterm/network.svg".into(),
            Self::Activity => "icons/nebulaterm/activity.svg".into(),
            Self::ShieldCheck => "icons/nebulaterm/shield-check.svg".into(),
            Self::Sparkles => "icons/nebulaterm/sparkles.svg".into(),
            Self::Upload => "icons/nebulaterm/upload.svg".into(),
            Self::Download => "icons/nebulaterm/download.svg".into(),
            Self::RefreshCw => "icons/nebulaterm/refresh-cw.svg".into(),
            Self::Trash2 => "icons/nebulaterm/trash-2.svg".into(),
            Self::Pencil => "icons/nebulaterm/pencil.svg".into(),
            Self::Play => "icons/nebulaterm/play.svg".into(),
            Self::Pause => "icons/nebulaterm/pause.svg".into(),
            Self::Square => "icons/nebulaterm/square.svg".into(),
            Self::Save => "icons/nebulaterm/save.svg".into(),
            Self::Columns2 => "icons/nebulaterm/columns-2.svg".into(),
            Self::Radio => "icons/nebulaterm/radio.svg".into(),
            Self::CircleDot => "icons/nebulaterm/circle-dot.svg".into(),
            Self::Monitor => "icons/nebulaterm/monitor.svg".into(),
            Self::Cpu => "icons/nebulaterm/cpu.svg".into(),
            Self::HardDrive => "icons/nebulaterm/hard-drive.svg".into(),
            Self::MemoryStick => "icons/nebulaterm/memory-stick.svg".into(),
            Self::Languages => "icons/nebulaterm/languages.svg".into(),
            Self::Image => "icons/nebulaterm/image.svg".into(),
            Self::FolderPlus => "icons/nebulaterm/folder-plus.svg".into(),
            Self::FolderUp => "icons/nebulaterm/folder-up.svg".into(),
            Self::FileCode => "icons/nebulaterm/file-code.svg".into(),
            Self::Send => "icons/nebulaterm/send.svg".into(),
            Self::AppWindow => "icons/nebulaterm/app-window.svg".into(),
            Self::Grid2x2 => "icons/nebulaterm/grid-2x2.svg".into(),
            Self::List => "icons/nebulaterm/list.svg".into(),
            Self::Lock => "icons/nebulaterm/lock.svg".into(),
            Self::Plug => "icons/nebulaterm/plug.svg".into(),
            Self::Smile => "icons/nebulaterm/smile.svg".into(),
            Self::Code => "icons/nebulaterm/code.svg".into(),
            Self::Power => "icons/nebulaterm/power.svg".into(),
            Self::Keyboard => "icons/nebulaterm/keyboard.svg".into(),
            Self::CloudDownload => "icons/nebulaterm/cloud-download.svg".into(),
            Self::StarFilled => "icons/nebulaterm/star-filled.svg".into(),
            // gpui_component 内置图标
            Self::Terminal => IconName::SquareTerminal.path(),
            Self::Folder => IconName::Folder.path(),
            Self::FolderOpen => IconName::FolderOpen.path(),
            Self::File => IconName::File.path(),
            Self::Plus => IconName::Plus.path(),
            Self::Close => IconName::Close.path(),
            Self::Search => IconName::Search.path(),
            Self::Star => IconName::Star.path(),
            Self::Copy => IconName::Copy.path(),
            Self::Check => IconName::Check.path(),
            Self::Settings => IconName::Settings2.path(),
            Self::Bot => IconName::Bot.path(),
            Self::Palette => IconName::Palette.path(),
            Self::Sun => IconName::Sun.path(),
            Self::Moon => IconName::Moon.path(),
            Self::Eye => IconName::Eye.path(),
            Self::EyeOff => IconName::EyeOff.path(),
            Self::ExternalLink => IconName::ExternalLink.path(),
            Self::ArrowLeft => IconName::ArrowLeft.path(),
            Self::ArrowRight => IconName::ArrowRight.path(),
            Self::ChevronDown => IconName::ChevronDown.path(),
            Self::ChevronUp => IconName::ChevronUp.path(),
            Self::TriangleAlert => IconName::TriangleAlert.path(),
            Self::Info => IconName::Info.path(),
            Self::CircleCheck => IconName::CircleCheck.path(),
            Self::CircleX => IconName::CircleX.path(),
            Self::WindowMinimize => IconName::WindowMinimize.path(),
            Self::WindowMaximize => IconName::WindowMaximize.path(),
            Self::WindowRestore => IconName::WindowRestore.path(),
            Self::WindowClose => IconName::WindowClose.path(),
        }
    }
}

/// 创建指定像素大小的矢量图标元素。
pub fn icon(kind: AppIcon, size_px: f32) -> Icon {
    Icon::new(kind).size(px(size_px))
}

#[cfg(test)]
mod tests {
    use super::{AppAssets, AppIcon, BRAND_LOGO_PATH};
    use gpui::AssetSource;
    use gpui_component::IconNamed;

    #[test]
    fn all_app_icons_resolve_valid_svg_assets() {
        let assets = AppAssets;
        for kind in AppIcon::ALL {
            let path = kind.path();
            let data = assets
                .load(&path)
                .unwrap_or_else(|err| panic!("Failed to load icon {kind:?} at {path}: {err}"))
                .unwrap_or_else(|| panic!("Missing icon asset for {kind:?} at {path}"));
            let svg_text = std::str::from_utf8(&data)
                .unwrap_or_else(|_| panic!("Invalid UTF-8 SVG for {kind:?}"));
            assert!(
                svg_text.contains("<svg") && svg_text.contains("</svg>"),
                "Malformed SVG for {kind:?} at {path}"
            );
        }
    }

    #[test]
    fn brand_logo_and_windows_ico_are_valid_assets() {
        let assets = AppAssets;
        let logo = assets
            .load(BRAND_LOGO_PATH)
            .expect("load brand logo")
            .expect("brand logo must exist");
        assert!(
            logo.starts_with(b"\x89PNG\r\n\x1a\n"),
            "brand logo must be a valid PNG image"
        );

        let ico = include_bytes!("../assets/branding/nebulaterm.ico");
        assert!(ico.len() > 22, "ICO file too small");
        assert_eq!(&ico[0..4], &[0, 0, 1, 0], "ICO magic header mismatch");
        let frame_count = u16::from_le_bytes([ico[4], ico[5]]);
        assert!(frame_count >= 5, "ICO should contain multiple resolutions");
    }
}
