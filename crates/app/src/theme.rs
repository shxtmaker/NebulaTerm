use core_model::ThemePreference;
use gpui::{App, Hsla, Window, rgb, rgba};
use gpui_component::{Theme, ThemeMode};
use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};

static LIGHT_MODE: AtomicBool = AtomicBool::new(false);
static WALLPAPER_ACTIVE: AtomicBool = AtomicBool::new(false);
static WALLPAPER_OPACITY_BITS: AtomicU32 = AtomicU32::new(0);

/// 返回符合当前操作系统的 UI 字体名称，优先保证中文与英文混排基线对齐。
pub fn ui_font() -> &'static str {
    #[cfg(target_os = "windows")]
    {
        "Microsoft YaHei UI"
    }
    #[cfg(target_os = "macos")]
    {
        ".SystemUIFont"
    }
    #[cfg(not(any(target_os = "windows", target_os = "macos")))]
    {
        "Noto Sans CJK SC"
    }
}

/// 返回当前是否处于浅色主题模式。
pub fn is_light_mode() -> bool {
    LIGHT_MODE.load(Ordering::Acquire)
}

/// 根据配置与系统个性化注册表解析目标明暗模式（`true` 表示浅色）。
pub fn resolve_is_light(pref: ThemePreference) -> bool {
    match pref {
        ThemePreference::Light => true,
        ThemePreference::Dark => false,
        ThemePreference::System => detect_system_prefers_light(),
    }
}

/// 在 Windows 上读取 `HKCU\...\Personalize\AppsUseLightTheme` 判断系统浅色偏好。
pub fn detect_system_prefers_light() -> bool {
    #[cfg(windows)]
    {
        win32_theme::query_apps_use_light_theme().unwrap_or(false)
    }
    #[cfg(not(windows))]
    {
        false
    }
}

/// 应用主题偏好并同步更新 `gpui_component::Theme`。
pub fn apply_theme(pref: ThemePreference, window: Option<&mut Window>, cx: &mut App) {
    let light = resolve_is_light(pref);
    LIGHT_MODE.store(light, Ordering::Release);
    let mode = if light {
        ThemeMode::Light
    } else {
        ThemeMode::Dark
    };
    Theme::change(mode, window, cx);
}

/// 更新自定义背景图激活状态与透明度，以便各表面色自动保留轻微透底效果。
pub fn set_wallpaper_state(active: bool, opacity: f32) {
    let clamped = if active {
        opacity.clamp(0.0, 0.9)
    } else {
        0.0
    };
    WALLPAPER_ACTIVE.store(active, Ordering::Release);
    WALLPAPER_OPACITY_BITS.store(clamped.to_bits(), Ordering::Release);
}

fn with_surface_alpha(color: u32, wallpaper_alpha: f32) -> Hsla {
    if !WALLPAPER_ACTIVE.load(Ordering::Acquire) {
        return rgb(color).into();
    }
    let alpha_byte = ((wallpaper_alpha.clamp(0.15, 1.0) * 255.0).round() as u32) & 0xff;
    rgba((color << 8) | alpha_byte).into()
}

fn bg_wallpaper_alpha() -> f32 {
    let wp = f32::from_bits(WALLPAPER_OPACITY_BITS.load(Ordering::Acquire)).clamp(0.0, 0.9);
    (1.0 - wp * 0.85).clamp(0.25, 0.94)
}

/// 始终不透明的画布底色（置于壁纸图片最底层）。
pub fn solid_background() -> Hsla {
    if is_light_mode() {
        rgb(0xf6f7fb).into()
    } else {
        rgb(0x15161b).into()
    }
}

pub fn background() -> Hsla {
    let hex = if is_light_mode() { 0xf6f7fb } else { 0x15161b };
    with_surface_alpha(hex, bg_wallpaper_alpha())
}

pub fn sidebar() -> Hsla {
    let hex = if is_light_mode() { 0xebedf5 } else { 0x101116 };
    with_surface_alpha(hex, 0.90)
}

pub fn panel() -> Hsla {
    let hex = if is_light_mode() { 0xffffff } else { 0x1d1e25 };
    with_surface_alpha(hex, 0.90)
}

pub fn elevated() -> Hsla {
    let hex = if is_light_mode() { 0xe2e5f0 } else { 0x262832 };
    with_surface_alpha(hex, 0.92)
}

pub fn hover() -> Hsla {
    let hex = if is_light_mode() { 0xdce0ee } else { 0x2c2f3c };
    with_surface_alpha(hex, 0.94)
}

pub fn border() -> Hsla {
    if is_light_mode() {
        rgb(0xd0d4e2).into()
    } else {
        rgb(0x30323e).into()
    }
}

pub fn subtle_border() -> Hsla {
    border().opacity(0.65)
}

pub fn text() -> Hsla {
    if is_light_mode() {
        rgb(0x181a24).into()
    } else {
        rgb(0xe9eaf0).into()
    }
}

pub fn muted() -> Hsla {
    if is_light_mode() {
        rgb(0x575c70).into()
    } else {
        rgb(0x9093a6).into()
    }
}

pub fn accent() -> Hsla {
    if is_light_mode() {
        rgb(0x6d4aff).into()
    } else {
        rgb(0x9474f4).into()
    }
}

pub fn accent_soft() -> Hsla {
    accent().opacity(if is_light_mode() { 0.12 } else { 0.18 })
}

pub fn green() -> Hsla {
    if is_light_mode() {
        rgb(0x15803d).into()
    } else {
        rgb(0x6bd4a2).into()
    }
}

pub fn green_soft() -> Hsla {
    green().opacity(if is_light_mode() { 0.12 } else { 0.16 })
}

pub fn amber() -> Hsla {
    if is_light_mode() {
        rgb(0xb45309).into()
    } else {
        rgb(0xe7b56b).into()
    }
}

pub fn amber_soft() -> Hsla {
    amber().opacity(if is_light_mode() { 0.12 } else { 0.16 })
}

pub fn red() -> Hsla {
    if is_light_mode() {
        rgb(0xc81e3a).into()
    } else {
        rgb(0xf0808a).into()
    }
}

pub fn red_soft() -> Hsla {
    red().opacity(if is_light_mode() { 0.10 } else { 0.16 })
}

pub fn blue() -> Hsla {
    if is_light_mode() {
        rgb(0x0284c7).into()
    } else {
        rgb(0x5bc0de).into()
    }
}

#[cfg(windows)]
mod win32_theme {
    use std::ffi::c_void;
    use std::ptr::{null, null_mut};

    type Hkey = *mut c_void;

    const HKEY_CURRENT_USER: Hkey = -2_147_483_647isize as Hkey;
    const KEY_READ: u32 = 0x20019;
    const REG_DWORD: u32 = 4;

    #[link(name = "advapi32")]
    unsafe extern "system" {
        fn RegOpenKeyExW(
            h_key: Hkey,
            lp_sub_key: *const u16,
            ul_options: u32,
            sam_desired: u32,
            phk_result: *mut Hkey,
        ) -> i32;
        fn RegQueryValueExW(
            h_key: Hkey,
            lp_value_name: *const u16,
            lp_reserved: *mut u32,
            lp_type: *mut u32,
            lp_data: *mut u8,
            lpcb_data: *mut u32,
        ) -> i32;
        fn RegCloseKey(h_key: Hkey) -> i32;
    }

    pub fn query_apps_use_light_theme() -> Option<bool> {
        let sub_key: Vec<u16> = "Software\\Microsoft\\Windows\\CurrentVersion\\Themes\\Personalize\0"
            .encode_utf16()
            .collect();
        let value_name: Vec<u16> = "AppsUseLightTheme\0".encode_utf16().collect();
        let mut hkey: Hkey = null_mut();
        let open_rc = unsafe {
            RegOpenKeyExW(
                HKEY_CURRENT_USER,
                sub_key.as_ptr(),
                0,
                KEY_READ,
                &mut hkey,
            )
        };
        if open_rc != 0 || hkey.is_null() {
            return None;
        }
        let mut data: u32 = 0;
        let mut size: u32 = std::mem::size_of::<u32>() as u32;
        let mut reg_type: u32 = 0;
        let query_rc = unsafe {
            RegQueryValueExW(
                hkey,
                value_name.as_ptr(),
                null_mut(),
                &mut reg_type,
                (&raw mut data).cast::<u8>(),
                &mut size,
            )
        };
        unsafe {
            let _ = RegCloseKey(hkey);
        }
        let _ = null::<u16>();
        if query_rc == 0 && reg_type == REG_DWORD && size == 4 {
            Some(data != 0)
        } else {
            None
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn resolve_is_light_respects_explicit_preferences() {
        assert!(resolve_is_light(ThemePreference::Light));
        assert!(!resolve_is_light(ThemePreference::Dark));
    }

    #[test]
    fn wallpaper_state_updates_background_alpha() {
        set_wallpaper_state(false, 0.0);
        assert_eq!(background().a, 1.0);
        set_wallpaper_state(true, 0.3);
        assert!(background().a < 1.0);
        assert_eq!(solid_background().a, 1.0);
        set_wallpaper_state(false, 0.0);
    }
}
