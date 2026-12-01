//! Win32 系统托盘图标与窗口显隐控制器。
//!
//! 在独立线程上创建消息窗口并运行 Win32 消息循环，通过 `Shell_NotifyIconW`
//! 维护托盘图标、左键恢复主窗口及右键上下文菜单（显示、新建窗口、退出）。

use core_model::i18n::{Lang, tr};
use std::collections::HashSet;
#[cfg(windows)]
use std::sync::atomic::AtomicIsize;
#[cfg(windows)]
use std::sync::mpsc;
use std::sync::{
    Arc, Mutex,
    atomic::{AtomicBool, Ordering},
    mpsc::Receiver,
};
use std::thread::JoinHandle;

/// 托盘菜单或点击触发的控制指令。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[cfg_attr(not(windows), allow(dead_code))]
pub enum TrayCommand {
    Show,
    NewWindow,
    Quit,
}

/// 托盘菜单的本地化文本集合。
#[derive(Debug, Clone)]
#[cfg_attr(not(windows), allow(dead_code))]
pub struct TrayLabels {
    pub tooltip: String,
    pub show: String,
    pub new_window: String,
    pub quit: String,
}

impl TrayLabels {
    pub fn for_lang(lang: Lang) -> Self {
        Self {
            tooltip: tr(lang, "app.window_title").to_owned(),
            show: tr(lang, "window.show_window").to_owned(),
            new_window: format!("{} (Ctrl+Shift+N)", tr(lang, "window.new_window")),
            quit: tr(lang, "window.quit_app").to_owned(),
        }
    }
}

/// 跨线程安全的系统托盘控制器。
pub struct TrayController {
    rx: Mutex<Receiver<TrayCommand>>,
    labels: Arc<Mutex<TrayLabels>>,
    #[cfg(windows)]
    tray_hwnd: Arc<AtomicIsize>,
    stopped: Arc<AtomicBool>,
    thread: Mutex<Option<JoinHandle<()>>>,
}

impl TrayController {
    /// 启动专用 Win32 托盘消息线程并注册系统托盘图标。
    pub fn start(lang: Lang) -> anyhow::Result<Self> {
        #[cfg(windows)]
        {
            let (tx, rx) = mpsc::channel();
            let labels = Arc::new(Mutex::new(TrayLabels::for_lang(lang)));
            let tray_hwnd = Arc::new(AtomicIsize::new(0));
            let stopped = Arc::new(AtomicBool::new(false));

            let labels_ref = Arc::clone(&labels);
            let hwnd_ref = Arc::clone(&tray_hwnd);
            let stopped_ref = Arc::clone(&stopped);
            let (ready_tx, ready_rx) = mpsc::sync_channel::<anyhow::Result<()>>(1);
            let handle = std::thread::Builder::new()
                .name("nebulaterm-tray".into())
                .spawn(move || {
                    win32_tray::run_tray_loop(tx, labels_ref, hwnd_ref, stopped_ref, ready_tx);
                })?;
            match ready_rx.recv() {
                Ok(Ok(())) => Ok(Self {
                    rx: Mutex::new(rx),
                    labels,
                    tray_hwnd,
                    stopped,
                    thread: Mutex::new(Some(handle)),
                }),
                Ok(Err(err)) => {
                    let _ = handle.join();
                    Err(err)
                }
                Err(_) => {
                    let _ = handle.join();
                    anyhow::bail!("Tray thread exited before initialization completed")
                }
            }
        }

        #[cfg(not(windows))]
        {
            let _ = lang;
            anyhow::bail!("System tray is only supported on Windows")
        }
    }

    /// 非阻塞轮询来自托盘线程的控制指令。
    pub fn try_recv(&self) -> Option<TrayCommand> {
        self.rx.lock().ok()?.try_recv().ok()
    }

    /// 更新托盘右键菜单与提示文案的显示语言。
    pub fn set_language(&self, lang: Lang) {
        if let Ok(mut guard) = self.labels.lock() {
            *guard = TrayLabels::for_lang(lang);
        }
        #[cfg(windows)]
        {
            let hwnd = self.tray_hwnd.load(Ordering::Acquire);
            if hwnd != 0 {
                win32_tray::request_tooltip_refresh(hwnd);
            }
        }
    }

    /// 请求销毁托盘图标并优雅退出托盘线程。
    pub fn shutdown(&self) {
        if self.stopped.swap(true, Ordering::AcqRel) {
            return;
        }
        #[cfg(windows)]
        {
            let hwnd = self.tray_hwnd.load(Ordering::Acquire);
            if hwnd != 0 {
                win32_tray::post_close_tray(hwnd);
            }
        }
        if let Ok(mut guard) = self.thread.lock()
            && let Some(handle) = guard.take()
        {
            let _ = handle.join();
        }
    }
}

impl Drop for TrayController {
    fn drop(&mut self) {
        self.shutdown();
    }
}

/// 枚举当前线程内所有可见顶级窗口句柄，用于捕获新打开的 GPUI 窗口 HWND。
pub fn snapshot_visible_thread_windows() -> HashSet<isize> {
    #[cfg(windows)]
    {
        win32_tray::snapshot_visible_thread_windows()
    }
    #[cfg(not(windows))]
    {
        HashSet::new()
    }
}

/// 隐藏指定窗口至托盘（不销毁底层 GPUI 窗口与后台 SSH 会话）。
pub fn hide_window(hwnd: isize) {
    #[cfg(windows)]
    win32_tray::hide_window(hwnd);
    #[cfg(not(windows))]
    let _ = hwnd;
}

/// 恢复并置前显示指定窗口。
pub fn show_window(hwnd: isize) {
    #[cfg(windows)]
    win32_tray::show_window(hwnd);
    #[cfg(not(windows))]
    let _ = hwnd;
}

/// 将内嵌的 NebulaTerm 多分辨率应用图标应用到主窗口标题栏与任务栏。
pub fn apply_window_icon(hwnd: isize) {
    #[cfg(windows)]
    win32_tray::apply_window_icon(hwnd);
    #[cfg(not(windows))]
    let _ = hwnd;
}

/// 同步 Windows DWM 窗口边框与深浅色沉浸外观，确保窗口外框与应用主题保持一致。
pub fn apply_window_theme(hwnd: isize, is_dark: bool) {
    #[cfg(windows)]
    win32_tray::apply_window_theme(hwnd, is_dark);
    #[cfg(not(windows))]
    let _ = (hwnd, is_dark);
}

/// 触发 Windows 原生标题栏拖动移动（作为 `WM_NCHITTEST` 首击回退路径）。
pub fn start_window_move(hwnd: isize) {
    #[cfg(windows)]
    win32_tray::start_window_move(hwnd);
    #[cfg(not(windows))]
    let _ = hwnd;
}

/// 最小化指定 Windows 窗口。
pub fn minimize_window(hwnd: isize) {
    #[cfg(windows)]
    win32_tray::minimize_window(hwnd);
    #[cfg(not(windows))]
    let _ = hwnd;
}

/// 切换指定 Windows 窗口的最大化 / 还原状态（修复 GPUI 0.2.2 `zoom()` 无法还原的问题）。
pub fn toggle_maximize_window(hwnd: isize) {
    #[cfg(windows)]
    win32_tray::toggle_maximize_window(hwnd);
    #[cfg(not(windows))]
    let _ = hwnd;
}

/// 向指定 Windows 窗口投递 `WM_CLOSE` 消息（完整触发 `on_window_should_close` 与托盘保活策略）。
pub fn request_close_window(hwnd: isize) {
    #[cfg(windows)]
    win32_tray::request_close_window(hwnd);
    #[cfg(not(windows))]
    let _ = hwnd;
}

/// 将屏幕坐标打包为 Win32 `LPARAM`（兼容多显示器负坐标）。
#[cfg_attr(not(windows), allow(dead_code))]
pub fn pack_screen_point_lparam(x: i32, y: i32) -> isize {
    let low = (x as i16) as u16 as usize;
    let high = (y as i16) as u16 as usize;
    ((high << 16) | low) as isize
}

/// 将字符串编码为带结尾 NUL 的定长 UTF-16 缓冲区。
#[cfg_attr(not(windows), allow(dead_code))]
pub fn encode_utf16_fixed<const N: usize>(text: &str) -> [u16; N] {
    let mut buf = [0u16; N];
    if N == 0 {
        return buf;
    }
    for (dst, ch) in buf[..N - 1].iter_mut().zip(text.encode_utf16()) {
        *dst = ch;
    }
    buf
}

#[cfg(windows)]
#[allow(clippy::upper_case_acronyms)]
mod win32_tray {
    use super::{TrayCommand, TrayLabels, encode_utf16_fixed};
    use std::collections::HashSet;
    use std::ffi::c_void;
    use std::ptr::{null, null_mut};
    use std::sync::{
        Arc, Mutex,
        atomic::{AtomicBool, AtomicIsize, Ordering},
        mpsc::{Sender, SyncSender},
    };

    type Hwnd = *mut c_void;
    type Hinstance = *mut c_void;
    type Hicon = *mut c_void;
    type Hmenu = *mut c_void;
    type Hbrush = *mut c_void;

    const WM_NULL: u32 = 0x0000;
    const WM_DESTROY: u32 = 0x0002;
    const WM_CLOSE: u32 = 0x0010;
    const WM_SETICON: u32 = 0x0080;
    const WM_NCLBUTTONDOWN: u32 = 0x00A1;
    const WM_COMMAND: u32 = 0x0111;
    const HTCAPTION: usize = 2;
    const WM_LBUTTONUP: u32 = 0x0202;
    const WM_LBUTTONDBLCLK: u32 = 0x0203;
    const WM_RBUTTONUP: u32 = 0x0205;
    const WM_CONTEXTMENU: u32 = 0x007B;
    const WM_APP: u32 = 0x8000;
    const WM_TRAY_CALLBACK: u32 = WM_APP + 1;
    const WM_TRAY_REFRESH_TIP: u32 = WM_APP + 2;

    const ICON_SMALL: usize = 0;
    const ICON_BIG: usize = 1;
    const IMAGE_ICON: u32 = 1;
    const LR_SHARED: u32 = 0x0000_8000;
    const SM_CXICON: i32 = 11;
    const SM_CYICON: i32 = 12;
    const SM_CXSMICON: i32 = 49;
    const SM_CYSMICON: i32 = 50;
    const APP_ICON_RES_ID: *const u16 = std::ptr::without_provenance(1);

    const GWLP_USERDATA: i32 = -21;
    const HWND_MESSAGE: Hwnd = -3isize as Hwnd;
    const IDI_APPLICATION: *const u16 = 32512usize as *const u16;

    const NIM_ADD: u32 = 0x0000_0000;
    const NIM_MODIFY: u32 = 0x0000_0001;
    const NIM_DELETE: u32 = 0x0000_0002;
    const NIF_MESSAGE: u32 = 0x0000_0001;
    const NIF_ICON: u32 = 0x0000_0002;
    const NIF_TIP: u32 = 0x0000_0004;

    const MF_STRING: u32 = 0x0000_0000;
    const MF_SEPARATOR: u32 = 0x0000_0800;
    const TPM_RIGHTBUTTON: u32 = 0x0002;
    const TPM_NONOTIFY: u32 = 0x0080;
    const TPM_RETURNCMD: u32 = 0x0100;

    const SW_HIDE: i32 = 0;
    const SW_MAXIMIZE: i32 = 3;
    const SW_SHOW: i32 = 5;
    const SW_MINIMIZE: i32 = 6;
    const SW_RESTORE: i32 = 9;

    const CMD_SHOW: usize = 1001;
    const CMD_NEW_WINDOW: usize = 1002;
    const CMD_QUIT: usize = 1003;
    const TRAY_ICON_ID: u32 = 1;

    #[repr(C)]
    struct POINT {
        x: i32,
        y: i32,
    }

    #[repr(C)]
    struct MSG {
        hwnd: Hwnd,
        message: u32,
        w_param: usize,
        l_param: isize,
        time: u32,
        pt: POINT,
    }

    #[repr(C)]
    struct WNDCLASSW {
        style: u32,
        lpfn_wnd_proc: unsafe extern "system" fn(Hwnd, u32, usize, isize) -> isize,
        cb_cls_extra: i32,
        cb_wnd_extra: i32,
        h_instance: Hinstance,
        h_icon: Hicon,
        h_cursor: *mut c_void,
        hbr_background: Hbrush,
        lpsz_menu_name: *const u16,
        lpsz_class_name: *const u16,
    }

    #[repr(C)]
    struct NOTIFYICONDATAW {
        cb_size: u32,
        h_wnd: Hwnd,
        u_id: u32,
        u_flags: u32,
        u_callback_message: u32,
        h_icon: Hicon,
        sz_tip: [u16; 128],
        dw_state: u32,
        dw_state_mask: u32,
        sz_info: [u16; 256],
        u_timeout_or_version: u32,
        sz_info_title: [u16; 64],
        dw_info_flags: u32,
        guid_item: [u8; 16],
        h_balloon_icon: Hicon,
    }

    #[link(name = "kernel32")]
    unsafe extern "system" {
        fn GetModuleHandleW(lp_module_name: *const u16) -> Hinstance;
        fn GetCurrentThreadId() -> u32;
    }

    #[link(name = "user32")]
    unsafe extern "system" {
        fn RegisterClassW(lp_wnd_class: *const WNDCLASSW) -> u16;
        fn CreateWindowExW(
            dw_ex_style: u32,
            lp_class_name: *const u16,
            lp_window_name: *const u16,
            dw_style: u32,
            x: i32,
            y: i32,
            n_width: i32,
            n_height: i32,
            h_wnd_parent: Hwnd,
            h_menu: Hmenu,
            h_instance: Hinstance,
            lp_param: *mut c_void,
        ) -> Hwnd;
        fn DestroyWindow(h_wnd: Hwnd) -> i32;
        fn DefWindowProcW(h_wnd: Hwnd, msg: u32, w_param: usize, l_param: isize) -> isize;
        fn PostQuitMessage(n_exit_code: i32);
        fn GetMessageW(
            lp_msg: *mut MSG,
            h_wnd: Hwnd,
            w_msg_filter_min: u32,
            w_msg_filter_max: u32,
        ) -> i32;
        fn TranslateMessage(lp_msg: *const MSG) -> i32;
        fn DispatchMessageW(lp_msg: *const MSG) -> isize;
        fn PostMessageW(h_wnd: Hwnd, msg: u32, w_param: usize, l_param: isize) -> i32;
        fn SendMessageW(h_wnd: Hwnd, msg: u32, w_param: usize, l_param: isize) -> isize;
        fn LoadIconW(h_instance: Hinstance, lp_icon_name: *const u16) -> Hicon;
        fn LoadImageW(
            h_inst: Hinstance,
            name: *const u16,
            img_type: u32,
            cx: i32,
            cy: i32,
            fu_load: u32,
        ) -> Hicon;
        fn GetSystemMetrics(n_index: i32) -> i32;
        fn DestroyIcon(h_icon: Hicon) -> i32;
        fn CreatePopupMenu() -> Hmenu;
        fn AppendMenuW(
            h_menu: Hmenu,
            u_flags: u32,
            u_id_new_item: usize,
            lp_new_item: *const u16,
        ) -> i32;
        fn TrackPopupMenu(
            h_menu: Hmenu,
            u_flags: u32,
            x: i32,
            y: i32,
            n_reserved: i32,
            h_wnd: Hwnd,
            prc_rect: *const c_void,
        ) -> i32;
        fn DestroyMenu(h_menu: Hmenu) -> i32;
        fn GetCursorPos(lp_point: *mut POINT) -> i32;
        fn ReleaseCapture() -> i32;
        fn SetForegroundWindow(h_wnd: Hwnd) -> i32;
        fn ShowWindow(h_wnd: Hwnd, n_cmd_show: i32) -> i32;
        fn IsWindowVisible(h_wnd: Hwnd) -> i32;
        fn IsIconic(h_wnd: Hwnd) -> i32;
        fn IsZoomed(h_wnd: Hwnd) -> i32;
        fn EnumThreadWindows(
            dw_thread_id: u32,
            lpfn: unsafe extern "system" fn(Hwnd, isize) -> i32,
            l_param: isize,
        ) -> i32;
        fn SetWindowLongPtrW(h_wnd: Hwnd, n_index: i32, dw_new_long: isize) -> isize;
        fn GetWindowLongPtrW(h_wnd: Hwnd, n_index: i32) -> isize;
    }

    #[link(name = "shell32")]
    unsafe extern "system" {
        fn Shell_NotifyIconW(dw_message: u32, lp_data: *const NOTIFYICONDATAW) -> i32;
        fn ExtractIconExW(
            lpsz_file: *const u16,
            n_icon_index: i32,
            phicon_large: *mut Hicon,
            phicon_small: *mut Hicon,
            n_icons: u32,
        ) -> u32;
    }

    #[link(name = "dwmapi")]
    unsafe extern "system" {
        fn DwmSetWindowAttribute(
            hwnd: Hwnd,
            dw_attribute: u32,
            pv_attribute: *const c_void,
            cb_attribute: u32,
        ) -> i32;
    }

    struct TrayThreadState {
        tx: Sender<TrayCommand>,
        labels: Arc<Mutex<TrayLabels>>,
        h_icon: Hicon,
    }

    fn to_wide_null(s: &str) -> Vec<u16> {
        s.encode_utf16().chain(std::iter::once(0)).collect()
    }

    fn load_embedded_icon(cx: i32, cy: i32) -> Hicon {
        unsafe {
            let h_instance = GetModuleHandleW(null());
            LoadImageW(h_instance, APP_ICON_RES_ID, IMAGE_ICON, cx, cy, LR_SHARED)
        }
    }

    fn load_app_icon() -> (Hicon, bool) {
        let (cx, cy) = unsafe { (GetSystemMetrics(SM_CXSMICON), GetSystemMetrics(SM_CYSMICON)) };
        let shared_small = load_embedded_icon(cx, cy);
        if !shared_small.is_null() {
            return (shared_small, false);
        }
        if let Ok(exe) = std::env::current_exe() {
            let wide = to_wide_null(&exe.to_string_lossy());
            let mut small: Hicon = null_mut();
            let count = unsafe { ExtractIconExW(wide.as_ptr(), 0, null_mut(), &mut small, 1) };
            if count > 0 && !small.is_null() {
                return (small, true);
            }
        }
        let fallback = unsafe { LoadIconW(null_mut(), IDI_APPLICATION) };
        (fallback, false)
    }

    pub fn apply_window_icon(hwnd: isize) {
        if hwnd == 0 {
            return;
        }
        let h = hwnd as Hwnd;
        unsafe {
            let small = load_embedded_icon(
                GetSystemMetrics(SM_CXSMICON),
                GetSystemMetrics(SM_CYSMICON),
            );
            if !small.is_null() {
                SendMessageW(h, WM_SETICON, ICON_SMALL, small as isize);
            }
            let big = load_embedded_icon(GetSystemMetrics(SM_CXICON), GetSystemMetrics(SM_CYICON));
            if !big.is_null() {
                SendMessageW(h, WM_SETICON, ICON_BIG, big as isize);
            }
        }
    }

    pub fn apply_window_theme(hwnd: isize, is_dark: bool) {
        if hwnd == 0 {
            return;
        }
        const DWMWA_USE_IMMERSIVE_DARK_MODE: u32 = 20;
        const DWMWA_USE_IMMERSIVE_DARK_MODE_BEFORE_20H1: u32 = 19;
        let value: i32 = i32::from(is_dark);
        let h = hwnd as Hwnd;
        unsafe {
            let hr = DwmSetWindowAttribute(
                h,
                DWMWA_USE_IMMERSIVE_DARK_MODE,
                (&raw const value).cast::<c_void>(),
                std::mem::size_of::<i32>() as u32,
            );
            if hr != 0 {
                let _ = DwmSetWindowAttribute(
                    h,
                    DWMWA_USE_IMMERSIVE_DARK_MODE_BEFORE_20H1,
                    (&raw const value).cast::<c_void>(),
                    std::mem::size_of::<i32>() as u32,
                );
            }
        }
    }

    fn build_nid(hwnd: Hwnd, h_icon: Hicon, tooltip: &str) -> NOTIFYICONDATAW {
        NOTIFYICONDATAW {
            cb_size: std::mem::size_of::<NOTIFYICONDATAW>() as u32,
            h_wnd: hwnd,
            u_id: TRAY_ICON_ID,
            u_flags: NIF_MESSAGE | NIF_ICON | NIF_TIP,
            u_callback_message: WM_TRAY_CALLBACK,
            h_icon,
            sz_tip: encode_utf16_fixed::<128>(tooltip),
            dw_state: 0,
            dw_state_mask: 0,
            sz_info: [0; 256],
            u_timeout_or_version: 0,
            sz_info_title: [0; 64],
            dw_info_flags: 0,
            guid_item: [0; 16],
            h_balloon_icon: null_mut(),
        }
    }

    unsafe extern "system" fn tray_wnd_proc(
        hwnd: Hwnd,
        msg: u32,
        w_param: usize,
        l_param: isize,
    ) -> isize {
        let state_ptr = unsafe { GetWindowLongPtrW(hwnd, GWLP_USERDATA) } as *const TrayThreadState;
        match msg {
            WM_TRAY_CALLBACK => {
                if !state_ptr.is_null() {
                    let state = unsafe { &*state_ptr };
                    let event = (l_param as u32) & 0xFFFF;
                    match event {
                        WM_LBUTTONUP | WM_LBUTTONDBLCLK => {
                            let _ = state.tx.send(TrayCommand::Show);
                        }
                        WM_RBUTTONUP | WM_CONTEXTMENU => {
                            show_context_menu(hwnd, state);
                        }
                        _ => {}
                    }
                }
                0
            }
            WM_TRAY_REFRESH_TIP => {
                if !state_ptr.is_null() {
                    let state = unsafe { &*state_ptr };
                    let tooltip = state
                        .labels
                        .lock()
                        .map(|g| g.tooltip.clone())
                        .unwrap_or_else(|_| "NebulaTerm — AI SSH".into());
                    let nid = build_nid(hwnd, state.h_icon, &tooltip);
                    unsafe {
                        Shell_NotifyIconW(NIM_MODIFY, &nid);
                    }
                }
                0
            }
            WM_COMMAND => {
                if !state_ptr.is_null() {
                    let state = unsafe { &*state_ptr };
                    match w_param & 0xFFFF {
                        CMD_SHOW => {
                            let _ = state.tx.send(TrayCommand::Show);
                        }
                        CMD_NEW_WINDOW => {
                            let _ = state.tx.send(TrayCommand::NewWindow);
                        }
                        CMD_QUIT => {
                            let _ = state.tx.send(TrayCommand::Quit);
                        }
                        _ => {}
                    }
                }
                0
            }
            WM_CLOSE => {
                unsafe {
                    DestroyWindow(hwnd);
                }
                0
            }
            WM_DESTROY => {
                let mut nid = build_nid(hwnd, null_mut(), "");
                nid.u_flags = 0;
                unsafe {
                    Shell_NotifyIconW(NIM_DELETE, &nid);
                    PostQuitMessage(0);
                }
                0
            }
            _ => unsafe { DefWindowProcW(hwnd, msg, w_param, l_param) },
        }
    }

    fn show_context_menu(hwnd: Hwnd, state: &TrayThreadState) {
        let labels = state
            .labels
            .lock()
            .map(|g| g.clone())
            .unwrap_or_else(|_| TrayLabels::for_lang(core_model::i18n::Lang::En));
        unsafe {
            let menu = CreatePopupMenu();
            if menu.is_null() {
                return;
            }
            let show_w = to_wide_null(&labels.show);
            let new_w = to_wide_null(&labels.new_window);
            let quit_w = to_wide_null(&labels.quit);
            AppendMenuW(menu, MF_STRING, CMD_SHOW, show_w.as_ptr());
            AppendMenuW(menu, MF_STRING, CMD_NEW_WINDOW, new_w.as_ptr());
            AppendMenuW(menu, MF_SEPARATOR, 0, null());
            AppendMenuW(menu, MF_STRING, CMD_QUIT, quit_w.as_ptr());

            let mut pt = POINT { x: 0, y: 0 };
            GetCursorPos(&mut pt);
            SetForegroundWindow(hwnd);
            let selected = TrackPopupMenu(
                menu,
                TPM_RETURNCMD | TPM_RIGHTBUTTON | TPM_NONOTIFY,
                pt.x,
                pt.y,
                0,
                hwnd,
                null(),
            );
            PostMessageW(hwnd, WM_NULL, 0, 0);
            DestroyMenu(menu);

            match selected as usize {
                CMD_SHOW => {
                    let _ = state.tx.send(TrayCommand::Show);
                }
                CMD_NEW_WINDOW => {
                    let _ = state.tx.send(TrayCommand::NewWindow);
                }
                CMD_QUIT => {
                    let _ = state.tx.send(TrayCommand::Quit);
                }
                _ => {}
            }
        }
    }

    pub fn run_tray_loop(
        tx: Sender<TrayCommand>,
        labels: Arc<Mutex<TrayLabels>>,
        tray_hwnd: Arc<AtomicIsize>,
        stopped: Arc<AtomicBool>,
        ready_tx: SyncSender<anyhow::Result<()>>,
    ) {
        let class_name = to_wide_null(&format!(
            "NebulaTermTrayWindow_{}_{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(0)
        ));
        let h_instance = unsafe { GetModuleHandleW(null()) };
        let wc = WNDCLASSW {
            style: 0,
            lpfn_wnd_proc: tray_wnd_proc,
            cb_cls_extra: 0,
            cb_wnd_extra: 0,
            h_instance,
            h_icon: null_mut(),
            h_cursor: null_mut(),
            hbr_background: null_mut(),
            lpsz_menu_name: null(),
            lpsz_class_name: class_name.as_ptr(),
        };
        if unsafe { RegisterClassW(&wc) } == 0 {
            let _ = ready_tx.send(Err(anyhow::anyhow!("RegisterClassW for tray failed")));
            return;
        }

        let title = to_wide_null("NebulaTermTray");
        let hwnd = unsafe {
            CreateWindowExW(
                0,
                class_name.as_ptr(),
                title.as_ptr(),
                0,
                0,
                0,
                0,
                0,
                HWND_MESSAGE,
                null_mut(),
                h_instance,
                null_mut(),
            )
        };
        if hwnd.is_null() {
            let _ = ready_tx.send(Err(anyhow::anyhow!("CreateWindowExW for tray failed")));
            return;
        }

        let (h_icon, owns_icon) = load_app_icon();
        let state = Box::new(TrayThreadState {
            tx,
            labels: Arc::clone(&labels),
            h_icon,
        });
        let state_raw = Box::into_raw(state);
        unsafe {
            SetWindowLongPtrW(hwnd, GWLP_USERDATA, state_raw as isize);
        }

        let tooltip = labels
            .lock()
            .map(|g| g.tooltip.clone())
            .unwrap_or_else(|_| "NebulaTerm — AI SSH".into());
        let nid = build_nid(hwnd, h_icon, &tooltip);
        if unsafe { Shell_NotifyIconW(NIM_ADD, &nid) } == 0 {
            unsafe {
                SetWindowLongPtrW(hwnd, GWLP_USERDATA, 0);
                drop(Box::from_raw(state_raw));
                DestroyWindow(hwnd);
                if owns_icon && !h_icon.is_null() {
                    DestroyIcon(h_icon);
                }
            }
            let _ = ready_tx.send(Err(anyhow::anyhow!("Shell_NotifyIconW(NIM_ADD) failed")));
            return;
        }

        tray_hwnd.store(hwnd as isize, Ordering::Release);
        let _ = ready_tx.send(Ok(()));

        let mut msg = MSG {
            hwnd: null_mut(),
            message: 0,
            w_param: 0,
            l_param: 0,
            time: 0,
            pt: POINT { x: 0, y: 0 },
        };
        unsafe {
            while !stopped.load(Ordering::Acquire)
                && GetMessageW(&mut msg, null_mut(), 0, 0) > 0
            {
                TranslateMessage(&msg);
                DispatchMessageW(&msg);
            }
            tray_hwnd.store(0, Ordering::Release);
            SetWindowLongPtrW(hwnd, GWLP_USERDATA, 0);
            drop(Box::from_raw(state_raw));
            if owns_icon && !h_icon.is_null() {
                DestroyIcon(h_icon);
            }
        }
    }

    pub fn request_tooltip_refresh(hwnd: isize) {
        if hwnd != 0 {
            unsafe {
                PostMessageW(hwnd as Hwnd, WM_TRAY_REFRESH_TIP, 0, 0);
            }
        }
    }

    pub fn post_close_tray(hwnd: isize) {
        if hwnd != 0 {
            unsafe {
                PostMessageW(hwnd as Hwnd, WM_CLOSE, 0, 0);
            }
        }
    }

    pub fn snapshot_visible_thread_windows() -> HashSet<isize> {
        unsafe extern "system" fn collect_cb(hwnd: Hwnd, l_param: isize) -> i32 {
            if unsafe { IsWindowVisible(hwnd) } != 0 {
                let set = unsafe { &mut *(l_param as *mut HashSet<isize>) };
                set.insert(hwnd as isize);
            }
            1
        }
        let mut set = HashSet::new();
        unsafe {
            EnumThreadWindows(
                GetCurrentThreadId(),
                collect_cb,
                (&raw mut set) as isize,
            );
        }
        set
    }

    pub fn hide_window(hwnd: isize) {
        if hwnd != 0 {
            unsafe {
                ShowWindow(hwnd as Hwnd, SW_HIDE);
            }
        }
    }

    pub fn show_window(hwnd: isize) {
        if hwnd != 0 {
            let h = hwnd as Hwnd;
            unsafe {
                ShowWindow(h, SW_SHOW);
                if IsIconic(h) != 0 {
                    ShowWindow(h, SW_RESTORE);
                }
                SetForegroundWindow(h);
            }
        }
    }

    pub fn start_window_move(hwnd: isize) {
        if hwnd == 0 {
            return;
        }
        let h = hwnd as Hwnd;
        let mut pt = POINT { x: 0, y: 0 };
        unsafe {
            ReleaseCapture();
            GetCursorPos(&mut pt);
            let lparam = super::pack_screen_point_lparam(pt.x, pt.y);
            PostMessageW(h, WM_NCLBUTTONDOWN, HTCAPTION, lparam);
        }
    }

    pub fn minimize_window(hwnd: isize) {
        if hwnd != 0 {
            unsafe {
                ShowWindow(hwnd as Hwnd, SW_MINIMIZE);
            }
        }
    }

    pub fn toggle_maximize_window(hwnd: isize) {
        if hwnd != 0 {
            let h = hwnd as Hwnd;
            unsafe {
                let cmd = if IsZoomed(h) != 0 {
                    SW_RESTORE
                } else {
                    SW_MAXIMIZE
                };
                ShowWindow(h, cmd);
            }
        }
    }

    pub fn request_close_window(hwnd: isize) {
        if hwnd != 0 {
            unsafe {
                PostMessageW(hwnd as Hwnd, WM_CLOSE, 0, 0);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{TrayLabels, encode_utf16_fixed, pack_screen_point_lparam};
    use core_model::i18n::Lang;

    #[test]
    fn tray_labels_localize_en_and_zh() {
        let en = TrayLabels::for_lang(Lang::En);
        let zh = TrayLabels::for_lang(Lang::Zh);
        assert!(en.show.contains("Show"));
        assert!(zh.show.contains("显示"));
        assert!(zh.tooltip.contains("终端工作台"));
        assert!(en.new_window.contains("Ctrl+Shift+N"));
        assert!(zh.new_window.contains("新建窗口"));
        assert!(zh.quit.contains("退出"));
    }

    #[test]
    fn encode_utf16_fixed_truncates_safely_with_nul() {
        let buf = encode_utf16_fixed::<6>("HelloWorld");
        assert_eq!(buf[5], 0);
        assert_eq!(String::from_utf16_lossy(&buf[..5]), "Hello");
    }

    #[test]
    fn pack_screen_point_lparam_preserves_signed_coordinates() {
        let pos = pack_screen_point_lparam(320, 24);
        assert_eq!((pos as u16) as i16, 320);
        assert_eq!(((pos as usize >> 16) as u16) as i16, 24);

        let neg = pack_screen_point_lparam(-480, -12);
        assert_eq!((neg as u16) as i16, -480);
        assert_eq!(((neg as usize >> 16) as u16) as i16, -12);
    }
}
