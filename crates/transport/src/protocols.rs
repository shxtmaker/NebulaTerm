//! Native Serial (Win32 COM), Telnet (TCP + IAC), and RDP (`mstsc.exe`) transports.

use crate::askpass::AskpassSecret;
use crate::process::lock;
use crate::terminal::TerminalViewport;
#[cfg(not(windows))]
use anyhow::bail;
use anyhow::{Context, Result, ensure};
use std::collections::HashMap;
use std::io::{ErrorKind, Read, Write};
use std::net::{Shutdown, TcpStream, ToSocketAddrs};
use std::path::Path;
use std::process::Child;
#[cfg(windows)]
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, OnceLock};
use std::thread::{self, JoinHandle};
use std::time::Duration;
use tempfile::TempPath;

const MAX_RAW_BUFFER_BYTES: usize = 512 * 1024;

fn validate_terminal_dims(rows: u16, cols: u16) -> Result<()> {
    ensure!(rows > 0 && cols > 0, "Terminal dimensions must be nonzero");
    ensure!(
        rows <= i16::MAX as u16 && cols <= i16::MAX as u16,
        "Terminal dimensions exceed terminal limits"
    );
    Ok(())
}

fn push_raw_bounded(raw: &Mutex<Vec<u8>>, bytes: &[u8]) {
    if bytes.is_empty() {
        return;
    }
    let mut buf = lock(raw);
    buf.extend_from_slice(bytes);
    if buf.len() > MAX_RAW_BUFFER_BYTES {
        let excess = buf.len() - MAX_RAW_BUFFER_BYTES;
        buf.drain(..excess);
    }
}

// ============================================================================
// Serial Port Enumeration & Session
// ============================================================================

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SerialParity {
    None,
    Odd,
    Even,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SerialStopBits {
    One,
    OnePointFive,
    Two,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SerialFlowControl {
    None,
    Hardware,
    Software,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SerialParams {
    pub port: String,
    pub baud_rate: u32,
    pub data_bits: u8,
    pub stop_bits: SerialStopBits,
    pub parity: SerialParity,
    pub flow_control: SerialFlowControl,
}

impl Default for SerialParams {
    fn default() -> Self {
        Self {
            port: String::new(),
            baud_rate: 115_200,
            data_bits: 8,
            stop_bits: SerialStopBits::One,
            parity: SerialParity::None,
            flow_control: SerialFlowControl::None,
        }
    }
}

impl SerialParams {
    pub fn from_core(config: &core_model::SerialConfig) -> Self {
        Self {
            port: config.port.clone(),
            baud_rate: config.baud_rate,
            data_bits: config.data_bits,
            stop_bits: match config.stop_bits {
                2 => SerialStopBits::Two,
                _ => SerialStopBits::One,
            },
            parity: match config.parity {
                core_model::SerialParity::None => SerialParity::None,
                core_model::SerialParity::Odd => SerialParity::Odd,
                core_model::SerialParity::Even => SerialParity::Even,
            },
            flow_control: match config.flow_control {
                core_model::SerialFlowControl::None => SerialFlowControl::None,
                core_model::SerialFlowControl::Hardware => SerialFlowControl::Hardware,
                core_model::SerialFlowControl::Software => SerialFlowControl::Software,
            },
        }
    }

    pub fn validate(&self) -> Result<()> {
        let trimmed = self.port.trim();
        ensure!(!trimmed.is_empty(), "Serial port name is required");
        ensure!(
            !trimmed.chars().any(char::is_control)
                && !trimmed.contains("..")
                && !trimmed.contains(' '),
            "Invalid serial port name"
        );
        #[cfg(windows)]
        {
            let base = trimmed.strip_prefix("\\\\.\\").unwrap_or(trimmed);
            ensure!(
                !base.contains(['/', '\\']),
                "Invalid Windows serial port name"
            );
        }
        ensure!(self.baud_rate > 0, "Baud rate must be positive");
        ensure!(
            matches!(self.data_bits, 5..=8),
            "Data bits must be between 5 and 8"
        );
        Ok(())
    }
}

/// Lists available serial ports (`COMx` from Windows registry, `/dev/tty*` on Unix).
pub fn list_serial_ports() -> Vec<String> {
    #[cfg(windows)]
    {
        windows_serial::enumerate_serial_ports()
    }
    #[cfg(not(windows))]
    {
        let mut ports = Vec::new();
        if let Ok(entries) = std::fs::read_dir("/dev") {
            for entry in entries.flatten() {
                let name = entry.file_name().to_string_lossy().into_owned();
                if name.starts_with("ttyUSB")
                    || name.starts_with("ttyACM")
                    || name.starts_with("ttyS")
                    || name.starts_with("cu.")
                {
                    ports.push(format!("/dev/{name}"));
                }
            }
        }
        ports.sort();
        ports
    }
}

pub struct SerialSession {
    #[cfg(windows)]
    port: Arc<windows_serial::OverlappedPort>,
    parser: Arc<Mutex<vt100::Parser>>,
    generation: Arc<AtomicU64>,
    raw_output: Arc<Mutex<Vec<u8>>>,
    alive: Arc<AtomicBool>,
    reader: Option<JoinHandle<()>>,
}

impl SerialSession {
    pub fn open(params: &SerialParams, rows: u16, cols: u16, scrollback: usize) -> Result<Self> {
        params.validate()?;
        validate_terminal_dims(rows, cols)?;
        #[cfg(windows)]
        {
            let port = Arc::new(windows_serial::OverlappedPort::open(params)?);
            let parser = Arc::new(Mutex::new(vt100::Parser::new(rows, cols, scrollback)));
            let generation = Arc::new(AtomicU64::new(1));
            let raw_output = Arc::new(Mutex::new(Vec::new()));
            let alive = Arc::new(AtomicBool::new(true));

            let port_reader = Arc::clone(&port);
            let parser_reader = Arc::clone(&parser);
            let gen_reader = Arc::clone(&generation);
            let raw_reader = Arc::clone(&raw_output);
            let alive_reader = Arc::clone(&alive);

            let reader = thread::Builder::new()
                .name("serial-reader".into())
                .spawn(move || {
                    let mut buf = [0u8; 4096];
                    loop {
                        match port_reader.read_chunk(&mut buf) {
                            Ok(0) => {
                                if !alive_reader.load(Ordering::Acquire) {
                                    break;
                                }
                            }
                            Ok(n) => {
                                let chunk = &buf[..n];
                                push_raw_bounded(&raw_reader, chunk);
                                {
                                    let mut p = lock(&parser_reader);
                                    p.process(chunk);
                                }
                                gen_reader.fetch_add(1, Ordering::Release);
                            }
                            Err(_) => break,
                        }
                    }
                    alive_reader.store(false, Ordering::Release);
                })
                .context("Start serial reader thread")?;

            Ok(Self {
                port,
                parser,
                generation,
                raw_output,
                alive,
                reader: Some(reader),
            })
        }
        #[cfg(not(windows))]
        {
            let _ = (params, rows, cols, scrollback);
            bail!("Native serial transport is currently implemented for Windows COM ports")
        }
    }

    pub fn write_bytes(&mut self, bytes: &[u8]) -> Result<()> {
        ensure!(self.is_alive(), "Serial session is closed");
        #[cfg(windows)]
        {
            self.port.write_all(bytes)
        }
        #[cfg(not(windows))]
        {
            let _ = bytes;
            bail!("Serial session is closed")
        }
    }

    pub fn write(&mut self, bytes: &[u8]) -> Result<()> {
        self.write_bytes(bytes)
    }

    pub fn resize(&mut self, rows: u16, cols: u16) -> Result<()> {
        validate_terminal_dims(rows, cols)?;
        ensure!(self.is_alive(), "Serial session is closed");
        lock(&self.parser).set_size(rows, cols);
        self.generation.fetch_add(1, Ordering::Release);
        Ok(())
    }

    pub fn generation(&self) -> u64 {
        self.generation.load(Ordering::Acquire)
    }

    pub fn snapshot(&self) -> TerminalViewport {
        let parser = lock(&self.parser);
        TerminalViewport::from_screen(parser.screen(), self.generation())
    }

    pub fn viewport(&self) -> TerminalViewport {
        self.snapshot()
    }

    pub fn viewport_if_changed(&self, last_generation: u64) -> Option<TerminalViewport> {
        if self.generation() == last_generation {
            return None;
        }
        Some(self.snapshot())
    }

    pub fn take_raw_output(&self) -> Vec<u8> {
        std::mem::take(&mut *lock(&self.raw_output))
    }

    pub fn contents(&self) -> String {
        lock(&self.parser).screen().contents()
    }

    pub fn selection_contents(&self, start: (u16, u16), end: (u16, u16)) -> String {
        let parser = lock(&self.parser);
        let screen = parser.screen();
        let (rows, cols) = screen.size();
        if rows == 0 || cols == 0 {
            return String::new();
        }
        screen.contents_between(
            start.0.min(rows - 1),
            start.1.min(cols),
            end.0.min(rows - 1),
            end.1.min(cols),
        )
    }

    pub fn screen(&self) -> vt100::Screen {
        lock(&self.parser).screen().clone()
    }

    pub fn scroll(&mut self, delta: isize) -> usize {
        let mut parser = lock(&self.parser);
        let before = parser.screen().scrollback();
        let offset = before.saturating_add_signed(delta);
        parser.set_scrollback(offset);
        let after = parser.screen().scrollback();
        if after != before {
            self.generation.fetch_add(1, Ordering::Release);
        }
        after
    }

    pub fn scroll_to_bottom(&mut self) {
        let mut parser = lock(&self.parser);
        let before = parser.screen().scrollback();
        if before != 0 {
            parser.set_scrollback(0);
            if parser.screen().scrollback() != before {
                self.generation.fetch_add(1, Ordering::Release);
            }
        }
    }

    pub fn is_alive(&self) -> bool {
        self.alive.load(Ordering::Acquire)
    }

    pub fn is_finished(&self) -> bool {
        !self.is_alive()
    }

    pub fn close(&mut self) -> Result<()> {
        self.alive.store(false, Ordering::Release);
        #[cfg(windows)]
        self.port.signal_stop();
        if let Some(reader) = self.reader.take() {
            let _ = reader.join();
        }
        Ok(())
    }
}

impl Drop for SerialSession {
    fn drop(&mut self) {
        let _ = self.close();
    }
}

#[cfg(windows)]
mod windows_serial {
    use super::{SerialFlowControl, SerialParams, SerialParity, SerialStopBits};
    use anyhow::{Context, Result, ensure};
    use std::ffi::c_void;
    use std::mem::{size_of, zeroed};
    use std::os::windows::ffi::OsStrExt;
    use std::sync::atomic::{AtomicBool, Ordering};

    const HKEY_LOCAL_MACHINE: *mut c_void = (0x8000_0002_u32 as i32) as isize as *mut c_void;
    const KEY_READ: u32 = 0x0002_0019;
    const REG_SZ: u32 = 1;
    const ERROR_SUCCESS: u32 = 0;
    const ERROR_NO_MORE_ITEMS: u32 = 259;

    const GENERIC_READ: u32 = 0x8000_0000;
    const GENERIC_WRITE: u32 = 0x4000_0000;
    const OPEN_EXISTING: u32 = 3;
    const FILE_FLAG_OVERLAPPED: u32 = 0x4000_0000;
    const INVALID_HANDLE_VALUE: *mut c_void = -1isize as *mut c_void;
    const ERROR_IO_PENDING: u32 = 997;
    const WAIT_OBJECT_0: u32 = 0;
    const INFINITE: u32 = 0xFFFF_FFFF;

    #[repr(C)]
    struct Dcb {
        dcb_length: u32,
        baud_rate: u32,
        flags: u32,
        w_reserved: u16,
        xon_lim: u16,
        xoff_lim: u16,
        byte_size: u8,
        parity: u8,
        stop_bits: u8,
        xon_char: u8,
        xoff_char: u8,
        error_char: u8,
        eof_char: u8,
        evt_char: u8,
        w_reserved1: u16,
    }

    #[repr(C)]
    struct CommTimeouts {
        read_interval_timeout: u32,
        read_total_timeout_multiplier: u32,
        read_total_timeout_constant: u32,
        write_total_timeout_multiplier: u32,
        write_total_timeout_constant: u32,
    }

    #[repr(C)]
    struct Overlapped {
        internal: usize,
        internal_high: usize,
        offset: u32,
        offset_high: u32,
        h_event: *mut c_void,
    }

    #[link(name = "advapi32")]
    unsafe extern "system" {
        fn RegOpenKeyExW(
            h_key: *mut c_void,
            lp_sub_key: *const u16,
            ul_options: u32,
            sam_desired: u32,
            phk_result: *mut *mut c_void,
        ) -> u32;
        fn RegEnumValueW(
            h_key: *mut c_void,
            dw_index: u32,
            lp_value_name: *mut u16,
            lpcch_value_name: *mut u32,
            lp_reserved: *mut u32,
            lp_type: *mut u32,
            lp_data: *mut u8,
            lpcb_data: *mut u32,
        ) -> u32;
        fn RegCloseKey(h_key: *mut c_void) -> u32;
    }

    #[link(name = "kernel32")]
    unsafe extern "system" {
        fn CreateFileW(
            lp_file_name: *const u16,
            dw_desired_access: u32,
            dw_share_mode: u32,
            lp_security_attributes: *const c_void,
            dw_creation_disposition: u32,
            dw_flags_and_attributes: u32,
            h_template_file: *mut c_void,
        ) -> *mut c_void;
        fn CloseHandle(h_object: *mut c_void) -> i32;
        fn GetCommState(h_file: *mut c_void, lp_dcb: *mut Dcb) -> i32;
        fn SetCommState(h_file: *mut c_void, lp_dcb: *mut Dcb) -> i32;
        fn SetCommTimeouts(h_file: *mut c_void, lp_comm_timeouts: *mut CommTimeouts) -> i32;
        fn CreateEventW(
            lp_event_attributes: *const c_void,
            b_manual_reset: i32,
            b_initial_state: i32,
            lp_name: *const u16,
        ) -> *mut c_void;
        fn SetEvent(h_event: *mut c_void) -> i32;
        fn ResetEvent(h_event: *mut c_void) -> i32;
        fn WaitForSingleObject(h_handle: *mut c_void, dw_milliseconds: u32) -> u32;
        fn WaitForMultipleObjects(
            n_count: u32,
            lp_handles: *const *mut c_void,
            b_wait_all: i32,
            dw_milliseconds: u32,
        ) -> u32;
        fn ReadFile(
            h_file: *mut c_void,
            lp_buffer: *mut u8,
            n_number_of_bytes_to_read: u32,
            lp_number_of_bytes_read: *mut u32,
            lp_overlapped: *mut Overlapped,
        ) -> i32;
        fn WriteFile(
            h_file: *mut c_void,
            lp_buffer: *const u8,
            n_number_of_bytes_to_write: u32,
            lp_number_of_bytes_written: *mut u32,
            lp_overlapped: *mut Overlapped,
        ) -> i32;
        fn GetOverlappedResult(
            h_file: *mut c_void,
            lp_overlapped: *mut Overlapped,
            lp_number_of_bytes_transferred: *mut u32,
            b_wait: i32,
        ) -> i32;
        fn CancelIoEx(h_file: *mut c_void, lp_overlapped: *mut Overlapped) -> i32;
    }

    fn to_wide(s: &str) -> Vec<u16> {
        std::ffi::OsStr::new(s)
            .encode_wide()
            .chain(std::iter::once(0))
            .collect()
    }

    pub(super) fn enumerate_serial_ports() -> Vec<String> {
        let subkey = to_wide("HARDWARE\\DEVICEMAP\\SERIALCOMM");
        let mut hkey: *mut c_void = std::ptr::null_mut();
        // SAFETY: HKEY_LOCAL_MACHINE and wide string are valid.
        if unsafe { RegOpenKeyExW(HKEY_LOCAL_MACHINE, subkey.as_ptr(), 0, KEY_READ, &mut hkey) }
            != ERROR_SUCCESS
        {
            return Vec::new();
        }
        let mut ports = Vec::new();
        let mut index = 0u32;
        let mut name_buf = [0u16; 256];
        let mut data_buf = [0u16; 256];
        loop {
            let mut name_len = name_buf.len() as u32;
            let mut data_bytes = (data_buf.len() * 2) as u32;
            let mut reg_type = 0u32;
            // SAFETY: buffers and lengths match RegEnumValueW contract.
            let rc = unsafe {
                RegEnumValueW(
                    hkey,
                    index,
                    name_buf.as_mut_ptr(),
                    &mut name_len,
                    std::ptr::null_mut(),
                    &mut reg_type,
                    data_buf.as_mut_ptr().cast::<u8>(),
                    &mut data_bytes,
                )
            };
            if rc == ERROR_NO_MORE_ITEMS {
                break;
            }
            if rc == ERROR_SUCCESS && reg_type == REG_SZ && data_bytes >= 2 {
                let code_units = (data_bytes as usize) / 2;
                let slice = &data_buf[..code_units];
                let end = slice.iter().position(|&c| c == 0).unwrap_or(slice.len());
                let port = String::from_utf16_lossy(&slice[..end]).trim().to_owned();
                if !port.is_empty() && !ports.contains(&port) {
                    ports.push(port);
                }
            }
            index += 1;
        }
        // SAFETY: hkey was opened above.
        unsafe { RegCloseKey(hkey) };
        ports.sort_by_key(|p| {
            let num = p
                .strip_prefix("COM")
                .or_else(|| p.strip_prefix("com"))
                .and_then(|s| s.parse::<u32>().ok())
                .unwrap_or(u32::MAX);
            (num, p.clone())
        });
        ports
    }

    struct OwnedHandle(*mut c_void);
    // SAFETY: Windows kernel HANDLEs can be sent and shared for overlapped I/O.
    unsafe impl Send for OwnedHandle {}
    // SAFETY: Overlapping read/write use distinct OVERLAPPED structures and events.
    unsafe impl Sync for OwnedHandle {}

    impl Drop for OwnedHandle {
        fn drop(&mut self) {
            if !self.0.is_null() && self.0 != INVALID_HANDLE_VALUE {
                // SAFETY: handle is owned and closed once.
                unsafe { CloseHandle(self.0) };
                self.0 = std::ptr::null_mut();
            }
        }
    }

    pub(super) struct OverlappedPort {
        handle: OwnedHandle,
        stop_event: OwnedHandle,
        stopped: AtomicBool,
    }

    impl OverlappedPort {
        pub(super) fn open(params: &SerialParams) -> Result<Self> {
            let trimmed = params.port.trim();
            let device_path = if trimmed.starts_with("\\\\.\\") {
                trimmed.to_owned()
            } else {
                format!("\\\\.\\{trimmed}")
            };
            let wide = to_wide(&device_path);
            // SAFETY: valid device path with FILE_FLAG_OVERLAPPED.
            let raw = unsafe {
                CreateFileW(
                    wide.as_ptr(),
                    GENERIC_READ | GENERIC_WRITE,
                    0,
                    std::ptr::null(),
                    OPEN_EXISTING,
                    FILE_FLAG_OVERLAPPED,
                    std::ptr::null_mut(),
                )
            };
            if raw == INVALID_HANDLE_VALUE || raw.is_null() {
                return Err(std::io::Error::last_os_error())
                    .with_context(|| format!("Open serial port {}", params.port));
            }
            let handle = OwnedHandle(raw);

            ensure!(size_of::<Dcb>() == 28, "Unexpected DCB size");
            // SAFETY: Dcb initialized with dcb_length before GetCommState.
            let mut dcb: Dcb = unsafe { zeroed() };
            dcb.dcb_length = size_of::<Dcb>() as u32;
            // SAFETY: handle is open COM port.
            if unsafe { GetCommState(handle.0, &mut dcb) } == 0 {
                return Err(std::io::Error::last_os_error()).context("GetCommState");
            }
            dcb.baud_rate = params.baud_rate;
            dcb.byte_size = params.data_bits;
            dcb.parity = match params.parity {
                SerialParity::None => 0,
                SerialParity::Odd => 1,
                SerialParity::Even => 2,
            };
            dcb.stop_bits = match params.stop_bits {
                SerialStopBits::One => 0,
                SerialStopBits::OnePointFive => 1,
                SerialStopBits::Two => 2,
            };

            let mut flags = 0u32;
            flags |= 1 << 0; // fBinary
            if params.parity != SerialParity::None {
                flags |= 1 << 1; // fParity
            }
            flags |= 1 << 4; // fDtrControl = DTR_CONTROL_ENABLE
            match params.flow_control {
                SerialFlowControl::None => {
                    flags |= 1 << 12; // fRtsControl = RTS_CONTROL_ENABLE
                }
                SerialFlowControl::Hardware => {
                    flags |= 1 << 2; // fOutxCtsFlow
                    flags |= 2 << 12; // fRtsControl = RTS_CONTROL_HANDSHAKE
                }
                SerialFlowControl::Software => {
                    flags |= 1 << 8; // fOutX
                    flags |= 1 << 9; // fInX
                    flags |= 1 << 12; // RTS_CONTROL_ENABLE
                }
            }
            dcb.flags = flags;

            // SAFETY: dcb has valid configuration for handle.
            if unsafe { SetCommState(handle.0, &mut dcb) } == 0 {
                return Err(std::io::Error::last_os_error()).context("SetCommState");
            }

            let mut timeouts = CommTimeouts {
                read_interval_timeout: 10,
                read_total_timeout_multiplier: 0,
                read_total_timeout_constant: 50,
                write_total_timeout_multiplier: 0,
                write_total_timeout_constant: 1000,
            };
            // SAFETY: timeouts struct is valid.
            if unsafe { SetCommTimeouts(handle.0, &mut timeouts) } == 0 {
                return Err(std::io::Error::last_os_error()).context("SetCommTimeouts");
            }

            // SAFETY: manual-reset initially nonsignaled event.
            let stop_raw = unsafe { CreateEventW(std::ptr::null(), 1, 0, std::ptr::null()) };
            if stop_raw.is_null() {
                return Err(std::io::Error::last_os_error()).context("Create stop event");
            }

            Ok(Self {
                handle,
                stop_event: OwnedHandle(stop_raw),
                stopped: AtomicBool::new(false),
            })
        }

        pub(super) fn signal_stop(&self) {
            self.stopped.store(true, Ordering::Release);
            // SAFETY: stop_event is live.
            unsafe {
                SetEvent(self.stop_event.0);
                CancelIoEx(self.handle.0, std::ptr::null_mut());
            }
        }

        pub(super) fn read_chunk(&self, buf: &mut [u8]) -> Result<usize> {
            if self.stopped.load(Ordering::Acquire) {
                return Ok(0);
            }
            // SAFETY: manual-reset event for this overlapped read.
            let ev_raw = unsafe { CreateEventW(std::ptr::null(), 1, 0, std::ptr::null()) };
            if ev_raw.is_null() {
                return Err(std::io::Error::last_os_error()).context("Create read event");
            }
            let event = OwnedHandle(ev_raw);
            let mut overlapped = Overlapped {
                internal: 0,
                internal_high: 0,
                offset: 0,
                offset_high: 0,
                h_event: event.0,
            };
            let mut bytes_read = 0u32;
            // SAFETY: buf and overlapped live across ReadFile/GetOverlappedResult.
            let ok = unsafe {
                ReadFile(
                    self.handle.0,
                    buf.as_mut_ptr(),
                    buf.len() as u32,
                    &mut bytes_read,
                    &mut overlapped,
                )
            };
            if ok != 0 {
                return Ok(bytes_read as usize);
            }
            let err = std::io::Error::last_os_error();
            if err.raw_os_error() != Some(ERROR_IO_PENDING as i32) {
                return Err(err).context("ReadFile on serial port");
            }
            let handles = [event.0, self.stop_event.0];
            // SAFETY: both event handles are live.
            let wait = unsafe { WaitForMultipleObjects(2, handles.as_ptr(), 0, INFINITE) };
            if wait == WAIT_OBJECT_0 {
                // SAFETY: event signaled completion.
                if unsafe {
                    GetOverlappedResult(self.handle.0, &mut overlapped, &mut bytes_read, 0)
                } != 0
                {
                    return Ok(bytes_read as usize);
                }
                let err = std::io::Error::last_os_error();
                if self.stopped.load(Ordering::Acquire) {
                    return Ok(0);
                }
                return Err(err).context("GetOverlappedResult on serial read");
            }
            // Stop signaled: cancel pending read before overlapped goes out of scope.
            // SAFETY: cancel this specific overlapped request and wait briefly.
            unsafe {
                CancelIoEx(self.handle.0, &mut overlapped);
                GetOverlappedResult(self.handle.0, &mut overlapped, &mut bytes_read, 1);
            }
            Ok(0)
        }

        pub(super) fn write_all(&self, bytes: &[u8]) -> Result<()> {
            if bytes.is_empty() {
                return Ok(());
            }
            // SAFETY: manual-reset event for overlapped write.
            let ev_raw = unsafe { CreateEventW(std::ptr::null(), 1, 0, std::ptr::null()) };
            if ev_raw.is_null() {
                return Err(std::io::Error::last_os_error()).context("Create write event");
            }
            let event = OwnedHandle(ev_raw);
            let mut offset = 0usize;
            while offset < bytes.len() {
                // SAFETY: event is valid.
                unsafe { ResetEvent(event.0) };
                let mut overlapped = Overlapped {
                    internal: 0,
                    internal_high: 0,
                    offset: 0,
                    offset_high: 0,
                    h_event: event.0,
                };
                let slice = &bytes[offset..];
                let mut written = 0u32;
                // SAFETY: slice and overlapped remain valid until GetOverlappedResult completes.
                let ok = unsafe {
                    WriteFile(
                        self.handle.0,
                        slice.as_ptr(),
                        slice.len() as u32,
                        &mut written,
                        &mut overlapped,
                    )
                };
                if ok == 0 {
                    let err = std::io::Error::last_os_error();
                    if err.raw_os_error() != Some(ERROR_IO_PENDING as i32) {
                        return Err(err).context("WriteFile on serial port");
                    }
                    // SAFETY: wait for write completion up to 5 seconds.
                    let wait = unsafe { WaitForSingleObject(event.0, 5_000) };
                    if wait != WAIT_OBJECT_0 {
                        // SAFETY: cancel before overlapped drops.
                        unsafe {
                            CancelIoEx(self.handle.0, &mut overlapped);
                            GetOverlappedResult(self.handle.0, &mut overlapped, &mut written, 1);
                        }
                        anyhow::bail!("Serial write timed out");
                    }
                    // SAFETY: write completed.
                    if unsafe {
                        GetOverlappedResult(self.handle.0, &mut overlapped, &mut written, 0)
                    } == 0
                    {
                        return Err(std::io::Error::last_os_error())
                            .context("GetOverlappedResult on serial write");
                    }
                }
                ensure!(written > 0, "Serial write made no progress");
                offset += written as usize;
            }
            Ok(())
        }
    }
}

// ============================================================================
// Telnet Transport & Minimal IAC/NAWS/TTYPE Codec
// ============================================================================

const IAC: u8 = 255;
const DONT: u8 = 254;
const DO: u8 = 253;
const WONT: u8 = 252;
const WILL: u8 = 251;
const SB: u8 = 250;
const SE: u8 = 240;

const OPT_ECHO: u8 = 1;
const OPT_SGA: u8 = 3;
const OPT_TTYPE: u8 = 24;
const OPT_NAWS: u8 = 31;

const TTYPE_IS: u8 = 0;
const TTYPE_SEND: u8 = 1;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum IacState {
    Data,
    Iac,
    Command(u8),
    Subnegotiation,
    SubnegotiationIac,
}

/// Pure-Rust Telnet IAC/DO/WILL/WONT/DONT/NAWS/TTYPE state machine.
#[derive(Debug)]
pub struct TelnetCodec {
    state: IacState,
    sb_buf: Vec<u8>,
    pub naws_enabled: bool,
}

impl Default for TelnetCodec {
    fn default() -> Self {
        Self {
            state: IacState::Data,
            sb_buf: Vec::new(),
            naws_enabled: false,
        }
    }
}

impl TelnetCodec {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn naws_packet(rows: u16, cols: u16) -> Vec<u8> {
        let mut out = Vec::with_capacity(11);
        out.extend_from_slice(&[IAC, SB, OPT_NAWS]);
        for b in cols.to_be_bytes().into_iter().chain(rows.to_be_bytes()) {
            out.push(b);
            if b == IAC {
                out.push(IAC);
            }
        }
        out.extend_from_slice(&[IAC, SE]);
        out
    }

    /// Processes incoming socket bytes into `(terminal_payload, telnet_replies)`.
    pub fn feed(&mut self, incoming: &[u8], rows: u16, cols: u16) -> (Vec<u8>, Vec<u8>) {
        let mut payload = Vec::with_capacity(incoming.len());
        let mut replies = Vec::new();

        for &byte in incoming {
            match self.state {
                IacState::Data => {
                    if byte == IAC {
                        self.state = IacState::Iac;
                    } else {
                        payload.push(byte);
                    }
                }
                IacState::Iac => match byte {
                    IAC => {
                        payload.push(IAC);
                        self.state = IacState::Data;
                    }
                    DO | DONT | WILL | WONT => {
                        self.state = IacState::Command(byte);
                    }
                    SB => {
                        self.sb_buf.clear();
                        self.state = IacState::Subnegotiation;
                    }
                    _ => {
                        self.state = IacState::Data;
                    }
                },
                IacState::Command(cmd) => {
                    match (cmd, byte) {
                        (DO, OPT_NAWS) => {
                            self.naws_enabled = true;
                            replies.extend_from_slice(&[IAC, WILL, OPT_NAWS]);
                            replies.extend_from_slice(&Self::naws_packet(rows, cols));
                        }
                        (DO, OPT_TTYPE) => {
                            replies.extend_from_slice(&[IAC, WILL, OPT_TTYPE]);
                        }
                        (DO, OPT_ECHO | OPT_SGA) => {
                            replies.extend_from_slice(&[IAC, WILL, byte]);
                        }
                        (DO, opt) => {
                            replies.extend_from_slice(&[IAC, WONT, opt]);
                        }
                        (WILL, OPT_ECHO | OPT_SGA) => {
                            replies.extend_from_slice(&[IAC, DO, byte]);
                        }
                        (WILL, opt) => {
                            replies.extend_from_slice(&[IAC, DONT, opt]);
                        }
                        (DONT, OPT_NAWS) => {
                            self.naws_enabled = false;
                            replies.extend_from_slice(&[IAC, WONT, OPT_NAWS]);
                        }
                        _ => {}
                    }
                    self.state = IacState::Data;
                }
                IacState::Subnegotiation => {
                    if byte == IAC {
                        self.state = IacState::SubnegotiationIac;
                    } else if self.sb_buf.len() < 1024 {
                        self.sb_buf.push(byte);
                    }
                }
                IacState::SubnegotiationIac => {
                    if byte == SE {
                        if self.sb_buf == [OPT_TTYPE, TTYPE_SEND] {
                            replies.extend_from_slice(&[IAC, SB, OPT_TTYPE, TTYPE_IS]);
                            replies.extend_from_slice(b"xterm-256color");
                            replies.extend_from_slice(&[IAC, SE]);
                        }
                        self.sb_buf.clear();
                        self.state = IacState::Data;
                    } else if byte == IAC {
                        if self.sb_buf.len() < 1024 {
                            self.sb_buf.push(IAC);
                        }
                        self.state = IacState::Subnegotiation;
                    } else {
                        self.sb_buf.clear();
                        self.state = IacState::Data;
                    }
                }
            }
        }

        (payload, replies)
    }
}

pub struct TelnetSession {
    writer: Arc<Mutex<Option<TcpStream>>>,
    parser: Arc<Mutex<vt100::Parser>>,
    codec: Arc<Mutex<TelnetCodec>>,
    generation: Arc<AtomicU64>,
    raw_output: Arc<Mutex<Vec<u8>>>,
    alive: Arc<AtomicBool>,
    reader: Option<JoinHandle<()>>,
}

impl TelnetSession {
    pub fn connect(
        address: &str,
        port: u16,
        rows: u16,
        cols: u16,
        scrollback: usize,
    ) -> Result<Self> {
        ensure!(
            !address.trim().is_empty() && !address.chars().any(char::is_control),
            "Invalid Telnet host address"
        );
        ensure!(port > 0, "Telnet port must be between 1 and 65535");
        validate_terminal_dims(rows, cols)?;

        let mut addrs = (address.trim(), port)
            .to_socket_addrs()
            .with_context(|| format!("Resolve Telnet host {address}:{port}"))?;
        let sock_addr = addrs.next().context("No socket addresses resolved")?;
        let stream = TcpStream::connect_timeout(&sock_addr, Duration::from_secs(15))
            .with_context(|| format!("Connect Telnet {address}:{port}"))?;
        stream.set_read_timeout(Some(Duration::from_millis(50)))?;
        stream.set_write_timeout(Some(Duration::from_secs(5)))?;
        let _ = stream.set_nodelay(true);

        let mut reader_stream = stream.try_clone().context("Clone Telnet socket")?;
        let writer = Arc::new(Mutex::new(Some(stream)));
        let parser = Arc::new(Mutex::new(vt100::Parser::new(rows, cols, scrollback)));
        let codec = Arc::new(Mutex::new(TelnetCodec::new()));
        let generation = Arc::new(AtomicU64::new(1));
        let raw_output = Arc::new(Mutex::new(Vec::new()));
        let alive = Arc::new(AtomicBool::new(true));

        let writer_ref = Arc::clone(&writer);
        let parser_ref = Arc::clone(&parser);
        let codec_ref = Arc::clone(&codec);
        let gen_ref = Arc::clone(&generation);
        let raw_ref = Arc::clone(&raw_output);
        let alive_ref = Arc::clone(&alive);

        let reader = thread::Builder::new()
            .name("telnet-reader".into())
            .spawn(move || {
                let mut buf = [0u8; 4096];
                while alive_ref.load(Ordering::Acquire) {
                    match reader_stream.read(&mut buf) {
                        Ok(0) => break,
                        Ok(n) => {
                            let (rows, cols) = lock(&parser_ref).screen().size();
                            let (payload, replies) = lock(&codec_ref).feed(&buf[..n], rows, cols);
                            if !replies.is_empty() {
                                let mut w = lock(&writer_ref);
                                if let Some(s) = w.as_mut() {
                                    let _ = s.write_all(&replies).and_then(|()| s.flush());
                                }
                            }
                            if !payload.is_empty() {
                                push_raw_bounded(&raw_ref, &payload);
                                lock(&parser_ref).process(&payload);
                                gen_ref.fetch_add(1, Ordering::Release);
                            }
                        }
                        Err(err)
                            if matches!(
                                err.kind(),
                                ErrorKind::WouldBlock
                                    | ErrorKind::TimedOut
                                    | ErrorKind::Interrupted
                            ) =>
                        {
                            continue;
                        }
                        Err(_) => break,
                    }
                }
                alive_ref.store(false, Ordering::Release);
            })
            .context("Start Telnet reader thread")?;

        Ok(Self {
            writer,
            parser,
            codec,
            generation,
            raw_output,
            alive,
            reader: Some(reader),
        })
    }

    pub fn write_bytes(&mut self, bytes: &[u8]) -> Result<()> {
        ensure!(self.is_alive(), "Telnet session is closed");
        let mut guard = lock(&self.writer);
        let stream = guard.as_mut().context("Telnet session is closed")?;
        stream.write_all(bytes).context("Write Telnet bytes")?;
        stream.flush().context("Flush Telnet socket")
    }

    pub fn write(&mut self, bytes: &[u8]) -> Result<()> {
        self.write_bytes(bytes)
    }

    pub fn resize(&mut self, rows: u16, cols: u16) -> Result<()> {
        validate_terminal_dims(rows, cols)?;
        ensure!(self.is_alive(), "Telnet session is closed");
        lock(&self.parser).set_size(rows, cols);
        self.generation.fetch_add(1, Ordering::Release);
        if lock(&self.codec).naws_enabled {
            let packet = TelnetCodec::naws_packet(rows, cols);
            let _ = self.write_bytes(&packet);
        }
        Ok(())
    }

    pub fn generation(&self) -> u64 {
        self.generation.load(Ordering::Acquire)
    }

    pub fn snapshot(&self) -> TerminalViewport {
        let parser = lock(&self.parser);
        TerminalViewport::from_screen(parser.screen(), self.generation())
    }

    pub fn viewport(&self) -> TerminalViewport {
        self.snapshot()
    }

    pub fn viewport_if_changed(&self, last_generation: u64) -> Option<TerminalViewport> {
        if self.generation() == last_generation {
            return None;
        }
        Some(self.snapshot())
    }

    pub fn take_raw_output(&self) -> Vec<u8> {
        std::mem::take(&mut *lock(&self.raw_output))
    }

    pub fn contents(&self) -> String {
        lock(&self.parser).screen().contents()
    }

    pub fn selection_contents(&self, start: (u16, u16), end: (u16, u16)) -> String {
        let parser = lock(&self.parser);
        let screen = parser.screen();
        let (rows, cols) = screen.size();
        if rows == 0 || cols == 0 {
            return String::new();
        }
        screen.contents_between(
            start.0.min(rows - 1),
            start.1.min(cols),
            end.0.min(rows - 1),
            end.1.min(cols),
        )
    }

    pub fn screen(&self) -> vt100::Screen {
        lock(&self.parser).screen().clone()
    }

    pub fn scroll(&mut self, delta: isize) -> usize {
        let mut parser = lock(&self.parser);
        let before = parser.screen().scrollback();
        let offset = before.saturating_add_signed(delta);
        parser.set_scrollback(offset);
        let after = parser.screen().scrollback();
        if after != before {
            self.generation.fetch_add(1, Ordering::Release);
        }
        after
    }

    pub fn scroll_to_bottom(&mut self) {
        let mut parser = lock(&self.parser);
        let before = parser.screen().scrollback();
        if before != 0 {
            parser.set_scrollback(0);
            if parser.screen().scrollback() != before {
                self.generation.fetch_add(1, Ordering::Release);
            }
        }
    }

    pub fn is_alive(&self) -> bool {
        self.alive.load(Ordering::Acquire)
    }

    pub fn is_finished(&self) -> bool {
        !self.is_alive()
    }

    pub fn close(&mut self) -> Result<()> {
        self.alive.store(false, Ordering::Release);
        if let Some(stream) = lock(&self.writer).take() {
            let _ = stream.shutdown(Shutdown::Both);
        }
        if let Some(reader) = self.reader.take() {
            let _ = reader.join();
        }
        Ok(())
    }
}

impl Drop for TelnetSession {
    fn drop(&mut self) {
        let _ = self.close();
    }
}

// ============================================================================
// RDP Launcher (`mstsc.exe` + ephemeral `.rdp` + Win32 Credential Manager)
// ============================================================================

const NEBULATERM_RDP_CRED_COMMENT: &str = "NebulaTerm-RDP-Managed-v1";

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExistingRdpCredential {
    pub target: String,
    pub comment: Option<String>,
    pub username: Option<String>,
}

/// Windows 凭据库访问抽象：默认走 Win32 `CredReadW`/`CredWriteW`/`CredDeleteW`，单测可注入 mock 实现。
pub trait RdpCredentialBackend: Send + Sync {
    fn read(&self, target: &str) -> Result<Option<ExistingRdpCredential>>;
    fn write(
        &self,
        target: &str,
        username: &str,
        secret: &AskpassSecret,
        comment: &str,
    ) -> Result<()>;
    fn delete(&self, target: &str) -> Result<()>;
}

fn is_owned_rdp_credential(existing: &ExistingRdpCredential) -> bool {
    existing
        .comment
        .as_deref()
        .is_some_and(|comment| comment == NEBULATERM_RDP_CRED_COMMENT)
}

#[cfg(windows)]
struct Win32RdpCredentialBackend;

#[cfg(windows)]
impl Win32RdpCredentialBackend {
    fn to_wide_null(text: &str) -> Vec<u16> {
        text.encode_utf16().chain(std::iter::once(0)).collect()
    }

    fn wide_ptr_to_string(ptr: *const u16) -> Option<String> {
        if ptr.is_null() {
            return None;
        }
        let mut len = 0usize;
        // SAFETY: Win32 CredReadW 返回的字段均为 NUL 结尾 UTF-16 字符串，设 65536 上界防异常指针越界。
        while len < 65_536 && unsafe { *ptr.add(len) } != 0 {
            len += 1;
        }
        // SAFETY: len 范围内均为有效只读 UTF-16 码元。
        let slice = unsafe { std::slice::from_raw_parts(ptr, len) };
        Some(String::from_utf16_lossy(slice))
    }
}

#[cfg(windows)]
struct ZeroizedUtf16Bytes(Vec<u8>);

#[cfg(windows)]
impl Drop for ZeroizedUtf16Bytes {
    fn drop(&mut self) {
        for byte in &mut self.0 {
            // SAFETY: volatile 写入确保编译器不优化掉敏感凭据缓冲清零。
            unsafe {
                std::ptr::write_volatile(byte, 0);
            }
        }
        std::sync::atomic::compiler_fence(Ordering::SeqCst);
    }
}

#[cfg(windows)]
struct CredFreeGuard(*mut windows_sys::Win32::Security::Credentials::CREDENTIALW);

#[cfg(windows)]
impl Drop for CredFreeGuard {
    fn drop(&mut self) {
        if !self.0.is_null() {
            // SAFETY: self.0 来自 CredReadW 分配，由 CredFree 唯一释放。
            unsafe {
                windows_sys::Win32::Security::Credentials::CredFree(self.0.cast());
            }
        }
    }
}

#[cfg(windows)]
impl RdpCredentialBackend for Win32RdpCredentialBackend {
    fn read(&self, target: &str) -> Result<Option<ExistingRdpCredential>> {
        use windows_sys::Win32::Foundation::ERROR_NOT_FOUND;
        use windows_sys::Win32::Security::Credentials::{
            CRED_TYPE_GENERIC, CREDENTIALW, CredReadW,
        };

        let target_w = Self::to_wide_null(target);
        let mut cred_ptr: *mut CREDENTIALW = std::ptr::null_mut();
        // SAFETY: target_w 为有效 NUL 结尾 UTF-16 字符串，cred_ptr 由 CredReadW 填充并由 CredFreeGuard 释放。
        let ok = unsafe { CredReadW(target_w.as_ptr(), CRED_TYPE_GENERIC, 0, &mut cred_ptr) };
        if ok == 0 {
            let err = std::io::Error::last_os_error();
            if err.raw_os_error() == Some(ERROR_NOT_FOUND as i32) {
                return Ok(None);
            }
            return Err(err).with_context(|| format!("CredReadW failed for {target}"));
        }
        let _guard = CredFreeGuard(cred_ptr);
        // SAFETY: CredReadW 成功时 cred_ptr 指向有效 CREDENTIALW 结构。
        let cred = unsafe { &*cred_ptr };
        Ok(Some(ExistingRdpCredential {
            target: target.to_owned(),
            comment: Self::wide_ptr_to_string(cred.Comment),
            username: Self::wide_ptr_to_string(cred.UserName),
        }))
    }

    fn write(
        &self,
        target: &str,
        username: &str,
        secret: &AskpassSecret,
        comment: &str,
    ) -> Result<()> {
        use windows_sys::Win32::Security::Credentials::{
            CRED_PERSIST_SESSION, CRED_TYPE_GENERIC, CREDENTIALW, CredWriteW,
        };

        let pass =
            std::str::from_utf8(secret.as_bytes()).context("RDP password must be valid UTF-8")?;
        let mut target_w = Self::to_wide_null(target);
        let mut user_w = Self::to_wide_null(username);
        let mut comment_w = Self::to_wide_null(comment);
        // mstsc.exe 要求 TERMSRV/* 通用凭据的 CredentialBlob 为不带尾部 NUL 的 UTF-16LE 字节流。
        let mut pass_bytes =
            ZeroizedUtf16Bytes(pass.encode_utf16().flat_map(u16::to_le_bytes).collect());
        let blob_size = u32::try_from(pass_bytes.0.len())
            .context("RDP password exceeds Win32 CredWriteW size")?;
        let cred = CREDENTIALW {
            Type: CRED_TYPE_GENERIC,
            TargetName: target_w.as_mut_ptr(),
            Comment: comment_w.as_mut_ptr(),
            CredentialBlobSize: blob_size,
            CredentialBlob: if blob_size == 0 {
                std::ptr::null_mut()
            } else {
                pass_bytes.0.as_mut_ptr()
            },
            Persist: CRED_PERSIST_SESSION,
            UserName: user_w.as_mut_ptr(),
            ..Default::default()
        };
        // SAFETY: cred 内各指针均指向本栈帧中活跃的缓冲区，直至 CredWriteW 返回后才释放。
        let ok = unsafe { CredWriteW(&cred, 0) };
        if ok == 0 {
            return Err(std::io::Error::last_os_error())
                .with_context(|| format!("CredWriteW failed for {target}"));
        }
        Ok(())
    }

    fn delete(&self, target: &str) -> Result<()> {
        use windows_sys::Win32::Foundation::ERROR_NOT_FOUND;
        use windows_sys::Win32::Security::Credentials::{CRED_TYPE_GENERIC, CredDeleteW};

        let target_w = Self::to_wide_null(target);
        // SAFETY: target_w 为有效 NUL 结尾 UTF-16 字符串。
        let ok = unsafe { CredDeleteW(target_w.as_ptr(), CRED_TYPE_GENERIC, 0) };
        if ok == 0 {
            let err = std::io::Error::last_os_error();
            if err.raw_os_error() == Some(ERROR_NOT_FOUND as i32) {
                return Ok(());
            }
            return Err(err).with_context(|| format!("CredDeleteW failed for {target}"));
        }
        Ok(())
    }
}

#[cfg(not(windows))]
struct NonWindowsRdpCredentialBackend;

#[cfg(not(windows))]
impl RdpCredentialBackend for NonWindowsRdpCredentialBackend {
    fn read(&self, _target: &str) -> Result<Option<ExistingRdpCredential>> {
        Ok(None)
    }

    fn write(
        &self,
        _target: &str,
        _username: &str,
        _secret: &AskpassSecret,
        _comment: &str,
    ) -> Result<()> {
        Ok(())
    }

    fn delete(&self, _target: &str) -> Result<()> {
        Ok(())
    }
}

#[cfg_attr(not(windows), allow(dead_code))]
enum RdpCredentialAcquisition {
    Managed(ManagedRdpCredentialLease),
    ExternalPreserved,
}

struct ManagedRdpCredentialLease {
    manager: Arc<RdpCredentialManager>,
    target: Option<String>,
}

impl ManagedRdpCredentialLease {
    fn release(&mut self) {
        if let Some(target) = self.target.take() {
            let _ = self.manager.release(&target);
        }
    }
}

impl Drop for ManagedRdpCredentialLease {
    fn drop(&mut self) {
        self.release();
    }
}

/// 进程内按规范化 `TERMSRV/<address>` 维护引用计数的 RDP 凭据生命周期管理器。
pub struct RdpCredentialManager {
    backend: Arc<dyn RdpCredentialBackend>,
    refcounts: Mutex<HashMap<String, usize>>,
}

impl RdpCredentialManager {
    pub fn with_backend(backend: Arc<dyn RdpCredentialBackend>) -> Self {
        Self {
            backend,
            refcounts: Mutex::new(HashMap::new()),
        }
    }

    fn normalize_target(target: &str) -> String {
        target.to_ascii_lowercase()
    }

    #[cfg_attr(not(windows), allow(dead_code))]
    fn acquire(
        self: &Arc<Self>,
        target: &str,
        username: &str,
        secret: &AskpassSecret,
    ) -> Result<RdpCredentialAcquisition> {
        let mut counts = lock(&self.refcounts);
        if let Some(existing) = self.backend.read(target)?
            && !is_owned_rdp_credential(&existing)
        {
            // 严禁覆盖用户在 Windows 凭据管理器中已配置的非 NebulaTerm 条目。
            return Ok(RdpCredentialAcquisition::ExternalPreserved);
        }
        self.backend
            .write(target, username, secret, NEBULATERM_RDP_CRED_COMMENT)?;
        let key = Self::normalize_target(target);
        let entry = counts.entry(key).or_insert(0);
        *entry = entry.saturating_add(1);
        Ok(RdpCredentialAcquisition::Managed(
            ManagedRdpCredentialLease {
                manager: Arc::clone(self),
                target: Some(target.to_owned()),
            },
        ))
    }

    fn release(&self, target: &str) -> Result<()> {
        let mut counts = lock(&self.refcounts);
        let key = Self::normalize_target(target);
        match counts.get_mut(&key) {
            Some(count) if *count > 1 => {
                *count -= 1;
                return Ok(());
            }
            Some(_) => {
                counts.remove(&key);
            }
            None => return Ok(()),
        }
        if let Some(existing) = self.backend.read(target)?
            && is_owned_rdp_credential(&existing)
        {
            self.backend.delete(target)?;
        }
        Ok(())
    }
}

fn global_rdp_credential_manager() -> &'static Arc<RdpCredentialManager> {
    static MANAGER: OnceLock<Arc<RdpCredentialManager>> = OnceLock::new();
    MANAGER.get_or_init(|| {
        #[cfg(windows)]
        let backend: Arc<dyn RdpCredentialBackend> = Arc::new(Win32RdpCredentialBackend);
        #[cfg(not(windows))]
        let backend: Arc<dyn RdpCredentialBackend> = Arc::new(NonWindowsRdpCredentialBackend);
        Arc::new(RdpCredentialManager::with_backend(backend))
    })
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RdpStatus {
    Running { pid: u32 },
    Exited { code: Option<i32> },
}

pub struct RdpSessionHandle {
    child: Child,
    pid: u32,
    _rdp_file: TempPath,
    cred_lease: Option<ManagedRdpCredentialLease>,
    preserved_external_credential: bool,
}

impl RdpSessionHandle {
    pub fn pid(&self) -> u32 {
        self.pid
    }

    /// 若因检测到非本应用既有 `TERMSRV/<address>` 凭据而跳过写入并回退交互弹窗，返回 `true`。
    pub fn preserved_external_credential(&self) -> bool {
        self.preserved_external_credential
    }

    pub fn status(&mut self) -> Result<RdpStatus> {
        match self.child.try_wait().context("Query mstsc.exe status")? {
            None => Ok(RdpStatus::Running { pid: self.pid }),
            Some(exit) => {
                self.cleanup_credentials();
                Ok(RdpStatus::Exited { code: exit.code() })
            }
        }
    }

    pub fn is_running(&mut self) -> Result<bool> {
        Ok(matches!(self.status()?, RdpStatus::Running { .. }))
    }

    pub fn close(&mut self) -> Result<()> {
        if self.child.try_wait()?.is_none() {
            let _ = self.child.kill();
            let _ = self.child.wait();
        }
        self.cleanup_credentials();
        Ok(())
    }

    fn cleanup_credentials(&mut self) {
        if let Some(mut lease) = self.cred_lease.take() {
            lease.release();
        }
    }
}

impl Drop for RdpSessionHandle {
    fn drop(&mut self) {
        self.cleanup_credentials();
    }
}

#[cfg(test)]
pub(crate) fn build_rdp_file_contents(
    address: &str,
    port: u16,
    username: Option<&str>,
    domain: Option<&str>,
) -> Result<String> {
    build_rdp_file_contents_with_prompt(address, port, username, domain, false)
}

#[cfg_attr(not(windows), allow(dead_code))]
fn build_rdp_file_contents_with_prompt(
    address: &str,
    port: u16,
    username: Option<&str>,
    domain: Option<&str>,
    force_prompt_for_credentials: bool,
) -> Result<String> {
    ensure!(
        !address.trim().is_empty() && !address.chars().any(|c| c.is_control() || c.is_whitespace()),
        "Invalid RDP address"
    );
    ensure!(port > 0, "RDP port must be between 1 and 65535");
    if let Some(user) = username {
        ensure!(
            !user.chars().any(char::is_control),
            "RDP username contains invalid characters"
        );
    }
    if let Some(dom) = domain {
        ensure!(
            !dom.chars().any(char::is_control),
            "RDP domain contains invalid characters"
        );
    }

    let endpoint = if address.contains(':') && !address.starts_with('[') {
        format!("[{address}]:{port}")
    } else {
        format!("{address}:{port}")
    };

    let mut content = String::new();
    content.push_str(&format!("full address:s:{endpoint}\r\n"));
    content.push_str("screen mode id:i:2\r\n");
    content.push_str("authentication level:i:2\r\n");
    content.push_str("negotiate security layer:i:1\r\n");
    if let Some(user) = username.map(str::trim).filter(|s| !s.is_empty()) {
        let qualified = match domain.map(str::trim).filter(|s| !s.is_empty()) {
            Some(dom) => format!("{dom}\\{user}"),
            None => user.to_owned(),
        };
        content.push_str(&format!("username:s:{qualified}\r\n"));
        let prompt_flag = if force_prompt_for_credentials { 1 } else { 0 };
        content.push_str(&format!("prompt for credentials:i:{prompt_flag}\r\n"));
    } else {
        content.push_str("prompt for credentials:i:1\r\n");
    }
    Ok(content)
}

#[cfg_attr(not(windows), allow(dead_code))]
pub(crate) fn launch_rdp_session_with<F>(
    address: &str,
    port: u16,
    username: Option<&str>,
    domain: Option<&str>,
    password: Option<&AskpassSecret>,
    cred_manager: &Arc<RdpCredentialManager>,
    spawn_process: F,
) -> Result<RdpSessionHandle>
where
    F: FnOnce(&Path) -> Result<Child>,
{
    let trimmed_address = address.trim();
    let _validate =
        build_rdp_file_contents_with_prompt(trimmed_address, port, username, domain, false)?;

    let mut cred_lease = None;
    let mut preserved_external_credential = false;
    if let Some(secret) = password
        && let Some(user) = username.map(str::trim).filter(|s| !s.is_empty())
    {
        let qualified = match domain.map(str::trim).filter(|s| !s.is_empty()) {
            Some(dom) => format!("{dom}\\{user}"),
            None => user.to_owned(),
        };
        let target = format!("TERMSRV/{trimmed_address}");
        match cred_manager.acquire(&target, &qualified, secret)? {
            RdpCredentialAcquisition::Managed(lease) => {
                cred_lease = Some(lease);
            }
            RdpCredentialAcquisition::ExternalPreserved => {
                preserved_external_credential = true;
            }
        }
    }

    let contents = build_rdp_file_contents_with_prompt(
        trimmed_address,
        port,
        username,
        domain,
        preserved_external_credential,
    )?;
    let mut rdp_file = tempfile::Builder::new()
        .prefix("qshell-")
        .suffix(".rdp")
        .tempfile()
        .context("Create temporary .rdp file")?;
    rdp_file
        .write_all(contents.as_bytes())
        .context("Write .rdp configuration")?;
    rdp_file.flush()?;
    let rdp_path = rdp_file.into_temp_path();

    let child = spawn_process(rdp_path.as_ref())?;
    let pid = child.id();
    Ok(RdpSessionHandle {
        child,
        pid,
        _rdp_file: rdp_path,
        cred_lease,
        preserved_external_credential,
    })
}

pub fn launch_rdp_session(
    address: &str,
    port: u16,
    username: Option<&str>,
    domain: Option<&str>,
    password: Option<&AskpassSecret>,
) -> Result<RdpSessionHandle> {
    #[cfg(windows)]
    {
        launch_rdp_session_with(
            address,
            port,
            username,
            domain,
            password,
            global_rdp_credential_manager(),
            |rdp_path| {
                Command::new("mstsc.exe")
                    .arg(rdp_path.as_os_str())
                    .stdin(Stdio::null())
                    .stdout(Stdio::null())
                    .stderr(Stdio::null())
                    .spawn()
                    .context("Launch mstsc.exe for RDP session")
            },
        )
    }

    #[cfg(not(windows))]
    {
        let _ = (
            address,
            port,
            username,
            domain,
            password,
            global_rdp_credential_manager(),
        );
        bail!("Native mstsc.exe RDP launch is only supported on Windows")
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::TcpListener;

    #[test]
    fn telnet_codec_handles_iac_naws_ttype_and_escaped_ff() {
        let mut codec = TelnetCodec::new();
        let input = [
            b'H', b'i', IAC, DO, OPT_NAWS, IAC, DO, OPT_TTYPE, IAC, WILL, OPT_ECHO, IAC, DO, 99,
            IAC, SB, OPT_TTYPE, TTYPE_SEND, IAC, SE, IAC, IAC, b'!',
        ];
        let (payload, replies) = codec.feed(&input, 40, 120);
        assert_eq!(payload, vec![b'H', b'i', 0xFF, b'!']);
        assert!(codec.naws_enabled);

        let expected_naws = TelnetCodec::naws_packet(40, 120);
        let mut expected_replies = vec![IAC, WILL, OPT_NAWS];
        expected_replies.extend_from_slice(&expected_naws);
        expected_replies.extend_from_slice(&[IAC, WILL, OPT_TTYPE]);
        expected_replies.extend_from_slice(&[IAC, DO, OPT_ECHO]);
        expected_replies.extend_from_slice(&[IAC, WONT, 99]);
        expected_replies.extend_from_slice(&[IAC, SB, OPT_TTYPE, TTYPE_IS]);
        expected_replies.extend_from_slice(b"xterm-256color");
        expected_replies.extend_from_slice(&[IAC, SE]);
        assert_eq!(replies, expected_replies);
    }

    #[test]
    fn telnet_naws_escapes_255_bytes_in_dimensions() {
        // 255 = 0x00FF -> 0x00, 0xFF, 0xFF
        let pkt = TelnetCodec::naws_packet(255, 511);
        assert_eq!(
            pkt,
            vec![
                IAC, SB, OPT_NAWS, 0x01, 0xFF, 0xFF, 0x00, 0xFF, 0xFF, IAC, SE
            ]
        );
    }

    #[test]
    fn telnet_session_roundtrips_loopback_stream() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let server = thread::spawn(move || {
            let (mut sock, _) = listener.accept().unwrap();
            sock.write_all(&[IAC, DO, OPT_NAWS]).unwrap();
            sock.write_all(b"Welcome\r\n").unwrap();
            sock.flush().unwrap();
            let mut buf = [0u8; 64];
            let n = sock.read(&mut buf).unwrap();
            assert!(buf[..n].windows(3).any(|w| w == [IAC, WILL, OPT_NAWS]));
            // Hold connection briefly so client reads "Welcome"
            thread::sleep(Duration::from_millis(80));
        });

        let mut session = TelnetSession::connect("127.0.0.1", addr.port(), 24, 80, 100).unwrap();
        let deadline = std::time::Instant::now() + Duration::from_secs(3);
        while !session.contents().contains("Welcome") {
            assert!(std::time::Instant::now() < deadline);
            thread::sleep(Duration::from_millis(10));
        }
        assert!(session.is_alive());
        let raw = session.take_raw_output();
        assert!(String::from_utf8_lossy(&raw).contains("Welcome"));
        session.resize(30, 100).unwrap();
        assert_eq!(session.snapshot().size(), (30, 100));
        session.close().unwrap();
        assert!(!session.is_alive());
        server.join().unwrap();
    }

    #[test]
    fn serial_params_validation_and_port_listing_do_not_panic() {
        let ports = list_serial_ports();
        // Should cleanly return Vec<String> even on machines with zero COM ports.
        assert!(ports.iter().all(|p| !p.is_empty()));

        let invalid = SerialParams {
            port: "../COM1".into(),
            ..SerialParams::default()
        };
        assert!(invalid.validate().is_err());

        let valid = SerialParams {
            port: "COM3".into(),
            ..SerialParams::default()
        };
        assert!(valid.validate().is_ok());
    }

    #[test]
    fn rdp_file_generation_formats_domain_user_and_rejects_injection() {
        let rdp = build_rdp_file_contents("10.0.0.5", 3389, Some("alice"), Some("CORP")).unwrap();
        assert!(rdp.contains("full address:s:10.0.0.5:3389\r\n"));
        assert!(rdp.contains("username:s:CORP\\alice\r\n"));
        assert!(rdp.contains("prompt for credentials:i:0\r\n"));

        assert!(build_rdp_file_contents("bad\nhost", 3389, None, None).is_err());
        assert!(build_rdp_file_contents("10.0.0.5", 0, None, None).is_err());
        assert!(build_rdp_file_contents("10.0.0.5", 3389, Some("a\nb"), None).is_err());
    }

    #[derive(Clone, Debug)]
    struct MockStoredCred {
        username: String,
        password: String,
        comment: Option<String>,
        persist_session: bool,
    }

    #[derive(Default)]
    struct MockRdpCredentialBackend {
        entries: std::sync::Mutex<std::collections::HashMap<String, MockStoredCred>>,
        writes: std::sync::Mutex<Vec<String>>,
        deletes: std::sync::Mutex<Vec<String>>,
    }

    impl MockRdpCredentialBackend {
        fn key(target: &str) -> String {
            target.to_ascii_lowercase()
        }

        fn insert_external(&self, target: &str, username: &str, password: &str) {
            self.entries.lock().unwrap().insert(
                Self::key(target),
                MockStoredCred {
                    username: username.to_owned(),
                    password: password.to_owned(),
                    comment: Some("User-created Windows credential".to_owned()),
                    persist_session: false,
                },
            );
        }

        fn get(&self, target: &str) -> Option<MockStoredCred> {
            self.entries
                .lock()
                .unwrap()
                .get(&Self::key(target))
                .cloned()
        }
    }

    impl RdpCredentialBackend for MockRdpCredentialBackend {
        fn read(&self, target: &str) -> Result<Option<ExistingRdpCredential>> {
            Ok(self.get(target).map(|item| ExistingRdpCredential {
                target: target.to_owned(),
                comment: item.comment,
                username: Some(item.username),
            }))
        }

        fn write(
            &self,
            target: &str,
            username: &str,
            secret: &AskpassSecret,
            comment: &str,
        ) -> Result<()> {
            let pass = std::str::from_utf8(secret.as_bytes())?.to_owned();
            self.writes.lock().unwrap().push(target.to_owned());
            self.entries.lock().unwrap().insert(
                Self::key(target),
                MockStoredCred {
                    username: username.to_owned(),
                    password: pass,
                    comment: Some(comment.to_owned()),
                    persist_session: true,
                },
            );
            Ok(())
        }

        fn delete(&self, target: &str) -> Result<()> {
            self.deletes.lock().unwrap().push(target.to_owned());
            self.entries.lock().unwrap().remove(&Self::key(target));
            Ok(())
        }
    }

    fn spawn_dummy_rdp_child(
        recorded_args: &std::sync::Arc<std::sync::Mutex<Vec<String>>>,
    ) -> impl FnMut(&std::path::Path, &[&str]) -> Result<Child> + '_ {
        use std::process::{Command, Stdio};
        move |rdp_path, args| {
            let mut recorded = recorded_args.lock().unwrap();
            recorded.clear();
            recorded.push(rdp_path.to_string_lossy().into_owned());
            recorded.extend(args.iter().map(|s| (*s).to_owned()));
            #[cfg(windows)]
            {
                let mut cmd = Command::new("cmd.exe");
                cmd.args(["/C", "exit 0"])
                    .stdin(Stdio::null())
                    .stdout(Stdio::null())
                    .stderr(Stdio::null());
                Ok(cmd.spawn()?)
            }
            #[cfg(not(windows))]
            {
                let mut cmd = Command::new("true");
                cmd.stdin(Stdio::null())
                    .stdout(Stdio::null())
                    .stderr(Stdio::null());
                Ok(cmd.spawn()?)
            }
        }
    }

    #[test]
    fn r11_rdp_credentials_preserve_external_refcount_concurrent_sessions_and_hide_password_from_argv()
     {
        let backend = std::sync::Arc::new(MockRdpCredentialBackend::default());
        let manager = std::sync::Arc::new(RdpCredentialManager::with_backend(
            std::sync::Arc::clone(&backend) as std::sync::Arc<dyn RdpCredentialBackend>,
        ));
        let secret = AskpassSecret::new("RdpSuperSecret!99").unwrap();
        let captured_argv = std::sync::Arc::new(std::sync::Mutex::new(Vec::<String>::new()));

        // 1. 既存在非 NebulaTerm 的用户条目时，必须拒绝覆盖并回退交互登录。
        backend.insert_external("TERMSRV/10.0.0.50", "corp\\existing", "KeepMe!");
        let mut handle_ext = launch_rdp_session_with(
            "10.0.0.50",
            3389,
            Some("alice"),
            Some("CORP"),
            Some(&secret),
            &manager,
            |rdp_path| {
                let rdp_text = std::fs::read_to_string(rdp_path).unwrap();
                assert!(rdp_text.contains("prompt for credentials:i:1\r\n"));
                assert!(!rdp_text.contains("RdpSuperSecret!99"));
                spawn_dummy_rdp_child(&captured_argv)(rdp_path, &[rdp_path.to_str().unwrap()])
            },
        )
        .unwrap();
        assert!(handle_ext.preserved_external_credential());
        assert_eq!(
            backend.get("TERMSRV/10.0.0.50").unwrap().password,
            "KeepMe!"
        );
        assert!(backend.writes.lock().unwrap().is_empty());
        let argv = captured_argv.lock().unwrap().clone();
        assert!(!argv.iter().any(|arg| arg.contains("RdpSuperSecret!99")));
        assert!(!argv.iter().any(|arg| arg.contains("/pass")));
        handle_ext.close().unwrap();
        // 关闭回退会话后，外部条目绝不可被删除。
        assert_eq!(
            backend.get("TERMSRV/10.0.0.50").unwrap().password,
            "KeepMe!"
        );
        assert!(backend.deletes.lock().unwrap().is_empty());

        // 2. 同地址并发双会话：写入 CRED_PERSIST_SESSION + 归属标识；关闭其一时另一会话凭据存活；全部关闭后清理。
        let mut s1 = launch_rdp_session_with(
            "10.0.0.60",
            3389,
            Some("alice"),
            Some("CORP"),
            Some(&secret),
            &manager,
            |rdp_path| {
                let rdp_text = std::fs::read_to_string(rdp_path).unwrap();
                assert!(rdp_text.contains("prompt for credentials:i:0\r\n"));
                spawn_dummy_rdp_child(&captured_argv)(rdp_path, &[rdp_path.to_str().unwrap()])
            },
        )
        .unwrap();
        assert!(!s1.preserved_external_credential());
        let stored = backend.get("TERMSRV/10.0.0.60").unwrap();
        assert!(stored.persist_session);
        assert_eq!(stored.comment.as_deref(), Some(NEBULATERM_RDP_CRED_COMMENT));
        assert_eq!(stored.password, "RdpSuperSecret!99");

        let s2 = launch_rdp_session_with(
            "10.0.0.60",
            3390,
            Some("alice"),
            Some("CORP"),
            Some(&secret),
            &manager,
            |rdp_path| {
                spawn_dummy_rdp_child(&captured_argv)(rdp_path, &[rdp_path.to_str().unwrap()])
            },
        )
        .unwrap();
        assert!(!s2.preserved_external_credential());
        let argv2 = captured_argv.lock().unwrap().clone();
        assert!(!argv2.iter().any(|arg| arg.contains("RdpSuperSecret!99")));

        // 关闭 s1 后，s2 仍在使用同一地址凭据，必须保留。
        s1.close().unwrap();
        assert!(backend.get("TERMSRV/10.0.0.60").is_some());
        assert!(backend.deletes.lock().unwrap().is_empty());

        // Drop s2（最后一个受管会话）后，应执行清理删除。
        drop(s2);
        assert!(backend.get("TERMSRV/10.0.0.60").is_none());
        assert_eq!(
            backend.deletes.lock().unwrap().as_slice(),
            &["TERMSRV/10.0.0.60"]
        );

        // 3. 若会话启动失败（spawn 报错），凭据租约必须立即回滚删除，不得泄露残留凭据。
        let err = launch_rdp_session_with(
            "10.0.0.70",
            3389,
            Some("alice"),
            None,
            Some(&secret),
            &manager,
            |_rdp_path| anyhow::bail!("simulated mstsc spawn failure"),
        );
        assert!(err.is_err());
        assert!(backend.get("TERMSRV/10.0.0.70").is_none());

        // 4. 若会话期间外部覆盖了归属标识，则关闭会话时不得误删外部凭据。
        let s3 = launch_rdp_session_with(
            "RdpHost.Example",
            3389,
            Some("alice"),
            None,
            Some(&secret),
            &manager,
            |rdp_path| {
                spawn_dummy_rdp_child(&captured_argv)(rdp_path, &[rdp_path.to_str().unwrap()])
            },
        )
        .unwrap();
        backend.insert_external("TERMSRV/rdphost.example", "external", "ExtPw");
        drop(s3);
        assert_eq!(
            backend.get("TERMSRV/rdphost.example").unwrap().password,
            "ExtPw"
        );
    }

    #[cfg(windows)]
    #[test]
    fn r11_win32_credential_api_round_trips_comment_and_cleans_up() {
        let backend = Win32RdpCredentialBackend;
        let unique = format!(
            "TERMSRV/nebulaterm-r11-test-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap_or_default()
                .as_nanos()
        );
        struct Cleanup<'a>(&'a Win32RdpCredentialBackend, &'a str);
        impl Drop for Cleanup<'_> {
            fn drop(&mut self) {
                let _ = self.0.delete(self.1);
            }
        }
        let _cleanup = Cleanup(&backend, &unique);

        assert_eq!(backend.read(&unique).unwrap(), None);
        let secret = AskpassSecret::new("Win32CredSecret!").unwrap();
        backend
            .write(&unique, "CORP\\alice", &secret, NEBULATERM_RDP_CRED_COMMENT)
            .unwrap();
        let read_back = backend
            .read(&unique)
            .unwrap()
            .expect("written cred missing");
        assert_eq!(
            read_back.comment.as_deref(),
            Some(NEBULATERM_RDP_CRED_COMMENT)
        );
        assert_eq!(read_back.username.as_deref(), Some("CORP\\alice"));
        assert!(is_owned_rdp_credential(&read_back));

        backend.delete(&unique).unwrap();
        assert_eq!(backend.read(&unique).unwrap(), None);
    }
}
