//! Real-time local (Windows Win32/PDH) and remote (SSH `/proc` + BSD/macOS fallback) resource monitoring.

use crate::args::{Mode, connection_args_with_proxy, jump_policy_with_askpass};
use crate::askpass::AskpassSecret;
use crate::jump_proxy::JumpProxySetup;
use crate::process::{Capture, OwnedChild, batch_command_with_askpass};
use anyhow::{Context, Result, bail, ensure};
use core_model::Host;
use std::process::Stdio;
use std::thread;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

const REMOTE_MONITOR_TIMEOUT: Duration = Duration::from_secs(20);
const MAX_MONITOR_OUTPUT_BYTES: usize = 2 * 1024 * 1024;

#[derive(Debug, Clone, Default, PartialEq)]
pub struct ResourceSample {
    pub timestamp_ms: u64,
    pub cpu_percent: f32,
    pub mem_used_bytes: u64,
    pub mem_total_bytes: u64,
    pub swap_used_bytes: u64,
    pub swap_total_bytes: u64,
    pub net_rx_bytes_per_sec: u64,
    pub net_tx_bytes_per_sec: u64,
    pub disk_read_bytes_per_sec: u64,
    pub disk_write_bytes_per_sec: u64,
    pub disk_used_bytes: u64,
    pub disk_total_bytes: u64,
}

#[derive(Debug, Clone, PartialEq)]
pub struct RemoteProcess {
    pub pid: u32,
    pub user: String,
    pub cpu_percent: f32,
    pub mem_percent: f32,
    pub rss_kb: u64,
    pub command: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RemoteSignal {
    Term,
    Kill,
}

impl RemoteSignal {
    fn as_flag(self) -> &'static str {
        match self {
            Self::Term => "-TERM",
            Self::Kill => "-KILL",
        }
    }
}

/// Raw cumulative counters used to compute rate deltas across remote samples.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct RemoteCounters {
    pub timestamp_ms: u64,
    pub cpu_total_jiffies: u64,
    pub cpu_idle_jiffies: u64,
    pub net_rx_bytes: u64,
    pub net_tx_bytes: u64,
    pub disk_read_bytes: u64,
    pub disk_write_bytes: u64,
}

/// Stateful helper that tracks `RemoteCounters` across consecutive polls.
#[derive(Debug, Default)]
pub struct RemoteMonitorSampler {
    prev: Option<RemoteCounters>,
}

impl RemoteMonitorSampler {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn sample(
        &mut self,
        host: &Host,
        options: &crate::SshOptions,
        askpass: Option<&AskpassSecret>,
    ) -> Result<(ResourceSample, Vec<RemoteProcess>)> {
        let (sample, procs, counters) =
            sample_remote_resources(host, options, askpass, self.prev.as_ref())?;
        self.prev = Some(counters);
        Ok((sample, procs))
    }

    pub fn reset(&mut self) {
        self.prev = None;
    }
}

fn now_epoch_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_millis() as u64)
}

const REMOTE_PROBE_SCRIPT: &str = concat!(
    "printf '===OS===\\n'; uname -s; ",
    "if [ -r /proc/stat ]; then ",
    "printf '===STAT===\\n'; head -n 1 /proc/stat; ",
    "printf '===MEM===\\n'; cat /proc/meminfo; ",
    "printf '===NET===\\n'; cat /proc/net/dev; ",
    "printf '===DISK===\\n'; cat /proc/diskstats 2>/dev/null || true; ",
    "printf '===DF===\\n'; df -kP / 2>/dev/null || df -k /; ",
    "printf '===PS===\\n'; ps -eo pid=,user=,pcpu=,pmem=,rss=,args= --sort=-pcpu 2>/dev/null | head -n 64 || ",
    "ps -eo pid=,user=,pcpu=,pmem=,rss=,args= 2>/dev/null | head -n 64 || true; ",
    "else ",
    "printf '===BSD_SYS===\\n'; sysctl -n vm.loadavg hw.ncpu hw.memsize 2>/dev/null || true; ",
    "printf '===VMSTAT===\\n'; vm_stat 2>/dev/null || true; ",
    "printf '===DF===\\n'; df -k / 2>/dev/null || true; ",
    "printf '===PS===\\n'; ps -eo pid=,user=,%cpu=,%mem=,rss=,command= -r 2>/dev/null | head -n 64 || ",
    "ps -eo pid=,user=,pcpu=,pmem=,rss=,args= 2>/dev/null | head -n 64 || true; ",
    "fi"
);

pub fn sample_remote_resources(
    host: &Host,
    options: &crate::SshOptions,
    askpass: Option<&AskpassSecret>,
    prev: Option<&RemoteCounters>,
) -> Result<(ResourceSample, Vec<RemoteProcess>, RemoteCounters)> {
    let output = run_remote_exec(host, options, askpass, REMOTE_PROBE_SCRIPT)?;
    parse_remote_resources(&output, prev, now_epoch_ms())
}

pub fn kill_remote_process(
    host: &Host,
    options: &crate::SshOptions,
    askpass: Option<&AskpassSecret>,
    pid: u32,
    signal: RemoteSignal,
) -> Result<()> {
    ensure!(pid > 0, "Remote PID must be positive");
    let command = format!("kill {} {}", signal.as_flag(), pid);
    run_remote_exec(host, options, askpass, &command)?;
    Ok(())
}

fn run_remote_exec(
    host: &Host,
    options: &crate::SshOptions,
    askpass: Option<&AskpassSecret>,
    remote_command: &str,
) -> Result<String> {
    let askpass_enabled = askpass.is_some();
    let _policy = jump_policy_with_askpass(host, Mode::Exec, options, askpass_enabled)?;
    let _jump_proxy = JumpProxySetup::prepare(host, Mode::Exec, options, askpass_enabled)?;
    let mut args = connection_args_with_proxy(
        host,
        Mode::Exec,
        _policy.as_deref(),
        askpass_enabled,
        _jump_proxy
            .as_ref()
            .map(JumpProxySetup::proxy_command_option),
    )?;
    options.apply(&mut args)?;
    args.push(remote_command.into());

    let (mut command, _askpass_session) =
        batch_command_with_askpass("ssh", askpass, Some(&host.address))?;
    if let Some(proxy) = &_jump_proxy {
        proxy.apply_to_command(&mut command);
    }
    command
        .args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());

    let mut child = OwnedChild::spawn(&mut command)
        .context("Start SSH monitor command; OpenSSH ssh must be installed")?;
    let mut stdout = Capture::start(
        child.child_mut().stdout.take().context("Open SSH stdout")?,
        MAX_MONITOR_OUTPUT_BYTES,
    )?;
    let stderr = Capture::start(
        child.child_mut().stderr.take().context("Open SSH stderr")?,
        64 * 1024,
    )?;

    let start = Instant::now();
    let status = loop {
        if let Some(status) = child.poll()?
            && stdout.is_finished()
            && stderr.is_finished()
        {
            break status;
        }
        if start.elapsed() >= REMOTE_MONITOR_TIMEOUT {
            let _ = child.stop();
            bail!(
                "Remote SSH command timed out after {:?}: {}",
                REMOTE_MONITOR_TIMEOUT,
                stderr.text()
            );
        }
        thread::sleep(Duration::from_millis(15));
    };

    ensure!(
        status.success(),
        "Remote SSH command failed ({status}): {}",
        stderr.text()
    );
    let bytes = stdout.finish()?;
    Ok(String::from_utf8_lossy(&bytes).into_owned())
}

pub fn parse_remote_resources(
    output: &str,
    prev: Option<&RemoteCounters>,
    now_ms: u64,
) -> Result<(ResourceSample, Vec<RemoteProcess>, RemoteCounters)> {
    let sections = split_sections(output);
    let mut sample = ResourceSample {
        timestamp_ms: now_ms,
        ..ResourceSample::default()
    };
    let mut counters = RemoteCounters {
        timestamp_ms: now_ms,
        ..RemoteCounters::default()
    };

    let elapsed_secs = prev
        .and_then(|p| now_ms.checked_sub(p.timestamp_ms))
        .filter(|&ms| ms > 0)
        .map(|ms| ms as f64 / 1000.0);

    if let Some(stat) = sections.get("STAT")
        && let Some((total, idle)) = parse_proc_stat(stat)
    {
        counters.cpu_total_jiffies = total;
        counters.cpu_idle_jiffies = idle;
        if let Some(prev) = prev {
            let total_delta = total.saturating_sub(prev.cpu_total_jiffies);
            let idle_delta = idle.saturating_sub(prev.cpu_idle_jiffies);
            if total_delta > 0 {
                let busy = total_delta.saturating_sub(idle_delta);
                sample.cpu_percent = ((busy as f64 / total_delta as f64) * 100.0) as f32;
            }
        }
    }

    if let Some(mem) = sections.get("MEM") {
        let (mem_used, mem_total, swap_used, swap_total) = parse_proc_meminfo(mem);
        sample.mem_used_bytes = mem_used;
        sample.mem_total_bytes = mem_total;
        sample.swap_used_bytes = swap_used;
        sample.swap_total_bytes = swap_total;
    } else if let Some(bsd_sys) = sections.get("BSD_SYS") {
        let (mem_used, mem_total, load_pct) =
            parse_bsd_fallback(bsd_sys, sections.get("VMSTAT").copied().unwrap_or(""));
        sample.mem_used_bytes = mem_used;
        sample.mem_total_bytes = mem_total;
        if sample.cpu_percent == 0.0 {
            sample.cpu_percent = load_pct;
        }
    }

    if let Some(net) = sections.get("NET") {
        let (rx, tx) = parse_proc_net_dev(net);
        counters.net_rx_bytes = rx;
        counters.net_tx_bytes = tx;
        if let (Some(prev), Some(dt)) = (prev, elapsed_secs) {
            sample.net_rx_bytes_per_sec = (rx.saturating_sub(prev.net_rx_bytes) as f64 / dt) as u64;
            sample.net_tx_bytes_per_sec = (tx.saturating_sub(prev.net_tx_bytes) as f64 / dt) as u64;
        }
    }

    if let Some(disk) = sections.get("DISK") {
        let (read_bytes, write_bytes) = parse_proc_diskstats(disk);
        counters.disk_read_bytes = read_bytes;
        counters.disk_write_bytes = write_bytes;
        if let (Some(prev), Some(dt)) = (prev, elapsed_secs) {
            sample.disk_read_bytes_per_sec =
                (read_bytes.saturating_sub(prev.disk_read_bytes) as f64 / dt) as u64;
            sample.disk_write_bytes_per_sec =
                (write_bytes.saturating_sub(prev.disk_write_bytes) as f64 / dt) as u64;
        }
    }

    if let Some(df) = sections.get("DF") {
        let (used, total) = parse_df_k(df);
        sample.disk_used_bytes = used;
        sample.disk_total_bytes = total;
    }

    let processes = sections
        .get("PS")
        .map(|ps| parse_ps_output(ps))
        .unwrap_or_default();

    // If Linux `/proc/stat` didn't have a previous sample yet, approximate from ps sum as initial hint?
    // Keep rate-based CPU accurate once 2nd sample arrives (0.0 on 1st sample if no prev).
    Ok((sample, processes, counters))
}

fn split_sections(output: &str) -> std::collections::HashMap<&str, &str> {
    let mut map = std::collections::HashMap::new();
    let mut current_name: Option<&str> = None;
    let mut current_start = 0usize;
    let mut offset = 0usize;

    for raw_line in output.split_inclusive('\n') {
        let line = raw_line.trim_end_matches(['\r', '\n']);
        if let Some(tag) = line.strip_prefix("===").and_then(|s| s.strip_suffix("===")) {
            if let Some(name) = current_name {
                map.insert(name, &output[current_start..offset]);
            }
            current_name = Some(tag);
            current_start = offset + raw_line.len();
        }
        offset += raw_line.len();
    }
    if let Some(name) = current_name
        && current_start <= output.len()
    {
        map.insert(name, &output[current_start..]);
    }
    map
}

fn parse_proc_stat(section: &str) -> Option<(u64, u64)> {
    for line in section.lines() {
        let trimmed = line.trim();
        if let Some(rest) = trimmed.strip_prefix("cpu ") {
            let nums: Vec<u64> = rest
                .split_whitespace()
                .filter_map(|t| t.parse::<u64>().ok())
                .collect();
            if nums.len() >= 4 {
                let idle = nums[3].saturating_add(*nums.get(4).unwrap_or(&0));
                let total: u64 = nums.iter().take(8).copied().sum();
                return Some((total, idle));
            }
        }
    }
    None
}

fn parse_proc_meminfo(section: &str) -> (u64, u64, u64, u64) {
    let mut mem_total_kb = 0u64;
    let mut mem_free_kb = 0u64;
    let mut mem_available_kb = None;
    let mut buffers_kb = 0u64;
    let mut cached_kb = 0u64;
    let mut swap_total_kb = 0u64;
    let mut swap_free_kb = 0u64;

    for line in section.lines() {
        let Some((key, rest)) = line.split_once(':') else {
            continue;
        };
        let value = rest
            .split_whitespace()
            .next()
            .and_then(|v| v.parse::<u64>().ok())
            .unwrap_or(0);
        match key.trim() {
            "MemTotal" => mem_total_kb = value,
            "MemFree" => mem_free_kb = value,
            "MemAvailable" => mem_available_kb = Some(value),
            "Buffers" => buffers_kb = value,
            "Cached" => cached_kb = value,
            "SwapTotal" => swap_total_kb = value,
            "SwapFree" => swap_free_kb = value,
            _ => {}
        }
    }
    let avail_kb = mem_available_kb.unwrap_or_else(|| {
        mem_free_kb
            .saturating_add(buffers_kb)
            .saturating_add(cached_kb)
    });
    let mem_used_kb = mem_total_kb.saturating_sub(avail_kb);
    let swap_used_kb = swap_total_kb.saturating_sub(swap_free_kb);
    (
        mem_used_kb.saturating_mul(1024),
        mem_total_kb.saturating_mul(1024),
        swap_used_kb.saturating_mul(1024),
        swap_total_kb.saturating_mul(1024),
    )
}

fn parse_bsd_fallback(bsd_sys: &str, vmstat: &str) -> (u64, u64, f32) {
    let mut load_1m = 0.0f32;
    let mut ncpu = 1.0f32;
    let mut mem_total = 0u64;
    for line in bsd_sys.lines() {
        let trimmed = line.trim();
        if trimmed.starts_with('{') {
            let inner = trimmed.trim_matches(|c| c == '{' || c == '}');
            if let Some(first) = inner.split_whitespace().next() {
                load_1m = first.parse::<f32>().unwrap_or(0.0);
            }
        } else if let Ok(v) = trimmed.parse::<u64>() {
            if v <= 1024 {
                ncpu = (v as f32).max(1.0);
            } else {
                mem_total = v;
            }
        }
    }
    let mut page_size = 4096u64;
    let mut active_pages = 0u64;
    let mut wired_pages = 0u64;
    for line in vmstat.lines() {
        if let Some(idx) = line.find("page size of ") {
            if let Some(num) = line[idx + 13..].split_whitespace().next() {
                page_size = num.parse().unwrap_or(4096);
            }
        } else if let Some((k, v)) = line.split_once(':') {
            let pages = v.trim().trim_end_matches('.').parse::<u64>().unwrap_or(0);
            match k.trim() {
                "Pages active" => active_pages = pages,
                "Pages wired down" => wired_pages = pages,
                _ => {}
            }
        }
    }
    let mem_used = active_pages
        .saturating_add(wired_pages)
        .saturating_mul(page_size)
        .min(mem_total);
    let cpu_pct = ((load_1m / ncpu) * 100.0).clamp(0.0, 100.0);
    (mem_used, mem_total, cpu_pct)
}

fn parse_proc_net_dev(section: &str) -> (u64, u64) {
    let mut rx_total = 0u64;
    let mut tx_total = 0u64;
    for line in section.lines() {
        let Some((iface, stats)) = line.split_once(':') else {
            continue;
        };
        let iface = iface.trim();
        if iface == "lo" || iface.is_empty() {
            continue;
        }
        let cols: Vec<u64> = stats
            .split_whitespace()
            .filter_map(|s| s.parse::<u64>().ok())
            .collect();
        if cols.len() >= 9 {
            rx_total = rx_total.saturating_add(cols[0]);
            tx_total = tx_total.saturating_add(cols[8]);
        }
    }
    (rx_total, tx_total)
}

fn is_whole_block_device(name: &str) -> bool {
    if name.starts_with("loop") || name.starts_with("ram") || name.starts_with("sr") {
        return false;
    }
    if name.starts_with("nvme") || name.starts_with("mmcblk") {
        // Whole device is nvme0n1 or mmcblk0; partitions end with p<digits>.
        return !name
            .rsplit_once('p')
            .is_some_and(|(_, tail)| !tail.is_empty() && tail.bytes().all(|b| b.is_ascii_digit()));
    }
    if name.starts_with("sd")
        || name.starts_with("vd")
        || name.starts_with("xvd")
        || name.starts_with("hd")
    {
        return !name.bytes().last().is_some_and(|b| b.is_ascii_digit());
    }
    false
}

fn parse_proc_diskstats(section: &str) -> (u64, u64) {
    let mut read_sectors = 0u64;
    let mut write_sectors = 0u64;
    for line in section.lines() {
        let cols: Vec<&str> = line.split_whitespace().collect();
        if cols.len() < 10 {
            continue;
        }
        if !is_whole_block_device(cols[2]) {
            continue;
        }
        let r = cols[5].parse::<u64>().unwrap_or(0);
        let w = cols[9].parse::<u64>().unwrap_or(0);
        read_sectors = read_sectors.saturating_add(r);
        write_sectors = write_sectors.saturating_add(w);
    }
    (
        read_sectors.saturating_mul(512),
        write_sectors.saturating_mul(512),
    )
}

fn parse_df_k(section: &str) -> (u64, u64) {
    for line in section.lines().skip(1) {
        let cols: Vec<&str> = line.split_whitespace().collect();
        if cols.len() >= 4
            && let (Ok(total_k), Ok(used_k)) = (cols[1].parse::<u64>(), cols[2].parse::<u64>())
        {
            return (used_k.saturating_mul(1024), total_k.saturating_mul(1024));
        }
    }
    (0, 0)
}

pub fn parse_ps_output(section: &str) -> Vec<RemoteProcess> {
    let mut processes = Vec::new();
    for line in section.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let mut parts = trimmed.split_whitespace();
        let Some(pid_str) = parts.next() else {
            continue;
        };
        let Ok(pid) = pid_str.parse::<u32>() else {
            // Header line like "PID USER %CPU ..."
            continue;
        };
        let Some(user) = parts.next() else {
            continue;
        };
        let Some(cpu_str) = parts.next() else {
            continue;
        };
        let Some(mem_str) = parts.next() else {
            continue;
        };
        let Some(rss_str) = parts.next() else {
            continue;
        };
        let cpu_percent = cpu_str.parse::<f32>().unwrap_or(0.0);
        let mem_percent = mem_str.parse::<f32>().unwrap_or(0.0);
        let rss_kb = rss_str.parse::<u64>().unwrap_or(0);
        let command = parts.collect::<Vec<_>>().join(" ");
        processes.push(RemoteProcess {
            pid,
            user: user.to_owned(),
            cpu_percent,
            mem_percent,
            rss_kb,
            command,
        });
    }
    processes.sort_by(|a, b| {
        b.cpu_percent
            .partial_cmp(&a.cpu_percent)
            .unwrap_or(std::cmp::Ordering::Equal)
            .then_with(|| b.rss_kb.cmp(&a.rss_kb))
    });
    processes
}

const UNSUPPORTED_LOCAL_MONITOR_MSG: &str = "Local system resource monitoring is not yet supported on macOS / non-Linux Unix; remote Linux SSH host monitoring remains available.";

/// Local system resource sampler tracking deltas across samples.
pub struct LocalMonitorSampler {
    #[cfg(windows)]
    inner: windows_impl::WindowsLocalSampler,
    #[cfg(target_os = "linux")]
    prev: Option<RemoteCounters>,
}

impl LocalMonitorSampler {
    pub fn new() -> Self {
        Self {
            #[cfg(windows)]
            inner: windows_impl::WindowsLocalSampler::new(),
            #[cfg(target_os = "linux")]
            prev: None,
        }
    }

    pub fn is_supported_on_current_platform() -> bool {
        cfg!(any(windows, target_os = "linux"))
    }

    pub fn unsupported_platform_message() -> &'static str {
        UNSUPPORTED_LOCAL_MONITOR_MSG
    }

    pub fn sample(&mut self) -> Result<ResourceSample> {
        #[cfg(windows)]
        {
            self.inner.sample()
        }
        #[cfg(target_os = "linux")]
        {
            let stat = std::fs::read_to_string("/proc/stat").unwrap_or_default();
            let mem = std::fs::read_to_string("/proc/meminfo").unwrap_or_default();
            let net = std::fs::read_to_string("/proc/net/dev").unwrap_or_default();
            let disk = std::fs::read_to_string("/proc/diskstats").unwrap_or_default();
            let combined = format!(
                "===STAT===\n{stat}\n===MEM===\n{mem}\n===NET===\n{net}\n===DISK===\n{disk}\n"
            );
            let (sample, _, counters) =
                parse_remote_resources(&combined, self.prev.as_ref(), now_epoch_ms())?;
            self.prev = Some(counters);
            Ok(sample)
        }
        #[cfg(not(any(windows, target_os = "linux")))]
        {
            anyhow::bail!("{UNSUPPORTED_LOCAL_MONITOR_MSG}")
        }
    }
}

impl Default for LocalMonitorSampler {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(windows)]
mod windows_impl {
    use super::{ResourceSample, now_epoch_ms};
    use anyhow::{Context, Result};
    use std::ffi::c_void;
    use std::mem::{size_of, zeroed};
    use std::os::windows::ffi::OsStrExt;

    #[repr(C)]
    #[derive(Clone, Copy, Default)]
    struct FileTime {
        dw_low_date_time: u32,
        dw_high_date_time: u32,
    }

    impl FileTime {
        fn as_u64(self) -> u64 {
            (u64::from(self.dw_high_date_time) << 32) | u64::from(self.dw_low_date_time)
        }
    }

    #[repr(C)]
    struct MemoryStatusEx {
        dw_length: u32,
        dw_memory_load: u32,
        ull_total_phys: u64,
        ull_avail_phys: u64,
        ull_total_page_file: u64,
        ull_avail_page_file: u64,
        ull_total_virtual: u64,
        ull_avail_virtual: u64,
        ull_avail_extended_virtual: u64,
    }

    #[repr(C)]
    union PdhFmtValueUnion {
        long_value: i32,
        double_value: f64,
        large_value: i64,
    }

    #[repr(C)]
    struct PdhFmtCounterValue {
        c_status: u32,
        value: PdhFmtValueUnion,
    }

    #[repr(C)]
    struct PdhFmtCounterValueItemW {
        sz_name: *mut u16,
        fmt_value: PdhFmtCounterValue,
    }

    const PDH_FMT_DOUBLE: u32 = 0x0000_0200;
    const PDH_MORE_DATA: u32 = 0x8000_07D2;

    #[link(name = "kernel32")]
    unsafe extern "system" {
        fn GetSystemTimes(
            lp_idle_time: *mut FileTime,
            lp_kernel_time: *mut FileTime,
            lp_user_time: *mut FileTime,
        ) -> i32;
        fn GlobalMemoryStatusEx(lp_buffer: *mut MemoryStatusEx) -> i32;
        fn GetDiskFreeSpaceExW(
            lp_directory_name: *const u16,
            lp_free_bytes_available_to_caller: *mut u64,
            lp_total_number_of_bytes: *mut u64,
            lp_total_number_of_free_bytes: *mut u64,
        ) -> i32;
    }

    #[link(name = "pdh")]
    unsafe extern "system" {
        fn PdhOpenQueryW(
            sz_data_source: *const u16,
            dw_user_data: usize,
            ph_query: *mut *mut c_void,
        ) -> u32;
        fn PdhAddEnglishCounterW(
            h_query: *mut c_void,
            sz_full_counter_path: *const u16,
            dw_user_data: usize,
            ph_counter: *mut *mut c_void,
        ) -> u32;
        fn PdhCollectQueryData(h_query: *mut c_void) -> u32;
        fn PdhGetFormattedCounterValue(
            h_counter: *mut c_void,
            dw_format: u32,
            lpdw_type: *mut u32,
            p_value: *mut PdhFmtCounterValue,
        ) -> u32;
        fn PdhGetFormattedCounterArrayW(
            h_counter: *mut c_void,
            dw_format: u32,
            lpdw_buffer_size: *mut u32,
            lpdw_item_count: *mut u32,
            item_buffer: *mut PdhFmtCounterValueItemW,
        ) -> u32;
        fn PdhCloseQuery(h_query: *mut c_void) -> u32;
    }

    struct PdhSampler {
        query: *mut c_void,
        disk_read: *mut c_void,
        disk_write: *mut c_void,
        net_rx: *mut c_void,
        net_tx: *mut c_void,
        has_baseline: bool,
    }

    // SAFETY: PdhSampler owns its PDH query handle and is only mutated via &mut self.
    unsafe impl Send for PdhSampler {}

    impl PdhSampler {
        fn try_new() -> Option<Self> {
            let mut query: *mut c_void = std::ptr::null_mut();
            // SAFETY: null data source opens real-time performance query.
            if unsafe { PdhOpenQueryW(std::ptr::null(), 0, &mut query) } != 0 || query.is_null() {
                return None;
            }
            let disk_read = add_counter(query, "\\PhysicalDisk(_Total)\\Disk Read Bytes/sec");
            let disk_write = add_counter(query, "\\PhysicalDisk(_Total)\\Disk Write Bytes/sec");
            let net_rx = add_counter(query, "\\Network Interface(*)\\Bytes Received/sec");
            let net_tx = add_counter(query, "\\Network Interface(*)\\Bytes Sent/sec");
            // Prime first PDH sample so next call yields valid rate values.
            // SAFETY: query is valid until PdhCloseQuery.
            let has_baseline = unsafe { PdhCollectQueryData(query) } == 0;
            Some(Self {
                query,
                disk_read,
                disk_write,
                net_rx,
                net_tx,
                has_baseline,
            })
        }

        fn collect(&mut self) -> (u64, u64, u64, u64) {
            // SAFETY: self.query is non-null and owned by self.
            if unsafe { PdhCollectQueryData(self.query) } != 0 {
                return (0, 0, 0, 0);
            }
            if !self.has_baseline {
                self.has_baseline = true;
                return (0, 0, 0, 0);
            }
            (
                read_scalar(self.disk_read),
                read_scalar(self.disk_write),
                read_net_sum(self.net_rx),
                read_net_sum(self.net_tx),
            )
        }
    }

    impl Drop for PdhSampler {
        fn drop(&mut self) {
            if !self.query.is_null() {
                // SAFETY: self.query was created by PdhOpenQueryW and not closed yet.
                unsafe { PdhCloseQuery(self.query) };
                self.query = std::ptr::null_mut();
            }
        }
    }

    fn to_wide(s: &str) -> Vec<u16> {
        std::ffi::OsStr::new(s)
            .encode_wide()
            .chain(std::iter::once(0))
            .collect()
    }

    fn add_counter(query: *mut c_void, path: &str) -> *mut c_void {
        let wide = to_wide(path);
        let mut handle: *mut c_void = std::ptr::null_mut();
        // SAFETY: query and null-terminated wide counter path are valid.
        let status = unsafe { PdhAddEnglishCounterW(query, wide.as_ptr(), 0, &mut handle) };
        if status == 0 {
            handle
        } else {
            std::ptr::null_mut()
        }
    }

    fn read_scalar(counter: *mut c_void) -> u64 {
        if counter.is_null() {
            return 0;
        }
        // SAFETY: PdhFmtCounterValue is a plain C struct.
        let mut val: PdhFmtCounterValue = unsafe { zeroed() };
        // SAFETY: counter belongs to the live query.
        let status = unsafe {
            PdhGetFormattedCounterValue(counter, PDH_FMT_DOUBLE, std::ptr::null_mut(), &mut val)
        };
        if status == 0 && val.c_status == 0 {
            // SAFETY: PDH_FMT_DOUBLE populates double_value.
            let num = unsafe { val.value.double_value };
            if num.is_finite() && num >= 0.0 {
                return num as u64;
            }
        }
        0
    }

    fn read_net_sum(counter: *mut c_void) -> u64 {
        if counter.is_null() {
            return 0;
        }
        let mut buf_size = 0u32;
        let mut count = 0u32;
        // SAFETY: probing required buffer size with null item buffer.
        let status = unsafe {
            PdhGetFormattedCounterArrayW(
                counter,
                PDH_FMT_DOUBLE,
                &mut buf_size,
                &mut count,
                std::ptr::null_mut(),
            )
        };
        if status != PDH_MORE_DATA || buf_size == 0 {
            return 0;
        }
        let word_len = (buf_size as usize).div_ceil(size_of::<u64>());
        let mut storage = vec![0u64; word_len];
        let items_ptr = storage.as_mut_ptr().cast::<PdhFmtCounterValueItemW>();
        // SAFETY: storage is 8-byte aligned and at least buf_size bytes long.
        let status = unsafe {
            PdhGetFormattedCounterArrayW(
                counter,
                PDH_FMT_DOUBLE,
                &mut buf_size,
                &mut count,
                items_ptr,
            )
        };
        if status != 0 {
            return 0;
        }
        let mut sum = 0.0f64;
        // SAFETY: PdhGetFormattedCounterArrayW populated `count` valid items inside storage.
        let items = unsafe { std::slice::from_raw_parts(items_ptr, count as usize) };
        for item in items {
            if item.fmt_value.c_status != 0 {
                continue;
            }
            if !item.sz_name.is_null() {
                let name = wide_ptr_to_string(item.sz_name);
                let lower = name.to_ascii_lowercase();
                if lower.contains("loopback") {
                    continue;
                }
            }
            // SAFETY: PDH_FMT_DOUBLE populates double_value.
            let num = unsafe { item.fmt_value.value.double_value };
            if num.is_finite() && num > 0.0 {
                sum += num;
            }
        }
        sum as u64
    }

    fn wide_ptr_to_string(ptr: *const u16) -> String {
        let mut len = 0usize;
        // SAFETY: sz_name from PDH is null-terminated within the buffer.
        while unsafe { *ptr.add(len) } != 0 {
            len += 1;
            if len > 512 {
                break;
            }
        }
        // SAFETY: slice covers `len` initialized UTF-16 code units.
        let slice = unsafe { std::slice::from_raw_parts(ptr, len) };
        String::from_utf16_lossy(slice)
    }

    pub(super) struct WindowsLocalSampler {
        prev_cpu: Option<(u64, u64, u64)>,
        pdh: Option<PdhSampler>,
    }

    impl WindowsLocalSampler {
        pub(super) fn new() -> Self {
            Self {
                prev_cpu: read_cpu_times(),
                pdh: PdhSampler::try_new(),
            }
        }

        pub(super) fn sample(&mut self) -> Result<ResourceSample> {
            let (idle, kernel, user) =
                read_cpu_times().context("Query Windows CPU times via GetSystemTimes")?;
            let cpu_percent = if let Some((prev_idle, prev_kernel, prev_user)) = self.prev_cpu {
                let d_idle = idle.saturating_sub(prev_idle);
                // GetSystemTimes' kernel time includes idle time.
                let d_kernel = kernel.saturating_sub(prev_kernel);
                let d_user = user.saturating_sub(prev_user);
                let total = d_kernel.saturating_add(d_user);
                if total > 0 {
                    let busy = total.saturating_sub(d_idle);
                    ((busy as f64 / total as f64) * 100.0).clamp(0.0, 100.0) as f32
                } else {
                    0.0
                }
            } else {
                0.0
            };
            self.prev_cpu = Some((idle, kernel, user));

            // SAFETY: MemoryStatusEx requires dw_length initialized before call.
            let mut mem: MemoryStatusEx = unsafe { zeroed() };
            mem.dw_length = size_of::<MemoryStatusEx>() as u32;
            if unsafe { GlobalMemoryStatusEx(&mut mem) } == 0 {
                return Err(std::io::Error::last_os_error())
                    .context("Query Windows memory via GlobalMemoryStatusEx");
            }
            let mem_total_bytes = mem.ull_total_phys;
            let mem_used_bytes = mem.ull_total_phys.saturating_sub(mem.ull_avail_phys);
            let swap_total_bytes = mem.ull_total_page_file.saturating_sub(mem.ull_total_phys);
            let commit_used = mem
                .ull_total_page_file
                .saturating_sub(mem.ull_avail_page_file);
            let swap_used_bytes = commit_used
                .saturating_sub(mem_used_bytes)
                .min(swap_total_bytes);

            let (disk_used_bytes, disk_total_bytes) = read_system_disk_usage();
            let (
                disk_read_bytes_per_sec,
                disk_write_bytes_per_sec,
                net_rx_bytes_per_sec,
                net_tx_bytes_per_sec,
            ) = self.pdh.as_mut().map_or((0, 0, 0, 0), PdhSampler::collect);

            Ok(ResourceSample {
                timestamp_ms: now_epoch_ms(),
                cpu_percent,
                mem_used_bytes,
                mem_total_bytes,
                swap_used_bytes,
                swap_total_bytes,
                net_rx_bytes_per_sec,
                net_tx_bytes_per_sec,
                disk_read_bytes_per_sec,
                disk_write_bytes_per_sec,
                disk_used_bytes,
                disk_total_bytes,
            })
        }
    }

    fn read_cpu_times() -> Option<(u64, u64, u64)> {
        let mut idle = FileTime::default();
        let mut kernel = FileTime::default();
        let mut user = FileTime::default();
        // SAFETY: pointers point to valid stack FileTime values.
        if unsafe { GetSystemTimes(&mut idle, &mut kernel, &mut user) } != 0 {
            Some((idle.as_u64(), kernel.as_u64(), user.as_u64()))
        } else {
            None
        }
    }

    fn read_system_disk_usage() -> (u64, u64) {
        let drive = std::env::var("SystemDrive").unwrap_or_else(|_| "C:".into());
        let root = format!("{}\\", drive.trim_end_matches(['\\', '/']));
        let wide = to_wide(&root);
        let mut free_avail = 0u64;
        let mut total = 0u64;
        let mut total_free = 0u64;
        // SAFETY: null-terminated root path and valid u64 pointers.
        if unsafe {
            GetDiskFreeSpaceExW(wide.as_ptr(), &mut free_avail, &mut total, &mut total_free)
        } != 0
        {
            (total.saturating_sub(total_free), total)
        } else {
            (0, 0)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_proc_and_ps_samples_and_computes_rate_deltas() {
        let sample1 = "\
===OS===
Linux
===STAT===
cpu  1000 100 500 8000 400 0 0 0 0 0
===MEM===
MemTotal:       16384000 kB
MemFree:         2000000 kB
MemAvailable:    8192000 kB
Buffers:          500000 kB
Cached:          4000000 kB
SwapTotal:       4096000 kB
SwapFree:        3072000 kB
===NET===
Inter-|   Receive                                                |  Transmit
 face |bytes    packets errs drop fifo frame compressed multicast|bytes    packets errs drop fifo colls carrier compressed
    lo: 123456 100 0 0 0 0 0 0 123456 100 0 0 0 0 0 0
  eth0: 1000000 1000 0 0 0 0 0 0 500000 800 0 0 0 0 0 0
===DISK===
   8       0 sda 100 0 2000 50 50 0 1000 20 0 10 70
   8       1 sda1 100 0 2000 50 50 0 1000 20 0 10 70
 259       0 nvme0n1 10 0 400 5 20 0 200 5 0 5 10
 259       1 nvme0n1p1 10 0 400 5 20 0 200 5 0 5 10
===DF===
Filesystem     1024-blocks     Used Available Capacity Mounted on
/dev/sda1        104857600 41943040  62914560      40% /
===PS===
  PID USER     %CPU %MEM    RSS COMMAND
 1234 root     12.5  3.2  65536 /usr/bin/python3 -m http.server 8080
   42 nginx     0.5  0.8  16384 nginx: worker process
";
        let (s1, procs1, c1) = parse_remote_resources(sample1, None, 10_000).unwrap();
        assert_eq!(s1.mem_total_bytes, 16_384_000 * 1024);
        assert_eq!(s1.mem_used_bytes, (16_384_000 - 8_192_000) * 1024);
        assert_eq!(s1.swap_total_bytes, 4_096_000 * 1024);
        assert_eq!(s1.swap_used_bytes, (4_096_000 - 3_072_000) * 1024);
        assert_eq!(s1.disk_total_bytes, 104_857_600 * 1024);
        assert_eq!(s1.disk_used_bytes, 41_943_040 * 1024);
        assert_eq!(procs1.len(), 2);
        assert_eq!(procs1[0].pid, 1234);
        assert_eq!(procs1[0].command, "/usr/bin/python3 -m http.server 8080");
        assert_eq!(c1.net_rx_bytes, 1_000_000);
        assert_eq!(c1.disk_read_bytes, (2000 + 400) * 512);

        let sample2 = "\
===OS===
Linux
===STAT===
cpu  1500 100 600 8400 400 0 0 0 0 0
===MEM===
MemTotal:       16384000 kB
MemAvailable:    8192000 kB
SwapTotal:       4096000 kB
SwapFree:        3072000 kB
===NET===
    lo: 999999 0 0 0 0 0 0 0 999999 0 0 0 0 0 0 0
  eth0: 1200000 1000 0 0 0 0 0 0 600000 800 0 0 0 0 0 0
===DISK===
   8       0 sda 100 0 2400 50 50 0 1200 20 0 10 70
 259       0 nvme0n1 10 0 400 5 20 0 200 5 0 5 10
===DF===
Filesystem     1024-blocks     Used Available Capacity Mounted on
/dev/sda1        104857600 41943040  62914560      40% /
===PS===
 1234 root     25.0  3.2  65536 /usr/bin/python3 -m http.server 8080
";
        let (s2, _, _) = parse_remote_resources(sample2, Some(&c1), 12_000).unwrap();
        // Total delta = 1000, idle delta = 400 => 60% CPU
        assert!((s2.cpu_percent - 60.0).abs() < 0.1);
        // 200_000 bytes over 2.0s = 100_000 B/s; TX 100_000 / 2.0 = 50_000 B/s
        assert_eq!(s2.net_rx_bytes_per_sec, 100_000);
        assert_eq!(s2.net_tx_bytes_per_sec, 50_000);
        // 400 sectors * 512 / 2s = 102_400 B/s; 200 sectors * 512 / 2s = 51_200 B/s
        assert_eq!(s2.disk_read_bytes_per_sec, 102_400);
        assert_eq!(s2.disk_write_bytes_per_sec, 51_200);
    }

    #[test]
    fn parses_bsd_macos_fallback_without_proc() {
        let mac_output = "\
===OS===
Darwin
===BSD_SYS===
{ 1.50 1.20 1.00 }
8
17179869184
===VMSTAT===
Mach Virtual Memory Statistics: (page size of 16384 bytes)
Pages active:                           200000.
Pages wired down:                       100000.
===DF===
Filesystem 1024-blocks      Used Available Capacity  Mounted on
/dev/disk3s1 482797652  90000000 392797652    19%    /
===PS===
  501 alice 42.3 1.5 102400 /Applications/Test.app/Contents/MacOS/Test
";
        let (sample, procs, _) = parse_remote_resources(mac_output, None, 5_000).unwrap();
        assert_eq!(sample.mem_total_bytes, 17_179_869_184);
        assert_eq!(sample.mem_used_bytes, 300_000 * 16_384);
        assert!((sample.cpu_percent - 18.75).abs() < 0.1);
        assert_eq!(procs.len(), 1);
        assert_eq!(procs[0].pid, 501);
        assert_eq!(procs[0].user, "alice");
    }

    #[test]
    fn m14_local_monitor_platform_support_and_explicit_unsupported_message() {
        assert_eq!(
            LocalMonitorSampler::is_supported_on_current_platform(),
            cfg!(any(windows, target_os = "linux"))
        );
        let msg = LocalMonitorSampler::unsupported_platform_message();
        assert!(msg.contains("macOS"));
        assert!(msg.contains("SSH"));
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn local_monitor_sampler_collects_linux_proc_metrics() {
        let mut sampler = LocalMonitorSampler::new();
        let sample = sampler.sample().unwrap();
        assert!(sample.mem_total_bytes > 0);
    }

    #[cfg(windows)]
    #[test]
    fn local_monitor_sampler_collects_windows_metrics() {
        let mut sampler = LocalMonitorSampler::new();
        std::thread::sleep(Duration::from_millis(50));
        let sample = sampler.sample().unwrap();
        assert!(sample.mem_total_bytes > 0);
        assert!(sample.mem_used_bytes > 0);
        assert!(sample.disk_total_bytes > 0);
        assert!((0.0..=100.0).contains(&sample.cpu_percent));
    }
}
