//! Sole ownership of a spawned process tree: kill and reap never leak descendants.
//!
//! - On Windows, the leader is spawned suspended and attached to a kill-on-close Job Object.
//! - On Unix, `pre_exec` calls `setsid()` so the leader and its descendants share a dedicated
//!   process group (`pgid = child.id()`). POSIX boundary: if a descendant explicitly calls
//!   `setsid()` or `setpgid()` to leave that process group, it detaches from `-pgid` cleanup.

use anyhow::{Context, Result, ensure};
use std::process::{Child, Command, ExitStatus};
use std::thread;
use std::time::{Duration, Instant};

const POLL: Duration = Duration::from_millis(10);
const KILL_TIMEOUT: Duration = Duration::from_secs(3);
#[cfg(unix)]
const UNIX_TERM_GRACE: Duration = Duration::from_millis(150);

pub struct TreeChild {
    child: Child,
    cleaned: bool,
    #[cfg(windows)]
    job: Option<windows_job::Job>,
    #[cfg(unix)]
    pgid: libc::pid_t,
}

impl TreeChild {
    /// Spawns with stdout/stderr/stdin exactly as configured by the caller.
    ///
    /// - On Windows the leader starts suspended inside a kill-on-close job, so
    ///   no descendant can escape ownership before the job assignment lands.
    /// - On Unix `pre_exec` calls `setsid()` to place the leader in a dedicated
    ///   session and process group (`pgid = child.id()`). Note the POSIX boundary:
    ///   any descendant that explicitly calls `setsid()` or `setpgid()` leaves
    ///   this group and is outside `-pgid` cleanup.
    pub fn spawn(command: &mut Command) -> Result<Self> {
        #[cfg(windows)]
        {
            use std::os::windows::process::CommandExt;
            // CREATE_NO_WINDOW | CREATE_SUSPENDED
            command.creation_flags(0x0800_0000 | 0x0000_0004);
        }
        #[cfg(unix)]
        {
            use std::os::unix::process::CommandExt;
            // SAFETY: pre_exec runs in the forked child right before exec; setsid()
            // is async-signal-safe and isolates the child into its own session/process group.
            unsafe {
                command.pre_exec(|| {
                    if libc::setsid() == -1 {
                        return Err(std::io::Error::last_os_error());
                    }
                    Ok(())
                });
            }
        }
        #[cfg_attr(not(windows), allow(unused_mut))]
        let mut child = command.spawn().context("Could not spawn owned process")?;
        #[cfg(windows)]
        {
            let attempt = windows_job::Job::attach(&child)
                .and_then(|job| windows_job::resume_leader(&child).map(|()| job));
            match attempt {
                Ok(job) => Ok(Self {
                    child,
                    cleaned: false,
                    job: Some(job),
                }),
                Err(error) => {
                    // Fail closed: never leave an unowned running process.
                    let _ = child.kill();
                    let _ = child.wait();
                    Err(error)
                }
            }
        }
        #[cfg(unix)]
        {
            let pgid = match libc::pid_t::try_from(child.id()) {
                Ok(pgid) if pgid > 0 => pgid,
                _ => {
                    let _ = child.kill();
                    let _ = child.wait();
                    anyhow::bail!("Owned child PID {} exceeds valid pid_t range", child.id());
                }
            };
            Ok(Self {
                child,
                cleaned: false,
                pgid,
            })
        }
        #[cfg(not(any(windows, unix)))]
        Ok(Self {
            child,
            cleaned: false,
        })
    }

    pub fn child_mut(&mut self) -> &mut Child {
        &mut self.child
    }

    pub fn id(&self) -> u32 {
        self.child.id()
    }

    pub fn try_wait(&mut self) -> Result<Option<ExitStatus>> {
        self.child
            .try_wait()
            .context("Could not query owned process")
    }

    /// 查询进程树累计读写字节数；Windows 下优先聚合整个 Job 内所有子孙进程的 I/O 计数。
    pub fn io_bytes(&self) -> Option<u64> {
        #[cfg(windows)]
        {
            if let Some(bytes) = self.job.as_ref().and_then(windows_job::Job::io_bytes) {
                return Some(bytes);
            }
            use std::os::windows::io::AsRawHandle;
            use windows_sys::Win32::System::Threading::{GetProcessIoCounters, IO_COUNTERS};

            // SAFETY: IO_COUNTERS 仅包含整数字段，零初始化有效。
            let mut counters: IO_COUNTERS = unsafe { std::mem::zeroed() };
            // SAFETY: self.child 在整个生命周期内持有有效进程句柄。
            let ok =
                unsafe { GetProcessIoCounters(self.child.as_raw_handle().cast(), &mut counters) };
            if ok != 0 {
                Some(
                    counters
                        .ReadTransferCount
                        .saturating_add(counters.WriteTransferCount),
                )
            } else {
                None
            }
        }
        #[cfg(target_os = "linux")]
        {
            let text = std::fs::read_to_string(format!("/proc/{}/io", self.child.id())).ok()?;
            let mut rchar = None;
            let mut wchar = None;
            for line in text.lines() {
                if let Some(value) = line.strip_prefix("rchar:") {
                    rchar = value.trim().parse::<u64>().ok();
                } else if let Some(value) = line.strip_prefix("wchar:") {
                    wchar = value.trim().parse::<u64>().ok();
                }
            }
            Some(rchar?.saturating_add(wchar?))
        }
        #[cfg(not(any(windows, target_os = "linux")))]
        {
            None
        }
    }

    /// Idempotent. Terminates the whole owned tree and reaps the leader.
    ///
    /// On Unix, sends `SIGTERM` → brief grace wait → `SIGKILL` to `-pgid` regardless of
    /// whether the leader has already exited, then reaps the leader if needed.
    pub fn kill_tree(&mut self) -> Result<()> {
        if self.cleaned {
            return Ok(());
        }
        let running = self.try_wait()?.is_none();
        #[cfg(windows)]
        let tree = self
            .job
            .as_ref()
            .map_or(Ok(()), windows_job::Job::terminate);
        #[cfg(unix)]
        let mut tree = unix_group::terminate_group(self.pgid, UNIX_TERM_GRACE, &mut self.child);
        #[cfg(unix)]
        if running || self.child.try_wait()?.is_none() {
            let reap =
                wait_bounded(&mut self.child, KILL_TIMEOUT).context("Could not reap owned process");
            if tree.is_ok() {
                tree = reap.map(|_| ());
            }
        }
        #[cfg(not(unix))]
        if running {
            let _ = self.child.kill();
            wait_bounded(&mut self.child, KILL_TIMEOUT).context("Could not reap owned process")?;
        }
        self.cleaned = true;
        #[cfg(any(windows, unix))]
        tree?;
        Ok(())
    }
}

impl Drop for TreeChild {
    fn drop(&mut self) {
        let _ = self.kill_tree();
    }
}

fn wait_bounded(child: &mut Child, timeout: Duration) -> Result<ExitStatus> {
    let deadline = Instant::now() + timeout;
    loop {
        if let Some(status) = child.try_wait().context("Could not query child process")? {
            return Ok(status);
        }
        ensure!(
            Instant::now() < deadline,
            "Process did not exit before cleanup deadline"
        );
        thread::sleep(POLL);
    }
}

#[cfg(unix)]
mod unix_group {
    use super::{KILL_TIMEOUT, POLL};
    use anyhow::{Context, Result, ensure};
    use std::process::Child;
    use std::thread;
    use std::time::{Duration, Instant};

    fn send_group_signal(pgid: libc::pid_t, signal: libc::c_int) -> Result<bool> {
        ensure!(pgid > 0, "Invalid owned process group ID {pgid}");
        // SAFETY: pgid > 0, so `-pgid` targets our dedicated process group rather than
        // special values `0` or `-1`.
        let rc = unsafe { libc::kill(-pgid, signal) };
        if rc == 0 {
            return Ok(true);
        }
        let err = std::io::Error::last_os_error();
        if err.raw_os_error() == Some(libc::ESRCH) {
            return Ok(false);
        }
        Err(err).with_context(|| format!("Signal Unix process group -{pgid} with {signal}"))
    }

    #[cfg(target_os = "linux")]
    fn has_live_non_zombie_member(pgid: libc::pid_t) -> bool {
        let Ok(entries) = std::fs::read_dir("/proc") else {
            return true;
        };
        for entry in entries.flatten() {
            let name = entry.file_name();
            let Some(name_str) = name.to_str() else {
                continue;
            };
            if !name_str.bytes().all(|b| b.is_ascii_digit()) {
                continue;
            }
            let Ok(stat) = std::fs::read_to_string(entry.path().join("stat")) else {
                continue;
            };
            let Some(rest) = stat.rsplit_once(") ").map(|(_, rest)| rest) else {
                continue;
            };
            let mut fields = rest.split_whitespace();
            let Some(state) = fields.next() else {
                continue;
            };
            let _ppid = fields.next();
            let Some(proc_pgrp) = fields.next().and_then(|s| s.parse::<libc::pid_t>().ok()) else {
                continue;
            };
            if proc_pgrp == pgid && !state.starts_with('Z') && !state.starts_with('X') {
                return true;
            }
        }
        false
    }

    fn group_still_active(pgid: libc::pid_t) -> Result<bool> {
        if !send_group_signal(pgid, 0)? {
            return Ok(false);
        }
        #[cfg(target_os = "linux")]
        {
            Ok(has_live_non_zombie_member(pgid))
        }
        #[cfg(not(target_os = "linux"))]
        Ok(true)
    }

    pub(super) fn terminate_group(
        pgid: libc::pid_t,
        grace: Duration,
        child: &mut Child,
    ) -> Result<()> {
        if !send_group_signal(pgid, libc::SIGTERM)? {
            return Ok(());
        }
        let grace_deadline = Instant::now() + grace;
        loop {
            let _ = child.try_wait();
            if !group_still_active(pgid)? {
                return Ok(());
            }
            if Instant::now() >= grace_deadline {
                break;
            }
            thread::sleep(POLL);
        }

        if send_group_signal(pgid, libc::SIGKILL)? {
            let kill_deadline = Instant::now() + KILL_TIMEOUT;
            loop {
                let _ = child.try_wait();
                if !group_still_active(pgid)? {
                    return Ok(());
                }
                ensure!(
                    Instant::now() < kill_deadline,
                    "Unix process group -{pgid} did not exit after SIGKILL"
                );
                thread::sleep(POLL);
            }
        }
        Ok(())
    }
}

#[cfg(windows)]
mod windows_job {
    use anyhow::{Context, Result, ensure};
    use std::{mem::size_of, os::windows::io::AsRawHandle, process::Child};
    use windows_sys::Win32::{
        Foundation::{CloseHandle, HANDLE},
        System::JobObjects::{
            AssignProcessToJobObject, CreateJobObjectW, JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE,
            JOBOBJECT_BASIC_AND_IO_ACCOUNTING_INFORMATION, JOBOBJECT_EXTENDED_LIMIT_INFORMATION,
            JobObjectBasicAndIoAccountingInformation, JobObjectExtendedLimitInformation,
            QueryInformationJobObject, SetInformationJobObject, TerminateJobObject,
        },
    };

    pub(super) struct Job(HANDLE);
    // Owned kernel handle, never concurrently accessed.
    unsafe impl Send for Job {}

    impl Job {
        pub(super) fn attach(child: &Child) -> Result<Self> {
            // SAFETY: valid null optional pointers; the returned handle is owned here.
            let handle = unsafe { CreateJobObjectW(std::ptr::null(), std::ptr::null()) };
            if handle.is_null() {
                return Err(std::io::Error::last_os_error())
                    .context("Could not create process job");
            }
            let job = Self(handle);
            // SAFETY: this Windows C structure is valid when zero initialized.
            let mut limits: JOBOBJECT_EXTENDED_LIMIT_INFORMATION = unsafe { std::mem::zeroed() };
            limits.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;
            // SAFETY: handle is owned; pointer and size describe a live limits structure.
            if unsafe {
                SetInformationJobObject(
                    handle,
                    JobObjectExtendedLimitInformation,
                    (&limits as *const JOBOBJECT_EXTENDED_LIMIT_INFORMATION).cast(),
                    size_of::<JOBOBJECT_EXTENDED_LIMIT_INFORMATION>() as u32,
                )
            } == 0
            {
                return Err(std::io::Error::last_os_error())
                    .context("Could not configure process job");
            }
            // SAFETY: both handles remain live throughout this call.
            if unsafe { AssignProcessToJobObject(handle, child.as_raw_handle().cast()) } == 0 {
                return Err(std::io::Error::last_os_error()).context("Could not own process tree");
            }
            Ok(job)
        }

        pub(super) fn terminate(&self) -> Result<()> {
            // SAFETY: the job handle remains owned until Drop.
            if unsafe { TerminateJobObject(self.0, 1) } == 0 {
                return Err(std::io::Error::last_os_error())
                    .context("Could not terminate process tree");
            }
            Ok(())
        }

        pub(super) fn io_bytes(&self) -> Option<u64> {
            // SAFETY: JOBOBJECT_BASIC_AND_IO_ACCOUNTING_INFORMATION 仅含整型字段，零初始化有效。
            let mut info: JOBOBJECT_BASIC_AND_IO_ACCOUNTING_INFORMATION =
                unsafe { std::mem::zeroed() };
            // SAFETY: self.0 为有效 Job 句柄，指针及长度匹配目标缓冲区。
            let ok = unsafe {
                QueryInformationJobObject(
                    self.0,
                    JobObjectBasicAndIoAccountingInformation,
                    (&mut info as *mut JOBOBJECT_BASIC_AND_IO_ACCOUNTING_INFORMATION).cast(),
                    size_of::<JOBOBJECT_BASIC_AND_IO_ACCOUNTING_INFORMATION>() as u32,
                    std::ptr::null_mut(),
                )
            };
            if ok != 0 {
                Some(
                    info.IoInfo
                        .ReadTransferCount
                        .saturating_add(info.IoInfo.WriteTransferCount),
                )
            } else {
                None
            }
        }
    }

    impl Drop for Job {
        fn drop(&mut self) {
            // SAFETY: this is the unique owner; kill-on-close also covers early returns.
            unsafe {
                CloseHandle(self.0);
            }
        }
    }

    /// A CREATE_SUSPENDED leader has exactly one thread until it is resumed.
    pub(super) fn resume_leader(child: &Child) -> Result<()> {
        use std::mem::zeroed;
        use windows_sys::Win32::Foundation::INVALID_HANDLE_VALUE;
        use windows_sys::Win32::System::Diagnostics::ToolHelp::{
            CreateToolhelp32Snapshot, TH32CS_SNAPTHREAD, THREADENTRY32, Thread32First, Thread32Next,
        };
        use windows_sys::Win32::System::Threading::{
            OpenThread, ResumeThread, THREAD_SUSPEND_RESUME,
        };
        let pid = child.id();
        // SAFETY: snapshot of threads only; handle closed on every path below.
        let snapshot = unsafe { CreateToolhelp32Snapshot(TH32CS_SNAPTHREAD, 0) };
        if snapshot == INVALID_HANDLE_VALUE {
            return Err(std::io::Error::last_os_error())
                .context("Could not snapshot leader threads");
        }
        // SAFETY: this Windows C structure is valid when zero initialized.
        let mut entry: THREADENTRY32 = unsafe { zeroed() };
        entry.dwSize = size_of::<THREADENTRY32>() as u32;
        let mut thread_id = None;
        // SAFETY: snapshot handle is live; entry describes its own size.
        if unsafe { Thread32First(snapshot, &mut entry) } != 0 {
            loop {
                if entry.th32OwnerProcessID == pid {
                    thread_id = Some(entry.th32ThreadID);
                    break;
                }
                // SAFETY: same live snapshot and sized entry.
                if unsafe { Thread32Next(snapshot, &mut entry) } == 0 {
                    break;
                }
            }
        }
        // SAFETY: unique owner of the snapshot handle.
        unsafe { CloseHandle(snapshot) };
        let thread_id = thread_id.context("Suspended leader thread not found")?;
        // SAFETY: thread id belongs to our suspended leader.
        let thread = unsafe { OpenThread(THREAD_SUSPEND_RESUME, 0, thread_id) };
        if thread.is_null() {
            return Err(std::io::Error::last_os_error())
                .context("Could not open suspended leader thread");
        }
        // SAFETY: thread handle is owned here and resumed exactly once.
        let previous = unsafe { ResumeThread(thread) };
        // SAFETY: unique owner of the thread handle.
        unsafe { CloseHandle(thread) };
        ensure!(previous != u32::MAX, "Could not resume owned leader");
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::{BufRead, BufReader, Read};
    use std::process::Stdio;
    use std::sync::mpsc;

    const MARKER: &str = "PROC-TREE-ECHO-4c1d";

    // Only this test executable is run; no shell, network or user program.
    fn fixture(mode: &str) -> Command {
        let mut command = Command::new(std::env::current_exe().unwrap());
        command
            .args([
                "--ignored",
                "--exact",
                "tests::child_fixture",
                "--nocapture",
            ])
            .env("PROC_TREE_TEST_CHILD", mode);
        command
    }

    #[test]
    #[ignore = "native subprocess fixture, invoked explicitly by other tests"]
    fn child_fixture() {
        match std::env::var("PROC_TREE_TEST_CHILD").as_deref() {
            Ok("echo") => {
                println!("{MARKER}");
                std::process::exit(0);
            }
            Ok("tree") => {
                let mut command = fixture("hold");
                command
                    .stdin(Stdio::null())
                    .stdout(Stdio::inherit())
                    .stderr(Stdio::inherit());
                let grandchild = command.spawn().expect("fixture grandchild");
                println!("GRANDCHILD {}", grandchild.id());
                std::process::exit(0);
            }
            #[allow(clippy::zombie_processes)]
            Ok("tree_alive") => {
                #[cfg(unix)]
                let child_mode = "hold_ignore_term";
                #[cfg(not(unix))]
                let child_mode = "hold";
                let mut command = fixture(child_mode);
                command
                    .stdin(Stdio::null())
                    .stdout(Stdio::inherit())
                    .stderr(Stdio::inherit());
                let grandchild = command.spawn().expect("fixture grandchild");
                println!("GRANDCHILD {}", grandchild.id());
                loop {
                    thread::sleep(Duration::from_secs(60));
                }
            }
            #[cfg(unix)]
            Ok("hold_ignore_term") => {
                // SAFETY: 仅在测试夹具子进程中忽略 SIGTERM，用于验证 SIGKILL 兜底升级链路。
                unsafe {
                    libc::signal(libc::SIGTERM, libc::SIG_IGN);
                }
                loop {
                    thread::sleep(Duration::from_secs(60));
                }
            }
            Ok("hold") => loop {
                thread::sleep(Duration::from_secs(60));
            },
            _ => panic!("not a standalone test"),
        }
    }

    fn piped(mode: &str) -> TreeChild {
        let mut command = fixture(mode);
        command
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        TreeChild::spawn(&mut command).unwrap()
    }

    fn exited(child: &mut TreeChild) {
        let deadline = Instant::now() + Duration::from_secs(5);
        while child.try_wait().unwrap().is_none() {
            assert!(Instant::now() < deadline, "leader did not exit");
            thread::sleep(POLL);
        }
    }

    fn eof_within(mut reader: impl Read + Send + 'static, timeout: Duration) -> Vec<u8> {
        let (sender, receiver) = mpsc::channel();
        thread::spawn(move || {
            let mut bytes = Vec::new();
            let result = reader.read_to_end(&mut bytes);
            let _ = sender.send(result.map(|_| bytes));
        });
        receiver
            .recv_timeout(timeout)
            .expect("pipe did not reach EOF")
            .expect("pipe read failed")
    }

    #[test]
    fn spawn_runs_and_reaps_leader() {
        let mut child = piped("echo");
        let stdout = child.child_mut().stdout.take().unwrap();
        let bytes = eof_within(stdout, Duration::from_secs(5));
        assert!(String::from_utf8_lossy(&bytes).contains(MARKER));
        exited(&mut child);
        #[cfg(windows)]
        assert!(child.io_bytes().is_some_and(|total| total > 0));
        assert!(child.try_wait().unwrap().unwrap().success());
        child.kill_tree().unwrap();
        child.kill_tree().unwrap();
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn linux_io_bytes_reads_proc_io_while_child_is_alive() {
        let mut child = piped("hold");
        assert!(child.io_bytes().is_some_and(|total| total > 0));
        child.kill_tree().unwrap();
        child.kill_tree().unwrap();
    }

    #[cfg(windows)]
    fn alive(pid: u32) -> bool {
        use windows_sys::Win32::System::Threading::{
            GetExitCodeProcess, OpenProcess, PROCESS_QUERY_LIMITED_INFORMATION,
        };
        // SAFETY: queried pid comes from our own fixture leader's stdout.
        let handle = unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid) };
        if handle.is_null() {
            return false;
        }
        let mut code = 0u32;
        // SAFETY: handle is owned here and queried for its exit code only.
        let ok = unsafe { GetExitCodeProcess(handle, &mut code) } != 0;
        unsafe { windows_sys::Win32::Foundation::CloseHandle(handle) };
        ok && code == 259 // STILL_ACTIVE
    }

    #[cfg(unix)]
    fn alive(pid: u32) -> bool {
        let Ok(raw_pid) = libc::pid_t::try_from(pid) else {
            return false;
        };
        // SAFETY: kill(..., 0) 仅探测进程是否存在，不发送实际信号。
        let res = unsafe { libc::kill(raw_pid, 0) };
        let exists =
            res == 0 || std::io::Error::last_os_error().raw_os_error() == Some(libc::EPERM);
        if !exists {
            return false;
        }
        #[cfg(target_os = "linux")]
        {
            match std::fs::read_to_string(format!("/proc/{pid}/stat")) {
                Ok(stat) => {
                    if let Some(after_comm) = stat.rsplit_once(") ").map(|(_, rest)| rest)
                        && (after_comm.starts_with('Z') || after_comm.starts_with('X'))
                    {
                        return false;
                    }
                }
                Err(err) if err.kind() == std::io::ErrorKind::NotFound => return false,
                Err(_) => {
                    // 二次探测避免读取 /proc 间隙发生进程退出导致误判。
                    if unsafe { libc::kill(raw_pid, 0) } != 0
                        && std::io::Error::last_os_error().raw_os_error() == Some(libc::ESRCH)
                    {
                        return false;
                    }
                }
            }
        }
        true
    }

    #[cfg(any(windows, unix))]
    fn tree_fixture() -> (TreeChild, u32, std::process::ChildStdout) {
        let mut child = piped("tree");
        let stdout = child.child_mut().stdout.take().unwrap();
        // libtest prints its own banner lines into the same pipe.
        let mut reader = BufReader::new(stdout);
        let pid = (&mut reader)
            .lines()
            .find_map(|line| {
                line.ok()?
                    .trim()
                    .strip_prefix("GRANDCHILD ")
                    .and_then(|pid| pid.parse::<u32>().ok())
            })
            .expect("grandchild pid line");
        exited(&mut child);
        assert!(alive(pid), "grandchild must outlive its leader");
        // The grandchild still holds the inherited pipe write ends; keep the
        // stdout read end alive so its own harness banner cannot break it.
        (child, pid, reader.into_inner())
    }

    #[cfg(any(windows, unix))]
    #[test]
    fn kill_tree_reaps_descendant_and_closes_inherited_pipes() {
        let (mut child, pid, stdout) = tree_fixture();
        let stderr = child.child_mut().stderr.take().unwrap();
        child.kill_tree().unwrap();
        assert!(!alive(pid), "descendant survived kill_tree");
        eof_within(stderr, Duration::from_secs(5));
        eof_within(stdout, Duration::from_secs(5));
        child.kill_tree().unwrap();
    }

    #[cfg(any(windows, unix))]
    #[test]
    fn drop_reaps_descendant_after_leader_exits_first() {
        let (mut child, pid, stdout) = tree_fixture();
        let stderr = child.child_mut().stderr.take().unwrap();
        drop(child);
        assert!(!alive(pid), "descendant survived Drop");
        eof_within(stderr, Duration::from_secs(5));
        eof_within(stdout, Duration::from_secs(5));
    }

    #[cfg(unix)]
    #[test]
    fn unix_kill_tree_kills_alive_leader_and_sigterm_ignoring_descendant_idempotently() {
        let mut child = piped("tree_alive");
        let leader_pid = child.id();
        let stdout = child.child_mut().stdout.take().unwrap();
        let stderr = child.child_mut().stderr.take().unwrap();
        let mut reader = BufReader::new(stdout);
        let grandchild_pid = (&mut reader)
            .lines()
            .find_map(|line| {
                line.ok()?
                    .trim()
                    .strip_prefix("GRANDCHILD ")
                    .and_then(|pid| pid.parse::<u32>().ok())
            })
            .expect("grandchild pid line");
        let stdout = reader.into_inner();

        assert!(alive(leader_pid), "leader should still be alive");
        assert!(alive(grandchild_pid), "grandchild should be alive");

        // 验证 leader 确实位于以自身 PID 为组长的专属进程组中。
        // SAFETY: getpgid 仅读取目标进程当前进程组 ID。
        let leader_pgid = unsafe { libc::getpgid(leader_pid as libc::pid_t) };
        assert_eq!(leader_pgid, leader_pid as libc::pid_t);

        child.kill_tree().unwrap();
        assert!(!alive(leader_pid), "leader survived kill_tree");
        assert!(!alive(grandchild_pid), "descendant survived kill_tree");
        eof_within(stderr, Duration::from_secs(5));
        eof_within(stdout, Duration::from_secs(5));

        // 幂等重复调用必须成功。
        child.kill_tree().unwrap();
    }
}
