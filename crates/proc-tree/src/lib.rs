//! Sole ownership of a spawned process tree: kill and reap never leak descendants.

use anyhow::{Context, Result, ensure};
use std::process::{Child, Command, ExitStatus};
use std::thread;
use std::time::{Duration, Instant};

const POLL: Duration = Duration::from_millis(10);
const KILL_TIMEOUT: Duration = Duration::from_secs(3);

pub struct TreeChild {
    child: Child,
    cleaned: bool,
    #[cfg(windows)]
    job: Option<windows_job::Job>,
}

impl TreeChild {
    /// Spawns with stdout/stderr/stdin exactly as configured by the caller.
    /// On Windows the leader starts suspended inside a kill-on-close job, so
    /// no descendant can escape ownership before the job assignment lands.
    pub fn spawn(command: &mut Command) -> Result<Self> {
        #[cfg(windows)]
        {
            use std::os::windows::process::CommandExt;
            // CREATE_NO_WINDOW | CREATE_SUSPENDED
            command.creation_flags(0x0800_0000 | 0x0000_0004);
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
        #[cfg(not(windows))]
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
            let ok = unsafe {
                GetProcessIoCounters(self.child.as_raw_handle().cast(), &mut counters)
            };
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
        if running {
            let _ = self.child.kill();
            wait_bounded(&mut self.child, KILL_TIMEOUT).context("Could not reap owned process")?;
        }
        self.cleaned = true;
        #[cfg(windows)]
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
    #[cfg(windows)]
    use std::io::{BufRead, BufReader};
    use std::io::Read;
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

    #[cfg(windows)]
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

    #[cfg(windows)]
    #[test]
    fn kill_tree_reaps_descendant_and_closes_inherited_pipes() {
        let (mut child, pid, stdout) = tree_fixture();
        let stderr = child.child_mut().stderr.take().unwrap();
        child.kill_tree().unwrap();
        assert!(!alive(pid), "descendant survived kill_tree");
        eof_within(stderr, Duration::from_secs(5));
        eof_within(stdout, Duration::from_secs(5));
    }

    #[cfg(windows)]
    #[test]
    fn drop_reaps_descendant_after_leader_exits_first() {
        let (mut child, pid, stdout) = tree_fixture();
        let stderr = child.child_mut().stderr.take().unwrap();
        drop(child);
        assert!(!alive(pid), "descendant survived Drop");
        eof_within(stderr, Duration::from_secs(5));
        eof_within(stdout, Duration::from_secs(5));
    }
}
