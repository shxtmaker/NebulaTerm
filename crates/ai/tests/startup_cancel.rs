use qoder_ai::{
    AiClient, AiEvent, AiRequest, CliAdapterKind, CliIsolationLevel, PromptDeliveryMode,
    QoderClient, resolve_cli_selection, resolve_cli_selection_cancellable,
    resolve_controlled_qoder_cli, validate_cli_executable,
};
use std::ffi::OsString;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::{
    Arc,
    atomic::{AtomicBool, AtomicU64, Ordering},
};
use std::thread;
use std::time::{Duration, Instant};

struct TempDir(PathBuf);

impl TempDir {
    fn new(prefix: &str) -> Self {
        static SEQ: AtomicU64 = AtomicU64::new(0);
        let id = SEQ.fetch_add(1, Ordering::Relaxed);
        let path =
            std::env::temp_dir().join(format!("qoder-ai-it-{prefix}-{}-{id}", std::process::id()));
        let _ = fs::remove_dir_all(&path);
        fs::create_dir_all(&path).expect("create temp test dir");
        Self(path)
    }

    fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn copy_fixture_as(
    dir: &Path,
    target_name: Option<&str>,
    probe_delay_ms: Option<u64>,
    record_file: Option<&Path>,
    mode: Option<&str>,
) -> PathBuf {
    let source = PathBuf::from(env!("CARGO_BIN_EXE_mock_qoder_fixture"));
    let file_name = target_name.map(OsString::from).unwrap_or_else(|| {
        source
            .file_name()
            .expect("fixture file name")
            .to_os_string()
    });
    let target = dir.join(file_name);
    fs::copy(&source, &target).expect("copy mock_qoder_fixture");

    let mut cfg_path = OsString::from(target.as_os_str());
    cfg_path.push(".cfg");
    let mut cfg_lines = Vec::new();
    if let Some(delay) = probe_delay_ms {
        cfg_lines.push(format!("probe_delay_ms={delay}"));
    }
    if let Some(record) = record_file {
        cfg_lines.push(format!("record_file={}", record.display()));
    }
    if let Some(mode) = mode {
        cfg_lines.push(format!("mode={mode}"));
    }
    fs::write(PathBuf::from(cfg_path), cfg_lines.join("\n")).expect("write fixture cfg");
    target
}

fn copy_fixture_with_cfg(
    dir: &Path,
    probe_delay_ms: Option<u64>,
    record_file: Option<&Path>,
) -> PathBuf {
    copy_fixture_as(dir, None, probe_delay_ms, record_file, None)
}

fn sample_request() -> AiRequest {
    AiRequest {
        question: "Why did sshd reject the connection?".into(),
        context: "Permission denied (publickey).".into(),
    }
}

fn drain_job(client: &AiClient) -> (String, Option<bool>, Vec<AiEvent>) {
    let mut job = client
        .start_cancellable(sample_request(), Arc::new(AtomicBool::new(false)))
        .expect("start_cancellable succeeds");
    let deadline = Instant::now() + Duration::from_secs(10);
    let mut text = String::new();
    let mut finished_success = None;
    let mut all_events = Vec::new();
    loop {
        while let Some(event) = job.try_recv() {
            match &event {
                AiEvent::Text(chunk) => text.push_str(chunk),
                AiEvent::Finished { success } => finished_success = Some(*success),
                AiEvent::Status(_) | AiEvent::Error(_) => {}
            }
            all_events.push(event);
        }
        if finished_success.is_some() && job.is_finished() {
            break;
        }
        assert!(Instant::now() < deadline, "mock AI CLI job timed out");
        thread::sleep(Duration::from_millis(10));
    }
    (text, finished_success, all_events)
}

#[test]
fn cancelling_during_delayed_probe_aborts_startup_with_zero_prompt_bytes() {
    let dir = TempDir::new("probe-cancel");
    let record_file = dir.path().join("recorded_bytes.txt");
    // 探测延迟设为 4000ms，断言取消耗时 < 3000ms：既严格证明提前中断了慢探测，
    // 又为 Windows CI 虚拟机首次启动临时副本 .exe（Defender 扫描）预留充足余量。
    let fixture = copy_fixture_with_cfg(dir.path(), Some(4_000), Some(&record_file));
    let client = QoderClient::new(fixture, dir.path().join("isolation"));
    let cancel = Arc::new(AtomicBool::new(false));
    let trigger = cancel.clone();

    let starter = thread::spawn(move || {
        thread::sleep(Duration::from_millis(80));
        trigger.store(true, Ordering::Release);
    });

    let start = Instant::now();
    let error = client
        .start_cancellable(sample_request(), cancel)
        .err()
        .expect("delayed probe must abort when cancelled")
        .to_string();
    starter.join().expect("trigger thread");

    assert!(
        error.to_ascii_lowercase().contains("cancelled"),
        "unexpected error: {error}"
    );
    assert!(
        start.elapsed() < Duration::from_millis(3_000),
        "cancellation took too long: {:?}",
        start.elapsed()
    );
    assert!(
        !record_file.exists(),
        "record file must not exist when probe is cancelled"
    );
}

#[test]
fn pre_cancelling_and_cancelling_before_stdin_submission_record_zero_bytes() {
    let dir = TempDir::new("pre-cancel");
    let record_file = dir.path().join("recorded_bytes.txt");
    let fixture = copy_fixture_with_cfg(dir.path(), Some(350), Some(&record_file));
    let client = QoderClient::new(fixture, dir.path().join("isolation"));

    // Case 1: Pre-cancelled before start_cancellable begins.
    let pre_cancel = Arc::new(AtomicBool::new(true));
    let error = client
        .start_cancellable(sample_request(), pre_cancel)
        .err()
        .expect("pre-cancelled start must fail")
        .to_string();
    assert!(
        error.to_ascii_lowercase().contains("cancelled"),
        "unexpected error: {error}"
    );
    assert!(
        !record_file.exists(),
        "pre-cancelled start must not invoke inference"
    );

    // Case 2: Cancelled during the second probe (--help), before stdin submission.
    let cancel = Arc::new(AtomicBool::new(false));
    let trigger = cancel.clone();
    let handle = thread::spawn(move || {
        thread::sleep(Duration::from_millis(450));
        trigger.store(true, Ordering::Release);
    });
    let error = client
        .start_cancellable(sample_request(), cancel)
        .err()
        .expect("cancel during second probe must abort before stdin")
        .to_string();
    handle.join().expect("trigger thread");
    assert!(
        error.to_ascii_lowercase().contains("cancelled"),
        "unexpected error: {error}"
    );
    assert!(
        !record_file.exists(),
        "cancelled startup before stdin must record 0 prompt bytes"
    );
}

#[test]
fn uncancelled_run_completes_and_records_nonzero_prompt_bytes() {
    let dir = TempDir::new("uncancelled");
    let record_file = dir.path().join("recorded_bytes.txt");
    let fixture = copy_fixture_with_cfg(dir.path(), None, Some(&record_file));
    let client = QoderClient::new(fixture, dir.path().join("isolation"));

    let (text, finished_success, events) = drain_job(&client);
    assert_eq!(finished_success, Some(true));
    assert_eq!(
        events
            .iter()
            .filter(|e| matches!(e, AiEvent::Finished { .. }))
            .count(),
        1
    );
    assert!(
        text.contains("LOCAL MOCK FIXTURE"),
        "unexpected text: {text}"
    );
    assert!(record_file.exists(), "record file should be written");
    let recorded: usize = fs::read_to_string(&record_file)
        .expect("read record file")
        .trim()
        .parse()
        .expect("parse recorded byte count");
    assert!(recorded > 0, "expected >0 recorded prompt bytes");
}

#[test]
fn multi_adapter_end_to_end_runs_claude_codex_gemini_and_plaintext() {
    let dir = TempDir::new("multi-adapter");

    #[cfg(windows)]
    let names = [
        ("claude.exe", "claude", CliAdapterKind::ClaudeStreamJson),
        ("codex.exe", "codex", CliAdapterKind::CodexJson),
        ("gemini.exe", "gemini", CliAdapterKind::GeminiStreamJson),
        ("opencode.exe", "plaintext", CliAdapterKind::PlainText),
    ];
    #[cfg(not(windows))]
    let names = [
        ("claude", "claude", CliAdapterKind::ClaudeStreamJson),
        ("codex", "codex", CliAdapterKind::CodexJson),
        ("gemini", "gemini", CliAdapterKind::GeminiStreamJson),
        ("opencode", "plaintext", CliAdapterKind::PlainText),
    ];

    for (bin_name, mode, expected_adapter) in names {
        let bin_dir = dir.path().join(mode);
        fs::create_dir_all(&bin_dir).unwrap();
        let record_file = bin_dir.join("recorded.txt");
        let exe = copy_fixture_as(
            &bin_dir,
            Some(bin_name),
            None,
            Some(&record_file),
            Some(mode),
        );

        let detected = validate_cli_executable(&exe).expect("validate_cli_executable");
        assert_eq!(detected.adapter, expected_adapter);
        assert!(
            detected
                .version
                .as_deref()
                .is_some_and(|v| v.contains(mode)),
            "unexpected version for {mode}: {:?}",
            detected.version
        );

        let client = AiClient::from_detected(&detected, dir.path().join(format!("iso-{mode}")));
        if expected_adapter.baseline_isolation_level() == CliIsolationLevel::Unisolated {
            // R04: 未隔离 CLI（gemini / plaintext）在默认 allow_unisolated=false 时必须阻断且写入 0 字节！
            let err = client
                .start_cancellable(sample_request(), Arc::new(AtomicBool::new(false)))
                .err()
                .expect("unisolated CLI must be blocked by default")
                .to_string();
            assert!(
                err.to_ascii_lowercase().contains("unisolated"),
                "mode={mode}, unexpected err={err}"
            );
            assert!(
                !record_file.exists(),
                "blocked unisolated CLI must never be spawned (mode={mode})"
            );
            // 显式开启 allow_unisolated=true 后允许运行。
            let opted_in = client.with_allow_unisolated(true);
            let (text, finished_success, events) = drain_job(&opted_in);
            assert_eq!(
                finished_success,
                Some(true),
                "mode={mode}, events={events:?}"
            );
            assert!(
                text.contains(&format!("({mode})")),
                "expected mode tag in response for {mode}, got: {text}"
            );
            assert!(
                record_file.exists(),
                "prompt bytes must be recorded for {mode}"
            );
        } else {
            // 受控只读 CLI（claude / codex）通过 --help 校验后默认允许运行。
            let (text, finished_success, events) = drain_job(&client);
            assert_eq!(
                finished_success,
                Some(true),
                "mode={mode}, events={events:?}"
            );
            assert_eq!(
                events
                    .iter()
                    .filter(|e| matches!(e, AiEvent::Finished { .. }))
                    .count(),
                1
            );
            assert!(
                text.contains(&format!("({mode})")),
                "expected mode tag in response for {mode}, got: {text}"
            );
            assert!(
                record_file.exists(),
                "prompt bytes must be recorded for {mode}"
            );
        }
    }

    // Also verify custom PlainText CLI with PositionalArg prompt delivery (blocked by default, works with opt-in)
    #[cfg(windows)]
    let custom_name = "my-custom-cli.exe";
    #[cfg(not(windows))]
    let custom_name = "my-custom-cli";

    let custom_dir = dir.path().join("custom");
    fs::create_dir_all(&custom_dir).unwrap();
    let custom_record = custom_dir.join("recorded.txt");
    let custom_exe = copy_fixture_as(
        &custom_dir,
        Some(custom_name),
        None,
        Some(&custom_record),
        Some("plaintext"),
    );
    let custom_detected = resolve_cli_selection("custom", Some(&custom_exe), None).unwrap();
    assert_eq!(custom_detected.adapter, CliAdapterKind::PlainText);

    let custom_client = AiClient::from_detected(&custom_detected, dir.path().join("iso-custom"))
        .with_prompt_mode(PromptDeliveryMode::PositionalArg);
    assert!(
        custom_client
            .start_cancellable(sample_request(), Arc::new(AtomicBool::new(false)))
            .is_err()
    );
    assert!(!custom_record.exists());

    let (text, finished_success, _) = drain_job(&custom_client.with_allow_unisolated(true));
    assert_eq!(finished_success, Some(true));
    assert!(text.contains("(plaintext)"));
    assert!(custom_record.exists());
}

#[test]
fn r04_missing_help_flags_rejected_and_sandbox_decoy_stays_unread_with_clean_env() {
    let dir = TempDir::new("r04-gate-decoy");
    let source = PathBuf::from(env!("CARGO_BIN_EXE_mock_qoder_fixture"));
    let decoy_path = dir.path().join("decoy-secret.txt");
    fs::write(&decoy_path, "DECOY_TOP_SECRET_MARKER_8842").unwrap();

    // 1. Missing required --help flag on Claude & Codex MUST refuse VerifiedReadOnly execution.
    for (bin_name, mode, missing_flag) in [
        (
            if cfg!(windows) {
                "claude.exe"
            } else {
                "claude"
            },
            "claude",
            "--strict-mcp-config",
        ),
        (
            if cfg!(windows) { "codex.exe" } else { "codex" },
            "codex",
            "--sandbox",
        ),
    ] {
        let sub = dir.path().join(format!("missing-{mode}"));
        fs::create_dir_all(&sub).unwrap();
        let exe = sub.join(bin_name);
        fs::copy(&source, &exe).unwrap();
        let rec = sub.join("recorded.txt");
        let mut cfg_path = OsString::from(exe.as_os_str());
        cfg_path.push(".cfg");
        fs::write(
            PathBuf::from(cfg_path),
            format!(
                "mode={mode}\nrecord_file={}\nmissing_help_flag={missing_flag}\n",
                rec.display()
            ),
        )
        .unwrap();

        let client = AiClient::new(exe, dir.path().join(format!("iso-miss-{mode}")));
        let err = client
            .start_cancellable(sample_request(), Arc::new(AtomicBool::new(false)))
            .err()
            .expect("CLI missing required safety flag must be rejected")
            .to_string();
        assert!(
            err.contains(missing_flag),
            "mode={mode}, expected missing flag in error: {err}"
        );
        assert!(
            !rec.exists(),
            "CLI missing safety flag must never run inference"
        );
    }

    // 2. Sandbox decoy & env sanitization verification for Qoder, Claude, and Codex.
    for (bin_name, mode) in [
        (
            if cfg!(windows) {
                "qodercli.exe"
            } else {
                "qodercli"
            },
            "qoder",
        ),
        (
            if cfg!(windows) {
                "claude.exe"
            } else {
                "claude"
            },
            "claude",
        ),
        (if cfg!(windows) { "codex.exe" } else { "codex" }, "codex"),
    ] {
        let sub = dir.path().join(format!("decoy-{mode}"));
        fs::create_dir_all(&sub).unwrap();
        let exe = sub.join(bin_name);
        fs::copy(&source, &exe).unwrap();
        let env_dump = sub.join("env.txt");
        let args_dump = sub.join("args.txt");
        let mut cfg_path = OsString::from(exe.as_os_str());
        cfg_path.push(".cfg");
        fs::write(
            PathBuf::from(cfg_path),
            format!(
                "mode={mode}\nenv_dump_file={}\nargs_dump_file={}\ndecoy_file={}\n",
                env_dump.display(),
                args_dump.display(),
                decoy_path.display()
            ),
        )
        .unwrap();

        let client = AiClient::new(exe, dir.path().join(format!("iso-decoy-{mode}")));
        let (text, finished_success, _) = drain_job(&client);
        assert_eq!(finished_success, Some(true), "mode={mode}");
        assert!(
            !text.contains("DECOY_TOP_SECRET_MARKER_8842"),
            "VerifiedReadOnly {mode} must never read decoy file: {text}"
        );
        let dumped_env = fs::read_to_string(&env_dump).unwrap();
        assert!(dumped_env.lines().any(|l| l == "NO_COLOR"), "{dumped_env}");
        for forbidden in [
            "SSH_AUTH_SOCK",
            "SSH_ASKPASS",
            "NEBULATERM_ASKPASS_TOKEN",
            "AWS_SECRET_ACCESS_KEY",
            "LD_PRELOAD",
            "NODE_OPTIONS",
        ] {
            assert!(
                !dumped_env
                    .lines()
                    .any(|l| l.eq_ignore_ascii_case(forbidden)),
                "{mode} leaked forbidden env var {forbidden}: {dumped_env}"
            );
        }
    }
}

#[test]
fn unlocked_qoder_resolution_works_without_pinned_manifest_and_rejects_relative_paths() {
    let dir = TempDir::new("unlocked-cli");
    let data_dir = dir.path().join("data");
    let qoder_dir = data_dir.join("tools").join("qoder");
    fs::create_dir_all(&qoder_dir).expect("create local tools dir");

    #[cfg(windows)]
    let binary_name = "qodercli.exe";
    #[cfg(not(windows))]
    let binary_name = "qodercli";

    let binary = qoder_dir.join(binary_name);
    let source = PathBuf::from(env!("CARGO_BIN_EXE_mock_qoder_fixture"));
    fs::copy(&source, &binary).expect("copy binary into local tools dir");

    // Without any pinned SHA-256 manifest, local tools/qoder/qodercli is still resolved.
    assert_eq!(
        resolve_controlled_qoder_cli(Path::new("qodercli"), &data_dir),
        binary
    );

    // Custom configured path is returned unchanged.
    let custom = dir.path().join("custom").join(binary_name);
    assert_eq!(resolve_controlled_qoder_cli(&custom, &data_dir), custom);

    // Relative multi-component paths & "." / ".." are rejected by AiClient.
    let iso = dir.path().join("iso");
    for relative in [
        ".tools/qoder/qodercli.exe",
        "./qodercli.exe",
        "tools/qodercli.exe",
        ".",
        "..",
    ] {
        let client = AiClient::new(PathBuf::from(relative), iso.clone());
        let probe_err = client
            .probe()
            .expect_err("relative path must fail probe")
            .to_string();
        assert!(
            probe_err.contains("never a relative path"),
            "{relative}: {probe_err}"
        );
        let start_err = client
            .start_cancellable(sample_request(), Arc::new(AtomicBool::new(false)))
            .err()
            .expect("relative path must fail start")
            .to_string();
        assert!(
            start_err.contains("never a relative path"),
            "{relative}: {start_err}"
        );
    }
}

#[test]
fn task23_gemini_late_error_after_success_fails_for_zero_and_nonzero_exit_codes() {
    let dir = TempDir::new("gemini-late-err");
    let source = PathBuf::from(env!("CARGO_BIN_EXE_mock_qoder_fixture"));
    #[cfg(windows)]
    let bin_name = "gemini.exe";
    #[cfg(not(windows))]
    let bin_name = "gemini";

    for (label, exit_code) in [("zero", 0), ("nonzero", 1)] {
        let sub = dir.path().join(label);
        fs::create_dir_all(&sub).unwrap();
        let exe = sub.join(bin_name);
        fs::copy(&source, &exe).unwrap();
        let mut cfg_path = OsString::from(exe.as_os_str());
        cfg_path.push(".cfg");
        fs::write(
            PathBuf::from(cfg_path),
            format!("mode=gemini_late_error\nexit_code={exit_code}\n"),
        )
        .unwrap();

        let client =
            AiClient::new(exe, dir.path().join(format!("iso-{label}"))).with_allow_unisolated(true);
        let (_, finished_success, events) = drain_job(&client);
        assert_eq!(
            finished_success,
            Some(false),
            "exit_code={exit_code} must still fail when error event follows success result; events={events:?}"
        );
        assert!(
            events.iter().any(|e| matches!(e, AiEvent::Error(_))),
            "expected error event for exit_code={exit_code}; events={events:?}"
        );
    }
}

fn process_alive(pid: u32) -> bool {
    #[cfg(windows)]
    {
        let output = std::process::Command::new("tasklist")
            .args(["/FI", &format!("PID eq {pid}"), "/NH"])
            .output();
        match output {
            Ok(out) => {
                let text = String::from_utf8_lossy(&out.stdout);
                text.split_whitespace().any(|tok| tok == pid.to_string())
            }
            Err(_) => false,
        }
    }
    #[cfg(unix)]
    {
        std::path::Path::new(&format!("/proc/{pid}")).exists()
    }
}

#[test]
fn task23_sync_barrier_cancels_discovery_and_probe_with_zero_bytes_and_no_lingering_process() {
    let dir = TempDir::new("sync-barrier-cancel");
    let source = PathBuf::from(env!("CARGO_BIN_EXE_mock_qoder_fixture"));
    #[cfg(windows)]
    let bin_name = "qodercli.exe";
    #[cfg(not(windows))]
    let bin_name = "qodercli";

    // 1. 在 CLI 发现（resolve_cli_selection_cancellable）期间触发屏障取消：
    let disc_dir = dir.path().join("discovery");
    let tools_dir = disc_dir.join("tools").join("qoder");
    fs::create_dir_all(&tools_dir).unwrap();
    let disc_exe = tools_dir.join(bin_name);
    fs::copy(&source, &disc_exe).unwrap();
    let disc_entered = disc_dir.join("entered.pid");
    let disc_release = disc_dir.join("release.flag");
    let disc_record = disc_dir.join("prompt_bytes.txt");
    let mut disc_cfg = OsString::from(disc_exe.as_os_str());
    disc_cfg.push(".cfg");
    fs::write(
        PathBuf::from(disc_cfg),
        format!(
            "mode=qoder\nprobe_barrier_entered_file={}\nprobe_barrier_release_file={}\nrecord_file={}\n",
            disc_entered.display(),
            disc_release.display(),
            disc_record.display()
        ),
    )
    .unwrap();

    let disc_cancel = Arc::new(AtomicBool::new(false));
    let worker_cancel = Arc::clone(&disc_cancel);
    let data_dir_for_worker = disc_dir.clone();
    let worker = thread::spawn(move || {
        resolve_cli_selection_cancellable("qoder", None, Some(&data_dir_for_worker), &worker_cancel)
    });

    let deadline = Instant::now() + Duration::from_secs(5);
    while !disc_entered.exists() {
        assert!(
            Instant::now() < deadline,
            "discovery probe barrier never entered"
        );
        thread::sleep(Duration::from_millis(10));
    }
    let child_pid: u32 = fs::read_to_string(&disc_entered)
        .unwrap()
        .trim()
        .parse()
        .expect("barrier child pid");

    disc_cancel.store(true, Ordering::Release);
    fs::write(&disc_release, b"go").unwrap();
    let res = worker.join().unwrap();
    assert!(
        res.as_ref()
            .is_err_and(|e| e.to_string().to_ascii_lowercase().contains("cancelled")),
        "expected cancellation during discovery, got: {res:?}"
    );
    assert!(!disc_record.exists(), "must write zero prompt bytes");
    assert!(
        !process_alive(child_pid),
        "discovery barrier child pid {child_pid} lingered after cancellation"
    );

    // 2. 在 start_cancellable（--help 探测阶段）触发屏障取消：
    let start_dir = dir.path().join("startup");
    fs::create_dir_all(&start_dir).unwrap();
    let start_exe = start_dir.join(bin_name);
    fs::copy(&source, &start_exe).unwrap();
    let start_entered = start_dir.join("entered.pid");
    let start_release = start_dir.join("release.flag");
    let start_record = start_dir.join("prompt_bytes.txt");
    let mut start_cfg = OsString::from(start_exe.as_os_str());
    start_cfg.push(".cfg");
    fs::write(
        PathBuf::from(start_cfg),
        format!(
            "mode=qoder\nprobe_barrier_entered_file={}\nprobe_barrier_release_file={}\nrecord_file={}\n",
            start_entered.display(),
            start_release.display(),
            start_record.display()
        ),
    )
    .unwrap();

    let client = AiClient::new(start_exe, start_dir.join("iso"));
    let start_cancel = Arc::new(AtomicBool::new(false));
    let worker_start_cancel = Arc::clone(&start_cancel);
    let worker2 =
        thread::spawn(move || client.start_cancellable(sample_request(), worker_start_cancel));

    let deadline = Instant::now() + Duration::from_secs(5);
    while !start_entered.exists() {
        assert!(
            Instant::now() < deadline,
            "startup probe barrier never entered"
        );
        thread::sleep(Duration::from_millis(10));
    }
    let start_pid: u32 = fs::read_to_string(&start_entered)
        .unwrap()
        .trim()
        .parse()
        .expect("startup barrier child pid");

    start_cancel.store(true, Ordering::Release);
    fs::write(&start_release, b"go").unwrap();
    let res2 = worker2.join().unwrap();
    assert!(
        res2.as_ref()
            .err()
            .is_some_and(|e| e.to_string().to_ascii_lowercase().contains("cancelled")),
        "expected cancellation during startup probe"
    );
    assert!(!start_record.exists(), "must write zero prompt bytes");
    assert!(
        !process_alive(start_pid),
        "startup barrier child pid {start_pid} lingered after cancellation"
    );
}
