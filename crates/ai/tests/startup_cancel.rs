use qoder_ai::{
    AiEvent, AiRequest, PINNED_QODER_ARCHIVE_SHA256, QoderClient, resolve_controlled_qoder_cli,
    sha256_file,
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
        let path = std::env::temp_dir().join(format!(
            "qoder-ai-it-{prefix}-{}-{id}",
            std::process::id()
        ));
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

fn copy_fixture_with_cfg(
    dir: &Path,
    probe_delay_ms: Option<u64>,
    record_file: Option<&Path>,
) -> PathBuf {
    let source = PathBuf::from(env!("CARGO_BIN_EXE_mock_qoder_fixture"));
    let file_name = source
        .file_name()
        .expect("CARGO_BIN_EXE_mock_qoder_fixture has file name");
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
    fs::write(PathBuf::from(cfg_path), cfg_lines.join("\n")).expect("write fixture cfg");
    target
}

fn sample_request() -> AiRequest {
    AiRequest {
        question: "Why did sshd reject the connection?".into(),
        context: "Permission denied (publickey).".into(),
    }
}

fn write_manifest(dir: &Path, archive_sha256: &str, executable_sha256: &str) {
    let manifest = serde_json::json!({
        "version": "mock-qoder-fixture 0.0.0",
        "archive_sha256": archive_sha256,
        "executable_sha256": executable_sha256,
    });
    fs::write(
        dir.join("qodercli-manifest.json"),
        serde_json::to_vec_pretty(&manifest).expect("serialize manifest"),
    )
    .expect("write manifest");
}

#[cfg(windows)]
fn make_dir_link(link: &Path, target: &Path) {
    let status = std::process::Command::new("cmd")
        .args(["/C", "mklink", "/J"])
        .arg(link)
        .arg(target)
        .output()
        .expect("invoke mklink /J");
    assert!(
        status.status.success(),
        "mklink /J failed: {}",
        String::from_utf8_lossy(&status.stderr)
    );
}

#[cfg(unix)]
fn make_dir_link(link: &Path, target: &Path) {
    std::os::unix::fs::symlink(target, link).expect("create symlink");
}

#[cfg(windows)]
fn remove_dir_link(link: &Path) {
    let _ = fs::remove_dir(link);
}

#[cfg(unix)]
fn remove_dir_link(link: &Path) {
    let _ = fs::remove_file(link);
}

#[test]
fn cancelling_during_delayed_probe_aborts_startup_with_zero_prompt_bytes() {
    let dir = TempDir::new("probe-cancel");
    let record_file = dir.path().join("recorded_bytes.txt");
    let fixture = copy_fixture_with_cfg(dir.path(), Some(500), Some(&record_file));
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
        start.elapsed() < Duration::from_millis(850),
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

    let mut job = client
        .start_cancellable(sample_request(), Arc::new(AtomicBool::new(false)))
        .expect("uncancelled start succeeds");

    let deadline = Instant::now() + Duration::from_secs(10);
    let mut text = String::new();
    let mut finished_success = None;
    loop {
        while let Some(event) = job.try_recv() {
            match event {
                AiEvent::Text(chunk) => text.push_str(&chunk),
                AiEvent::Finished { success } => finished_success = Some(success),
                AiEvent::Status(_) | AiEvent::Error(_) => {}
            }
        }
        if finished_success.is_some() && job.is_finished() {
            break;
        }
        assert!(Instant::now() < deadline, "mock Qoder job timed out");
        thread::sleep(Duration::from_millis(10));
    }

    assert_eq!(finished_success, Some(true));
    assert!(text.contains("LOCAL MOCK FIXTURE"), "unexpected text: {text}");
    assert!(record_file.exists(), "record file should be written");
    let recorded: usize = fs::read_to_string(&record_file)
        .expect("read record file")
        .trim()
        .parse()
        .expect("parse recorded byte count");
    assert!(recorded > 0, "expected >0 recorded prompt bytes");
}

#[test]
fn controlled_qoder_cli_resolution_and_relative_path_rejection() {
    let dir = TempDir::new("controlled-cli");
    let data_dir = dir.path().join("data");
    let qoder_dir = data_dir.join("tools").join("qoder");
    fs::create_dir_all(&qoder_dir).expect("create controlled tools dir");

    #[cfg(windows)]
    let binary_name = "qodercli.exe";
    #[cfg(not(windows))]
    let binary_name = "qodercli";

    let binary = qoder_dir.join(binary_name);
    let source = PathBuf::from(env!("CARGO_BIN_EXE_mock_qoder_fixture"));
    fs::copy(&source, &binary).expect("copy binary into controlled dir");
    let valid_sha = sha256_file(&binary).expect("hash controlled binary");
    write_manifest(&qoder_dir, PINNED_QODER_ARCHIVE_SHA256, &valid_sha);

    // 1. Valid manifest & binary resolves default "qodercli" to controlled binary.
    assert_eq!(
        resolve_controlled_qoder_cli(Path::new("qodercli"), &data_dir),
        binary
    );

    // 2. Non-default configured path is returned unchanged.
    assert_eq!(
        resolve_controlled_qoder_cli(Path::new("qodercli.exe"), &data_dir),
        PathBuf::from("qodercli.exe")
    );
    let custom = dir.path().join("custom").join(binary_name);
    assert_eq!(resolve_controlled_qoder_cli(&custom, &data_dir), custom);

    // 3. Tampered binary is rejected.
    fs::write(&binary, b"tampered executable bytes").expect("tamper binary");
    assert_eq!(
        resolve_controlled_qoder_cli(Path::new("qodercli"), &data_dir),
        PathBuf::from("qodercli")
    );
    fs::copy(&source, &binary).expect("restore binary");

    // 4. Mismatched archive_sha256 or invalid executable_sha256 is rejected.
    write_manifest(&qoder_dir, &"0".repeat(64), &valid_sha);
    assert_eq!(
        resolve_controlled_qoder_cli(Path::new("qodercli"), &data_dir),
        PathBuf::from("qodercli")
    );
    write_manifest(&qoder_dir, PINNED_QODER_ARCHIVE_SHA256, "not-64-hex");
    assert_eq!(
        resolve_controlled_qoder_cli(Path::new("qodercli"), &data_dir),
        PathBuf::from("qodercli")
    );
    write_manifest(
        &qoder_dir,
        PINNED_QODER_ARCHIVE_SHA256,
        &"z".repeat(64),
    );
    assert_eq!(
        resolve_controlled_qoder_cli(Path::new("qodercli"), &data_dir),
        PathBuf::from("qodercli")
    );
    write_manifest(&qoder_dir, PINNED_QODER_ARCHIVE_SHA256, &valid_sha);
    assert_eq!(
        resolve_controlled_qoder_cli(Path::new("qodercli"), &data_dir),
        binary
    );

    // 5. Symlink / Windows reparse point directory must be rejected.
    let real_target = dir.path().join("real_qoder");
    fs::create_dir_all(&real_target).expect("create real target");
    let target_bin = real_target.join(binary_name);
    fs::copy(&source, &target_bin).expect("copy target bin");
    write_manifest(&real_target, PINNED_QODER_ARCHIVE_SHA256, &valid_sha);

    let linked_data_dir = dir.path().join("linked_data");
    fs::create_dir_all(linked_data_dir.join("tools")).expect("create linked tools parent");
    let qoder_link = linked_data_dir.join("tools").join("qoder");
    make_dir_link(&qoder_link, &real_target);
    assert_eq!(
        resolve_controlled_qoder_cli(Path::new("qodercli"), &linked_data_dir),
        PathBuf::from("qodercli")
    );
    remove_dir_link(&qoder_link);

    let real_tools = dir.path().join("real_tools");
    fs::create_dir_all(real_tools.join("qoder")).expect("create real_tools/qoder");
    fs::copy(&source, real_tools.join("qoder").join(binary_name)).expect("copy tools bin");
    write_manifest(
        &real_tools.join("qoder"),
        PINNED_QODER_ARCHIVE_SHA256,
        &valid_sha,
    );
    let tools_linked_data = dir.path().join("tools_linked_data");
    fs::create_dir_all(&tools_linked_data).expect("create tools_linked_data");
    let tools_link = tools_linked_data.join("tools");
    make_dir_link(&tools_link, &real_tools);
    assert_eq!(
        resolve_controlled_qoder_cli(Path::new("qodercli"), &tools_linked_data),
        PathBuf::from("qodercli")
    );
    remove_dir_link(&tools_link);

    let data_link = dir.path().join("data_link");
    make_dir_link(&data_link, &data_dir);
    assert_eq!(
        resolve_controlled_qoder_cli(Path::new("qodercli"), &data_link),
        PathBuf::from("qodercli")
    );
    remove_dir_link(&data_link);

    // 5b. Missing or malformed manifest is rejected.
    fs::write(qoder_dir.join("qodercli-manifest.json"), b"{not json").expect("corrupt manifest");
    assert_eq!(
        resolve_controlled_qoder_cli(Path::new("qodercli"), &data_dir),
        PathBuf::from("qodercli")
    );
    fs::remove_file(qoder_dir.join("qodercli-manifest.json")).expect("remove manifest");
    assert_eq!(
        resolve_controlled_qoder_cli(Path::new("qodercli"), &data_dir),
        PathBuf::from("qodercli")
    );

    // 6. Relative multi-component paths & "." / ".." are rejected by QoderClient.
    let iso = dir.path().join("iso");
    for relative in [
        ".tools/qoder/qodercli.exe",
        "./qodercli.exe",
        "tools/qodercli.exe",
        ".",
        "..",
    ] {
        let client = QoderClient::new(PathBuf::from(relative), iso.clone());
        let probe_err = client
            .probe()
            .err()
            .expect("relative path must fail probe")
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
