//! Opt-in real native-client tests. All keys, trust files and data live in TEMP.
//! SSH_FIXTURE_PYTHON may select a venv Python; no PATH/HOME changes are made.

use anyhow::{Context, Result, anyhow, bail, ensure};
use core_model::{ForwardKind, Host, PortForward};
use ssh_transport::{
    AskpassSecret, SftpClient, SftpConfinementError, SftpReplaceSemantics, SshOptions,
    TerminalSession, Tunnel,
};
use std::fs::{self, File};
use std::io::{Read, Write};
use std::net::{Ipv4Addr, SocketAddr, TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::{
    Arc,
    atomic::{AtomicBool, Ordering},
    mpsc::{self, Sender},
};
use std::thread;
use std::time::{Duration, Instant};
use tempfile::TempDir;

const WAIT: Duration = Duration::from_secs(15);
const POLL: Duration = Duration::from_millis(25);
const SEED: &[u8] = b"fixture-file\0\r\n\xff\x80";
const NAMES: &[&str] = &[
    ".hidden",
    "two words.txt",
    "文档-é.txt",
    "item[ab].txt",
    "itema.txt",
    "itemb.txt",
    "choice{red,blue}.txt",
    "choicered.txt",
    "choiceblue.txt",
];

enum Event {
    Phase(&'static str),
    Done(Result<()>),
}

struct Fixture {
    root: TempDir,
    child: Option<Child>,
}

impl Fixture {
    fn start() -> Result<Self> {
        Self::start_with_args(&[])
    }

    fn start_with_args(extra_args: &[String]) -> Result<Self> {
        let workspace = Path::new(env!("CARGO_MANIFEST_DIR"))
            .parent()
            .and_then(Path::parent)
            .context("Find workspace root")?;
        let python = std::env::var_os("SSH_FIXTURE_PYTHON")
            .map(PathBuf::from)
            .unwrap_or_else(|| {
                workspace.join(if cfg!(windows) {
                    ".tools/ssh-fixture/Scripts/python.exe"
                } else {
                    ".tools/ssh-fixture/bin/python"
                })
            });
        let mut fixture = Self {
            root: tempfile::Builder::new()
                .prefix("ssh-transport-fixture-")
                .tempdir()?,
            child: None,
        };
        let log = File::create(fixture.root.path().join("fixture.log"))?;
        let mut cmd = Command::new(&python);
        cmd.arg("-I") // ignore user Python site packages and PYTHON* settings
            .arg("-B")
            .arg(workspace.join("scripts/ssh_fixture.py"))
            .arg("--root")
            .arg(fixture.root.path())
            .arg("--ready-file")
            .arg(fixture.root.path().join("ready.json"))
            .args(extra_args)
            .stdin(Stdio::null())
            .stdout(log.try_clone()?)
            .stderr(log);
        fixture.child = Some(cmd.spawn().with_context(|| {
            format!(
                "Start fixture Python {} (set SSH_FIXTURE_PYTHON to a venv with scripts/requirements-test.txt installed)",
                python.display()
            )
        })?);
        let deadline = Instant::now() + Duration::from_secs(30);
        while !fixture.root.path().join("ready.json").is_file() {
            let status = fixture.child.as_mut().unwrap().try_wait()?;
            ensure!(
                status.is_none() && Instant::now() < deadline,
                "Fixture did not become ready; status={status:?}; log:\n{}",
                fixture.log()
            );
            thread::sleep(POLL);
        }
        Ok(fixture)
    }

    fn log(&self) -> String {
        fs::read_to_string(self.root.path().join("fixture.log"))
            .unwrap_or_else(|error| format!("Cannot read fixture log: {error}"))
    }

    fn stop(&mut self) -> Result<()> {
        if let Some(child) = self.child.as_mut() {
            if child.try_wait()?.is_none() {
                child.kill().context("Terminate owned fixture Python")?;
            }
            child.wait().context("Reap owned fixture Python")?;
            self.child = None;
        }
        Ok(())
    }
}

impl Drop for Fixture {
    fn drop(&mut self) {
        if let Err(error) = self.stop() {
            eprintln!("Fixture cleanup failed: {error:#}");
        }
        // TempDir removes only this test's generated files, including on panic.
    }
}

struct TestContext {
    root: PathBuf,
    host: Host,
    options: SshOptions,
    echo_port: u16,
    remote_port: u16,
    events: Sender<Event>,
}

impl TestContext {
    fn phase(&self, phase: &'static str) {
        let _ = self.events.send(Event::Phase(phase));
    }

    fn client(&self) -> SftpClient {
        SftpClient::new(self.host.clone(), self.options.clone())
    }

    fn trust(&self, public_key_file: &str) -> Result<Vec<u8>> {
        let key = fs::read_to_string(self.root.join(public_key_file))?;
        let trust = format!("[127.0.0.1]:{} {}\n", self.host.port, key.trim()).into_bytes();
        fs::write(self.options.known_hosts_file.as_ref().unwrap(), &trust)?;
        Ok(trust)
    }

    fn forward(&self, kind: ForwardKind, port: u16) -> PortForward {
        PortForward {
            id: "fixture-forward".into(),
            name: "Fixture loopback only".into(),
            host_id: self.host.id.clone(),
            kind,
            bind_port: port,
            target_address: "127.0.0.1".into(),
            target_port: self.echo_port,
            auto_start: false,
        }
    }
}

// The fixture emits pretty JSON. Read only its decimal scalar lines; paths and
// public keys are loaded from their fixed TEMP locations, not manually unescaped.
// This keeps the opt-in test dependency-free beyond the crate's existing deps.
fn ready_number(root: &Path, name: &str) -> Result<u16> {
    let text = fs::read_to_string(root.join("ready.json"))?;
    let prefix = format!("\"{name}\": ");
    let value = text
        .lines()
        .find_map(|line| line.trim().strip_prefix(&prefix))
        .with_context(|| format!("Missing {name} in readiness metadata: {text}"))?;
    value
        .trim_end_matches(',')
        .parse()
        .context("Invalid readiness number")
}

fn run_case(case: fn(TestContext) -> Result<()>) -> Result<()> {
    let mut fixture = Fixture::start()?;
    let root = fixture.root.path().to_owned();
    let port = ready_number(&root, "port")?;
    let echo_port = ready_number(&root, "echo_port")?;
    let remote_port = ready_number(&root, "remote_port")?;
    ensure!(port != 0 && echo_port != 0 && remote_port != 0);
    let trust_path = root.join("dedicated known_hosts");
    fs::write(&trust_path, b"")?;
    let (tx, rx) = mpsc::channel();
    let context = TestContext {
        root: root.clone(),
        host: Host {
            id: "fixture-host".into(),
            label: "Disposable SSH fixture".into(),
            address: "127.0.0.1".into(),
            port,
            username: "ssh-fixture".into(),
            identity_file: Some(root.join("client_key")),
            ..Host::default()
        },
        options: SshOptions {
            known_hosts_file: Some(trust_path),
        },
        echo_port,
        remote_port,
        events: tx.clone(),
    };
    // A parent-owned fixture can be killed even if a blocking public API stalls.
    let worker = thread::spawn(move || {
        let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| case(context)))
            .unwrap_or_else(|_| Err(anyhow!("End-to-end worker panicked")));
        let _ = tx.send(Event::Done(result));
    });
    let mut phase = "starting test";
    let result = loop {
        match rx.recv_timeout(Duration::from_secs(40)) {
            Ok(Event::Phase(next)) => {
                phase = next;
                eprintln!("[SSH fixture {port}] {phase}");
            }
            Ok(Event::Done(result)) => break result,
            Err(error) => break Err(anyhow!("Timed out/disconnected during {phase}: {error}")),
        }
    };
    let stop = fixture.stop(); // disconnect blocked clients before waiting for their RAII cleanup
    let cleanup_deadline = Instant::now() + Duration::from_secs(10);
    while !worker.is_finished() && Instant::now() < cleanup_deadline {
        thread::sleep(POLL);
    }
    let finished = worker.is_finished();
    if finished {
        let _ = worker.join();
    }
    let log = fixture.log();
    drop(fixture);
    ensure!(
        !root.exists(),
        "Fixture TEMP cleanup failed: {}",
        root.display()
    );
    stop?;
    result.with_context(|| {
        format!("Phase: {phase}; worker_finished={finished}; fixture log:\n{log}")
    })?;
    ensure!(
        finished,
        "Worker did not finish after fixture shutdown: {phase}"
    );
    wait_closed(port)?;
    wait_closed(echo_port)?;
    Ok(())
}

fn wait_for(label: &str, mut predicate: impl FnMut() -> Result<bool>) -> Result<()> {
    let deadline = Instant::now() + WAIT;
    loop {
        if predicate()? {
            return Ok(());
        }
        ensure!(Instant::now() < deadline, "Deadline waiting for {label}");
        thread::sleep(POLL);
    }
}

fn wait_screen(session: &mut TerminalSession, marker: &str) -> Result<()> {
    wait_for(marker, || Ok(session.screen().contents().contains(marker))).with_context(|| {
        format!(
            "Terminal screen={:?}; finished={}",
            session.screen().contents(),
            session.is_finished()
        )
    })
}

fn host_key_error<T>(result: Result<T>, changed: bool) -> Result<()> {
    let error = match result {
        Ok(_) => bail!("Untrusted host key unexpectedly accepted"),
        Err(error) => format!("{error:#}"),
    };
    let lower = error.to_ascii_lowercase();
    ensure!(
        lower.contains("host key verification failed"),
        "Expected host-key refusal, not an unrelated failure: {error}"
    );
    if changed {
        ensure!(lower.contains("host identification has changed"), "{error}");
    }
    Ok(())
}

fn refused_tunnel(context: &TestContext, changed: bool) -> Result<()> {
    let forward = context.forward(ForwardKind::Local, unused_port()?);
    let mut tunnel = Tunnel::start(&context.host, &forward, &context.options)?;
    let deadline = Instant::now() + WAIT;
    loop {
        match tunnel.is_running() {
            Ok(true) => {
                ensure!(
                    Instant::now() < deadline,
                    "Untrusted tunnel did not exit: {}",
                    tunnel.output()
                );
                thread::sleep(POLL);
            }
            other => {
                // Allow the asynchronous stderr reader to drain after child exit.
                wait_for("tunnel host-key diagnostic", || {
                    Ok(tunnel
                        .output()
                        .to_ascii_lowercase()
                        .contains("host key verification failed"))
                })?;
                let error = anyhow!("{other:?}: {}", tunnel.output());
                host_key_error::<()>(Err(error), changed)?;
                break;
            }
        }
    }
    tunnel.stop()?;
    wait_closed(forward.bind_port)
}

#[test]
#[ignore = "requires native ssh/sftp and fixture venv; loopback-only, run with --ignored"]
fn real_ssh_trust_and_changed_host_key() -> Result<()> {
    run_case(|context| {
        context.phase("empty dedicated known_hosts refuses SFTP and tunnel");
        host_key_error(context.client().list("/"), false)?;
        refused_tunnel(&context, false)?;
        ensure!(fs::read(context.options.known_hosts_file.as_ref().unwrap())?.is_empty());

        context.phase("trusted public-key SFTP handshake");
        let trusted = context.trust("server_key.pub")?;
        ensure!(!context.client().list("/")?.is_empty());

        context.phase("fixture rejects a different user and a different generated client key");
        let mut wrong_user = context.host.clone();
        wrong_user.username = "not-the-fixture-user".into();
        let mut wrong_key = context.host.clone();
        wrong_key.identity_file = Some(context.root.join("server_key"));
        for host in [wrong_user, wrong_key] {
            let result = SftpClient::new(host, context.options.clone()).list("/");
            let error =
                result.expect_err("Fixture must require its user AND its client public key");
            ensure!(
                format!("{error:#}")
                    .to_ascii_lowercase()
                    .contains("permission denied"),
                "{error:#}"
            );
        }

        context.phase("rotate actual server host key on the same loopback port");
        fs::write(context.root.join("rotate.request"), b"rotate")?;
        wait_for("server key rotation", || {
            Ok(ready_number(&context.root, "generation")? == 1)
        })?;
        host_key_error(context.client().list("/"), true)?;
        refused_tunnel(&context, true)?;
        ensure!(fs::read(context.options.known_hosts_file.as_ref().unwrap())? == trusted);

        context.phase("explicitly trust replacement fixture key and reconnect");
        context.trust("changed_key.pub")?;
        ensure!(!context.client().list("/")?.is_empty());
        Ok(())
    })
}

#[test]
#[ignore = "requires native ssh/sftp and fixture venv; loopback-only, run with --ignored"]
fn real_terminal_response_exit_close_and_changed_key() -> Result<()> {
    run_case(|context| {
        context.phase("trusted public-key handshake and deterministic terminal response");
        let trusted = context.trust("server_key.pub")?;
        let mut session = TerminalSession::ssh(&context.host, &context.options, 30, 120, 100)?;
        wait_screen(&mut session, "FIXTURE-SHELL-READY")?;
        ensure!(!session.is_finished());
        session.write(b"echo not-an-os-shell\r")?;
        wait_screen(&mut session, "FIXTURE-COMMAND-REJECTED")?;
        session.write(b"ping\r")?;
        wait_screen(&mut session, "SSH-FIXTURE-PONG-7f3a")?;
        session.write(b"exit\r")?;
        wait_screen(&mut session, "FIXTURE-GOODBYE")?;
        wait_for("terminal exit", || Ok(session.is_finished()))?;
        session.close()?;
        session.close()?;
        ensure!(session.write(b"ping\r").is_err());

        context.phase("close terminates a live authenticated terminal");
        let mut session = TerminalSession::ssh(&context.host, &context.options, 30, 120, 100)?;
        wait_screen(&mut session, "FIXTURE-SHELL-READY")?;
        session.close()?;
        ensure!(session.is_finished());
        ensure!(session.write(b"ping\r").is_err());

        context.phase("terminal refuses the actual replacement server key");
        fs::write(context.root.join("rotate.request"), b"rotate")?;
        wait_for("server key rotation", || {
            Ok(ready_number(&context.root, "generation")? == 1)
        })?;
        let mut session = TerminalSession::ssh(&context.host, &context.options, 40, 160, 100)?;
        wait_screen(&mut session, "REMOTE HOST IDENTIFICATION HAS CHANGED")?;
        wait_for("changed-key terminal refusal", || Ok(session.is_finished()))?;
        ensure!(!session.screen().contents().contains("FIXTURE-SHELL-READY"));
        session.close()?;
        ensure!(fs::read(context.options.known_hosts_file.as_ref().unwrap())? == trusted);
        Ok(())
    })
}

#[test]
#[ignore = "requires native ssh/sftp and fixture venv; loopback-only, run with --ignored"]
fn real_sftp_literal_paths_bytes_mutations_and_errors() -> Result<()> {
    run_case(|context| {
        context.trust("server_key.pub")?;
        let client = context.client();
        context.phase("SFTP listing preserves hidden, spaced, Unicode, bracket and brace names");
        let entries = client.list("/")?;
        ensure!(
            entries.len() == NAMES.len() + 1,
            "Unexpected listing: {entries:?}"
        );
        for name in NAMES {
            let entry = entries
                .iter()
                .find(|entry| entry.name == *name)
                .with_context(|| format!("Missing literal {name:?}: {entries:?}"))?;
            ensure!(
                !entry.is_dir && entry.size == Some(SEED.len() as u64),
                "{entry:?}"
            );
        }
        ensure!(
            entries
                .iter()
                .any(|entry| entry.name == "folder [ab] {red,blue}" && entry.is_dir)
        );

        for name in NAMES {
            context.phase("download literal seed files and compare exact bytes on both sides");
            let local = context.root.join(format!("download {name}"));
            client
                .download(&format!("/{name}"), &local)
                .with_context(|| format!("Download literal {name:?}"))?;
            ensure!(fs::read(&local)? == SEED, "Downloaded bytes differ: {name}");
            ensure!(fs::read(context.root.join("sftp").join(name))? == SEED);
        }

        context.phase("upload binary data from a literal local glob-like Unicode path");
        let source = context.root.join("upload [ab] {red,blue} 文档.bin");
        let neighbor = context.root.join("upload a red 文档.bin");
        let payload: Vec<u8> = (0..131_072).map(|index| (index % 256) as u8).collect();
        fs::write(&source, &payload)?;
        fs::write(&neighbor, b"LOCAL-NEIGHBOR-UNCHANGED")?;
        let remote = "/uploaded [ab] {red,blue} 文档.bin";
        client.upload(&source, remote)?;
        ensure!(fs::read(context.root.join("sftp").join(&remote[1..]))? == payload);
        let copy = context.root.join("roundtrip.bin");
        client.download(remote, &copy)?;
        ensure!(fs::read(copy)? == payload);
        ensure!(fs::read(neighbor)? == b"LOCAL-NEIGHBOR-UNCHANGED");

        context.phase("mkdir, rename, remove and adjacent glob-like names remain literal");
        client.mkdir("/new [ab] {red,blue}")?;
        let renamed = "/new [ab] {red,blue}/renamed 文档.bin";
        client.rename(remote, renamed)?;
        ensure!(!context.root.join("sftp").join(&remote[1..]).exists());
        ensure!(fs::read(context.root.join("sftp").join(&renamed[1..]))? == payload);
        let renamed_copy = context.root.join("renamed-copy.bin");
        client.download(renamed, &renamed_copy)?;
        ensure!(fs::read(renamed_copy)? == payload);
        ensure!(
            client.remove("/new [ab] {red,blue}", true).is_err(),
            "Removed nonempty directory"
        );
        client.remove(renamed, false)?;
        client.rename("/new [ab] {red,blue}", "/renamed directory")?;
        client.remove("/renamed directory", true)?;
        client.remove("/item[ab].txt", false)?;
        client.remove("/choice{red,blue}.txt", false)?;
        let entries = client.list("/")?;
        for name in ["itema.txt", "itemb.txt", "choicered.txt", "choiceblue.txt"] {
            ensure!(
                entries.iter().any(|entry| entry.name == name),
                "Neighbor removed: {name}"
            );
            ensure!(
                fs::read(context.root.join("sftp").join(name))? == SEED,
                "Neighbor modified: {name}"
            );
        }
        for name in ["item[ab].txt", "choice{red,blue}.txt", "renamed directory"] {
            ensure!(
                !context.root.join("sftp").join(name).exists(),
                "Removal failed: {name}"
            );
        }

        context.phase("missing remote paths fail rather than silently succeeding");
        ensure!(client.list("/missing directory").is_err());
        ensure!(
            client
                .download("/missing file", &context.root.join("missing-download"))
                .is_err()
        );
        ensure!(client.rename("/missing file", "/not-created").is_err());
        ensure!(client.remove("/missing file", false).is_err());
        ensure!(client.remove("/missing directory", true).is_err());
        ensure!(client.mkdir("/missing parent/child").is_err());
        ensure!(client.upload(&source, "/missing parent/upload").is_err());
        ensure!(!context.root.join("sftp/not-created").exists());

        context.phase("SFTP chroot cannot expose files or generated keys adjacent to its root");
        let outside_copy = context.root.join("must-not-download");
        ensure!(
            client
                .download("/../outside-sentinel.txt", &outside_copy)
                .is_err()
        );
        ensure!(client.download("/../../client_key", &outside_copy).is_err());
        ensure!(!outside_copy.exists());
        ensure!(fs::read(context.root.join("outside-sentinel.txt"))? == b"OUTSIDE-SFTP-ROOT");
        Ok(())
    })
}

#[test]
#[ignore = "requires native ssh/sftp and fixture venv; loopback-only, run with --ignored"]
fn real_sftp_lists_literal_bracket_and_brace_directories() -> Result<()> {
    run_case(|context| {
        context.trust("server_key.pub")?;
        let client = context.client();
        context.phase("list a literal empty bracket/brace directory");
        ensure!(client.list("/folder [ab] {red,blue}")?.is_empty());
        context.phase("list a populated literal bracket/brace directory");
        let local = context.root.join("directory-entry.bin");
        fs::write(&local, SEED)?;
        client.upload(&local, "/folder [ab] {red,blue}/entry 文档.bin")?;
        let entries = client.list("/folder [ab] {red,blue}")?;
        ensure!(
            entries.len() == 1 && entries[0].name == "entry 文档.bin",
            "{entries:?}"
        );
        ensure!(!entries[0].is_dir && entries[0].size == Some(SEED.len() as u64));
        Ok(())
    })
}

#[test]
#[ignore = "requires native ssh/sftp and fixture venv; loopback-only, run with --ignored"]
fn real_sftp_refuses_unreadable_directory() -> Result<()> {
    run_case(|context| {
        context.trust("server_key.pub")?;
        context.phase("readdir permission denial is an error, not an empty directory");
        fs::create_dir(context.root.join("sftp/denied-directory"))?;
        let error = context
            .client()
            .list("/denied-directory")
            .expect_err("Unreadable directory must not look empty");
        let text = format!("{error:#}").to_lowercase();
        ensure!(
            text.contains("denied") || text.contains("permission"),
            "{error:#}"
        );
        Ok(())
    })
}

#[test]
#[ignore = "requires native ssh/sftp and fixture venv; loopback-only, run with --ignored"]
fn real_sftp_recursive_transfer_and_cancel() -> Result<()> {
    run_case(|context| {
        context.trust("server_key.pub")?;
        context.phase("recursive upload and download round-trip");
        let source = context.root.join("tree-source");
        fs::create_dir_all(source.join("nested"))?;
        fs::write(source.join("top.txt"), b"top-level\x00\xff")?;
        fs::write(source.join("nested/leaf.txt"), b"leaf bytes")?;
        let client = context.client();
        client.upload_tree(&source, "/tree-up")?;
        let entries = client.list("/tree-up/nested")?;
        ensure!(entries.iter().any(|e| e.name == "leaf.txt" && !e.is_dir));
        let dest = context.root.join("tree-dest");
        fs::create_dir(&dest)?;
        client.download_tree("/tree-up", &dest)?;
        ensure!(fs::read(dest.join("tree-up/top.txt"))? == b"top-level\x00\xff");
        ensure!(fs::read(dest.join("tree-up/nested/leaf.txt"))? == b"leaf bytes");
        context.phase("cancelled transfer stops and leaves no destination");
        let flag = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(true));
        let error = client
            .clone()
            .cancellable(flag)
            .upload(&source.join("top.txt"), "/cancelled.txt")
            .expect_err("pre-cancelled transfer must fail");
        ensure!(format!("{error:#}").contains("cancelled"), "{error:#}");
        let entries = client.list("/")?;
        ensure!(!entries.iter().any(|e| e.name == "cancelled.txt"));
        Ok(())
    })
}

fn partial_download_files(dir: &Path) -> Result<Vec<PathBuf>> {
    let mut parts = Vec::new();
    for entry in fs::read_dir(dir)? {
        let entry = entry?;
        let name = entry.file_name();
        let name = name.to_string_lossy();
        if name.starts_with(".qshell-download-") && name.ends_with(".part") {
            parts.push(entry.path());
        }
    }
    Ok(parts)
}

#[test]
#[ignore = "requires native ssh/sftp and fixture venv; loopback-only, run with --ignored"]
fn real_sftp_cancelled_overwrite_download_preserves_target_and_cleans_temp() -> Result<()> {
    run_case(|context| {
        context.trust("server_key.pub")?;
        let size = 2 * 1024 * 1024;
        let old_bytes: Vec<u8> = (0..size).map(|i| ((i * 3 + 5) % 251) as u8).collect();
        let new_bytes: Vec<u8> = (0..size).map(|i| ((i * 7 + 13) % 251) as u8).collect();
        fs::write(context.root.join("sftp/slow-overwrite.bin"), &new_bytes)?;
        let local_target = context.root.join("existing-target.bin");
        fs::write(&local_target, &old_bytes)?;

        context.phase("cancel mid-transfer overwrite download while .part file is growing");
        let cancel = Arc::new(AtomicBool::new(false));
        let client = context.client().cancellable(Arc::clone(&cancel));
        let target_clone = local_target.clone();
        let worker = thread::spawn(move || client.download("/slow-overwrite.bin", &target_clone));

        wait_for("partial download file to grow", || {
            for part in partial_download_files(&context.root)? {
                if fs::metadata(&part).is_ok_and(|meta| meta.len() > 0) {
                    return Ok(true);
                }
            }
            Ok(false)
        })?;
        ensure!(fs::read(&local_target)? == old_bytes);
        cancel.store(true, Ordering::Release);

        let error = worker
            .join()
            .map_err(|_| anyhow!("download worker panicked"))?
            .expect_err("cancelled overwrite download must fail");
        ensure!(format!("{error:#}").contains("cancelled"), "{error:#}");
        ensure!(
            fs::read(&local_target)? == old_bytes,
            "existing 2 MiB file was modified on cancel"
        );
        ensure!(
            partial_download_files(&context.root)?.is_empty(),
            "leftover .part file after cancel"
        );

        context.phase("subsequent full download atomically replaces existing 2 MiB target");
        context
            .client()
            .download("/slow-overwrite.bin", &local_target)?;
        ensure!(fs::read(&local_target)? == new_bytes);
        ensure!(
            partial_download_files(&context.root)?.is_empty(),
            "leftover .part file after successful download"
        );
        Ok(())
    })
}

#[test]
#[ignore = "requires native ssh/sftp and fixture venv; loopback-only, run with --ignored"]
fn real_sftp_upload_dir_into_updates_without_nesting() -> Result<()> {
    run_case(|context| {
        context.trust("server_key.pub")?;
        let client = context.client();
        let docs = context.root.join("Docs");
        fs::create_dir_all(docs.join("sub"))?;
        fs::write(docs.join("sample.txt"), b"version-1\n")?;
        fs::write(docs.join("sub/nested.txt"), b"nested-v1")?;

        context.phase("first upload_dir_into creates /Docs without nesting");
        client.upload_dir_into(&docs, "/")?;
        ensure!(fs::read(context.root.join("sftp/Docs/sample.txt"))? == b"version-1\n");
        ensure!(fs::read(context.root.join("sftp/Docs/sub/nested.txt"))? == b"nested-v1");
        ensure!(!context.root.join("sftp/Docs/Docs").exists());

        context.phase("repeat upload_dir_into overwrites /Docs in place without /Docs/Docs");
        fs::write(docs.join("sample.txt"), b"version-2\n")?;
        fs::write(docs.join("added.txt"), b"added-v2")?;
        client.upload_dir_into(&docs, "/")?;
        ensure!(fs::read(context.root.join("sftp/Docs/sample.txt"))? == b"version-2\n");
        ensure!(fs::read(context.root.join("sftp/Docs/added.txt"))? == b"added-v2");
        ensure!(fs::read(context.root.join("sftp/Docs/sub/nested.txt"))? == b"nested-v1");
        ensure!(!context.root.join("sftp/Docs/Docs").exists());
        let entries = client.list("/Docs")?;
        ensure!(!entries.iter().any(|entry| entry.name == "Docs"));
        ensure!(entries.iter().any(|entry| entry.name == "sample.txt"));

        context.phase("repeat upload_dir_into into a spaced non-root directory avoids nesting");
        client.mkdir("/parent dir")?;
        client.upload_dir_into(&docs, "/parent dir")?;
        client.upload_dir_into(&docs, "/parent dir")?;
        ensure!(fs::read(context.root.join("sftp/parent dir/Docs/sample.txt"))? == b"version-2\n");
        ensure!(!context.root.join("sftp/parent dir/Docs/Docs").exists());
        ensure!(client.upload_dir_into(&docs, "/missing-parent").is_err());
        Ok(())
    })
}

#[test]
#[ignore = "requires native ssh/sftp and fixture venv; loopback-only, run with --ignored"]
fn real_sftp_progress_stall_and_metadata_timeouts() -> Result<()> {
    run_case(|context| {
        context.trust("server_key.pub")?;
        // 预热当前测试夹具的首个 SSH/SFTP 会话，避免 10 并发冷启动握手抖动影响 1.5s 停滞阈值判定。
        ensure!(!context.client().list("/")?.is_empty());
        let client = context.client().with_timeouts(
            Duration::from_millis(800),
            Duration::from_millis(1500),
            Duration::from_secs(20),
        );

        context.phase("slow progressing download (>2s) succeeds past 800ms metadata limit");
        let slow_bytes: Vec<u8> = (0..(256 * 1024)).map(|i| (i % 251) as u8).collect();
        fs::write(context.root.join("sftp/slow-progress.bin"), &slow_bytes)?;
        let slow_dest = context.root.join("slow-progress-out.bin");
        let slow_start = Instant::now();
        client.download("/slow-progress.bin", &slow_dest)?;
        let slow_elapsed = slow_start.elapsed();
        ensure!(
            slow_elapsed >= Duration::from_secs(2),
            "expected slow transfer >2s, finished in {slow_elapsed:?}"
        );
        ensure!(fs::read(&slow_dest)? == slow_bytes);
        ensure!(partial_download_files(&context.root)?.is_empty());

        context.phase("stalled download triggers stall timeout (~1.5s) and cleans up .part");
        let stall_bytes: Vec<u8> = (0..131_072).map(|i| (i % 251) as u8).collect();
        fs::write(context.root.join("sftp/stall-hang.bin"), &stall_bytes)?;
        let stall_dest = context.root.join("stall-target.bin");
        fs::write(&stall_dest, b"STALL-ORIGINAL")?;
        let stall_start = Instant::now();
        let error = client
            .download("/stall-hang.bin", &stall_dest)
            .expect_err("stalled transfer must time out");
        let stall_elapsed = stall_start.elapsed();
        let message = format!("{error:#}");
        ensure!(message.contains("stalled"), "{message}");
        ensure!(
            stall_elapsed >= Duration::from_millis(1200) && stall_elapsed < Duration::from_secs(6),
            "unexpected stall duration {stall_elapsed:?}: {message}"
        );
        ensure!(fs::read(&stall_dest)? == b"STALL-ORIGINAL");
        ensure!(partial_download_files(&context.root)?.is_empty());

        context.phase("fixture remains healthy after stalled child tree cleanup");
        ensure!(!context.client().list("/")?.is_empty());
        Ok(())
    })
}

fn temp_transfer_files(dir: &Path) -> Result<Vec<PathBuf>> {
    let mut found = Vec::new();
    if !dir.is_dir() {
        return Ok(found);
    }
    let mut stack = vec![dir.to_path_buf()];
    while let Some(cur) = stack.pop() {
        for entry in fs::read_dir(&cur)? {
            let entry = entry?;
            let path = entry.path();
            let name = entry.file_name();
            let name = name.to_string_lossy();
            if name.ends_with(".part") || name.contains(".nebulaterm-bak-") {
                found.push(path);
            } else if entry.file_type()?.is_dir() {
                stack.push(path);
            }
        }
    }
    Ok(found)
}

#[test]
#[ignore = "requires native ssh/sftp and fixture venv; loopback-only, run with --ignored"]
fn real_sftp_cancelled_overwrite_upload_preserves_target_and_cleans_temp() -> Result<()> {
    run_case(|context| {
        context.trust("server_key.pub")?;
        let remote_dir = context.root.join("sftp/slow-upload");
        fs::create_dir_all(&remote_dir)?;
        let size = 1024 * 1024;
        let old_bytes: Vec<u8> = (0..size).map(|i| ((i * 5 + 3) % 251) as u8).collect();
        let new_bytes: Vec<u8> = (0..size).map(|i| ((i * 11 + 17) % 251) as u8).collect();
        let remote_file = remote_dir.join("existing.bin");
        fs::write(&remote_file, &old_bytes)?;
        let local_src = context.root.join("new-upload.bin");
        fs::write(&local_src, &new_bytes)?;

        context.phase("cancel mid-transfer overwrite upload after bytes are actually written");
        let cancel = Arc::new(AtomicBool::new(false));
        let client = context.client().cancellable(Arc::clone(&cancel));
        let src_clone = local_src.clone();
        let worker = thread::spawn(move || client.upload(&src_clone, "/slow-upload/existing.bin"));

        wait_for("remote upload write to start", || {
            for part in temp_transfer_files(&remote_dir)? {
                if fs::metadata(&part).is_ok_and(|meta| meta.len() > 0) {
                    return Ok(true);
                }
            }
            // Before R07 fix, direct put overwrites existing.bin in place; detect that too so
            // the reproduction test cancels promptly and fails on the old-bytes assertion.
            Ok(fs::read(&remote_file).is_ok_and(|cur| cur != old_bytes))
        })?;
        ensure!(
            fs::read(&remote_file)? == old_bytes,
            "existing remote target was modified during in-progress upload"
        );
        cancel.store(true, Ordering::Release);

        let error = worker
            .join()
            .map_err(|_| anyhow!("upload worker panicked"))?
            .expect_err("cancelled overwrite upload must fail");
        ensure!(format!("{error:#}").contains("cancelled"), "{error:#}");
        ensure!(
            fs::read(&remote_file)? == old_bytes,
            "existing remote target was corrupted on cancelled upload"
        );
        ensure!(
            temp_transfer_files(&remote_dir)?.is_empty(),
            "leftover remote temp files after cancelled upload: {:?}",
            temp_transfer_files(&remote_dir)?
        );

        context.phase("subsequent full overwrite upload succeeds on SFTP v3 and leaves no temp");
        let v3_dir = context.root.join("sftp/v3-only");
        fs::create_dir_all(&v3_dir)?;
        let v3_target = v3_dir.join("target {a,b}.bin");
        fs::write(&v3_target, &old_bytes)?;
        context
            .client()
            .upload(&local_src, "/v3-only/target {a,b}.bin")?;
        ensure!(fs::read(&v3_target)? == new_bytes);
        ensure!(temp_transfer_files(&v3_dir)?.is_empty());
        Ok(())
    })
}

#[test]
#[ignore = "requires native ssh/sftp and fixture venv; loopback-only, run with --ignored"]
fn real_sftp_write_text_file_stall_preserves_remote_target() -> Result<()> {
    run_case(|context| {
        context.trust("server_key.pub")?;
        let stall_dir = context.root.join("sftp/stall-upload");
        fs::create_dir_all(&stall_dir)?;
        let remote_cfg = stall_dir.join("app.conf");
        let original = "port=8080\nmode=production\n";
        fs::write(&remote_cfg, original)?;
        let client = context.client().with_timeouts(
            Duration::from_secs(5),
            Duration::from_millis(1200),
            Duration::from_secs(15),
        );

        // 1) 超大载荷（>1 MiB）：在 OpenSSH 10.2 默认 256 KiB 写缓冲下依然稳定触发多包停滞。
        context
            .phase("stalled multi-chunk write_text_file preserves remote target and cleans temp");
        let large_update = "new_line=1\n".repeat(131_072);
        let err = client
            .write_text_file("/stall-upload/app.conf", &large_update)
            .expect_err("stalled multi-chunk remote editor save must fail");
        ensure!(
            format!("{err:#}").contains("stalled"),
            "expected stall error, got: {err:#}"
        );
        ensure!(fs::read_to_string(&remote_cfg)? == original);
        ensure!(temp_transfer_files(&stall_dir)?.is_empty());

        // 2) 小载荷（单包即可写完）：验证 fixture close() 停滞兜底，彻底与客户端写缓冲区解耦。
        context.phase("stalled single-packet write_text_file also fails via close stall");
        let err = client
            .write_text_file("/stall-upload/app.conf", "small_update=1\n")
            .expect_err("stalled single-packet remote editor save must fail");
        ensure!(
            format!("{err:#}").contains("stalled"),
            "expected stall error on single-packet write, got: {err:#}"
        );
        ensure!(fs::read_to_string(&remote_cfg)? == original);
        ensure!(temp_transfer_files(&stall_dir)?.is_empty());
        Ok(())
    })
}

#[test]
#[ignore = "requires native ssh/sftp and fixture venv; loopback-only, run with --ignored"]
fn real_sftp_write_text_file_commit_failure_rolls_back_remote_target() -> Result<()> {
    run_case(|context| {
        context.trust("server_key.pub")?;
        let original = "port=8080\nmode=production\n";
        context.phase("backup-swap commit failure rolls back original remote file cleanly");
        let fail_dir = context.root.join("sftp/fail-commit");
        fs::create_dir_all(&fail_dir)?;
        let fail_cfg = fail_dir.join("config.toml");
        fs::write(&fail_cfg, original)?;
        let err = context
            .client()
            .write_text_file("/fail-commit/config.toml", "updated=true\n")
            .expect_err("simulated commit failure must fail");
        ensure!(!format!("{err:#}").is_empty());
        ensure!(
            fs::read_to_string(&fail_cfg)? == original,
            "original remote file was not restored after commit failure"
        );
        ensure!(
            temp_transfer_files(&fail_dir)?.is_empty(),
            "leftover temp/bak files after rollback: {:?}",
            temp_transfer_files(&fail_dir)?
        );
        Ok(())
    })
}

#[test]
#[ignore = "requires native ssh/sftp and fixture venv; loopback-only, run with --ignored"]
fn real_sftp_write_text_file_updates_existing_remote_target() -> Result<()> {
    run_case(|context| {
        context.trust("server_key.pub")?;
        let original = "port=8080\nmode=production\n";
        context.phase("normal write_text_file updates existing remote file cleanly");
        let normal_cfg = context.root.join("sftp/editor-save.txt");
        fs::write(&normal_cfg, original)?;
        context
            .client()
            .write_text_file("/editor-save.txt", "saved=ok\n")?;
        ensure!(fs::read_to_string(&normal_cfg)? == "saved=ok\n");
        ensure!(temp_transfer_files(&context.root.join("sftp"))?.is_empty());
        Ok(())
    })
}

#[test]
#[ignore = "requires native ssh/sftp and fixture venv; loopback-only, run with --ignored"]
fn real_sftp_confined_enforces_roots_and_blocks_symlink_escapes() -> Result<()> {
    run_case(|context| {
        context.trust("server_key.pub")?;
        let client = context.client();

        let outside_dir = context.root.join("outside-secret-dir");
        fs::create_dir_all(&outside_dir)?;
        let outside_dir_file = outside_dir.join("secret.txt");
        fs::write(&outside_dir_file, "OUTSIDE-DIR-SECRET")?;
        let outside_sentinel = context.root.join("outside-sentinel.txt");
        ensure!(fs::read(&outside_sentinel)? == b"OUTSIDE-SFTP-ROOT");

        let sftp_root = context.root.join("sftp");
        let allowed_dir = sftp_root.join("allowed");
        fs::create_dir_all(allowed_dir.join("sub"))?;
        fs::create_dir_all(allowed_dir.join("denied-directory"))?;
        fs::write(allowed_dir.join("normal.txt"), "allowed=true\n")?;

        let allowed2_dir = sftp_root.join("allowed2");
        fs::create_dir_all(&allowed2_dir)?;
        fs::write(allowed2_dir.join("other.txt"), "OUTSIDE-PREFIX-BOUNDARY")?;

        let inside_secret_dir = sftp_root.join("inside-secret-dir");
        fs::create_dir_all(&inside_secret_dir)?;
        let inside_secret_file = inside_secret_dir.join("secret.txt");
        fs::write(&inside_secret_file, "INSIDE-OUTSIDE-ROOT-SECRET")?;

        // 真实操作系统符号链接（Unix 符号链接 / Windows 无需提权的 NTFS 目录联接点）
        #[cfg(unix)]
        {
            std::os::unix::fs::symlink(&outside_dir, allowed_dir.join("real-escape-dir"))?;
            std::os::unix::fs::symlink(
                &outside_sentinel,
                allowed_dir.join("real-escape-file.txt"),
            )?;
            std::os::unix::fs::symlink(
                &inside_secret_dir,
                allowed_dir.join("real-internal-alias"),
            )?;
        }
        #[cfg(windows)]
        {
            for (link_name, target) in [
                ("real-escape-dir", &outside_dir),
                ("real-internal-alias", &inside_secret_dir),
            ] {
                let status = Command::new("cmd")
                    .args(["/C", "mklink", "/J"])
                    .arg(allowed_dir.join(link_name))
                    .arg(target)
                    .status()
                    .with_context(|| format!("Create Windows junction {link_name}"))?;
                ensure!(
                    status.success(),
                    "mklink /J failed for {link_name} -> {}",
                    target.display()
                );
            }
        }

        // 同时配置 fixture 跨平台虚拟符号链接（覆盖非提权 Windows 的文件符号链接场景）
        fs::write(
            context.root.join("fixture-symlinks.json"),
            concat!(
                "{\n",
                "  \"/allowed/virt-escape-dir\": \"../../outside-secret-dir\",\n",
                "  \"/allowed/virt-escape-file.txt\": \"../../outside-sentinel.txt\",\n",
                "  \"/allowed/virt-internal-alias\": \"/inside-secret-dir\"\n",
                "}\n"
            ),
        )?;

        let allowed_roots = vec!["/allowed".to_owned()];

        context.phase("valid confined SFTP operations succeed inside allowed root");
        let entries = client.list_confined("/allowed", &allowed_roots)?;
        ensure!(entries.iter().any(|e| e.name == "normal.txt" && !e.is_dir));
        ensure!(entries.iter().any(|e| e.name == "sub" && e.is_dir));
        let text = client.read_text_file_confined("/allowed/normal.txt", 4096, &allowed_roots)?;
        ensure!(text == "allowed=true\n", "unexpected text: {text:?}");

        client.mkdir_confined("/allowed/created-dir", &allowed_roots)?;
        let created_outcome = client.write_text_file_confined(
            "/allowed/created-dir/note.txt",
            "ok=1\n",
            &allowed_roots,
        )?;
        ensure!(created_outcome.semantics == SftpReplaceSemantics::DirectAtomicOverwrite);
        ensure!(fs::read_to_string(allowed_dir.join("created-dir/note.txt"))? == "ok=1\n");
        client.remove_confined("/allowed/created-dir/note.txt", false, &allowed_roots)?;
        client.remove_confined("/allowed/created-dir", true, &allowed_roots)?;
        ensure!(!allowed_dir.join("created-dir").exists());

        context.phase(
            "escaping and aliased directory symlinks are blocked across all 5 confined APIs",
        );
        for dir_link in [
            "/allowed/real-escape-dir",
            "/allowed/virt-escape-dir",
            "/allowed/real-internal-alias",
            "/allowed/virt-internal-alias",
        ] {
            let list_err = client
                .list_confined(dir_link, &allowed_roots)
                .expect_err("list_confined must reject symlink dir");
            ensure!(
                matches!(list_err, SftpConfinementError::SymlinkEscapeRejected { .. }),
                "list_confined({dir_link}) expected SymlinkEscapeRejected, got {list_err:?}"
            );

            let read_err = client
                .read_text_file_confined(&format!("{dir_link}/secret.txt"), 4096, &allowed_roots)
                .expect_err("read_text_file_confined must reject symlink parent");
            ensure!(
                matches!(read_err, SftpConfinementError::SymlinkEscapeRejected { .. }),
                "read_text_file_confined({dir_link}/secret.txt) expected SymlinkEscapeRejected, got {read_err:?}"
            );

            let write_err = client
                .write_text_file_confined(&format!("{dir_link}/pwned.txt"), "PWNED", &allowed_roots)
                .expect_err("write_text_file_confined must reject symlink parent");
            ensure!(
                matches!(
                    write_err,
                    SftpConfinementError::SymlinkEscapeRejected { .. }
                ),
                "write_text_file_confined({dir_link}/pwned.txt) expected SymlinkEscapeRejected, got {write_err:?}"
            );

            let mkdir_err = client
                .mkdir_confined(&format!("{dir_link}/pwned-dir"), &allowed_roots)
                .expect_err("mkdir_confined must reject symlink parent");
            ensure!(
                matches!(
                    mkdir_err,
                    SftpConfinementError::SymlinkEscapeRejected { .. }
                ),
                "mkdir_confined({dir_link}/pwned-dir) expected SymlinkEscapeRejected, got {mkdir_err:?}"
            );

            let rm_file_err = client
                .remove_confined(&format!("{dir_link}/secret.txt"), false, &allowed_roots)
                .expect_err("remove_confined(file) must reject symlink parent");
            ensure!(
                matches!(
                    rm_file_err,
                    SftpConfinementError::SymlinkEscapeRejected { .. }
                ),
                "remove_confined({dir_link}/secret.txt) expected SymlinkEscapeRejected, got {rm_file_err:?}"
            );

            let rm_dir_err = client
                .remove_confined(dir_link, true, &allowed_roots)
                .expect_err("remove_confined(dir) must reject symlink dir");
            ensure!(
                matches!(
                    rm_dir_err,
                    SftpConfinementError::SymlinkEscapeRejected { .. }
                ),
                "remove_confined({dir_link}, true) expected SymlinkEscapeRejected, got {rm_dir_err:?}"
            );
        }

        context.phase("escaping file symlinks are blocked with zero mutation or leak");
        #[cfg(unix)]
        let file_links = [
            "/allowed/virt-escape-file.txt",
            "/allowed/real-escape-file.txt",
        ];
        #[cfg(not(unix))]
        let file_links = ["/allowed/virt-escape-file.txt"];
        for file_link in file_links {
            let read_err = client
                .read_text_file_confined(file_link, 4096, &allowed_roots)
                .expect_err("read_text_file_confined must reject symlink file");
            ensure!(
                matches!(read_err, SftpConfinementError::SymlinkEscapeRejected { .. }),
                "read_text_file_confined({file_link}) expected SymlinkEscapeRejected, got {read_err:?}"
            );

            let write_err = client
                .write_text_file_confined(file_link, "PWNED", &allowed_roots)
                .expect_err("write_text_file_confined must reject symlink file");
            ensure!(
                matches!(
                    write_err,
                    SftpConfinementError::SymlinkEscapeRejected { .. }
                ),
                "write_text_file_confined({file_link}) expected SymlinkEscapeRejected, got {write_err:?}"
            );

            let rm_err = client
                .remove_confined(file_link, false, &allowed_roots)
                .expect_err("remove_confined must reject symlink file");
            ensure!(
                matches!(rm_err, SftpConfinementError::SymlinkEscapeRejected { .. }),
                "remove_confined({file_link}) expected SymlinkEscapeRejected, got {rm_err:?}"
            );
        }

        // 确认外部与白名单外秘密文件零读取、零写入、零删除
        ensure!(fs::read_to_string(&outside_dir_file)? == "OUTSIDE-DIR-SECRET");
        ensure!(!outside_dir.join("pwned.txt").exists());
        ensure!(!outside_dir.join("pwned-dir").exists());
        ensure!(fs::read(&outside_sentinel)? == b"OUTSIDE-SFTP-ROOT");
        ensure!(fs::read_to_string(&inside_secret_file)? == "INSIDE-OUTSIDE-ROOT-SECRET");
        ensure!(!inside_secret_dir.join("pwned.txt").exists());
        ensure!(!inside_secret_dir.join("pwned-dir").exists());

        context.phase("relative, tilde, ~/.ssh, out-of-root absolute and /etc paths are rejected");
        ensure!(matches!(
            client.list_confined("/allowed", &[]),
            Err(SftpConfinementError::EmptyAllowedRoots)
        ));
        for bad_syntax in ["allowed/normal.txt", "~", "~/.ssh", "~/.ssh/id_ed25519"] {
            let err = client
                .read_text_file_confined(bad_syntax, 4096, &allowed_roots)
                .expect_err("invalid path syntax must be rejected");
            ensure!(
                matches!(err, SftpConfinementError::InvalidPath { .. }),
                "expected InvalidPath for {bad_syntax:?}, got {err:?}"
            );
        }
        for out_of_root in [
            "/home/alice/secret.txt",
            "/allowed2/other.txt",
            "/inside-secret-dir/secret.txt",
        ] {
            let err = client
                .read_text_file_confined(out_of_root, 4096, &allowed_roots)
                .expect_err("out-of-root absolute path must be rejected");
            ensure!(
                matches!(err, SftpConfinementError::OutsideAllowedRoots { .. }),
                "expected OutsideAllowedRoots for {out_of_root:?}, got {err:?}"
            );
        }
        let broad_roots = vec!["/".to_owned()];
        for sensitive in [
            "/etc",
            "/etc/passwd",
            "/boot/vmlinuz",
            "/home/alice/.ssh/authorized_keys",
        ] {
            let err = client
                .list_confined(sensitive, &broad_roots)
                .expect_err("sensitive system/ssh path must be rejected");
            ensure!(
                matches!(err, SftpConfinementError::SensitivePathRejected { .. }),
                "expected SensitivePathRejected for {sensitive:?}, got {err:?}"
            );
        }

        context.phase("unreadable directory fails closed with BackendVerificationUnsupported");
        let denied_err = client
            .list_confined("/allowed/denied-directory", &allowed_roots)
            .expect_err("unreadable directory must fail closed");
        ensure!(
            matches!(
                denied_err,
                SftpConfinementError::BackendVerificationUnsupported { .. }
            ),
            "expected BackendVerificationUnsupported for denied-directory, got {denied_err:?}"
        );
        Ok(())
    })
}

#[test]
#[ignore = "requires native ssh/sftp and fixture venv; loopback-only, run with --ignored"]
fn real_sftp_write_semantics_and_rollback_diagnostics() -> Result<()> {
    run_case(|context| {
        context.trust("server_key.pub")?;
        let client = context.client();

        context.phase("normal create and overwrite report DirectAtomicOverwrite");
        let write_dir = context.root.join("sftp/allowed-write");
        fs::create_dir_all(&write_dir)?;
        let write_roots = vec!["/allowed-write".to_owned()];
        let create_outcome =
            client.write_text_file_confined("/allowed-write/new.txt", "v1\n", &write_roots)?;
        ensure!(create_outcome.semantics == SftpReplaceSemantics::DirectAtomicOverwrite);
        ensure!(fs::read_to_string(write_dir.join("new.txt"))? == "v1\n");

        let overwrite_outcome =
            client.write_text_file_confined("/allowed-write/new.txt", "v2\n", &write_roots)?;
        ensure!(overwrite_outcome.semantics == SftpReplaceSemantics::DirectAtomicOverwrite);
        ensure!(fs::read_to_string(write_dir.join("new.txt"))? == "v2\n");

        let local_bin = context.root.join("upload-outcome.bin");
        fs::write(&local_bin, b"binary-v1")?;
        let up_new = client.upload_with_outcome(&local_bin, "/allowed-write/blob.bin")?;
        ensure!(up_new.semantics == SftpReplaceSemantics::DirectAtomicOverwrite);
        fs::write(&local_bin, b"binary-v2")?;
        let up_over = client.upload_with_outcome(&local_bin, "/allowed-write/blob.bin")?;
        ensure!(up_over.semantics == SftpReplaceSemantics::DirectAtomicOverwrite);
        ensure!(fs::read(write_dir.join("blob.bin"))? == b"binary-v2");
        ensure!(temp_transfer_files(&write_dir)?.is_empty());

        context.phase("SFTP v3-only overwrite falls back and reports BackupSwapWithRollback");
        let v3_dir = context.root.join("sftp/v3-only");
        fs::create_dir_all(&v3_dir)?;
        let v3_cfg = v3_dir.join("app.conf");
        fs::write(&v3_cfg, "old=v3\n")?;
        let v3_roots = vec!["/v3-only".to_owned()];
        let v3_outcome =
            client.write_text_file_confined("/v3-only/app.conf", "new=v3\n", &v3_roots)?;
        ensure!(
            v3_outcome.semantics == SftpReplaceSemantics::BackupSwapWithRollback,
            "expected BackupSwapWithRollback, got {v3_outcome:?}"
        );
        ensure!(
            v3_outcome.note.contains("briefly not exist") || v3_outcome.note.contains("step 2"),
            "BackupSwapWithRollback note must disclose non-atomic window: {}",
            v3_outcome.note
        );
        ensure!(fs::read_to_string(&v3_cfg)? == "new=v3\n");
        ensure!(temp_transfer_files(&v3_dir)?.is_empty());

        context.phase("step-2 rename failure automatically rolls back original file");
        let fail_dir = context.root.join("sftp/fail-commit");
        fs::create_dir_all(&fail_dir)?;
        let fail_cfg = fail_dir.join("config.toml");
        fs::write(&fail_cfg, "original=1\n")?;
        let fail_err = client
            .write_text_file_with_outcome("/fail-commit/config.toml", "broken=2\n")
            .expect_err("step-2 rename failure must fail");
        let fail_msg = format!("{fail_err:#}");
        ensure!(
            fail_msg.contains("restored"),
            "expected restored notice: {fail_msg}"
        );
        ensure!(fs::read_to_string(&fail_cfg)? == "original=1\n");
        ensure!(temp_transfer_files(&fail_dir)?.is_empty());

        context.phase("rollback rename failure preserves backup file and cites .nebulaterm-bak-*");
        let rb_dir = context.root.join("sftp/fail-rollback");
        fs::create_dir_all(&rb_dir)?;
        let rb_cfg = rb_dir.join("config.toml");
        fs::write(&rb_cfg, "precious=1\n")?;
        let rb_err = client
            .write_text_file_with_outcome("/fail-rollback/config.toml", "broken=3\n")
            .expect_err("double commit+rollback failure must fail");
        let rb_msg = format!("{rb_err:#}");
        ensure!(
            rb_msg.contains(".nebulaterm-bak-"),
            "rollback failure error must cite .nebulaterm-bak-* path: {rb_msg}"
        );
        ensure!(
            rb_msg.contains("rollback rename from backup failed"),
            "rollback failure error must not swallow rollback failure: {rb_msg}"
        );

        let mut bak_files = Vec::new();
        let mut part_files = Vec::new();
        for entry in fs::read_dir(&rb_dir)? {
            let entry = entry?;
            let name = entry.file_name().to_string_lossy().into_owned();
            if name.contains(".nebulaterm-bak-") {
                bak_files.push((name, entry.path()));
            } else if name.ends_with(".part") {
                part_files.push(entry.path());
            }
        }
        ensure!(
            part_files.is_empty(),
            "temp .part file should be cleaned up on rollback failure: {part_files:?}"
        );
        ensure!(
            bak_files.len() == 1,
            "expected exactly 1 preserved backup file in fail-rollback, found {bak_files:?}"
        );
        let (bak_name, bak_path) = &bak_files[0];
        ensure!(
            rb_msg.contains(bak_name),
            "error message must contain exact preserved backup filename {bak_name:?}: {rb_msg}"
        );
        ensure!(
            fs::read_to_string(bak_path)? == "precious=1\n",
            "preserved backup file must retain original bytes"
        );
        Ok(())
    })
}

#[test]
#[ignore = "requires native ssh/sftp and fixture venv; loopback-only, run with --ignored"]
fn real_sftp_recursive_upload_mid_batch_commit_failure_rolls_back_earlier_files() -> Result<()> {
    run_case(|context| {
        context.trust("server_key.pub")?;

        // 场景 1：可列举父目录路径（all_listed == true），混合既有文件、新文件、失败文件、未触达既有文件
        context.phase("all_listed mid-batch commit failure rolls back promoted and new files");
        let remote_batch = context.root.join("sftp/batch-rollback");
        fs::create_dir_all(&remote_batch)?;
        fs::write(remote_batch.join("a.txt"), b"OLD-A")?;
        fs::write(remote_batch.join("fail-commit-c.txt"), b"OLD-C")?;
        fs::write(remote_batch.join("z-untouched.txt"), b"OLD-Z")?;

        let local_batch = context.root.join("batch-rollback");
        fs::create_dir_all(&local_batch)?;
        fs::write(local_batch.join("a.txt"), b"NEW-A")?;
        fs::write(local_batch.join("b-new.txt"), b"NEW-ONLY")?;
        fs::write(local_batch.join("fail-commit-c.txt"), b"NEW-C")?;
        fs::write(local_batch.join("z-untouched.txt"), b"NEW-Z")?;

        let err = context
            .client()
            .upload_dir_into(&local_batch, "/")
            .expect_err("mid-batch commit failure must fail upload_dir_into");
        ensure!(!format!("{err:#}").is_empty());
        ensure!(
            fs::read(remote_batch.join("a.txt"))? == b"OLD-A",
            "earlier promoted existing file a.txt must be rolled back to OLD-A"
        );
        ensure!(
            !remote_batch.join("b-new.txt").exists(),
            "earlier promoted new file b-new.txt must be removed on rollback"
        );
        ensure!(
            fs::read(remote_batch.join("fail-commit-c.txt"))? == b"OLD-C",
            "failed commit target fail-commit-c.txt must be restored to OLD-C"
        );
        ensure!(
            fs::read(remote_batch.join("z-untouched.txt"))? == b"OLD-Z",
            "untouched existing file z-untouched.txt must remain OLD-Z"
        );
        ensure!(
            temp_transfer_files(&remote_batch)?.is_empty(),
            "leftover temp/bak files after batch rollback: {:?}",
            temp_transfer_files(&remote_batch)?
        );

        // 场景 2：不可列举父目录兜底路径（!all_listed，使用 fixture 的 denied-directory）
        context.phase("non-listable directory fallback path also rolls back cleanly");
        let remote_denied = context.root.join("sftp/denied-directory");
        fs::create_dir_all(&remote_denied)?;
        fs::write(remote_denied.join("a.txt"), b"OLD-DENIED-A")?;
        fs::write(remote_denied.join("fail-commit-c.txt"), b"OLD-DENIED-C")?;
        fs::write(remote_denied.join("z-untouched.txt"), b"OLD-DENIED-Z")?;

        let local_denied = context.root.join("denied-directory");
        fs::create_dir_all(&local_denied)?;
        fs::write(local_denied.join("a.txt"), b"NEW-DENIED-A")?;
        fs::write(local_denied.join("b-new.txt"), b"NEW-DENIED-ONLY")?;
        fs::write(local_denied.join("fail-commit-c.txt"), b"NEW-DENIED-C")?;
        fs::write(local_denied.join("z-untouched.txt"), b"NEW-DENIED-Z")?;

        let err = context
            .client()
            .upload_dir_into(&local_denied, "/")
            .expect_err("mid-batch commit failure in non-listable dir must fail");
        ensure!(!format!("{err:#}").is_empty());
        ensure!(
            fs::read(remote_denied.join("a.txt"))? == b"OLD-DENIED-A",
            "fallback path must roll back earlier promoted a.txt"
        );
        ensure!(
            !remote_denied.join("b-new.txt").exists(),
            "fallback path must delete earlier promoted new file b-new.txt"
        );
        ensure!(
            fs::read(remote_denied.join("fail-commit-c.txt"))? == b"OLD-DENIED-C",
            "fallback path must restore fail-commit-c.txt"
        );
        ensure!(
            fs::read(remote_denied.join("z-untouched.txt"))? == b"OLD-DENIED-Z",
            "fallback path must preserve z-untouched.txt"
        );
        ensure!(
            temp_transfer_files(&remote_denied)?.is_empty(),
            "leftover temp/bak files in denied-directory: {:?}",
            temp_transfer_files(&remote_denied)?
        );
        Ok(())
    })
}

#[test]
#[ignore = "requires native ssh/sftp and fixture venv; loopback-only, run with --ignored"]
fn real_sftp_recursive_overwrite_upload_and_download_cancel_preserve_targets() -> Result<()> {
    run_case(|context| {
        context.trust("server_key.pub")?;
        let size = 1024 * 1024;
        let old_a: Vec<u8> = (0..size).map(|i| ((i * 3 + 1) % 251) as u8).collect();
        let new_a: Vec<u8> = (0..size).map(|i| ((i * 7 + 9) % 251) as u8).collect();
        let old_b = b"OLD-NESTED-FILE-CONTENT".to_vec();
        let new_b = b"NEW-NESTED-FILE-CONTENT".to_vec();

        context.phase("cancel mid-transfer recursive overwrite upload preserves remote files");
        let remote_parent = context.root.join("sftp/slow-upload");
        let remote_pkg = remote_parent.join("pkg");
        fs::create_dir_all(remote_pkg.join("sub"))?;
        fs::write(remote_pkg.join("big.bin"), &old_a)?;
        fs::write(remote_pkg.join("sub/leaf.txt"), &old_b)?;

        let local_pkg = context.root.join("pkg");
        fs::create_dir_all(local_pkg.join("sub"))?;
        fs::write(local_pkg.join("big.bin"), &new_a)?;
        fs::write(local_pkg.join("sub/leaf.txt"), &new_b)?;

        let cancel_up = Arc::new(AtomicBool::new(false));
        let client_up = context.client().cancellable(Arc::clone(&cancel_up));
        let local_pkg_clone = local_pkg.clone();
        let up_worker =
            thread::spawn(move || client_up.upload_dir_into(&local_pkg_clone, "/slow-upload"));

        wait_for("recursive upload write to start", || {
            for part in temp_transfer_files(&remote_pkg)? {
                if fs::metadata(&part).is_ok_and(|meta| meta.len() > 0) {
                    return Ok(true);
                }
            }
            Ok(
                fs::read(remote_pkg.join("big.bin")).is_ok_and(|cur| cur != old_a)
                    || fs::read(remote_pkg.join("sub/leaf.txt")).is_ok_and(|cur| cur != old_b),
            )
        })?;
        ensure!(fs::read(remote_pkg.join("big.bin"))? == old_a);
        ensure!(fs::read(remote_pkg.join("sub/leaf.txt"))? == old_b);
        cancel_up.store(true, Ordering::Release);

        let err = up_worker
            .join()
            .map_err(|_| anyhow!("recursive upload worker panicked"))?
            .expect_err("cancelled recursive upload must fail");
        ensure!(format!("{err:#}").contains("cancelled"), "{err:#}");
        ensure!(fs::read(remote_pkg.join("big.bin"))? == old_a);
        ensure!(fs::read(remote_pkg.join("sub/leaf.txt"))? == old_b);
        ensure!(
            temp_transfer_files(&remote_pkg)?.is_empty(),
            "leftover temp files after recursive upload cancel: {:?}",
            temp_transfer_files(&remote_pkg)?
        );

        context.phase("subsequent full recursive upload overwrites cleanly without leftovers");
        context
            .client()
            .upload_dir_into(&local_pkg, "/slow-upload")?;
        ensure!(fs::read(remote_pkg.join("big.bin"))? == new_a);
        ensure!(fs::read(remote_pkg.join("sub/leaf.txt"))? == new_b);
        ensure!(temp_transfer_files(&remote_pkg)?.is_empty());

        context.phase("cancel mid-transfer recursive overwrite download preserves local files");
        let remote_dl_tree = context.root.join("sftp/dl-pkg");
        fs::create_dir_all(remote_dl_tree.join("sub"))?;
        fs::write(remote_dl_tree.join("slow-big.bin"), &new_a)?;
        fs::write(remote_dl_tree.join("sub/leaf.txt"), &new_b)?;

        let local_dest_parent = context.root.join("dl-dest");
        let local_dl_pkg = local_dest_parent.join("dl-pkg");
        fs::create_dir_all(local_dl_pkg.join("sub"))?;
        fs::write(local_dl_pkg.join("slow-big.bin"), &old_a)?;
        fs::write(local_dl_pkg.join("sub/leaf.txt"), &old_b)?;

        let cancel_dl = Arc::new(AtomicBool::new(false));
        let client_dl = context.client().cancellable(Arc::clone(&cancel_dl));
        let local_dest_clone = local_dest_parent.clone();
        let dl_worker =
            thread::spawn(move || client_dl.download_tree("/dl-pkg", &local_dest_clone));

        wait_for("recursive download write to start", || {
            for part in temp_transfer_files(&local_dl_pkg)? {
                if fs::metadata(&part).is_ok_and(|meta| meta.len() > 0) {
                    return Ok(true);
                }
            }
            Ok(
                fs::read(local_dl_pkg.join("slow-big.bin")).is_ok_and(|cur| cur != old_a)
                    || fs::read(local_dl_pkg.join("sub/leaf.txt")).is_ok_and(|cur| cur != old_b),
            )
        })?;
        ensure!(fs::read(local_dl_pkg.join("slow-big.bin"))? == old_a);
        ensure!(fs::read(local_dl_pkg.join("sub/leaf.txt"))? == old_b);
        cancel_dl.store(true, Ordering::Release);

        let err = dl_worker
            .join()
            .map_err(|_| anyhow!("recursive download worker panicked"))?
            .expect_err("cancelled recursive download must fail");
        ensure!(format!("{err:#}").contains("cancelled"), "{err:#}");
        ensure!(fs::read(local_dl_pkg.join("slow-big.bin"))? == old_a);
        ensure!(fs::read(local_dl_pkg.join("sub/leaf.txt"))? == old_b);
        ensure!(
            temp_transfer_files(&local_dl_pkg)?.is_empty(),
            "leftover temp files after recursive download cancel: {:?}",
            temp_transfer_files(&local_dl_pkg)?
        );

        context.phase("subsequent full recursive download updates cleanly without leftovers");
        context
            .client()
            .download_tree("/dl-pkg", &local_dest_parent)?;
        ensure!(fs::read(local_dl_pkg.join("slow-big.bin"))? == new_a);
        ensure!(fs::read(local_dl_pkg.join("sub/leaf.txt"))? == new_b);
        ensure!(temp_transfer_files(&local_dl_pkg)?.is_empty());
        Ok(())
    })
}

fn address(port: u16) -> SocketAddr {
    (Ipv4Addr::LOCALHOST, port).into()
}

fn unused_port() -> Result<u16> {
    // PortForward requires a nonzero port; there is an unavoidable short
    // release/rebind race for local listeners, reported as a test failure.
    Ok(TcpListener::bind(address(0))?.local_addr()?.port())
}

fn connect(port: u16) -> Result<TcpStream> {
    let stream = TcpStream::connect_timeout(&address(port), Duration::from_millis(200))?;
    stream.set_read_timeout(Some(Duration::from_secs(2)))?;
    stream.set_write_timeout(Some(Duration::from_secs(2)))?;
    Ok(stream)
}

fn socks_request(stream: &mut TcpStream, target: u16) -> Result<()> {
    stream.write_all(&[5, 1, 0])?;
    let mut method = [0; 2];
    stream.read_exact(&mut method)?;
    ensure!(method == [5, 0], "Unexpected SOCKS5 auth reply: {method:?}");
    let [high, low] = target.to_be_bytes();
    stream.write_all(&[5, 1, 0, 1, 127, 0, 0, 1, high, low])?;
    let mut reply = [0; 4];
    stream.read_exact(&mut reply)?;
    ensure!(
        reply[0..3] == [5, 0, 0],
        "SOCKS5 CONNECT refused: {reply:?}"
    );
    let suffix = match reply[3] {
        1 => 6,
        4 => 18,
        3 => {
            let mut length = [0];
            stream.read_exact(&mut length)?;
            usize::from(length[0]) + 2
        }
        other => bail!("Invalid SOCKS5 address type: {other}"),
    };
    stream.read_exact(&mut vec![0; suffix])?;
    Ok(())
}

fn echo_through(port: u16, socks_target: Option<u16>) -> Result<()> {
    let mut stream = connect(port)?;
    if let Some(target) = socks_target {
        socks_request(&mut stream, target)?;
    }
    let payload: Vec<u8> = (0..32_768).map(|index| (index % 251) as u8).collect();
    stream.write_all(&payload)?;
    let mut received = vec![0; payload.len()];
    stream.read_exact(&mut received)?;
    ensure!(received == payload, "Forwarded echo payload differs");
    Ok(())
}

fn wait_closed(port: u16) -> Result<()> {
    wait_for(&format!("loopback port {port} to close"), || {
        // Rebinding proves the listener is gone without relying on Windows'
        // delayed connection-refused reporting. Drop this probe immediately.
        if TcpListener::bind(address(port)).is_ok() {
            return Ok(true);
        }
        match TcpStream::connect_timeout(&address(port), Duration::from_secs(1)) {
            Ok(_) => Ok(false),
            Err(error) if error.kind() == std::io::ErrorKind::ConnectionRefused => Ok(true),
            Err(error) if error.kind() == std::io::ErrorKind::TimedOut => Ok(false),
            Err(error) => Err(error).context("Check stopped listener"),
        }
    })
}

#[test]
#[ignore = "requires native ssh/sftp and fixture venv; loopback-only, run with --ignored"]
fn real_local_dynamic_and_remote_forwarding_data_and_stop() -> Result<()> {
    run_case(|context| {
        context.trust("server_key.pub")?;
        for kind in [
            ForwardKind::Local,
            ForwardKind::Dynamic,
            ForwardKind::Remote,
        ] {
            context.phase(match kind {
                ForwardKind::Local => "real binary data over local SSH forwarding",
                ForwardKind::Dynamic => {
                    "real SOCKS5 negotiation and binary data over dynamic SSH forwarding"
                }
                ForwardKind::Remote => "real binary data over remote SSH forwarding",
            });
            let port = if kind == ForwardKind::Remote {
                context.remote_port
            } else {
                unused_port()?
            };
            let forward = context.forward(kind, port);
            let mut tunnel = Tunnel::start(&context.host, &forward, &context.options)?;
            let deadline = Instant::now() + WAIT;
            let socks = (kind == ForwardKind::Dynamic).then_some(context.echo_port);
            loop {
                match echo_through(port, socks) {
                    Ok(()) => break,
                    Err(error) => {
                        ensure!(
                            tunnel
                                .is_running()
                                .with_context(|| format!("{kind:?}: {error:#}"))?
                                && Instant::now() < deadline,
                            "{kind:?} data probe failed: {error:#}; tunnel output: {}",
                            tunnel.output()
                        );
                        thread::sleep(POLL);
                    }
                }
            }
            ensure!(
                tunnel.is_running()?,
                "{kind:?} tunnel died after data exchange: {}",
                tunnel.output()
            );
            if kind == ForwardKind::Dynamic {
                context.phase("SOCKS5 cannot reach a non-designated fixture loopback endpoint");
                let mut denied = connect(port)?;
                // This is still solely a fixture-owned endpoint, never a user service.
                ensure!(
                    socks_request(&mut denied, context.host.port).is_err(),
                    "Fixture allowed forwarding to its SSH port"
                );
                echo_through(port, socks)?;
            }
            context.phase("stop forwarding and verify listener closure, not just process exit");
            tunnel.stop()?;
            tunnel.stop()?;
            ensure!(!tunnel.is_running()?);
            wait_closed(port).with_context(|| format!("{kind:?}: {}", tunnel.output()))?;
        }
        Ok(())
    })
}

#[test]
#[ignore = "requires native ssh/sftp and fixture venv; loopback-only, run with --ignored"]
fn real_proxy_jump_never_leaks_destination_password_to_jump_host() -> Result<()> {
    // Ensure Cargo builds the askpass/jump helper binary alongside the integration test.
    let helper_bin = PathBuf::from(env!("CARGO_BIN_EXE_nebulaterm-askpass"));
    ensure!(
        helper_bin.is_file(),
        "Expected helper binary at {}",
        helper_bin.display()
    );
    ssh_transport::askpass::set_helper_override(helper_bin);

    const DEST_SECRET: &str = "DEST_ONLY_MARKER_9f3c2a";

    // Start destination SSH endpoint: password-only (rejects pubkey), accepts DEST_ONLY_MARKER.
    let dest_pw_log_dir = tempfile::tempdir()?;
    let dest_pw_log = dest_pw_log_dir.path().join("dest_passwords.jsonl");
    let mut dest_fixture = Fixture::start_with_args(&[
        "--no-pubkey".into(),
        "--allow-password".into(),
        DEST_SECRET.into(),
        "--password-log".into(),
        dest_pw_log.to_string_lossy().into_owned(),
    ])?;
    let dest_root = dest_fixture.root.path().to_owned();
    let dest_port = ready_number(&dest_root, "port")?;
    let dest_echo_port = ready_number(&dest_root, "echo_port")?;
    let dest_server_pub = fs::read_to_string(dest_root.join("server_key.pub"))?;

    // Case A: jump_sshd ONLY allows password auth (no pubkey) and logs every password attempt.
    // Connection MUST fail, and jump_sshd MUST NEVER receive DEST_ONLY_MARKER.
    {
        let jump_a_pw_log = dest_pw_log_dir.path().join("jump_a_passwords.jsonl");
        let mut jump_a = Fixture::start_with_args(&[
            "--no-pubkey".into(),
            "--allow-password".into(),
            "JUMP_SECRET_DIFFERENT".into(),
            "--password-log".into(),
            jump_a_pw_log.to_string_lossy().into_owned(),
            "--allow-tcp-forward-port".into(),
            dest_port.to_string(),
        ])?;
        let jump_a_root = jump_a.root.path().to_owned();
        let jump_a_port = ready_number(&jump_a_root, "port")?;
        let jump_a_pub = fs::read_to_string(jump_a_root.join("server_key.pub"))?;

        let known_hosts = dest_pw_log_dir.path().join("known_hosts_a");
        fs::write(
            &known_hosts,
            format!(
                "[127.0.0.1]:{jump_a_port} {}\n[127.0.0.1]:{dest_port} {}\n",
                jump_a_pub.trim(),
                dest_server_pub.trim()
            ),
        )?;
        let options = SshOptions {
            known_hosts_file: Some(known_hosts),
        };
        let host = Host {
            id: "r03-case-a".into(),
            label: "R03 Case A".into(),
            address: "127.0.0.1".into(),
            port: dest_port,
            username: "ssh-fixture".into(),
            jump_host: Some(format!("ssh-fixture@127.0.0.1:{jump_a_port}")),
            ..Host::default()
        };
        let secret = AskpassSecret::new(DEST_SECRET)?;
        let sftp_res = SftpClient::new(host, options)
            .with_askpass(secret)
            .list("/");
        ensure!(
            sftp_res.is_err(),
            "Password-only jump host must reject connection without receiving destination password"
        );
        let jump_a_log = fs::read_to_string(&jump_a_pw_log).unwrap_or_default();
        ensure!(
            !jump_a_log.contains(DEST_SECRET) && jump_a_log.trim().is_empty(),
            "SECURITY LEAK: jump_sshd received password attempt(s): {jump_a_log}"
        );
        jump_a.stop()?;
    }

    // Case B: jump_sshd accepts pubkey (and ALSO offers password auth to detect any leak),
    // dest_sshd accepts ONLY DEST_ONLY_MARKER password.
    // Terminal, SFTP, and Tunnel MUST ALL succeed, while jump_sshd receives ZERO passwords.
    {
        let jump_b_pw_log = dest_pw_log_dir.path().join("jump_b_passwords.jsonl");
        let mut jump_b = Fixture::start_with_args(&[
            "--allow-password".into(),
            "JUMP_TRAP_PASSWORD".into(),
            "--password-log".into(),
            jump_b_pw_log.to_string_lossy().into_owned(),
            "--allow-tcp-forward-port".into(),
            dest_port.to_string(),
        ])?;
        let jump_b_root = jump_b.root.path().to_owned();
        let jump_b_port = ready_number(&jump_b_root, "port")?;
        let jump_b_pub = fs::read_to_string(jump_b_root.join("server_key.pub"))?;

        let known_hosts = dest_pw_log_dir.path().join("known_hosts_b");
        fs::write(
            &known_hosts,
            format!(
                "[127.0.0.1]:{jump_b_port} {}\n[127.0.0.1]:{dest_port} {}\n",
                jump_b_pub.trim(),
                dest_server_pub.trim()
            ),
        )?;
        let options = SshOptions {
            known_hosts_file: Some(known_hosts),
        };
        let host = Host {
            id: "r03-case-b".into(),
            label: "R03 Case B".into(),
            address: "127.0.0.1".into(),
            port: dest_port,
            username: "ssh-fixture".into(),
            identity_file: Some(jump_b_root.join("client_key")),
            jump_host: Some(format!("ssh-fixture@127.0.0.1:{jump_b_port}")),
            ..Host::default()
        };
        let secret = AskpassSecret::new(DEST_SECRET)?;

        // 1. SFTP through key-authed jump host to password-authed dest host
        let entries = SftpClient::new(host.clone(), options.clone())
            .with_askpass(secret.clone())
            .list("/")?;
        ensure!(
            !entries.is_empty(),
            "SFTP listing through jump host was empty"
        );

        // 2. Interactive Terminal through key-authed jump host to password-authed dest host
        let mut term =
            TerminalSession::ssh_with_askpass(&host, &options, Some(&secret), 30, 120, 100)?;
        wait_screen(&mut term, "FIXTURE-SHELL-READY")?;
        term.write(b"ping\r")?;
        wait_screen(&mut term, "SSH-FIXTURE-PONG-7f3a")?;
        term.close()?;

        // 3. Port-forwarding Tunnel through key-authed jump host to password-authed dest host
        let local_port = unused_port()?;
        let forward = PortForward {
            id: "r03-tunnel".into(),
            name: "R03 Jump Tunnel".into(),
            host_id: host.id.clone(),
            kind: ForwardKind::Local,
            bind_port: local_port,
            target_address: "127.0.0.1".into(),
            target_port: dest_echo_port,
            auto_start: false,
        };
        let mut tunnel = Tunnel::start_with_askpass(&host, &forward, &options, Some(&secret))?;
        let deadline = Instant::now() + WAIT;
        loop {
            match echo_through(local_port, None) {
                Ok(()) => break,
                Err(error) => {
                    ensure!(
                        tunnel.is_running()? && Instant::now() < deadline,
                        "Jump tunnel probe failed: {error:#}; output: {}",
                        tunnel.output()
                    );
                    thread::sleep(POLL);
                }
            }
        }
        tunnel.stop()?;
        wait_closed(local_port)?;

        let jump_b_log = fs::read_to_string(&jump_b_pw_log).unwrap_or_default();
        ensure!(
            jump_b_log.trim().is_empty(),
            "SECURITY LEAK: jump_sshd received unexpected password attempt(s): {jump_b_log}"
        );
        let dest_log = fs::read_to_string(&dest_pw_log).unwrap_or_default();
        ensure!(
            dest_log.contains(DEST_SECRET),
            "Expected destination host to receive DEST_ONLY_MARKER"
        );
        jump_b.stop()?;
    }

    dest_fixture.stop()?;
    Ok(())
}

#[test]
#[ignore = "requires native ssh and fixture venv; loopback-only, run with --ignored"]
fn real_new_host_terminal_host_key_confirmation_with_and_without_saved_password() -> Result<()> {
    let helper_bin = PathBuf::from(env!("CARGO_BIN_EXE_nebulaterm-askpass"));
    ensure!(
        helper_bin.is_file(),
        "Expected helper binary at {}",
        helper_bin.display()
    );
    ssh_transport::askpass::set_helper_override(helper_bin);

    const NEW_HOST_SECRET: &str = "NEW_HOST_PW_7a4e1c";
    let work_dir = TempDir::new().context("Create temp dir for new-host E2E")?;
    let pw_log = work_dir.path().join("passwords.jsonl");

    // Server accepts both pubkey (for non-password test) and password NEW_HOST_SECRET (for saved-password test).
    let mut fixture = Fixture::start_with_args(&[
        "--allow-password".into(),
        NEW_HOST_SECRET.into(),
        "--password-log".into(),
        pw_log.to_string_lossy().into_owned(),
    ])?;
    let root = fixture.root.path().to_owned();
    let port = ready_number(&root, "port")?;

    let host_password_only = Host {
        id: "new-host-pw".into(),
        label: "New Host With Password".into(),
        address: "127.0.0.1".into(),
        port,
        username: "ssh-fixture".into(),
        ..Host::default()
    };
    let secret = AskpassSecret::new(NEW_HOST_SECRET)?;

    // Case A: Saved password + non-existent known_hosts + user REJECTS host key -> fails closed, known_hosts untouched.
    {
        let known_hosts = work_dir.path().join("reject_case/known_hosts");
        let options = SshOptions {
            known_hosts_file: Some(known_hosts.clone()),
        };
        let mut term = TerminalSession::ssh_with_askpass(
            &host_password_only,
            &options,
            Some(&secret),
            30,
            120,
            100,
        )?;
        let prompt = wait_host_key_prompt(&term)?;
        ensure!(
            prompt.prompt().contains("authenticity of host")
                && prompt.prompt().contains("SHA256:")
                && prompt.prompt().contains("continue connecting"),
            "Unexpected host-key prompt text: {}",
            prompt.prompt()
        );
        prompt.reject();
        wait_screen(&mut term, "Host key verification failed")?;
        wait_for("rejected SSH session to exit", || Ok(term.is_finished()))?;
        term.close()?;
        let kh_text = fs::read_to_string(&known_hosts).unwrap_or_default();
        ensure!(
            kh_text.trim().is_empty(),
            "Rejected host key must not be persisted into known_hosts: {kh_text}"
        );
        let logged = fs::read_to_string(&pw_log).unwrap_or_default();
        ensure!(
            logged.trim().is_empty(),
            "Password must never be sent after host-key rejection: {logged}"
        );
    }

    // Case B: Saved password + non-existent known_hosts + user APPROVES host key -> writes known_hosts and logs in.
    let approved_known_hosts = work_dir.path().join("approve_case/known_hosts");
    let approved_options = SshOptions {
        known_hosts_file: Some(approved_known_hosts.clone()),
    };
    {
        let mut term = TerminalSession::ssh_with_askpass(
            &host_password_only,
            &approved_options,
            Some(&secret),
            30,
            120,
            100,
        )?;
        let prompt = wait_host_key_prompt(&term)?;
        ensure!(
            prompt.prompt().contains("SHA256:"),
            "Expected fingerprint in host-key prompt: {}",
            prompt.prompt()
        );
        prompt.approve();
        wait_screen(&mut term, "FIXTURE-SHELL-READY")?;
        term.write(b"ping\r")?;
        wait_screen(&mut term, "SSH-FIXTURE-PONG-7f3a")?;
        term.close()?;

        let kh_text = fs::read_to_string(&approved_known_hosts)
            .context("Expected OpenSSH to create known_hosts after approval")?;
        ensure!(
            kh_text.contains(&format!("[127.0.0.1]:{port}")),
            "Expected approved known_hosts to record [127.0.0.1]:{port}, got: {kh_text}"
        );

        // Reconnecting now succeeds without prompting again.
        let mut second = TerminalSession::ssh_with_askpass(
            &host_password_only,
            &approved_options,
            Some(&secret),
            30,
            120,
            100,
        )?;
        wait_screen(&mut second, "FIXTURE-SHELL-READY")?;
        ensure!(
            second.take_host_key_prompt().is_none(),
            "Already trusted host must not prompt for host key again"
        );
        second.close()?;
    }

    // Case C: Changed host key with saved password MUST still fail without prompting to trust.
    {
        let other_pub = fs::read_to_string(root.join("changed_key.pub"))?;
        fs::write(
            &approved_known_hosts,
            format!("[127.0.0.1]:{port} {}\n", other_pub.trim()),
        )?;
        let mut changed = TerminalSession::ssh_with_askpass(
            &host_password_only,
            &approved_options,
            Some(&secret),
            30,
            120,
            100,
        )?;
        wait_screen(&mut changed, "REMOTE HOST IDENTIFICATION HAS CHANGED")?;
        wait_for("changed-key SSH session to exit", || {
            Ok(changed.is_finished())
        })?;
        ensure!(
            changed.take_host_key_prompt().is_none(),
            "Changed host key must never trigger an interactive trust prompt"
        );
        changed.close()?;
    }

    // Case D: Without saved password + fresh known_hosts -> prompts inside ConPTY and trusts on `yes\r`.
    {
        let pty_known_hosts = work_dir.path().join("pty_case/known_hosts");
        let pty_options = SshOptions {
            known_hosts_file: Some(pty_known_hosts.clone()),
        };
        let host_with_key = Host {
            id: "new-host-key".into(),
            label: "New Host Interactive PTY".into(),
            address: "127.0.0.1".into(),
            port,
            username: "ssh-fixture".into(),
            identity_file: Some(root.join("client_key")),
            ..Host::default()
        };
        let mut term = TerminalSession::ssh(&host_with_key, &pty_options, 30, 120, 100)?;
        wait_screen(&mut term, "continue connecting")?;
        term.write(b"yes\r")?;
        wait_screen(&mut term, "FIXTURE-SHELL-READY")?;
        term.close()?;
        let kh_text = fs::read_to_string(&pty_known_hosts)?;
        ensure!(
            kh_text.contains(&format!("[127.0.0.1]:{port}")),
            "Expected PTY approval to write known_hosts: {kh_text}"
        );
    }

    fixture.stop()?;
    Ok(())
}

fn wait_host_key_prompt(session: &TerminalSession) -> Result<ssh_transport::PendingHostKeyPrompt> {
    let deadline = Instant::now() + WAIT;
    loop {
        if let Some(prompt) = session.take_host_key_prompt() {
            return Ok(prompt);
        }
        ensure!(
            Instant::now() < deadline,
            "Timed out waiting for SSH host-key confirmation prompt; terminal screen:\n{}",
            session.contents()
        );
        thread::sleep(POLL);
    }
}
