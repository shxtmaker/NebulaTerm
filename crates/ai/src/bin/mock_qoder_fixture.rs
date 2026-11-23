//! Local test double for AI CLI stream and plain-text protocols. Never contacts external services.
//! Used only to exercise the crate's success and cancellation paths without an account session.

use std::io::{Read, Write};
use std::path::PathBuf;
use std::time::Duration;

#[derive(Default)]
struct FixtureConfig {
    probe_delay_ms: Option<u64>,
    record_file: Option<PathBuf>,
    mode: Option<String>,
}

fn load_config() -> FixtureConfig {
    let Ok(exe) = std::env::current_exe() else {
        return FixtureConfig::default();
    };
    let mut candidates = Vec::with_capacity(3);
    let mut appended = exe.as_os_str().to_os_string();
    appended.push(".cfg");
    candidates.push(PathBuf::from(appended));
    candidates.push(exe.with_extension("cfg"));
    if let Some(dir) = exe.parent() {
        candidates.push(dir.join("mock_qoder_fixture.cfg"));
    }
    for path in candidates {
        if let Ok(contents) = std::fs::read_to_string(&path) {
            return parse_config(&contents);
        }
    }
    FixtureConfig::default()
}

fn parse_config(contents: &str) -> FixtureConfig {
    let mut config = FixtureConfig::default();
    for raw_line in contents.lines() {
        let line = raw_line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let Some((key, value)) = line.split_once('=') else {
            continue;
        };
        let key = key.trim();
        let value = value.trim();
        match key {
            "probe_delay_ms" => {
                if let Ok(ms) = value.parse::<u64>() {
                    config.probe_delay_ms = Some(ms);
                }
            }
            "record_file" => {
                if !value.is_empty() {
                    config.record_file = Some(PathBuf::from(value));
                }
            }
            "mode" => {
                if !value.is_empty() {
                    config.mode = Some(value.to_ascii_lowercase());
                }
            }
            _ => {}
        }
    }
    config
}

fn maybe_delay_probe(config: &FixtureConfig) {
    if let Some(ms) = config.probe_delay_ms {
        std::thread::sleep(Duration::from_millis(ms));
    }
}

fn main() {
    let config = load_config();
    let args: Vec<String> = std::env::args().skip(1).collect();
    if args.iter().any(|a| a == "--version" || a == "-v") {
        maybe_delay_probe(&config);
        let label = config.mode.as_deref().unwrap_or("qoder");
        println!("mock-{label}-fixture 0.0.0 (local test double)");
        return;
    }
    if args.iter().any(|a| a == "--help" || a == "-h") {
        maybe_delay_probe(&config);
        println!(
            "Usage: mock-qoder-fixture [options] [query...]\n\
             Options:\n\
             --config-dir <dir>  --cwd <dir>  --tools <tools...>  --disallowed-tools <tool>\n\
             --strict-mcp-config  --permission-mode <mode>  --max-output-tokens <n>\n\
             --no-session-persistence  --settings <file>  -p, --print  --output-format <fmt>"
        );
        return;
    }

    let mut prompt = Vec::new();
    let _ = std::io::stdin().read_to_end(&mut prompt);
    if prompt.is_empty() {
        if let Some(last) = args.last().filter(|arg| !arg.starts_with('-')) {
            prompt = last.as_bytes().to_vec();
        }
    }
    if let Some(record_file) = &config.record_file {
        if let Some(parent) = record_file.parent().filter(|p| !p.as_os_str().is_empty()) {
            let _ = std::fs::create_dir_all(parent);
        }
        let _ = std::fs::write(record_file, prompt.len().to_string());
    }

    let answer = format!(
        "LOCAL MOCK FIXTURE ({}) - received {} prompt bytes. Checklist: verify backups, review disk growth, confirm monitoring alerts.",
        config.mode.as_deref().unwrap_or("qoder"),
        prompt.len()
    );
    let stdout = std::io::stdout();
    let mut out = stdout.lock();

    match config.mode.as_deref() {
        Some("claude") => {
            let records = [
                serde_json::json!({"type":"system","subtype":"init","tools":["Bash","Read"]}),
                serde_json::json!({"type":"assistant","message":{"id":"m1","content":[{"type":"text","text":answer}]}}),
                serde_json::json!({"type":"result","subtype":"success","is_error":false,"result":answer}),
            ];
            for record in records {
                let _ = writeln!(out, "{record}");
                let _ = out.flush();
            }
        }
        Some("codex") => {
            let records = [
                serde_json::json!({"type":"thread.started","thread_id":"th-mock"}),
                serde_json::json!({"type":"turn.started"}),
                serde_json::json!({"type":"item.completed","item":{"id":"it-1","type":"agent_message","text":answer}}),
                serde_json::json!({"type":"turn.completed","usage":{"input_tokens":12,"output_tokens":8}}),
            ];
            for record in records {
                let _ = writeln!(out, "{record}");
                let _ = out.flush();
            }
        }
        Some("gemini") => {
            let records = [
                serde_json::json!({"type":"init","session_id":"gem-mock","model":"gemini-2.5-pro"}),
                serde_json::json!({"type":"message","role":"assistant","content":answer}),
                serde_json::json!({"type":"result","status":"success","response":answer}),
            ];
            for record in records {
                let _ = writeln!(out, "{record}");
                let _ = out.flush();
            }
        }
        Some("plaintext") => {
            let _ = writeln!(out, "{answer}");
            let _ = out.flush();
        }
        _ => {
            let records = [
                serde_json::json!({"type":"system","subtype":"init","tools":[]}),
                serde_json::json!({"type":"assistant","message":{"id":"m1","content":[{"type":"text","text":answer}]}}),
                serde_json::json!({"type":"result","subtype":"success","is_error":false,"result":answer}),
            ];
            for record in records {
                let _ = writeln!(out, "{record}");
                let _ = out.flush();
            }
        }
    }
}
