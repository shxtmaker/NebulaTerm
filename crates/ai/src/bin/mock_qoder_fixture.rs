//! Local test double for the Qoder CLI stream protocol. Never contacts Qoder.
//! Used only to exercise the app's success path without an account session.

use std::io::{Read, Write};

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    if args.iter().any(|a| a == "--version" || a == "-v") {
        println!("mock-qoder-fixture 0.0.0 (local test double, not Qoder)");
        return;
    }
    if args.iter().any(|a| a == "--help" || a == "-h") {
        println!(
            "Usage: mock-qoder-fixture [options] [query...]\n\
             Options:\n\
             --config-dir <dir>  --cwd <dir>  --tools <tools...>  --disallowed-tools <tool>\n\
             --strict-mcp-config  --permission-mode <mode>  --max-output-tokens <n>\n\
             --no-session-persistence  --settings <file>  -p, --print  --output-format <fmt>"
        );
        return;
    }
    let mut prompt = String::new();
    let _ = std::io::stdin().read_to_string(&mut prompt);
    let answer = format!(
        "LOCAL MOCK FIXTURE - not real Qoder inference. Received {} prompt bytes. Checklist: verify backups, review disk growth, confirm monitoring alerts.",
        prompt.len()
    );
    let init = serde_json::json!({"type":"system","subtype":"init","tools":[]});
    let assistant = serde_json::json!({"type":"assistant","message":{"id":"m1","content":[{"type":"text","text":answer}]}});
    let result =
        serde_json::json!({"type":"result","subtype":"success","is_error":false,"result":answer});
    let stdout = std::io::stdout();
    let mut out = stdout.lock();
    for record in [init, assistant, result] {
        let _ = writeln!(out, "{record}");
        let _ = out.flush();
    }
}
