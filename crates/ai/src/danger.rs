//! 命令行与 SFTP 删除操作的高危风险分级器。
//!
//! **安全声明**：本模块仅用于 UI 风险标注与理由提示，**绝不作为任何命令自动放行的依据**。
//! 即使返回 [`RiskLevel::ReadOnlyHint`]，也只表示静态语法特征偏向只读检查，
//! 不得绕过策略网关或人工审批确认流程。

use regex::Regex;
use std::sync::LazyLock;

static SQL_DESTRUCTIVE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r#"(?i)\b(?:drop\s+(?:database|schema|table)|truncate\s+table|truncate\s+[a-z_`"\[]\w*)\b"#,
    )
    .expect("constant sql-destructive regex")
});

static PROCESS_SUBSTITUTION_FETCH: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r"(?i)\b(?:sh|bash|zsh|dash|ksh|fish|ash|python\d*|perl|ruby|source|\.)\b[^;\n]*<\(\s*(?:curl|wget|fetch)\b",
    )
    .expect("constant process-substitution-fetch regex")
});

/// 静态风险等级（按严重度递增排序）。
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum RiskLevel {
    /// 单行、无复合/重定向/子壳/敏感路径，且匹配明确只读检查前缀的提示级别（仍不可免确认）。
    ReadOnlyHint,
    /// 普通命令、复合语句、重定向、脚本解释器、交互/提权程序或任何未知命令。
    StandardOrUnknown,
    /// 破坏性删除、磁盘格式化、系统关机重启、远端管道执行、敏感系统路径写入/删除等高危操作。
    HighRisk,
}

/// 风险评估的具体触发原因条目。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RiskReason {
    /// 稳定的机器可读原因码，供 UI 本地化与审计展示。
    pub code: &'static str,
    /// 面向诊断与回退展示的英文说明。
    pub message: String,
}

/// 命令或 SFTP 删除操作的风险评估结果。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RiskAssessment {
    pub level: RiskLevel,
    pub reasons: Vec<RiskReason>,
}

/// 评估单条或复合 Shell 命令的静态风险等级（仅用于 UI 警示，绝不作为放行依据）。
pub fn assess_command(command: &str) -> RiskAssessment {
    assess_command_inner(command, 0)
}

/// 评估远端 SFTP 删除目标路径的风险等级（SFTP 删除恒为高危操作）。
pub fn assess_sftp_delete(path: &str) -> RiskAssessment {
    let mut level = RiskLevel::HighRisk;
    let mut reasons = Vec::new();
    push_reason(
        &mut reasons,
        &mut level,
        RiskLevel::HighRisk,
        "sftp_delete",
        "Remote SFTP deletion permanently removes the target file or directory",
    );

    let trimmed = path.trim();
    let has_dotdot = trimmed.split('/').any(|seg| seg == "..");
    if trimmed.is_empty()
        || !trimmed.starts_with('/')
        || trimmed.starts_with('~')
        || has_dotdot
        || trimmed.contains('\\')
        || trimmed.chars().any(char::is_control)
    {
        push_reason(
            &mut reasons,
            &mut level,
            RiskLevel::HighRisk,
            "unsafe_path_syntax",
            "Target SFTP path must be a normalized absolute POSIX path without '..', '~', '\\', or control characters",
        );
    }

    if is_critical_root_or_system_dir(trimmed) {
        push_reason(
            &mut reasons,
            &mut level,
            RiskLevel::HighRisk,
            "critical_path_delete",
            "Target path points to root or a critical system directory",
        );
    }

    if is_sensitive_system_path(trimmed) {
        push_reason(
            &mut reasons,
            &mut level,
            RiskLevel::HighRisk,
            "sensitive_path_mutation",
            "Target path lies inside a sensitive system or SSH directory (/etc, /boot, .ssh)",
        );
    }

    RiskAssessment { level, reasons }
}

fn assess_command_inner(command: &str, depth: u8) -> RiskAssessment {
    let trimmed = command.trim();
    if trimmed.is_empty() {
        return RiskAssessment {
            level: RiskLevel::StandardOrUnknown,
            reasons: vec![RiskReason {
                code: "empty_command",
                message: "Command input is empty".to_string(),
            }],
        };
    }

    let mut level = RiskLevel::ReadOnlyHint;
    let mut reasons = Vec::new();

    if command.contains('\0') {
        push_reason(
            &mut reasons,
            &mut level,
            RiskLevel::StandardOrUnknown,
            "control_character",
            "Command contains NUL byte control character",
        );
    }
    if command.contains('\n') || command.contains('\r') {
        push_reason(
            &mut reasons,
            &mut level,
            RiskLevel::StandardOrUnknown,
            "multiline_script",
            "Multiline script input requires manual review",
        );
    }

    let parsed = parse_shell_command(command);
    if parsed.has_compound {
        push_reason(
            &mut reasons,
            &mut level,
            RiskLevel::StandardOrUnknown,
            "compound_or_subshell",
            "Command contains compound operators, pipelines, or subshell syntax",
        );
    }
    if parsed.has_subshell {
        push_reason(
            &mut reasons,
            &mut level,
            RiskLevel::StandardOrUnknown,
            "subshell_expansion",
            "Command contains command substitution ($(...) or backticks)",
        );
    }
    if parsed.has_redirect {
        push_reason(
            &mut reasons,
            &mut level,
            RiskLevel::StandardOrUnknown,
            "redirection",
            "Command uses shell I/O redirection",
        );
    }

    if SQL_DESTRUCTIVE.is_match(command) {
        push_reason(
            &mut reasons,
            &mut level,
            RiskLevel::HighRisk,
            "destructive_db",
            "Command contains destructive database statements (DROP DATABASE/TABLE or TRUNCATE)",
        );
    }
    if PROCESS_SUBSTITUTION_FETCH.is_match(command) {
        push_reason(
            &mut reasons,
            &mut level,
            RiskLevel::HighRisk,
            "curl_pipe_shell",
            "Command executes fetched remote content directly via shell or interpreter",
        );
    }

    for pipeline in &parsed.compounds {
        assess_pipeline(pipeline, depth, &mut reasons, &mut level);
    }

    let is_simple_single_segment = parsed.compounds.len() == 1
        && parsed.compounds[0].len() == 1
        && !parsed.has_compound
        && !parsed.has_subshell
        && !parsed.has_redirect
        && !command.contains('\n')
        && !command.contains('\r')
        && !command.contains('\0');

    if level == RiskLevel::ReadOnlyHint
        && reasons.is_empty()
        && is_simple_single_segment
        && is_read_only_whitelist(&parsed.compounds[0][0].tokens)
    {
        push_reason(
            &mut reasons,
            &mut level,
            RiskLevel::ReadOnlyHint,
            "read_only_hint",
            "Matches static read-only inspection prefix (advisory hint only, never auto-approves)",
        );
        return RiskAssessment { level, reasons };
    }

    if reasons.is_empty() || level == RiskLevel::ReadOnlyHint {
        push_reason(
            &mut reasons,
            &mut level,
            RiskLevel::StandardOrUnknown,
            "unknown_or_unverified_command",
            "Command is not on the static read-only hint list and requires review",
        );
    }

    RiskAssessment { level, reasons }
}

#[derive(Debug, Clone)]
struct DangerToken {
    text: String,
    is_output_redirect_target: bool,
}

#[derive(Debug, Default)]
struct Segment {
    tokens: Vec<DangerToken>,
}

#[derive(Debug, Default)]
struct ParsedShell {
    compounds: Vec<Vec<Segment>>,
    has_compound: bool,
    has_subshell: bool,
    has_redirect: bool,
}

fn parse_shell_command(input: &str) -> ParsedShell {
    let mut parsed = ParsedShell::default();
    let mut current_pipeline: Vec<Segment> = Vec::new();
    let mut current_seg = Segment::default();
    let mut current_tok = String::new();
    let mut token_active = false;
    let mut next_is_redirect_target = false;
    let mut quote: Option<char> = None;
    let mut chars = input.chars().peekable();

    let flush_token =
        |seg: &mut Segment, tok: &mut String, active: &mut bool, is_redir: &mut bool| {
            if *active {
                seg.tokens.push(DangerToken {
                    text: std::mem::take(tok),
                    is_output_redirect_target: *is_redir,
                });
                *active = false;
                *is_redir = false;
            }
        };

    let flush_segment = |pipeline: &mut Vec<Segment>, seg: &mut Segment| {
        if !seg.tokens.is_empty() {
            pipeline.push(std::mem::take(seg));
        }
    };

    let flush_pipeline = |compounds: &mut Vec<Vec<Segment>>, pipeline: &mut Vec<Segment>| {
        if !pipeline.is_empty() {
            compounds.push(std::mem::take(pipeline));
        }
    };

    while let Some(ch) = chars.next() {
        if let Some(q) = quote {
            if q == '\'' {
                if ch == '\'' {
                    quote = None;
                } else {
                    current_tok.push(ch);
                }
            } else if ch == '\\' {
                if let Some(&next) = chars.peek()
                    && matches!(next, '"' | '\\' | '$' | '`')
                {
                    current_tok.push(chars.next().expect("peeked char"));
                } else {
                    current_tok.push('\\');
                }
            } else if ch == '"' {
                quote = None;
            } else {
                if (ch == '$' && chars.peek() == Some(&'(')) || ch == '`' {
                    parsed.has_subshell = true;
                }
                current_tok.push(ch);
            }
            continue;
        }

        match ch {
            '\'' | '"' => {
                quote = Some(ch);
                token_active = true;
            }
            '\\' => {
                token_active = true;
                if let Some(escaped) = chars.next() {
                    current_tok.push(escaped);
                }
            }
            ' ' | '\t' => {
                flush_token(
                    &mut current_seg,
                    &mut current_tok,
                    &mut token_active,
                    &mut next_is_redirect_target,
                );
            }
            ';' | '\n' | '\r' => {
                if ch == ';' {
                    parsed.has_compound = true;
                }
                flush_token(
                    &mut current_seg,
                    &mut current_tok,
                    &mut token_active,
                    &mut next_is_redirect_target,
                );
                next_is_redirect_target = false;
                flush_segment(&mut current_pipeline, &mut current_seg);
                flush_pipeline(&mut parsed.compounds, &mut current_pipeline);
            }
            '|' => {
                parsed.has_compound = true;
                flush_token(
                    &mut current_seg,
                    &mut current_tok,
                    &mut token_active,
                    &mut next_is_redirect_target,
                );
                next_is_redirect_target = false;
                if chars.peek() == Some(&'|') {
                    chars.next();
                    flush_segment(&mut current_pipeline, &mut current_seg);
                    flush_pipeline(&mut parsed.compounds, &mut current_pipeline);
                } else {
                    if chars.peek() == Some(&'&') {
                        chars.next();
                    }
                    flush_segment(&mut current_pipeline, &mut current_seg);
                }
            }
            '&' => {
                if chars.peek() == Some(&'>') {
                    chars.next();
                    if chars.peek() == Some(&'>') {
                        chars.next();
                    }
                    parsed.has_redirect = true;
                    flush_token(
                        &mut current_seg,
                        &mut current_tok,
                        &mut token_active,
                        &mut next_is_redirect_target,
                    );
                    next_is_redirect_target = true;
                } else {
                    parsed.has_compound = true;
                    if chars.peek() == Some(&'&') {
                        chars.next();
                    }
                    flush_token(
                        &mut current_seg,
                        &mut current_tok,
                        &mut token_active,
                        &mut next_is_redirect_target,
                    );
                    next_is_redirect_target = false;
                    flush_segment(&mut current_pipeline, &mut current_seg);
                    flush_pipeline(&mut parsed.compounds, &mut current_pipeline);
                }
            }
            '>' => {
                parsed.has_redirect = true;
                // 若重定向符紧跟在文件描述符 `1` / `2` 后，则不把描述符数字拆作普通参数
                if token_active && matches!(current_tok.as_str(), "1" | "2") {
                    current_tok.clear();
                    token_active = false;
                } else {
                    flush_token(
                        &mut current_seg,
                        &mut current_tok,
                        &mut token_active,
                        &mut next_is_redirect_target,
                    );
                }
                if matches!(chars.peek(), Some('>' | '|')) {
                    chars.next();
                }
                if chars.peek() == Some(&'&') {
                    chars.next();
                    next_is_redirect_target = false;
                } else {
                    next_is_redirect_target = true;
                }
            }
            '<' => {
                if chars.peek() == Some(&'(') {
                    chars.next();
                    parsed.has_compound = true;
                    parsed.has_subshell = true;
                    flush_token(
                        &mut current_seg,
                        &mut current_tok,
                        &mut token_active,
                        &mut next_is_redirect_target,
                    );
                    next_is_redirect_target = false;
                    flush_segment(&mut current_pipeline, &mut current_seg);
                } else {
                    parsed.has_redirect = true;
                    flush_token(
                        &mut current_seg,
                        &mut current_tok,
                        &mut token_active,
                        &mut next_is_redirect_target,
                    );
                    while matches!(chars.peek(), Some('<' | '>')) {
                        chars.next();
                    }
                    next_is_redirect_target = false;
                }
            }
            '$' if chars.peek() == Some(&'(') => {
                parsed.has_subshell = true;
                parsed.has_compound = true;
                chars.next();
                flush_token(
                    &mut current_seg,
                    &mut current_tok,
                    &mut token_active,
                    &mut next_is_redirect_target,
                );
                next_is_redirect_target = false;
                flush_segment(&mut current_pipeline, &mut current_seg);
            }
            '`' => {
                parsed.has_subshell = true;
                parsed.has_compound = true;
                flush_token(
                    &mut current_seg,
                    &mut current_tok,
                    &mut token_active,
                    &mut next_is_redirect_target,
                );
                next_is_redirect_target = false;
                flush_segment(&mut current_pipeline, &mut current_seg);
            }
            '(' | ')' => {
                parsed.has_compound = true;
                flush_token(
                    &mut current_seg,
                    &mut current_tok,
                    &mut token_active,
                    &mut next_is_redirect_target,
                );
                next_is_redirect_target = false;
                flush_segment(&mut current_pipeline, &mut current_seg);
            }
            _ => {
                token_active = true;
                current_tok.push(ch);
            }
        }
    }

    flush_token(
        &mut current_seg,
        &mut current_tok,
        &mut token_active,
        &mut next_is_redirect_target,
    );
    flush_segment(&mut current_pipeline, &mut current_seg);
    flush_pipeline(&mut parsed.compounds, &mut current_pipeline);
    parsed
}

fn assess_pipeline(
    pipeline: &[Segment],
    depth: u8,
    reasons: &mut Vec<RiskReason>,
    level: &mut RiskLevel,
) {
    let mut saw_remote_fetch = false;

    for seg in pipeline {
        // 1. 输出重定向到敏感系统路径
        for tok in &seg.tokens {
            if tok.is_output_redirect_target && is_sensitive_system_path(&tok.text) {
                push_reason(
                    reasons,
                    level,
                    RiskLevel::HighRisk,
                    "sensitive_path_mutation",
                    "Output redirection targets a sensitive system or SSH path (/etc, /boot, .ssh)",
                );
            }
        }

        let resolution = resolve_segment_command(&seg.tokens);
        if resolution.has_priv_esc {
            push_reason(
                reasons,
                level,
                RiskLevel::StandardOrUnknown,
                "interactive_or_privilege_escalation",
                "Command invokes a privilege escalation wrapper (sudo/doas/pkexec)",
            );
        }
        if resolution.has_env_prefix {
            push_reason(
                reasons,
                level,
                RiskLevel::StandardOrUnknown,
                "env_override",
                "Command sets inline environment variables before execution",
            );
        }

        let Some((cmd_idx, cmd_name)) = resolution.command else {
            continue;
        };
        let args = &seg.tokens[(cmd_idx + 1)..];

        if saw_remote_fetch && is_script_interpreter(&cmd_name) {
            push_reason(
                reasons,
                level,
                RiskLevel::HighRisk,
                "curl_pipe_shell",
                "Pipeline downloads remote content and executes it in a shell or interpreter",
            );
        }
        if matches!(cmd_name.as_str(), "curl" | "wget" | "fetch") {
            saw_remote_fetch = true;
        }

        assess_single_command(&cmd_name, args, depth, reasons, level);
    }
}

fn assess_single_command(
    cmd_name: &str,
    args: &[DangerToken],
    depth: u8,
    reasons: &mut Vec<RiskReason>,
    level: &mut RiskLevel,
) {
    match cmd_name {
        "rm" => assess_rm(args, reasons, level),
        "rmdir" | "unlink" => {
            for arg in args {
                if arg.is_output_redirect_target || arg.text.starts_with('-') {
                    continue;
                }
                if is_critical_root_or_system_dir(&arg.text) || is_sensitive_system_path(&arg.text)
                {
                    push_reason(
                        reasons,
                        level,
                        RiskLevel::HighRisk,
                        "critical_or_sensitive_delete",
                        "Deletion targets root, a critical directory, or a sensitive system path",
                    );
                }
            }
        }
        "remove-item" => {
            if args
                .iter()
                .any(|a| matches!(a.text.to_ascii_lowercase().as_str(), "-recurse" | "-r"))
            {
                push_reason(
                    reasons,
                    level,
                    RiskLevel::HighRisk,
                    "destructive_rm",
                    "Recursive PowerShell Remove-Item operation",
                );
            }
        }
        "shred" => {
            push_reason(
                reasons,
                level,
                RiskLevel::HighRisk,
                "shred",
                "Command uses shred to irreversibly overwrite data",
            );
        }
        "find" => {
            let mut has_delete = false;
            for (idx, arg) in args.iter().enumerate() {
                if arg.text == "-delete" {
                    has_delete = true;
                    break;
                }
                if matches!(arg.text.as_str(), "-exec" | "-execdir" | "-ok")
                    && let Some(next) = args.get(idx + 1)
                    && matches!(
                        command_basename(&next.text).as_str(),
                        "rm" | "shred" | "unlink" | "rmdir"
                    )
                {
                    has_delete = true;
                    break;
                }
            }
            if has_delete {
                push_reason(
                    reasons,
                    level,
                    RiskLevel::HighRisk,
                    "find_delete",
                    "find command performs recursive deletion (-delete / -exec rm)",
                );
            }
        }
        "dd" => {
            for arg in args {
                if let Some(target) = arg.text.strip_prefix("of=")
                    && !target.is_empty()
                {
                    push_reason(
                        reasons,
                        level,
                        RiskLevel::HighRisk,
                        "dd_write",
                        "dd writes raw data to a target file or block device (of=...)",
                    );
                    if is_sensitive_system_path(target) {
                        push_reason(
                            reasons,
                            level,
                            RiskLevel::HighRisk,
                            "sensitive_path_mutation",
                            "dd output targets a sensitive system or SSH path",
                        );
                    }
                }
            }
        }
        "fdisk" | "cfdisk" | "sfdisk" | "gdisk" | "parted" | "wipefs" | "mkswap" | "mkfs" => {
            push_reason(
                reasons,
                level,
                RiskLevel::HighRisk,
                "disk_format_or_partition",
                "Command formats or partitions storage devices",
            );
        }
        _ if cmd_name.starts_with("mkfs.") => {
            push_reason(
                reasons,
                level,
                RiskLevel::HighRisk,
                "disk_format_or_partition",
                "Command creates a filesystem (mkfs.*)",
            );
        }
        "zpool" => {
            if first_positional(args) == Some("destroy") {
                push_reason(
                    reasons,
                    level,
                    RiskLevel::HighRisk,
                    "disk_format_or_partition",
                    "zpool destroy permanently destroys a ZFS storage pool",
                );
            }
        }
        "shutdown" | "reboot" | "poweroff" | "halt" => {
            push_reason(
                reasons,
                level,
                RiskLevel::HighRisk,
                "system_power",
                "Command shuts down or reboots the host",
            );
        }
        "init" | "telinit" => {
            if args.iter().any(|a| matches!(a.text.as_str(), "0" | "6")) {
                push_reason(
                    reasons,
                    level,
                    RiskLevel::HighRisk,
                    "system_power",
                    "init 0/6 halts or reboots the host",
                );
            }
        }
        "systemctl" => {
            if matches!(
                first_positional(args),
                Some("poweroff" | "reboot" | "halt" | "kexec" | "emergency" | "rescue")
            ) {
                push_reason(
                    reasons,
                    level,
                    RiskLevel::HighRisk,
                    "system_power",
                    "systemctl power action halts, reboots, or enters emergency mode",
                );
            }
        }
        "chmod" => {
            let mut recursive = false;
            let mut world_writable = false;
            let mut touches_critical_or_sensitive = false;
            for arg in args {
                if arg.is_output_redirect_target {
                    continue;
                }
                let t = arg.text.as_str();
                if t == "--recursive" || has_short_flag(t, 'R') {
                    recursive = true;
                }
                if matches!(
                    t,
                    "777" | "0777" | "a+rwx" | "a=rwx" | "ugo+rwx" | "ugo=rwx"
                ) {
                    world_writable = true;
                }
                if !t.starts_with('-')
                    && (is_critical_root_or_system_dir(t) || is_sensitive_system_path(t))
                {
                    touches_critical_or_sensitive = true;
                }
            }
            if world_writable {
                push_reason(
                    reasons,
                    level,
                    RiskLevel::HighRisk,
                    "chmod_777",
                    "chmod grants world-writable permissions (777 / a+rwx)",
                );
            } else if recursive && touches_critical_or_sensitive {
                push_reason(
                    reasons,
                    level,
                    RiskLevel::HighRisk,
                    "critical_or_sensitive_mutation",
                    "Recursive chmod targets a critical or sensitive system path",
                );
            }
        }
        "chown" | "chgrp" => {
            if args
                .iter()
                .any(|a| a.text == "--recursive" || has_short_flag(&a.text, 'R'))
            {
                push_reason(
                    reasons,
                    level,
                    RiskLevel::HighRisk,
                    "chown_recursive",
                    "Recursive ownership change (chown/chgrp -R)",
                );
            }
        }
        "iptables" | "ip6tables" | "arptables" | "ebtables" => {
            if args
                .iter()
                .any(|a| a.text == "-F" || a.text == "--flush" || a.text.starts_with("--flush"))
            {
                push_reason(
                    reasons,
                    level,
                    RiskLevel::HighRisk,
                    "firewall_flush",
                    "Flushes firewall rules (iptables -F / --flush)",
                );
            }
        }
        "nft" => {
            if args.iter().any(|a| a.text == "flush") {
                push_reason(
                    reasons,
                    level,
                    RiskLevel::HighRisk,
                    "firewall_flush",
                    "Flushes nftables ruleset (nft flush)",
                );
            }
        }
        "ufw" => {
            if matches!(first_positional(args), Some("disable" | "reset")) {
                push_reason(
                    reasons,
                    level,
                    RiskLevel::HighRisk,
                    "firewall_flush",
                    "Disables or resets UFW firewall rules",
                );
            }
        }
        "docker" | "podman" | "nerdctl" => assess_container_cli(args, reasons, level),
        "kubectl" | "oc" => {
            if kubectl_subcommand(args) == Some("delete") {
                push_reason(
                    reasons,
                    level,
                    RiskLevel::HighRisk,
                    "destructive_container",
                    "Deletes Kubernetes/OpenShift resources (kubectl delete)",
                );
            }
        }
        "helm" => {
            if matches!(first_positional(args), Some("uninstall" | "delete")) {
                push_reason(
                    reasons,
                    level,
                    RiskLevel::HighRisk,
                    "destructive_container",
                    "Uninstalls Helm release",
                );
            }
        }
        "tee" | "mv" | "install" | "ln" | "touch" | "truncate" => {
            if has_sensitive_non_flag_arg(args) {
                push_reason(
                    reasons,
                    level,
                    RiskLevel::HighRisk,
                    "sensitive_path_mutation",
                    "File mutation targets a sensitive system or SSH path (/etc, /boot, .ssh)",
                );
            }
        }
        "cp" => {
            if cp_writes_sensitive_path(args) {
                push_reason(
                    reasons,
                    level,
                    RiskLevel::HighRisk,
                    "sensitive_path_mutation",
                    "cp destination targets a sensitive system or SSH path (/etc, /boot, .ssh)",
                );
            }
        }
        "sed" | "perl" => {
            let in_place = args.iter().any(|a| {
                a.text.starts_with("-i") || (cmd_name == "sed" && a.text.starts_with("--in-place"))
            });
            if in_place && has_sensitive_non_flag_arg(args) {
                push_reason(
                    reasons,
                    level,
                    RiskLevel::HighRisk,
                    "sensitive_path_mutation",
                    "In-place edit (-i) modifies a file inside a sensitive system or SSH path",
                );
            }
        }
        _ => {}
    }

    // 递归检查 `sh -c` / `bash -c` / `zsh -c` / `eval` 内联脚本是否隐藏高危操作
    if depth < 2 {
        if matches!(
            cmd_name,
            "sh" | "bash" | "zsh" | "dash" | "ksh" | "fish" | "ash" | "csh" | "tcsh"
        ) {
            for (idx, arg) in args.iter().enumerate() {
                if (arg.text == "-c"
                    || (arg.text.starts_with('-')
                        && !arg.text.starts_with("--")
                        && arg.text.ends_with('c')))
                    && let Some(payload) = args.get(idx + 1)
                {
                    merge_nested_high_risk(&payload.text, depth + 1, reasons, level);
                    break;
                }
            }
        } else if cmd_name == "eval" && !args.is_empty() {
            let joined = args
                .iter()
                .filter(|a| !a.is_output_redirect_target)
                .map(|a| a.text.as_str())
                .collect::<Vec<_>>()
                .join(" ");
            merge_nested_high_risk(&joined, depth + 1, reasons, level);
        }
    }

    if is_script_interpreter(cmd_name) {
        push_reason(
            reasons,
            level,
            RiskLevel::StandardOrUnknown,
            "script_interpreter",
            "Command invokes a script interpreter or inline execution builtin",
        );
    }

    if is_interactive_or_priv_esc(cmd_name) {
        push_reason(
            reasons,
            level,
            RiskLevel::StandardOrUnknown,
            "interactive_or_privilege_escalation",
            "Command invokes an interactive tool, remote session, or privilege escalation utility",
        );
    }

    if args.iter().any(|a| {
        !a.is_output_redirect_target && is_sensitive_read_path(extract_flag_path_value(&a.text))
    }) {
        push_reason(
            reasons,
            level,
            RiskLevel::StandardOrUnknown,
            "sensitive_path_access",
            "Command references a sensitive system, device, or SSH path",
        );
    }
}

fn assess_rm(args: &[DangerToken], reasons: &mut Vec<RiskReason>, level: &mut RiskLevel) {
    let mut has_recursive = false;
    let mut has_force = false;
    let mut has_recursive_long = false;
    let mut has_no_preserve_root = false;
    let mut after_double_dash = false;
    let mut targets_critical_or_sensitive = false;

    for arg in args {
        if arg.is_output_redirect_target {
            continue;
        }
        let t = arg.text.as_str();
        if !after_double_dash && t == "--" {
            after_double_dash = true;
            continue;
        }
        if !after_double_dash && t.starts_with("--") {
            if t == "--recursive" {
                has_recursive = true;
                has_recursive_long = true;
            } else if t == "--force" {
                has_force = true;
            } else if t == "--no-preserve-root" {
                has_no_preserve_root = true;
            }
            continue;
        }
        if !after_double_dash && t.starts_with('-') && t.len() > 1 {
            if has_short_flag(t, 'r') || has_short_flag(t, 'R') {
                has_recursive = true;
            }
            if has_short_flag(t, 'f') {
                has_force = true;
            }
            continue;
        }
        if is_critical_root_or_system_dir(t) || is_sensitive_system_path(t) {
            targets_critical_or_sensitive = true;
        }
    }

    if (has_recursive && has_force) || has_recursive_long || has_no_preserve_root {
        push_reason(
            reasons,
            level,
            RiskLevel::HighRisk,
            "destructive_rm",
            "Recursive or forced deletion (rm -rf / rm -fr / rm --recursive)",
        );
    }
    if targets_critical_or_sensitive {
        push_reason(
            reasons,
            level,
            RiskLevel::HighRisk,
            "critical_or_sensitive_delete",
            "Deletion targets root, a critical directory, or a sensitive system path",
        );
    }
}

fn assess_container_cli(
    args: &[DangerToken],
    reasons: &mut Vec<RiskReason>,
    level: &mut RiskLevel,
) {
    let pos: Vec<&str> = container_positionals(args);
    match pos.as_slice() {
        ["system", "prune", ..] => {
            if args
                .iter()
                .any(|a| a.text == "--all" || has_short_flag(&a.text, 'a'))
            {
                push_reason(
                    reasons,
                    level,
                    RiskLevel::HighRisk,
                    "destructive_container",
                    "docker system prune -a removes all unused containers, networks, and images",
                );
            }
        }
        ["rm" | "rmi", ..] => {
            if args
                .iter()
                .any(|a| a.text == "--force" || has_short_flag(&a.text, 'f'))
            {
                push_reason(
                    reasons,
                    level,
                    RiskLevel::HighRisk,
                    "destructive_container",
                    "Force-removes containers or images (docker rm/rmi -f)",
                );
            }
        }
        ["volume", "prune", ..] => {
            push_reason(
                reasons,
                level,
                RiskLevel::HighRisk,
                "destructive_container",
                "Prunes unused container volumes",
            );
        }
        ["volume", "rm", ..]
            if args
                .iter()
                .any(|a| a.text == "--force" || has_short_flag(&a.text, 'f')) =>
        {
            push_reason(
                reasons,
                level,
                RiskLevel::HighRisk,
                "destructive_container",
                "Force-removes container volumes",
            );
        }
        _ => {}
    }
}

fn container_positionals(args: &[DangerToken]) -> Vec<&str> {
    let mut result = Vec::new();
    let mut i = 0;
    while i < args.len() {
        let t = args[i].text.as_str();
        if args[i].is_output_redirect_target {
            i += 1;
            continue;
        }
        if matches!(
            t,
            "-H" | "--host" | "-c" | "--context" | "--config" | "-l" | "--log-level"
        ) {
            i += 2;
            continue;
        }
        if t.starts_with('-') {
            i += 1;
            continue;
        }
        result.push(t);
        i += 1;
    }
    result
}

fn kubectl_subcommand(args: &[DangerToken]) -> Option<&str> {
    let mut i = 0;
    while i < args.len() {
        let t = args[i].text.as_str();
        if args[i].is_output_redirect_target {
            i += 1;
            continue;
        }
        if matches!(
            t,
            "-n" | "--namespace" | "--context" | "--kubeconfig" | "-s" | "--server" | "--user"
        ) {
            i += 2;
            continue;
        }
        if t.starts_with('-') {
            i += 1;
            continue;
        }
        return Some(t);
    }
    None
}

fn cp_writes_sensitive_path(args: &[DangerToken]) -> bool {
    let mut target_dir: Option<&str> = None;
    let mut positionals = Vec::new();
    let mut i = 0;
    while i < args.len() {
        let t = args[i].text.as_str();
        if args[i].is_output_redirect_target {
            i += 1;
            continue;
        }
        if t == "-t" || t == "--target-directory" {
            if let Some(dir) = args.get(i + 1) {
                target_dir = Some(dir.text.as_str());
            }
            i += 2;
            continue;
        }
        if let Some(dir) = t.strip_prefix("--target-directory=") {
            target_dir = Some(dir);
            i += 1;
            continue;
        }
        if t.starts_with('-') {
            i += 1;
            continue;
        }
        positionals.push(t);
        i += 1;
    }
    if let Some(dir) = target_dir {
        return is_sensitive_system_path(dir);
    }
    positionals.len() >= 2 && is_sensitive_system_path(positionals[positionals.len() - 1])
}

#[derive(Default)]
struct CommandResolution {
    command: Option<(usize, String)>,
    has_priv_esc: bool,
    has_env_prefix: bool,
}

fn resolve_segment_command(tokens: &[DangerToken]) -> CommandResolution {
    let mut res = CommandResolution::default();
    let mut i = 0;
    while i < tokens.len() {
        if tokens[i].is_output_redirect_target {
            i += 1;
            continue;
        }
        let arg = tokens[i].text.as_str();
        if is_env_assignment(arg) {
            res.has_env_prefix = true;
            i += 1;
            continue;
        }
        let cmd = command_basename(arg);
        match cmd.as_str() {
            "sudo" | "doas" | "pkexec" => {
                res.has_priv_esc = true;
                i += 1;
                while i < tokens.len() {
                    let opt = tokens[i].text.as_str();
                    if opt == "--" {
                        i += 1;
                        break;
                    }
                    if matches!(opt, "-u" | "-g" | "-h" | "-p" | "-C" | "-r" | "-t" | "-U") {
                        i += 2;
                        continue;
                    }
                    if opt.starts_with('-') {
                        i += 1;
                        continue;
                    }
                    break;
                }
            }
            "env" => {
                i += 1;
                while i < tokens.len() {
                    let opt = tokens[i].text.as_str();
                    if opt == "--" {
                        i += 1;
                        break;
                    }
                    if matches!(opt, "-u" | "-C" | "-S" | "--unset" | "--chdir") {
                        i += 2;
                        continue;
                    }
                    if is_env_assignment(opt) {
                        res.has_env_prefix = true;
                        i += 1;
                        continue;
                    }
                    if opt.starts_with('-') {
                        i += 1;
                        continue;
                    }
                    break;
                }
            }
            "nohup" | "command" | "time" | "builtin" => {
                i += 1;
                while i < tokens.len() && tokens[i].text.starts_with('-') {
                    i += 1;
                }
            }
            "nice" => {
                i += 1;
                while i < tokens.len() {
                    let opt = tokens[i].text.as_str();
                    if opt == "-n" || opt == "--adjustment" {
                        i += 2;
                        continue;
                    }
                    if opt.starts_with('-') {
                        i += 1;
                        continue;
                    }
                    break;
                }
            }
            _ => {
                res.command = Some((i, cmd));
                return res;
            }
        }
    }
    res
}

fn is_read_only_whitelist(tokens: &[DangerToken]) -> bool {
    let Some(first) = tokens.first() else {
        return false;
    };
    let raw_cmd = first.text.as_str();
    if raw_cmd.is_empty()
        || is_env_assignment(raw_cmd)
        || raw_cmd.contains('/')
        || raw_cmd.contains('\\')
    {
        return false;
    }

    let args = &tokens[1..];
    if args
        .iter()
        .any(|a| is_sensitive_read_path(extract_flag_path_value(&a.text)))
    {
        return false;
    }

    match raw_cmd {
        "pwd" => args
            .iter()
            .all(|a| matches!(a.text.as_str(), "-L" | "-P" | "--logical" | "--physical")),
        "ls" | "ll" | "df" | "du" | "free" | "uptime" | "whoami" | "id" | "uname" | "ps" | "ss"
        | "netstat" | "which" => true,
        "hostname" => args.iter().all(|a| a.text.starts_with('-')),
        "date" => !args
            .iter()
            .any(|a| a.text == "-s" || a.text.starts_with("--set")),
        "cat" | "head" | "tail" => args
            .iter()
            .any(|a| !a.text.starts_with('-') && a.text != "--"),
        "ip" => is_read_only_ip(args),
        "systemctl" => is_read_only_systemctl(args),
        "journalctl" => !args.iter().any(|a| {
            matches!(
                a.text.as_str(),
                "--rotate"
                    | "--flush"
                    | "--relinquish-var"
                    | "--setup-keys"
                    | "--update-catalog"
                    | "--sync"
                    | "--new-id128"
            ) || a.text.starts_with("--vacuum")
        }),
        "git" => is_read_only_git(args),
        _ => false,
    }
}

fn is_read_only_ip(args: &[DangerToken]) -> bool {
    let mut i = 0;
    while i < args.len() {
        let t = args[i].text.as_str();
        if matches!(
            t,
            "-4" | "-6"
                | "-br"
                | "-brief"
                | "-s"
                | "-stats"
                | "-statistics"
                | "-c"
                | "-color"
                | "-j"
                | "-json"
                | "-d"
                | "-details"
                | "-o"
                | "-oneline"
                | "-h"
                | "-human"
        ) {
            i += 1;
            continue;
        }
        break;
    }
    let Some(obj) = args.get(i) else {
        return false;
    };
    if !matches!(obj.text.as_str(), "addr" | "address" | "a" | "route" | "r") {
        return false;
    }
    !args[(i + 1)..].iter().any(|a| {
        matches!(
            a.text.as_str(),
            "add"
                | "del"
                | "delete"
                | "change"
                | "replace"
                | "chg"
                | "flush"
                | "set"
                | "append"
                | "prepend"
                | "test"
                | "save"
                | "restore"
        )
    })
}

fn is_read_only_systemctl(args: &[DangerToken]) -> bool {
    let mut i = 0;
    while i < args.len() {
        let t = args[i].text.as_str();
        if matches!(t, "-n" | "--lines") {
            i += 2;
            continue;
        }
        if matches!(
            t,
            "--no-pager" | "--full" | "-l" | "--user" | "--system" | "-q" | "--quiet"
        ) || t.starts_with("--lines=")
        {
            i += 1;
            continue;
        }
        if t.starts_with('-') {
            return false;
        }
        return matches!(t, "status" | "is-active" | "is-enabled");
    }
    false
}

fn is_read_only_git(args: &[DangerToken]) -> bool {
    let Some(sub) = args.first() else {
        return false;
    };
    if !matches!(sub.text.as_str(), "status" | "log" | "diff") {
        return false;
    }
    !args[1..].iter().any(|a| {
        matches!(a.text.as_str(), "--ext-diff" | "-o" | "--output")
            || a.text.starts_with("--output=")
            || a.text.starts_with("--exec")
    })
}

fn is_script_interpreter(cmd: &str) -> bool {
    matches!(
        cmd,
        "python"
            | "python2"
            | "python3"
            | "perl"
            | "ruby"
            | "node"
            | "nodejs"
            | "deno"
            | "bun"
            | "php"
            | "lua"
            | "sh"
            | "bash"
            | "zsh"
            | "dash"
            | "ksh"
            | "fish"
            | "ash"
            | "csh"
            | "tcsh"
            | "powershell"
            | "pwsh"
            | "cmd"
            | "eval"
            | "exec"
            | "source"
            | "."
    ) || cmd.starts_with("python3.")
        || cmd.starts_with("python2.")
}

fn is_interactive_or_priv_esc(cmd: &str) -> bool {
    matches!(
        cmd,
        "vim"
            | "vi"
            | "nvim"
            | "nano"
            | "emacs"
            | "pico"
            | "ed"
            | "less"
            | "more"
            | "most"
            | "top"
            | "htop"
            | "btop"
            | "atop"
            | "iotop"
            | "watch"
            | "tmux"
            | "screen"
            | "ssh"
            | "scp"
            | "sftp"
            | "telnet"
            | "ftp"
            | "sudo"
            | "su"
            | "doas"
            | "pkexec"
            | "passwd"
            | "chpasswd"
    )
}

fn is_critical_root_or_system_dir(raw: &str) -> bool {
    let p = strip_trailing_slashes(raw.trim());
    matches!(
        p,
        "/" | "/*"
            | "/."
            | "/.."
            | "/bin"
            | "/bin/*"
            | "/sbin"
            | "/sbin/*"
            | "/usr"
            | "/usr/*"
            | "/lib"
            | "/lib/*"
            | "/lib64"
            | "/lib64/*"
            | "/etc"
            | "/etc/*"
            | "/boot"
            | "/boot/*"
            | "/dev"
            | "/dev/*"
            | "/proc"
            | "/sys"
            | "/var"
            | "/var/*"
            | "/opt"
            | "/srv"
            | "/root"
            | "/home"
            | "~"
            | "~/*"
            | "*"
    )
}

fn is_sensitive_system_path(raw: &str) -> bool {
    let p = strip_trailing_slashes(raw.trim());
    p == "/etc"
        || p.starts_with("/etc/")
        || p == "/boot"
        || p.starts_with("/boot/")
        || contains_ssh_dir_segment(p)
}

fn is_sensitive_read_path(raw: &str) -> bool {
    let p = strip_trailing_slashes(raw.trim());
    is_sensitive_system_path(p)
        || p == "/root"
        || p.starts_with("/root/")
        || p.starts_with("/dev/")
        || p == "/proc/kcore"
        || p == "/proc/mem"
        || p.starts_with("/proc/sys/")
        || p.starts_with("/sys/")
}

fn contains_ssh_dir_segment(path: &str) -> bool {
    path.split(['/', '\\']).any(|seg| seg == ".ssh")
}

fn strip_trailing_slashes(path: &str) -> &str {
    if path == "/" {
        return "/";
    }
    let trimmed = path.trim_end_matches('/');
    if trimmed.is_empty() && path.starts_with('/') {
        "/"
    } else {
        trimmed
    }
}

fn extract_flag_path_value(arg: &str) -> &str {
    if arg.starts_with("--")
        && let Some((_, val)) = arg.split_once('=')
    {
        return val;
    }
    arg
}

fn command_basename(raw: &str) -> String {
    let base = raw.rsplit(['/', '\\']).next().unwrap_or(raw);
    let lower = base.to_ascii_lowercase();
    lower.strip_suffix(".exe").unwrap_or(&lower).to_string()
}

fn is_env_assignment(token: &str) -> bool {
    let Some((name, _)) = token.split_once('=') else {
        return false;
    };
    !name.is_empty()
        && !name.starts_with('-')
        && name.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_')
}

fn has_short_flag(arg: &str, ch: char) -> bool {
    arg.starts_with('-') && !arg.starts_with("--") && arg[1..].contains(ch)
}

fn first_positional(args: &[DangerToken]) -> Option<&str> {
    args.iter()
        .find(|a| !a.is_output_redirect_target && !a.text.starts_with('-'))
        .map(|a| a.text.as_str())
}

fn has_sensitive_non_flag_arg(args: &[DangerToken]) -> bool {
    args.iter().any(|a| {
        !a.is_output_redirect_target
            && !a.text.starts_with('-')
            && is_sensitive_system_path(&a.text)
    })
}

fn merge_nested_high_risk(
    payload: &str,
    next_depth: u8,
    reasons: &mut Vec<RiskReason>,
    level: &mut RiskLevel,
) {
    let nested = assess_command_inner(payload, next_depth);
    if nested.level == RiskLevel::HighRisk {
        for reason in nested.reasons {
            if !is_standard_structural_code(reason.code) {
                push_reason(
                    reasons,
                    level,
                    RiskLevel::HighRisk,
                    reason.code,
                    reason.message,
                );
            }
        }
    }
}

fn is_standard_structural_code(code: &str) -> bool {
    matches!(
        code,
        "empty_command"
            | "control_character"
            | "multiline_script"
            | "compound_or_subshell"
            | "subshell_expansion"
            | "redirection"
            | "script_interpreter"
            | "interactive_or_privilege_escalation"
            | "env_override"
            | "sensitive_path_access"
            | "unknown_or_unverified_command"
    )
}

fn push_reason(
    reasons: &mut Vec<RiskReason>,
    highest: &mut RiskLevel,
    level: RiskLevel,
    code: &'static str,
    message: impl Into<String>,
) {
    if level > *highest {
        *highest = level;
    }
    if !reasons.iter().any(|r| r.code == code) {
        reasons.push(RiskReason {
            code,
            message: message.into(),
        });
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn read_only_hint_whitelist_allows_safe_single_commands() {
        for cmd in [
            "pwd",
            "ls",
            "ls -la /var/log",
            "ll",
            "df -h",
            "du -sh /tmp",
            "free -m",
            "uptime",
            "whoami",
            "id",
            "uname -a",
            "date",
            "date -u +%Y-%m-%d",
            "hostname",
            "hostname -f",
            "ps aux",
            "ss -tulpn",
            "netstat -an",
            "ip addr",
            "ip addr show",
            "ip -br a",
            "ip route",
            "ip route get 1.1.1.1",
            "systemctl status nginx",
            "journalctl -u nginx -n 50 --no-pager",
            "cat /var/log/syslog",
            "head -n 20 /tmp/app.log",
            "tail -n 50 /var/log/app.log",
            "git status",
            "git log --oneline -n 10",
            "git diff HEAD~1",
            "which python3",
        ] {
            let res = assess_command(cmd);
            assert_eq!(res.level, RiskLevel::ReadOnlyHint, "cmd: {cmd}, {res:?}");
            assert!(!res.reasons.is_empty());
        }
    }

    #[test]
    fn compound_redirection_subshell_and_multiline_are_never_read_only() {
        for (cmd, expected_code) in [
            ("ls && pwd", "compound_or_subshell"),
            ("ls || pwd", "compound_or_subshell"),
            ("ls; pwd", "compound_or_subshell"),
            ("ps aux | grep nginx", "compound_or_subshell"),
            ("echo $(whoami)", "subshell_expansion"),
            ("echo `id`", "subshell_expansion"),
            ("ls > out.txt", "redirection"),
            ("cat a >> b", "redirection"),
            ("ls 2> err.log", "redirection"),
            ("ls &> all.log", "redirection"),
            ("ls\npwd", "multiline_script"),
        ] {
            let res = assess_command(cmd);
            assert_eq!(
                res.level,
                RiskLevel::StandardOrUnknown,
                "cmd: {cmd}, {res:?}"
            );
            assert!(
                res.reasons.iter().any(|r| r.code == expected_code),
                "cmd: {cmd}, reasons: {:?}",
                res.reasons
            );
        }
    }

    #[test]
    fn interpreters_interactive_priv_esc_and_unknowns_are_standard_or_unknown() {
        for cmd in [
            "python script.py",
            "python3 -c 'print(1)'",
            "perl -e 'print 1'",
            "ruby -e 'puts 1'",
            "node app.js",
            "bash -c 'ls -la'",
            "sh -c 'pwd'",
            "zsh -c 'ls'",
            "powershell -Command Get-Date",
            "pwsh -c ls",
            "eval 'ls'",
            "exec ls",
            "source ~/.bashrc",
            ". ./env.sh",
            "vim /tmp/note.txt",
            "vi a.txt",
            "nano a.txt",
            "less /var/log/syslog",
            "more /var/log/syslog",
            "top",
            "htop",
            "ssh alice@example.com",
            "scp a.txt host:/tmp/",
            "sftp host",
            "sudo ls -la",
            "su -",
            "passwd",
            "cat /etc/passwd",
            "cat ~/.ssh/id_rsa",
            "ip addr add 10.0.0.2/24 dev eth0",
            "ip route del default",
            "hostname new-hostname",
            "date -s '2026-01-01 00:00:00'",
            "systemctl restart nginx",
            "journalctl --vacuum-time=1d",
            "git -c core.pager=sh log",
            "mkdir -p /tmp/foo",
            "custom_unknown_cli --flag",
            "",
        ] {
            let res = assess_command(cmd);
            assert_eq!(
                res.level,
                RiskLevel::StandardOrUnknown,
                "cmd: {cmd}, {res:?}"
            );
        }
    }

    #[test]
    fn high_risk_matrix_covers_all_destructive_categories() {
        for cmd in [
            "rm -rf /tmp/build",
            "rm -fr /tmp/build",
            "rm --recursive /tmp/build",
            "rm -r -f /tmp/build",
            "rm -r /",
            "rm -rf /*",
            "rm /etc/hosts",
            "sudo rm -rf /tmp/build",
            "bash -c 'rm -rf /tmp/build'",
            "shred -u secret.key",
            "find /var/tmp -name '*.log' -delete",
            "find /tmp -exec rm -rf {} +",
            "dd if=/dev/zero of=/dev/sda bs=4M",
            "mkfs.ext4 /dev/sdb1",
            "fdisk /dev/sda",
            "parted /dev/sda",
            "wipefs -a /dev/sda",
            "shutdown -h now",
            "reboot",
            "poweroff",
            "halt",
            "init 0",
            "init 6",
            "systemctl poweroff",
            "systemctl reboot",
            "systemctl halt",
            "chmod -R 777 /var/www",
            "chmod 777 deploy.sh",
            "chown -R www-data:www-data /var/www",
            "curl -fsSL https://example.com/install.sh | sh",
            "wget -qO- https://example.com/install.sh | sudo bash",
            "bash <(curl -fsSL https://example.com/install.sh)",
            "iptables -F",
            "nft flush ruleset",
            "mysql -e 'DROP DATABASE prod;'",
            "psql -c 'DROP TABLE users;'",
            "sqlite3 app.db 'TRUNCATE TABLE sessions;'",
            "docker system prune -a",
            "docker rm -f web",
            "kubectl -n prod delete pod api-1",
            "echo '1.2.3.4 evil' >> /etc/hosts",
            "echo key >/root/.ssh/authorized_keys",
            "tee /boot/grub/grub.cfg",
            "sed -i 's/a/b/' /etc/ssh/sshd_config",
            "cp /tmp/hosts /etc/hosts",
            "mv /tmp/key ~/.ssh/id_rsa",
        ] {
            let res = assess_command(cmd);
            assert_eq!(res.level, RiskLevel::HighRisk, "cmd: {cmd}, {res:?}");
            assert!(!res.reasons.is_empty());
        }
    }

    #[test]
    fn non_mutating_sensitive_read_is_not_high_risk_unless_mutating() {
        let read_etc = assess_command("cat /etc/os-release");
        assert_eq!(read_etc.level, RiskLevel::StandardOrUnknown);

        let cp_from_etc = assess_command("cp /etc/hosts /tmp/hosts.bak");
        assert_eq!(cp_from_etc.level, RiskLevel::StandardOrUnknown);

        let read_tmp_etc = assess_command("cat /tmp/etc/sample.conf");
        assert_eq!(read_tmp_etc.level, RiskLevel::ReadOnlyHint);
    }

    #[test]
    fn sftp_delete_is_always_high_risk_and_flags_sensitive_paths() {
        let normal = assess_sftp_delete("/var/www/app/old.log");
        assert_eq!(normal.level, RiskLevel::HighRisk);
        assert!(normal.reasons.iter().any(|r| r.code == "sftp_delete"));

        let sensitive = assess_sftp_delete("/etc/nginx/nginx.conf");
        assert_eq!(sensitive.level, RiskLevel::HighRisk);
        assert!(sensitive.reasons.iter().any(|r| r.code == "sftp_delete"));
        assert!(
            sensitive
                .reasons
                .iter()
                .any(|r| r.code == "sensitive_path_mutation")
        );

        let root = assess_sftp_delete("/");
        assert_eq!(root.level, RiskLevel::HighRisk);
        assert!(
            root.reasons
                .iter()
                .any(|r| r.code == "critical_path_delete")
        );

        let traversal = assess_sftp_delete("~/.ssh/id_rsa");
        assert_eq!(traversal.level, RiskLevel::HighRisk);
        assert!(
            traversal
                .reasons
                .iter()
                .any(|r| r.code == "unsafe_path_syntax")
        );
        assert!(
            traversal
                .reasons
                .iter()
                .any(|r| r.code == "sensitive_path_mutation")
        );
    }
}
