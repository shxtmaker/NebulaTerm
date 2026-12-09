//! 启发式敏感信息脱敏与命令行敏感凭据检测。
//!
//! 本模块仅提供启发式规则匹配，**并非完整的 DLP（Data Loss Prevention）方案**：
//! 编码后的密钥、非标准参数格式、位置参数凭据或特殊终端输出仍可能漏检；
//! 不能替代权限校验、外发授权与用户发送前的人工确认。

use regex::{Captures, Regex};
use std::sync::LazyLock;

static PRIVATE_KEY: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?s)-----BEGIN (?:[A-Z0-9]+ )*PRIVATE KEY-----.*?(?:-----END (?:[A-Z0-9]+ )*PRIVATE KEY-----|\z)")
        .expect("constant private-key regex")
});

static BEARER: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?i)\bBearer[\x20\t]+[^\s\x22',;<>]+").expect("constant bearer regex")
});

static ASSIGNMENT: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(concat!(
        r#"(?ix)(?P<prefix>[\x22']?\b"#,
        r#"(?:[a-z0-9]+[_.-])*(?:password|passwd|pwd|passphrase|token|"#,
        r#"api[_-]?key|apikey|secret|client[_-]?secret|access[_-]?key|private[_-]?key)"#,
        r#"(?:[_.-][a-z0-9]+)*\b[\x22']?[\x20\t]*(?:=|:)[\x20\t]*)"#,
        r#"(?P<value>\x22(?:\\[^\r\n]|[^\x22\\\r\n])*\x22|'(?:\\[^\r\n]|[^'\\\r\n])*'|[^\s,;\}\]\x22']+)"#,
    ))
    .expect("constant assignment regex")
});

static AUTH_HEADER: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?i)\bAuthorization[\x20\t]*:[\x20\t]*(?:Basic|Bearer|Token|ApiKey)[\x20\t]+\S+")
        .expect("constant auth-header regex")
});

static SSHPASS_ENV: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?i)(?:^|[\s;|&])SSHPASS=\S+").expect("constant sshpass-env regex")
});

static URL_WITH_CREDENTIALS: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r#"(?P<prefix>://[^/\s:@'"]*:)(?P<pass>[^/\s@'"]+)(?P<suffix>@[^/\s@'"]+)"#)
        .expect("constant credential-url regex")
});

static SK_TOKEN: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?P<lead>^|[\s\x22'=:,;({\[])sk-[A-Za-z0-9_-]{9,}")
        .expect("constant sk-token regex")
});

static KNOWN_TOKEN_PREFIX: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r"(?P<lead>^|[\s\x22'=:,;({\[/])(?:ghp_[A-Za-z0-9]{4,}|gho_[A-Za-z0-9]{4,}|github_pat_[A-Za-z0-9_]{4,}|glpat-[A-Za-z0-9_-]{4,}|xoxb-[A-Za-z0-9-]{4,}|xoxp-[A-Za-z0-9-]{4,})",
    )
    .expect("constant token-prefix regex")
});

static AWS_AKIA_TOKEN: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?P<lead>^|[\s\x22'=:,;({\[/])AKIA[A-Z0-9]{16,}\b")
        .expect("constant akia-token regex")
});

static JWT_TOKEN: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?P<lead>^|[\s\x22'=:,;({\[/])eyJ[A-Za-z0-9_-]{2,}\.ey[A-Za-z0-9_-]{2,}\.[A-Za-z0-9_-]{2,}={0,2}")
        .expect("constant jwt-token regex")
});

/// 对常见敏感键值赋值、`Bearer` 令牌、高敏令牌前缀、带认证 URL 与 PEM 私钥（含未闭合私钥片段）进行尽最大努力的掩码替换。
///
/// **安全声明**：该函数为**启发式脱敏而非完整 DLP**，编码凭据、非常规变量名、命令行位置参数
/// 与任意非结构化终端输出仍可能绕过检测。不可将其单独作为安全边界，发送外部前仍需人工审阅与外发确认。
pub fn redact_context(text: &str) -> String {
    let text = PRIVATE_KEY.replace_all(text, "[REDACTED PRIVATE KEY]");
    let text = BEARER.replace_all(&text, "Bearer [REDACTED]");
    let text = URL_WITH_CREDENTIALS.replace_all(&text, "${prefix}[REDACTED]${suffix}");
    let text = ASSIGNMENT.replace_all(&text, |captures: &Captures<'_>| {
        let value = &captures["value"];
        let quote = if value.starts_with('"') {
            "\""
        } else if value.starts_with('\'') {
            "'"
        } else {
            ""
        };
        format!("{}{quote}[REDACTED]{quote}", &captures["prefix"])
    });
    let text = SK_TOKEN.replace_all(&text, "${lead}[REDACTED]");
    let text = KNOWN_TOKEN_PREFIX.replace_all(&text, "${lead}[REDACTED]");
    let text = AWS_AKIA_TOKEN.replace_all(&text, "${lead}[REDACTED]");
    JWT_TOKEN
        .replace_all(&text, "${lead}[REDACTED]")
        .into_owned()
}

/// 检测命令行或输入草稿中是否包含敏感凭据，用于命令历史入库过滤与在线预测/转换前置门禁。
///
/// 命中条件包括：
/// 1. `redact_context(text) != text`（覆盖 PEM 私钥、`Bearer`、常见 `key=value` / `key: value`）；
/// 2. 常见凭据命令行选项（`--password`/`--passwd`/`--passphrase`/`--token`/`--api-key`/`--apikey`/`--secret`
///    的空格或等号传参、`-u user:pass`/`--user user:pass`、以及 `sshpass`/`mysql`/`mariadb`/`psql`/`redis-cli` 的密码参数）；
/// 3. 含账号密码的 URL（`scheme://user:pass@host`，排除 `git@github.com:org/repo.git` 等 SSH 写法）；
/// 4. 常见高敏令牌前缀（`sk-`、`ghp_`、`gho_`、`github_pat_`、`glpat-`、`xoxb-`、`xoxp-`、`AKIA...`、三段式 `eyJ` JWT）。
pub fn contains_sensitive_cli_input(text: &str) -> bool {
    contains_sensitive_cli_input_inner(text, 0)
}

fn contains_sensitive_cli_input_inner(text: &str, depth: u8) -> bool {
    if text.trim().is_empty() {
        return false;
    }

    if redact_context(text) != text {
        return true;
    }

    if AUTH_HEADER.is_match(text)
        || SSHPASS_ENV.is_match(text)
        || URL_WITH_CREDENTIALS.is_match(text)
        || SK_TOKEN.is_match(text)
        || KNOWN_TOKEN_PREFIX.is_match(text)
        || AWS_AKIA_TOKEN.is_match(text)
        || JWT_TOKEN.is_match(text)
    {
        return true;
    }

    for segment in split_cli_segments(text) {
        if segment_has_sensitive_args(&segment) {
            return true;
        }
        if depth < 2 {
            for token in &segment {
                if token.quoted
                    && token.text.chars().any(char::is_whitespace)
                    && contains_sensitive_cli_input_inner(&token.text, depth + 1)
                {
                    return true;
                }
            }
        }
    }

    false
}

#[derive(Debug, Clone)]
struct CliToken {
    text: String,
    quoted: bool,
}

/// 按未加引号的 Shell 分隔符将输入切分为命令段及词元。
fn split_cli_segments(input: &str) -> Vec<Vec<CliToken>> {
    let mut segments = Vec::new();
    let mut current_seg = Vec::new();
    let mut current_tok = String::new();
    let mut token_active = false;
    let mut token_quoted = false;
    let mut quote: Option<char> = None;
    let mut chars = input.chars().peekable();

    let flush_token =
        |seg: &mut Vec<CliToken>, tok: &mut String, active: &mut bool, quoted: &mut bool| {
            if *active {
                seg.push(CliToken {
                    text: std::mem::take(tok),
                    quoted: *quoted,
                });
                *active = false;
                *quoted = false;
            }
        };

    let flush_segment = |segs: &mut Vec<Vec<CliToken>>, seg: &mut Vec<CliToken>| {
        if !seg.is_empty() {
            segs.push(std::mem::take(seg));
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
                current_tok.push(ch);
            }
            continue;
        }

        match ch {
            '\'' | '"' => {
                quote = Some(ch);
                token_active = true;
                token_quoted = true;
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
                    &mut token_quoted,
                );
            }
            ';' | '|' | '&' | '\n' | '\r' | '(' | ')' | '`' => {
                flush_token(
                    &mut current_seg,
                    &mut current_tok,
                    &mut token_active,
                    &mut token_quoted,
                );
                // 合并连续的 `&&` / `||` / `|&`
                if (ch == '|' && matches!(chars.peek(), Some('|' | '&')))
                    || (ch == '&' && chars.peek() == Some(&'&'))
                {
                    chars.next();
                }
                flush_segment(&mut segments, &mut current_seg);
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
        &mut token_quoted,
    );
    flush_segment(&mut segments, &mut current_seg);
    segments
}

fn segment_has_sensitive_args(tokens: &[CliToken]) -> bool {
    if tokens.is_empty() {
        return false;
    }

    let primary_cmd = resolve_active_command(tokens, 0);
    let is_container_cli = primary_cmd
        .as_ref()
        .is_some_and(|(_, name)| matches!(name.as_str(), "docker" | "podman" | "nerdctl"));

    // 1. 全段检查长凭据选项与 `-u user:pass` / `--user user:pass`
    for (idx, token) in tokens.iter().enumerate() {
        let arg = token.text.as_str();

        if let Some(rest) = arg.strip_prefix("--") {
            if let Some((flag, value)) = rest.split_once('=') {
                let flag_lower = flag.to_ascii_lowercase();
                if is_long_secret_flag(&flag_lower) && !value.is_empty() {
                    return true;
                }
                if flag_lower == "user" && is_user_pass_pair(value, is_container_cli) {
                    return true;
                }
            } else {
                let flag_lower = rest.to_ascii_lowercase();
                if is_long_secret_flag(&flag_lower)
                    && let Some(next) = tokens.get(idx + 1)
                    && !next.text.is_empty()
                    && !next.text.starts_with("--")
                {
                    return true;
                }
                if flag_lower == "user"
                    && let Some(next) = tokens.get(idx + 1)
                    && is_user_pass_pair(&next.text, is_container_cli)
                {
                    return true;
                }
            }
        } else if arg == "-u" {
            if let Some(next) = tokens.get(idx + 1)
                && is_user_pass_pair(&next.text, is_container_cli)
            {
                return true;
            }
        } else if let Some(inline) = arg.strip_prefix("-u")
            && !inline.is_empty()
            && is_user_pass_pair(inline, is_container_cli)
        {
            return true;
        }
    }

    // 2. 针对特定 CLI（sshpass / mysql / mariadb / psql / redis-cli）精准识别 `-p` / `-a` 密码参数；
    //    既覆盖作为主命令调用，也覆盖嵌入在自然语言描述或包装器之后的子片段（如 `# 查看 mysql -u root -pSecret`）。
    if let Some((cmd_idx, cmd_name)) = primary_cmd
        && check_known_cli_password_flags(tokens, cmd_idx, &cmd_name)
    {
        return true;
    }

    for (idx, token) in tokens.iter().enumerate() {
        let cmd_name = command_basename(&token.text);
        if matches!(
            cmd_name.as_str(),
            "sshpass"
                | "mysql"
                | "mariadb"
                | "mysqldump"
                | "mysqladmin"
                | "mycli"
                | "psql"
                | "redis-cli"
        ) && check_known_cli_password_flags(tokens, idx, &cmd_name)
        {
            return true;
        }
    }
    false
}

fn check_known_cli_password_flags(
    tokens: &[CliToken],
    mut cmd_idx: usize,
    initial_cmd_name: &str,
) -> bool {
    let mut cmd_name = initial_cmd_name.to_owned();
    loop {
        match cmd_name.as_str() {
            "sshpass" => {
                let mut i = cmd_idx + 1;
                let mut wrapped: Option<(usize, String)> = None;
                while i < tokens.len() {
                    let arg = tokens[i].text.as_str();
                    if arg == "-p" {
                        if tokens.get(i + 1).is_some_and(|next| !next.text.is_empty()) {
                            return true;
                        }
                        break;
                    }
                    if let Some(attached) = arg.strip_prefix("-p")
                        && !attached.is_empty()
                    {
                        return true;
                    }
                    if matches!(arg, "-f" | "-d" | "-P") {
                        i += 2;
                        continue;
                    }
                    if arg.starts_with('-') {
                        i += 1;
                        continue;
                    }
                    wrapped = resolve_active_command(tokens, i);
                    break;
                }
                if let Some((next_idx, next_cmd)) = wrapped {
                    cmd_idx = next_idx;
                    cmd_name = next_cmd;
                    continue;
                }
                return false;
            }
            "mysql" | "mariadb" | "mysqldump" | "mysqladmin" | "mycli" => {
                for i in (cmd_idx + 1)..tokens.len() {
                    let arg = tokens[i].text.as_str();
                    if arg == "-p" {
                        if let Some(next) = tokens.get(i + 1)
                            && !next.text.is_empty()
                            && !next.text.starts_with('-')
                        {
                            return true;
                        }
                    } else if let Some(attached) = arg.strip_prefix("-p")
                        && !attached.is_empty()
                    {
                        return true;
                    }
                }
                return false;
            }
            "psql" => {
                for i in (cmd_idx + 1)..tokens.len() {
                    let arg = tokens[i].text.as_str();
                    if arg == "-p" {
                        if let Some(next) = tokens.get(i + 1)
                            && !next.text.is_empty()
                            && !next.text.starts_with('-')
                            && !is_port_number(&next.text)
                        {
                            return true;
                        }
                    } else if let Some(attached) = arg.strip_prefix("-p")
                        && !attached.is_empty()
                        && !is_port_number(attached)
                    {
                        return true;
                    }
                }
                return false;
            }
            "redis-cli" => {
                for i in (cmd_idx + 1)..tokens.len() {
                    let arg = tokens[i].text.as_str();
                    if arg == "-a" {
                        if let Some(next) = tokens.get(i + 1)
                            && !next.text.is_empty()
                            && !next.text.starts_with('-')
                        {
                            return true;
                        }
                    } else if let Some(attached) = arg.strip_prefix("-a")
                        && !attached.is_empty()
                    {
                        return true;
                    }
                }
                return false;
            }
            _ => return false,
        }
    }
}

/// 跳过前置环境变量赋值与常见外层包装命令（`sudo`/`env`/`nohup` 等），定位真实被调用命令。
fn resolve_active_command(tokens: &[CliToken], start_idx: usize) -> Option<(usize, String)> {
    let mut i = start_idx;
    while i < tokens.len() {
        let arg = tokens[i].text.as_str();
        if is_env_assignment(arg) {
            i += 1;
            continue;
        }
        let cmd = command_basename(arg);
        match cmd.as_str() {
            "sudo" | "doas" => {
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
                    if opt.starts_with('-') || is_env_assignment(opt) {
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
            _ => return Some((i, cmd)),
        }
    }
    None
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

fn is_long_secret_flag(flag_lower: &str) -> bool {
    if flag_lower.starts_with("no-")
        || flag_lower.starts_with("no_")
        || flag_lower.starts_with("with-")
        || flag_lower.starts_with("use-")
        || flag_lower.starts_with("enable-")
        || flag_lower.starts_with("disable-")
    {
        return false;
    }

    const KEYWORDS: &[&str] = &[
        "password",
        "passwd",
        "passphrase",
        "token",
        "api-key",
        "api_key",
        "apikey",
        "secret",
        "secret-key",
        "secret_key",
        "secretkey",
        "access-key",
        "access_key",
        "private-key",
        "private_key",
    ];

    KEYWORDS.iter().any(|kw| {
        flag_lower == *kw
            || flag_lower
                .strip_suffix(kw)
                .is_some_and(|prefix| prefix.ends_with('-') || prefix.ends_with('_'))
    })
}

fn is_user_pass_pair(val: &str, is_container_cli: bool) -> bool {
    let Some((user, pass)) = val.split_once(':') else {
        return false;
    };
    if user.is_empty()
        || user.contains('/')
        || user.chars().any(char::is_whitespace)
        || pass.is_empty()
        || pass.starts_with("//")
    {
        return false;
    }
    if is_container_cli
        && user.bytes().all(|b| b.is_ascii_digit())
        && pass.bytes().all(|b| b.is_ascii_digit())
    {
        return false;
    }
    true
}

fn is_port_number(val: &str) -> bool {
    !val.is_empty()
        && val.len() <= 5
        && val.bytes().all(|b| b.is_ascii_digit())
        && val.parse::<u16>().is_ok_and(|p| p > 0)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn masks_common_assignments_without_losing_quotes() {
        let input = "PASSWORD=hunter2 api_key: 'secret value' DB_PASSWORD=abc\n\
            {\"access_token\":\"abc\\\"def\", \"client-secret\": \"shh\"}\n\
            aws_secret_access_key = verysecret; normal=value";
        let output = redact_context(input);
        for secret in [
            "hunter2",
            "secret value",
            "=abc",
            "abc\\\"def",
            "shh",
            "verysecret",
        ] {
            assert!(!output.contains(secret), "{output}");
        }
        assert!(output.contains("api_key: '[REDACTED]'"));
        assert!(output.contains("\"access_token\":\"[REDACTED]\""));
        assert!(output.contains("normal=value"));
    }

    #[test]
    fn masks_bearer_and_multiline_and_incomplete_private_keys() {
        assert_eq!(
            redact_context("Authorization: Bearer abc.def-123==\nOK"),
            "Authorization: Bearer [REDACTED]\nOK"
        );
        for kind in ["RSA ", "EC ", "OPENSSH ", "ENCRYPTED ", ""] {
            let input = format!(
                "before\n-----BEGIN {kind}PRIVATE KEY-----\nsecret\n-----END {kind}PRIVATE KEY-----\nafter"
            );
            assert_eq!(
                redact_context(&input),
                "before\n[REDACTED PRIVATE KEY]\nafter"
            );
        }
        assert_eq!(
            redact_context("-----BEGIN OPENSSH PRIVATE KEY-----\nunclosed secret"),
            "[REDACTED PRIVATE KEY]"
        );
        assert_eq!(
            redact_context("ordinary terminal output: café"),
            "ordinary terminal output: café"
        );
    }

    #[test]
    fn sensitive_cli_allows_safe_commands_and_avoids_false_positives() {
        for safe in [
            "",
            "   ",
            "pwd",
            "ls -l",
            "ps -ef",
            "cp -r src dst",
            "grep -p pattern file.txt",
            "mkdir -p /var/log/app",
            "mkdir -p /tmp/foo",
            "git clone git@github.com:org/repo.git",
            "ssh -p 2222 alice@example.com",
            "sshpass -e ssh -p 2222 alice@example.com",
            "mysql -u root -p",
            "mysql -u root -p -h 127.0.0.1",
            "mysql -h 127.0.0.1 -P 3306 -u root -e 'SELECT 1'",
            "psql -h localhost -p 5432 -U postgres mydb",
            "docker run -u 1000:1000 alpine:latest id",
            "curl -s https://example.com/health",
            "ssh://git@github.com/org/repo.git",
            "cat --max-tokens 128",
            "cli --password-file /run/secrets/db_pw",
            "echo disk-benchmark-utility",
            "sk-short",
        ] {
            assert!(
                !contains_sensitive_cli_input(safe),
                "unexpected sensitive match for: {safe}"
            );
        }
    }

    #[test]
    fn sensitive_cli_catches_credential_flags_urls_and_tokens() {
        for sensitive in [
            "sshpass -p mypass ssh host",
            "sshpass -pmypass ssh host",
            "sudo sshpass -v -p mypass ssh -p 2222 host",
            "SSHPASS=mypass sshpass -e ssh host",
            "mysql -u root -pSecret",
            "mysql -u root -p Secret",
            "mariadb -u admin -pTopSecret",
            "sudo mysql -h 127.0.0.1 -u root -pSecret",
            "ssh host 'mysql -u root -pSecret'",
            "psql -p mysecret",
            "redis-cli -a redispass",
            "curl --token abc123 https://api.example.com",
            "curl --token=abc123 https://api.example.com",
            "curl -u alice:secret https://example.com",
            "CURL -u u:p https://example.com",
            "curl --user alice:secret https://example.com",
            "curl --user=alice:secret https://example.com",
            "https://user:pass@host",
            "https://alice:s3cr3t@example.com/repo",
            "redis://:secret@127.0.0.1:6379",
            "--password secret",
            "app --password=secret",
            "app --passwd secret",
            "app --passwd=secret",
            "app --passphrase 'my pass phrase'",
            "app --api-key mykey123",
            "app --apikey=mykey123",
            "app --secret s3cr3t",
            "app --access-token tok123",
            "curl -H 'Authorization: Bearer tok_123'",
            "curl -H 'Authorization: Basic dXNlcjpwYXNz'",
            "export API_KEY=my_secret_value",
            "echo sk-1234567890abcdef",
            "OPENAI_API_KEY=sk-proj-abcdefghij1234",
            "git clone https://ghp_1234567890abcdef@github.com/org/repo.git",
            "echo gho_abcdef123456",
            "echo github_pat_11ABCDEF0123456789",
            "echo glpat-abcdef123456",
            "echo xoxb-123456-abcdef",
            "echo xoxp-123456-abcdef",
            "AWS_ACCESS_KEY_ID=AKIAIOSFODNN7EXAMPLE",
            "echo eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjMifQ.signature123",
            "-----BEGIN OPENSSH PRIVATE KEY-----\nabc",
        ] {
            assert!(
                contains_sensitive_cli_input(sensitive),
                "expected sensitive match for: {sensitive}"
            );
        }
    }
}
