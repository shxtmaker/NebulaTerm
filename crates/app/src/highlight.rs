//! 终端输出语法高亮模块。
//!
//! 对默认前景色（无显式 ANSI 颜色）的终端文本行进行语义着色，包括：
//! - 错误/异常关键字 (`ERROR`, `FATAL`, `panic`, `Exception`, `FAILED`, `CRITICAL`)
//! - 警告关键字 (`WARN`, `WARNING`, `DEPRECATED`)
//! - URL (`http://`, `https://`, `ssh://`, `ws://`, `wss://`, `ftp://`)
//! - IPv4 / IPv6 / CIDR 地址
//! - Unix / Windows 文件路径
//! - HTTP 状态码 (`2xx`/`3xx`/`4xx`/`5xx`)
//! - JSON 键名 (`"key":`) 与数值
//! - ISO 8601 与 syslog 时间戳

use gpui::{Hsla, rgb};
use ssh_transport::{TerminalViewport, ViewportCell};
use std::{
    net::{Ipv4Addr, Ipv6Addr},
    ops::Range,
};

/// 语法高亮语义类别。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HighlightKind {
    Error,
    Warning,
    Url,
    IpAddress,
    FilePath,
    HttpSuccess,
    HttpRedirect,
    HttpClientError,
    HttpServerError,
    JsonKey,
    Number,
    Timestamp,
}

impl HighlightKind {
    /// 返回主题协调的 RGB 色值。
    pub fn color_rgb(self) -> u32 {
        match self {
            Self::Error => 0xF0808A,
            Self::Warning => 0xE7B56B,
            Self::Url => 0x6EC5FF,
            Self::IpAddress => 0x5AD4C8,
            Self::FilePath => 0x8BE29A,
            Self::HttpSuccess => 0x6BD4A2,
            Self::HttpRedirect => 0x6EC5FF,
            Self::HttpClientError => 0xE7B56B,
            Self::HttpServerError => 0xF0808A,
            Self::JsonKey => 0xC5A3FF,
            Self::Number => 0xF3A678,
            Self::Timestamp => 0x8CA0C8,
        }
    }

    /// 返回 GPUI `Hsla` 颜色。
    pub fn color(self) -> Hsla {
        rgb(self.color_rgb()).into()
    }
}

/// 单行内的字节区间高亮标注。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HighlightSpan {
    pub range: Range<usize>,
    pub kind: HighlightKind,
}

/// 对整行纯文本执行词法扫描，返回按起始字节排序的不重叠 `HighlightSpan` 列表。
pub fn highlight_line(line: &str) -> Vec<HighlightSpan> {
    if line.trim().is_empty() {
        return Vec::new();
    }

    let mut spans: Vec<HighlightSpan> = Vec::new();

    // 1. URL（高优先级，避免内部路径/数字被拆分）
    scan_urls(line, &mut spans);

    // 2. ISO 8601 与 syslog 时间戳
    scan_timestamps(line, &mut spans);

    // 3. 错误与警告关键字
    scan_keywords(line, &mut spans);

    // 4. IPv4 / IPv6 / CIDR
    scan_ip_addresses(line, &mut spans);

    // 5. Unix / Windows 文件路径
    scan_file_paths(line, &mut spans);

    // 6. HTTP 状态码
    scan_http_statuses(line, &mut spans);

    // 7. JSON 键与数字字面量
    scan_json_keys_and_numbers(line, &mut spans);

    spans.sort_by_key(|s| (s.range.start, s.range.end));
    spans
}

/// 计算指定行各终端列对应的语法高亮前景色（仅对默认颜色 cell 生效，绝不覆盖显式 ANSI 前景色）。
pub fn highlight_viewport_row(viewport: &TerminalViewport, row: u16) -> Vec<Option<Hsla>> {
    let (_, cols) = viewport.size();
    let mut colors = vec![None; usize::from(cols)];
    let mut row_text = String::with_capacity(usize::from(cols));
    let mut byte_to_col: Vec<u16> = Vec::with_capacity(usize::from(cols));

    for col in 0..cols {
        let Some(cell) = viewport.cell(row, col) else {
            continue;
        };
        if cell.is_wide_continuation() {
            continue;
        }
        let text = cell.contents();
        if text.is_empty() {
            row_text.push(' ');
            byte_to_col.push(col);
        } else {
            row_text.push_str(text);
            for _ in 0..text.len() {
                byte_to_col.push(col);
            }
        }
    }

    if row_text.trim().is_empty() {
        return colors;
    }

    for span in highlight_line(&row_text) {
        let color = span.kind.color();
        for &col in &byte_to_col[span.range] {
            let idx = usize::from(col);
            if let Some(cell) = viewport.cell(row, col)
                && is_default_fg(cell)
            {
                colors[idx] = Some(color);
            }
        }
    }
    colors
}

#[inline]
fn is_default_fg(cell: &ViewportCell) -> bool {
    matches!(cell.fgcolor(), vt100::Color::Default)
}

fn overlaps_any(spans: &[HighlightSpan], range: &Range<usize>) -> bool {
    spans
        .iter()
        .any(|s| s.range.start < range.end && range.start < s.range.end)
}

fn push_non_overlapping(spans: &mut Vec<HighlightSpan>, range: Range<usize>, kind: HighlightKind) {
    if range.start < range.end && !overlaps_any(spans, &range) {
        spans.push(HighlightSpan { range, kind });
    }
}

#[inline]
fn is_word_boundary(line: &str, idx: usize, before: bool) -> bool {
    if before {
        if idx == 0 {
            return true;
        }
        line[..idx]
            .chars()
            .next_back()
            .is_some_and(|c| !c.is_ascii_alphanumeric() && c != '_')
    } else {
        if idx >= line.len() {
            return true;
        }
        line[idx..]
            .chars()
            .next()
            .is_some_and(|c| !c.is_ascii_alphanumeric() && c != '_')
    }
}

fn scan_urls(line: &str, spans: &mut Vec<HighlightSpan>) {
    for scheme in ["https://", "http://", "ssh://", "wss://", "ws://", "ftp://"] {
        let mut search_from = 0;
        while let Some(rel) = line[search_from..].find(scheme) {
            let start = search_from + rel;
            if start > 0 {
                let prev = line[..start].chars().next_back().unwrap_or(' ');
                if prev.is_ascii_alphanumeric() {
                    search_from = start + scheme.len();
                    continue;
                }
            }
            let rest = &line[start..];
            let mut end_rel = rest
                .find(|c: char| {
                    c.is_whitespace() || matches!(c, '"' | '\'' | '<' | '>' | '`' | ')')
                })
                .unwrap_or(rest.len());
            while end_rel > scheme.len()
                && matches!(
                    rest.as_bytes()[end_rel - 1],
                    b'.' | b',' | b';' | b':' | b']' | b'!'
                )
            {
                end_rel -= 1;
            }
            if end_rel > scheme.len() {
                push_non_overlapping(spans, start..start + end_rel, HighlightKind::Url);
            }
            search_from = start + end_rel.max(scheme.len());
        }
    }
}

fn scan_timestamps(line: &str, spans: &mut Vec<HighlightSpan>) {
    let bytes = line.as_bytes();
    let mut i = 0;
    // ISO-8601: YYYY-MM-DD[T ]HH:MM:SS[.fff][Z|+HH:MM|-HH:MM]
    while i + 19 <= bytes.len() {
        if bytes[i..i + 4].iter().all(u8::is_ascii_digit)
            && bytes[i + 4] == b'-'
            && bytes[i + 5..i + 7].iter().all(u8::is_ascii_digit)
            && bytes[i + 7] == b'-'
            && bytes[i + 8..i + 10].iter().all(u8::is_ascii_digit)
            && matches!(bytes[i + 10], b'T' | b' ')
            && bytes[i + 11..i + 13].iter().all(u8::is_ascii_digit)
            && bytes[i + 13] == b':'
            && bytes[i + 14..i + 16].iter().all(u8::is_ascii_digit)
            && bytes[i + 16] == b':'
            && bytes[i + 17..i + 19].iter().all(u8::is_ascii_digit)
            && is_word_boundary(line, i, true)
        {
            let mut end = i + 19;
            if end < bytes.len() && bytes[end] == b'.' {
                let frac_start = end + 1;
                let mut frac_end = frac_start;
                while frac_end < bytes.len() && bytes[frac_end].is_ascii_digit() {
                    frac_end += 1;
                }
                if frac_end > frac_start {
                    end = frac_end;
                }
            }
            if end < bytes.len() && bytes[end] == b'Z' {
                end += 1;
            } else if end + 6 <= bytes.len()
                && matches!(bytes[end], b'+' | b'-')
                && bytes[end + 1..end + 3].iter().all(u8::is_ascii_digit)
                && bytes[end + 3] == b':'
                && bytes[end + 4..end + 6].iter().all(u8::is_ascii_digit)
            {
                end += 6;
            }
            push_non_overlapping(spans, i..end, HighlightKind::Timestamp);
            i = end;
            continue;
        }
        i += 1;
    }

    // Syslog 时间戳: "Jan  2 15:04:05" 或 "Nov 23 03:14:15"
    const MONTHS: [&str; 12] = [
        "Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec",
    ];
    for month in MONTHS {
        let mut from = 0;
        while let Some(rel) = line[from..].find(month) {
            let start = from + rel;
            if is_word_boundary(line, start, true) && start + 15 <= bytes.len() {
                let tail = &bytes[start + 3..start + 15];
                if tail[0] == b' '
                    && (tail[1] == b' ' || tail[1].is_ascii_digit())
                    && tail[2].is_ascii_digit()
                    && tail[3] == b' '
                    && tail[4].is_ascii_digit()
                    && tail[5].is_ascii_digit()
                    && tail[6] == b':'
                    && tail[7].is_ascii_digit()
                    && tail[8].is_ascii_digit()
                    && tail[9] == b':'
                    && tail[10].is_ascii_digit()
                    && tail[11].is_ascii_digit()
                {
                    push_non_overlapping(spans, start..start + 15, HighlightKind::Timestamp);
                }
            }
            from = start + 3;
        }
    }
}

fn scan_keywords(line: &str, spans: &mut Vec<HighlightSpan>) {
    const RULES: &[(&str, HighlightKind, bool)] = &[
        ("FATAL", HighlightKind::Error, true),
        ("CRITICAL", HighlightKind::Error, true),
        ("ERROR", HighlightKind::Error, true),
        ("FAILED", HighlightKind::Error, true),
        ("Traceback", HighlightKind::Error, true),
        ("Exception", HighlightKind::Error, false),
        ("panic", HighlightKind::Error, true),
        ("WARNING", HighlightKind::Warning, true),
        ("WARN", HighlightKind::Warning, true),
        ("DEPRECATED", HighlightKind::Warning, true),
    ];

    for &(kw, kind, whole_word) in RULES {
        let mut from = 0;
        while let Some(rel) = line[from..].find(kw) {
            let start = from + rel;
            let end = start + kw.len();
            let valid = if whole_word {
                is_word_boundary(line, start, true) && is_word_boundary(line, end, false)
            } else {
                // 允许诸如 NullPointerException / RuntimeException，但避免与前面非字母连在一起的误判
                is_word_boundary(line, end, false)
            };
            if valid {
                let span_start = if !whole_word {
                    // 向前扩展完整驼峰异常类名（如 ValueException）
                    let mut s = start;
                    while s > 0
                        && (line.as_bytes()[s - 1].is_ascii_alphanumeric()
                            || line.as_bytes()[s - 1] == b'_')
                    {
                        s -= 1;
                    }
                    s
                } else {
                    start
                };
                push_non_overlapping(spans, span_start..end, kind);
            }
            from = end;
        }
    }
}

fn scan_ip_addresses(line: &str, spans: &mut Vec<HighlightSpan>) {
    let mut i = 0;
    let bytes = line.as_bytes();
    while i < bytes.len() {
        let b = bytes[i];
        if b.is_ascii_hexdigit() || b == b':' || b == b'[' {
            let token_start = i;
            while i < bytes.len()
                && (bytes[i].is_ascii_hexdigit()
                    || matches!(bytes[i], b'.' | b':' | b'/' | b'[' | b']'))
            {
                i += 1;
            }
            let raw = &line[token_start..i];
            let trimmed = raw.trim_matches(|c| matches!(c, '.' | ',' | ';' | ':'));
            let trim_offset = raw.find(trimmed).unwrap_or(0);
            let abs_start = token_start + trim_offset;
            let abs_end = abs_start + trimmed.len();
            if is_valid_ip_or_cidr(trimmed)
                && is_word_boundary(line, abs_start, true)
                && is_word_boundary(line, abs_end, false)
            {
                push_non_overlapping(spans, abs_start..abs_end, HighlightKind::IpAddress);
            }
        } else {
            i += 1;
        }
    }
}

fn is_valid_ip_or_cidr(token: &str) -> bool {
    let (addr_part, prefix_part) = match token.split_once('/') {
        Some((a, p)) => (a, Some(p)),
        None => (token, None),
    };
    let unbracketed = addr_part
        .strip_prefix('[')
        .and_then(|s| s.strip_suffix(']'))
        .unwrap_or(addr_part);

    if let Ok(_v4) = unbracketed.parse::<Ipv4Addr>() {
        if let Some(prefix) = prefix_part {
            return prefix.parse::<u8>().is_ok_and(|n| n <= 32);
        }
        return true;
    }

    // 处理 IPv6（含可选 :port，如 [::1]:8080 去除端口再校验）
    let v6_candidate = if addr_part.starts_with('[')
        && let Some((inside, port)) = addr_part.rsplit_once("]:")
        && !port.is_empty()
        && port.chars().all(|c| c.is_ascii_digit())
    {
        &inside[1..]
    } else {
        unbracketed
    };
    if v6_candidate.contains(':') && v6_candidate.parse::<Ipv6Addr>().is_ok() {
        if let Some(prefix) = prefix_part {
            return prefix.parse::<u8>().is_ok_and(|n| n <= 128);
        }
        return true;
    }
    false
}

fn scan_file_paths(line: &str, spans: &mut Vec<HighlightSpan>) {
    let bytes = line.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        let is_win_drive = i + 2 < bytes.len()
            && bytes[i].is_ascii_alphabetic()
            && bytes[i + 1] == b':'
            && matches!(bytes[i + 2], b'\\' | b'/')
            && (i == 0 || !bytes[i - 1].is_ascii_alphanumeric());
        let is_unix_root = bytes[i] == b'/'
            && (i == 0
                || matches!(
                    bytes[i - 1],
                    b' ' | b'\t' | b'=' | b':' | b'"' | b'\'' | b'(' | b'['
                ))
            && i + 1 < bytes.len()
            && is_path_body_char(bytes[i + 1]);
        let is_relative_prefix = ((i + 2 < bytes.len() && &bytes[i..i + 2] == b"~/")
            || (i + 2 < bytes.len() && &bytes[i..i + 2] == b"./")
            || (i + 3 < bytes.len() && &bytes[i..i + 3] == b"../"))
            && (i == 0
                || matches!(
                    bytes[i - 1],
                    b' ' | b'\t' | b'=' | b':' | b'"' | b'\'' | b'('
                ));

        if is_win_drive || is_unix_root || is_relative_prefix {
            let start = i;
            while i < bytes.len() && is_path_body_char(bytes[i]) {
                i += 1;
            }
            let mut end = i;
            while end > start + 1 && matches!(bytes[end - 1], b'.' | b',' | b';' | b':') {
                end -= 1;
            }
            let slice = &line[start..end];
            if slice.len() >= 3 && (slice.contains('/') || slice.contains('\\')) {
                push_non_overlapping(spans, start..end, HighlightKind::FilePath);
            }
        } else {
            i += 1;
        }
    }
}

#[inline]
fn is_path_body_char(b: u8) -> bool {
    b.is_ascii_alphanumeric()
        || matches!(
            b,
            b'/' | b'\\' | b'.' | b'_' | b'-' | b'~' | b'+' | b'@' | b':'
        )
}

fn scan_http_statuses(line: &str, spans: &mut Vec<HighlightSpan>) {
    // 匹配 `HTTP/1.1 200` / `HTTP/2 404` 或 `status=503` / `status: 201`
    for prefix in ["HTTP/1.0 ", "HTTP/1.1 ", "HTTP/2 ", "HTTP/2.0 ", "HTTP/3 "] {
        let mut from = 0;
        while let Some(rel) = line[from..].find(prefix) {
            let code_start = from + rel + prefix.len();
            if code_start + 3 <= line.len()
                && let Some(kind) = classify_http_code(&line[code_start..code_start + 3])
                && is_word_boundary(line, code_start + 3, false)
            {
                push_non_overlapping(spans, code_start..code_start + 3, kind);
            }
            from = code_start;
        }
    }

    for marker in ["status=", "status:", "status "] {
        let lower = line.to_ascii_lowercase();
        let mut from = 0;
        while let Some(rel) = lower[from..].find(marker) {
            let mut code_start = from + rel + marker.len();
            while code_start < line.len() && line.as_bytes()[code_start] == b' ' {
                code_start += 1;
            }
            if code_start + 3 <= line.len()
                && let Some(kind) = classify_http_code(&line[code_start..code_start + 3])
                && is_word_boundary(line, code_start + 3, false)
            {
                push_non_overlapping(spans, code_start..code_start + 3, kind);
            }
            from = code_start.max(from + rel + marker.len());
        }
    }
}

fn classify_http_code(code: &str) -> Option<HighlightKind> {
    let bytes = code.as_bytes();
    if bytes.len() != 3 || !bytes.iter().all(u8::is_ascii_digit) {
        return None;
    }
    match bytes[0] {
        b'2' => Some(HighlightKind::HttpSuccess),
        b'3' => Some(HighlightKind::HttpRedirect),
        b'4' => Some(HighlightKind::HttpClientError),
        b'5' => Some(HighlightKind::HttpServerError),
        _ => None,
    }
}

fn scan_json_keys_and_numbers(line: &str, spans: &mut Vec<HighlightSpan>) {
    let bytes = line.as_bytes();
    let mut i = 0;
    // JSON 键: `"key":`
    while i < bytes.len() {
        if bytes[i] == b'"' {
            let start = i;
            i += 1;
            let mut escaped = false;
            while i < bytes.len() {
                if escaped {
                    escaped = false;
                    i += 1;
                    continue;
                }
                if bytes[i] == b'\\' {
                    escaped = true;
                    i += 1;
                    continue;
                }
                if bytes[i] == b'"' {
                    i += 1;
                    break;
                }
                i += 1;
            }
            let quote_end = i;
            if quote_end > start + 2 && bytes.get(quote_end - 1) == Some(&b'"') {
                let mut look = quote_end;
                while look < bytes.len() && bytes[look] == b' ' {
                    look += 1;
                }
                if look < bytes.len() && bytes[look] == b':' {
                    push_non_overlapping(spans, start..quote_end, HighlightKind::JsonKey);
                }
            }
        } else {
            i += 1;
        }
    }

    // 独立数字字面量（如 JSON 值或指标值）
    i = 0;
    while i < bytes.len() {
        if bytes[i].is_ascii_digit()
            && is_word_boundary(line, i, true)
            && !(i > 0 && matches!(bytes[i - 1], b'.' | b'/'))
        {
            let start = i;
            while i < bytes.len() && (bytes[i].is_ascii_digit() || bytes[i] == b'.') {
                i += 1;
            }
            let end = i;
            if is_word_boundary(line, end, false) && !(end < bytes.len() && bytes[end] == b'/') {
                let candidate = &line[start..end];
                if candidate.matches('.').count() <= 1
                    && !candidate.starts_with('.')
                    && !candidate.ends_with('.')
                {
                    push_non_overlapping(spans, start..end, HighlightKind::Number);
                }
            }
        } else {
            i += 1;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn highlights_errors_warnings_urls_ips_and_paths() {
        let line = "2026-11-23T03:14:15Z ERROR failed connecting https://api.example.com/v1 from 10.0.0.1/24 reading /var/log/app.log";
        let spans = highlight_line(line);

        let find_kind = |needle: &str| {
            let start = line.find(needle).unwrap();
            let range = start..start + needle.len();
            spans.iter().find(|s| s.range == range).map(|s| s.kind)
        };

        assert_eq!(
            find_kind("2026-11-23T03:14:15Z"),
            Some(HighlightKind::Timestamp)
        );
        assert_eq!(find_kind("ERROR"), Some(HighlightKind::Error));
        assert_eq!(
            find_kind("https://api.example.com/v1"),
            Some(HighlightKind::Url)
        );
        assert_eq!(find_kind("10.0.0.1/24"), Some(HighlightKind::IpAddress));
        assert_eq!(find_kind("/var/log/app.log"), Some(HighlightKind::FilePath));
    }

    #[test]
    fn highlights_warnings_windows_paths_http_and_json() {
        let line = r#"WARN HTTP/1.1 503 {"retry_count": 42, "path": "C:\Users\alice\qshell.log", "addr": "2001:db8::1"}"#;
        let spans = highlight_line(line);

        let has_slice = |needle: &str, expected: HighlightKind| {
            let start = line.find(needle).unwrap();
            let range = start..start + needle.len();
            spans.iter().any(|s| s.range == range && s.kind == expected)
        };

        assert!(has_slice("WARN", HighlightKind::Warning));
        assert!(has_slice("503", HighlightKind::HttpServerError));
        assert!(has_slice("\"retry_count\"", HighlightKind::JsonKey));
        assert!(has_slice("42", HighlightKind::Number));
        assert!(has_slice(
            r"C:\Users\alice\qshell.log",
            HighlightKind::FilePath
        ));
        assert!(has_slice("2001:db8::1", HighlightKind::IpAddress));
    }

    #[test]
    fn preserves_explicit_ansi_foreground_colors() {
        let mut parser = vt100::Parser::new(2, 40, 0);
        // "ERROR" 带有显式绿色 ANSI 前景色 (32)，后接默认前景色的 "WARN"
        parser.process(b"\x1b[32mERROR\x1b[0m WARN");
        let viewport = TerminalViewport::from_parser(&parser, 1);
        let colors = highlight_viewport_row(&viewport, 0);
        // 第 0..5 列有显式 ANSI 颜色，不应被高亮覆盖
        for (col, color) in colors.iter().enumerate().take(5) {
            assert_eq!(*color, None, "col {col} must keep explicit ANSI fg");
        }
        // "WARN" 在第 6..10 列，使用默认前景色，应被高亮为 Warning
        for color in colors.iter().take(10).skip(6) {
            assert_eq!(*color, Some(HighlightKind::Warning.color()));
        }
    }

    #[test]
    fn handles_syslog_timestamps_and_exceptions() {
        let line = "Nov 23 03:14:15 web01 panic: RuntimeException status=404";
        let spans = highlight_line(line);
        assert!(
            spans
                .iter()
                .any(|s| &line[s.range.clone()] == "Nov 23 03:14:15"
                    && s.kind == HighlightKind::Timestamp)
        );
        assert!(
            spans
                .iter()
                .any(|s| &line[s.range.clone()] == "panic" && s.kind == HighlightKind::Error)
        );
        assert!(spans.iter().any(
            |s| &line[s.range.clone()] == "RuntimeException" && s.kind == HighlightKind::Error
        ));
        assert!(
            spans.iter().any(
                |s| &line[s.range.clone()] == "404" && s.kind == HighlightKind::HttpClientError
            )
        );
    }
}
