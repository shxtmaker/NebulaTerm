//! `nebulaterm --mcp-stdio` 轻量 stdio-to-HTTP 桥接入口。
//!
//! 安全边界：
//! - 未指定 `--url` 时，仅通过 [`crate::mcp::runtime::read_verified_runtime_file`] 校验属主、
//!   私密权限、非符号链接、环回地址与 PID 存活后读取本地 `mcp-runtime.json`；
//! - **显式指定 `--url` 时，严禁读取或携带本地 `mcp-runtime.json` 的 `bridge_token`**，
//!   仅允许通过显式环境变量 [`ENV_MCP_TOKEN`]（`NEBULATERM_MCP_TOKEN`）传递凭据，并校验目标 URL 合法性；
//! - 维护 `Mcp-Session-Id` 与 `MCP-Protocol-Version: 2025-11-25`；
//! - 发送 Notification/Response 且服务端返回空体 `202 Accepted` 时，**绝不向 `writer`/`stdout` 写入任何伪造响应**；
//! - 收到 HTTP `404` 会话过期时立即清除本地 `Mcp-Session-Id`，并向客户端返回明确 JSON-RPC `-32003` 错误以便重初始化。

use crate::http_client::{HttpRequest, execute_buffered, insert_bearer_header};
use crate::mcp::protocol::{
    HEADER_MCP_SESSION_ID, INTERNAL_ERROR, INVALID_REQUEST, IncomingJsonRpc, JsonRpcId,
    JsonRpcResponse, MCP_PROTOCOL_VERSION, PARSE_ERROR, SESSION_EXPIRED, parse_json_rpc_message,
};
use crate::mcp::runtime::{default_runtime_dir, read_verified_runtime_file};
use crate::redact_context;
use anyhow::{Context, Result, anyhow, bail};
use bytes::Bytes;
use core_model::CredentialEndpointScope;
use http::{HeaderMap, HeaderName, HeaderValue, Method, StatusCode};
use std::ffi::OsStr;
use std::fmt;
use std::io::{BufRead, BufReader, Write};
use std::path::PathBuf;
use std::sync::atomic::AtomicBool;
use std::time::Duration;
use zeroize::Zeroizing;

/// 显式指定 `--url` 时允许读取的 Bearer Token 环境变量名。
pub const ENV_MCP_TOKEN: &str = "NEBULATERM_MCP_TOKEN";

/// stdio 桥接单行 JSON-RPC 消息最大字节数（4 MiB）。
const MAX_STDIO_LINE_BYTES: usize = 4 * 1024 * 1024;
const DEFAULT_BRIDGE_TIMEOUT: Duration = Duration::from_secs(60);

/// `--mcp-stdio` 桥接运行配置。
#[derive(Clone, PartialEq, Eq)]
pub struct StdioBridgeConfig {
    /// 显式远端/外部目标 URL；为 `Some` 时严禁读取本地 `mcp-runtime.json`。
    pub url: Option<String>,
    /// 测试或显式覆盖本地私有运行目录（仅在 `url == None` 时使用）。
    pub runtime_dir: Option<PathBuf>,
    /// 来自环境变量 `NEBULATERM_MCP_TOKEN` 的显式令牌（仅在 `url.is_some()` 时携带）。
    pub explicit_token: Option<Zeroizing<String>>,
    /// 单次 HTTP 请求超时。
    pub request_timeout: Duration,
}

impl Default for StdioBridgeConfig {
    fn default() -> Self {
        Self {
            url: None,
            runtime_dir: None,
            explicit_token: None,
            request_timeout: DEFAULT_BRIDGE_TIMEOUT,
        }
    }
}

impl fmt::Debug for StdioBridgeConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("StdioBridgeConfig")
            .field("url", &self.url)
            .field("runtime_dir", &self.runtime_dir)
            .field(
                "explicit_token",
                &self.explicit_token.as_ref().map(|_| "[REDACTED]"),
            )
            .field("request_timeout", &self.request_timeout)
            .finish()
    }
}

/// 早期 CLI 入口：若进程参数包含 `--mcp-stdio` 则执行桥接并返回退出码 `Some(code)`；
/// 否则返回 `None` 以继续正常启动 GUI 主程序。
pub fn maybe_run_from_env() -> Option<i32> {
    let raw_args: Vec<std::ffi::OsString> = std::env::args_os().skip(1).collect();
    if !raw_args.iter().any(|arg| arg == OsStr::new("--mcp-stdio")) {
        return None;
    }

    let env_token = std::env::var(ENV_MCP_TOKEN)
        .ok()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .map(Zeroizing::new);

    let config = match parse_stdio_bridge_args_with_token(&raw_args, env_token) {
        Ok(Some(cfg)) => cfg,
        Ok(None) => return None,
        Err(err) => {
            eprintln!("NebulaTerm --mcp-stdio argument error: {err:#}");
            return Some(2);
        }
    };

    let stdin = std::io::stdin();
    let stdout = std::io::stdout();
    let reader = BufReader::new(stdin.lock());
    let writer = stdout.lock();

    match run_stdio_bridge_with_io(config, reader, writer) {
        Ok(()) => Some(0),
        Err(err) => {
            eprintln!("NebulaTerm --mcp-stdio bridge error: {err:#}");
            Some(1)
        }
    }
}

/// 解析 `--mcp-stdio` 参数及可选 `--url <URL>` / `--runtime-dir <DIR>`。
pub fn parse_stdio_bridge_args<I, S>(args: I) -> Result<Option<StdioBridgeConfig>>
where
    I: IntoIterator<Item = S>,
    S: AsRef<OsStr>,
{
    parse_stdio_bridge_args_with_token(args, None)
}

fn parse_stdio_bridge_args_with_token<I, S>(
    args: I,
    explicit_token: Option<Zeroizing<String>>,
) -> Result<Option<StdioBridgeConfig>>
where
    I: IntoIterator<Item = S>,
    S: AsRef<OsStr>,
{
    let items: Vec<std::ffi::OsString> = args
        .into_iter()
        .map(|item| item.as_ref().to_os_string())
        .collect();
    if !items.iter().any(|arg| arg == OsStr::new("--mcp-stdio")) {
        return Ok(None);
    }

    let mut url: Option<String> = None;
    let mut runtime_dir: Option<PathBuf> = None;
    let mut idx = 0usize;

    while idx < items.len() {
        let current = &items[idx];
        let Some(text) = current.to_str() else {
            bail!("Invalid non-UTF-8 argument passed with --mcp-stdio");
        };

        if text == "--mcp-stdio" {
            idx += 1;
            continue;
        }
        if text == "--url" {
            if url.is_some() {
                bail!("Duplicate --url flag passed with --mcp-stdio");
            }
            let Some(next) = items.get(idx + 1).and_then(|v| v.to_str()) else {
                bail!("--url requires a URL value");
            };
            url = Some(validate_explicit_target_url(next)?);
            idx += 2;
            continue;
        }
        if let Some(inline_url) = text.strip_prefix("--url=") {
            if url.is_some() {
                bail!("Duplicate --url flag passed with --mcp-stdio");
            }
            url = Some(validate_explicit_target_url(inline_url)?);
            idx += 1;
            continue;
        }
        if text == "--runtime-dir" {
            if runtime_dir.is_some() {
                bail!("Duplicate --runtime-dir flag passed with --mcp-stdio");
            }
            let Some(next) = items.get(idx + 1) else {
                bail!("--runtime-dir requires a directory path");
            };
            if next.is_empty() {
                bail!("--runtime-dir cannot be empty");
            }
            runtime_dir = Some(PathBuf::from(next));
            idx += 2;
            continue;
        }
        if let Some(inline_dir) = text.strip_prefix("--runtime-dir=") {
            if runtime_dir.is_some() {
                bail!("Duplicate --runtime-dir flag passed with --mcp-stdio");
            }
            if inline_dir.trim().is_empty() {
                bail!("--runtime-dir cannot be empty");
            }
            runtime_dir = Some(PathBuf::from(inline_dir));
            idx += 1;
            continue;
        }

        bail!("Unknown argument '{text}' passed with --mcp-stdio");
    }

    Ok(Some(StdioBridgeConfig {
        url,
        runtime_dir,
        explicit_token,
        request_timeout: DEFAULT_BRIDGE_TIMEOUT,
    }))
}

fn validate_explicit_target_url(raw: &str) -> Result<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        bail!("--url cannot be empty");
    }
    if trimmed.contains(['?', '#']) {
        bail!("MCP --url must not contain query or fragment components");
    }
    CredentialEndpointScope::from_url(trimmed)
        .map_err(|err| anyhow!("Invalid MCP --url '{trimmed}': {err}"))?;
    Ok(trimmed.to_string())
}

struct ResolvedTarget {
    url: String,
    scope: CredentialEndpointScope,
    token: Option<Zeroizing<String>>,
}

fn resolve_bridge_target(config: &StdioBridgeConfig) -> Result<ResolvedTarget> {
    if let Some(explicit_url) = &config.url {
        // 安全红线：指定 `--url` 时绝不读取或携带本地 `mcp-runtime.json` 的 `bridge_token`。
        let normalized = validate_explicit_target_url(explicit_url)?;
        let scope = CredentialEndpointScope::from_url(&normalized)
            .map_err(|err| anyhow!("Invalid MCP --url '{normalized}': {err}"))?;
        let token = config
            .explicit_token
            .as_ref()
            .map(|t| t.trim().to_string())
            .filter(|t| !t.is_empty())
            .map(Zeroizing::new);
        return Ok(ResolvedTarget {
            url: normalized,
            scope,
            token,
        });
    }

    let runtime_dir = match &config.runtime_dir {
        Some(dir) => dir.clone(),
        None => default_runtime_dir()?,
    };
    let runtime_info = read_verified_runtime_file(&runtime_dir)?;
    let scope = CredentialEndpointScope::from_url(&runtime_info.url)
        .map_err(|err| anyhow!("Invalid runtime MCP URL '{}': {err}", runtime_info.url))?;
    Ok(ResolvedTarget {
        url: runtime_info.url,
        scope,
        token: Some(Zeroizing::new(runtime_info.bridge_token)),
    })
}

/// 可测试的核心 stdio-to-HTTP JSON-RPC 桥接循环。
pub fn run_stdio_bridge_with_io<R: BufRead, W: Write>(
    config: StdioBridgeConfig,
    mut reader: R,
    mut writer: W,
) -> Result<()> {
    let target = resolve_bridge_target(&config)?;
    let cancel = AtomicBool::new(false);
    let mut session_id: Option<String> = None;
    let mut session_expired_pending_reinit = false;

    loop {
        let Some(raw_line) = read_bounded_line(&mut reader, MAX_STDIO_LINE_BYTES)? else {
            break;
        };
        let trimmed = raw_line.trim();
        if trimmed.is_empty() {
            continue;
        }

        let incoming = match parse_json_rpc_message(trimmed) {
            Ok(msg) => msg,
            Err(err) => {
                let err_resp = build_parse_or_invalid_response(trimmed, &err);
                write_json_rpc_line(&mut writer, &err_resp)?;
                continue;
            }
        };

        match incoming {
            IncomingJsonRpc::Request(req) => {
                if req.method == "initialize" {
                    session_id = None;
                    session_expired_pending_reinit = false;
                } else if session_expired_pending_reinit {
                    let expired_resp = JsonRpcResponse::err(
                        Some(req.id),
                        SESSION_EXPIRED,
                        "MCP session expired (404); send initialize to establish a new session",
                        None,
                    );
                    write_json_rpc_line(&mut writer, &expired_resp)?;
                    continue;
                }

                let is_init = req.method == "initialize";
                let req_id = req.id.clone();
                let payload = serde_json::to_vec(&req)
                    .context("Failed serializing outbound JSON-RPC request")?;
                let http_req = build_bridge_http_request(
                    &target,
                    if is_init { None } else { session_id.as_deref() },
                    payload,
                    config.request_timeout,
                )?;

                match execute_buffered(http_req, &cancel) {
                    Ok(resp) => {
                        if resp.status == StatusCode::NOT_FOUND {
                            session_id = None;
                            session_expired_pending_reinit = true;
                            let expired_resp = JsonRpcResponse::err(
                                Some(req_id),
                                SESSION_EXPIRED,
                                "MCP HTTP session expired (404 Not Found); re-initialize required",
                                None,
                            );
                            write_json_rpc_line(&mut writer, &expired_resp)?;
                            continue;
                        }

                        if resp.status.is_success() {
                            if let Some(new_sid) = extract_response_session_id(&resp.headers) {
                                session_id = Some(new_sid);
                                session_expired_pending_reinit = false;
                            }
                            forward_success_response_to_writer(
                                &mut writer,
                                &req_id,
                                &resp.headers,
                                &resp.body,
                            )?;
                        } else {
                            let err_resp =
                                build_http_error_rpc_response(&req_id, resp.status, &resp.body);
                            write_json_rpc_line(&mut writer, &err_resp)?;
                        }
                    }
                    Err(err) => {
                        let msg = redact_context(&err.to_string());
                        let err_resp =
                            JsonRpcResponse::err(Some(req_id), INTERNAL_ERROR, msg, None);
                        write_json_rpc_line(&mut writer, &err_resp)?;
                    }
                }
            }
            IncomingJsonRpc::Notification(notif) => {
                if session_expired_pending_reinit {
                    continue;
                }
                let payload = serde_json::to_vec(&notif)
                    .context("Failed serializing outbound JSON-RPC notification")?;
                let http_req = build_bridge_http_request(
                    &target,
                    session_id.as_deref(),
                    payload,
                    config.request_timeout,
                )?;
                match execute_buffered(http_req, &cancel) {
                    Ok(resp) => {
                        if resp.status == StatusCode::NOT_FOUND {
                            session_id = None;
                            session_expired_pending_reinit = true;
                        } else if (resp.status == StatusCode::ACCEPTED || resp.status.is_success())
                            && let Some(new_sid) = extract_response_session_id(&resp.headers)
                        {
                            session_id = Some(new_sid);
                            session_expired_pending_reinit = false;
                            // 服务端返回空体 202 或 2xx 时，绝不向 writer/stdout 写入任何伪造 JSON-RPC 响应。
                        }
                    }
                    Err(_) => {
                        // Notification 无请求 id，传输失败同样绝不向 stdout 伪造响应。
                    }
                }
            }
            IncomingJsonRpc::Response(resp_msg) => {
                if session_expired_pending_reinit {
                    continue;
                }
                let payload = serde_json::to_vec(&resp_msg)
                    .context("Failed serializing outbound JSON-RPC response")?;
                let http_req = build_bridge_http_request(
                    &target,
                    session_id.as_deref(),
                    payload,
                    config.request_timeout,
                )?;
                if let Ok(resp) = execute_buffered(http_req, &cancel)
                    && resp.status == StatusCode::NOT_FOUND
                {
                    session_id = None;
                    session_expired_pending_reinit = true;
                }
            }
        }
    }

    Ok(())
}

fn build_bridge_http_request(
    target: &ResolvedTarget,
    session_id: Option<&str>,
    body: Vec<u8>,
    timeout: Duration,
) -> Result<HttpRequest> {
    let mut headers = HeaderMap::new();
    headers.insert(
        http::header::CONTENT_TYPE,
        HeaderValue::from_static("application/json"),
    );
    headers.insert(
        http::header::ACCEPT,
        HeaderValue::from_static("application/json, text/event-stream"),
    );
    headers.insert(
        HeaderName::from_static("mcp-protocol-version"),
        HeaderValue::from_static(MCP_PROTOCOL_VERSION),
    );
    if let Some(sid) = session_id {
        let sid_name = HeaderName::from_bytes(HEADER_MCP_SESSION_ID.as_bytes())
            .context("Invalid Mcp-Session-Id header name")?;
        let sid_val = HeaderValue::from_str(sid).context("Invalid Mcp-Session-Id header value")?;
        headers.insert(sid_name, sid_val);
    }
    if let Some(token) = &target.token {
        insert_bearer_header(&mut headers, token)?;
    }

    Ok(HttpRequest {
        method: Method::POST,
        url: target.url.clone(),
        headers,
        body: Bytes::from(body),
        timeout,
        bound_scope: Some(target.scope.clone()),
        has_credentials: target.token.is_some(),
    })
}

fn extract_response_session_id(headers: &HeaderMap) -> Option<String> {
    headers
        .get(HEADER_MCP_SESSION_ID)
        .and_then(|v| v.to_str().ok())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string)
}

fn forward_success_response_to_writer<W: Write>(
    writer: &mut W,
    req_id: &JsonRpcId,
    headers: &HeaderMap,
    body: &[u8],
) -> Result<()> {
    let content_type = headers
        .get(http::header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .map(str::to_ascii_lowercase)
        .unwrap_or_default();

    if content_type.contains("text/event-stream") {
        let messages = extract_sse_json_rpc_messages(body)?;
        if messages.is_empty() {
            let err_resp = JsonRpcResponse::err(
                Some(req_id.clone()),
                INTERNAL_ERROR,
                "MCP SSE response contained no JSON-RPC payload",
                None,
            );
            return write_json_rpc_line(writer, &err_resp);
        }
        for msg in messages {
            write_incoming_json_rpc_line(writer, &msg)?;
        }
        return Ok(());
    }

    let raw = std::str::from_utf8(body).context("MCP HTTP response body was not valid UTF-8")?;
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        let err_resp = JsonRpcResponse::err(
            Some(req_id.clone()),
            INTERNAL_ERROR,
            "MCP server returned empty body for JSON-RPC request",
            None,
        );
        return write_json_rpc_line(writer, &err_resp);
    }

    match parse_json_rpc_message(trimmed) {
        Ok(msg) => write_incoming_json_rpc_line(writer, &msg),
        Err(err) => {
            let err_resp = JsonRpcResponse::err(
                Some(req_id.clone()),
                INTERNAL_ERROR,
                format!("Invalid JSON-RPC payload from MCP server: {err}"),
                None,
            );
            write_json_rpc_line(writer, &err_resp)
        }
    }
}

fn extract_sse_json_rpc_messages(body: &[u8]) -> Result<Vec<IncomingJsonRpc>> {
    let text = std::str::from_utf8(body).context("MCP SSE response was not valid UTF-8")?;
    let mut out = Vec::new();
    let mut current_data = String::new();

    for raw_line in text.lines() {
        let line = raw_line.strip_suffix('\r').unwrap_or(raw_line);
        if line.is_empty() {
            flush_sse_event(&mut current_data, &mut out)?;
            continue;
        }
        if line.starts_with(':') {
            continue;
        }
        if let Some(rest) = line.strip_prefix("data:") {
            let payload = rest.strip_prefix(' ').unwrap_or(rest);
            if !current_data.is_empty() {
                current_data.push('\n');
            }
            current_data.push_str(payload);
        }
    }
    flush_sse_event(&mut current_data, &mut out)?;
    Ok(out)
}

fn flush_sse_event(buf: &mut String, out: &mut Vec<IncomingJsonRpc>) -> Result<()> {
    if buf.is_empty() {
        return Ok(());
    }
    let payload = std::mem::take(buf);
    let trimmed = payload.trim();
    if trimmed.is_empty() || trimmed == "[DONE]" {
        return Ok(());
    }
    out.push(parse_json_rpc_message(trimmed)?);
    Ok(())
}

fn build_http_error_rpc_response(
    req_id: &JsonRpcId,
    status: StatusCode,
    body: &[u8],
) -> JsonRpcResponse {
    if let Ok(raw) = std::str::from_utf8(body)
        && let Ok(IncomingJsonRpc::Response(mut rpc_resp)) = parse_json_rpc_message(raw.trim())
        && rpc_resp.error.is_some()
    {
        if rpc_resp.id.is_none() {
            rpc_resp.id = Some(req_id.clone());
        }
        return rpc_resp;
    }

    let preview = redact_context(&String::from_utf8_lossy(body));
    let message = if preview.trim().is_empty() {
        format!("MCP HTTP {}", status.as_u16())
    } else {
        format!("MCP HTTP {}: {}", status.as_u16(), preview.trim())
    };
    JsonRpcResponse::err(Some(req_id.clone()), INTERNAL_ERROR, message, None)
}

fn build_parse_or_invalid_response(raw: &str, parse_err: &anyhow::Error) -> JsonRpcResponse {
    let Ok(val) = serde_json::from_str::<serde_json::Value>(raw) else {
        return JsonRpcResponse::err(
            None,
            PARSE_ERROR,
            format!("Invalid JSON: {parse_err}"),
            None,
        );
    };
    let extracted_id = val
        .as_object()
        .and_then(|obj| obj.get("id"))
        .filter(|id_val| !id_val.is_null())
        .and_then(|id_val| serde_json::from_value::<JsonRpcId>(id_val.clone()).ok());
    JsonRpcResponse::err(extracted_id, INVALID_REQUEST, parse_err.to_string(), None)
}

fn write_incoming_json_rpc_line<W: Write>(writer: &mut W, msg: &IncomingJsonRpc) -> Result<()> {
    let line = match msg {
        IncomingJsonRpc::Request(r) => serde_json::to_string(r)?,
        IncomingJsonRpc::Notification(n) => serde_json::to_string(n)?,
        IncomingJsonRpc::Response(r) => serde_json::to_string(r)?,
    };
    writer.write_all(line.as_bytes())?;
    writer.write_all(b"\n")?;
    writer.flush()?;
    Ok(())
}

fn write_json_rpc_line<W: Write>(writer: &mut W, resp: &JsonRpcResponse) -> Result<()> {
    let line = serde_json::to_string(resp)?;
    writer.write_all(line.as_bytes())?;
    writer.write_all(b"\n")?;
    writer.flush()?;
    Ok(())
}

fn read_bounded_line<R: BufRead>(reader: &mut R, max_bytes: usize) -> Result<Option<String>> {
    let mut buf = Vec::new();
    let mut eof = false;
    loop {
        let available = reader.fill_buf().context("Failed reading stdin stream")?;
        if available.is_empty() {
            eof = true;
            break;
        }
        if let Some(nl_pos) = available.iter().position(|&b| b == b'\n') {
            let take = nl_pos + 1;
            if buf.len() + take > max_bytes {
                bail!("Stdio JSON-RPC line exceeded {max_bytes} byte limit");
            }
            buf.extend_from_slice(&available[..take]);
            reader.consume(take);
            break;
        }
        let len = available.len();
        if buf.len() + len > max_bytes {
            bail!("Stdio JSON-RPC line exceeded {max_bytes} byte limit");
        }
        buf.extend_from_slice(available);
        reader.consume(len);
    }

    if buf.is_empty() && eof {
        return Ok(None);
    }
    let line = String::from_utf8(buf).context("Stdio JSON-RPC line is not valid UTF-8")?;
    Ok(Some(line))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::http_client::shared_runtime;
    use crate::mcp::protocol::{
        ImplementationInfo, McpCallToolResult, McpResourceContents, McpResourceDefinition,
        McpToolDefinition,
    };
    use crate::mcp::runtime::generate_random_hex;
    use crate::mcp::server::{McpServerConfig, McpServerHandle, McpServerHandler};
    use std::io::Cursor;
    use std::sync::{Arc, Mutex, mpsc};
    use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
    use tokio::net::TcpListener;

    struct BridgeTestHandler {
        created_sessions: Mutex<Vec<String>>,
    }

    impl BridgeTestHandler {
        fn new() -> Self {
            Self {
                created_sessions: Mutex::new(Vec::new()),
            }
        }
    }

    impl McpServerHandler for BridgeTestHandler {
        fn server_info(&self) -> ImplementationInfo {
            ImplementationInfo {
                name: "NebulaTerm-Bridge-Test".to_string(),
                version: "0.5.0".to_string(),
            }
        }

        fn list_tools(&self, session_id: &str) -> Result<Vec<McpToolDefinition>> {
            let mut guard = self.created_sessions.lock().unwrap();
            if !guard.iter().any(|s| s == session_id) {
                guard.push(session_id.to_string());
            }
            Ok(vec![McpToolDefinition {
                name: "ping_tool".to_string(),
                description: Some("Ping tool".to_string()),
                input_schema: serde_json::json!({ "type": "object" }),
                annotations: None,
            }])
        }

        fn call_tool(
            &self,
            _session_id: &str,
            name: &str,
            arguments: serde_json::Value,
        ) -> Result<McpCallToolResult> {
            let msg = arguments
                .get("msg")
                .and_then(serde_json::Value::as_str)
                .unwrap_or(name);
            Ok(McpCallToolResult::text(msg))
        }

        fn list_resources(&self, _session_id: &str) -> Result<Vec<McpResourceDefinition>> {
            Ok(Vec::new())
        }

        fn read_resource(&self, _session_id: &str, _uri: &str) -> Result<Vec<McpResourceContents>> {
            Ok(Vec::new())
        }
    }

    fn temp_runtime_dirs(label: &str) -> (PathBuf, PathBuf, PathBuf) {
        let nonce = generate_random_hex(6).unwrap();
        let root = std::env::temp_dir().join(format!(
            "nebulaterm-bridge-test-{label}-{}-{nonce}",
            std::process::id()
        ));
        let runtime_dir = root.join("run");
        let data_dir = root.join("data");
        std::fs::create_dir_all(&data_dir).unwrap();
        (root, runtime_dir, data_dir)
    }

    struct TempCleanup(PathBuf);
    impl Drop for TempCleanup {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    struct ChannelBufReader {
        rx: mpsc::Receiver<String>,
        buf: Vec<u8>,
        pos: usize,
        closed: bool,
    }

    impl ChannelBufReader {
        fn new(rx: mpsc::Receiver<String>) -> Self {
            Self {
                rx,
                buf: Vec::new(),
                pos: 0,
                closed: false,
            }
        }
    }

    impl std::io::Read for ChannelBufReader {
        fn read(&mut self, out: &mut [u8]) -> std::io::Result<usize> {
            let slice = self.fill_buf()?;
            let n = slice.len().min(out.len());
            out[..n].copy_from_slice(&slice[..n]);
            self.consume(n);
            Ok(n)
        }
    }

    impl BufRead for ChannelBufReader {
        fn fill_buf(&mut self) -> std::io::Result<&[u8]> {
            if self.pos >= self.buf.len() && !self.closed {
                match self.rx.recv() {
                    Ok(line) => {
                        self.buf = line.into_bytes();
                        self.pos = 0;
                    }
                    Err(_) => {
                        self.closed = true;
                        self.buf.clear();
                        self.pos = 0;
                    }
                }
            }
            Ok(&self.buf[self.pos..])
        }

        fn consume(&mut self, amt: usize) {
            self.pos = (self.pos + amt).min(self.buf.len());
        }
    }

    struct ChannelLineWriter {
        tx: mpsc::Sender<String>,
        buf: Vec<u8>,
    }

    impl ChannelLineWriter {
        fn new(tx: mpsc::Sender<String>) -> Self {
            Self {
                tx,
                buf: Vec::new(),
            }
        }
    }

    impl Write for ChannelLineWriter {
        fn write(&mut self, data: &[u8]) -> std::io::Result<usize> {
            self.buf.extend_from_slice(data);
            while let Some(pos) = self.buf.iter().position(|&b| b == b'\n') {
                let line = String::from_utf8_lossy(&self.buf[..pos]).into_owned();
                let _ = self.tx.send(line);
                self.buf.drain(..pos + 1);
            }
            Ok(data.len())
        }

        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    #[test]
    fn parses_stdio_bridge_args_and_rejects_malformed_flags() {
        assert!(parse_stdio_bridge_args(["--other"]).unwrap().is_none());

        let local_cfg = parse_stdio_bridge_args(["--mcp-stdio"]).unwrap().unwrap();
        assert_eq!(local_cfg.url, None);
        assert_eq!(local_cfg.runtime_dir, None);

        let remote_cfg = parse_stdio_bridge_args([
            "--mcp-stdio",
            "--url",
            "http://127.0.0.1:38420/mcp",
            "--runtime-dir=/tmp/rt",
        ])
        .unwrap()
        .unwrap();
        assert_eq!(
            remote_cfg.url.as_deref(),
            Some("http://127.0.0.1:38420/mcp")
        );
        assert_eq!(remote_cfg.runtime_dir, Some(PathBuf::from("/tmp/rt")));

        assert!(parse_stdio_bridge_args(["--mcp-stdio", "--url"]).is_err());
        assert!(
            parse_stdio_bridge_args(["--mcp-stdio", "--url", "http://user:pass@127.0.0.1/mcp"])
                .is_err()
        );
        assert!(parse_stdio_bridge_args(["--mcp-stdio", "--unknown-flag"]).is_err());
    }

    #[test]
    fn notification_202_emits_zero_output_while_requests_round_trip() {
        let (root, runtime_dir, data_dir) = temp_runtime_dirs("zero-output");
        let _cleanup = TempCleanup(root);

        let handler = Arc::new(BridgeTestHandler::new());
        let handle = McpServerHandle::start(
            McpServerConfig {
                port: 0,
                bearer_token: Some(Zeroizing::new("long-lived-bearer".to_string())),
                runtime_dir: Some(runtime_dir.clone()),
                data_dir: Some(data_dir),
                ..McpServerConfig::default()
            },
            handler,
        )
        .unwrap();

        let input = concat!(
            "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"initialize\",\"params\":{\"protocolVersion\":\"2025-11-25\",\"capabilities\":{},\"clientInfo\":{\"name\":\"cli\",\"version\":\"1.0\"}}}\n",
            "{\"jsonrpc\":\"2.0\",\"method\":\"notifications/initialized\"}\n",
            "{\"jsonrpc\":\"2.0\",\"id\":2,\"method\":\"tools/list\"}\n",
            "{\"jsonrpc\":\"2.0\",\"id\":3,\"method\":\"tools/call\",\"params\":{\"name\":\"ping_tool\",\"arguments\":{\"msg\":\"ok-from-bridge\"}}}\n"
        );
        let mut output = Vec::new();
        run_stdio_bridge_with_io(
            StdioBridgeConfig {
                url: None,
                runtime_dir: Some(runtime_dir),
                explicit_token: None,
                request_timeout: Duration::from_secs(5),
            },
            Cursor::new(input.as_bytes()),
            &mut output,
        )
        .unwrap();

        let text = String::from_utf8(output).unwrap();
        let lines: Vec<&str> = text.lines().collect();
        // Notification 必须零输出，因此 4 条输入只产生 3 条响应
        assert_eq!(lines.len(), 3, "unexpected stdout lines: {text}");

        let r1: JsonRpcResponse = serde_json::from_str(lines[0]).unwrap();
        assert_eq!(r1.id, Some(JsonRpcId::Number(1)));
        assert_eq!(r1.result.unwrap()["protocolVersion"], MCP_PROTOCOL_VERSION);

        let r2: JsonRpcResponse = serde_json::from_str(lines[1]).unwrap();
        assert_eq!(r2.id, Some(JsonRpcId::Number(2)));
        assert_eq!(r2.result.unwrap()["tools"][0]["name"], "ping_tool");

        let r3: JsonRpcResponse = serde_json::from_str(lines[2]).unwrap();
        assert_eq!(r3.id, Some(JsonRpcId::Number(3)));
        assert_eq!(r3.result.unwrap()["content"][0]["text"], "ok-from-bridge");

        drop(handle);
    }

    #[test]
    fn explicit_url_never_reads_or_sends_local_bridge_token() {
        let (root, runtime_dir, data_dir) = temp_runtime_dirs("url-no-local-creds");
        let _cleanup = TempCleanup(root);

        // 在本地私有运行目录写入真实的 mcp-runtime.json 与 bridge_token
        let handler = Arc::new(BridgeTestHandler::new());
        let local_server = McpServerHandle::start(
            McpServerConfig {
                port: 0,
                runtime_dir: Some(runtime_dir.clone()),
                data_dir: Some(data_dir),
                ..McpServerConfig::default()
            },
            handler,
        )
        .unwrap();
        let local_bridge_token = local_server.bridge_token().to_string();

        // 启动独立 Mock 目标服务器记录完整请求头
        let captured_headers = Arc::new(Mutex::new(Vec::<String>::new()));
        let captured_clone = Arc::clone(&captured_headers);
        let mock_port = {
            let rt = shared_runtime();
            rt.block_on(async move {
                let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
                let port = listener.local_addr().unwrap().port();
                tokio::spawn(async move {
                    while let Ok((mut stream, _)) = listener.accept().await {
                        let cap = Arc::clone(&captured_clone);
                        tokio::spawn(async move {
                            let mut buf = Vec::new();
                            let mut tmp = [0u8; 4096];
                            let mut header_end = None;
                            loop {
                                match stream.read(&mut tmp).await {
                                    Ok(0) | Err(_) => break,
                                    Ok(n) => {
                                        buf.extend_from_slice(&tmp[..n]);
                                        if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                                            header_end = Some(pos + 4);
                                            break;
                                        }
                                    }
                                }
                            }
                            if let Some(end) = header_end {
                                let header_lower =
                                    String::from_utf8_lossy(&buf[..end]).to_ascii_lowercase();
                                let content_len = header_lower
                                    .lines()
                                    .find_map(|line| {
                                        line.strip_prefix("content-length:")
                                            .and_then(|v| v.trim().parse::<usize>().ok())
                                    })
                                    .unwrap_or(0);
                                while buf.len() < end + content_len {
                                    match stream.read(&mut tmp).await {
                                        Ok(0) | Err(_) => break,
                                        Ok(n) => buf.extend_from_slice(&tmp[..n]),
                                    }
                                }
                            }
                            cap.lock()
                                .unwrap()
                                .push(String::from_utf8_lossy(&buf).into_owned());
                            let body = r#"{"jsonrpc":"2.0","id":1,"result":{"protocolVersion":"2025-11-25","capabilities":{},"serverInfo":{"name":"ext","version":"1"}}}"#;
                            let resp = format!(
                                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nMcp-Session-Id: ext-sid\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                                body.len(),
                                body
                            );
                            let _ = stream.write_all(resp.as_bytes()).await;
                            let _ = stream.shutdown().await;
                        });
                    }
                });
                port
            })
        };

        let target_url = format!("http://127.0.0.1:{mock_port}/mcp");
        let init_line = "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"initialize\",\"params\":{\"protocolVersion\":\"2025-11-25\",\"capabilities\":{},\"clientInfo\":{\"name\":\"cli\",\"version\":\"1.0\"}}}\n";

        // 1) `--url` 且无 `NEBULATERM_MCP_TOKEN`：即使传入了 runtime_dir 也绝不携带本地 bridge_token
        let mut out1 = Vec::new();
        run_stdio_bridge_with_io(
            StdioBridgeConfig {
                url: Some(target_url.clone()),
                runtime_dir: Some(runtime_dir.clone()),
                explicit_token: None,
                request_timeout: Duration::from_secs(5),
            },
            Cursor::new(init_line.as_bytes()),
            &mut out1,
        )
        .unwrap();

        // 2) `--url` 且显式提供 `NEBULATERM_MCP_TOKEN`：仅携带显式令牌，绝不携带本地 bridge_token
        let mut out2 = Vec::new();
        run_stdio_bridge_with_io(
            StdioBridgeConfig {
                url: Some(target_url),
                runtime_dir: Some(runtime_dir),
                explicit_token: Some(Zeroizing::new("explicit-env-token-xyz".to_string())),
                request_timeout: Duration::from_secs(5),
            },
            Cursor::new(init_line.as_bytes()),
            &mut out2,
        )
        .unwrap();

        let reqs = captured_headers.lock().unwrap();
        assert_eq!(reqs.len(), 2);
        assert!(
            !reqs[0].to_ascii_lowercase().contains("authorization:"),
            "request 1 should carry no Authorization header: {}",
            reqs[0]
        );
        assert!(!reqs[0].contains(&local_bridge_token));
        assert!(
            reqs[1]
                .to_ascii_lowercase()
                .contains("authorization: bearer explicit-env-token-xyz")
        );
        assert!(!reqs[1].contains(&local_bridge_token));

        drop(local_server);
    }

    #[test]
    fn session_404_clears_local_session_returns_minus_32003_and_allows_reinitialize() {
        let (root, runtime_dir, data_dir) = temp_runtime_dirs("reinit-404");
        let _cleanup = TempCleanup(root);

        let handler = Arc::new(BridgeTestHandler::new());
        let handle = McpServerHandle::start(
            McpServerConfig {
                port: 0,
                bearer_token: Some(Zeroizing::new("initial-bearer".to_string())),
                runtime_dir: Some(runtime_dir.clone()),
                data_dir: Some(data_dir),
                ..McpServerConfig::default()
            },
            handler.clone(),
        )
        .unwrap();

        let (in_tx, in_rx) = mpsc::channel::<String>();
        let (out_tx, out_rx) = mpsc::channel::<String>();

        let cfg = StdioBridgeConfig {
            url: None,
            runtime_dir: Some(runtime_dir),
            explicit_token: None,
            request_timeout: Duration::from_secs(5),
        };
        let bridge_thread = std::thread::spawn(move || {
            run_stdio_bridge_with_io(
                cfg,
                ChannelBufReader::new(in_rx),
                ChannelLineWriter::new(out_tx),
            )
        });

        // 1) initialize 并列出工具验证会话建立
        in_tx
            .send("{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"initialize\",\"params\":{\"protocolVersion\":\"2025-11-25\",\"capabilities\":{},\"clientInfo\":{\"name\":\"cli\",\"version\":\"1.0\"}}}\n".to_string())
            .unwrap();
        let r1: JsonRpcResponse =
            serde_json::from_str(&out_rx.recv_timeout(Duration::from_secs(5)).unwrap()).unwrap();
        assert!(r1.result.is_some());

        in_tx
            .send("{\"jsonrpc\":\"2.0\",\"id\":2,\"method\":\"tools/list\"}\n".to_string())
            .unwrap();
        let r2: JsonRpcResponse =
            serde_json::from_str(&out_rx.recv_timeout(Duration::from_secs(5)).unwrap()).unwrap();
        assert!(r2.result.is_some());

        let first_sid = handler.created_sessions.lock().unwrap()[0].clone();

        // 2) 通过 DELETE /mcp 主动销毁服务端会话以触发后续 404
        let mut del_headers = HeaderMap::new();
        insert_bearer_header(&mut del_headers, handle.bridge_token()).unwrap();
        del_headers.insert(
            http::HeaderName::from_static("mcp-session-id"),
            HeaderValue::from_str(&first_sid).unwrap(),
        );
        let del_resp = execute_buffered(
            HttpRequest {
                method: Method::DELETE,
                url: handle.url().to_string(),
                headers: del_headers,
                body: Bytes::new(),
                timeout: Duration::from_secs(5),
                bound_scope: Some(CredentialEndpointScope::from_url(handle.url()).unwrap()),
                has_credentials: true,
            },
            &AtomicBool::new(false),
        )
        .unwrap();
        assert_eq!(del_resp.status, StatusCode::OK);

        // 3) 旧会话再次调用工具：收到 404 -> 清除本地会话并向客户端返回 JSON-RPC -32003
        in_tx
            .send("{\"jsonrpc\":\"2.0\",\"id\":3,\"method\":\"tools/list\"}\n".to_string())
            .unwrap();
        let r3: JsonRpcResponse =
            serde_json::from_str(&out_rx.recv_timeout(Duration::from_secs(5)).unwrap()).unwrap();
        assert_eq!(r3.id, Some(JsonRpcId::Number(3)));
        assert_eq!(r3.error.unwrap().code, SESSION_EXPIRED);

        // 4) 客户端在同一 stdio 管道上重新 initialize 并再次调用 tools/list 应恢复成功
        in_tx
            .send("{\"jsonrpc\":\"2.0\",\"id\":4,\"method\":\"initialize\",\"params\":{\"protocolVersion\":\"2025-11-25\",\"capabilities\":{},\"clientInfo\":{\"name\":\"cli\",\"version\":\"1.0\"}}}\n".to_string())
            .unwrap();
        let r4: JsonRpcResponse =
            serde_json::from_str(&out_rx.recv_timeout(Duration::from_secs(5)).unwrap()).unwrap();
        assert!(r4.result.is_some());

        in_tx
            .send("{\"jsonrpc\":\"2.0\",\"id\":5,\"method\":\"tools/list\"}\n".to_string())
            .unwrap();
        let r5: JsonRpcResponse =
            serde_json::from_str(&out_rx.recv_timeout(Duration::from_secs(5)).unwrap()).unwrap();
        assert!(r5.result.is_some());

        drop(in_tx);
        bridge_thread.join().unwrap().unwrap();
    }

    #[test]
    fn malformed_json_and_invalid_jsonrpc_return_structured_errors() {
        let (root, runtime_dir, data_dir) = temp_runtime_dirs("invalid-json");
        let _cleanup = TempCleanup(root);
        let handler = Arc::new(BridgeTestHandler::new());
        let _handle = McpServerHandle::start(
            McpServerConfig {
                port: 0,
                runtime_dir: Some(runtime_dir.clone()),
                data_dir: Some(data_dir),
                ..McpServerConfig::default()
            },
            handler,
        )
        .unwrap();

        let input = concat!(
            "{not-valid-json\n",
            "{\"jsonrpc\":\"1.0\",\"id\":9,\"method\":\"ping\"}\n"
        );
        let mut output = Vec::new();
        run_stdio_bridge_with_io(
            StdioBridgeConfig {
                url: None,
                runtime_dir: Some(runtime_dir),
                explicit_token: None,
                request_timeout: Duration::from_secs(5),
            },
            Cursor::new(input.as_bytes()),
            &mut output,
        )
        .unwrap();

        let text = String::from_utf8(output).unwrap();
        let lines: Vec<&str> = text.lines().collect();
        assert_eq!(lines.len(), 2);

        let r1: JsonRpcResponse = serde_json::from_str(lines[0]).unwrap();
        assert_eq!(r1.error.unwrap().code, PARSE_ERROR);
        let r2: JsonRpcResponse = serde_json::from_str(lines[1]).unwrap();
        assert_eq!(r2.id, Some(JsonRpcId::Number(9)));
        assert_eq!(r2.error.unwrap().code, INVALID_REQUEST);
    }
}
