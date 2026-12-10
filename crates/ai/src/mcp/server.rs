//! MCP `2025-11-25` Streamable HTTP Server（仅绑定 `127.0.0.1` 环回 + Bearer 鉴权）。
//!
//! 安全边界：
//! - 强制绑定 `127.0.0.1:<port>`，严格校验 `Host`（仅允许 `127.0.0.1:<port>` 与 `localhost:<port>`）
//!   及 `Origin`（若存在则仅放行环回源，否则返回 `403`）；
//! - 常量时间比较 `Authorization: Bearer <token>`（先固定长度摘要再逐字节异或比对），
//!   同时校验长效 `bearer_token` 与进程级短期 `bridge_token`，并记录会话凭据来源，
//!   在调用 `rotate_bearer_token` 后立即吊销旧 Token 及所有旧 Bearer 会话（不影响桥接会话）；
//! - `GET /mcp` 固定返回 `405 Method Not Allowed`（`Allow: POST, DELETE`）；
//! - `DELETE /mcp` 销毁指定 `Mcp-Session-Id` 并触发 `on_session_closed` 回调；
//! - `POST /mcp` 对 Notification 与 Response 返回空体 `202 Accepted`（`Content-Length: 0`），
//!   未知/过期/已吊销会话返回 `404 Not Found`，非法协议版本头返回 `400 Bad Request`；
//! - `tools/call`（及其他业务回调）通过 `tokio::task::spawn_blocking` 派发，不阻塞接收循环，
//!   并支持 `set_draining(bool)` 与 `in_flight_requests()` 配合目录迁移平滑排空。

use crate::http_client::shared_runtime;
use crate::mcp::protocol::{
    HEADER_MCP_PROTOCOL_VERSION, HEADER_MCP_SESSION_ID, INTERNAL_ERROR, INVALID_PARAMS,
    INVALID_REQUEST, ImplementationInfo, IncomingJsonRpc, InitializeParams, InitializeResult,
    JsonRpcId, JsonRpcResponse, ListResourcesResult, ListToolsResult, MCP_PROTOCOL_VERSION,
    METHOD_NOT_FOUND, McpCallToolResult, McpResourceContents, McpResourceDefinition,
    McpToolDefinition, PARSE_ERROR, ReadResourceResult, ResourcesCapability, SESSION_EXPIRED,
    ServerCapabilities, ToolsCapability, parse_json_rpc_message,
};
use crate::mcp::runtime::{
    McpRuntimeInfo, McpRuntimeLease, acquire_runtime_file, generate_random_hex,
};
use anyhow::{Context, Result, bail};
use core_model::CredentialEndpointScope;
use serde::Deserialize;
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::fmt;
use std::future::Future;
use std::net::{Ipv4Addr, SocketAddr, SocketAddrV4};
use std::path::PathBuf;
use std::pin::pin;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, RwLock};
use std::task::Poll;
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use zeroize::Zeroizing;

/// 单个 HTTP 请求头最大字节数（16 KiB）。
const MAX_HEADER_BYTES: usize = 16 * 1024;
/// 单个 HTTP 请求头最大数量。
const MAX_HEADER_COUNT: usize = 128;
/// 单个 HTTP 请求体硬上限（2 MiB）。
const MAX_REQUEST_BODY_BYTES: usize = 2 * 1024 * 1024;
/// 单个 HTTP 请求读取超时。
const REQUEST_READ_TIMEOUT: Duration = Duration::from_secs(15);
/// Keep-Alive 空闲连接等待超时。
const KEEP_ALIVE_IDLE_TIMEOUT: Duration = Duration::from_secs(60);

/// 允许处理器主动映射为特定 JSON-RPC 错误码（如 `-32001` 权限拒绝、`-32002` 待审批）的结构化错误。
#[derive(Debug, Clone)]
pub struct McpRpcError {
    pub code: i64,
    pub message: String,
    pub data: Option<serde_json::Value>,
}

impl McpRpcError {
    pub fn new(code: i64, message: impl Into<String>) -> Self {
        Self {
            code,
            message: message.into(),
            data: None,
        }
    }

    pub fn with_data(mut self, data: serde_json::Value) -> Self {
        self.data = Some(data);
        self
    }

    pub fn permission_denied(message: impl Into<String>) -> Self {
        Self::new(crate::mcp::protocol::PERMISSION_DENIED, message)
    }

    pub fn approval_required(message: impl Into<String>) -> Self {
        Self::new(crate::mcp::protocol::APPROVAL_REQUIRED, message)
    }

    pub fn invalid_params(message: impl Into<String>) -> Self {
        Self::new(INVALID_PARAMS, message)
    }

    pub fn method_not_found(message: impl Into<String>) -> Self {
        Self::new(METHOD_NOT_FOUND, message)
    }

    pub fn internal_error(message: impl Into<String>) -> Self {
        Self::new(INTERNAL_ERROR, message)
    }
}

impl fmt::Display for McpRpcError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "MCP RPC error ({}): {}", self.code, self.message)
    }
}

impl std::error::Error for McpRpcError {}

/// 本地 MCP Server 业务回调接口（由上层工作区网关实现）。
pub trait McpServerHandler: Send + Sync {
    fn server_info(&self) -> ImplementationInfo;

    fn capabilities(&self) -> ServerCapabilities {
        ServerCapabilities {
            tools: Some(ToolsCapability {
                list_changed: Some(false),
            }),
            resources: Some(ResourcesCapability {
                subscribe: Some(false),
                list_changed: Some(false),
            }),
        }
    }

    fn list_tools(&self, session_id: &str) -> Result<Vec<McpToolDefinition>>;

    fn call_tool(
        &self,
        session_id: &str,
        name: &str,
        arguments: serde_json::Value,
    ) -> Result<McpCallToolResult>;

    fn list_resources(&self, session_id: &str) -> Result<Vec<McpResourceDefinition>>;

    fn read_resource(&self, session_id: &str, uri: &str) -> Result<Vec<McpResourceContents>>;

    fn on_session_opened(&self, session_id: &str, is_bridge: bool) {
        let _ = (session_id, is_bridge);
    }

    fn on_session_closed(&self, session_id: &str) {
        let _ = session_id;
    }

    fn on_bearer_token_rotated(&self) {}

    fn on_server_stopping(&self) {}
}

/// 启动本地 Streamable HTTP MCP Server 的配置参数。
#[derive(Clone, Default)]
pub struct McpServerConfig {
    /// 绑定端口（固定 `127.0.0.1`；传 `0` 由系统分配空闲端口）。
    pub port: u16,
    /// 长效 HTTP Bearer Token（通常来自 `secret_entries`）。
    pub bearer_token: Option<Zeroizing<String>>,
    /// 若提供私有运行目录，服务启动后将自动写入 `mcp-runtime.json` 并生成随机 32 字节 hex `bridge_token`。
    pub runtime_dir: Option<PathBuf>,
    /// 工作区数据目录（用于生成 `data_dir_hash`；未提供时回退 `runtime_dir`）。
    pub data_dir: Option<PathBuf>,
    /// 当不写 `runtime_dir` 时可直接指定的短期桥接凭据；留空则自动在内存生成随机 32 字节 hex 令牌。
    pub bridge_token: Option<Zeroizing<String>>,
}

impl fmt::Debug for McpServerConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("McpServerConfig")
            .field("port", &self.port)
            .field(
                "bearer_token",
                &self.bearer_token.as_ref().map(|_| "[REDACTED]"),
            )
            .field("runtime_dir", &self.runtime_dir)
            .field("data_dir", &self.data_dir)
            .field(
                "bridge_token",
                &self.bridge_token.as_ref().map(|_| "[REDACTED]"),
            )
            .finish()
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum SessionCredentialSource {
    BearerToken(u64),
    BridgeToken,
}

impl SessionCredentialSource {
    fn is_bearer(self) -> bool {
        matches!(self, Self::BearerToken(_))
    }

    fn is_bridge(self) -> bool {
        matches!(self, Self::BridgeToken)
    }
}

#[derive(Debug, Clone)]
struct McpSessionEntry {
    cred_source: SessionCredentialSource,
}

struct ServerSharedState {
    port: u16,
    bearer_token: RwLock<Option<Zeroizing<String>>>,
    bearer_generation: AtomicU64,
    bridge_token: Zeroizing<String>,
    sessions: Mutex<HashMap<String, McpSessionEntry>>,
    /// 串行化会话打开/关闭、令牌轮换与服务停止通知，杜绝回调乱序。
    lifecycle_lock: Mutex<()>,
    stopped: AtomicBool,
    draining: AtomicBool,
    in_flight: AtomicUsize,
    handler: Arc<dyn McpServerHandler>,
}

impl ServerSharedState {
    fn is_session_active(&self, session_id: &str, cred_source: SessionCredentialSource) -> bool {
        if self.stopped.load(Ordering::SeqCst) {
            return false;
        }
        if let SessionCredentialSource::BearerToken(auth_gen) = cred_source
            && auth_gen != self.bearer_generation.load(Ordering::SeqCst)
        {
            return false;
        }
        let sessions = self.sessions.lock().expect("sessions lock poisoned");
        sessions
            .get(session_id)
            .is_some_and(|entry| entry.cred_source == cred_source)
    }
}

/// 正在运行的本地 Streamable HTTP MCP Server 句柄。
pub struct McpServerHandle {
    port: u16,
    url: String,
    state: Arc<ServerSharedState>,
    shutdown_tx: Option<tokio::sync::watch::Sender<bool>>,
    accept_task: Option<tokio::task::JoinHandle<()>>,
    runtime_info: Option<McpRuntimeInfo>,
    runtime_lease: Option<McpRuntimeLease>,
}

impl fmt::Debug for McpServerHandle {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("McpServerHandle")
            .field("port", &self.port)
            .field("url", &self.url)
            .field("draining", &self.is_draining())
            .field("in_flight", &self.in_flight_requests())
            .field("runtime_info", &self.runtime_info)
            .finish()
    }
}

impl McpServerHandle {
    /// 绑定 `127.0.0.1:<port>` 并启动异步接收循环。
    pub fn start(config: McpServerConfig, handler: Arc<dyn McpServerHandler>) -> Result<Self> {
        let validated_bearer = config
            .bearer_token
            .as_ref()
            .map(|t| validate_auth_token(t.as_str(), "bearer_token"))
            .transpose()?
            .map(Zeroizing::new);

        let bind_addr = SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::LOCALHOST, config.port));
        let std_listener = std::net::TcpListener::bind(bind_addr)
            .with_context(|| format!("Failed binding local MCP server on {bind_addr}"))?;
        std_listener
            .set_nonblocking(true)
            .context("Failed configuring non-blocking mode on MCP listener")?;

        let actual_port = std_listener
            .local_addr()
            .context("Failed reading bound MCP server address")?
            .port();
        let url = format!("http://127.0.0.1:{actual_port}/mcp");

        let (runtime_info, runtime_lease, bridge_token) =
            if let Some(runtime_dir) = config.runtime_dir.as_deref() {
                let data_dir = config.data_dir.as_deref().unwrap_or(runtime_dir);
                let (info, lease) = acquire_runtime_file(runtime_dir, &url, data_dir)?;
                let tok = Zeroizing::new(info.bridge_token.clone());
                (Some(info), Some(lease), tok)
            } else {
                let tok = match config.bridge_token {
                    Some(t) => Zeroizing::new(validate_auth_token(t.as_str(), "bridge_token")?),
                    None => Zeroizing::new(generate_random_hex(32)?),
                };
                (None, None, tok)
            };

        let state = Arc::new(ServerSharedState {
            port: actual_port,
            bearer_token: RwLock::new(validated_bearer),
            bearer_generation: AtomicU64::new(1),
            bridge_token,
            sessions: Mutex::new(HashMap::new()),
            lifecycle_lock: Mutex::new(()),
            stopped: AtomicBool::new(false),
            draining: AtomicBool::new(false),
            in_flight: AtomicUsize::new(0),
            handler,
        });

        let (shutdown_tx, shutdown_rx) = tokio::sync::watch::channel(false);
        let rt = shared_runtime();
        let _enter = rt.enter();
        let listener = TcpListener::from_std(std_listener)
            .context("Failed converting std listener to tokio TcpListener")?;
        let accept_state = Arc::clone(&state);
        let accept_task = rt.spawn(accept_loop(listener, accept_state, shutdown_rx));

        Ok(Self {
            port: actual_port,
            url,
            state,
            shutdown_tx: Some(shutdown_tx),
            accept_task: Some(accept_task),
            runtime_info,
            runtime_lease,
        })
    }

    pub fn port(&self) -> u16 {
        self.port
    }

    pub fn url(&self) -> &str {
        &self.url
    }

    pub fn bridge_token(&self) -> &str {
        self.state.bridge_token.as_str()
    }

    pub fn runtime_info(&self) -> Option<&McpRuntimeInfo> {
        self.runtime_info.as_ref()
    }

    /// 轮换长效 Bearer Token，并立即吊销旧 Token 与全部旧 Bearer 会话（`bridge_token` 会话不受影响）。
    pub fn rotate_bearer_token(&self, new_token: impl AsRef<str>) -> Result<()> {
        let validated = Zeroizing::new(validate_auth_token(new_token.as_ref(), "bearer_token")?);
        let _lifecycle = self
            .state
            .lifecycle_lock
            .lock()
            .expect("lifecycle lock poisoned");
        {
            let mut guard = self
                .state
                .bearer_token
                .write()
                .expect("bearer_token lock poisoned");
            *guard = Some(validated);
            self.state.bearer_generation.fetch_add(1, Ordering::SeqCst);
        }
        self.revoke_bearer_sessions_locked();
        Ok(())
    }

    /// 清除长效 Bearer Token 并吊销所有 Bearer 会话（仅保留进程级短期桥接凭据）。
    pub fn revoke_bearer_token(&self) {
        let _lifecycle = self
            .state
            .lifecycle_lock
            .lock()
            .expect("lifecycle lock poisoned");
        {
            let mut guard = self
                .state
                .bearer_token
                .write()
                .expect("bearer_token lock poisoned");
            *guard = None;
            self.state.bearer_generation.fetch_add(1, Ordering::SeqCst);
        }
        self.revoke_bearer_sessions_locked();
    }

    fn revoke_bearer_sessions_locked(&self) {
        let revoked_ids: Vec<String> = {
            let mut sessions = self.state.sessions.lock().expect("sessions lock poisoned");
            let to_remove: Vec<String> = sessions
                .iter()
                .filter_map(|(sid, entry)| entry.cred_source.is_bearer().then_some(sid.clone()))
                .collect();
            for sid in &to_remove {
                sessions.remove(sid);
            }
            to_remove
        };
        for sid in revoked_ids {
            self.state.handler.on_session_closed(&sid);
        }
        self.state.handler.on_bearer_token_rotated();
    }

    /// 控制排空状态：开启后拒绝全部新请求并返回 `503 Service Unavailable`。
    pub fn set_draining(&self, draining: bool) {
        self.state.draining.store(draining, Ordering::SeqCst);
    }

    pub fn is_draining(&self) -> bool {
        self.state.draining.load(Ordering::SeqCst)
    }

    /// 返回当前正在处理中的 HTTP/RPC 请求数（不含空闲 Keep-Alive 连接）。
    pub fn in_flight_requests(&self) -> usize {
        self.state.in_flight.load(Ordering::SeqCst)
    }

    pub fn active_session_count(&self) -> usize {
        self.state
            .sessions
            .lock()
            .expect("sessions lock poisoned")
            .len()
    }

    /// 主动停止服务、清理会话回调并释放运行文件租约（幂等）。
    pub fn shutdown(&mut self) {
        let first_stop = !self.state.stopped.swap(true, Ordering::SeqCst);
        if let Some(tx) = self.shutdown_tx.take() {
            let _ = tx.send(true);
        }
        if let Some(task) = self.accept_task.take() {
            task.abort();
        }
        {
            let _lifecycle = self
                .state
                .lifecycle_lock
                .lock()
                .expect("lifecycle lock poisoned");
            let remaining_ids: Vec<String> = {
                let mut sessions = self.state.sessions.lock().expect("sessions lock poisoned");
                sessions.drain().map(|(sid, _)| sid).collect()
            };
            for sid in remaining_ids {
                self.state.handler.on_session_closed(&sid);
            }
            if first_stop {
                self.state.handler.on_server_stopping();
            }
        }
        if let Some(mut lease) = self.runtime_lease.take() {
            lease.release();
        }
    }
}

impl Drop for McpServerHandle {
    fn drop(&mut self) {
        self.shutdown();
    }
}

fn validate_auth_token(raw: &str, field_name: &str) -> Result<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty()
        || trimmed.chars().any(char::is_control)
        || trimmed.chars().any(char::is_whitespace)
    {
        bail!("{field_name} must be non-empty and cannot contain whitespace or control characters");
    }
    Ok(trimmed.to_string())
}

struct InFlightGuard<'a>(&'a AtomicUsize);

impl<'a> InFlightGuard<'a> {
    fn enter(counter: &'a AtomicUsize) -> Self {
        counter.fetch_add(1, Ordering::SeqCst);
        Self(counter)
    }
}

impl Drop for InFlightGuard<'_> {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::SeqCst);
    }
}

enum Either<A, B> {
    First(A),
    Second(B),
}

async fn race2<A, B>(a: A, b: B) -> Either<A::Output, B::Output>
where
    A: Future,
    B: Future,
{
    let mut a = pin!(a);
    let mut b = pin!(b);
    std::future::poll_fn(|cx| {
        if let Poll::Ready(out) = a.as_mut().poll(cx) {
            return Poll::Ready(Either::First(out));
        }
        if let Poll::Ready(out) = b.as_mut().poll(cx) {
            return Poll::Ready(Either::Second(out));
        }
        Poll::Pending
    })
    .await
}

async fn accept_loop(
    listener: TcpListener,
    state: Arc<ServerSharedState>,
    mut shutdown_rx: tokio::sync::watch::Receiver<bool>,
) {
    loop {
        if *shutdown_rx.borrow() {
            break;
        }
        match race2(listener.accept(), shutdown_rx.changed()).await {
            Either::First(Ok((stream, _peer))) => {
                let conn_state = Arc::clone(&state);
                let conn_shutdown = shutdown_rx.clone();
                tokio::spawn(async move {
                    handle_connection(stream, conn_state, conn_shutdown).await;
                });
            }
            Either::First(Err(_)) => {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
            Either::Second(_) => break,
        }
    }
}

struct ParsedHttpRequest {
    method: String,
    path: String,
    keep_alive: bool,
    headers: Vec<(String, String)>,
    body: Vec<u8>,
}

enum ReadRequestOutcome {
    Eof,
    Request(ParsedHttpRequest),
    RespondAndClose(HttpReply),
}

struct HttpReply {
    status: u16,
    reason: &'static str,
    headers: Vec<(String, String)>,
    body: Vec<u8>,
    close_connection: bool,
}

impl HttpReply {
    fn empty(status: u16, reason: &'static str, close_connection: bool) -> Self {
        Self {
            status,
            reason,
            headers: vec![(
                HEADER_MCP_PROTOCOL_VERSION.to_string(),
                MCP_PROTOCOL_VERSION.to_string(),
            )],
            body: Vec::new(),
            close_connection,
        }
    }

    fn json_rpc(
        status: u16,
        reason: &'static str,
        resp: &JsonRpcResponse,
        close_connection: bool,
    ) -> Self {
        let body = serde_json::to_vec(resp).unwrap_or_else(|_| b"{}".to_vec());
        Self {
            status,
            reason,
            headers: vec![
                ("Content-Type".to_string(), "application/json".to_string()),
                ("Cache-Control".to_string(), "no-store".to_string()),
                (
                    HEADER_MCP_PROTOCOL_VERSION.to_string(),
                    MCP_PROTOCOL_VERSION.to_string(),
                ),
            ],
            body,
            close_connection,
        }
    }

    fn with_header(mut self, name: impl Into<String>, value: impl Into<String>) -> Self {
        self.headers.push((name.into(), value.into()));
        self
    }

    fn into_bytes(self) -> Vec<u8> {
        let mut out = Vec::with_capacity(256 + self.body.len());
        out.extend_from_slice(format!("HTTP/1.1 {} {}\r\n", self.status, self.reason).as_bytes());
        for (name, val) in &self.headers {
            out.extend_from_slice(name.as_bytes());
            out.extend_from_slice(b": ");
            out.extend_from_slice(val.as_bytes());
            out.extend_from_slice(b"\r\n");
        }
        out.extend_from_slice(format!("Content-Length: {}\r\n", self.body.len()).as_bytes());
        if self.close_connection {
            out.extend_from_slice(b"Connection: close\r\n");
        }
        out.extend_from_slice(b"\r\n");
        out.extend_from_slice(&self.body);
        out
    }
}

async fn handle_connection(
    mut stream: TcpStream,
    state: Arc<ServerSharedState>,
    mut shutdown_rx: tokio::sync::watch::Receiver<bool>,
) {
    let mut read_buf = Vec::with_capacity(4096);
    loop {
        if *shutdown_rx.borrow() {
            break;
        }
        let outcome = match race2(
            read_next_http_request(&mut stream, &mut read_buf),
            shutdown_rx.changed(),
        )
        .await
        {
            Either::First(res) => res,
            Either::Second(_) => break,
        };

        let req = match outcome {
            ReadRequestOutcome::Eof => break,
            ReadRequestOutcome::RespondAndClose(reply) => {
                let _ = stream.write_all(&reply.into_bytes()).await;
                let _ = stream.flush().await;
                break;
            }
            ReadRequestOutcome::Request(req) => req,
        };

        let client_wants_close = !req.keep_alive;
        let reply = dispatch_http_request(req, &state).await;
        let close_after = client_wants_close || reply.close_connection;
        let wire = reply.into_bytes();
        if stream.write_all(&wire).await.is_err() {
            break;
        }
        if stream.flush().await.is_err() {
            break;
        }
        if close_after {
            break;
        }
    }
    let _ = stream.shutdown().await;
}

async fn read_next_http_request(stream: &mut TcpStream, buf: &mut Vec<u8>) -> ReadRequestOutcome {
    let mut tmp = [0u8; 4096];
    let mut header_deadline_started = false;
    let deadline = tokio::time::Instant::now() + REQUEST_READ_TIMEOUT;

    let (header_end, method, path, keep_alive, headers, content_length, is_chunked) = loop {
        if !buf.is_empty() {
            let mut raw_headers = [httparse::EMPTY_HEADER; MAX_HEADER_COUNT];
            let mut parsed = httparse::Request::new(&mut raw_headers);
            match parsed.parse(buf) {
                Ok(httparse::Status::Complete(end)) => {
                    let method = parsed.method.unwrap_or("").to_string();
                    let raw_target = parsed.path.unwrap_or("");
                    let path = normalize_request_path(raw_target);
                    let version = parsed.version.unwrap_or(0);

                    let mut headers_vec = Vec::with_capacity(parsed.headers.len());
                    let mut invalid_header_utf8 = false;
                    for h in parsed.headers.iter() {
                        let Ok(val_str) = std::str::from_utf8(h.value) else {
                            invalid_header_utf8 = true;
                            break;
                        };
                        headers_vec.push((h.name.to_string(), val_str.trim().to_string()));
                    }
                    if invalid_header_utf8 {
                        return ReadRequestOutcome::RespondAndClose(HttpReply::empty(
                            400,
                            "Bad Request",
                            true,
                        ));
                    }

                    let framing = match parse_body_framing(&headers_vec) {
                        Ok(f) => f,
                        Err(reply) => return ReadRequestOutcome::RespondAndClose(reply),
                    };

                    let conn_close = headers_vec.iter().any(|(k, v)| {
                        k.eq_ignore_ascii_case("connection")
                            && v.split(',')
                                .any(|tok| tok.trim().eq_ignore_ascii_case("close"))
                    });
                    let keep_alive = version == 1 && !conn_close;

                    break (
                        end,
                        method,
                        path,
                        keep_alive,
                        headers_vec,
                        framing.content_length,
                        framing.chunked,
                    );
                }
                Ok(httparse::Status::Partial) => {
                    if buf.len() > MAX_HEADER_BYTES {
                        return ReadRequestOutcome::RespondAndClose(HttpReply::empty(
                            431,
                            "Request Header Fields Too Large",
                            true,
                        ));
                    }
                }
                Err(httparse::Error::TooManyHeaders) => {
                    return ReadRequestOutcome::RespondAndClose(HttpReply::empty(
                        431,
                        "Request Header Fields Too Large",
                        true,
                    ));
                }
                Err(_) => {
                    return ReadRequestOutcome::RespondAndClose(HttpReply::empty(
                        400,
                        "Bad Request",
                        true,
                    ));
                }
            }
        }

        let wait_dur = if header_deadline_started || !buf.is_empty() {
            let Some(rem) = deadline.checked_duration_since(tokio::time::Instant::now()) else {
                return ReadRequestOutcome::RespondAndClose(HttpReply::empty(
                    408,
                    "Request Timeout",
                    true,
                ));
            };
            rem
        } else {
            KEEP_ALIVE_IDLE_TIMEOUT
        };

        match tokio::time::timeout(wait_dur, stream.read(&mut tmp)).await {
            Ok(Ok(0)) => {
                if buf.is_empty() {
                    return ReadRequestOutcome::Eof;
                }
                return ReadRequestOutcome::RespondAndClose(HttpReply::empty(
                    400,
                    "Bad Request",
                    true,
                ));
            }
            Ok(Ok(n)) => {
                header_deadline_started = true;
                buf.extend_from_slice(&tmp[..n]);
            }
            Ok(Err(_)) => return ReadRequestOutcome::Eof,
            Err(_) => {
                if buf.is_empty() {
                    return ReadRequestOutcome::Eof;
                }
                return ReadRequestOutcome::RespondAndClose(HttpReply::empty(
                    408,
                    "Request Timeout",
                    true,
                ));
            }
        }
    };

    buf.drain(..header_end);

    let body = if is_chunked {
        match read_chunked_body(stream, buf, deadline).await {
            Ok(body) => body,
            Err(reply) => return ReadRequestOutcome::RespondAndClose(reply),
        }
    } else {
        if content_length > MAX_REQUEST_BODY_BYTES {
            return ReadRequestOutcome::RespondAndClose(HttpReply::empty(
                413,
                "Payload Too Large",
                true,
            ));
        }
        while buf.len() < content_length {
            let Some(rem) = deadline.checked_duration_since(tokio::time::Instant::now()) else {
                return ReadRequestOutcome::RespondAndClose(HttpReply::empty(
                    408,
                    "Request Timeout",
                    true,
                ));
            };
            match tokio::time::timeout(rem, stream.read(&mut tmp)).await {
                Ok(Ok(0)) | Ok(Err(_)) => {
                    return ReadRequestOutcome::RespondAndClose(HttpReply::empty(
                        400,
                        "Bad Request",
                        true,
                    ));
                }
                Ok(Ok(n)) => buf.extend_from_slice(&tmp[..n]),
                Err(_) => {
                    return ReadRequestOutcome::RespondAndClose(HttpReply::empty(
                        408,
                        "Request Timeout",
                        true,
                    ));
                }
            }
        }
        buf.drain(..content_length).collect()
    };

    ReadRequestOutcome::Request(ParsedHttpRequest {
        method,
        path,
        keep_alive,
        headers,
        body,
    })
}

struct BodyFraming {
    content_length: usize,
    chunked: bool,
}

fn parse_body_framing(headers: &[(String, String)]) -> std::result::Result<BodyFraming, HttpReply> {
    let mut content_lengths = Vec::new();
    let mut transfer_encodings = Vec::new();

    for (name, value) in headers {
        if name.eq_ignore_ascii_case("content-length") {
            content_lengths.push(value.as_str());
        } else if name.eq_ignore_ascii_case("transfer-encoding") {
            transfer_encodings.push(value.as_str());
        }
    }

    if !transfer_encodings.is_empty() && !content_lengths.is_empty() {
        return Err(HttpReply::empty(400, "Bad Request", true));
    }

    if !transfer_encodings.is_empty() {
        let joined = transfer_encodings.join(",");
        let codings: Vec<&str> = joined
            .split(',')
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .collect();
        if codings.len() == 1 && codings[0].eq_ignore_ascii_case("chunked") {
            return Ok(BodyFraming {
                content_length: 0,
                chunked: true,
            });
        }
        return Err(HttpReply::empty(501, "Not Implemented", true));
    }

    if content_lengths.len() > 1 {
        return Err(HttpReply::empty(400, "Bad Request", true));
    }

    let content_length = if let Some(raw) = content_lengths.first() {
        if raw.is_empty() || !raw.bytes().all(|b| b.is_ascii_digit()) {
            return Err(HttpReply::empty(400, "Bad Request", true));
        }
        let len: usize = raw
            .parse()
            .map_err(|_| HttpReply::empty(413, "Payload Too Large", true))?;
        if len > MAX_REQUEST_BODY_BYTES {
            return Err(HttpReply::empty(413, "Payload Too Large", true));
        }
        len
    } else {
        0
    };

    Ok(BodyFraming {
        content_length,
        chunked: false,
    })
}

async fn read_chunked_body(
    stream: &mut TcpStream,
    buf: &mut Vec<u8>,
    deadline: tokio::time::Instant,
) -> std::result::Result<Vec<u8>, HttpReply> {
    let mut body = Vec::new();
    loop {
        let line = read_crlf_line(stream, buf, deadline).await?;
        let size_hex = line.split(';').next().unwrap_or("").trim();
        let chunk_size = usize::from_str_radix(size_hex, 16)
            .map_err(|_| HttpReply::empty(400, "Bad Request", true))?;
        if body.len().saturating_add(chunk_size) > MAX_REQUEST_BODY_BYTES {
            return Err(HttpReply::empty(413, "Payload Too Large", true));
        }
        if chunk_size == 0 {
            // 消费可选 trailer 头直至空行。
            loop {
                let trailer = read_crlf_line(stream, buf, deadline).await?;
                if trailer.is_empty() {
                    break;
                }
            }
            return Ok(body);
        }
        let needed = chunk_size + 2;
        ensure_buf_bytes(stream, buf, needed, deadline).await?;
        if &buf[chunk_size..chunk_size + 2] != b"\r\n" {
            return Err(HttpReply::empty(400, "Bad Request", true));
        }
        body.extend_from_slice(&buf[..chunk_size]);
        buf.drain(..needed);
    }
}

async fn read_crlf_line(
    stream: &mut TcpStream,
    buf: &mut Vec<u8>,
    deadline: tokio::time::Instant,
) -> std::result::Result<String, HttpReply> {
    let mut tmp = [0u8; 1024];
    loop {
        if let Some(pos) = buf.windows(2).position(|w| w == b"\r\n") {
            let line = std::str::from_utf8(&buf[..pos])
                .map_err(|_| HttpReply::empty(400, "Bad Request", true))?
                .to_string();
            buf.drain(..pos + 2);
            return Ok(line);
        }
        if buf.len() > 4096 {
            return Err(HttpReply::empty(400, "Bad Request", true));
        }
        let Some(rem) = deadline.checked_duration_since(tokio::time::Instant::now()) else {
            return Err(HttpReply::empty(408, "Request Timeout", true));
        };
        match tokio::time::timeout(rem, stream.read(&mut tmp)).await {
            Ok(Ok(0)) | Ok(Err(_)) => return Err(HttpReply::empty(400, "Bad Request", true)),
            Ok(Ok(n)) => buf.extend_from_slice(&tmp[..n]),
            Err(_) => return Err(HttpReply::empty(408, "Request Timeout", true)),
        }
    }
}

async fn ensure_buf_bytes(
    stream: &mut TcpStream,
    buf: &mut Vec<u8>,
    needed: usize,
    deadline: tokio::time::Instant,
) -> std::result::Result<(), HttpReply> {
    let mut tmp = [0u8; 4096];
    while buf.len() < needed {
        let Some(rem) = deadline.checked_duration_since(tokio::time::Instant::now()) else {
            return Err(HttpReply::empty(408, "Request Timeout", true));
        };
        match tokio::time::timeout(rem, stream.read(&mut tmp)).await {
            Ok(Ok(0)) | Ok(Err(_)) => return Err(HttpReply::empty(400, "Bad Request", true)),
            Ok(Ok(n)) => buf.extend_from_slice(&tmp[..n]),
            Err(_) => return Err(HttpReply::empty(408, "Request Timeout", true)),
        }
    }
    Ok(())
}

fn normalize_request_path(raw_target: &str) -> String {
    let without_query = raw_target.split('?').next().unwrap_or(raw_target);
    if let Some(rest) = without_query.strip_prefix("http://")
        && let Some(slash) = rest.find('/')
    {
        return rest[slash..].to_string();
    }
    if let Some(rest) = without_query.strip_prefix("https://")
        && let Some(slash) = rest.find('/')
    {
        return rest[slash..].to_string();
    }
    without_query.to_string()
}

async fn dispatch_http_request(
    req: ParsedHttpRequest,
    state: &Arc<ServerSharedState>,
) -> HttpReply {
    // 1. 严格校验 Host（防 DNS 重绑定）与 Origin（防跨源浏览器请求）
    if let Err(reply) = validate_host_header(&req.headers, state.port) {
        return reply;
    }
    if let Err(reply) = validate_origin_header(&req.headers) {
        return reply;
    }

    // 2. 常量时间校验 Authorization: Bearer <token>
    let cred_source = match authenticate_bearer(&req.headers, state) {
        Ok(src) => src,
        Err(reply) => return reply,
    };

    // 3. 路径路由校验（固定 `/mcp`）
    if req.path != "/mcp" {
        return HttpReply::empty(404, "Not Found", false);
    }

    // 4. 在途计数 + Draining 门禁：先登记在途再检查 draining，保证与迁移等待严格无竞态。
    let _in_flight_guard = InFlightGuard::enter(&state.in_flight);
    if state.draining.load(Ordering::SeqCst) {
        return HttpReply::empty(503, "Service Unavailable", true).with_header("Retry-After", "1");
    }

    match req.method.as_str() {
        "GET" => {
            HttpReply::empty(405, "Method Not Allowed", false).with_header("Allow", "POST, DELETE")
        }
        "DELETE" => handle_delete_mcp(&req.headers, cred_source, state),
        "POST" => handle_post_mcp(&req.headers, &req.body, cred_source, state).await,
        _ => {
            HttpReply::empty(405, "Method Not Allowed", false).with_header("Allow", "POST, DELETE")
        }
    }
}

fn validate_host_header(
    headers: &[(String, String)],
    bound_port: u16,
) -> std::result::Result<(), HttpReply> {
    let hosts: Vec<&str> = headers
        .iter()
        .filter(|(k, _)| k.eq_ignore_ascii_case("host"))
        .map(|(_, v)| v.as_str())
        .collect();
    if hosts.len() != 1 {
        return Err(HttpReply::empty(400, "Bad Request", true));
    }
    let host = hosts[0].trim();
    let expected_ip = format!("127.0.0.1:{bound_port}");
    let expected_localhost = format!("localhost:{bound_port}");
    if host == expected_ip || host.eq_ignore_ascii_case(&expected_localhost) {
        Ok(())
    } else {
        Err(HttpReply::empty(403, "Forbidden", true))
    }
}

fn validate_origin_header(headers: &[(String, String)]) -> std::result::Result<(), HttpReply> {
    let origins: Vec<&str> = headers
        .iter()
        .filter(|(k, _)| k.eq_ignore_ascii_case("origin"))
        .map(|(_, v)| v.as_str())
        .collect();
    if origins.is_empty() {
        return Ok(());
    }
    if origins.len() > 1 {
        return Err(HttpReply::empty(403, "Forbidden", true));
    }
    let origin = origins[0].trim();
    if origin.is_empty() || origin.eq_ignore_ascii_case("null") || origin.contains(['?', '#']) {
        return Err(HttpReply::empty(403, "Forbidden", true));
    }
    let Ok(scope) = CredentialEndpointScope::from_url(origin) else {
        return Err(HttpReply::empty(403, "Forbidden", true));
    };
    if scope.path_prefix == "/" && scope.is_loopback() {
        Ok(())
    } else {
        Err(HttpReply::empty(403, "Forbidden", true))
    }
}

fn authenticate_bearer(
    headers: &[(String, String)],
    state: &ServerSharedState,
) -> std::result::Result<SessionCredentialSource, HttpReply> {
    let unauthorized = || {
        HttpReply::empty(401, "Unauthorized", true)
            .with_header("WWW-Authenticate", "Bearer realm=\"nebulaterm-mcp\"")
    };

    let auth_headers: Vec<&str> = headers
        .iter()
        .filter(|(k, _)| k.eq_ignore_ascii_case("authorization"))
        .map(|(_, v)| v.as_str())
        .collect();
    if auth_headers.len() != 1 {
        return Err(unauthorized());
    }
    let raw_auth = auth_headers[0].trim();
    let Some((scheme, token)) = raw_auth.split_once(' ') else {
        return Err(unauthorized());
    };
    if !scheme.eq_ignore_ascii_case("bearer") {
        return Err(unauthorized());
    }
    let candidate = token.trim();
    if candidate.is_empty() || candidate.chars().any(char::is_whitespace) {
        return Err(unauthorized());
    }

    let bearer_guard = state
        .bearer_token
        .read()
        .expect("bearer_token lock poisoned");
    let bearer_gen = state.bearer_generation.load(Ordering::SeqCst);
    let bearer_match = bearer_guard
        .as_ref()
        .is_some_and(|expected| constant_time_eq(candidate.as_bytes(), expected.as_bytes()));
    let bridge_match = constant_time_eq(candidate.as_bytes(), state.bridge_token.as_bytes());

    if bearer_match {
        Ok(SessionCredentialSource::BearerToken(bearer_gen))
    } else if bridge_match {
        Ok(SessionCredentialSource::BridgeToken)
    } else {
        Err(unauthorized())
    }
}

/// 常量时间比对任意长度凭据切片（先做固定长度 SHA-256 摘要，消除长度与前缀计时侧信道）。
fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    let da = Sha256::digest(a);
    let db = Sha256::digest(b);
    let mut diff = 0u8;
    for i in 0..32 {
        diff |= da[i] ^ db[i];
    }
    std::hint::black_box(diff) == 0
}

fn extract_protocol_version_header(
    headers: &[(String, String)],
) -> std::result::Result<(), HttpReply> {
    let values: Vec<&str> = headers
        .iter()
        .filter(|(k, _)| k.eq_ignore_ascii_case(HEADER_MCP_PROTOCOL_VERSION))
        .map(|(_, v)| v.trim())
        .collect();
    if values.is_empty() {
        return Ok(());
    }
    if values.iter().any(|v| *v != MCP_PROTOCOL_VERSION) {
        let resp = JsonRpcResponse::err(
            None,
            INVALID_REQUEST,
            format!("Unsupported {HEADER_MCP_PROTOCOL_VERSION}; expected {MCP_PROTOCOL_VERSION}"),
            None,
        );
        return Err(HttpReply::json_rpc(400, "Bad Request", &resp, false));
    }
    Ok(())
}

fn extract_session_id_header(
    headers: &[(String, String)],
) -> std::result::Result<Option<String>, HttpReply> {
    let values: Vec<&str> = headers
        .iter()
        .filter(|(k, _)| k.eq_ignore_ascii_case(HEADER_MCP_SESSION_ID))
        .map(|(_, v)| v.trim())
        .collect();
    if values.is_empty() {
        return Ok(None);
    }
    if values.len() > 1 || values[0].is_empty() {
        let resp =
            JsonRpcResponse::err(None, INVALID_REQUEST, "Invalid Mcp-Session-Id header", None);
        return Err(HttpReply::json_rpc(400, "Bad Request", &resp, false));
    }
    Ok(Some(values[0].to_string()))
}

fn validate_active_session(
    headers: &[(String, String)],
    cred_source: SessionCredentialSource,
    req_id: Option<JsonRpcId>,
    state: &ServerSharedState,
) -> std::result::Result<String, HttpReply> {
    let sid = match extract_session_id_header(headers)? {
        Some(sid) => sid,
        None => {
            let resp = JsonRpcResponse::err(
                req_id,
                INVALID_REQUEST,
                format!("Missing required {HEADER_MCP_SESSION_ID} header"),
                None,
            );
            return Err(HttpReply::json_rpc(400, "Bad Request", &resp, false));
        }
    };

    if !state.is_session_active(&sid, cred_source) {
        let resp = JsonRpcResponse::err(
            req_id,
            SESSION_EXPIRED,
            "Unknown, expired, or revoked MCP session",
            None,
        );
        return Err(HttpReply::json_rpc(404, "Not Found", &resp, false));
    }
    Ok(sid)
}

fn handle_delete_mcp(
    headers: &[(String, String)],
    cred_source: SessionCredentialSource,
    state: &ServerSharedState,
) -> HttpReply {
    if let Err(reply) = extract_protocol_version_header(headers) {
        return reply;
    }
    let sid = match extract_session_id_header(headers) {
        Ok(Some(sid)) => sid,
        Ok(None) => return HttpReply::empty(400, "Bad Request", false),
        Err(reply) => return reply,
    };

    let _lifecycle = state
        .lifecycle_lock
        .lock()
        .expect("lifecycle lock poisoned");
    let removed = {
        let mut sessions = state.sessions.lock().expect("sessions lock poisoned");
        let matched = sessions
            .get(&sid)
            .is_some_and(|entry| entry.cred_source == cred_source);
        if matched {
            sessions.remove(&sid);
            true
        } else {
            false
        }
    };

    if !removed {
        return HttpReply::empty(404, "Not Found", false);
    }

    state.handler.on_session_closed(&sid);
    HttpReply::empty(200, "OK", false)
}

async fn handle_post_mcp(
    headers: &[(String, String)],
    body: &[u8],
    cred_source: SessionCredentialSource,
    state: &Arc<ServerSharedState>,
) -> HttpReply {
    if let Err(reply) = extract_protocol_version_header(headers) {
        return reply;
    }

    let raw = match std::str::from_utf8(body) {
        Ok(s) => s,
        Err(_) => {
            let resp =
                JsonRpcResponse::err(None, PARSE_ERROR, "Request body is not valid UTF-8", None);
            return HttpReply::json_rpc(400, "Bad Request", &resp, false);
        }
    };

    let msg = match parse_json_rpc_message(raw) {
        Ok(msg) => msg,
        Err(err) => {
            let code = if serde_json::from_str::<serde_json::Value>(raw.trim()).is_err() {
                PARSE_ERROR
            } else {
                INVALID_REQUEST
            };
            let resp = JsonRpcResponse::err(None, code, err.to_string(), None);
            return HttpReply::json_rpc(400, "Bad Request", &resp, false);
        }
    };

    match msg {
        IncomingJsonRpc::Notification(_notif) => {
            let sid = match validate_active_session(headers, cred_source, None, state) {
                Ok(sid) => sid,
                Err(reply) => return reply,
            };
            HttpReply::empty(202, "Accepted", false).with_header(HEADER_MCP_SESSION_ID, sid)
        }
        IncomingJsonRpc::Response(_) => {
            let sid = match validate_active_session(headers, cred_source, None, state) {
                Ok(sid) => sid,
                Err(reply) => return reply,
            };
            HttpReply::empty(202, "Accepted", false).with_header(HEADER_MCP_SESSION_ID, sid)
        }
        IncomingJsonRpc::Request(req) => {
            if req.method == "initialize" {
                return handle_initialize(req.id, req.params, cred_source, state);
            }

            let sid =
                match validate_active_session(headers, cred_source, Some(req.id.clone()), state) {
                    Ok(sid) => sid,
                    Err(reply) => return reply,
                };

            let resp = dispatch_session_rpc_request(
                &sid,
                cred_source,
                req.id,
                &req.method,
                req.params,
                state,
            )
            .await;
            HttpReply::json_rpc(200, "OK", &resp, false).with_header(HEADER_MCP_SESSION_ID, sid)
        }
    }
}

fn handle_initialize(
    req_id: JsonRpcId,
    params: Option<serde_json::Value>,
    cred_source: SessionCredentialSource,
    state: &ServerSharedState,
) -> HttpReply {
    let Some(raw_params) = params else {
        let resp = JsonRpcResponse::err(req_id, INVALID_PARAMS, "initialize requires params", None);
        return HttpReply::json_rpc(200, "OK", &resp, false);
    };
    let init_params: InitializeParams = match serde_json::from_value(raw_params) {
        Ok(p) => p,
        Err(err) => {
            let resp = JsonRpcResponse::err(
                req_id,
                INVALID_PARAMS,
                format!("Invalid initialize params: {err}"),
                None,
            );
            return HttpReply::json_rpc(200, "OK", &resp, false);
        }
    };
    if init_params.protocol_version.trim().is_empty() {
        let resp = JsonRpcResponse::err(
            req_id,
            INVALID_PARAMS,
            "initialize params protocolVersion cannot be empty",
            None,
        );
        return HttpReply::json_rpc(200, "OK", &resp, false);
    }

    let session_id = uuid::Uuid::new_v4().to_string();
    {
        let _lifecycle = state
            .lifecycle_lock
            .lock()
            .expect("lifecycle lock poisoned");
        if state.stopped.load(Ordering::SeqCst) {
            return HttpReply::empty(503, "Service Unavailable", true);
        }
        if let SessionCredentialSource::BearerToken(auth_gen) = cred_source
            && auth_gen != state.bearer_generation.load(Ordering::SeqCst)
        {
            return HttpReply::empty(401, "Unauthorized", true)
                .with_header("WWW-Authenticate", "Bearer realm=\"nebulaterm-mcp\"");
        }
        let mut sessions = state.sessions.lock().expect("sessions lock poisoned");
        sessions.insert(session_id.clone(), McpSessionEntry { cred_source });
        drop(sessions);
        state
            .handler
            .on_session_opened(&session_id, cred_source.is_bridge());
    }

    let result = InitializeResult {
        protocol_version: MCP_PROTOCOL_VERSION.to_string(),
        capabilities: state.handler.capabilities(),
        server_info: state.handler.server_info(),
    };
    let result_val = match serde_json::to_value(result) {
        Ok(v) => v,
        Err(err) => {
            let resp = JsonRpcResponse::err(
                req_id,
                INTERNAL_ERROR,
                format!("Failed serializing initialize result: {err}"),
                None,
            );
            return HttpReply::json_rpc(200, "OK", &resp, false);
        }
    };

    let resp = JsonRpcResponse::ok(req_id, result_val);
    HttpReply::json_rpc(200, "OK", &resp, false).with_header(HEADER_MCP_SESSION_ID, session_id)
}

#[derive(Deserialize)]
struct CallToolParams {
    name: String,
    #[serde(default = "default_empty_object")]
    arguments: serde_json::Value,
}

#[derive(Deserialize)]
struct ReadResourceParams {
    uri: String,
}

fn default_empty_object() -> serde_json::Value {
    serde_json::json!({})
}

async fn dispatch_session_rpc_request(
    session_id: &str,
    cred_source: SessionCredentialSource,
    req_id: JsonRpcId,
    method: &str,
    params: Option<serde_json::Value>,
    state: &Arc<ServerSharedState>,
) -> JsonRpcResponse {
    match method {
        "ping" => JsonRpcResponse::ok(req_id, serde_json::json!({})),
        "tools/list" => {
            let state_bg = Arc::clone(state);
            let sid = session_id.to_string();
            match tokio::task::spawn_blocking(move || {
                if !state_bg.is_session_active(&sid, cred_source) {
                    return Err(McpRpcError::new(
                        SESSION_EXPIRED,
                        "Unknown, expired, or revoked MCP session",
                    )
                    .into());
                }
                state_bg.handler.list_tools(&sid)
            })
            .await
            {
                Ok(Ok(tools)) => serialize_ok_response(
                    req_id,
                    ListToolsResult {
                        tools,
                        next_cursor: None,
                    },
                ),
                Ok(Err(err)) => map_anyhow_error_to_rpc(req_id, err),
                Err(_) => JsonRpcResponse::err(
                    req_id,
                    INTERNAL_ERROR,
                    "MCP tools/list worker failed",
                    None,
                ),
            }
        }
        "tools/call" => {
            let Some(raw_params) = params else {
                return JsonRpcResponse::err(
                    req_id,
                    INVALID_PARAMS,
                    "tools/call requires params",
                    None,
                );
            };
            let parsed: CallToolParams = match serde_json::from_value(raw_params) {
                Ok(p) => p,
                Err(err) => {
                    return JsonRpcResponse::err(
                        req_id,
                        INVALID_PARAMS,
                        format!("Invalid tools/call params: {err}"),
                        None,
                    );
                }
            };
            if parsed.name.trim().is_empty() {
                return JsonRpcResponse::err(
                    req_id,
                    INVALID_PARAMS,
                    "tools/call requires a non-empty tool name",
                    None,
                );
            }
            let arguments = if parsed.arguments.is_null() {
                serde_json::json!({})
            } else if parsed.arguments.is_object() {
                parsed.arguments
            } else {
                return JsonRpcResponse::err(
                    req_id,
                    INVALID_PARAMS,
                    "tools/call arguments must be a JSON object",
                    None,
                );
            };

            let state_bg = Arc::clone(state);
            let sid = session_id.to_string();
            let tool_name = parsed.name;
            match tokio::task::spawn_blocking(move || {
                if !state_bg.is_session_active(&sid, cred_source) {
                    return Err(McpRpcError::new(
                        SESSION_EXPIRED,
                        "Unknown, expired, or revoked MCP session",
                    )
                    .into());
                }
                state_bg.handler.call_tool(&sid, &tool_name, arguments)
            })
            .await
            {
                Ok(Ok(result)) => serialize_ok_response(req_id, result),
                Ok(Err(err)) => map_anyhow_error_to_rpc(req_id, err),
                Err(_) => JsonRpcResponse::err(
                    req_id,
                    INTERNAL_ERROR,
                    "MCP tools/call worker failed",
                    None,
                ),
            }
        }
        "resources/list" => {
            let state_bg = Arc::clone(state);
            let sid = session_id.to_string();
            match tokio::task::spawn_blocking(move || {
                if !state_bg.is_session_active(&sid, cred_source) {
                    return Err(McpRpcError::new(
                        SESSION_EXPIRED,
                        "Unknown, expired, or revoked MCP session",
                    )
                    .into());
                }
                state_bg.handler.list_resources(&sid)
            })
            .await
            {
                Ok(Ok(resources)) => serialize_ok_response(
                    req_id,
                    ListResourcesResult {
                        resources,
                        next_cursor: None,
                    },
                ),
                Ok(Err(err)) => map_anyhow_error_to_rpc(req_id, err),
                Err(_) => JsonRpcResponse::err(
                    req_id,
                    INTERNAL_ERROR,
                    "MCP resources/list worker failed",
                    None,
                ),
            }
        }
        "resources/read" => {
            let Some(raw_params) = params else {
                return JsonRpcResponse::err(
                    req_id,
                    INVALID_PARAMS,
                    "resources/read requires params",
                    None,
                );
            };
            let parsed: ReadResourceParams = match serde_json::from_value(raw_params) {
                Ok(p) => p,
                Err(err) => {
                    return JsonRpcResponse::err(
                        req_id,
                        INVALID_PARAMS,
                        format!("Invalid resources/read params: {err}"),
                        None,
                    );
                }
            };
            if parsed.uri.trim().is_empty() {
                return JsonRpcResponse::err(
                    req_id,
                    INVALID_PARAMS,
                    "resources/read requires a non-empty uri",
                    None,
                );
            }

            let state_bg = Arc::clone(state);
            let sid = session_id.to_string();
            let uri = parsed.uri;
            match tokio::task::spawn_blocking(move || {
                if !state_bg.is_session_active(&sid, cred_source) {
                    return Err(McpRpcError::new(
                        SESSION_EXPIRED,
                        "Unknown, expired, or revoked MCP session",
                    )
                    .into());
                }
                state_bg.handler.read_resource(&sid, &uri)
            })
            .await
            {
                Ok(Ok(contents)) => serialize_ok_response(req_id, ReadResourceResult { contents }),
                Ok(Err(err)) => map_anyhow_error_to_rpc(req_id, err),
                Err(_) => JsonRpcResponse::err(
                    req_id,
                    INTERNAL_ERROR,
                    "MCP resources/read worker failed",
                    None,
                ),
            }
        }
        _ => JsonRpcResponse::err(
            req_id,
            METHOD_NOT_FOUND,
            format!("Method '{method}' not found"),
            None,
        ),
    }
}

fn serialize_ok_response<T: serde::Serialize>(req_id: JsonRpcId, value: T) -> JsonRpcResponse {
    match serde_json::to_value(value) {
        Ok(v) => JsonRpcResponse::ok(req_id, v),
        Err(err) => JsonRpcResponse::err(
            req_id,
            INTERNAL_ERROR,
            format!("Failed serializing MCP response: {err}"),
            None,
        ),
    }
}

fn map_anyhow_error_to_rpc(req_id: JsonRpcId, err: anyhow::Error) -> JsonRpcResponse {
    if let Some(rpc_err) = err.chain().find_map(|c| c.downcast_ref::<McpRpcError>()) {
        return JsonRpcResponse::err(
            req_id,
            rpc_err.code,
            rpc_err.message.clone(),
            rpc_err.data.clone(),
        );
    }
    JsonRpcResponse::err(req_id, INTERNAL_ERROR, err.to_string(), None)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::http_client::{HttpRequest, execute_buffered, insert_bearer_header};
    use crate::mcp::client::StreamableHttpMcpClient;
    use crate::mcp::protocol::PERMISSION_DENIED;
    use bytes::Bytes;
    use core_model::{McpClientServerConfig, McpClientTransport};
    use http::{HeaderMap, HeaderValue, Method, StatusCode};
    use std::io::{Read as _, Write as _};
    use std::net::TcpStream as StdTcpStream;
    use std::sync::mpsc;

    type BlockingGate = (Arc<Mutex<bool>>, Arc<std::sync::Condvar>, mpsc::Sender<()>);

    struct TestMcpHandler {
        closed_sessions: Mutex<Vec<String>>,
        blocking_gate: Option<BlockingGate>,
    }

    impl TestMcpHandler {
        fn new() -> Self {
            Self {
                closed_sessions: Mutex::new(Vec::new()),
                blocking_gate: None,
            }
        }

        fn with_blocking_gate(
            lock: Arc<Mutex<bool>>,
            cv: Arc<std::sync::Condvar>,
            entered_tx: mpsc::Sender<()>,
        ) -> Self {
            Self {
                closed_sessions: Mutex::new(Vec::new()),
                blocking_gate: Some((lock, cv, entered_tx)),
            }
        }

        fn closed_sessions(&self) -> Vec<String> {
            self.closed_sessions.lock().unwrap().clone()
        }
    }

    impl McpServerHandler for TestMcpHandler {
        fn server_info(&self) -> ImplementationInfo {
            ImplementationInfo {
                name: "NebulaTerm-Test".to_string(),
                version: "0.5.0".to_string(),
            }
        }

        fn list_tools(&self, _session_id: &str) -> Result<Vec<McpToolDefinition>> {
            Ok(vec![
                McpToolDefinition {
                    name: "echo".to_string(),
                    description: Some("Echo text".to_string()),
                    input_schema: serde_json::json!({
                        "type": "object",
                        "properties": { "msg": { "type": "string" } }
                    }),
                    annotations: None,
                },
                McpToolDefinition {
                    name: "write_disabled".to_string(),
                    description: Some("Blocked write tool".to_string()),
                    input_schema: serde_json::json!({ "type": "object" }),
                    annotations: None,
                },
            ])
        }

        fn call_tool(
            &self,
            _session_id: &str,
            name: &str,
            arguments: serde_json::Value,
        ) -> Result<McpCallToolResult> {
            match name {
                "echo" => {
                    let msg = arguments
                        .get("msg")
                        .and_then(serde_json::Value::as_str)
                        .unwrap_or("");
                    Ok(McpCallToolResult::text(msg))
                }
                "write_disabled" => {
                    Err(McpRpcError::permission_denied("write tools disabled by policy").into())
                }
                "slow" => {
                    if let Some((lock, cv, entered_tx)) = &self.blocking_gate {
                        let _ = entered_tx.send(());
                        let mut guard = lock.lock().unwrap();
                        while !*guard {
                            guard = cv.wait(guard).unwrap();
                        }
                    }
                    Ok(McpCallToolResult::text("slow-done"))
                }
                _ => Err(McpRpcError::method_not_found(format!("unknown tool {name}")).into()),
            }
        }

        fn list_resources(&self, _session_id: &str) -> Result<Vec<McpResourceDefinition>> {
            Ok(vec![McpResourceDefinition {
                uri: "nebulaterm://hosts".to_string(),
                name: "Hosts".to_string(),
                description: Some("Host list".to_string()),
                mime_type: Some("application/json".to_string()),
            }])
        }

        fn read_resource(&self, _session_id: &str, uri: &str) -> Result<Vec<McpResourceContents>> {
            if uri == "nebulaterm://hosts" {
                Ok(vec![McpResourceContents {
                    uri: uri.to_string(),
                    mime_type: Some("application/json".to_string()),
                    text: Some("[]".to_string()),
                    blob: None,
                }])
            } else {
                Err(McpRpcError::invalid_params("unknown resource uri").into())
            }
        }

        fn on_session_closed(&self, session_id: &str) {
            self.closed_sessions
                .lock()
                .unwrap()
                .push(session_id.to_string());
        }
    }

    fn send_raw_http(port: u16, raw_request: &str) -> String {
        let mut stream =
            StdTcpStream::connect(("127.0.0.1", port)).expect("connect loopback server");
        stream
            .set_read_timeout(Some(Duration::from_secs(5)))
            .unwrap();
        stream.write_all(raw_request.as_bytes()).unwrap();
        stream.flush().unwrap();
        let mut resp = Vec::new();
        stream.read_to_end(&mut resp).unwrap();
        String::from_utf8_lossy(&resp).into_owned()
    }

    fn post_json(
        url: &str,
        token: &str,
        session_id: Option<&str>,
        protocol_header: Option<&str>,
        body: &str,
    ) -> crate::http_client::BufferedHttpResponse {
        let mut headers = HeaderMap::new();
        headers.insert(
            http::header::CONTENT_TYPE,
            HeaderValue::from_static("application/json"),
        );
        insert_bearer_header(&mut headers, token).unwrap();
        if let Some(sid) = session_id {
            headers.insert(
                http::HeaderName::from_static("mcp-session-id"),
                HeaderValue::from_str(sid).unwrap(),
            );
        }
        if let Some(proto) = protocol_header {
            headers.insert(
                http::HeaderName::from_static("mcp-protocol-version"),
                HeaderValue::from_str(proto).unwrap(),
            );
        }
        let scope = CredentialEndpointScope::from_url(url).unwrap();
        execute_buffered(
            HttpRequest {
                method: Method::POST,
                url: url.to_string(),
                headers,
                body: Bytes::from(body.as_bytes().to_vec()),
                timeout: Duration::from_secs(5),
                bound_scope: Some(scope),
                has_credentials: true,
            },
            &AtomicBool::new(false),
        )
        .unwrap()
    }

    fn init_payload() -> &'static str {
        r#"{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-11-25","capabilities":{},"clientInfo":{"name":"test","version":"1.0"}}}"#
    }

    #[test]
    fn get_returns_405_and_unauthenticated_returns_401() {
        let handler = Arc::new(TestMcpHandler::new());
        let handle = McpServerHandle::start(
            McpServerConfig {
                port: 0,
                bearer_token: Some(Zeroizing::new("bearer-secret-1".to_string())),
                ..McpServerConfig::default()
            },
            handler,
        )
        .unwrap();

        let scope = CredentialEndpointScope::from_url(handle.url()).unwrap();
        let unauth = execute_buffered(
            HttpRequest {
                method: Method::GET,
                url: handle.url().to_string(),
                headers: HeaderMap::new(),
                body: Bytes::new(),
                timeout: Duration::from_secs(5),
                bound_scope: Some(scope.clone()),
                has_credentials: false,
            },
            &AtomicBool::new(false),
        )
        .unwrap();
        assert_eq!(unauth.status, StatusCode::UNAUTHORIZED);

        let mut headers = HeaderMap::new();
        insert_bearer_header(&mut headers, "bearer-secret-1").unwrap();
        let get_resp = execute_buffered(
            HttpRequest {
                method: Method::GET,
                url: handle.url().to_string(),
                headers,
                body: Bytes::new(),
                timeout: Duration::from_secs(5),
                bound_scope: Some(scope),
                has_credentials: true,
            },
            &AtomicBool::new(false),
        )
        .unwrap();
        assert_eq!(get_resp.status, StatusCode::METHOD_NOT_ALLOWED);
        assert_eq!(
            get_resp
                .headers
                .get(http::header::ALLOW)
                .and_then(|v| v.to_str().ok()),
            Some("POST, DELETE")
        );
    }

    #[test]
    fn host_and_origin_validation_blocks_rebinding_and_non_loopback_origins() {
        let handler = Arc::new(TestMcpHandler::new());
        let handle = McpServerHandle::start(
            McpServerConfig {
                port: 0,
                bearer_token: Some(Zeroizing::new("bearer-secret-2".to_string())),
                ..McpServerConfig::default()
            },
            handler,
        )
        .unwrap();
        let port = handle.port();

        // 错误 Host 必须返回 403
        let bad_host = send_raw_http(
            port,
            &format!(
                "GET /mcp HTTP/1.1\r\nHost: evil.example:{port}\r\nAuthorization: Bearer bearer-secret-2\r\nConnection: close\r\n\r\n"
            ),
        );
        assert!(bad_host.starts_with("HTTP/1.1 403 Forbidden"), "{bad_host}");

        // 缺少端口的 Host 也必须拒绝
        let missing_port_host = send_raw_http(
            port,
            "GET /mcp HTTP/1.1\r\nHost: 127.0.0.1\r\nAuthorization: Bearer bearer-secret-2\r\nConnection: close\r\n\r\n",
        );
        assert!(
            missing_port_host.starts_with("HTTP/1.1 403 Forbidden"),
            "{missing_port_host}"
        );

        // 非环回 Origin 与 null Origin 返回 403
        for origin in ["https://evil.example", "http://192.168.1.99:5173", "null"] {
            let resp = send_raw_http(
                port,
                &format!(
                    "GET /mcp HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nOrigin: {origin}\r\nAuthorization: Bearer bearer-secret-2\r\nConnection: close\r\n\r\n"
                ),
            );
            assert!(
                resp.starts_with("HTTP/1.1 403 Forbidden"),
                "origin={origin}: {resp}"
            );
        }

        // localhost:<port> Host + 环回 Origin 放行至方法路由（GET 返回 405）
        let valid_local = send_raw_http(
            port,
            &format!(
                "GET /mcp HTTP/1.1\r\nHost: localhost:{port}\r\nOrigin: http://127.0.0.1:5173\r\nAuthorization: Bearer bearer-secret-2\r\nConnection: close\r\n\r\n"
            ),
        );
        assert!(
            valid_local.starts_with("HTTP/1.1 405 Method Not Allowed"),
            "{valid_local}"
        );
    }

    #[test]
    fn notification_returns_empty_202_and_client_lifecycle_and_delete_work() {
        let handler = Arc::new(TestMcpHandler::new());
        let handle = McpServerHandle::start(
            McpServerConfig {
                port: 0,
                bearer_token: Some(Zeroizing::new("bearer-secret-3".to_string())),
                ..McpServerConfig::default()
            },
            handler.clone(),
        )
        .unwrap();

        // 1) initialize 创建会话并返回协议头
        let init_resp = post_json(handle.url(), "bearer-secret-3", None, None, init_payload());
        assert_eq!(init_resp.status, StatusCode::OK);
        assert_eq!(
            init_resp
                .headers
                .get("mcp-protocol-version")
                .and_then(|v| v.to_str().ok()),
            Some(MCP_PROTOCOL_VERSION)
        );
        let sid = init_resp
            .headers
            .get("mcp-session-id")
            .and_then(|v| v.to_str().ok())
            .expect("Mcp-Session-Id header")
            .to_string();

        // 2) Notification 返回严格空体 202（Content-Length: 0）
        let notif_resp = post_json(
            handle.url(),
            "bearer-secret-3",
            Some(&sid),
            Some(MCP_PROTOCOL_VERSION),
            r#"{"jsonrpc":"2.0","method":"notifications/initialized"}"#,
        );
        assert_eq!(notif_resp.status, StatusCode::ACCEPTED);
        assert_eq!(
            notif_resp
                .headers
                .get(http::header::CONTENT_LENGTH)
                .and_then(|v| v.to_str().ok()),
            Some("0")
        );
        assert!(notif_resp.body.is_empty());

        // 3) 非法协议版本头返回 400
        let bad_proto = post_json(
            handle.url(),
            "bearer-secret-3",
            Some(&sid),
            Some("2024-11-05"),
            r#"{"jsonrpc":"2.0","id":2,"method":"ping"}"#,
        );
        assert_eq!(bad_proto.status, StatusCode::BAD_REQUEST);

        // 4) 未知会话返回 404，缺会话头返回 400
        let unknown_sid = post_json(
            handle.url(),
            "bearer-secret-3",
            Some("nonexistent-session"),
            Some(MCP_PROTOCOL_VERSION),
            r#"{"jsonrpc":"2.0","id":2,"method":"ping"}"#,
        );
        assert_eq!(unknown_sid.status, StatusCode::NOT_FOUND);
        let missing_sid = post_json(
            handle.url(),
            "bearer-secret-3",
            None,
            Some(MCP_PROTOCOL_VERSION),
            r#"{"jsonrpc":"2.0","id":2,"method":"ping"}"#,
        );
        assert_eq!(missing_sid.status, StatusCode::BAD_REQUEST);

        // 5) 业务分发包含 PERMISSION_DENIED (-32001) 与 resources/read
        let denied = post_json(
            handle.url(),
            "bearer-secret-3",
            Some(&sid),
            Some(MCP_PROTOCOL_VERSION),
            r#"{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"write_disabled","arguments":{}}}"#,
        );
        assert_eq!(denied.status, StatusCode::OK);
        let denied_rpc: JsonRpcResponse = serde_json::from_slice(&denied.body).unwrap();
        assert_eq!(denied_rpc.error.unwrap().code, PERMISSION_DENIED);

        let res_read = post_json(
            handle.url(),
            "bearer-secret-3",
            Some(&sid),
            Some(MCP_PROTOCOL_VERSION),
            r#"{"jsonrpc":"2.0","id":4,"method":"resources/read","params":{"uri":"nebulaterm://hosts"}}"#,
        );
        assert_eq!(res_read.status, StatusCode::OK);
        let res_rpc: JsonRpcResponse = serde_json::from_slice(&res_read.body).unwrap();
        assert_eq!(res_rpc.result.unwrap()["contents"][0]["text"], "[]");

        // 6) 使用 StreamableHttpMcpClient 端到端连接并调用工具，再验证 DELETE /mcp 触发 on_session_closed
        let scope = CredentialEndpointScope::from_url(handle.url()).unwrap();
        let cfg = McpClientServerConfig {
            id: "srv-local".to_string(),
            name: "Local".to_string(),
            enabled: true,
            transport: McpClientTransport::StreamableHttp,
            url: handle.url().to_string(),
            has_saved_auth_token: true,
            auth_bound_scope: Some(scope),
            ..McpClientServerConfig::default()
        };
        let cancel = AtomicBool::new(false);
        let mut client = StreamableHttpMcpClient::connect(
            &cfg,
            Some(&Zeroizing::new("bearer-secret-3".to_string())),
            &Default::default(),
            &cancel,
        )
        .unwrap();
        let client_sid = client.session_id().unwrap().to_string();
        let tools = client.list_tools(&cancel).unwrap();
        assert_eq!(tools.len(), 2);
        let echo = client
            .call_tool("echo", serde_json::json!({ "msg": "hello-mcp" }), &cancel)
            .unwrap();
        assert_eq!(echo, McpCallToolResult::text("hello-mcp"));
        client.close(&cancel);

        assert!(handler.closed_sessions().contains(&client_sid));

        // 已销毁会话再 DELETE 返回 404
        let mut del_headers = HeaderMap::new();
        insert_bearer_header(&mut del_headers, "bearer-secret-3").unwrap();
        del_headers.insert(
            http::HeaderName::from_static("mcp-session-id"),
            HeaderValue::from_str(&client_sid).unwrap(),
        );
        let del_again = execute_buffered(
            HttpRequest {
                method: Method::DELETE,
                url: handle.url().to_string(),
                headers: del_headers,
                body: Bytes::new(),
                timeout: Duration::from_secs(5),
                bound_scope: Some(CredentialEndpointScope::from_url(handle.url()).unwrap()),
                has_credentials: true,
            },
            &cancel,
        )
        .unwrap();
        assert_eq!(del_again.status, StatusCode::NOT_FOUND);
    }

    #[test]
    fn rotate_bearer_token_revokes_old_token_and_bearer_sessions_preserving_bridge_sessions() {
        let handler = Arc::new(TestMcpHandler::new());
        let handle = McpServerHandle::start(
            McpServerConfig {
                port: 0,
                bearer_token: Some(Zeroizing::new("old-bearer-token".to_string())),
                ..McpServerConfig::default()
            },
            handler.clone(),
        )
        .unwrap();
        let bridge_tok = handle.bridge_token().to_string();

        // 创建 Bearer 会话与 Bridge 会话
        let bearer_init = post_json(handle.url(), "old-bearer-token", None, None, init_payload());
        let bearer_sid = bearer_init
            .headers
            .get("mcp-session-id")
            .unwrap()
            .to_str()
            .unwrap()
            .to_string();

        let bridge_init = post_json(handle.url(), &bridge_tok, None, None, init_payload());
        let bridge_sid = bridge_init
            .headers
            .get("mcp-session-id")
            .unwrap()
            .to_str()
            .unwrap()
            .to_string();

        // 轮换 Bearer Token
        handle.rotate_bearer_token("new-bearer-token").unwrap();
        assert!(handler.closed_sessions().contains(&bearer_sid));
        assert!(!handler.closed_sessions().contains(&bridge_sid));

        // 旧 Bearer Token 立即 401
        let old_tok_resp = post_json(
            handle.url(),
            "old-bearer-token",
            Some(&bearer_sid),
            Some(MCP_PROTOCOL_VERSION),
            r#"{"jsonrpc":"2.0","id":2,"method":"ping"}"#,
        );
        assert_eq!(old_tok_resp.status, StatusCode::UNAUTHORIZED);

        // 新 Bearer Token 持旧 Bearer 会话返回 404（已被吊销）
        let old_sid_resp = post_json(
            handle.url(),
            "new-bearer-token",
            Some(&bearer_sid),
            Some(MCP_PROTOCOL_VERSION),
            r#"{"jsonrpc":"2.0","id":3,"method":"ping"}"#,
        );
        assert_eq!(old_sid_resp.status, StatusCode::NOT_FOUND);

        // 新 Bearer Token 也不允许跨凭据使用 Bridge 会话
        let cross_cred = post_json(
            handle.url(),
            "new-bearer-token",
            Some(&bridge_sid),
            Some(MCP_PROTOCOL_VERSION),
            r#"{"jsonrpc":"2.0","id":4,"method":"ping"}"#,
        );
        assert_eq!(cross_cred.status, StatusCode::NOT_FOUND);

        // Bridge 会话仍保持存活，新 Bearer Token 可新建会话
        let bridge_ok = post_json(
            handle.url(),
            &bridge_tok,
            Some(&bridge_sid),
            Some(MCP_PROTOCOL_VERSION),
            r#"{"jsonrpc":"2.0","id":5,"method":"ping"}"#,
        );
        assert_eq!(bridge_ok.status, StatusCode::OK);

        let new_bearer_init =
            post_json(handle.url(), "new-bearer-token", None, None, init_payload());
        assert_eq!(new_bearer_init.status, StatusCode::OK);
    }

    #[test]
    fn draining_rejects_new_requests_with_503_while_in_flight_completes() {
        let gate_lock = Arc::new(Mutex::new(false));
        let gate_cv = Arc::new(std::sync::Condvar::new());
        let (entered_tx, entered_rx) = mpsc::channel();
        let handler = Arc::new(TestMcpHandler::with_blocking_gate(
            Arc::clone(&gate_lock),
            Arc::clone(&gate_cv),
            entered_tx,
        ));
        let handle = Arc::new(
            McpServerHandle::start(
                McpServerConfig {
                    port: 0,
                    bearer_token: Some(Zeroizing::new("drain-token".to_string())),
                    ..McpServerConfig::default()
                },
                handler,
            )
            .unwrap(),
        );

        let init = post_json(handle.url(), "drain-token", None, None, init_payload());
        let sid = init
            .headers
            .get("mcp-session-id")
            .unwrap()
            .to_str()
            .unwrap()
            .to_string();

        let slow_url = handle.url().to_string();
        let slow_sid = sid.clone();
        let slow_thread = std::thread::spawn(move || {
            post_json(
                &slow_url,
                "drain-token",
                Some(&slow_sid),
                Some(MCP_PROTOCOL_VERSION),
                r#"{"jsonrpc":"2.0","id":10,"method":"tools/call","params":{"name":"slow","arguments":{}}}"#,
            )
        });

        entered_rx
            .recv_timeout(Duration::from_secs(5))
            .expect("slow tool call should enter spawn_blocking");
        assert_eq!(handle.in_flight_requests(), 1);

        // 开启 draining：新请求立即返回 503，不阻塞于慢调用
        handle.set_draining(true);
        let rejected = post_json(
            handle.url(),
            "drain-token",
            Some(&sid),
            Some(MCP_PROTOCOL_VERSION),
            r#"{"jsonrpc":"2.0","id":11,"method":"ping"}"#,
        );
        assert_eq!(rejected.status, StatusCode::SERVICE_UNAVAILABLE);

        // 放行在途慢调用并等待计数归零
        {
            let mut g = gate_lock.lock().unwrap();
            *g = true;
            gate_cv.notify_all();
        }
        let slow_resp = slow_thread.join().unwrap();
        assert_eq!(slow_resp.status, StatusCode::OK);
        let slow_rpc: JsonRpcResponse = serde_json::from_slice(&slow_resp.body).unwrap();
        assert_eq!(slow_rpc.result.unwrap()["content"][0]["text"], "slow-done");

        let deadline = std::time::Instant::now() + Duration::from_secs(2);
        while handle.in_flight_requests() > 0 && std::time::Instant::now() < deadline {
            std::thread::sleep(Duration::from_millis(5));
        }
        assert_eq!(handle.in_flight_requests(), 0);

        handle.set_draining(false);
        let resumed = post_json(
            handle.url(),
            "drain-token",
            Some(&sid),
            Some(MCP_PROTOCOL_VERSION),
            r#"{"jsonrpc":"2.0","id":12,"method":"ping"}"#,
        );
        assert_eq!(resumed.status, StatusCode::OK);
    }

    #[test]
    fn lifecycle_hooks_fire_on_open_rotate_and_shutdown_idempotently() {
        struct LifecycleRecorder {
            opened: Mutex<Vec<(String, bool)>>,
            closed: Mutex<Vec<String>>,
            rotations: AtomicUsize,
            stops: AtomicUsize,
        }

        impl McpServerHandler for LifecycleRecorder {
            fn server_info(&self) -> ImplementationInfo {
                ImplementationInfo {
                    name: "lifecycle-test".into(),
                    version: "0.1.0".into(),
                }
            }
            fn list_tools(&self, _session_id: &str) -> Result<Vec<McpToolDefinition>> {
                Ok(Vec::new())
            }
            fn call_tool(
                &self,
                _session_id: &str,
                _name: &str,
                _arguments: serde_json::Value,
            ) -> Result<McpCallToolResult> {
                Ok(McpCallToolResult::text("ok"))
            }
            fn list_resources(&self, _session_id: &str) -> Result<Vec<McpResourceDefinition>> {
                Ok(Vec::new())
            }
            fn read_resource(
                &self,
                _session_id: &str,
                _uri: &str,
            ) -> Result<Vec<McpResourceContents>> {
                Ok(Vec::new())
            }
            fn on_session_opened(&self, session_id: &str, is_bridge: bool) {
                self.opened
                    .lock()
                    .unwrap()
                    .push((session_id.to_string(), is_bridge));
            }
            fn on_session_closed(&self, session_id: &str) {
                self.closed.lock().unwrap().push(session_id.to_string());
            }
            fn on_bearer_token_rotated(&self) {
                self.rotations.fetch_add(1, Ordering::SeqCst);
            }
            fn on_server_stopping(&self) {
                self.stops.fetch_add(1, Ordering::SeqCst);
            }
        }

        let rec = Arc::new(LifecycleRecorder {
            opened: Mutex::new(Vec::new()),
            closed: Mutex::new(Vec::new()),
            rotations: AtomicUsize::new(0),
            stops: AtomicUsize::new(0),
        });
        let mut handle = McpServerHandle::start(
            McpServerConfig {
                port: 0,
                bearer_token: Some(Zeroizing::new("tok-v1".into())),
                ..McpServerConfig::default()
            },
            Arc::clone(&rec) as Arc<dyn McpServerHandler>,
        )
        .unwrap();
        let bridge_tok = handle.bridge_token().to_string();

        let r_bearer = post_json(handle.url(), "tok-v1", None, None, init_payload());
        let bearer_sid = r_bearer
            .headers
            .get("mcp-session-id")
            .unwrap()
            .to_str()
            .unwrap()
            .to_string();
        let r_bridge = post_json(handle.url(), &bridge_tok, None, None, init_payload());
        let bridge_sid = r_bridge
            .headers
            .get("mcp-session-id")
            .unwrap()
            .to_str()
            .unwrap()
            .to_string();

        {
            let opened = rec.opened.lock().unwrap();
            assert!(opened.contains(&(bearer_sid.clone(), false)));
            assert!(opened.contains(&(bridge_sid.clone(), true)));
        }

        handle.rotate_bearer_token("tok-v2").unwrap();
        assert_eq!(rec.rotations.load(Ordering::SeqCst), 1);
        assert!(rec.closed.lock().unwrap().contains(&bearer_sid));
        assert!(!rec.closed.lock().unwrap().contains(&bridge_sid));

        handle.shutdown();
        handle.shutdown();
        assert_eq!(rec.stops.load(Ordering::SeqCst), 1);
        assert!(rec.closed.lock().unwrap().contains(&bridge_sid));
    }
}
