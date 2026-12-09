//! 共享 HTTP/HTTPS 客户端传输层，供 LLM 引擎（M2）与外部 Streamable HTTP MCP Client（M3）共用。
//!
//! 安全约束：
//! - 携带凭据前强制校验接收端 `CredentialEndpointScope`，失配即在发包前拒绝；
//! - 严格禁止自动跟随任何 `3xx` 重定向，收到 `300..=399` 立即中止并报错，防止跨源重定向泄露凭据；
//! - 全链路响应 `Arc<AtomicBool>` 取消令牌与总超时，并对响应体施加 `8 MiB` 硬上限。

use anyhow::{Context, Result, anyhow, bail};
use bytes::Bytes;
use core_model::CredentialEndpointScope;
use http::{HeaderMap, HeaderValue, Method, StatusCode};
use http_body_util::{BodyExt, Full};
use hyper::body::Incoming;
use hyper_rustls::{HttpsConnector, HttpsConnectorBuilder};
use hyper_util::client::legacy::{Client, connect::HttpConnector};
use hyper_util::rt::TokioExecutor;
use std::future::Future;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Once, OnceLock};
use std::time::Duration;

/// 单个 HTTP 响应体的硬上限（8 MiB）。
pub const MAX_RESPONSE_BYTES: usize = 8 * 1024 * 1024;

type SharedHyperClient = Client<HttpsConnector<HttpConnector>, Full<Bytes>>;

static RUSTLS_INIT: Once = Once::new();
static RUNTIME: OnceLock<tokio::runtime::Runtime> = OnceLock::new();
static CLIENT: OnceLock<Result<SharedHyperClient, String>> = OnceLock::new();

/// 获取全局共享的 Tokio 多线程运行时。
pub fn shared_runtime() -> &'static tokio::runtime::Runtime {
    RUNTIME.get_or_init(|| {
        tokio::runtime::Builder::new_multi_thread()
            .enable_all()
            .thread_name("nebulaterm-ai-http")
            .build()
            .expect("failed to build shared tokio runtime for nebulaterm-ai")
    })
}

fn ensure_rustls_provider() {
    RUSTLS_INIT.call_once(|| {
        let _ = rustls::crypto::ring::default_provider().install_default();
    });
}

fn shared_client() -> Result<&'static SharedHyperClient> {
    let entry = CLIENT.get_or_init(|| {
        ensure_rustls_provider();
        let connector = match HttpsConnectorBuilder::new().with_native_roots() {
            Ok(builder) => builder
                .https_or_http()
                .enable_http1()
                .enable_http2()
                .build(),
            Err(_) => {
                // 若当前系统缺少可用根证书库，退化为空 RootStore（环回 HTTP 仍可用，未知 HTTPS 仍 fail-closed 拒连）。
                let empty_tls = rustls::ClientConfig::builder()
                    .with_root_certificates(rustls::RootCertStore::empty())
                    .with_no_client_auth();
                HttpsConnectorBuilder::new()
                    .with_tls_config(empty_tls)
                    .https_or_http()
                    .enable_http1()
                    .enable_http2()
                    .build()
            }
        };
        Ok(Client::builder(TokioExecutor::new()).build(connector))
    });
    match entry {
        Ok(client) => Ok(client),
        Err(msg) => Err(anyhow!("{msg}")),
    }
}

/// 在任意调用线程（包含已有 Tokio 运行时线程或普通工作线程）安全阻塞等待异步 Future 完成。
pub fn block_on_shared<F, T>(future: F) -> T
where
    F: Future<Output = T> + Send,
    T: Send,
{
    if tokio::runtime::Handle::try_current().is_ok() {
        std::thread::scope(|scope| {
            scope
                .spawn(|| shared_runtime().block_on(future))
                .join()
                .expect("http client helper thread panicked")
        })
    } else {
        shared_runtime().block_on(future)
    }
}

/// 强校验目标 URL 是否与已绑定的凭据接收端 `CredentialEndpointScope` 严格匹配。
///
/// 一旦 `has_credentials == true`，`bound_scope` 必须为 `Some` 且与 `CredentialEndpointScope::from_url(url)`
/// 严格相等（`matches`），否则在发起任何网络请求前即返回明确错误。
pub fn verify_endpoint_scope(
    url: &str,
    bound_scope: Option<&CredentialEndpointScope>,
    has_credentials: bool,
) -> Result<CredentialEndpointScope> {
    let current = CredentialEndpointScope::from_url(url)
        .map_err(|err| anyhow!("Invalid endpoint URL: {err}"))?;

    if has_credentials {
        let Some(bound) = bound_scope else {
            bail!(
                "Credentials are present without a bound endpoint scope for {}://{}:{}{}",
                current.scheme,
                current.host,
                current.port,
                current.path_prefix
            );
        };
        if !bound.matches(&current) {
            bail!(
                "Credential endpoint scope mismatch: expected {}://{}:{}{}, got {}://{}:{}{}",
                bound.scheme,
                bound.host,
                bound.port,
                bound.path_prefix,
                current.scheme,
                current.host,
                current.port,
                current.path_prefix
            );
        }
    }

    Ok(current)
}

/// 判断目标 URL 是否为非环回明文 `http://` 地址（用于 UI 展示明文凭据传输警示）。
pub fn is_insecure_non_loopback_http(url: &str) -> bool {
    CredentialEndpointScope::from_url(url)
        .is_ok_and(|scope| scope.scheme == "http" && !scope.is_loopback())
}

/// 校验证明具体请求路径仍在已确认的 `bound_scope` 前缀范围之内（同 scheme/host/port 且路径不越界）。
fn verify_request_url_within_scope(
    request_url: &str,
    bound_scope: Option<&CredentialEndpointScope>,
    has_credentials: bool,
) -> Result<CredentialEndpointScope> {
    let current = CredentialEndpointScope::from_url(request_url)
        .map_err(|err| anyhow!("Invalid request URL: {err}"))?;

    if has_credentials {
        let Some(bound) = bound_scope else {
            bail!("Credentials cannot be sent without a bound CredentialEndpointScope");
        };
        let path_allowed = if bound.path_prefix == "/" {
            current.path_prefix.starts_with('/')
        } else {
            current.path_prefix == bound.path_prefix
                || current
                    .path_prefix
                    .strip_prefix(&bound.path_prefix)
                    .is_some_and(|rest| rest.starts_with('/'))
        };
        if current.scheme != bound.scheme
            || current.host != bound.host
            || current.port != bound.port
            || !path_allowed
        {
            bail!(
                "Request target {}://{}:{}{} escapes bound credential scope {}://{}:{}{}",
                current.scheme,
                current.host,
                current.port,
                current.path_prefix,
                bound.scheme,
                bound.host,
                bound.port,
                bound.path_prefix
            );
        }
    }

    Ok(current)
}

/// 发起 HTTP 请求的公共参数。
#[derive(Debug, Clone)]
pub struct HttpRequest {
    pub method: Method,
    pub url: String,
    pub headers: HeaderMap,
    pub body: Bytes,
    pub timeout: Duration,
    pub bound_scope: Option<CredentialEndpointScope>,
    pub has_credentials: bool,
}

/// 缓冲响应结果。
#[derive(Debug, Clone)]
pub struct BufferedHttpResponse {
    pub status: StatusCode,
    pub headers: HeaderMap,
    pub body: Bytes,
}

/// 流式 HTTP 响应回调事件（先派发 `Head`，再逐帧派发 `Data`）。
pub enum HttpStreamEvent<'a> {
    Head {
        status: StatusCode,
        headers: &'a HeaderMap,
    },
    Data(Bytes),
}

/// 发起 HTTP 请求并以流式回调依次派发响应头与响应体分片，严格遵循取消令牌、总超时、禁止 `3xx` 重定向与 `8 MiB` 体上限。
pub fn execute_streaming<F>(
    request: HttpRequest,
    cancel: &AtomicBool,
    mut on_event: F,
) -> Result<(StatusCode, HeaderMap)>
where
    F: FnMut(HttpStreamEvent<'_>) -> Result<()> + Send,
{
    if cancel.load(Ordering::Acquire) {
        bail!("request cancelled");
    }

    let has_auth_header = request.headers.keys().any(|name| {
        let lower = name.as_str().to_ascii_lowercase();
        lower == "authorization" || lower == "x-api-key" || lower == "api-key"
    });
    let effective_credentials = request.has_credentials || has_auth_header;
    verify_request_url_within_scope(
        &request.url,
        request.bound_scope.as_ref(),
        effective_credentials,
    )?;

    let client = shared_client()?;
    let method = request.method;
    let uri: http::Uri = request
        .url
        .parse()
        .with_context(|| format!("Invalid HTTP URI: {}", request.url))?;
    let mut builder = http::Request::builder().method(method).uri(uri);
    for (name, value) in &request.headers {
        builder = builder.header(name, value);
    }
    let hyper_req = builder
        .body(Full::new(request.body))
        .context("Failed to construct HTTP request")?;

    let timeout = request.timeout;
    let deadline = tokio::time::Instant::now() + timeout;

    block_on_shared(async move {
        let response = await_cancellable(client.request(hyper_req), deadline, cancel)
            .await?
            .map_err(|err| anyhow!("HTTP transport error: {err}"))?;

        let status = response.status();
        let headers = response.headers().clone();

        if status.is_redirection() {
            bail!(
                "HTTP redirect ({}) is rejected to prevent cross-origin credential leakage",
                status.as_u16()
            );
        }

        on_event(HttpStreamEvent::Head {
            status,
            headers: &headers,
        })?;

        let mut body: Incoming = response.into_body();
        let mut total_bytes: usize = 0;

        loop {
            let next_frame = await_cancellable(body.frame(), deadline, cancel).await?;
            let Some(frame_res) = next_frame else {
                break;
            };
            let frame = frame_res.map_err(|err| anyhow!("HTTP body stream error: {err}"))?;
            if let Ok(data) = frame.into_data() {
                total_bytes = total_bytes
                    .checked_add(data.len())
                    .ok_or_else(|| anyhow!("HTTP response size overflow"))?;
                if total_bytes > MAX_RESPONSE_BYTES {
                    bail!("HTTP response exceeded {} byte limit", MAX_RESPONSE_BYTES);
                }
                if !data.is_empty() {
                    on_event(HttpStreamEvent::Data(data))?;
                }
            }
        }

        Ok((status, headers))
    })
}

/// 发起 HTTP 请求并完整缓冲响应体（受 `8 MiB` 硬上限保护）。
pub fn execute_buffered(request: HttpRequest, cancel: &AtomicBool) -> Result<BufferedHttpResponse> {
    let mut chunks = Vec::new();
    let (status, headers) = execute_streaming(request, cancel, |event| {
        if let HttpStreamEvent::Data(chunk) = event {
            chunks.extend_from_slice(&chunk);
        }
        Ok(())
    })?;
    Ok(BufferedHttpResponse {
        status,
        headers,
        body: Bytes::from(chunks),
    })
}

/// 写入标准 `Authorization: Bearer <token>` 请求头（拒绝包含控制字符的非法令牌）。
pub fn insert_bearer_header(headers: &mut HeaderMap, token: &str) -> Result<()> {
    let trimmed = token.trim();
    if trimmed.is_empty() {
        return Ok(());
    }
    let raw = format!("Bearer {trimmed}");
    let val = HeaderValue::from_str(&raw)
        .map_err(|_| anyhow!("Credential contains invalid HTTP header characters"))?;
    headers.insert(http::header::AUTHORIZATION, val);
    Ok(())
}

async fn await_cancellable<F, T>(
    fut: F,
    deadline: tokio::time::Instant,
    cancel: &AtomicBool,
) -> Result<T>
where
    F: Future<Output = T>,
{
    tokio::pin!(fut);
    loop {
        if cancel.load(Ordering::Acquire) {
            bail!("request cancelled");
        }
        let now = tokio::time::Instant::now();
        let Some(remaining) = deadline.checked_duration_since(now) else {
            bail!("request timed out");
        };
        let step = remaining.min(Duration::from_millis(25));
        let mut sleeper = std::pin::pin!(tokio::time::sleep(step));
        let outcome = std::future::poll_fn(|cx| {
            if let std::task::Poll::Ready(val) = fut.as_mut().poll(cx) {
                return std::task::Poll::Ready(Some(val));
            }
            if sleeper.as_mut().poll(cx).is_ready() {
                return std::task::Poll::Ready(None);
            }
            std::task::Poll::Pending
        })
        .await;
        if let Some(val) = outcome {
            return Ok(val);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn verify_endpoint_scope_rejects_missing_or_mismatched_scope_when_credentials_present() {
        let bound = CredentialEndpointScope::from_url("https://api.example.com/v1").unwrap();

        assert!(verify_endpoint_scope("https://api.example.com/v1", Some(&bound), true).is_ok());
        assert!(verify_endpoint_scope("https://api.example.com/v1", None, true).is_err());
        assert!(verify_endpoint_scope("https://api.example.com/v1", None, false).is_ok());

        for altered in [
            "http://api.example.com/v1",
            "https://other.example.com/v1",
            "https://api.example.com:8443/v1",
            "https://api.example.com/v2",
        ] {
            assert!(
                verify_endpoint_scope(altered, Some(&bound), true).is_err(),
                "altered URL {altered} should fail scope check"
            );
        }
    }

    #[test]
    fn insecure_non_loopback_http_detection() {
        assert!(is_insecure_non_loopback_http("http://192.168.1.50:8080/v1"));
        assert!(is_insecure_non_loopback_http("http://api.example.com/v1"));
        assert!(!is_insecure_non_loopback_http("http://127.0.0.1:8080/v1"));
        assert!(!is_insecure_non_loopback_http("http://localhost:11434/v1"));
        assert!(!is_insecure_non_loopback_http("http://[::1]:11434/v1"));
        assert!(!is_insecure_non_loopback_http("https://api.example.com/v1"));
    }
}
