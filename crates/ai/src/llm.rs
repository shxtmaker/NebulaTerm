//! OpenAI 兼容 LLM 客户端引擎（SSE 流式 + Tool Calling + 结构化 JSON 容错提取 + 接收端强绑定）。
//!
//! 安全边界：
//! - 发包前调用 [`crate::http_client::verify_endpoint_scope`] 强制核验 `LlmConfig::base_url`
//!   与 `api_key_bound_scope` 严格匹配；
//! - 通过 [`crate::http_client`] 禁用跨源重定向，防止 `Authorization: Bearer` 凭据泄露；
//! - 对 SSE 单行施加 `1 MiB` 硬上限、对总响应体施加 `8 MiB` 硬上限，并全程响应 `AtomicBool` 取消令牌；
//! - 对畸形 SSE、超长行或缺少 `[DONE]` 与 `finish_reason` 的截断流执行 fail-closed 报错。

use crate::http_client::{
    HttpRequest, HttpStreamEvent, execute_buffered, execute_streaming, insert_bearer_header,
    is_insecure_non_loopback_http, verify_endpoint_scope,
};
use crate::redact_context;
use anyhow::{Context, Result, anyhow, bail};
use bytes::Bytes;
use core_model::{CredentialEndpointScope, LlmConfig};
use http::{HeaderMap, HeaderValue, Method, StatusCode};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::fmt;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};
use zeroize::Zeroizing;

/// 单行 SSE 数据的硬上限（1 MiB）。
pub const MAX_SSE_LINE_BYTES: usize = 1024 * 1024;
const MAX_ERROR_BODY_BYTES: usize = 64 * 1024;

/// 对话消息角色。
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum ChatRole {
    System,
    User,
    Assistant,
    Tool,
}

/// 模型返回的单个工具调用请求。
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ToolCall {
    pub id: String,
    pub name: String,
    pub arguments: String,
}

/// 提供给模型的函数工具定义。
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct ToolDefinition {
    pub name: String,
    pub description: String,
    pub parameters: serde_json::Value,
}

/// 对话上下文单条消息。
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ChatMessage {
    pub role: ChatRole,
    pub content: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub tool_calls: Vec<ToolCall>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tool_call_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
}

impl ChatMessage {
    pub fn system(content: impl Into<String>) -> Self {
        Self {
            role: ChatRole::System,
            content: content.into(),
            tool_calls: Vec::new(),
            tool_call_id: None,
            name: None,
        }
    }

    pub fn user(content: impl Into<String>) -> Self {
        Self {
            role: ChatRole::User,
            content: content.into(),
            tool_calls: Vec::new(),
            tool_call_id: None,
            name: None,
        }
    }

    pub fn assistant(content: impl Into<String>) -> Self {
        Self {
            role: ChatRole::Assistant,
            content: content.into(),
            tool_calls: Vec::new(),
            tool_call_id: None,
            name: None,
        }
    }

    pub fn assistant_with_tool_calls(
        content: impl Into<String>,
        tool_calls: Vec<ToolCall>,
    ) -> Self {
        Self {
            role: ChatRole::Assistant,
            content: content.into(),
            tool_calls,
            tool_call_id: None,
            name: None,
        }
    }

    pub fn tool_result(
        tool_call_id: impl Into<String>,
        name: Option<String>,
        content: impl Into<String>,
    ) -> Self {
        Self {
            role: ChatRole::Tool,
            content: content.into(),
            tool_calls: Vec::new(),
            tool_call_id: Some(tool_call_id.into()),
            name,
        }
    }
}

/// 发起 OpenAI 兼容 `/chat/completions` 请求的参数。
#[derive(Clone)]
pub struct LlmChatRequest {
    pub config: LlmConfig,
    pub api_key: Option<Zeroizing<String>>,
    pub model_override: Option<String>,
    pub messages: Vec<ChatMessage>,
    pub tools: Vec<ToolDefinition>,
    pub temperature: Option<f32>,
    pub max_tokens: Option<u32>,
    /// 可选单次请求超时收紧（上限仍不超过 `config.timeout_secs`）。
    pub timeout_override: Option<Duration>,
}

impl fmt::Debug for LlmChatRequest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("LlmChatRequest")
            .field("config", &self.config)
            .field("api_key", &self.api_key.as_ref().map(|_| "[REDACTED]"))
            .field("model_override", &self.model_override)
            .field("messages_len", &self.messages.len())
            .field("tools_len", &self.tools.len())
            .field("temperature", &self.temperature)
            .field("max_tokens", &self.max_tokens)
            .field("timeout_override", &self.timeout_override)
            .finish()
    }
}

impl LlmChatRequest {
    pub fn new(config: LlmConfig, messages: Vec<ChatMessage>) -> Self {
        Self {
            config,
            api_key: None,
            model_override: None,
            messages,
            tools: Vec::new(),
            temperature: None,
            max_tokens: None,
            timeout_override: None,
        }
    }
}

/// 流式补全过程中向上层派发的增量事件。
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LlmStreamEvent {
    TextDelta(String),
    ToolCallDelta {
        index: usize,
        id: Option<String>,
        name: Option<String>,
        arguments_delta: String,
    },
}

/// Token 用量统计。
#[derive(Debug, Clone, Copy, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct LlmUsage {
    pub prompt_tokens: u64,
    pub completion_tokens: u64,
    pub total_tokens: u64,
}

/// 完整 LLM 对话补全响应。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LlmResponse {
    pub content: String,
    pub tool_calls: Vec<ToolCall>,
    pub finish_reason: Option<String>,
    pub usage: Option<LlmUsage>,
    pub model: Option<String>,
}

/// 连接探测（`GET <base_url>/models`）结果。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LlmProbeResult {
    pub status_code: u16,
    pub model_count: Option<usize>,
    pub model_ids: Vec<String>,
    pub latency_ms: u128,
    pub insecure_http_warning: bool,
}

/// 规范化构造 OpenAI 兼容 `/chat/completions` 接口 URL。
pub fn build_chat_completions_url(base_url: &str) -> Result<String> {
    let normalized = normalize_base_url(base_url)?;
    if normalized.ends_with("/chat/completions") {
        Ok(normalized)
    } else {
        Ok(format!("{normalized}/chat/completions"))
    }
}

/// 规范化构造 OpenAI 兼容 `/models` 接口 URL。
pub fn build_models_url(base_url: &str) -> Result<String> {
    let normalized = normalize_base_url(base_url)?;
    if normalized.ends_with("/models") {
        Ok(normalized)
    } else if let Some(prefix) = normalized.strip_suffix("/chat/completions") {
        Ok(format!("{prefix}/models"))
    } else {
        Ok(format!("{normalized}/models"))
    }
}

fn normalize_base_url(base_url: &str) -> Result<String> {
    CredentialEndpointScope::from_url(base_url)
        .map_err(|err| anyhow!("Invalid LLM base URL: {err}"))?;
    let trimmed = base_url.trim();
    if trimmed.contains(['?', '#']) {
        bail!("LLM base URL must not contain query (?) or fragment (#) components");
    }
    Ok(trimmed.trim_end_matches('/').to_string())
}

/// 在发起任何 LLM 网络请求前校验配置与 API Key 绑定接收端 Scope。
pub fn validate_request_credentials(
    config: &LlmConfig,
    api_key: Option<&Zeroizing<String>>,
) -> Result<CredentialEndpointScope> {
    let has_key = api_key.is_some_and(|k| !k.trim().is_empty());
    let has_credentials = has_key || config.has_saved_api_key;
    let scope = verify_endpoint_scope(
        &config.base_url,
        config.api_key_bound_scope.as_ref(),
        has_credentials,
    )?;
    if config.has_saved_api_key && !has_key {
        bail!("Saved API key is missing for configured LLM endpoint");
    }
    Ok(scope)
}

/// 发起 OpenAI 兼容流式对话补全（支持 SSE 流式与 `application/json` 回退）。
pub fn stream_chat_completion<F>(
    request: &LlmChatRequest,
    cancel: &AtomicBool,
    on_event: F,
) -> Result<LlmResponse>
where
    F: FnMut(LlmStreamEvent) + Send,
{
    if cancel.load(Ordering::Acquire) {
        bail!("LLM request cancelled");
    }

    request
        .config
        .validate()
        .map_err(|err| anyhow!("Invalid LLM configuration: {err}"))?;

    let model = request
        .model_override
        .as_deref()
        .unwrap_or(&request.config.model)
        .trim();
    if model.is_empty() || model.chars().any(char::is_control) {
        bail!("LLM model name is required and cannot contain control characters");
    }
    if request.messages.is_empty() {
        bail!("LLM request requires at least one message");
    }

    let bound_scope = validate_request_credentials(&request.config, request.api_key.as_ref())?;
    let url = build_chat_completions_url(&request.config.base_url)?;
    let has_key = request
        .api_key
        .as_ref()
        .is_some_and(|k| !k.trim().is_empty());

    let wire_payload = build_chat_request_body(request, model)?;

    let mut headers = HeaderMap::new();
    headers.insert(
        http::header::CONTENT_TYPE,
        HeaderValue::from_static("application/json"),
    );
    headers.insert(
        http::header::ACCEPT,
        HeaderValue::from_static("text/event-stream, application/json"),
    );
    if let Some(api_key) = request.api_key.as_ref() {
        insert_bearer_header(&mut headers, api_key)?;
    }

    let config_timeout = Duration::from_secs(request.config.timeout_secs);
    let timeout = request
        .timeout_override
        .map_or(config_timeout, |ov| ov.min(config_timeout));

    let http_req = HttpRequest {
        method: Method::POST,
        url,
        headers,
        body: Bytes::from(wire_payload),
        timeout,
        bound_scope: Some(bound_scope),
        has_credentials: has_key,
    };

    let mut state = StreamDecoderState::new(on_event);
    let (status, _) = execute_streaming(http_req, cancel, |event| match event {
        HttpStreamEvent::Head { status, headers } => {
            state.on_headers(status, headers);
            Ok(())
        }
        HttpStreamEvent::Data(chunk) => state.on_chunk(chunk),
    })?;

    state.finish(status)
}

/// 探测 LLM 端点可用性（发送 `GET <base_url>/models` 并解析模型列表与延迟）。
pub fn probe_connection(
    config: &LlmConfig,
    api_key: Option<&Zeroizing<String>>,
    cancel: &AtomicBool,
) -> Result<LlmProbeResult> {
    if cancel.load(Ordering::Acquire) {
        bail!("LLM probe cancelled");
    }

    if !config.base_url.trim().is_empty() {
        CredentialEndpointScope::from_url(&config.base_url)
            .map_err(|err| anyhow!("Invalid LLM base URL: {err}"))?;
    } else {
        bail!("LLM base URL is required");
    }
    if !(5..=300).contains(&config.timeout_secs) {
        bail!("LLM timeout must be between 5 and 300 seconds");
    }

    let bound_scope = validate_request_credentials(config, api_key)?;
    let url = build_models_url(&config.base_url)?;
    let has_key = api_key.is_some_and(|k| !k.trim().is_empty());
    let insecure_http_warning = is_insecure_non_loopback_http(&config.base_url);

    let mut headers = HeaderMap::new();
    headers.insert(
        http::header::ACCEPT,
        HeaderValue::from_static("application/json"),
    );
    if let Some(key) = api_key {
        insert_bearer_header(&mut headers, key)?;
    }

    let started = Instant::now();
    let resp = execute_buffered(
        HttpRequest {
            method: Method::GET,
            url,
            headers,
            body: Bytes::new(),
            timeout: Duration::from_secs(config.timeout_secs),
            bound_scope: Some(bound_scope),
            has_credentials: has_key,
        },
        cancel,
    )?;
    let latency_ms = started.elapsed().as_millis();

    if !resp.status.is_success() {
        let preview = redact_error_body(&resp.body);
        bail!("LLM probe HTTP {}: {}", resp.status.as_u16(), preview);
    }

    let json: serde_json::Value =
        serde_json::from_slice(&resp.body).context("Invalid JSON returned from /models")?;
    let model_ids = extract_model_ids(&json);
    let model_count = if json.get("data").is_some_and(serde_json::Value::is_array)
        || json.get("models").is_some_and(serde_json::Value::is_array)
        || json.is_array()
    {
        Some(model_ids.len())
    } else {
        None
    };

    Ok(LlmProbeResult {
        status_code: resp.status.as_u16(),
        model_count,
        model_ids,
        latency_ms,
        insecure_http_warning,
    })
}

/// 从 LLM 文本输出中容错提取结构化 JSON（依次尝试：直接解析 → ` ```json ` / ` ``` ` 代码块 → 均衡括号扫描）。
pub fn extract_structured_json(text: &str) -> Result<serde_json::Value> {
    let trimmed = text.trim();
    if trimmed.is_empty() {
        bail!("Cannot extract structured JSON from empty text");
    }

    if let Ok(val) = serde_json::from_str::<serde_json::Value>(trimmed) {
        return Ok(val);
    }

    // 优先提取 ```json 围栏块，再尝试任意 ``` 围栏块
    let mut generic_blocks = Vec::new();
    for (lang, body) in collect_fenced_blocks(trimmed) {
        if lang.eq_ignore_ascii_case("json") {
            if let Ok(val) = serde_json::from_str::<serde_json::Value>(body.trim()) {
                return Ok(val);
            }
        } else {
            generic_blocks.push(body);
        }
    }
    for body in generic_blocks {
        if let Ok(val) = serde_json::from_str::<serde_json::Value>(body.trim()) {
            return Ok(val);
        }
    }

    // 均衡大括号 / 中括号扫描（正确跳过 JSON 字符串字面量内部的括号）
    if let Some(val) = extract_balanced_json_fragment(trimmed) {
        return Ok(val);
    }

    bail!("Failed to extract valid structured JSON from LLM response")
}

fn collect_fenced_blocks(text: &str) -> Vec<(&str, &str)> {
    let mut blocks = Vec::new();
    let mut search_from = 0usize;
    while let Some(rel_start) = text[search_from..].find("```") {
        let fence_start = search_from + rel_start;
        let after_fence = fence_start + 3;
        let Some(nl_rel) = text[after_fence..].find('\n') else {
            break;
        };
        let lang = text[after_fence..after_fence + nl_rel].trim();
        let body_start = after_fence + nl_rel + 1;
        let Some(close_rel) = text[body_start..].find("```") else {
            break;
        };
        let body_end = body_start + close_rel;
        blocks.push((lang, &text[body_start..body_end]));
        search_from = body_end + 3;
    }
    blocks
}

fn extract_balanced_json_fragment(text: &str) -> Option<serde_json::Value> {
    let bytes = text.as_bytes();
    let mut start = 0usize;
    while start < bytes.len() {
        let open = bytes[start];
        if open != b'{' && open != b'[' {
            start += 1;
            continue;
        }
        let mut stack = vec![open];
        let mut in_string = false;
        let mut escaped = false;
        let mut i = start + 1;
        while i < bytes.len() {
            let b = bytes[i];
            if in_string {
                if escaped {
                    escaped = false;
                } else if b == b'\\' {
                    escaped = true;
                } else if b == b'"' {
                    in_string = false;
                }
                i += 1;
                continue;
            }
            match b {
                b'"' => in_string = true,
                b'{' | b'[' => stack.push(b),
                b'}' => {
                    if stack.last() == Some(&b'{') {
                        stack.pop();
                        if stack.is_empty() {
                            if let Some(slice) = text.get(start..=i)
                                && let Ok(val) = serde_json::from_str::<serde_json::Value>(slice)
                            {
                                return Some(val);
                            }
                            break;
                        }
                    } else {
                        break;
                    }
                }
                b']' => {
                    if stack.last() == Some(&b'[') {
                        stack.pop();
                        if stack.is_empty() {
                            if let Some(slice) = text.get(start..=i)
                                && let Ok(val) = serde_json::from_str::<serde_json::Value>(slice)
                            {
                                return Some(val);
                            }
                            break;
                        }
                    } else {
                        break;
                    }
                }
                _ => {}
            }
            i += 1;
        }
        start += 1;
    }
    None
}

fn extract_model_ids(json: &serde_json::Value) -> Vec<String> {
    let mut ids = Vec::new();
    let items = json
        .get("data")
        .and_then(serde_json::Value::as_array)
        .or_else(|| json.get("models").and_then(serde_json::Value::as_array))
        .or_else(|| json.as_array());
    if let Some(arr) = items {
        for item in arr {
            if let Some(id) = item
                .get("id")
                .or_else(|| item.get("name"))
                .and_then(serde_json::Value::as_str)
            {
                ids.push(id.to_string());
            } else if let Some(s) = item.as_str() {
                ids.push(s.to_string());
            }
        }
    }
    ids
}

fn redact_error_body(bytes: &[u8]) -> String {
    let limit = bytes.len().min(MAX_ERROR_BODY_BYTES);
    let raw = String::from_utf8_lossy(&bytes[..limit]);
    let redacted = redact_context(raw.trim());
    if redacted.is_empty() {
        "(empty error response)".to_string()
    } else {
        redacted
    }
}

// --- OpenAI Wire 序列化/反序列化 ---

#[derive(Serialize)]
struct WireChatRequest<'a> {
    model: &'a str,
    messages: Vec<WireMessage<'a>>,
    stream: bool,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    tools: Vec<WireToolDefinition<'a>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    temperature: Option<f32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    max_tokens: Option<u32>,
}

#[derive(Serialize)]
struct WireMessage<'a> {
    role: ChatRole,
    #[serde(skip_serializing_if = "Option::is_none")]
    content: Option<&'a str>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    tool_calls: Vec<WireToolCall<'a>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    tool_call_id: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    name: Option<&'a str>,
}

#[derive(Serialize)]
struct WireToolCall<'a> {
    id: &'a str,
    #[serde(rename = "type")]
    kind: &'static str,
    function: WireToolCallFunction<'a>,
}

#[derive(Serialize)]
struct WireToolCallFunction<'a> {
    name: &'a str,
    arguments: &'a str,
}

#[derive(Serialize)]
struct WireToolDefinition<'a> {
    #[serde(rename = "type")]
    kind: &'static str,
    function: WireToolFunction<'a>,
}

#[derive(Serialize)]
struct WireToolFunction<'a> {
    name: &'a str,
    description: &'a str,
    parameters: &'a serde_json::Value,
}

fn build_chat_request_body(request: &LlmChatRequest, model: &str) -> Result<Vec<u8>> {
    let messages = request
        .messages
        .iter()
        .map(|msg| {
            let content = if msg.role == ChatRole::Assistant
                && msg.content.is_empty()
                && !msg.tool_calls.is_empty()
            {
                None
            } else {
                Some(msg.content.as_str())
            };
            let tool_calls = msg
                .tool_calls
                .iter()
                .map(|tc| WireToolCall {
                    id: tc.id.as_str(),
                    kind: "function",
                    function: WireToolCallFunction {
                        name: tc.name.as_str(),
                        arguments: tc.arguments.as_str(),
                    },
                })
                .collect();
            WireMessage {
                role: msg.role,
                content,
                tool_calls,
                tool_call_id: msg.tool_call_id.as_deref(),
                name: msg.name.as_deref(),
            }
        })
        .collect();

    let tools = request
        .tools
        .iter()
        .map(|tool| WireToolDefinition {
            kind: "function",
            function: WireToolFunction {
                name: tool.name.as_str(),
                description: tool.description.as_str(),
                parameters: &tool.parameters,
            },
        })
        .collect();

    let wire = WireChatRequest {
        model,
        messages,
        stream: true,
        tools,
        temperature: request.temperature,
        max_tokens: request.max_tokens,
    };

    serde_json::to_vec(&wire).context("Failed to serialize LLM chat completion request")
}

#[derive(Deserialize)]
struct WireSseChunk {
    #[serde(default)]
    model: Option<String>,
    #[serde(default)]
    choices: Vec<WireSseChoice>,
    #[serde(default)]
    usage: Option<LlmUsage>,
    #[serde(default)]
    error: Option<serde_json::Value>,
}

#[derive(Deserialize)]
struct WireSseChoice {
    #[serde(default)]
    delta: WireSseDelta,
    #[serde(default)]
    finish_reason: Option<String>,
}

#[derive(Default, Deserialize)]
struct WireSseDelta {
    #[serde(default)]
    content: Option<String>,
    #[serde(default)]
    tool_calls: Vec<WireSseToolCallDelta>,
}

#[derive(Deserialize)]
struct WireSseToolCallDelta {
    #[serde(default)]
    index: usize,
    #[serde(default)]
    id: Option<String>,
    #[serde(default)]
    function: Option<WireSseFunctionDelta>,
}

#[derive(Deserialize)]
struct WireSseFunctionDelta {
    #[serde(default)]
    name: Option<String>,
    #[serde(default)]
    arguments: Option<String>,
}

#[derive(Deserialize)]
struct WireJsonCompletion {
    #[serde(default)]
    model: Option<String>,
    #[serde(default)]
    choices: Vec<WireJsonChoice>,
    #[serde(default)]
    usage: Option<LlmUsage>,
    #[serde(default)]
    error: Option<serde_json::Value>,
}

#[derive(Deserialize)]
struct WireJsonChoice {
    message: WireJsonMessage,
    #[serde(default)]
    finish_reason: Option<String>,
}

#[derive(Deserialize)]
struct WireJsonMessage {
    #[serde(default)]
    content: Option<String>,
    #[serde(default)]
    tool_calls: Vec<WireJsonToolCall>,
}

#[derive(Deserialize)]
struct WireJsonToolCall {
    #[serde(default)]
    id: String,
    function: WireJsonToolFunction,
}

#[derive(Deserialize)]
struct WireJsonToolFunction {
    name: String,
    #[serde(default)]
    arguments: String,
}

// --- 流式解码状态机 ---

#[derive(Default)]
struct ToolCallAccumulator {
    id: String,
    name: String,
    arguments: String,
}

enum DecodeMode {
    Unset,
    ErrorBody(Vec<u8>),
    AutoDetect(Vec<u8>),
    Sse,
    Json(Vec<u8>),
}

struct StreamDecoderState<F> {
    mode: DecodeMode,
    on_event: F,
    line_buf: Vec<u8>,
    event_data: String,
    saw_done: bool,
    content: String,
    tool_calls: BTreeMap<usize, ToolCallAccumulator>,
    finish_reason: Option<String>,
    usage: Option<LlmUsage>,
    model: Option<String>,
}

impl<F: FnMut(LlmStreamEvent)> StreamDecoderState<F> {
    fn new(on_event: F) -> Self {
        Self {
            mode: DecodeMode::Unset,
            on_event,
            line_buf: Vec::new(),
            event_data: String::new(),
            saw_done: false,
            content: String::new(),
            tool_calls: BTreeMap::new(),
            finish_reason: None,
            usage: None,
            model: None,
        }
    }

    fn on_headers(&mut self, status: StatusCode, headers: &HeaderMap) {
        if !status.is_success() {
            self.mode = DecodeMode::ErrorBody(Vec::new());
            return;
        }
        let ct = headers
            .get(http::header::CONTENT_TYPE)
            .and_then(|v| v.to_str().ok())
            .map(str::to_ascii_lowercase);
        match ct {
            Some(c) if c.contains("text/event-stream") => self.mode = DecodeMode::Sse,
            Some(c) if c.contains("application/json") => self.mode = DecodeMode::Json(Vec::new()),
            _ => self.mode = DecodeMode::AutoDetect(Vec::new()),
        }
    }

    fn on_chunk(&mut self, chunk: Bytes) -> Result<()> {
        match &mut self.mode {
            DecodeMode::ErrorBody(buf) => {
                let remaining = MAX_ERROR_BODY_BYTES.saturating_sub(buf.len());
                if remaining > 0 {
                    let take = chunk.len().min(remaining);
                    buf.extend_from_slice(&chunk[..take]);
                }
                Ok(())
            }
            DecodeMode::Json(buf) => {
                buf.extend_from_slice(&chunk);
                Ok(())
            }
            DecodeMode::Sse => self.feed_sse_bytes(&chunk),
            DecodeMode::AutoDetect(buf) => {
                buf.extend_from_slice(&chunk);
                let trimmed_start = buf.iter().position(|b| !b.is_ascii_whitespace());
                if let Some(pos) = trimmed_start {
                    let slice = &buf[pos..];
                    if slice.starts_with(b"data:")
                        || slice.starts_with(b":")
                        || slice.starts_with(b"event:")
                    {
                        let buffered = std::mem::take(buf);
                        self.mode = DecodeMode::Sse;
                        self.feed_sse_bytes(&buffered)?;
                    } else if slice.starts_with(b"{") || slice.starts_with(b"[") || buf.len() > 32 {
                        let buffered = std::mem::take(buf);
                        self.mode = DecodeMode::Json(buffered);
                    }
                }
                Ok(())
            }
            DecodeMode::Unset => bail!("HTTP response chunks arrived before headers"),
        }
    }

    fn feed_sse_bytes(&mut self, bytes: &[u8]) -> Result<()> {
        for &b in bytes {
            if b == b'\n' {
                if self.line_buf.ends_with(b"\r") {
                    self.line_buf.pop();
                }
                let raw_line = std::mem::take(&mut self.line_buf);
                let line = String::from_utf8(raw_line)
                    .map_err(|_| anyhow!("Malformed SSE stream: invalid UTF-8 line"))?;
                self.process_sse_line(&line)?;
            } else {
                if self.line_buf.len() >= MAX_SSE_LINE_BYTES {
                    bail!("SSE line exceeded {} byte limit", MAX_SSE_LINE_BYTES);
                }
                self.line_buf.push(b);
            }
        }
        Ok(())
    }

    fn process_sse_line(&mut self, line: &str) -> Result<()> {
        if line.is_empty() {
            return self.dispatch_sse_event();
        }
        if line.starts_with(':') {
            return Ok(());
        }
        if let Some(rest) = line.strip_prefix("data:") {
            let payload = rest.strip_prefix(' ').unwrap_or(rest);
            if !self.event_data.is_empty() {
                self.event_data.push('\n');
            }
            self.event_data.push_str(payload);
        }
        Ok(())
    }

    fn dispatch_sse_event(&mut self) -> Result<()> {
        if self.event_data.is_empty() {
            return Ok(());
        }
        let payload = std::mem::take(&mut self.event_data);
        let trimmed = payload.trim();
        if trimmed == "[DONE]" {
            self.saw_done = true;
            return Ok(());
        }

        let chunk: WireSseChunk = serde_json::from_str(trimmed)
            .with_context(|| format!("Malformed SSE JSON chunk: {}", redact_context(trimmed)))?;
        if let Some(err_val) = chunk.error {
            let msg = redact_context(&err_val.to_string());
            bail!("LLM stream returned error payload: {msg}");
        }
        if let Some(m) = chunk.model {
            self.model = Some(m);
        }
        if let Some(u) = chunk.usage {
            self.usage = Some(u);
        }
        for choice in chunk.choices {
            if let Some(reason) = choice.finish_reason {
                self.finish_reason = Some(reason);
            }
            if let Some(delta_text) = choice.delta.content
                && !delta_text.is_empty()
            {
                self.content.push_str(&delta_text);
                (self.on_event)(LlmStreamEvent::TextDelta(delta_text));
            }
            for tc_delta in choice.delta.tool_calls {
                let entry = self.tool_calls.entry(tc_delta.index).or_default();
                let emitted_id = tc_delta.id.filter(|id| !id.is_empty());
                if let Some(ref id) = emitted_id {
                    entry.id = id.clone();
                }
                let emitted_name = tc_delta
                    .function
                    .as_ref()
                    .and_then(|f| f.name.as_ref())
                    .filter(|n| !n.is_empty())
                    .cloned();
                if let Some(ref name) = emitted_name {
                    entry.name.push_str(name);
                }
                let args_delta = tc_delta
                    .function
                    .and_then(|f| f.arguments)
                    .unwrap_or_default();
                if !args_delta.is_empty() {
                    entry.arguments.push_str(&args_delta);
                }
                if emitted_id.is_some() || emitted_name.is_some() || !args_delta.is_empty() {
                    (self.on_event)(LlmStreamEvent::ToolCallDelta {
                        index: tc_delta.index,
                        id: emitted_id,
                        name: emitted_name,
                        arguments_delta: args_delta,
                    });
                }
            }
        }
        Ok(())
    }

    fn finish(mut self, status: StatusCode) -> Result<LlmResponse> {
        match std::mem::replace(&mut self.mode, DecodeMode::Unset) {
            DecodeMode::ErrorBody(buf) => {
                bail!("LLM HTTP {}: {}", status.as_u16(), redact_error_body(&buf));
            }
            DecodeMode::AutoDetect(buf) => {
                if buf.iter().all(|b| b.is_ascii_whitespace()) {
                    bail!("LLM returned empty response body");
                }
                self.parse_json_completion(&buf)
            }
            DecodeMode::Json(buf) => self.parse_json_completion(&buf),
            DecodeMode::Sse => {
                if !self.line_buf.is_empty() {
                    if self.line_buf.ends_with(b"\r") {
                        self.line_buf.pop();
                    }
                    let trailing = std::mem::take(&mut self.line_buf);
                    let line = String::from_utf8(trailing).map_err(|_| {
                        anyhow!("Malformed SSE stream: invalid UTF-8 trailing line")
                    })?;
                    self.process_sse_line(&line)?;
                }
                self.dispatch_sse_event()?;

                if !self.saw_done && self.finish_reason.is_none() {
                    bail!("Truncated SSE stream: missing [DONE] sentinel and finish_reason");
                }

                let tool_calls = self
                    .tool_calls
                    .into_iter()
                    .map(|(idx, acc)| ToolCall {
                        id: if acc.id.is_empty() {
                            format!("call_{idx}")
                        } else {
                            acc.id
                        },
                        name: acc.name,
                        arguments: acc.arguments,
                    })
                    .collect();

                Ok(LlmResponse {
                    content: self.content,
                    tool_calls,
                    finish_reason: self.finish_reason,
                    usage: self.usage,
                    model: self.model,
                })
            }
            DecodeMode::Unset => bail!("LLM response missing headers"),
        }
    }

    fn parse_json_completion(mut self, buf: &[u8]) -> Result<LlmResponse> {
        let parsed: WireJsonCompletion = serde_json::from_slice(buf)
            .context("Failed to parse non-streaming LLM JSON completion response")?;
        if let Some(err_val) = parsed.error {
            bail!(
                "LLM error payload: {}",
                redact_context(&err_val.to_string())
            );
        }
        let Some(choice) = parsed.choices.into_iter().next() else {
            bail!("LLM JSON response contained no choices");
        };
        let content = choice.message.content.unwrap_or_default();
        if !content.is_empty() {
            (self.on_event)(LlmStreamEvent::TextDelta(content.clone()));
        }
        let mut tool_calls = Vec::with_capacity(choice.message.tool_calls.len());
        for (idx, tc) in choice.message.tool_calls.into_iter().enumerate() {
            let id = if tc.id.is_empty() {
                format!("call_{idx}")
            } else {
                tc.id
            };
            let name = tc.function.name;
            let arguments = tc.function.arguments;
            (self.on_event)(LlmStreamEvent::ToolCallDelta {
                index: idx,
                id: Some(id.clone()),
                name: Some(name.clone()),
                arguments_delta: arguments.clone(),
            });
            tool_calls.push(ToolCall {
                id,
                name,
                arguments,
            });
        }
        Ok(LlmResponse {
            content,
            tool_calls,
            finish_reason: choice.finish_reason,
            usage: parsed.usage,
            model: parsed.model,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::http_client;
    use std::sync::Arc;
    use std::sync::atomic::AtomicUsize;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    fn bind_mock_server<F, Fut>(
        handler: F,
    ) -> (
        String,
        Arc<AtomicUsize>,
        Arc<tokio::sync::Mutex<Vec<String>>>,
    )
    where
        F: Fn(String, tokio::net::TcpStream) -> Fut + Send + Sync + 'static,
        Fut: std::future::Future<Output = ()> + Send + 'static,
    {
        let hits = Arc::new(AtomicUsize::new(0));
        let captured = Arc::new(tokio::sync::Mutex::new(Vec::new()));
        let hits_clone = Arc::clone(&hits);
        let captured_clone = Arc::clone(&captured);
        let handler = Arc::new(handler);

        let addr = http_client::block_on_shared(async move {
            let listener = TcpListener::bind("127.0.0.1:0")
                .await
                .expect("bind loopback mock listener");
            let addr = listener.local_addr().expect("listener local addr");
            tokio::spawn(async move {
                while let Ok((mut stream, _)) = listener.accept().await {
                    hits_clone.fetch_add(1, Ordering::SeqCst);
                    let cap = Arc::clone(&captured_clone);
                    let h = Arc::clone(&handler);
                    tokio::spawn(async move {
                        let req_raw = read_http_request(&mut stream).await;
                        cap.lock().await.push(req_raw.clone());
                        h(req_raw, stream).await;
                    });
                }
            });
            addr
        });

        (
            format!("http://127.0.0.1:{}/v1", addr.port()),
            hits,
            captured,
        )
    }

    async fn read_http_request(stream: &mut tokio::net::TcpStream) -> String {
        let mut buf = Vec::new();
        let mut tmp = [0u8; 4096];
        let header_end;
        loop {
            match stream.read(&mut tmp).await {
                Ok(0) => return String::from_utf8_lossy(&buf).into_owned(),
                Ok(n) => {
                    buf.extend_from_slice(&tmp[..n]);
                    if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                        header_end = pos + 4;
                        break;
                    }
                }
                Err(_) => return String::from_utf8_lossy(&buf).into_owned(),
            }
        }
        let header_str = String::from_utf8_lossy(&buf[..header_end]).to_ascii_lowercase();
        let content_len = header_str
            .lines()
            .find_map(|line| {
                line.strip_prefix("content-length:")
                    .and_then(|v| v.trim().parse::<usize>().ok())
            })
            .unwrap_or(0);
        while buf.len() < header_end + content_len {
            match stream.read(&mut tmp).await {
                Ok(0) | Err(_) => break,
                Ok(n) => buf.extend_from_slice(&tmp[..n]),
            }
        }
        String::from_utf8_lossy(&buf).into_owned()
    }

    fn bound_config(base_url: &str) -> LlmConfig {
        let scope = CredentialEndpointScope::from_url(base_url).expect("valid mock url");
        LlmConfig {
            base_url: base_url.to_string(),
            model: "gpt-test".to_string(),
            has_saved_api_key: true,
            api_key_bound_scope: Some(scope),
            ..LlmConfig::default()
        }
    }

    #[test]
    fn url_builders_normalize_slashes_and_suffixes() {
        assert_eq!(
            build_chat_completions_url("https://api.example.com/v1/").unwrap(),
            "https://api.example.com/v1/chat/completions"
        );
        assert_eq!(
            build_chat_completions_url("https://api.example.com/v1/chat/completions").unwrap(),
            "https://api.example.com/v1/chat/completions"
        );
        assert_eq!(
            build_models_url("https://api.example.com/v1/").unwrap(),
            "https://api.example.com/v1/models"
        );
        assert_eq!(
            build_models_url("https://api.example.com/v1/chat/completions").unwrap(),
            "https://api.example.com/v1/models"
        );
        assert!(build_chat_completions_url("https://api.example.com/v1?x=1").is_err());
    }

    #[test]
    fn sse_streaming_text_with_split_utf8_usage_and_done() {
        let (base_url, hits, captured) = bind_mock_server(|_req, mut stream| async move {
            let headers =
                "HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nConnection: close\r\n\r\n";
            let _ = stream.write_all(headers.as_bytes()).await;

            // 将包含中文的多字节 UTF-8 事件切分在半个字符边界发送，验证逐行字节缓冲不会截断 UTF-8
            let event1 = b"data: {\"model\":\"gpt-test\",\"choices\":[{\"index\":0,\"delta\":{\"content\":\"\xE4\xBD\xA0\xE5\xA5\xBD \"}}]}\n\n";
            let split_at = event1.len() - 10;
            let _ = stream.write_all(&event1[..split_at]).await;
            let _ = stream.flush().await;
            tokio::time::sleep(Duration::from_millis(10)).await;
            let _ = stream.write_all(&event1[split_at..]).await;

            let event2 = b"data: {\"choices\":[{\"index\":0,\"delta\":{\"content\":\"NebulaTerm\"},\"finish_reason\":\"stop\"}]}\n\n";
            let _ = stream.write_all(event2).await;

            let event3 = b"data: {\"choices\":[],\"usage\":{\"prompt_tokens\":12,\"completion_tokens\":8,\"total_tokens\":20}}\n\ndata: [DONE]\n\n";
            let _ = stream.write_all(event3).await;
            let _ = stream.shutdown().await;
        });

        let mut req = LlmChatRequest::new(bound_config(&base_url), vec![ChatMessage::user("hi")]);
        req.api_key = Some(Zeroizing::new("sk-test-token-123456".to_string()));

        let cancel = AtomicBool::new(false);
        let mut events = Vec::new();
        let resp = stream_chat_completion(&req, &cancel, |ev| events.push(ev)).expect("sse ok");

        assert_eq!(hits.load(Ordering::SeqCst), 1);
        assert_eq!(resp.content, "你好 NebulaTerm");
        assert_eq!(resp.finish_reason.as_deref(), Some("stop"));
        assert_eq!(resp.model.as_deref(), Some("gpt-test"));
        assert_eq!(
            resp.usage,
            Some(LlmUsage {
                prompt_tokens: 12,
                completion_tokens: 8,
                total_tokens: 20,
            })
        );
        assert_eq!(
            events,
            vec![
                LlmStreamEvent::TextDelta("你好 ".to_string()),
                LlmStreamEvent::TextDelta("NebulaTerm".to_string()),
            ]
        );

        let raw_requests = http_client::block_on_shared(async { captured.lock().await.clone() });
        assert!(raw_requests[0].contains("POST /v1/chat/completions HTTP/1.1"));
        assert!(
            raw_requests[0]
                .to_ascii_lowercase()
                .contains("authorization: bearer sk-test-token-123456")
        );
    }

    #[test]
    fn sse_reassembles_interleaved_multi_tool_calls() {
        let (base_url, _, _) = bind_mock_server(|_req, mut stream| async move {
            let body = concat!(
                "HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nConnection: close\r\n\r\n",
                "data: {\"choices\":[{\"delta\":{\"tool_calls\":[{\"index\":0,\"id\":\"call_0\",\"type\":\"function\",\"function\":{\"name\":\"read_terminal_output\",\"arguments\":\"{\\\"lines\\\":\"}}]}}]}\n\n",
                "data: {\"choices\":[{\"delta\":{\"tool_calls\":[{\"index\":1,\"id\":\"call_1\",\"type\":\"function\",\"function\":{\"name\":\"list_hosts\",\"arguments\":\"{\"}}]}}]}\n\n",
                "data: {\"choices\":[{\"delta\":{\"tool_calls\":[{\"index\":0,\"function\":{\"arguments\":\"20}\"}},{\"index\":1,\"function\":{\"arguments\":\"}\"}}]}}]}\n\n",
                "data: {\"choices\":[{\"delta\":{},\"finish_reason\":\"tool_calls\"}]}\n\n",
                "data: [DONE]\n\n"
            );
            let _ = stream.write_all(body.as_bytes()).await;
            let _ = stream.shutdown().await;
        });

        let mut req =
            LlmChatRequest::new(bound_config(&base_url), vec![ChatMessage::user("check")]);
        req.api_key = Some(Zeroizing::new("sk-test-token-123456".to_string()));
        let cancel = AtomicBool::new(false);
        let mut events = Vec::new();
        let resp =
            stream_chat_completion(&req, &cancel, |ev| events.push(ev)).expect("tool calls ok");

        assert_eq!(resp.finish_reason.as_deref(), Some("tool_calls"));
        assert_eq!(
            resp.tool_calls,
            vec![
                ToolCall {
                    id: "call_0".to_string(),
                    name: "read_terminal_output".to_string(),
                    arguments: "{\"lines\":20}".to_string(),
                },
                ToolCall {
                    id: "call_1".to_string(),
                    name: "list_hosts".to_string(),
                    arguments: "{}".to_string(),
                },
            ]
        );
        assert!(events.iter().any(|e| matches!(
            e,
            LlmStreamEvent::ToolCallDelta { index: 1, name: Some(n), .. } if n == "list_hosts"
        )));
    }

    #[test]
    fn cancellation_token_aborts_in_flight_stream() {
        let (base_url, _, _) = bind_mock_server(|_req, mut stream| async move {
            let head = concat!(
                "HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nConnection: close\r\n\r\n",
                "data: {\"choices\":[{\"delta\":{\"content\":\"first\"}}]}\n\n"
            );
            let _ = stream.write_all(head.as_bytes()).await;
            let _ = stream.flush().await;
            tokio::time::sleep(Duration::from_secs(10)).await;
        });

        let req = LlmChatRequest::new(
            LlmConfig {
                base_url,
                model: "gpt-test".to_string(),
                ..LlmConfig::default()
            },
            vec![ChatMessage::user("hi")],
        );
        let cancel = Arc::new(AtomicBool::new(false));
        let cancel_on_event = Arc::clone(&cancel);
        let started = Instant::now();
        let err = stream_chat_completion(&req, &cancel, move |_ev| {
            cancel_on_event.store(true, Ordering::Release);
        })
        .expect_err("cancelled stream must error");

        assert!(err.to_string().contains("cancelled"), "{err}");
        assert!(started.elapsed() < Duration::from_secs(2));
    }

    #[test]
    fn request_times_out_when_server_stalls() {
        let (base_url, _, _) = bind_mock_server(|_req, stream| async move {
            tokio::time::sleep(Duration::from_secs(5)).await;
            drop(stream);
        });

        let mut req = LlmChatRequest::new(
            LlmConfig {
                base_url,
                model: "gpt-test".to_string(),
                ..LlmConfig::default()
            },
            vec![ChatMessage::user("hi")],
        );
        req.timeout_override = Some(Duration::from_millis(120));
        let cancel = AtomicBool::new(false);
        let err = stream_chat_completion(&req, &cancel, |_| {})
            .expect_err("stalled server must time out");

        assert!(err.to_string().contains("timed out"), "{err}");
    }

    #[test]
    fn non_streaming_json_fallback_and_redacted_http_errors_work() {
        let (json_url, _, _) = bind_mock_server(|_req, mut stream| async move {
            let body = r#"{"id":"cmpl-1","model":"gpt-fallback","choices":[{"index":0,"message":{"role":"assistant","content":"ok fallback","tool_calls":[{"id":"tc1","type":"function","function":{"name":"list_hosts","arguments":"{}"}}]},"finish_reason":"tool_calls"}],"usage":{"prompt_tokens":3,"completion_tokens":4,"total_tokens":7}}"#;
            let resp = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                body.len(),
                body
            );
            let _ = stream.write_all(resp.as_bytes()).await;
            let _ = stream.shutdown().await;
        });

        let req = LlmChatRequest::new(
            LlmConfig {
                base_url: json_url,
                model: "gpt-fallback".to_string(),
                ..LlmConfig::default()
            },
            vec![ChatMessage::user("hi")],
        );
        let mut events = Vec::new();
        let resp =
            stream_chat_completion(&req, &AtomicBool::new(false), |ev| events.push(ev)).unwrap();
        assert_eq!(resp.content, "ok fallback");
        assert_eq!(resp.tool_calls.len(), 1);
        assert_eq!(resp.tool_calls[0].name, "list_hosts");
        assert_eq!(events.len(), 2);

        let (err_url, _, _) = bind_mock_server(|_req, mut stream| async move {
            let body = r#"{"error":{"message":"invalid Authorization: Bearer topsecret123 password=hunter2"}}"#;
            let resp = format!(
                "HTTP/1.1 401 Unauthorized\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                body.len(),
                body
            );
            let _ = stream.write_all(resp.as_bytes()).await;
            let _ = stream.shutdown().await;
        });
        let err_req = LlmChatRequest::new(
            LlmConfig {
                base_url: err_url,
                model: "gpt-test".to_string(),
                ..LlmConfig::default()
            },
            vec![ChatMessage::user("hi")],
        );
        let err = stream_chat_completion(&err_req, &AtomicBool::new(false), |_| {})
            .expect_err("401 must fail");
        let msg = err.to_string();
        assert!(msg.contains("401"), "{msg}");
        assert!(!msg.contains("topsecret123"), "{msg}");
        assert!(!msg.contains("hunter2"), "{msg}");
    }

    #[test]
    fn http_client_enforces_8mib_response_limit() {
        let (big_url, _, _) = bind_mock_server(|_req, mut stream| async move {
            let total = http_client::MAX_RESPONSE_BYTES + 1024;
            let head = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/octet-stream\r\nContent-Length: {total}\r\nConnection: close\r\n\r\n"
            );
            let _ = stream.write_all(head.as_bytes()).await;
            let chunk = vec![b'x'; 64 * 1024];
            let mut sent = 0;
            while sent < total {
                let n = (total - sent).min(chunk.len());
                if stream.write_all(&chunk[..n]).await.is_err() {
                    break;
                }
                sent += n;
            }
            let _ = stream.shutdown().await;
        });

        let err = http_client::execute_buffered(
            HttpRequest {
                method: Method::GET,
                url: format!("{big_url}/big"),
                headers: HeaderMap::new(),
                body: Bytes::new(),
                timeout: Duration::from_secs(5),
                bound_scope: None,
                has_credentials: false,
            },
            &AtomicBool::new(false),
        )
        .expect_err("oversized body > 8 MiB must fail");
        assert!(err.to_string().contains("byte limit"), "{err}");
    }

    #[test]
    fn fail_closed_on_malformed_oversized_and_truncated_sse() {
        // 1) 畸形 SSE JSON
        let (bad_json_url, _, _) = bind_mock_server(|_req, mut stream| async move {
            let body = "HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nConnection: close\r\n\r\ndata: {not-valid-json}\n\n";
            let _ = stream.write_all(body.as_bytes()).await;
            let _ = stream.shutdown().await;
        });
        let req = LlmChatRequest::new(
            LlmConfig {
                base_url: bad_json_url,
                model: "gpt-test".to_string(),
                ..LlmConfig::default()
            },
            vec![ChatMessage::user("hi")],
        );
        assert!(stream_chat_completion(&req, &AtomicBool::new(false), |_| {}).is_err());

        // 2) 单行超过 1 MiB 硬上限
        let (huge_line_url, _, _) = bind_mock_server(|_req, mut stream| async move {
            let _ = stream
                .write_all(
                    b"HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nConnection: close\r\n\r\ndata: ",
                )
                .await;
            let chunk = vec![b'a'; MAX_SSE_LINE_BYTES + 64];
            let _ = stream.write_all(&chunk).await;
            let _ = stream.write_all(b"\n\n").await;
            let _ = stream.shutdown().await;
        });
        let req_huge = LlmChatRequest::new(
            LlmConfig {
                base_url: huge_line_url,
                model: "gpt-test".to_string(),
                ..LlmConfig::default()
            },
            vec![ChatMessage::user("hi")],
        );
        let err_huge = stream_chat_completion(&req_huge, &AtomicBool::new(false), |_| {})
            .expect_err("oversized SSE line must error");
        assert!(err_huge.to_string().contains("1048576"), "{err_huge}");

        // 3) 截断流（无 [DONE] 且无 finish_reason）
        let (truncated_url, _, _) = bind_mock_server(|_req, mut stream| async move {
            let body = "HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nConnection: close\r\n\r\ndata: {\"choices\":[{\"delta\":{\"content\":\"partial\"}}]}\n\n";
            let _ = stream.write_all(body.as_bytes()).await;
            let _ = stream.shutdown().await;
        });
        let req_trunc = LlmChatRequest::new(
            LlmConfig {
                base_url: truncated_url,
                model: "gpt-test".to_string(),
                ..LlmConfig::default()
            },
            vec![ChatMessage::user("hi")],
        );
        let err_trunc = stream_chat_completion(&req_trunc, &AtomicBool::new(false), |_| {})
            .expect_err("truncated SSE stream must fail closed");
        assert!(
            err_trunc.to_string().contains("Truncated SSE"),
            "{err_trunc}"
        );
    }

    #[test]
    fn scope_mismatch_rejects_before_sending_any_packet() {
        let (new_base_url, hits, _) = bind_mock_server(|_req, mut stream| async move {
            let _ = stream
                .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\n{}")
                .await;
        });

        let old_scope =
            CredentialEndpointScope::from_url("https://old-provider.example.com/v1").unwrap();
        let config = LlmConfig {
            base_url: new_base_url,
            model: "gpt-test".to_string(),
            has_saved_api_key: true,
            api_key_bound_scope: Some(old_scope),
            ..LlmConfig::default()
        };
        let mut req = LlmChatRequest::new(config.clone(), vec![ChatMessage::user("hi")]);
        req.api_key = Some(Zeroizing::new("sk-secret-do-not-leak".to_string()));

        let err = stream_chat_completion(&req, &AtomicBool::new(false), |_| {})
            .expect_err("mismatched bound scope must fail pre-flight");
        assert!(err.to_string().contains("mismatch"), "{err}");
        assert_eq!(hits.load(Ordering::SeqCst), 0);

        let probe_err = probe_connection(&config, req.api_key.as_ref(), &AtomicBool::new(false))
            .expect_err("probe must also fail on mismatched scope");
        assert!(probe_err.to_string().contains("mismatch"), "{probe_err}");
        assert_eq!(hits.load(Ordering::SeqCst), 0);
    }

    #[test]
    fn redirect_302_is_rejected_with_zero_requests_to_redirect_target() {
        let (target_url, target_hits, _) = bind_mock_server(|_req, mut stream| async move {
            let _ = stream
                .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\n{}")
                .await;
        });

        let target_location = format!("{target_url}/chat/completions");
        let (redirector_url, redirector_hits, _) = bind_mock_server(move |_req, mut stream| {
            let loc = target_location.clone();
            async move {
                let resp = format!(
                    "HTTP/1.1 302 Found\r\nLocation: {loc}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                );
                let _ = stream.write_all(resp.as_bytes()).await;
                let _ = stream.shutdown().await;
            }
        });

        let mut req =
            LlmChatRequest::new(bound_config(&redirector_url), vec![ChatMessage::user("hi")]);
        req.api_key = Some(Zeroizing::new("sk-secret-redirect-check".to_string()));

        let err = stream_chat_completion(&req, &AtomicBool::new(false), |_| {})
            .expect_err("302 redirect must be rejected");
        assert!(err.to_string().contains("302"), "{err}");
        assert_eq!(redirector_hits.load(Ordering::SeqCst), 1);
        assert_eq!(target_hits.load(Ordering::SeqCst), 0);
    }

    #[test]
    fn probe_connection_and_structured_json_extraction_work() {
        let (base_url, hits, captured) = bind_mock_server(|_req, mut stream| async move {
            let body = r#"{"object":"list","data":[{"id":"gpt-4o"},{"id":"deepseek-chat"}]}"#;
            let resp = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                body.len(),
                body
            );
            let _ = stream.write_all(resp.as_bytes()).await;
            let _ = stream.shutdown().await;
        });

        let config = bound_config(&base_url);
        let key = Zeroizing::new("sk-probe-secret-123".to_string());
        let probe =
            probe_connection(&config, Some(&key), &AtomicBool::new(false)).expect("probe succeeds");

        assert_eq!(hits.load(Ordering::SeqCst), 1);
        assert_eq!(probe.status_code, 200);
        assert_eq!(probe.model_count, Some(2));
        assert_eq!(
            probe.model_ids,
            vec!["gpt-4o".to_string(), "deepseek-chat".to_string()]
        );
        assert!(!probe.insecure_http_warning);

        let raw_requests = http_client::block_on_shared(async { captured.lock().await.clone() });
        assert!(raw_requests[0].contains("GET /v1/models HTTP/1.1"));

        assert!(is_insecure_non_loopback_http("http://llm.internal.lan/v1"));
        assert!(!is_insecure_non_loopback_http("https://api.openai.com/v1"));
        assert!(!is_insecure_non_loopback_http("http://127.0.0.1:11434/v1"));

        // 1) 直解 JSON
        let v1 = extract_structured_json(r#"  {"command": "df -h"}  "#).unwrap();
        assert_eq!(v1["command"], "df -h");

        // 2) ```json 围栏
        let v2 = extract_structured_json(
            "建议执行以下命令：\n```json\n{\"commands\":[{\"cmd\":\"ls -la\"}]}\n```",
        )
        .unwrap();
        assert_eq!(v2["commands"][0]["cmd"], "ls -la");

        // 3) 均衡括号提取（含字符串内干扰花括号）
        let v3 = extract_structured_json(
            "说明：{not json} 正确结果：{\"cmd\":\"echo '}'\",\"risk\":\"low\"} 完毕。",
        )
        .unwrap();
        assert_eq!(v3["cmd"], "echo '}'");
        assert_eq!(v3["risk"], "low");

        // 4) 无 JSON 报错
        assert!(extract_structured_json("plain text without json").is_err());
    }
}
