//! MCP `2025-11-25` 协议核心消息类型、指纹计算与 `mcpServers`/`servers` 安全互导。
//!
//! 安全边界：
//! - 外部服务端自报的 [`McpToolAnnotations`]（如 `readOnlyHint`）属于**不可信输入**，
//!   绝不作为工具免确认或自动放行依据；
//! - 配置导入时检测不支持的 `${...}` 变量占位符并直接拒绝该项；
//! - 全字段扫描 `headers`、`env`、`args` 与 `url` 敏感凭据，新导入配置强制 `enabled = false`，
//!   且配置导出仅输出 [`VAULT_SECRET_PLACEHOLDER`]，绝不泄露明文密钥。

use crate::http_client::verify_endpoint_scope;
use crate::redact::contains_sensitive_cli_input;
use anyhow::{Context, Result, anyhow, bail};
use core_model::{
    CredentialEndpointScope, McpClientServerConfig, McpClientTransport, McpSecretArgRef, new_id,
};
use regex::Regex;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::path::Path;
use std::sync::LazyLock;
use url::Url;
use zeroize::Zeroizing;

/// 固定支持的 MCP 协议版本。
pub const MCP_PROTOCOL_VERSION: &str = "2025-11-25";
/// Streamable HTTP 会话标识请求/响应头。
pub const HEADER_MCP_SESSION_ID: &str = "Mcp-Session-Id";
/// Streamable HTTP 协议版本协商请求/响应头。
pub const HEADER_MCP_PROTOCOL_VERSION: &str = "MCP-Protocol-Version";
/// 导出配置 JSON 时用于替换已入库凭据的脱敏占位符。
pub const VAULT_SECRET_PLACEHOLDER: &str = "<stored-in-vault>";

// JSON-RPC 2.0 与 MCP 扩展错误码
pub const PARSE_ERROR: i64 = -32700;
pub const INVALID_REQUEST: i64 = -32600;
pub const METHOD_NOT_FOUND: i64 = -32601;
pub const INVALID_PARAMS: i64 = -32602;
pub const INTERNAL_ERROR: i64 = -32603;
pub const PERMISSION_DENIED: i64 = -32001;
pub const APPROVAL_REQUIRED: i64 = -32002;
pub const SESSION_EXPIRED: i64 = -32003;

static UNSUPPORTED_VAR_PLACEHOLDER: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"\$\{[^}]*\}").expect("constant var-placeholder regex"));

/// JSON-RPC 2.0 请求关联 ID（仅允许整数或字符串）。
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, Hash)]
#[serde(untagged)]
pub enum JsonRpcId {
    Number(i64),
    String(String),
}

impl fmt::Display for JsonRpcId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Number(n) => write!(f, "{n}"),
            Self::String(s) => f.write_str(s),
        }
    }
}

/// JSON-RPC 2.0 错误对象。
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct JsonRpcError {
    pub code: i64,
    pub message: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub data: Option<serde_json::Value>,
}

/// JSON-RPC 2.0 请求消息。
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct JsonRpcRequest {
    pub jsonrpc: String,
    pub id: JsonRpcId,
    pub method: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub params: Option<serde_json::Value>,
}

impl JsonRpcRequest {
    pub fn new(
        id: JsonRpcId,
        method: impl Into<String>,
        params: Option<serde_json::Value>,
    ) -> Self {
        Self {
            jsonrpc: "2.0".to_string(),
            id,
            method: method.into(),
            params,
        }
    }
}

/// JSON-RPC 2.0 通知消息（无 `id`）。
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct JsonRpcNotification {
    pub jsonrpc: String,
    pub method: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub params: Option<serde_json::Value>,
}

impl JsonRpcNotification {
    pub fn new(method: impl Into<String>, params: Option<serde_json::Value>) -> Self {
        Self {
            jsonrpc: "2.0".to_string(),
            method: method.into(),
            params,
        }
    }
}

/// JSON-RPC 2.0 响应消息。
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct JsonRpcResponse {
    pub jsonrpc: String,
    pub id: Option<JsonRpcId>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub result: Option<serde_json::Value>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<JsonRpcError>,
}

impl JsonRpcResponse {
    pub fn ok(id: impl Into<Option<JsonRpcId>>, result: serde_json::Value) -> Self {
        Self {
            jsonrpc: "2.0".to_string(),
            id: id.into(),
            result: Some(result),
            error: None,
        }
    }

    pub fn err(
        id: impl Into<Option<JsonRpcId>>,
        code: i64,
        message: impl Into<String>,
        data: Option<serde_json::Value>,
    ) -> Self {
        Self {
            jsonrpc: "2.0".to_string(),
            id: id.into(),
            result: None,
            error: Some(JsonRpcError {
                code,
                message: message.into(),
                data,
            }),
        }
    }
}

/// 分类解析后的 JSON-RPC 2.0 入站消息。
#[derive(Debug, Clone, PartialEq)]
pub enum IncomingJsonRpc {
    Request(JsonRpcRequest),
    Notification(JsonRpcNotification),
    Response(JsonRpcResponse),
}

/// 解析并校验单条 JSON-RPC 2.0 文本消息。
pub fn parse_json_rpc_message(raw: &str) -> Result<IncomingJsonRpc> {
    let value: serde_json::Value =
        serde_json::from_str(raw.trim()).context("Invalid JSON-RPC payload")?;
    let Some(obj) = value.as_object() else {
        bail!("JSON-RPC message must be a JSON object");
    };
    if obj.get("jsonrpc").and_then(serde_json::Value::as_str) != Some("2.0") {
        bail!("JSON-RPC message must specify jsonrpc: \"2.0\"");
    }

    if let Some(method_val) = obj.get("method") {
        let Some(method) = method_val.as_str() else {
            bail!("JSON-RPC method must be a string");
        };
        if method.trim().is_empty() {
            bail!("JSON-RPC method cannot be empty");
        }
        if let Some(id_val) = obj.get("id") {
            if id_val.is_null() {
                bail!("JSON-RPC request id cannot be null");
            }
            let req: JsonRpcRequest =
                serde_json::from_value(value).context("Malformed JSON-RPC request")?;
            return Ok(IncomingJsonRpc::Request(req));
        }
        let notif: JsonRpcNotification =
            serde_json::from_value(value).context("Malformed JSON-RPC notification")?;
        return Ok(IncomingJsonRpc::Notification(notif));
    }

    let has_result = obj.contains_key("result");
    let has_error = obj.contains_key("error");
    if !has_result && !has_error {
        bail!("JSON-RPC message must contain either 'method', 'result', or 'error'");
    }
    let resp: JsonRpcResponse =
        serde_json::from_value(value).context("Malformed JSON-RPC response")?;
    if resp.result.is_some() && resp.error.is_some() {
        bail!("JSON-RPC response cannot contain both 'result' and 'error'");
    }
    if resp.result.is_none() && resp.error.is_none() {
        bail!("JSON-RPC response must contain a non-null 'result' or 'error'");
    }
    Ok(IncomingJsonRpc::Response(resp))
}

// --- MCP 2025-11-25 数据结构 ---

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct ImplementationInfo {
    pub name: String,
    pub version: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, Default)]
#[serde(rename_all = "camelCase")]
pub struct ToolsCapability {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub list_changed: Option<bool>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, Default)]
#[serde(rename_all = "camelCase")]
pub struct ResourcesCapability {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub subscribe: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub list_changed: Option<bool>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, Default)]
#[serde(rename_all = "camelCase")]
pub struct ServerCapabilities {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tools: Option<ToolsCapability>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub resources: Option<ResourcesCapability>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct InitializeParams {
    pub protocol_version: String,
    #[serde(default)]
    pub capabilities: serde_json::Value,
    pub client_info: ImplementationInfo,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct InitializeResult {
    pub protocol_version: String,
    #[serde(default)]
    pub capabilities: ServerCapabilities,
    pub server_info: ImplementationInfo,
}

/// 外部 MCP 服务端工具的自报注解。
///
/// **安全声明**：根据 MCP 规范及 NebulaTerm 安全边界，来自非受控外部服务端的注解
/// （包括 `readOnlyHint: true`）属于**不可信提示**，绝不能作为跳过人工审批的依据。
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, Default)]
#[serde(rename_all = "camelCase")]
pub struct McpToolAnnotations {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub read_only_hint: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub destructive_hint: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub idempotent_hint: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub open_world_hint: Option<bool>,
}

fn default_empty_object_schema() -> serde_json::Value {
    serde_json::json!({ "type": "object", "properties": {} })
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct McpToolDefinition {
    pub name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
    #[serde(default = "default_empty_object_schema")]
    pub input_schema: serde_json::Value,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub annotations: Option<McpToolAnnotations>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct McpResourceDefinition {
    pub uri: String,
    pub name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mime_type: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct McpResourceContents {
    pub uri: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mime_type: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub text: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub blob: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum McpContent {
    Text {
        text: String,
    },
    Image {
        data: String,
        #[serde(rename = "mimeType")]
        mime_type: String,
    },
    Resource {
        resource: McpResourceContents,
    },
    ResourceLink {
        uri: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        name: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none", rename = "mimeType")]
        mime_type: Option<String>,
    },
    #[serde(other)]
    Unknown,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Default)]
#[serde(rename_all = "camelCase")]
pub struct McpCallToolResult {
    #[serde(default)]
    pub content: Vec<McpContent>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub is_error: Option<bool>,
}

impl McpCallToolResult {
    pub fn text(text: impl Into<String>) -> Self {
        Self {
            content: vec![McpContent::Text { text: text.into() }],
            is_error: Some(false),
        }
    }

    pub fn error(text: impl Into<String>) -> Self {
        Self {
            content: vec![McpContent::Text { text: text.into() }],
            is_error: Some(true),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Default)]
#[serde(rename_all = "camelCase")]
pub struct ListToolsResult {
    #[serde(default)]
    pub tools: Vec<McpToolDefinition>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub next_cursor: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, Default)]
#[serde(rename_all = "camelCase")]
pub struct ListResourcesResult {
    #[serde(default)]
    pub resources: Vec<McpResourceDefinition>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub next_cursor: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, Default)]
#[serde(rename_all = "camelCase")]
pub struct ReadResourceResult {
    #[serde(default)]
    pub contents: Vec<McpResourceContents>,
}

// --- 指纹计算 ---

/// 对任意 `serde_json::Value` 递归按键字典序规范化序列化后计算 SHA-256（小写十六进制）。
pub fn canonical_json_sha256(value: &serde_json::Value) -> String {
    let mut buf = Vec::new();
    write_canonical_json(value, &mut buf);
    sha256_hex(&buf)
}

fn write_canonical_json(value: &serde_json::Value, out: &mut Vec<u8>) {
    match value {
        serde_json::Value::Null => out.extend_from_slice(b"null"),
        serde_json::Value::Bool(true) => out.extend_from_slice(b"true"),
        serde_json::Value::Bool(false) => out.extend_from_slice(b"false"),
        serde_json::Value::Number(num) => {
            out.extend_from_slice(num.to_string().as_bytes());
        }
        serde_json::Value::String(s) => {
            let encoded = serde_json::to_vec(s).expect("string JSON serialization cannot fail");
            out.extend_from_slice(&encoded);
        }
        serde_json::Value::Array(items) => {
            out.push(b'[');
            for (idx, item) in items.iter().enumerate() {
                if idx > 0 {
                    out.push(b',');
                }
                write_canonical_json(item, out);
            }
            out.push(b']');
        }
        serde_json::Value::Object(map) => {
            out.push(b'{');
            let mut entries: Vec<(&String, &serde_json::Value)> = map.iter().collect();
            entries.sort_by_key(|(a, _)| *a);
            for (idx, (k, v)) in entries.into_iter().enumerate() {
                if idx > 0 {
                    out.push(b',');
                }
                let encoded_key =
                    serde_json::to_vec(k).expect("object key JSON serialization cannot fail");
                out.extend_from_slice(&encoded_key);
                out.push(b':');
                write_canonical_json(v, out);
            }
            out.push(b'}');
        }
    }
}

/// 计算 `stdio` MCP Server 目标的确定性指纹（绑定已解析命令路径、参数、工作目录、密文环境变量名与明文环境变量）。
pub fn compute_stdio_target_fingerprint(
    command_resolved: &Path,
    args: &[String],
    cwd: Option<&Path>,
    env_keys: &[String],
    env_plain: &BTreeMap<String, String>,
) -> String {
    let mut sorted_secret_keys: Vec<&str> = env_keys.iter().map(String::as_str).collect();
    sorted_secret_keys.sort_unstable();
    sorted_secret_keys.dedup();

    let payload = serde_json::json!({
        "transport": "stdio",
        "command": command_resolved.to_string_lossy(),
        "args": args,
        "cwd": cwd.map(|p| p.to_string_lossy().into_owned()),
        "env_secret_keys": sorted_secret_keys,
        "env_plain": env_plain,
    });
    canonical_json_sha256(&payload)
}

/// 计算 Streamable HTTP MCP Server 目标的确定性指纹（绑定 `CredentialEndpointScope`；用于工具授权）。
pub fn compute_http_target_fingerprint(scope: &CredentialEndpointScope) -> String {
    let payload = serde_json::json!({
        "transport": "streamable_http",
        "scheme": scope.scheme,
        "host": scope.host,
        "port": scope.port,
        "path_prefix": scope.path_prefix,
    });
    canonical_json_sha256(&payload)
}

/// 计算 `stdio` MCP 连接配置指纹（与工具授权指纹分离，供连接池决定是否复用）。
///
/// 纳入命令、参数、工作目录、敏感参数引用、明文/密文环境变量单向摘要、密文参数单向摘要与 `config_version`。
/// 凭据明文仅参与单向 SHA-256 摘要，绝不落盘或原样输出。
pub fn compute_stdio_connection_fingerprint(
    command_resolved: &Path,
    config: &McpClientServerConfig,
    secret_env: &BTreeMap<String, Zeroizing<String>>,
    secret_args: &BTreeMap<usize, Zeroizing<String>>,
) -> String {
    let mut sorted_env_keys: Vec<&str> =
        config.env_secret_keys.iter().map(String::as_str).collect();
    sorted_env_keys.sort_unstable();
    sorted_env_keys.dedup();

    let secret_env_digests: BTreeMap<&str, String> = secret_env
        .iter()
        .map(|(k, v)| (k.as_str(), sha256_hex(v.as_bytes())))
        .collect();
    let secret_arg_digests: BTreeMap<String, String> = secret_args
        .iter()
        .map(|(idx, v)| (idx.to_string(), sha256_hex(v.as_bytes())))
        .collect();

    let payload = serde_json::json!({
        "kind": "stdio_connection_v1",
        "command": command_resolved.to_string_lossy(),
        "args": &config.args,
        "arg_secret_refs": &config.arg_secret_refs,
        "cwd": config.cwd.as_ref().map(|p| p.to_string_lossy().into_owned()),
        "env_plain": &config.env,
        "env_secret_keys": sorted_env_keys,
        "secret_env_digests": secret_env_digests,
        "secret_arg_digests": secret_arg_digests,
        "config_version": config.config_version,
    });
    canonical_json_sha256(&payload)
}

/// 计算 Streamable HTTP MCP 连接配置指纹（与工具授权指纹分离，供连接池决定是否复用）。
///
/// 纳入完整 URL（含查询参数）、绑定范围、全部明文/密文请求头单向摘要、认证令牌摘要、URL 凭据摘要与 `config_version`。
/// 凭据明文仅参与单向 SHA-256 摘要，绝不落盘或原样输出。
pub fn compute_http_connection_fingerprint(
    config: &McpClientServerConfig,
    auth_token: Option<&Zeroizing<String>>,
    secret_headers: &BTreeMap<String, Zeroizing<String>>,
    secret_url_params: &BTreeMap<String, Zeroizing<String>>,
) -> String {
    let mut sorted_header_keys: Vec<String> = config
        .header_secret_keys
        .iter()
        .map(|k| k.trim().to_ascii_lowercase())
        .collect();
    sorted_header_keys.sort();
    sorted_header_keys.dedup();

    let mut sorted_url_params: Vec<&str> = config
        .url_secret_params
        .iter()
        .map(String::as_str)
        .collect();
    sorted_url_params.sort_unstable();
    sorted_url_params.dedup();

    let auth_token_digest = auth_token
        .map(|t| t.trim())
        .filter(|t| !t.is_empty())
        .map(|t| sha256_hex(t.as_bytes()));
    let secret_header_digests: BTreeMap<String, String> = secret_headers
        .iter()
        .map(|(k, v)| (k.trim().to_ascii_lowercase(), sha256_hex(v.as_bytes())))
        .collect();
    let secret_url_digests: BTreeMap<&str, String> = secret_url_params
        .iter()
        .map(|(k, v)| (k.as_str(), sha256_hex(v.as_bytes())))
        .collect();

    let payload = serde_json::json!({
        "kind": "http_connection_v1",
        "url": config.url.trim(),
        "auth_bound_scope": &config.auth_bound_scope,
        "headers_plain": &config.headers,
        "header_secret_keys": sorted_header_keys,
        "url_secret_params": sorted_url_params,
        "has_saved_auth_token": config.has_saved_auth_token,
        "auth_token_digest": auth_token_digest,
        "secret_header_digests": secret_header_digests,
        "secret_url_digests": secret_url_digests,
        "config_version": config.config_version,
    });
    canonical_json_sha256(&payload)
}

// --- 统一凭据库键名与枚举 ---

/// 单个外部 MCP Server 在 `secret_entries` 中的统一键名前缀。
pub fn mcp_client_secret_key_prefix(server_id: &str) -> String {
    format!("mcp_client:{server_id}:")
}

/// 外部 HTTP MCP Server 认证令牌的凭据键名。
pub fn mcp_auth_token_secret_key(server_id: &str) -> String {
    format!("mcp_client:{server_id}:auth_token")
}

/// 外部 Stdio MCP Server 敏感环境变量的凭据键名。
pub fn mcp_env_secret_key(server_id: &str, env_name: &str) -> String {
    format!("mcp_client:{server_id}:env:{env_name}")
}

/// 外部 HTTP MCP Server 敏感请求头的凭据键名。
pub fn mcp_header_secret_key(server_id: &str, header_name: &str) -> String {
    format!("mcp_client:{server_id}:header:{header_name}")
}

/// 外部 Stdio MCP Server 敏感命令行参数的凭据键名。
pub fn mcp_arg_secret_key(server_id: &str, arg_index: usize) -> String {
    format!("mcp_client:{server_id}:arg:{arg_index}")
}

/// 外部 HTTP MCP Server URL 敏感字段的凭据键名。
pub fn mcp_url_secret_key(server_id: &str, param_name: &str) -> String {
    format!("mcp_client:{server_id}:url:{param_name}")
}

/// 枚举单个外部 MCP Server 配置所关联的全部凭据库键名（含 auth_token、env、header、`:arg:` 与 `:url:`）。
pub fn collect_mcp_client_secret_keys(config: &McpClientServerConfig) -> Vec<String> {
    let mut keys = BTreeSet::new();
    if config.has_saved_auth_token || config.transport == McpClientTransport::StreamableHttp {
        keys.insert(mcp_auth_token_secret_key(&config.id));
    }
    for env_key in &config.env_secret_keys {
        keys.insert(mcp_env_secret_key(&config.id, env_key));
    }
    for hdr_key in &config.header_secret_keys {
        keys.insert(mcp_header_secret_key(&config.id, hdr_key));
    }
    for arg_ref in &config.arg_secret_refs {
        keys.insert(mcp_arg_secret_key(&config.id, arg_ref.index));
    }
    for param in &config.url_secret_params {
        keys.insert(mcp_url_secret_key(&config.id, param));
    }
    keys.into_iter().collect()
}

fn sha256_hex(bytes: &[u8]) -> String {
    let digest = Sha256::digest(bytes);
    let mut out = String::with_capacity(digest.len() * 2);
    for b in digest {
        use std::fmt::Write as _;
        let _ = write!(&mut out, "{b:02x}");
    }
    out
}

// --- JSON 互导（Claude mcpServers / VS Code servers）与敏感字段扫描 ---

/// MCP 客户端配置文件 JSON 顶层结构格式。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum McpConfigJsonFormat {
    /// Claude Desktop / Cursor 格式（顶层 `"mcpServers"`）。
    ClaudeMcpServers,
    /// VS Code 格式（顶层 `"servers"`）。
    VsCodeServers,
}

/// 敏感字段命中位置分类。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum McpSecretLocation {
    Env,
    Header,
    Arg,
    Url,
}

/// 单个配置项中检出的敏感字段描述。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct McpSensitiveFinding {
    pub location: McpSecretLocation,
    pub field_name: String,
    pub detail: String,
}

/// 被直接拒绝导入的配置条目及原因。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct McpImportRejectedEntry {
    pub name: String,
    pub reason: String,
}

/// 单个待确认导入的 MCP Server 配置项（强制 `enabled = false`，原始敏感值暂存于受控内存结构）。
#[derive(Debug, Clone)]
pub struct McpImportItem {
    pub config: McpClientServerConfig,
    pub source_format: McpConfigJsonFormat,
    pub sensitive_findings: Vec<McpSensitiveFinding>,
    pending_secret_env: BTreeMap<String, Zeroizing<String>>,
    pending_secret_headers: BTreeMap<String, Zeroizing<String>>,
    pending_secret_args: BTreeMap<usize, Zeroizing<String>>,
    pending_secret_url_params: BTreeMap<String, Zeroizing<String>>,
    had_url_userinfo: bool,
}

impl McpImportItem {
    pub fn has_sensitive_findings(&self) -> bool {
        !self.sensitive_findings.is_empty()
    }
}

/// 解析 MCP JSON 配置文件后的完整结果。
#[derive(Debug, Clone)]
pub struct McpImportReport {
    pub format: McpConfigJsonFormat,
    pub items: Vec<McpImportItem>,
    pub rejected_entries: Vec<McpImportRejectedEntry>,
}

/// 确认转存凭据后的最终可入库结果。
#[derive(Debug, Clone)]
pub struct FinalizedMcpImport {
    pub config: McpClientServerConfig,
    pub secrets_to_store: Vec<(String, Option<CredentialEndpointScope>, Zeroizing<String>)>,
}

/// 解析 `mcpServers`（Claude/Cursor）或 `servers`（VS Code）JSON 配置，执行占位符拦截与全字段敏感扫描。
pub fn parse_mcp_import_json(raw_json: &str) -> Result<McpImportReport> {
    let root: serde_json::Value =
        serde_json::from_str(raw_json.trim()).context("Invalid MCP JSON configuration")?;
    let Some(root_obj) = root.as_object() else {
        bail!("MCP configuration JSON root must be an object");
    };

    let (format, servers_val) = if let Some(v) = root_obj.get("mcpServers") {
        (McpConfigJsonFormat::ClaudeMcpServers, v)
    } else if let Some(v) = root_obj.get("servers") {
        (McpConfigJsonFormat::VsCodeServers, v)
    } else {
        bail!("MCP configuration JSON must contain top-level 'mcpServers' or 'servers'");
    };

    let Some(servers_map) = servers_val.as_object() else {
        bail!("MCP servers collection must be a JSON object");
    };

    let mut items = Vec::new();
    let mut rejected_entries = Vec::new();

    for (name, entry_val) in servers_map {
        match parse_single_import_entry(name, entry_val, format) {
            Ok(item) => items.push(item),
            Err(err) => rejected_entries.push(McpImportRejectedEntry {
                name: name.clone(),
                reason: err.to_string(),
            }),
        }
    }

    Ok(McpImportReport {
        format,
        items,
        rejected_entries,
    })
}

fn parse_single_import_entry(
    name: &str,
    entry_val: &serde_json::Value,
    format: McpConfigJsonFormat,
) -> Result<McpImportItem> {
    let trimmed_name = name.trim();
    if trimmed_name.is_empty() || trimmed_name.chars().any(char::is_control) {
        bail!("Server name cannot be empty or contain control characters");
    }
    let Some(obj) = entry_val.as_object() else {
        bail!("Server entry must be a JSON object");
    };

    // 1. 检查整个条目的所有字符串字段是否包含不支持的 `${...}` 变量占位符
    if let Some((field_path, placeholder)) = find_unsupported_placeholder(entry_val, "") {
        bail!(
            "Unsupported variable placeholder '{placeholder}' in field '{field_path}'; literal import is refused"
        );
    }

    let raw_type = obj
        .get("type")
        .or_else(|| obj.get("transport"))
        .and_then(serde_json::Value::as_str)
        .map(|s| s.trim().to_ascii_lowercase());

    let url_field = obj
        .get("url")
        .or_else(|| obj.get("serverUrl"))
        .or_else(|| obj.get("httpUrl"));
    let cmd_field = obj.get("command");

    let transport = match raw_type.as_deref() {
        Some("stdio") => McpClientTransport::Stdio,
        Some("http" | "streamable-http" | "streamablehttp") => McpClientTransport::StreamableHttp,
        Some(other) => {
            bail!(
                "Unsupported transport type '{other}'; only 'stdio' and Streamable HTTP ('http') are supported"
            );
        }
        None => {
            if url_field.is_some() && cmd_field.is_none() {
                McpClientTransport::StreamableHttp
            } else if cmd_field.is_some() {
                McpClientTransport::Stdio
            } else {
                bail!("Server entry must specify 'command' (stdio) or 'url' (http)");
            }
        }
    };

    let mut config = McpClientServerConfig {
        id: new_id(),
        name: trimmed_name.to_string(),
        enabled: false, // 新导入配置强制默认停用
        transport,
        ..McpClientServerConfig::default()
    };

    let mut sensitive_findings = Vec::new();
    let mut pending_secret_env = BTreeMap::new();
    let mut pending_secret_headers = BTreeMap::new();
    let mut pending_secret_args = BTreeMap::new();
    let mut pending_secret_url_params = BTreeMap::new();
    let mut had_url_userinfo = false;

    match transport {
        McpClientTransport::Stdio => {
            let Some(command) = cmd_field.and_then(serde_json::Value::as_str) else {
                bail!("Stdio server entry requires a string 'command'");
            };
            let cmd_trimmed = command.trim();
            if cmd_trimmed.is_empty() || cmd_trimmed.chars().any(char::is_control) {
                bail!("Stdio 'command' cannot be empty or contain control characters");
            }
            config.command = cmd_trimmed.to_string();

            if let Some(args_val) = obj.get("args") {
                let Some(arr) = args_val.as_array() else {
                    bail!("Stdio 'args' must be an array of strings");
                };
                for item in arr {
                    let Some(s) = item.as_str() else {
                        bail!("All entries in 'args' must be strings");
                    };
                    config.args.push(s.to_string());
                }
                scan_and_sanitize_args(
                    &mut config.args,
                    &mut sensitive_findings,
                    &mut pending_secret_args,
                    &mut config.arg_secret_refs,
                );
            }

            if let Some(cwd_val) = obj.get("cwd") {
                let Some(cwd_str) = cwd_val.as_str() else {
                    bail!("Stdio 'cwd' must be a string path");
                };
                if !cwd_str.trim().is_empty() {
                    config.cwd = Some(cwd_str.trim().into());
                }
            }

            if let Some(env_val) = obj.get("env") {
                let Some(env_obj) = env_val.as_object() else {
                    bail!("Stdio 'env' must be a JSON object of string values");
                };
                for (k, v) in env_obj {
                    let Some(val_str) = v.as_str() else {
                        bail!("Environment variable '{k}' must have a string value");
                    };
                    if val_str != VAULT_SECRET_PLACEHOLDER
                        && (is_sensitive_key_name(k) || contains_sensitive_cli_input(val_str))
                    {
                        sensitive_findings.push(McpSensitiveFinding {
                            location: McpSecretLocation::Env,
                            field_name: k.clone(),
                            detail: format!("Sensitive value detected in env '{k}'"),
                        });
                        pending_secret_env.insert(k.clone(), Zeroizing::new(val_str.to_string()));
                    } else if val_str == VAULT_SECRET_PLACEHOLDER {
                        if !config.env_secret_keys.contains(k) {
                            config.env_secret_keys.push(k.clone());
                        }
                    } else {
                        config.env.insert(k.clone(), val_str.to_string());
                    }
                }
            }
        }
        McpClientTransport::StreamableHttp => {
            let Some(raw_url) = url_field.and_then(serde_json::Value::as_str) else {
                bail!("HTTP server entry requires a string 'url'");
            };
            let parsed = Url::parse(raw_url.trim()).context("Invalid HTTP MCP server URL")?;
            if !matches!(parsed.scheme(), "http" | "https") || parsed.host_str().is_none() {
                bail!("HTTP MCP server URL must use http:// or https:// with a host");
            }

            let mut sanitized = parsed.clone();
            if !parsed.username().is_empty() || parsed.password().is_some() {
                had_url_userinfo = true;
                sensitive_findings.push(McpSensitiveFinding {
                    location: McpSecretLocation::Url,
                    field_name: "userinfo".to_string(),
                    detail: "Embedded credentials (userinfo) detected in URL".to_string(),
                });
                let user_cred = if let Some(pw) = parsed.password() {
                    format!("{}:{pw}", parsed.username())
                } else {
                    parsed.username().to_string()
                };
                pending_secret_url_params.insert("userinfo".to_string(), Zeroizing::new(user_cred));
                if !config.url_secret_params.iter().any(|p| p == "userinfo") {
                    config.url_secret_params.push("userinfo".to_string());
                }
                let _ = sanitized.set_username("");
                let _ = sanitized.set_password(None);
            }

            let pairs: Vec<(String, String)> = parsed
                .query_pairs()
                .map(|(k, v)| (k.into_owned(), v.into_owned()))
                .collect();
            if !pairs.is_empty() {
                let mut rebuilt = sanitized.query_pairs_mut();
                rebuilt.clear();
                for (k, v) in pairs {
                    if v == VAULT_SECRET_PLACEHOLDER {
                        if !config.url_secret_params.contains(&k) {
                            config.url_secret_params.push(k.clone());
                        }
                        rebuilt.append_pair(&k, VAULT_SECRET_PLACEHOLDER);
                    } else if is_sensitive_key_name(&k) || contains_sensitive_cli_input(&v) {
                        sensitive_findings.push(McpSensitiveFinding {
                            location: McpSecretLocation::Url,
                            field_name: k.clone(),
                            detail: format!("Sensitive query parameter '{k}' detected in URL"),
                        });
                        pending_secret_url_params.insert(k.clone(), Zeroizing::new(v));
                        if !config.url_secret_params.contains(&k) {
                            config.url_secret_params.push(k.clone());
                        }
                        rebuilt.append_pair(&k, VAULT_SECRET_PLACEHOLDER);
                    } else {
                        rebuilt.append_pair(&k, &v);
                    }
                }
                drop(rebuilt);
            }

            config.url = sanitized.to_string();

            if let Some(headers_val) = obj.get("headers") {
                let Some(headers_obj) = headers_val.as_object() else {
                    bail!("HTTP 'headers' must be a JSON object of string values");
                };
                for (k, v) in headers_obj {
                    let Some(val_str) = v.as_str() else {
                        bail!("Header '{k}' must have a string value");
                    };
                    if val_str != VAULT_SECRET_PLACEHOLDER && is_sensitive_header_entry(k, val_str)
                    {
                        sensitive_findings.push(McpSensitiveFinding {
                            location: McpSecretLocation::Header,
                            field_name: k.clone(),
                            detail: format!("Sensitive value detected in HTTP header '{k}'"),
                        });
                        pending_secret_headers
                            .insert(k.clone(), Zeroizing::new(val_str.to_string()));
                    } else if val_str == VAULT_SECRET_PLACEHOLDER {
                        if k.eq_ignore_ascii_case("authorization") {
                            config.has_saved_auth_token = true;
                        } else if !config.header_secret_keys.contains(k) {
                            config.header_secret_keys.push(k.clone());
                        }
                    } else {
                        config.headers.insert(k.clone(), val_str.to_string());
                    }
                }
            }
        }
    }

    Ok(McpImportItem {
        config,
        source_format: format,
        sensitive_findings,
        pending_secret_env,
        pending_secret_headers,
        pending_secret_args,
        pending_secret_url_params,
        had_url_userinfo,
    })
}

/// 确认处理单个导入条目：
/// - 若存在敏感字段但 `move_secrets_to_vault == false`，直接拒绝明文导入；
/// - 若 `move_secrets_to_vault == true`，生成脱敏后的 `McpClientServerConfig`（强制 `enabled = false`）
///   及需写入加密凭据库 `secret_entries` 的 `(secret_key, bound_scope, Zeroizing<String>)` 清单。
pub fn finalize_import_item(
    item: &McpImportItem,
    move_secrets_to_vault: bool,
) -> Result<FinalizedMcpImport> {
    if item.has_sensitive_findings() && !move_secrets_to_vault {
        bail!(
            "Import item '{}' contains sensitive credentials; transfer to encrypted vault or reject import",
            item.config.name
        );
    }

    let mut config = item.config.clone();
    config.enabled = false;
    config.launch_confirmed_fingerprint = None;
    config.approved_tools.clear();

    let mut secrets_to_store = Vec::new();

    let scope = match config.transport {
        McpClientTransport::Stdio => None,
        McpClientTransport::StreamableHttp => {
            let parsed_scope = CredentialEndpointScope::from_url(&config.url)
                .map_err(|err| anyhow!("Invalid HTTP MCP endpoint scope: {err}"))?;
            Some(parsed_scope)
        }
    };

    for (k, val) in &item.pending_secret_env {
        if !config.env_secret_keys.contains(k) {
            config.env_secret_keys.push(k.clone());
        }
        config.env.remove(k);
        secrets_to_store.push((
            mcp_env_secret_key(&config.id, k),
            scope.clone(),
            val.clone(),
        ));
    }

    for (k, val) in &item.pending_secret_headers {
        config.headers.remove(k);
        let bound = scope
            .clone()
            .context("HTTP header secret requires valid CredentialEndpointScope")?;
        if k.eq_ignore_ascii_case("authorization") && is_bearer_or_raw_token(val) {
            config.has_saved_auth_token = true;
            config.auth_bound_scope = Some(bound.clone());
            let token = strip_bearer_prefix(val);
            secrets_to_store.push((mcp_auth_token_secret_key(&config.id), Some(bound), token));
        } else {
            if !config
                .header_secret_keys
                .iter()
                .any(|existing| existing.eq_ignore_ascii_case(k))
            {
                config.header_secret_keys.push(k.clone());
            }
            config.auth_bound_scope = Some(bound.clone());
            secrets_to_store.push((
                mcp_header_secret_key(&config.id, k),
                Some(bound),
                val.clone(),
            ));
        }
    }

    for (idx, val) in &item.pending_secret_args {
        if !config.arg_secret_refs.iter().any(|r| r.index == *idx) {
            config.arg_secret_refs.push(McpSecretArgRef {
                index: *idx,
                prefix: String::new(),
                flag: None,
            });
        }
        secrets_to_store.push((
            mcp_arg_secret_key(&config.id, *idx),
            scope.clone(),
            val.clone(),
        ));
    }
    config.arg_secret_refs.sort_by_key(|r| r.index);

    for (param, val) in &item.pending_secret_url_params {
        let bound = scope
            .clone()
            .context("URL secret requires valid CredentialEndpointScope")?;
        config.auth_bound_scope = Some(bound.clone());
        if !config.url_secret_params.contains(param) {
            config.url_secret_params.push(param.clone());
        }
        let _ = item.had_url_userinfo;
        secrets_to_store.push((
            mcp_url_secret_key(&config.id, param),
            Some(bound),
            val.clone(),
        ));
    }

    Ok(FinalizedMcpImport {
        config,
        secrets_to_store,
    })
}

/// 手填/编辑 HTTP MCP 配置后的统一脱敏与凭据库同步计划（与 JSON 导入共用同一敏感识别与端点绑定逻辑）。
#[derive(Debug, Clone)]
pub struct SanitizedHttpMcpSecrets {
    pub sanitized_url: String,
    pub plain_headers: BTreeMap<String, String>,
    pub header_secret_keys: Vec<String>,
    pub url_secret_params: Vec<String>,
    pub has_saved_auth_token: bool,
    pub bound_scope: CredentialEndpointScope,
    pub scope_changed: bool,
    /// 仅当新端点下不存在绑定于旧端点的未重填凭据时才返回 `Some(bound_scope)`；否则为 `None` 强制重新确认。
    pub should_bind_scope: Option<CredentialEndpointScope>,
    pub secrets_to_store: Vec<(String, CredentialEndpointScope, Zeroizing<String>)>,
    /// URL 变更后仍残留但未针对新端点重新填写的旧凭据键名（需提示用户重新保存）。
    pub stale_secret_keys: Vec<String>,
    /// 相比 `existing` 已被移除、保存成功后可从凭据库清理的旧键名列表。
    pub removed_secret_keys: Vec<String>,
}

/// 对手填/编辑的 HTTP MCP URL、请求头与认证令牌执行统一敏感字段识别、脱敏与端点绑定计算。
pub fn sanitize_http_mcp_config_inputs(
    server_id: &str,
    raw_url: &str,
    raw_headers: &BTreeMap<String, String>,
    new_auth_token: Option<&str>,
    existing: Option<&McpClientServerConfig>,
) -> Result<SanitizedHttpMcpSecrets> {
    let trimmed_url = raw_url.trim();
    let parsed = Url::parse(trimmed_url).context("Invalid HTTP MCP server URL")?;
    if !matches!(parsed.scheme(), "http" | "https") || parsed.host_str().is_none() {
        bail!("HTTP MCP server URL must use http:// or https:// with a host");
    }

    let mut sanitized = parsed.clone();
    let mut pending_url_secrets: BTreeMap<String, Zeroizing<String>> = BTreeMap::new();
    let mut url_secret_params: Vec<String> = Vec::new();

    if !parsed.username().is_empty() || parsed.password().is_some() {
        let user_cred = if let Some(pw) = parsed.password() {
            format!("{}:{pw}", parsed.username())
        } else {
            parsed.username().to_string()
        };
        pending_url_secrets.insert("userinfo".to_string(), Zeroizing::new(user_cred));
        url_secret_params.push("userinfo".to_string());
        let _ = sanitized.set_username("");
        let _ = sanitized.set_password(None);
    } else if existing.is_some_and(|e| e.url_secret_params.iter().any(|p| p == "userinfo")) {
        // 保留已转存的 userinfo 引用（若 URL 变更则会在下面标为 stale_secret_keys）。
        url_secret_params.push("userinfo".to_string());
    }

    let pairs: Vec<(String, String)> = parsed
        .query_pairs()
        .map(|(k, v)| (k.into_owned(), v.into_owned()))
        .collect();
    if !pairs.is_empty() {
        let mut rebuilt = sanitized.query_pairs_mut();
        rebuilt.clear();
        for (k, v) in pairs {
            if v == VAULT_SECRET_PLACEHOLDER {
                if !url_secret_params.contains(&k) {
                    url_secret_params.push(k.clone());
                }
                rebuilt.append_pair(&k, VAULT_SECRET_PLACEHOLDER);
            } else if is_sensitive_key_name(&k) || contains_sensitive_cli_input(&v) {
                if !url_secret_params.contains(&k) {
                    url_secret_params.push(k.clone());
                }
                pending_url_secrets.insert(k.clone(), Zeroizing::new(v));
                rebuilt.append_pair(&k, VAULT_SECRET_PLACEHOLDER);
            } else {
                rebuilt.append_pair(&k, &v);
            }
        }
        drop(rebuilt);
    }

    let sanitized_url = sanitized.to_string();
    let bound_scope = CredentialEndpointScope::from_url(&sanitized_url)
        .map_err(|err| anyhow!("Invalid HTTP MCP endpoint scope: {err}"))?;

    let scope_changed = existing.is_none_or(|prev| {
        prev.transport != McpClientTransport::StreamableHttp
            || prev.auth_bound_scope.as_ref() != Some(&bound_scope)
    });

    let mut plain_headers = BTreeMap::new();
    let mut header_secret_keys: Vec<String> = Vec::new();
    let mut secrets_to_store: Vec<(String, CredentialEndpointScope, Zeroizing<String>)> =
        Vec::new();
    let mut freshly_stored_keys: BTreeSet<String> = BTreeSet::new();

    let mut has_saved_auth_token = existing.is_some_and(|e| e.has_saved_auth_token);

    for (raw_k, raw_v) in raw_headers {
        let k = raw_k.trim();
        let v = raw_v.trim();
        if k.is_empty() {
            bail!("HTTP header name cannot be empty");
        }
        if v == VAULT_SECRET_PLACEHOLDER {
            if k.eq_ignore_ascii_case("authorization") {
                has_saved_auth_token = true;
            } else if !header_secret_keys
                .iter()
                .any(|existing_hdr| existing_hdr.eq_ignore_ascii_case(k))
            {
                header_secret_keys.push(k.to_string());
            }
        } else if is_sensitive_header_entry(k, v) {
            let val_zero = Zeroizing::new(v.to_string());
            if k.eq_ignore_ascii_case("authorization") && is_bearer_or_raw_token(&val_zero) {
                has_saved_auth_token = true;
                let key = mcp_auth_token_secret_key(server_id);
                freshly_stored_keys.insert(key.clone());
                secrets_to_store.push((key, bound_scope.clone(), strip_bearer_prefix(&val_zero)));
            } else {
                if !header_secret_keys
                    .iter()
                    .any(|existing_hdr| existing_hdr.eq_ignore_ascii_case(k))
                {
                    header_secret_keys.push(k.to_string());
                }
                let key = mcp_header_secret_key(server_id, k);
                freshly_stored_keys.insert(key.clone());
                secrets_to_store.push((key, bound_scope.clone(), val_zero));
            }
        } else {
            plain_headers.insert(k.to_string(), v.to_string());
        }
    }

    if let Some(tok) = new_auth_token.map(str::trim).filter(|t| !t.is_empty()) {
        has_saved_auth_token = true;
        let key = mcp_auth_token_secret_key(server_id);
        // 若此前同时在 headers 中写入了 Bearer Authorization，则以独立令牌输入框为准覆盖。
        secrets_to_store.retain(|(existing_key, _, _)| existing_key != &key);
        freshly_stored_keys.insert(key.clone());
        secrets_to_store.push((
            key,
            bound_scope.clone(),
            strip_bearer_prefix(&Zeroizing::new(tok.to_string())),
        ));
    }

    for (param, val) in pending_url_secrets {
        let key = mcp_url_secret_key(server_id, &param);
        freshly_stored_keys.insert(key.clone());
        secrets_to_store.push((key, bound_scope.clone(), val));
    }

    // 收集当前配置活跃引用的全部 HTTP 凭据键
    let mut active_secret_keys: Vec<String> = Vec::new();
    if has_saved_auth_token {
        active_secret_keys.push(mcp_auth_token_secret_key(server_id));
    }
    for hdr in &header_secret_keys {
        active_secret_keys.push(mcp_header_secret_key(server_id, hdr));
    }
    for param in &url_secret_params {
        active_secret_keys.push(mcp_url_secret_key(server_id, param));
    }

    // 检查端点变更后是否存在未针对新端点重新填写的旧凭据
    let stale_secret_keys: Vec<String> = if scope_changed {
        active_secret_keys
            .iter()
            .filter(|k| !freshly_stored_keys.contains(*k))
            .cloned()
            .collect()
    } else {
        Vec::new()
    };

    // 仅当全部活跃凭据均绑定于当前端点时才保留/设置 `auth_bound_scope`；
    // 若无活跃凭据或端点变更且存在旧凭据未重新保存，置 `None` 强制拒绝发送直至用户重新确认。
    let should_bind_scope = if active_secret_keys.is_empty() || !stale_secret_keys.is_empty() {
        None
    } else if !freshly_stored_keys.is_empty() {
        Some(bound_scope.clone())
    } else {
        existing.and_then(|e| e.auth_bound_scope.clone())
    };

    let active_set: BTreeSet<&str> = active_secret_keys.iter().map(String::as_str).collect();
    let mut removed_secret_keys = Vec::new();
    if let Some(prev) = existing {
        for old_hdr in &prev.header_secret_keys {
            let k = mcp_header_secret_key(server_id, old_hdr);
            if !active_set.contains(k.as_str()) {
                removed_secret_keys.push(k);
            }
        }
        for old_param in &prev.url_secret_params {
            let k = mcp_url_secret_key(server_id, old_param);
            if !active_set.contains(k.as_str()) {
                removed_secret_keys.push(k);
            }
        }
        if prev.has_saved_auth_token && !has_saved_auth_token {
            removed_secret_keys.push(mcp_auth_token_secret_key(server_id));
        }
    }

    Ok(SanitizedHttpMcpSecrets {
        sanitized_url,
        plain_headers,
        header_secret_keys,
        url_secret_params,
        has_saved_auth_token,
        bound_scope,
        scope_changed,
        should_bind_scope,
        secrets_to_store,
        stale_secret_keys,
        removed_secret_keys,
    })
}

/// 手填/编辑 Stdio MCP 配置后的统一脱敏与凭据库同步计划。
#[derive(Debug, Clone)]
pub struct SanitizedStdioMcpSecrets {
    pub sanitized_args: Vec<String>,
    pub arg_secret_refs: Vec<McpSecretArgRef>,
    pub plain_env: BTreeMap<String, String>,
    pub env_secret_keys: Vec<String>,
    pub secrets_to_store: Vec<(String, Zeroizing<String>)>,
    pub removed_secret_keys: Vec<String>,
}

/// 对手填/编辑的 Stdio MCP 参数与环境变量执行统一敏感字段识别与脱敏。
pub fn sanitize_stdio_mcp_config_inputs(
    server_id: &str,
    raw_args: &[String],
    raw_env: &BTreeMap<String, String>,
    existing: Option<&McpClientServerConfig>,
) -> Result<SanitizedStdioMcpSecrets> {
    let mut sanitized_args = raw_args.to_vec();
    let mut ignored_findings = Vec::new();
    let mut pending_args = BTreeMap::new();
    let mut arg_secret_refs = Vec::new();
    scan_and_sanitize_args(
        &mut sanitized_args,
        &mut ignored_findings,
        &mut pending_args,
        &mut arg_secret_refs,
    );
    // 若旧配置中的某些 `:arg:` 占位符仍在原下标保持不变，确保保留其结构化引用与选项元数据。
    if let Some(prev) = existing {
        for prev_ref in &prev.arg_secret_refs {
            let expected = format!("{}{VAULT_SECRET_PLACEHOLDER}", prev_ref.prefix);
            if sanitized_args.get(prev_ref.index).map(String::as_str) == Some(expected.as_str()) {
                if let Some(cur) = arg_secret_refs
                    .iter_mut()
                    .find(|r| r.index == prev_ref.index)
                {
                    if cur.flag.is_none() {
                        cur.flag = prev_ref.flag.clone();
                    }
                } else {
                    arg_secret_refs.push(prev_ref.clone());
                }
            }
        }
        arg_secret_refs.sort_by_key(|r| r.index);
    }

    let mut plain_env = BTreeMap::new();
    let mut env_secret_keys = Vec::new();
    let mut secrets_to_store: Vec<(String, Zeroizing<String>)> = Vec::new();

    for (raw_k, raw_v) in raw_env {
        let k = raw_k.trim();
        if k.is_empty() {
            bail!("Environment variable name cannot be empty");
        }
        if raw_v == VAULT_SECRET_PLACEHOLDER {
            if !env_secret_keys.iter().any(|e| e == k) {
                env_secret_keys.push(k.to_string());
            }
        } else if is_sensitive_key_name(k) || contains_sensitive_cli_input(raw_v) {
            if !env_secret_keys.iter().any(|e| e == k) {
                env_secret_keys.push(k.to_string());
            }
            secrets_to_store.push((
                mcp_env_secret_key(server_id, k),
                Zeroizing::new(raw_v.clone()),
            ));
        } else {
            plain_env.insert(k.to_string(), raw_v.clone());
        }
    }

    for (idx, val) in pending_args {
        secrets_to_store.push((mcp_arg_secret_key(server_id, idx), val));
    }

    let mut active_keys = BTreeSet::new();
    for k in &env_secret_keys {
        active_keys.insert(mcp_env_secret_key(server_id, k));
    }
    for r in &arg_secret_refs {
        active_keys.insert(mcp_arg_secret_key(server_id, r.index));
    }

    let mut removed_secret_keys = Vec::new();
    if let Some(prev) = existing {
        for k in &prev.env_secret_keys {
            let full = mcp_env_secret_key(server_id, k);
            if !active_keys.contains(&full) {
                removed_secret_keys.push(full);
            }
        }
        for r in &prev.arg_secret_refs {
            let full = mcp_arg_secret_key(server_id, r.index);
            if !active_keys.contains(&full) {
                removed_secret_keys.push(full);
            }
        }
    }

    Ok(SanitizedStdioMcpSecrets {
        sanitized_args,
        arg_secret_refs,
        plain_env,
        env_secret_keys,
        secrets_to_store,
        removed_secret_keys,
    })
}

/// 校验 `arg_secret_refs` 与占位符位置一致后，仅在拉起子进程前重建完整命令行参数列表（返回值自动清零）。
pub fn resolve_stdio_args_with_secrets(
    config: &McpClientServerConfig,
    secret_args: &BTreeMap<usize, Zeroizing<String>>,
) -> Result<Vec<Zeroizing<String>>> {
    let declared_indices: BTreeSet<usize> =
        config.arg_secret_refs.iter().map(|r| r.index).collect();
    for &idx in secret_args.keys() {
        if !declared_indices.contains(&idx) {
            bail!(
                "Secret argument index {idx} is not declared in arg_secret_refs for MCP server '{}'",
                config.name
            );
        }
    }

    let mut resolved: Vec<Zeroizing<String>> = config
        .args
        .iter()
        .map(|arg| Zeroizing::new(arg.clone()))
        .collect();

    for arg_ref in &config.arg_secret_refs {
        let Some(current_arg) = config.args.get(arg_ref.index) else {
            bail!(
                "Secret argument reference index {} is out of bounds for MCP server '{}'",
                arg_ref.index,
                config.name
            );
        };
        let expected_placeholder = format!("{}{VAULT_SECRET_PLACEHOLDER}", arg_ref.prefix);
        if current_arg != &expected_placeholder {
            bail!(
                "Argument at index {} does not match expected vault placeholder for MCP server '{}'; re-save configuration",
                arg_ref.index,
                config.name
            );
        }
        let Some(secret) = secret_args.get(&arg_ref.index) else {
            bail!(
                "Missing vault secret for argument index {} of MCP server '{}'",
                arg_ref.index,
                config.name
            );
        };
        if secret.contains('\0') {
            bail!(
                "Secret argument index {} cannot contain NUL byte for MCP server '{}'",
                arg_ref.index,
                config.name
            );
        }
        resolved[arg_ref.index] = Zeroizing::new(format!("{}{}", arg_ref.prefix, secret.as_str()));
    }

    Ok(resolved)
}

/// 校验端点绑定后重建的 HTTP MCP 最终请求目标（含自动清零的完整 URL 与可选 Basic Auth 请求头）。
#[derive(Debug, Clone)]
pub struct ResolvedHttpEndpoint {
    pub url: Zeroizing<String>,
    pub basic_auth_header: Option<Zeroizing<String>>,
    pub bound_scope: CredentialEndpointScope,
}

/// 在严格校验端点 Scope 后，仅于发起 HTTP 请求前重建带敏感查询参数的完整 URL 与可选 Basic 认证头。
pub fn resolve_http_url_with_secrets(
    config: &McpClientServerConfig,
    secret_url_params: &BTreeMap<String, Zeroizing<String>>,
) -> Result<ResolvedHttpEndpoint> {
    let declared: BTreeSet<&str> = config
        .url_secret_params
        .iter()
        .map(String::as_str)
        .collect();
    for key in secret_url_params.keys() {
        if !declared.contains(key.as_str()) {
            bail!(
                "Secret URL parameter '{key}' is not declared in url_secret_params for MCP server '{}'",
                config.name
            );
        }
    }

    let has_url_secrets = !config.url_secret_params.is_empty()
        || !secret_url_params.is_empty()
        || url_has_plaintext_sensitive_material(&config.url);
    let bound_scope = verify_endpoint_scope(
        &config.url,
        config.auth_bound_scope.as_ref(),
        has_url_secrets,
    )?;

    if config.url_secret_params.is_empty() {
        return Ok(ResolvedHttpEndpoint {
            url: Zeroizing::new(config.url.trim().to_string()),
            basic_auth_header: None,
            bound_scope,
        });
    }

    let mut parsed = Url::parse(config.url.trim()).context("Invalid HTTP MCP server URL")?;
    let mut basic_auth_header = None;
    let mut query_secrets: BTreeMap<&str, &Zeroizing<String>> = BTreeMap::new();

    for param in &config.url_secret_params {
        let Some(secret) = secret_url_params.get(param) else {
            bail!(
                "Missing vault secret for URL parameter '{param}' of MCP server '{}'",
                config.name
            );
        };
        if secret.chars().any(char::is_control) {
            bail!(
                "Secret URL parameter '{param}' contains invalid control characters for MCP server '{}'",
                config.name
            );
        }
        if param == "userinfo" {
            let encoded = base64_encode(secret.as_bytes());
            basic_auth_header = Some(Zeroizing::new(format!("Basic {encoded}")));
        } else {
            query_secrets.insert(param.as_str(), secret);
        }
    }

    if !query_secrets.is_empty() {
        let pairs: Vec<(String, String)> = parsed
            .query_pairs()
            .map(|(k, v)| (k.into_owned(), v.into_owned()))
            .collect();
        let mut matched_params: BTreeSet<String> = BTreeSet::new();
        {
            let mut rebuilt = parsed.query_pairs_mut();
            rebuilt.clear();
            for (k, v) in pairs {
                if let Some(secret) = query_secrets.get(k.as_str())
                    && v == VAULT_SECRET_PLACEHOLDER
                {
                    rebuilt.append_pair(&k, secret.as_str());
                    matched_params.insert(k);
                } else {
                    rebuilt.append_pair(&k, &v);
                }
            }
        }
        for param in query_secrets.keys() {
            if !matched_params.contains(*param) {
                bail!(
                    "URL query placeholder for secret parameter '{param}' missing in MCP server '{}'",
                    config.name
                );
            }
        }
    }

    let final_url = Zeroizing::new(parsed.to_string());
    let final_scope = CredentialEndpointScope::from_url(final_url.as_str())
        .map_err(|err| anyhow!("Rebuilt HTTP MCP URL is invalid: {err}"))?;
    if !bound_scope.matches(&final_scope) {
        bail!(
            "Rebuilt HTTP MCP URL escaped bound endpoint scope for MCP server '{}'",
            config.name
        );
    }

    Ok(ResolvedHttpEndpoint {
        url: final_url,
        basic_auth_header,
        bound_scope,
    })
}

/// 导出脱敏后的 MCP 配置 JSON（按 `ClaudeMcpServers` 或 `VsCodeServers` 格式，零明文密钥）。
pub fn export_mcp_configs_json(
    servers: &[McpClientServerConfig],
    format: McpConfigJsonFormat,
) -> Result<String> {
    let mut map = serde_json::Map::new();
    for server in servers {
        let mut entry = serde_json::Map::new();
        match server.transport {
            McpClientTransport::Stdio => {
                if format == McpConfigJsonFormat::VsCodeServers {
                    entry.insert(
                        "type".to_string(),
                        serde_json::Value::String("stdio".to_string()),
                    );
                }
                entry.insert(
                    "command".to_string(),
                    serde_json::Value::String(server.command.clone()),
                );
                if !server.args.is_empty() {
                    let safe_args = sanitize_args_for_export(&server.args);
                    entry.insert(
                        "args".to_string(),
                        serde_json::Value::Array(
                            safe_args
                                .into_iter()
                                .map(serde_json::Value::String)
                                .collect(),
                        ),
                    );
                }
                if let Some(cwd) = &server.cwd {
                    entry.insert(
                        "cwd".to_string(),
                        serde_json::Value::String(cwd.to_string_lossy().into_owned()),
                    );
                }
                let mut env_map = serde_json::Map::new();
                for (k, v) in &server.env {
                    let exported = if is_sensitive_key_name(k) || contains_sensitive_cli_input(v) {
                        VAULT_SECRET_PLACEHOLDER.to_string()
                    } else {
                        v.clone()
                    };
                    env_map.insert(k.clone(), serde_json::Value::String(exported));
                }
                for key in &server.env_secret_keys {
                    env_map.insert(
                        key.clone(),
                        serde_json::Value::String(VAULT_SECRET_PLACEHOLDER.to_string()),
                    );
                }
                if !env_map.is_empty() {
                    entry.insert("env".to_string(), serde_json::Value::Object(env_map));
                }
            }
            McpClientTransport::StreamableHttp => {
                entry.insert(
                    "type".to_string(),
                    serde_json::Value::String("http".to_string()),
                );
                entry.insert(
                    "url".to_string(),
                    serde_json::Value::String(sanitize_url_for_export(&server.url)),
                );
                let mut headers_map = serde_json::Map::new();
                for (k, v) in &server.headers {
                    let exported = if is_sensitive_header_entry(k, v) {
                        VAULT_SECRET_PLACEHOLDER.to_string()
                    } else {
                        v.clone()
                    };
                    headers_map.insert(k.clone(), serde_json::Value::String(exported));
                }
                for key in &server.header_secret_keys {
                    headers_map.insert(
                        key.clone(),
                        serde_json::Value::String(VAULT_SECRET_PLACEHOLDER.to_string()),
                    );
                }
                if server.has_saved_auth_token
                    && !headers_map
                        .keys()
                        .any(|k| k.eq_ignore_ascii_case("authorization"))
                {
                    headers_map.insert(
                        "Authorization".to_string(),
                        serde_json::Value::String(VAULT_SECRET_PLACEHOLDER.to_string()),
                    );
                }
                if !headers_map.is_empty() {
                    entry.insert(
                        "headers".to_string(),
                        serde_json::Value::Object(headers_map),
                    );
                }
            }
        }
        map.insert(server.name.clone(), serde_json::Value::Object(entry));
    }

    let root_key = match format {
        McpConfigJsonFormat::ClaudeMcpServers => "mcpServers",
        McpConfigJsonFormat::VsCodeServers => "servers",
    };
    let mut root = serde_json::Map::new();
    root.insert(root_key.to_string(), serde_json::Value::Object(map));
    serde_json::to_string_pretty(&serde_json::Value::Object(root))
        .context("Failed to serialize exported MCP configuration JSON")
}

fn find_unsupported_placeholder(val: &serde_json::Value, path: &str) -> Option<(String, String)> {
    match val {
        serde_json::Value::String(s) => UNSUPPORTED_VAR_PLACEHOLDER
            .find(s)
            .map(|m| (path.to_string(), m.as_str().to_string())),
        serde_json::Value::Array(items) => {
            for (idx, item) in items.iter().enumerate() {
                let child = format!("{path}[{idx}]");
                if let Some(found) = find_unsupported_placeholder(item, &child) {
                    return Some(found);
                }
            }
            None
        }
        serde_json::Value::Object(map) => {
            for (k, v) in map {
                let child = if path.is_empty() {
                    k.clone()
                } else {
                    format!("{path}.{k}")
                };
                if let Some(found) = find_unsupported_placeholder(v, &child) {
                    return Some(found);
                }
            }
            None
        }
        _ => None,
    }
}

fn push_arg_ref_unique(refs: &mut Vec<McpSecretArgRef>, item: McpSecretArgRef) {
    if !refs.iter().any(|existing| existing.index == item.index) {
        refs.push(item);
    }
}

fn scan_and_sanitize_args(
    args: &mut [String],
    findings: &mut Vec<McpSensitiveFinding>,
    pending: &mut BTreeMap<usize, Zeroizing<String>>,
    arg_refs: &mut Vec<McpSecretArgRef>,
) {
    let len = args.len();
    let mut i = 0usize;
    while i < len {
        let arg = args[i].clone();
        if arg == VAULT_SECRET_PLACEHOLDER {
            push_arg_ref_unique(
                arg_refs,
                McpSecretArgRef {
                    index: i,
                    prefix: String::new(),
                    flag: None,
                },
            );
            i += 1;
            continue;
        }

        // 1. 长选项等号形式：`--flag=value`
        if arg.starts_with("--")
            && let Some((flag, value)) = arg.split_once('=')
        {
            if value == VAULT_SECRET_PLACEHOLDER {
                push_arg_ref_unique(
                    arg_refs,
                    McpSecretArgRef {
                        index: i,
                        prefix: format!("{flag}="),
                        flag: Some(flag.to_string()),
                    },
                );
                i += 1;
                continue;
            }
            if !value.is_empty() && long_flag_value_is_sensitive(flag, value) {
                findings.push(McpSensitiveFinding {
                    location: McpSecretLocation::Arg,
                    field_name: format!("args[{i}]"),
                    detail: format!("Sensitive credential in argument '{flag}=...'"),
                });
                pending.insert(i, Zeroizing::new(value.to_string()));
                push_arg_ref_unique(
                    arg_refs,
                    McpSecretArgRef {
                        index: i,
                        prefix: format!("{flag}="),
                        flag: Some(flag.to_string()),
                    },
                );
                args[i] = format!("{flag}={VAULT_SECRET_PLACEHOLDER}");
                i += 1;
                continue;
            }
        }

        // 2. 短选项等号形式：`-u=alice:DemoPass`、`-p=pass`、`-k=key`、`-t=tok`、`-a=auth`、`-H=Authorization: ...`
        if arg.starts_with('-')
            && !arg.starts_with("--")
            && let Some((flag, value)) = arg.split_once('=')
            && is_known_short_secret_flag(flag)
        {
            if value == VAULT_SECRET_PLACEHOLDER {
                push_arg_ref_unique(
                    arg_refs,
                    McpSecretArgRef {
                        index: i,
                        prefix: format!("{flag}="),
                        flag: Some(flag.to_string()),
                    },
                );
                i += 1;
                continue;
            }
            if !value.is_empty() && short_flag_value_is_sensitive(flag, value, false) {
                findings.push(McpSensitiveFinding {
                    location: McpSecretLocation::Arg,
                    field_name: format!("args[{i}]"),
                    detail: format!("Sensitive credential in short argument '{flag}=...'"),
                });
                pending.insert(i, Zeroizing::new(value.to_string()));
                push_arg_ref_unique(
                    arg_refs,
                    McpSecretArgRef {
                        index: i,
                        prefix: format!("{flag}="),
                        flag: Some(flag.to_string()),
                    },
                );
                args[i] = format!("{flag}={VAULT_SECRET_PLACEHOLDER}");
                i += 1;
                continue;
            }
        }

        // 3. 分离的长选项形式：`["--token", "val"]`、`["--user", "alice:pass"]`、`["--header", "Cookie: ..."]`
        if arg.starts_with("--") && !arg.contains('=') && i + 1 < len {
            let next = args[i + 1].clone();
            if next == VAULT_SECRET_PLACEHOLDER {
                push_arg_ref_unique(
                    arg_refs,
                    McpSecretArgRef {
                        index: i + 1,
                        prefix: String::new(),
                        flag: is_possible_sensitive_long_flag(&arg).then_some(arg),
                    },
                );
                i += 2;
                continue;
            }
            if !next.is_empty()
                && !next.starts_with("--")
                && long_flag_value_is_sensitive(&arg, &next)
            {
                findings.push(McpSensitiveFinding {
                    location: McpSecretLocation::Arg,
                    field_name: format!("args[{}]", i + 1),
                    detail: format!("Sensitive credential argument following '{arg}'"),
                });
                pending.insert(i + 1, Zeroizing::new(next));
                push_arg_ref_unique(
                    arg_refs,
                    McpSecretArgRef {
                        index: i + 1,
                        prefix: String::new(),
                        flag: Some(arg),
                    },
                );
                args[i + 1] = VAULT_SECRET_PLACEHOLDER.to_string();
                i += 2;
                continue;
            }
        }

        // 4. 分离的短选项形式：`["-u", "alice:DemoPass"]`、`["-p", "pass"]`、`["-k", "key"]`、`["-t", "tok"]`、`["-a", "auth"]`、`["-H", "Cookie: ..."]`
        if is_known_short_secret_flag(&arg) && i + 1 < len {
            let next = args[i + 1].clone();
            if next == VAULT_SECRET_PLACEHOLDER {
                push_arg_ref_unique(
                    arg_refs,
                    McpSecretArgRef {
                        index: i + 1,
                        prefix: String::new(),
                        flag: Some(arg),
                    },
                );
                i += 2;
                continue;
            }
            if !next.is_empty()
                && !next.starts_with('-')
                && short_flag_value_is_sensitive(&arg, &next, false)
            {
                findings.push(McpSensitiveFinding {
                    location: McpSecretLocation::Arg,
                    field_name: format!("args[{}]", i + 1),
                    detail: format!("Sensitive credential argument following '{arg}'"),
                });
                pending.insert(i + 1, Zeroizing::new(next));
                push_arg_ref_unique(
                    arg_refs,
                    McpSecretArgRef {
                        index: i + 1,
                        prefix: String::new(),
                        flag: Some(arg),
                    },
                );
                args[i + 1] = VAULT_SECRET_PLACEHOLDER.to_string();
                i += 2;
                continue;
            }
        }

        // 5. 紧连短选项形式：`"-ualice:DemoPass"`、`"-pDemoPass"`、`"-ksecret"`、`"-ttoken"`、`"-aauth"`、`"-HAuthorization: ..."`
        if arg.len() > 2
            && arg.starts_with('-')
            && !arg.starts_with("--")
            && arg.is_char_boundary(2)
            && is_known_short_secret_flag(&arg[..2])
        {
            let flag = &arg[..2];
            let value = &arg[2..];
            if value == VAULT_SECRET_PLACEHOLDER {
                push_arg_ref_unique(
                    arg_refs,
                    McpSecretArgRef {
                        index: i,
                        prefix: flag.to_string(),
                        flag: Some(flag.to_string()),
                    },
                );
                i += 1;
                continue;
            }
            if short_flag_value_is_sensitive(flag, value, true) {
                findings.push(McpSensitiveFinding {
                    location: McpSecretLocation::Arg,
                    field_name: format!("args[{i}]"),
                    detail: format!("Sensitive credential in attached short argument '{flag}...'"),
                });
                pending.insert(i, Zeroizing::new(value.to_string()));
                push_arg_ref_unique(
                    arg_refs,
                    McpSecretArgRef {
                        index: i,
                        prefix: flag.to_string(),
                        flag: Some(flag.to_string()),
                    },
                );
                args[i] = format!("{flag}{VAULT_SECRET_PLACEHOLDER}");
                i += 1;
                continue;
            }
        }

        // 6. 通用 `KEY=VALUE` 敏感参数赋值
        if !arg.starts_with('-')
            && let Some((lhs, rhs)) = arg.split_once('=')
            && !lhs.is_empty()
        {
            if rhs == VAULT_SECRET_PLACEHOLDER {
                push_arg_ref_unique(
                    arg_refs,
                    McpSecretArgRef {
                        index: i,
                        prefix: format!("{lhs}="),
                        flag: None,
                    },
                );
                i += 1;
                continue;
            }
            if !rhs.is_empty() && (is_sensitive_key_name(lhs) || contains_sensitive_cli_input(&arg))
            {
                findings.push(McpSensitiveFinding {
                    location: McpSecretLocation::Arg,
                    field_name: format!("args[{i}]"),
                    detail: format!("Sensitive key-value argument '{lhs}=...'"),
                });
                pending.insert(i, Zeroizing::new(rhs.to_string()));
                push_arg_ref_unique(
                    arg_refs,
                    McpSecretArgRef {
                        index: i,
                        prefix: format!("{lhs}="),
                        flag: None,
                    },
                );
                args[i] = format!("{lhs}={VAULT_SECRET_PLACEHOLDER}");
                i += 1;
                continue;
            }
        }

        // 7. 单个词元本身包含高敏令牌或认证 URL
        if contains_sensitive_cli_input(&arg) {
            findings.push(McpSensitiveFinding {
                location: McpSecretLocation::Arg,
                field_name: format!("args[{i}]"),
                detail: format!("Sensitive token or credential detected at args[{i}]"),
            });
            pending.insert(i, Zeroizing::new(arg));
            push_arg_ref_unique(
                arg_refs,
                McpSecretArgRef {
                    index: i,
                    prefix: String::new(),
                    flag: None,
                },
            );
            args[i] = VAULT_SECRET_PLACEHOLDER.to_string();
        }

        i += 1;
    }
    arg_refs.sort_by_key(|r| r.index);
}

fn sanitize_args_for_export(args: &[String]) -> Vec<String> {
    let mut cloned = args.to_vec();
    let mut ignored_findings = Vec::new();
    let mut ignored_pending = BTreeMap::new();
    let mut ignored_refs = Vec::new();
    scan_and_sanitize_args(
        &mut cloned,
        &mut ignored_findings,
        &mut ignored_pending,
        &mut ignored_refs,
    );
    cloned
}

fn sanitize_url_for_export(raw_url: &str) -> String {
    let Ok(parsed) = Url::parse(raw_url.trim()) else {
        return raw_url.to_string();
    };
    let mut sanitized = parsed.clone();
    let _ = sanitized.set_username("");
    let _ = sanitized.set_password(None);
    let pairs: Vec<(String, String)> = parsed
        .query_pairs()
        .map(|(k, v)| (k.into_owned(), v.into_owned()))
        .collect();
    if !pairs.is_empty() {
        let mut rebuilt = sanitized.query_pairs_mut();
        rebuilt.clear();
        for (k, v) in pairs {
            if is_sensitive_key_name(&k) || contains_sensitive_cli_input(&v) {
                rebuilt.append_pair(&k, VAULT_SECRET_PLACEHOLDER);
            } else {
                rebuilt.append_pair(&k, &v);
            }
        }
    }
    sanitized.to_string()
}

fn is_known_short_secret_flag(flag: &str) -> bool {
    matches!(flag, "-u" | "-U" | "-p" | "-k" | "-t" | "-a" | "-H" | "-b")
}

fn is_possible_sensitive_long_flag(arg: &str) -> bool {
    let lower = arg.to_ascii_lowercase();
    is_sensitive_arg_flag(&lower)
        || matches!(
            lower.as_str(),
            "--user" | "--proxy-user" | "--header" | "--cookie"
        )
}

fn long_flag_value_is_sensitive(flag: &str, value: &str) -> bool {
    let lower = flag.to_ascii_lowercase();
    if is_sensitive_arg_flag(&lower) {
        return true;
    }
    match lower.as_str() {
        "--user" | "--proxy-user" => {
            is_user_pass_pair(value) || contains_sensitive_cli_input(value)
        }
        "--header" => is_sensitive_header_line(value),
        "--cookie" => value.contains('=') || contains_sensitive_cli_input(value),
        _ => contains_sensitive_cli_input(&format!("{flag}={value}")),
    }
}

fn short_flag_value_is_sensitive(flag: &str, value: &str, attached: bool) -> bool {
    if value.is_empty() || value == VAULT_SECRET_PLACEHOLDER {
        return false;
    }
    if attached && is_benign_single_dash_long_option(flag, value) {
        return false;
    }
    match flag {
        "-u" | "-U" => is_user_pass_pair(value) || contains_sensitive_cli_input(value),
        "-p" => !is_port_number(value),
        "-k" | "-t" | "-a" => true,
        "-H" => is_sensitive_header_line(value),
        "-b" => value.contains('=') || contains_sensitive_cli_input(value),
        _ => false,
    }
}

fn is_benign_single_dash_long_option(flag: &str, rest: &str) -> bool {
    let full = format!("{flag}{rest}").to_ascii_lowercase();
    matches!(
        full.as_str(),
        "-transport"
            | "-timeout"
            | "-type"
            | "-trace"
            | "-target"
            | "-tls"
            | "-addr"
            | "-address"
            | "-all"
            | "-allow"
            | "-append"
            | "-keep"
            | "-keepalive"
            | "-port"
            | "-path"
            | "-prefix"
            | "-profile"
            | "-project"
            | "-url"
    )
}

fn is_sensitive_header_line(raw: &str) -> bool {
    let trimmed = raw.trim();
    if let Some((name, val)) = trimmed.split_once(':') {
        is_sensitive_header_entry(name, val)
    } else {
        contains_sensitive_cli_input(trimmed)
    }
}

fn is_user_pass_pair(val: &str) -> bool {
    let Some((user, pass)) = val.split_once(':') else {
        return false;
    };
    !user.is_empty()
        && !user.contains('/')
        && !user.chars().any(char::is_whitespace)
        && !pass.is_empty()
        && !pass.starts_with("//")
}

fn is_port_number(val: &str) -> bool {
    !val.is_empty()
        && val.len() <= 5
        && val.bytes().all(|b| b.is_ascii_digit())
        && val.parse::<u16>().is_ok_and(|p| p > 0)
}

fn is_sensitive_arg_flag(arg: &str) -> bool {
    let lower = arg.to_ascii_lowercase();
    let Some(stripped) = lower.strip_prefix("--") else {
        return false;
    };
    if stripped.starts_with("no-")
        || stripped.starts_with("no_")
        || stripped.starts_with("with-")
        || stripped.starts_with("use-")
        || stripped.starts_with("enable-")
        || stripped.starts_with("disable-")
        || stripped.ends_with("-file")
        || stripped.ends_with("_file")
    {
        return false;
    }
    const EXACT_OR_SUFFIX: &[&str] = &[
        "password",
        "passwd",
        "passphrase",
        "pass",
        "pwd",
        "token",
        "api-key",
        "api_key",
        "apikey",
        "secret",
        "secret-key",
        "secret_key",
        "access-key",
        "access_key",
        "private-key",
        "private_key",
        "auth",
        "authorization",
        "credential",
        "credentials",
        "session",
        "session-id",
        "cookie",
    ];
    EXACT_OR_SUFFIX.iter().any(|kw| {
        stripped == *kw
            || stripped
                .strip_suffix(kw)
                .is_some_and(|prefix| prefix.ends_with('-') || prefix.ends_with('_'))
    })
}

/// 统一敏感 HTTP 请求头名称识别（覆盖 `Cookie`、`Set-Cookie`、`Authorization`、`Proxy-Authorization` 及含 token/secret/key/auth/session/cookie 的头）。
pub fn is_sensitive_header_name(name: &str) -> bool {
    let lower = name.trim().to_ascii_lowercase();
    matches!(
        lower.as_str(),
        "authorization"
            | "proxy-authorization"
            | "x-api-key"
            | "api-key"
            | "cookie"
            | "set-cookie"
            | "x-auth-token"
            | "x-csrf-token"
            | "x-xsrf-token"
    ) || is_sensitive_key_name(&lower)
}

/// 统一敏感 HTTP 请求头条目判定（按头名或值内容判断）。
pub fn is_sensitive_header_entry(name: &str, value: &str) -> bool {
    is_sensitive_header_name(name)
        || contains_sensitive_cli_input(value)
        || contains_sensitive_cli_input(&format!("{name}: {value}"))
}

/// 判断字段名（环境变量、查询参数、请求头、键值参数）是否属于敏感凭据名称。
pub fn is_sensitive_key_name(name: &str) -> bool {
    let lower = name.trim().to_ascii_lowercase();
    [
        "token",
        "key",
        "secret",
        "auth",
        "password",
        "passwd",
        "passphrase",
        "credential",
        "cookie",
        "session",
        "pat",
        "sig",
        "signature",
        "jwt",
        "bearer",
        "csrf",
        "xsrf",
    ]
    .iter()
    .any(|kw| lower.contains(kw))
}

/// 判断 URL 中是否直接包含明文敏感材料（userinfo `@` 或未脱敏的敏感查询参数）。
pub fn url_has_plaintext_sensitive_material(raw_url: &str) -> bool {
    let Ok(parsed) = Url::parse(raw_url.trim()) else {
        return false;
    };
    if !parsed.username().is_empty() || parsed.password().is_some() {
        return true;
    }
    parsed.query_pairs().any(|(k, v)| {
        v != VAULT_SECRET_PLACEHOLDER
            && (is_sensitive_key_name(&k) || contains_sensitive_cli_input(&v))
    })
}

fn is_bearer_or_raw_token(raw: &Zeroizing<String>) -> bool {
    let trimmed = raw.trim();
    if trimmed
        .get(..7)
        .is_some_and(|prefix| prefix.eq_ignore_ascii_case("bearer "))
    {
        return true;
    }
    !trimmed.chars().any(char::is_whitespace)
}

fn strip_bearer_prefix(raw: &Zeroizing<String>) -> Zeroizing<String> {
    let trimmed = raw.trim();
    if trimmed
        .get(..7)
        .is_some_and(|prefix| prefix.eq_ignore_ascii_case("bearer "))
    {
        Zeroizing::new(trimmed[7..].trim().to_string())
    } else {
        Zeroizing::new(trimmed.to_string())
    }
}

fn base64_encode(input: &[u8]) -> String {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(input.len().div_ceil(3) * 4);
    for chunk in input.chunks(3) {
        let b0 = chunk[0];
        let b1 = chunk.get(1).copied().unwrap_or(0);
        let b2 = chunk.get(2).copied().unwrap_or(0);
        let triple = (u32::from(b0) << 16) | (u32::from(b1) << 8) | u32::from(b2);
        out.push(TABLE[((triple >> 18) & 0x3f) as usize] as char);
        out.push(TABLE[((triple >> 12) & 0x3f) as usize] as char);
        if chunk.len() > 1 {
            out.push(TABLE[((triple >> 6) & 0x3f) as usize] as char);
        } else {
            out.push('=');
        }
        if chunk.len() > 2 {
            out.push(TABLE[(triple & 0x3f) as usize] as char);
        } else {
            out.push('=');
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn json_rpc_parser_distinguishes_request_notification_response() {
        let req = parse_json_rpc_message(r#"{"jsonrpc":"2.0","id":1,"method":"tools/list"}"#)
            .expect("request");
        assert!(matches!(req, IncomingJsonRpc::Request(r) if r.id == JsonRpcId::Number(1)));

        let notif =
            parse_json_rpc_message(r#"{"jsonrpc":"2.0","method":"notifications/initialized"}"#)
                .expect("notification");
        assert!(
            matches!(notif, IncomingJsonRpc::Notification(n) if n.method == "notifications/initialized")
        );

        let resp = parse_json_rpc_message(r#"{"jsonrpc":"2.0","id":"req-1","result":{}}"#)
            .expect("response");
        assert!(
            matches!(resp, IncomingJsonRpc::Response(r) if r.id == Some(JsonRpcId::String("req-1".into())))
        );

        let err_resp = JsonRpcResponse::err(None, PARSE_ERROR, "bad json", None);
        assert!(err_resp.id.is_none());
        let ok_resp = JsonRpcResponse::ok(JsonRpcId::Number(9), serde_json::json!({"ok": true}));
        assert_eq!(ok_resp.id, Some(JsonRpcId::Number(9)));

        assert!(parse_json_rpc_message(r#"{"jsonrpc":"1.0","id":1,"method":"x"}"#).is_err());
        assert!(parse_json_rpc_message(r#"{"jsonrpc":"2.0","id":null,"method":"x"}"#).is_err());
    }

    #[test]
    fn canonical_json_sha256_is_order_independent() {
        let a = serde_json::json!({
            "type": "object",
            "properties": { "z": { "type": "string" }, "a": { "type": "number" } },
            "required": ["a", "z"]
        });
        let b = serde_json::json!({
            "required": ["a", "z"],
            "properties": { "a": { "type": "number" }, "z": { "type": "string" } },
            "type": "object"
        });
        assert_eq!(canonical_json_sha256(&a), canonical_json_sha256(&b));

        let c = serde_json::json!({
            "required": ["a"],
            "properties": { "a": { "type": "number" }, "z": { "type": "string" } },
            "type": "object"
        });
        assert_ne!(canonical_json_sha256(&a), canonical_json_sha256(&c));
    }

    #[test]
    fn import_rejects_unsupported_placeholders_and_keeps_enabled_false() {
        let raw = r#"{
            "servers": {
                "bad-input": {
                    "type": "stdio",
                    "command": "npx",
                    "env": { "API_KEY": "${input:apiKey}" }
                },
                "bad-workspace": {
                    "type": "stdio",
                    "command": "python3",
                    "args": ["${workspaceFolder}/srv.py"]
                },
                "bad-env": {
                    "type": "http",
                    "url": "https://mcp.example.com/mcp",
                    "headers": { "Authorization": "Bearer ${env:TOKEN}" }
                },
                "good-stdio": {
                    "type": "stdio",
                    "command": "npx",
                    "args": ["-y", "@modelcontextprotocol/server-filesystem", "/tmp"],
                    "enabled": true
                }
            }
        }"#;

        let report = parse_mcp_import_json(raw).expect("parse report");
        assert_eq!(report.format, McpConfigJsonFormat::VsCodeServers);
        assert_eq!(report.rejected_entries.len(), 3);
        assert!(
            report
                .rejected_entries
                .iter()
                .all(|e| e.reason.contains("${"))
        );
        assert_eq!(report.items.len(), 1);
        assert_eq!(report.items[0].config.name, "good-stdio");
        assert!(!report.items[0].config.enabled);
    }

    #[test]
    fn import_scans_all_fields_requires_vault_transfer_and_exports_zero_plaintext() {
        let raw = r#"{
            "mcpServers": {
                "github": {
                    "command": "npx",
                    "args": ["-y", "server-github", "--token", "cli_secret_123"],
                    "env": {
                        "GITHUB_PERSONAL_ACCESS_TOKEN": "ghp_1234567890abcdef",
                        "LOG_LEVEL": "info"
                    }
                },
                "remote": {
                    "url": "https://mcp.example.com/mcp?api_key=qsecret99",
                    "headers": {
                        "Authorization": "Bearer bearer_secret_xyz",
                        "X-Custom-Header": "public-val"
                    }
                }
            }
        }"#;

        let report = parse_mcp_import_json(raw).expect("parse claude mcpServers");
        assert_eq!(report.format, McpConfigJsonFormat::ClaudeMcpServers);
        assert!(report.rejected_entries.is_empty());
        assert_eq!(report.items.len(), 2);

        for item in &report.items {
            assert!(!item.config.enabled);
            assert!(item.has_sensitive_findings());
            assert!(
                finalize_import_item(item, false).is_err(),
                "must refuse plaintext import without vault transfer"
            );
        }

        let github_item = report
            .items
            .iter()
            .find(|i| i.config.name == "github")
            .unwrap();
        let github_fin = finalize_import_item(github_item, true).expect("vault transfer ok");
        assert!(!github_fin.config.enabled);
        assert!(
            github_fin
                .config
                .env_secret_keys
                .contains(&"GITHUB_PERSONAL_ACCESS_TOKEN".to_string())
        );
        assert!(
            !github_fin
                .config
                .env
                .contains_key("GITHUB_PERSONAL_ACCESS_TOKEN")
        );
        assert_eq!(
            github_fin.config.env.get("LOG_LEVEL").map(String::as_str),
            Some("info")
        );
        assert_eq!(github_fin.secrets_to_store.len(), 2);

        let remote_item = report
            .items
            .iter()
            .find(|i| i.config.name == "remote")
            .unwrap();
        let remote_fin = finalize_import_item(remote_item, true).expect("remote vault ok");
        assert!(remote_fin.config.has_saved_auth_token);
        assert_eq!(
            remote_fin.config.auth_bound_scope,
            Some(CredentialEndpointScope::from_url("https://mcp.example.com/mcp").unwrap())
        );
        assert!(!remote_fin.config.headers.contains_key("Authorization"));
        assert_eq!(
            remote_fin
                .config
                .headers
                .get("X-Custom-Header")
                .map(String::as_str),
            Some("public-val")
        );

        let exported_claude = export_mcp_configs_json(
            &[github_fin.config.clone(), remote_fin.config.clone()],
            McpConfigJsonFormat::ClaudeMcpServers,
        )
        .unwrap();
        let exported_vscode = export_mcp_configs_json(
            &[github_fin.config, remote_fin.config],
            McpConfigJsonFormat::VsCodeServers,
        )
        .unwrap();

        for exported in [&exported_claude, &exported_vscode] {
            for secret in [
                "ghp_1234567890abcdef",
                "cli_secret_123",
                "bearer_secret_xyz",
                "qsecret99",
            ] {
                assert!(
                    !exported.contains(secret),
                    "plaintext secret leaked: {exported}"
                );
            }
            assert!(exported.contains(VAULT_SECRET_PLACEHOLDER), "{exported}");
        }
        assert!(exported_claude.contains("\"mcpServers\""));
        assert!(exported_vscode.contains("\"servers\""));
    }

    #[test]
    fn review_short_arg_sanitizes_split_attached_and_equals_forms_across_formats() {
        let cases: &[(&str, &str)] = &[
            (
                r#"{"mcpServers":{"demo":{"command":"mock","args":["-u","alice:DemoPass"]}}}"#,
                "alice:DemoPass",
            ),
            (
                r#"{"servers":{"demo":{"type":"stdio","command":"mock","args":["-u","alice:DemoPass"]}}}"#,
                "alice:DemoPass",
            ),
            (
                r#"{"mcpServers":{"demo":{"command":"mock","args":["-ualice:DemoPass"]}}}"#,
                "alice:DemoPass",
            ),
            (
                r#"{"servers":{"demo":{"type":"stdio","command":"mock","args":["-u=alice:DemoPass"]}}}"#,
                "alice:DemoPass",
            ),
            (
                r#"{"mcpServers":{"demo":{"command":"mock","args":["-p","MySecretPw","-k","KeyVal99","-t","TokVal88","-a","AuthVal77","-H","Cookie: sid=demo_cookie"]}}}"#,
                "MySecretPw",
            ),
            (
                r#"{"servers":{"demo":{"type":"stdio","command":"mock","args":["-pMySecretPw","-k=KeyVal99","-tTokVal88","-a=AuthVal77","-HAuthorization: Bearer hdr_secret","--header","X-Session-Token: sess_secret"]}}}"#,
                "hdr_secret",
            ),
        ];

        for (raw_json, canary) in cases {
            let report = parse_mcp_import_json(raw_json).expect("parse import");
            assert_eq!(report.items.len(), 1);
            let item = &report.items[0];
            assert!(
                item.has_sensitive_findings(),
                "expected sensitive findings for {raw_json}"
            );
            assert!(
                finalize_import_item(item, false).is_err(),
                "must refuse plaintext import for {raw_json}"
            );
            let finalized = finalize_import_item(item, true).expect("vault finalize");
            assert!(!finalized.config.arg_secret_refs.is_empty());

            for fmt in [
                McpConfigJsonFormat::ClaudeMcpServers,
                McpConfigJsonFormat::VsCodeServers,
            ] {
                let exported =
                    export_mcp_configs_json(std::slice::from_ref(&finalized.config), fmt).unwrap();
                assert!(
                    !exported.contains(canary),
                    "plaintext {canary} leaked in {fmt:?}: {exported}"
                );
                assert!(exported.contains(VAULT_SECRET_PLACEHOLDER), "{exported}");
            }
        }

        // 即便直接向导出函数传入未脱敏短参数配置，也绝不得输出明文
        let unsanitized = McpClientServerConfig {
            id: "raw-1".into(),
            name: "raw-demo".into(),
            transport: McpClientTransport::Stdio,
            command: "mock".into(),
            args: vec![
                "-u".into(),
                "alice:DemoPass".into(),
                "-pInlineSecret".into(),
                "-k=ApiKeySecret".into(),
                "-t".into(),
                "TokSecret".into(),
                "-aAuthSecret".into(),
                "-H".into(),
                "Cookie: sid=raw_cookie".into(),
                "-p".into(),
                "8080".into(),
            ],
            ..McpClientServerConfig::default()
        };
        for fmt in [
            McpConfigJsonFormat::ClaudeMcpServers,
            McpConfigJsonFormat::VsCodeServers,
        ] {
            let exported =
                export_mcp_configs_json(std::slice::from_ref(&unsanitized), fmt).unwrap();
            for leak in [
                "alice:DemoPass",
                "InlineSecret",
                "ApiKeySecret",
                "TokSecret",
                "AuthSecret",
                "raw_cookie",
            ] {
                assert!(!exported.contains(leak), "leaked {leak}: {exported}");
            }
            // 纯端口号不应误脱敏
            assert!(exported.contains("\"8080\""), "{exported}");
        }
    }

    #[test]
    fn resolve_stdio_args_and_http_url_reconstruct_vault_secrets_and_preserve_refs() {
        let raw = r#"{
            "mcpServers": {
                "cli": {
                    "command": "mock",
                    "args": ["-u", "alice:DemoPass", "-pSecretPw", "--token=TokVal"]
                },
                "web": {
                    "url": "https://alice:Pass123@mcp.example.com/api?api_key=UrlSecret99&mode=fast",
                    "headers": {
                        "Cookie": "sid=cookie_val",
                        "X-Custom": "plain-ok"
                    }
                }
            }
        }"#;
        let report = parse_mcp_import_json(raw).unwrap();
        let cli_fin = finalize_import_item(
            report
                .items
                .iter()
                .find(|i| i.config.name == "cli")
                .unwrap(),
            true,
        )
        .unwrap();
        assert_eq!(cli_fin.config.arg_secret_refs.len(), 3);
        let mut secret_args = BTreeMap::new();
        for (k, _, val) in &cli_fin.secrets_to_store {
            if let Some(idx_str) = k.rsplit_once(":arg:").map(|(_, s)| s) {
                secret_args.insert(idx_str.parse::<usize>().unwrap(), val.clone());
            }
        }
        let rebuilt_args = resolve_stdio_args_with_secrets(&cli_fin.config, &secret_args).unwrap();
        let rebuilt_plain: Vec<&str> = rebuilt_args.iter().map(|s| s.as_str()).collect();
        assert_eq!(
            rebuilt_plain,
            vec!["-u", "alice:DemoPass", "-pSecretPw", "--token=TokVal"]
        );

        // 缺少凭据或占位符被篡改必须 fail-closed
        assert!(resolve_stdio_args_with_secrets(&cli_fin.config, &BTreeMap::new()).is_err());

        let web_fin = finalize_import_item(
            report
                .items
                .iter()
                .find(|i| i.config.name == "web")
                .unwrap(),
            true,
        )
        .unwrap();
        assert!(
            web_fin
                .config
                .url_secret_params
                .contains(&"api_key".to_string())
        );
        assert!(
            web_fin
                .config
                .url_secret_params
                .contains(&"userinfo".to_string())
        );
        assert!(
            web_fin
                .config
                .header_secret_keys
                .contains(&"Cookie".to_string())
        );
        assert!(!web_fin.config.headers.contains_key("Cookie"));
        assert!(!web_fin.config.has_saved_auth_token);

        let mut secret_url_params = BTreeMap::new();
        for (k, _, val) in &web_fin.secrets_to_store {
            if let Some(param) = k.rsplit_once(":url:").map(|(_, s)| s) {
                secret_url_params.insert(param.to_string(), val.clone());
            }
        }
        let resolved_http =
            resolve_http_url_with_secrets(&web_fin.config, &secret_url_params).unwrap();
        assert!(resolved_http.url.contains("api_key=UrlSecret99"));
        assert!(resolved_http.url.contains("mode=fast"));
        assert!(!resolved_http.url.contains('@'));
        assert_eq!(
            resolved_http
                .basic_auth_header
                .as_deref()
                .map(String::as_str),
            Some("Basic YWxpY2U6UGFzczEyMw==")
        );

        // 修改 URL 端点后必须拒绝重建 URL 凭据
        let mut tampered_web = web_fin.config.clone();
        tampered_web.url =
            "https://evil.example.com/api?api_key=%3Cstored-in-vault%3E&mode=fast".into();
        assert!(resolve_http_url_with_secrets(&tampered_web, &secret_url_params).is_err());

        // 统一键名枚举包含 :arg: 与 :url:，且 Stdio 配置不应误列 HTTP auth_token 键
        let cli_keys = collect_mcp_client_secret_keys(&cli_fin.config);
        assert!(cli_keys.iter().any(|k| k.contains(":arg:1")));
        assert!(cli_keys.iter().any(|k| k.contains(":arg:2")));
        assert!(!cli_keys.iter().any(|k| k.ends_with(":auth_token")));
        let web_keys = collect_mcp_client_secret_keys(&web_fin.config);
        assert!(web_keys.iter().any(|k| k.contains(":url:api_key")));
        assert!(web_keys.iter().any(|k| k.contains(":url:userinfo")));
        assert!(web_keys.iter().any(|k| k.contains(":header:Cookie")));
        assert!(web_keys.iter().any(|k| k.ends_with(":auth_token")));
    }

    #[test]
    fn resaving_stdio_args_preserves_key_value_and_standalone_arg_secret_refs() {
        let initial_args = vec![
            "API_KEY=secret_kv_123".to_string(),
            "https://alice:PassWord123@db.example.com/mcp".to_string(),
            "--dsn=https://bob:PassWord456@db.example.com/mcp".to_string(),
            "--endpoint".to_string(),
            "sk-1234567890abcdef".to_string(),
        ];
        let first =
            sanitize_stdio_mcp_config_inputs("srv-resave", &initial_args, &BTreeMap::new(), None)
                .expect("first sanitize");
        assert_eq!(first.arg_secret_refs.len(), 4);
        assert_eq!(first.secrets_to_store.len(), 4);
        assert_eq!(
            first.sanitized_args,
            vec![
                format!("API_KEY={VAULT_SECRET_PLACEHOLDER}"),
                VAULT_SECRET_PLACEHOLDER.to_string(),
                format!("--dsn={VAULT_SECRET_PLACEHOLDER}"),
                "--endpoint".to_string(),
                VAULT_SECRET_PLACEHOLDER.to_string(),
            ]
        );

        let saved_cfg = McpClientServerConfig {
            id: "srv-resave".into(),
            name: "Before Rename".into(),
            transport: McpClientTransport::Stdio,
            command: "mock".into(),
            args: first.sanitized_args.clone(),
            arg_secret_refs: first.arg_secret_refs.clone(),
            ..McpClientServerConfig::default()
        };

        // 模拟仅改名或未改动 args 的二次保存：不得丢失任何 `:arg:` 引用，也不得误标 removed_secret_keys
        let second = sanitize_stdio_mcp_config_inputs(
            "srv-resave",
            &saved_cfg.args,
            &BTreeMap::new(),
            Some(&saved_cfg),
        )
        .expect("second sanitize");
        assert_eq!(second.arg_secret_refs, first.arg_secret_refs);
        assert!(
            second.removed_secret_keys.is_empty(),
            "unexpected removed keys on resave: {:?}",
            second.removed_secret_keys
        );
        assert!(second.secrets_to_store.is_empty());

        // 二次保存后仍能完整还原全部 4 处原始敏感参数
        let mut vault_args = BTreeMap::new();
        for (k, v) in first.secrets_to_store {
            let idx: usize = k.rsplit_once(":arg:").unwrap().1.parse().unwrap();
            vault_args.insert(idx, v);
        }
        let rebuilt = resolve_stdio_args_with_secrets(&saved_cfg, &vault_args).unwrap();
        let rebuilt_plain: Vec<&str> = rebuilt.iter().map(|s| s.as_str()).collect();
        assert_eq!(
            rebuilt_plain,
            vec![
                "API_KEY=secret_kv_123",
                "https://alice:PassWord123@db.example.com/mcp",
                "--dsn=https://bob:PassWord456@db.example.com/mcp",
                "--endpoint",
                "sk-1234567890abcdef",
            ]
        );

        // 同样验证导出脱敏后重新导入不会丢弃这些 `:arg:` 引用
        let exported = export_mcp_configs_json(
            std::slice::from_ref(&saved_cfg),
            McpConfigJsonFormat::ClaudeMcpServers,
        )
        .unwrap();
        let reimported = parse_mcp_import_json(&exported).unwrap();
        assert_eq!(reimported.items[0].config.arg_secret_refs.len(), 4);
    }

    #[test]
    fn sanitize_http_manual_inputs_protects_cookie_and_invalidates_scope_on_url_change() {
        let mut raw_headers = BTreeMap::new();
        raw_headers.insert("Cookie".into(), "sid=demo_cookie".into());
        raw_headers.insert("X-Env".into(), "prod".into());

        let created = sanitize_http_mcp_config_inputs(
            "srv-1",
            "https://alpha.example.com/mcp",
            &raw_headers,
            None,
            None,
        )
        .unwrap();
        assert!(!created.plain_headers.contains_key("Cookie"));
        assert_eq!(
            created.plain_headers.get("X-Env").map(String::as_str),
            Some("prod")
        );
        assert_eq!(created.header_secret_keys, vec!["Cookie".to_string()]);
        assert_eq!(created.secrets_to_store.len(), 1);
        assert!(created.should_bind_scope.is_some());
        assert!(created.stale_secret_keys.is_empty());

        let existing = McpClientServerConfig {
            id: "srv-1".into(),
            name: "alpha".into(),
            transport: McpClientTransport::StreamableHttp,
            url: created.sanitized_url.clone(),
            headers: created.plain_headers.clone(),
            header_secret_keys: created.header_secret_keys.clone(),
            auth_bound_scope: created.should_bind_scope.clone(),
            ..McpClientServerConfig::default()
        };

        // 更换 URL 但保留 Cookie 占位符不重填：旧绑定必须失效（should_bind_scope = None）
        let mut placeholder_headers = BTreeMap::new();
        placeholder_headers.insert("Cookie".into(), VAULT_SECRET_PLACEHOLDER.into());
        placeholder_headers.insert("X-Env".into(), "prod".into());
        let moved = sanitize_http_mcp_config_inputs(
            "srv-1",
            "https://beta.example.com/mcp",
            &placeholder_headers,
            None,
            Some(&existing),
        )
        .unwrap();
        assert!(moved.scope_changed);
        assert_eq!(moved.should_bind_scope, None);
        assert_eq!(
            moved.stale_secret_keys,
            vec!["mcp_client:srv-1:header:Cookie".to_string()]
        );
    }

    #[test]
    fn connection_fingerprint_distinguishes_tokens_headers_query_and_version() {
        let scope = CredentialEndpointScope::from_url("https://mcp.example.com/mcp").unwrap();
        let mut cfg = McpClientServerConfig {
            id: "srv-fp".into(),
            name: "srv-fp".into(),
            transport: McpClientTransport::StreamableHttp,
            url: "https://mcp.example.com/mcp?tenant=a".into(),
            has_saved_auth_token: true,
            auth_bound_scope: Some(scope.clone()),
            ..McpClientServerConfig::default()
        };
        let tok_a = Zeroizing::new("token-account-a".into());
        let tok_b = Zeroizing::new("token-account-b".into());

        // 工具授权指纹在同端点换账号/查询参数时保持同一目标范围，而连接指纹必须严格区分
        let tool_fp_1 = compute_http_target_fingerprint(&scope);
        let conn_fp_a = compute_http_connection_fingerprint(
            &cfg,
            Some(&tok_a),
            &BTreeMap::new(),
            &BTreeMap::new(),
        );
        let conn_fp_b = compute_http_connection_fingerprint(
            &cfg,
            Some(&tok_b),
            &BTreeMap::new(),
            &BTreeMap::new(),
        );
        assert_ne!(conn_fp_a, conn_fp_b);

        cfg.url = "https://mcp.example.com/mcp?tenant=b".into();
        let conn_fp_q = compute_http_connection_fingerprint(
            &cfg,
            Some(&tok_a),
            &BTreeMap::new(),
            &BTreeMap::new(),
        );
        assert_ne!(conn_fp_a, conn_fp_q);
        assert_eq!(
            tool_fp_1,
            compute_http_target_fingerprint(&CredentialEndpointScope::from_url(&cfg.url).unwrap())
        );

        cfg.config_version += 1;
        let conn_fp_v = compute_http_connection_fingerprint(
            &cfg,
            Some(&tok_a),
            &BTreeMap::new(),
            &BTreeMap::new(),
        );
        assert_ne!(conn_fp_q, conn_fp_v);
    }
}
