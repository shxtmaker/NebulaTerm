//! MCP `2025-11-25` 协议核心消息类型、指纹计算与 `mcpServers`/`servers` 安全互导。
//!
//! 安全边界：
//! - 外部服务端自报的 [`McpToolAnnotations`]（如 `readOnlyHint`）属于**不可信输入**，
//!   绝不作为工具免确认或自动放行依据；
//! - 配置导入时检测不支持的 `${...}` 变量占位符并直接拒绝该项；
//! - 全字段扫描 `headers`、`env`、`args` 与 `url` 敏感凭据，新导入配置强制 `enabled = false`，
//!   且配置导出仅输出 [`VAULT_SECRET_PLACEHOLDER`]，绝不泄露明文密钥。

use crate::redact::contains_sensitive_cli_input;
use anyhow::{Context, Result, anyhow, bail};
use core_model::{CredentialEndpointScope, McpClientServerConfig, McpClientTransport, new_id};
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

/// 计算 Streamable HTTP MCP Server 目标的确定性指纹（绑定 `CredentialEndpointScope`）。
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
                    if v != VAULT_SECRET_PLACEHOLDER
                        && (is_sensitive_key_name(&k) || contains_sensitive_cli_input(&v))
                    {
                        sensitive_findings.push(McpSensitiveFinding {
                            location: McpSecretLocation::Url,
                            field_name: k.clone(),
                            detail: format!("Sensitive query parameter '{k}' detected in URL"),
                        });
                        pending_secret_url_params.insert(k.clone(), Zeroizing::new(v));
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
                    if val_str != VAULT_SECRET_PLACEHOLDER
                        && (is_sensitive_header_name(k)
                            || contains_sensitive_cli_input(val_str)
                            || contains_sensitive_cli_input(&format!("{k}: {val_str}")))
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
            format!("mcp_client:{}:env:{k}", config.id),
            scope.clone(),
            val.clone(),
        ));
    }

    for (k, val) in &item.pending_secret_headers {
        config.headers.remove(k);
        let bound = scope
            .clone()
            .context("HTTP header secret requires valid CredentialEndpointScope")?;
        if k.eq_ignore_ascii_case("authorization") {
            config.has_saved_auth_token = true;
            config.auth_bound_scope = Some(bound.clone());
            let token = strip_bearer_prefix(val);
            secrets_to_store.push((
                format!("mcp_client:{}:auth_token", config.id),
                Some(bound),
                token,
            ));
        } else {
            if !config.header_secret_keys.contains(k) {
                config.header_secret_keys.push(k.clone());
            }
            config.auth_bound_scope = Some(bound.clone());
            secrets_to_store.push((
                format!("mcp_client:{}:header:{k}", config.id),
                Some(bound),
                val.clone(),
            ));
        }
    }

    for (idx, val) in &item.pending_secret_args {
        secrets_to_store.push((
            format!("mcp_client:{}:arg:{idx}", config.id),
            scope.clone(),
            val.clone(),
        ));
    }

    for (param, val) in &item.pending_secret_url_params {
        let bound = scope
            .clone()
            .context("URL secret requires valid CredentialEndpointScope")?;
        config.auth_bound_scope = Some(bound.clone());
        if item.had_url_userinfo && param == "userinfo" {
            config.has_saved_auth_token = true;
        }
        secrets_to_store.push((
            format!("mcp_client:{}:url:{param}", config.id),
            Some(bound),
            val.clone(),
        ));
    }

    Ok(FinalizedMcpImport {
        config,
        secrets_to_store,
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
                    let exported = if is_sensitive_header_name(k)
                        || contains_sensitive_cli_input(v)
                        || contains_sensitive_cli_input(&format!("{k}: {v}"))
                    {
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

fn scan_and_sanitize_args(
    args: &mut [String],
    findings: &mut Vec<McpSensitiveFinding>,
    pending: &mut BTreeMap<usize, Zeroizing<String>>,
) {
    let mut skip_indices = BTreeSet::new();
    let len = args.len();
    for i in 0..len {
        if skip_indices.contains(&i) {
            continue;
        }
        let arg = args[i].clone();
        if arg == VAULT_SECRET_PLACEHOLDER {
            continue;
        }

        // 检查 `--flag=value` 形式
        if let Some((flag, value)) = arg.split_once('=')
            && !value.is_empty()
            && value != VAULT_SECRET_PLACEHOLDER
            && (is_sensitive_arg_flag(flag) || contains_sensitive_cli_input(&arg))
        {
            findings.push(McpSensitiveFinding {
                location: McpSecretLocation::Arg,
                field_name: format!("args[{i}]"),
                detail: format!("Sensitive credential in argument '{flag}=...'"),
            });
            pending.insert(i, Zeroizing::new(value.to_string()));
            args[i] = format!("{flag}={VAULT_SECRET_PLACEHOLDER}");
            continue;
        }

        // 检查 `--flag value` 或 `-u user:pass` 分离形式
        if is_sensitive_arg_flag(&arg)
            && i + 1 < len
            && !args[i + 1].is_empty()
            && args[i + 1] != VAULT_SECRET_PLACEHOLDER
            && !args[i + 1].starts_with("--")
        {
            let secret = args[i + 1].clone();
            findings.push(McpSensitiveFinding {
                location: McpSecretLocation::Arg,
                field_name: format!("args[{}]", i + 1),
                detail: format!("Sensitive credential argument following '{arg}'"),
            });
            pending.insert(i + 1, Zeroizing::new(secret));
            args[i + 1] = VAULT_SECRET_PLACEHOLDER.to_string();
            skip_indices.insert(i + 1);
            continue;
        }

        // 检查单个词元本身是否包含凭据（如令牌、认证 URL、`-u user:pass`）
        if contains_sensitive_cli_input(&arg) {
            findings.push(McpSensitiveFinding {
                location: McpSecretLocation::Arg,
                field_name: format!("args[{i}]"),
                detail: format!("Sensitive token or credential detected at args[{i}]"),
            });
            pending.insert(i, Zeroizing::new(arg));
            args[i] = VAULT_SECRET_PLACEHOLDER.to_string();
        }
    }
}

fn sanitize_args_for_export(args: &[String]) -> Vec<String> {
    let mut cloned = args.to_vec();
    let mut ignored_findings = Vec::new();
    let mut ignored_pending = BTreeMap::new();
    scan_and_sanitize_args(&mut cloned, &mut ignored_findings, &mut ignored_pending);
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

fn is_sensitive_arg_flag(arg: &str) -> bool {
    let lower = arg.to_ascii_lowercase();
    let Some(stripped) = lower.strip_prefix("--") else {
        return false;
    };
    if stripped.starts_with("no-") || stripped.starts_with("with-") {
        return false;
    }
    matches!(
        stripped,
        "password" | "passwd" | "passphrase" | "token" | "api-key" | "apikey" | "secret"
    ) || stripped.ends_with("-password")
        || stripped.ends_with("-token")
        || stripped.ends_with("-api-key")
        || stripped.ends_with("-secret")
}

fn is_sensitive_header_name(name: &str) -> bool {
    let lower = name.trim().to_ascii_lowercase();
    matches!(
        lower.as_str(),
        "authorization" | "proxy-authorization" | "x-api-key" | "api-key" | "cookie" | "set-cookie"
    ) || is_sensitive_key_name(&lower)
}

fn is_sensitive_key_name(name: &str) -> bool {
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
        "pat",
        "sig",
        "signature",
        "jwt",
    ]
    .iter()
    .any(|kw| lower.contains(kw))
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
}
