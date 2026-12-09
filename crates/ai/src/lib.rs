//! NebulaTerm AI 与安全辅助核心库（`nebulaterm-ai`）。
//!
//! - [`redact`]：启发式敏感上下文脱敏（[`redact_context`]）与命令行敏感凭据检测
//!   （[`contains_sensitive_cli_input`]），明确非完整 DLP，不能替代外发授权与人工确认；
//! - [`danger`]：命令行与 SFTP 删除高危风险分级器（[`assess_command`]、
//!   [`assess_sftp_delete`]），仅用于 UI 风险标注与理由提示，绝不作为命令自动放行依据；
//! - [`http_client`]：共享受控 HTTP/HTTPS 传输（接收端 Scope 强校验、禁止 `3xx` 重定向带凭据、取消与字节上限）；
//! - [`llm`]：OpenAI 兼容流式对话与 Tool Calling 引擎、连接探测与结构化 JSON 提取；
//! - [`mcp`]：MCP `2025-11-25` 协议、双向 Client/Server 与 `--mcp-stdio` 桥接；
//! - [`predict`]：纯本地命令融合预测、60+ 中英文运维意图离线词典与自然语言触发检测。

pub mod danger;
pub mod http_client;
pub mod llm;
pub mod mcp;
pub mod predict;
pub mod redact;

pub use danger::{RiskAssessment, RiskLevel, RiskReason, assess_command, assess_sftp_delete};
pub use http_client::{is_insecure_non_loopback_http, verify_endpoint_scope};
pub use llm::{
    ChatMessage, ChatRole, LlmChatRequest, LlmProbeResult, LlmResponse, LlmStreamEvent, LlmUsage,
    ToolCall, ToolDefinition, build_chat_completions_url, build_models_url,
    extract_structured_json, probe_connection, stream_chat_completion,
    validate_request_credentials,
};
pub use redact::{contains_sensitive_cli_input, redact_context};
