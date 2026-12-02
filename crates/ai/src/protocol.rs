use crate::{AiEvent, CliAdapterKind};
use anyhow::{Context, Result, bail, ensure};
use serde_json::Value;
use std::collections::HashMap;

pub(crate) const MAX_LINE_BYTES: usize = 1024 * 1024;
pub(crate) const MAX_OUTPUT_BYTES: usize = 8 * 1024 * 1024;
const MAX_RECORDS: usize = 32_768;

pub(crate) enum Protocol {
    Anthropic(AnthropicStreamProtocol),
    Codex(CodexProtocol),
    Gemini(GeminiProtocol),
    PlainText(PlainTextProtocol),
}

impl Protocol {
    pub(crate) fn for_adapter(adapter: CliAdapterKind) -> Self {
        match adapter {
            CliAdapterKind::QoderStreamJson => Self::Anthropic(AnthropicStreamProtocol::qoder()),
            CliAdapterKind::ClaudeStreamJson => Self::Anthropic(AnthropicStreamProtocol::claude()),
            CliAdapterKind::CodexJson => Self::Codex(CodexProtocol::default()),
            CliAdapterKind::GeminiStreamJson => Self::Gemini(GeminiProtocol::default()),
            CliAdapterKind::PlainText => Self::PlainText(PlainTextProtocol::default()),
        }
    }

    pub(crate) fn feed(&mut self, chunk: &[u8]) -> Result<Vec<AiEvent>> {
        match self {
            Self::Anthropic(p) => p.feed(chunk),
            Self::Codex(p) => p.feed(chunk),
            Self::Gemini(p) => p.feed(chunk),
            Self::PlainText(p) => p.feed(chunk),
        }
    }

    pub(crate) fn eof(&mut self) -> Result<Vec<AiEvent>> {
        match self {
            Self::Anthropic(p) => p.eof(),
            Self::Codex(p) => p.eof(),
            Self::Gemini(p) => p.eof(),
            Self::PlainText(p) => p.eof(),
        }
    }

    pub(crate) fn success(&self) -> Option<bool> {
        match self {
            Self::Anthropic(p) => p.success,
            Self::Codex(p) => p.success,
            Self::Gemini(p) => p.success,
            Self::PlainText(p) => p.success,
        }
    }
}

#[derive(Default)]
struct NdjsonReader {
    line: Vec<u8>,
    bytes: usize,
    records: usize,
}

impl NdjsonReader {
    // Buffer bytes, not lossy strings: a UTF-8 codepoint or JSON escape can span reads.
    fn feed(
        &mut self,
        chunk: &[u8],
        label: &str,
        mut on_record: impl FnMut(Value) -> Result<()>,
    ) -> Result<()> {
        self.bytes = self.bytes.saturating_add(chunk.len());
        ensure!(
            self.bytes <= MAX_OUTPUT_BYTES,
            "{label} stdout exceeded output limit"
        );
        for part in chunk.split_inclusive(|byte| *byte == b'\n') {
            let complete = part.last() == Some(&b'\n');
            let part = if complete {
                &part[..part.len() - 1]
            } else {
                part
            };
            ensure!(
                self.line.len() + part.len() <= MAX_LINE_BYTES,
                "{label} JSON line exceeded size limit"
            );
            self.line.extend_from_slice(part);
            if complete {
                self.flush_line(label, &mut on_record)?;
            }
        }
        Ok(())
    }

    fn eof(&mut self, label: &str, mut on_record: impl FnMut(Value) -> Result<()>) -> Result<()> {
        if !self.line.is_empty() {
            self.flush_line(label, &mut on_record)?;
        }
        Ok(())
    }

    fn flush_line(
        &mut self,
        label: &str,
        on_record: &mut impl FnMut(Value) -> Result<()>,
    ) -> Result<()> {
        self.records += 1;
        ensure!(
            self.records <= MAX_RECORDS,
            "{label} stream exceeded record limit"
        );
        let bytes = std::mem::take(&mut self.line);
        let text = std::str::from_utf8(&bytes)
            .with_context(|| format!("{label} stdout contains invalid UTF-8"))?;
        if text.trim().is_empty() {
            return Ok(());
        }
        // Do not echo the offending line: it may contain secrets.
        let value: Value =
            serde_json::from_str(text).with_context(|| format!("Invalid {label} NDJSON record"))?;
        on_record(value)
    }
}

/// Shared streaming-JSON parser for Qoder CLI and Claude Code (`--output-format stream-json`).
pub(crate) struct AnthropicStreamProtocol {
    label: &'static str,
    strict_tools: bool,
    reader: NdjsonReader,
    transcript: String,
    streamed: String,
    assistants: HashMap<String, String>,
    last_assistant: String,
    result: Option<Value>,
    pub(crate) success: Option<bool>,
    failed: bool,
}

impl AnthropicStreamProtocol {
    pub(crate) fn qoder() -> Self {
        Self {
            label: "Qoder",
            strict_tools: true,
            reader: NdjsonReader::default(),
            transcript: String::new(),
            streamed: String::new(),
            assistants: HashMap::new(),
            last_assistant: String::new(),
            result: None,
            success: None,
            failed: false,
        }
    }

    pub(crate) fn claude() -> Self {
        Self {
            label: "Claude",
            strict_tools: false,
            reader: NdjsonReader::default(),
            transcript: String::new(),
            streamed: String::new(),
            assistants: HashMap::new(),
            last_assistant: String::new(),
            result: None,
            success: None,
            failed: false,
        }
    }

    pub(crate) fn feed(&mut self, chunk: &[u8]) -> Result<Vec<AiEvent>> {
        let mut events = Vec::new();
        let mut reader = std::mem::take(&mut self.reader);
        let res = reader.feed(chunk, self.label, |value| self.record(value, &mut events));
        self.reader = reader;
        res?;
        Ok(events)
    }

    pub(crate) fn eof(&mut self) -> Result<Vec<AiEvent>> {
        let mut events = Vec::new();
        let mut reader = std::mem::take(&mut self.reader);
        let res = reader.eof(self.label, |value| self.record(value, &mut events));
        self.reader = reader;
        res?;
        if self.result.is_none() {
            if self.strict_tools {
                bail!("{} stream ended without a result record", self.label);
            }
            if self.failed {
                self.success = Some(false);
            } else if !self.transcript.is_empty() {
                self.success = Some(true);
            } else {
                bail!("{} stream ended without output", self.label);
            }
        }
        Ok(events)
    }

    fn record(&mut self, value: Value, events: &mut Vec<AiEvent>) -> Result<()> {
        let label = self.label;
        let kind = value
            .get("type")
            .and_then(Value::as_str)
            .with_context(|| format!("{label} record has no string type"))?;
        if let Some(result) = &self.result {
            ensure!(
                kind == "result" && result == &value,
                "{label} sent a record after its terminal result"
            );
            return Ok(());
        }
        match kind {
            "system" if value["subtype"] == "init" => {
                if self.strict_tools {
                    let tools = value["tools"]
                        .as_array()
                        .with_context(|| format!("{label} init omitted its tools array"))?;
                    ensure!(
                        tools.is_empty(),
                        "{label} reported enabled tools despite tool restrictions; stopping"
                    );
                    events.push(AiEvent::Status(format!(
                        "{label} initialized; tools disabled"
                    )));
                } else {
                    events.push(AiEvent::Status(format!("{label} initialized")));
                }
            }
            "assistant" => {
                let content = value
                    .pointer("/message/content")
                    .with_context(|| format!("{label} assistant omitted message.content"))?;
                let mut text = String::new();
                if let Some(blocks) = content.as_array() {
                    for block in blocks {
                        match block["type"].as_str() {
                            Some("text") => {
                                text.push_str(block["text"].as_str().with_context(|| {
                                    format!("{label} text block is not a string")
                                })?)
                            }
                            Some("tool_use" | "server_tool_use") => {
                                if self.strict_tools {
                                    bail!(
                                        "{label} attempted tool use; stopping without executing anything"
                                    );
                                }
                                events.push(AiEvent::Status(format!(
                                    "{label} requested tool use (ignored in advisory mode)"
                                )));
                            }
                            _ => {}
                        }
                    }
                } else if let Some(content) = content.as_str() {
                    text.push_str(content);
                } else {
                    bail!("{label} message.content is neither text nor an array");
                }
                let id = value
                    .pointer("/message/id")
                    .or_else(|| value.get("uuid"))
                    .and_then(Value::as_str);
                if let Some(previous) = id.and_then(|id| self.assistants.get(id)) {
                    let suffix = text
                        .strip_prefix(previous.as_str())
                        .with_context(|| {
                            format!("{label} revised an already displayed assistant message")
                        })?
                        .to_owned();
                    push_text(&mut self.transcript, &suffix, events);
                } else if !self.streamed.is_empty() {
                    let suffix = text
                        .strip_prefix(self.streamed.as_str())
                        .with_context(|| format!("{label} final text differs from streamed text"))?
                        .to_owned();
                    push_text(&mut self.transcript, &suffix, events);
                } else if id.is_some() || text != self.last_assistant {
                    push_text(&mut self.transcript, &text, events);
                }
                self.streamed.clear();
                if let Some(id) = id {
                    self.assistants.insert(id.to_owned(), text.clone());
                }
                self.last_assistant = text;
            }
            "stream_event" => {
                let event = value
                    .get("event")
                    .with_context(|| format!("{label} stream_event omitted event"))?;
                self.handle_stream_event(event, events)?;
            }
            "content_block_delta" if !self.strict_tools => {
                self.handle_stream_event(&value, events)?;
            }
            "error" => {
                self.failed = true;
                self.success = Some(false);
                let message = value
                    .get("error")
                    .or_else(|| value.get("message"))
                    .map(display_value)
                    .unwrap_or_else(|| "unspecified error".into());
                events.push(AiEvent::Error(format!("{label} error: {message}")));
            }
            "result" => {
                let is_error = value
                    .get("is_error")
                    .map(|v| {
                        v.as_bool()
                            .with_context(|| format!("{label} result is_error is not a boolean"))
                    })
                    .transpose()?;
                let subtype = value
                    .get("subtype")
                    .map(|v| {
                        v.as_str()
                            .with_context(|| format!("{label} result subtype is not a string"))
                    })
                    .transpose()?;
                ensure!(
                    is_error.is_some() || subtype.is_some(),
                    "{label} result omitted success/error information"
                );
                let errors = collect_errors(value.get("errors"));
                let success = !self.failed
                    && is_error != Some(true)
                    && subtype.is_none_or(|s| s == "success")
                    && errors.is_empty();
                if !success {
                    let mut details = errors;
                    if let Some(text) = value["result"].as_str().filter(|v| !v.is_empty()) {
                        details.push(text.to_owned());
                    }
                    events.push(AiEvent::Error(format!(
                        "{label} result {}: {}",
                        subtype.unwrap_or("error"),
                        if details.is_empty() {
                            "request failed".into()
                        } else {
                            details.join("; ")
                        }
                    )));
                } else if let Some(text) = value["result"].as_str().filter(|v| !v.is_empty()) {
                    emit_unseen_result(&mut self.transcript, text, events);
                }
                self.success = Some(success);
                self.result = Some(value);
            }
            _ => {}
        }
        Ok(())
    }

    fn handle_stream_event(&mut self, event: &Value, events: &mut Vec<AiEvent>) -> Result<()> {
        let label = self.label;
        match event["type"].as_str() {
            Some("message_start") => self.streamed.clear(),
            Some("content_block_start") => {
                let block = &event["content_block"];
                if matches!(block["type"].as_str(), Some("tool_use" | "server_tool_use")) {
                    if self.strict_tools {
                        bail!("{label} streamed a tool request; stopping");
                    }
                    events.push(AiEvent::Status(format!(
                        "{label} requested tool use (ignored in advisory mode)"
                    )));
                    return Ok(());
                }
                if block["type"] == "text"
                    && let Some(text) = block["text"].as_str()
                {
                    self.streamed.push_str(text);
                    push_text(&mut self.transcript, text, events);
                }
            }
            Some("content_block_delta") if event["delta"]["type"] == "text_delta" => {
                let text = event["delta"]["text"]
                    .as_str()
                    .with_context(|| format!("{label} text_delta omitted text"))?;
                self.streamed.push_str(text);
                push_text(&mut self.transcript, text, events);
            }
            _ => {}
        }
        Ok(())
    }
}

/// Parser for OpenAI Codex CLI (`codex exec --json`).
#[derive(Default)]
pub(crate) struct CodexProtocol {
    reader: NdjsonReader,
    transcript: String,
    items: HashMap<String, String>,
    completed: bool,
    failed: bool,
    pub(crate) success: Option<bool>,
}

impl CodexProtocol {
    pub(crate) fn feed(&mut self, chunk: &[u8]) -> Result<Vec<AiEvent>> {
        let mut events = Vec::new();
        let mut reader = std::mem::take(&mut self.reader);
        let res = reader.feed(chunk, "Codex", |value| self.record(value, &mut events));
        self.reader = reader;
        res?;
        Ok(events)
    }

    pub(crate) fn eof(&mut self) -> Result<Vec<AiEvent>> {
        let mut events = Vec::new();
        let mut reader = std::mem::take(&mut self.reader);
        let res = reader.eof("Codex", |value| self.record(value, &mut events));
        self.reader = reader;
        res?;
        if self.success.is_none() {
            if self.failed {
                self.success = Some(false);
            } else if self.completed || !self.transcript.is_empty() {
                self.success = Some(true);
            } else {
                bail!("Codex stream ended without output or completion record");
            }
        }
        Ok(events)
    }

    fn record(&mut self, value: Value, events: &mut Vec<AiEvent>) -> Result<()> {
        let kind = value
            .get("type")
            .and_then(Value::as_str)
            .context("Codex record has no string type")?;
        match kind {
            "thread.started" => {
                events.push(AiEvent::Status("Codex session started".into()));
            }
            "turn.started" => {
                events.push(AiEvent::Status("Codex generating diagnosis...".into()));
            }
            "item.started" | "item.updated" | "item.completed" => {
                if let Some(item) = value.get("item") {
                    self.handle_item(item, events);
                }
            }
            "agent_message" => {
                if let Some(text) = extract_text_field(&value) {
                    emit_unseen_result(&mut self.transcript, &text, events);
                }
            }
            "response.output_text.delta" => {
                if let Some(delta) = value.get("delta").and_then(Value::as_str) {
                    push_text(&mut self.transcript, delta, events);
                }
            }
            "turn.completed" => {
                self.completed = true;
                self.success = Some(!self.failed);
            }
            "turn.failed" | "error" => {
                self.failed = true;
                self.success = Some(false);
                let message = value
                    .pointer("/error/message")
                    .or_else(|| value.get("error"))
                    .or_else(|| value.get("message"))
                    .map(display_value)
                    .unwrap_or_else(|| "unspecified Codex error".into());
                events.push(AiEvent::Error(format!("Codex error: {message}")));
            }
            _ => {}
        }
        Ok(())
    }

    fn handle_item(&mut self, item: &Value, events: &mut Vec<AiEvent>) {
        match item.get("type").and_then(Value::as_str) {
            Some("agent_message" | "assistant_message" | "message") => {
                let Some(text) = extract_text_field(item) else {
                    return;
                };
                if let Some(id) = item.get("id").and_then(Value::as_str) {
                    if let Some(prev) = self.items.get(id) {
                        if let Some(suffix) = text.strip_prefix(prev.as_str()) {
                            let suffix = suffix.to_owned();
                            push_text(&mut self.transcript, &suffix, events);
                        } else if text != *prev && !self.transcript.contains(text.trim()) {
                            push_text(&mut self.transcript, &text, events);
                        }
                    } else {
                        push_text(&mut self.transcript, &text, events);
                    }
                    self.items.insert(id.to_owned(), text);
                } else {
                    emit_unseen_result(&mut self.transcript, &text, events);
                }
            }
            Some("error") => {
                self.failed = true;
                self.success = Some(false);
                let msg = item
                    .get("message")
                    .or_else(|| item.get("text"))
                    .map(display_value)
                    .unwrap_or_else(|| "Codex item error".into());
                events.push(AiEvent::Error(format!("Codex error: {msg}")));
            }
            _ => {}
        }
    }
}

/// Parser for Gemini CLI (`gemini -p "" --output-format stream-json`).
#[derive(Default)]
pub(crate) struct GeminiProtocol {
    reader: NdjsonReader,
    transcript: String,
    streamed: String,
    result: Option<Value>,
    failed: bool,
    pub(crate) success: Option<bool>,
}

impl GeminiProtocol {
    pub(crate) fn feed(&mut self, chunk: &[u8]) -> Result<Vec<AiEvent>> {
        let mut events = Vec::new();
        let mut reader = std::mem::take(&mut self.reader);
        let res = reader.feed(chunk, "Gemini", |value| self.record(value, &mut events));
        self.reader = reader;
        res?;
        Ok(events)
    }

    pub(crate) fn eof(&mut self) -> Result<Vec<AiEvent>> {
        let mut events = Vec::new();
        let mut reader = std::mem::take(&mut self.reader);
        let res = reader.eof("Gemini", |value| self.record(value, &mut events));
        self.reader = reader;
        res?;
        if self.failed {
            self.success = Some(false);
        } else if self.result.is_none() {
            if !self.transcript.is_empty() {
                self.success = Some(true);
            } else {
                bail!("Gemini stream ended without output");
            }
        }
        Ok(events)
    }

    fn record(&mut self, value: Value, events: &mut Vec<AiEvent>) -> Result<()> {
        let kind = value
            .get("type")
            .and_then(Value::as_str)
            .context("Gemini record has no string type")?;
        match kind {
            "init" => {
                events.push(AiEvent::Status("Gemini CLI initialized".into()));
            }
            "message" => {
                let role = value.get("role").and_then(Value::as_str);
                if role == Some("user") {
                    return Ok(());
                }
                if let Some(text) = extract_text_field(&value) {
                    if value.get("delta").and_then(Value::as_bool) == Some(true) {
                        self.streamed.push_str(&text);
                        push_text(&mut self.transcript, &text, events);
                    } else if !self.streamed.is_empty() {
                        if let Some(suffix) = text.strip_prefix(self.streamed.as_str()) {
                            let suffix = suffix.to_owned();
                            push_text(&mut self.transcript, &suffix, events);
                        } else if !self.transcript.contains(text.trim()) {
                            push_text(&mut self.transcript, &text, events);
                        }
                        self.streamed.clear();
                    } else {
                        emit_unseen_result(&mut self.transcript, &text, events);
                    }
                }
            }
            "tool_use" | "tool_result" => {
                events.push(AiEvent::Status(
                    "Gemini tool event ignored in advisory mode".into(),
                ));
            }
            "error" => {
                self.failed = true;
                self.success = Some(false);
                let message = value
                    .pointer("/error/message")
                    .or_else(|| value.get("error"))
                    .or_else(|| value.get("message"))
                    .map(display_value)
                    .unwrap_or_else(|| "unspecified Gemini error".into());
                events.push(AiEvent::Error(format!("Gemini error: {message}")));
            }
            "result" => {
                let status = value.get("status").and_then(Value::as_str);
                let is_error = value.get("is_error").and_then(Value::as_bool);
                let errors = collect_errors(value.get("errors"));
                let success = !self.failed
                    && is_error != Some(true)
                    && status.is_none_or(|s| s == "success")
                    && errors.is_empty()
                    && value.get("error").is_none();
                if !success {
                    let mut details = errors;
                    if let Some(err) = value.get("error") {
                        details.push(display_value(err));
                    }
                    if let Some(msg) = value.get("message").and_then(Value::as_str)
                        && !msg.is_empty()
                    {
                        details.push(msg.to_owned());
                    }
                    events.push(AiEvent::Error(format!(
                        "Gemini result {}: {}",
                        status.unwrap_or("error"),
                        if details.is_empty() {
                            "request failed".into()
                        } else {
                            details.join("; ")
                        }
                    )));
                } else if let Some(text) = value
                    .get("response")
                    .or_else(|| value.get("result"))
                    .and_then(Value::as_str)
                    .filter(|v| !v.is_empty())
                {
                    emit_unseen_result(&mut self.transcript, text, events);
                }
                self.success = Some(success);
                self.result = Some(value);
            }
            _ => {}
        }
        Ok(())
    }
}

/// UTF-8 streaming plain-text parser for `opencode`, `aider`, `copilot`, `gh`, and custom CLIs.
#[derive(Default)]
pub(crate) struct PlainTextProtocol {
    utf8_buf: Vec<u8>,
    bytes: usize,
    saw_text: bool,
    pub(crate) success: Option<bool>,
}

impl PlainTextProtocol {
    pub(crate) fn feed(&mut self, chunk: &[u8]) -> Result<Vec<AiEvent>> {
        self.bytes = self.bytes.saturating_add(chunk.len());
        ensure!(
            self.bytes <= MAX_OUTPUT_BYTES,
            "AI CLI stdout exceeded output limit"
        );
        self.utf8_buf.extend_from_slice(chunk);
        let mut events = Vec::new();
        match std::str::from_utf8(&self.utf8_buf) {
            Ok(valid) => {
                if !valid.is_empty() {
                    if !valid.trim().is_empty() {
                        self.saw_text = true;
                    }
                    events.push(AiEvent::Text(valid.to_owned()));
                }
                self.utf8_buf.clear();
            }
            Err(err) => {
                let valid_up_to = err.valid_up_to();
                if valid_up_to > 0 {
                    let prefix = std::str::from_utf8(&self.utf8_buf[..valid_up_to])
                        .expect("valid_up_to prefix must be valid UTF-8");
                    if !prefix.trim().is_empty() {
                        self.saw_text = true;
                    }
                    events.push(AiEvent::Text(prefix.to_owned()));
                    self.utf8_buf.drain(..valid_up_to);
                }
                if err.error_len().is_some() {
                    bail!("AI CLI stdout contains invalid UTF-8");
                }
            }
        }
        Ok(events)
    }

    pub(crate) fn eof(&mut self) -> Result<Vec<AiEvent>> {
        if !self.utf8_buf.is_empty() {
            let remaining = std::str::from_utf8(&self.utf8_buf)
                .context("AI CLI stdout ended with incomplete or invalid UTF-8")?;
            let mut events = Vec::new();
            if !remaining.is_empty() {
                if !remaining.trim().is_empty() {
                    self.saw_text = true;
                }
                events.push(AiEvent::Text(remaining.to_owned()));
            }
            self.utf8_buf.clear();
            ensure!(self.saw_text, "AI CLI exited without producing any output");
            self.success = Some(true);
            return Ok(events);
        }
        ensure!(self.saw_text, "AI CLI exited without producing any output");
        self.success = Some(true);
        Ok(Vec::new())
    }
}

fn push_text(transcript: &mut String, text: &str, events: &mut Vec<AiEvent>) {
    if !text.is_empty() {
        transcript.push_str(text);
        events.push(AiEvent::Text(text.to_owned()));
    }
}

fn emit_unseen_result(transcript: &mut String, text: &str, events: &mut Vec<AiEvent>) {
    if transcript.is_empty() {
        push_text(transcript, text, events);
    } else if let Some(suffix) = text.strip_prefix(transcript.as_str()) {
        push_text(transcript, suffix, events);
    } else if !transcript.contains(text.trim()) {
        push_text(transcript, "\n", events);
        push_text(transcript, text, events);
    }
}

fn extract_text_field(value: &Value) -> Option<String> {
    if let Some(text) = value.get("text").and_then(Value::as_str) {
        return Some(text.to_owned());
    }
    if let Some(content) = value.get("content") {
        if let Some(text) = content.as_str() {
            return Some(text.to_owned());
        }
        if let Some(parts) = content.as_array() {
            let mut out = String::new();
            for part in parts {
                if let Some(text) = part.get("text").and_then(Value::as_str) {
                    out.push_str(text);
                }
            }
            if !out.is_empty() {
                return Some(out);
            }
        }
    }
    if let Some(message) = value.get("message").and_then(Value::as_str) {
        return Some(message.to_owned());
    }
    None
}

fn collect_errors(raw: Option<&Value>) -> Vec<String> {
    match raw {
        None | Some(Value::Null) => Vec::new(),
        Some(Value::Array(values)) => values
            .iter()
            .map(display_value)
            .filter(|v| !v.is_empty())
            .collect(),
        Some(Value::String(text)) if text.is_empty() => Vec::new(),
        Some(value) => vec![display_value(value)],
    }
}

fn display_value(value: &Value) -> String {
    value
        .as_str()
        .map(str::to_owned)
        .unwrap_or_else(|| value.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn texts(events: &[AiEvent]) -> String {
        events
            .iter()
            .filter_map(|event| match event {
                AiEvent::Text(text) => Some(text.as_str()),
                _ => None,
            })
            .collect()
    }

    #[test]
    fn every_byte_boundary_handles_utf8_crlf_and_no_final_newline() {
        let input = concat!(
            "\r\n{\"type\":\"system\",\"subtype\":\"init\",\"tools\":[]}\r\n",
            "{\"type\":\"assistant\",\"message\":{\"content\":[{\"type\":\"text\",\"text\":\"café 世界\\nOK\"}]}}\n",
            "{\"type\":\"result\",\"subtype\":\"success\",\"is_error\":false,\"result\":\"café 世界\\nOK\"}"
        );
        for split in 0..=input.len() {
            let mut parser = Protocol::for_adapter(CliAdapterKind::QoderStreamJson);
            let mut events = parser.feed(&input.as_bytes()[..split]).unwrap();
            events.extend(parser.feed(&input.as_bytes()[split..]).unwrap());
            events.extend(parser.eof().unwrap());
            assert_eq!(texts(&events), "café 世界\nOK");
            assert_eq!(parser.success(), Some(true));
        }
        let mut parser = Protocol::for_adapter(CliAdapterKind::QoderStreamJson);
        let mut events = Vec::new();
        for byte in input.as_bytes() {
            events.extend(parser.feed(&[*byte]).unwrap());
        }
        events.extend(parser.eof().unwrap());
        assert_eq!(texts(&events), "café 世界\nOK");
    }

    #[test]
    fn deltas_assistant_and_result_do_not_duplicate_text() {
        let records = [
            serde_json::json!({"type":"stream_event","event":{"type":"message_start"}}),
            serde_json::json!({"type":"stream_event","event":{"type":"content_block_delta","delta":{"type":"text_delta","text":"hel"}}}),
            serde_json::json!({"type":"stream_event","event":{"type":"content_block_delta","delta":{"type":"text_delta","text":"lo"}}}),
            serde_json::json!({"type":"assistant","message":{"id":"m1","content":[{"type":"text","text":"hello!"}]}}),
            serde_json::json!({"type":"assistant","message":{"id":"m1","content":[{"type":"text","text":"hello!"}]}}),
            serde_json::json!({"type":"result","is_error":false,"subtype":"success","result":"hello!"}),
        ];
        let mut parser = Protocol::for_adapter(CliAdapterKind::QoderStreamJson);
        let mut events = Vec::new();
        for record in records {
            events.extend(parser.feed(format!("{record}\n").as_bytes()).unwrap());
        }
        events.extend(parser.eof().unwrap());
        assert_eq!(texts(&events), "hello!");
    }

    #[test]
    fn reports_result_errors_and_supports_result_only() {
        for result in [
            serde_json::json!({"type":"result","is_error":true,"result":"login required"}),
            serde_json::json!({"type":"result","subtype":"error_max_turns","errors":["limit reached"]}),
            serde_json::json!({"type":"result","is_error":false,"subtype":"success","errors":[{"message":"failed"}]}),
        ] {
            let mut parser = Protocol::for_adapter(CliAdapterKind::QoderStreamJson);
            let events = parser.feed(format!("{result}\n").as_bytes()).unwrap();
            assert_eq!(parser.success(), Some(false));
            assert!(events.iter().any(|e| matches!(e, AiEvent::Error(_))));
            assert!(texts(&events).is_empty());
        }
        let mut parser = Protocol::for_adapter(CliAdapterKind::QoderStreamJson);
        let events = parser
            .feed(b"{\"type\":\"result\",\"is_error\":false,\"result\":\"answer\"}\n")
            .unwrap();
        assert_eq!(texts(&events), "answer");
    }

    #[test]
    fn qoder_malformed_truncated_overlong_and_tool_records_fail_closed() {
        for input in [
            b"not JSON\n".as_slice(),
            b"\xff\n",
            b"[]\n",
            b"{\"type\":\"system\",\"subtype\":\"init\",\"tools\":[\"Bash\"]}\n",
            b"{\"type\":\"assistant\",\"message\":{\"content\":[{\"type\":\"tool_use\",\"name\":\"Bash\",\"input\":{\"command\":\"touch hacked\"}}]}}\n",
        ] {
            assert!(
                Protocol::for_adapter(CliAdapterKind::QoderStreamJson)
                    .feed(input)
                    .is_err()
            );
        }
        let mut parser = Protocol::for_adapter(CliAdapterKind::QoderStreamJson);
        parser.feed(b"{\"type\":").unwrap();
        assert!(parser.eof().is_err());
        assert!(
            Protocol::for_adapter(CliAdapterKind::QoderStreamJson)
                .eof()
                .is_err()
        );
        assert!(
            Protocol::for_adapter(CliAdapterKind::QoderStreamJson)
                .feed(&vec![b'x'; MAX_LINE_BYTES + 1])
                .is_err()
        );
        let mut oversized = AnthropicStreamProtocol::qoder();
        oversized.reader.bytes = MAX_OUTPUT_BYTES;
        assert!(oversized.feed(b"x").is_err());
    }

    #[test]
    fn claude_stream_json_allows_init_tools_and_parses_stream() {
        let records = [
            serde_json::json!({"type":"system","subtype":"init","tools":["Bash","Read"]}),
            serde_json::json!({"type":"stream_event","event":{"type":"content_block_delta","delta":{"type":"text_delta","text":"Check "}}}),
            serde_json::json!({"type":"assistant","message":{"id":"msg_1","content":[{"type":"text","text":"Check sshd_config"}]}}),
            serde_json::json!({"type":"result","subtype":"success","is_error":false,"result":"Check sshd_config"}),
        ];
        let mut parser = Protocol::for_adapter(CliAdapterKind::ClaudeStreamJson);
        let mut events = Vec::new();
        for r in records {
            events.extend(parser.feed(format!("{r}\n").as_bytes()).unwrap());
        }
        events.extend(parser.eof().unwrap());
        assert_eq!(texts(&events), "Check sshd_config");
        assert_eq!(parser.success(), Some(true));
        assert!(events.iter().any(|e| matches!(e, AiEvent::Status(_))));
    }

    #[test]
    fn codex_json_parses_thread_items_and_failures() {
        let records = [
            serde_json::json!({"type":"thread.started","thread_id":"t1"}),
            serde_json::json!({"type":"turn.started"}),
            serde_json::json!({"type":"item.updated","item":{"id":"i1","type":"agent_message","text":"Verify "}}),
            serde_json::json!({"type":"item.completed","item":{"id":"i1","type":"agent_message","text":"Verify authorized_keys permissions."}}),
            serde_json::json!({"type":"turn.completed","usage":{"input_tokens":10,"output_tokens":5}}),
        ];
        let mut parser = Protocol::for_adapter(CliAdapterKind::CodexJson);
        let mut events = Vec::new();
        for r in records {
            events.extend(parser.feed(format!("{r}\n").as_bytes()).unwrap());
        }
        events.extend(parser.eof().unwrap());
        assert_eq!(texts(&events), "Verify authorized_keys permissions.");
        assert_eq!(parser.success(), Some(true));

        let mut failed = Protocol::for_adapter(CliAdapterKind::CodexJson);
        let err_events = failed
            .feed(b"{\"type\":\"turn.failed\",\"error\":{\"message\":\"auth expired\"}}\n")
            .unwrap();
        assert_eq!(failed.success(), Some(false));
        assert!(
            err_events
                .iter()
                .any(|e| matches!(e, AiEvent::Error(msg) if msg.contains("auth expired")))
        );
    }

    #[test]
    fn gemini_stream_json_ignores_user_echo_and_deduplicates_deltas() {
        let records = [
            serde_json::json!({"type":"init","session_id":"s1","model":"gemini-2.5-pro"}),
            serde_json::json!({"type":"message","role":"user","content":"Why did ssh fail?"}),
            serde_json::json!({"type":"message","role":"assistant","content":"Check ","delta":true}),
            serde_json::json!({"type":"message","role":"assistant","content":"logs.","delta":true}),
            serde_json::json!({"type":"message","role":"assistant","content":"Check logs."}),
            serde_json::json!({"type":"result","status":"success","response":"Check logs."}),
        ];
        let mut parser = Protocol::for_adapter(CliAdapterKind::GeminiStreamJson);
        let mut events = Vec::new();
        for r in records {
            events.extend(parser.feed(format!("{r}\n").as_bytes()).unwrap());
        }
        events.extend(parser.eof().unwrap());
        assert_eq!(texts(&events), "Check logs.");
        assert_eq!(parser.success(), Some(true));
    }

    #[test]
    fn task23_gemini_error_after_success_result_dominates_terminal_outcome() {
        // 1. 整块流：先收到 result(status=success)，随后又收到 error，终态必须严格判败。
        let records = [
            serde_json::json!({"type":"init","session_id":"s1","model":"gemini-2.5-pro"}),
            serde_json::json!({"type":"message","role":"assistant","content":"Partial answer"}),
            serde_json::json!({"type":"result","status":"success","response":"Partial answer"}),
            serde_json::json!({"type":"error","error":{"message":"quota exceeded after result"}}),
        ];
        let payload: String = records.iter().map(|r| format!("{r}\n")).collect();
        let mut parser = Protocol::for_adapter(CliAdapterKind::GeminiStreamJson);
        let mut events = parser.feed(payload.as_bytes()).unwrap();
        events.extend(parser.eof().unwrap());
        assert_eq!(parser.success(), Some(false));
        assert!(
            events
                .iter()
                .any(|e| matches!(e, AiEvent::Error(m) if m.contains("quota exceeded")))
        );

        // 2. 分片 JSON（逐字节/跨分片）输入下，result(success) -> error 同样必须判败。
        let mut chunked = Protocol::for_adapter(CliAdapterKind::GeminiStreamJson);
        let mut chunk_events = Vec::new();
        for byte in payload.as_bytes() {
            chunk_events.extend(chunked.feed(&[*byte]).unwrap());
        }
        chunk_events.extend(chunked.eof().unwrap());
        assert_eq!(chunked.success(), Some(false));
        assert!(
            chunk_events
                .iter()
                .any(|e| matches!(e, AiEvent::Error(m) if m.contains("quota exceeded")))
        );
    }

    #[test]
    fn plain_text_protocol_handles_byte_by_byte_utf8_and_empty_eof() {
        let sample = "Diagnosis: 世界 café OK\n";
        let mut parser = Protocol::for_adapter(CliAdapterKind::PlainText);
        let mut events = Vec::new();
        for byte in sample.as_bytes() {
            events.extend(parser.feed(&[*byte]).unwrap());
        }
        events.extend(parser.eof().unwrap());
        assert_eq!(texts(&events), sample);
        assert_eq!(parser.success(), Some(true));

        let mut empty = Protocol::for_adapter(CliAdapterKind::PlainText);
        assert!(empty.feed(b"   \n").unwrap().is_empty() || empty.eof().is_err());

        let mut invalid = Protocol::for_adapter(CliAdapterKind::PlainText);
        assert!(invalid.feed(b"\xff\xfe").is_err());
    }
}
