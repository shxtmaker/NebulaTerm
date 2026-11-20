use crate::AiEvent;
use anyhow::{Context, Result, bail, ensure};
use serde_json::Value;
use std::collections::HashMap;

pub(crate) const MAX_LINE_BYTES: usize = 1024 * 1024;
pub(crate) const MAX_OUTPUT_BYTES: usize = 8 * 1024 * 1024;
const MAX_RECORDS: usize = 32_768;

#[derive(Default)]
pub(crate) struct Protocol {
    line: Vec<u8>,
    bytes: usize,
    records: usize,
    transcript: String,
    streamed: String,
    assistants: HashMap<String, String>,
    last_assistant: String,
    result: Option<Value>,
    pub(crate) success: Option<bool>,
    failed: bool,
}

impl Protocol {
    // Buffer bytes, not lossy strings: a UTF-8 codepoint or JSON escape can span reads.
    pub(crate) fn feed(&mut self, chunk: &[u8]) -> Result<Vec<AiEvent>> {
        self.bytes = self.bytes.saturating_add(chunk.len());
        ensure!(
            self.bytes <= MAX_OUTPUT_BYTES,
            "Qoder stdout exceeded output limit"
        );
        let mut events = Vec::new();
        for part in chunk.split_inclusive(|byte| *byte == b'\n') {
            let complete = part.last() == Some(&b'\n');
            let part = if complete {
                &part[..part.len() - 1]
            } else {
                part
            };
            ensure!(
                self.line.len() + part.len() <= MAX_LINE_BYTES,
                "Qoder JSON line exceeded size limit"
            );
            self.line.extend_from_slice(part);
            if complete {
                self.flush_line(&mut events)?;
            }
        }
        Ok(events)
    }

    pub(crate) fn eof(&mut self) -> Result<Vec<AiEvent>> {
        let mut events = Vec::new();
        if !self.line.is_empty() {
            self.flush_line(&mut events)?;
        }
        ensure!(
            self.result.is_some(),
            "Qoder stream ended without a result record"
        );
        Ok(events)
    }

    fn flush_line(&mut self, events: &mut Vec<AiEvent>) -> Result<()> {
        self.records += 1;
        ensure!(
            self.records <= MAX_RECORDS,
            "Qoder stream exceeded record limit"
        );
        let bytes = std::mem::take(&mut self.line);
        let text = std::str::from_utf8(&bytes).context("Qoder stdout contains invalid UTF-8")?;
        if text.trim().is_empty() {
            return Ok(());
        }
        // Do not echo the offending line: it may contain secrets.
        let value: Value = serde_json::from_str(text).context("Invalid Qoder NDJSON record")?;
        self.record(value, events)
    }

    fn record(&mut self, value: Value, events: &mut Vec<AiEvent>) -> Result<()> {
        let kind = value
            .get("type")
            .and_then(Value::as_str)
            .context("Qoder record has no string type")?;
        if let Some(result) = &self.result {
            ensure!(
                kind == "result" && result == &value,
                "Qoder sent a record after its terminal result"
            );
            return Ok(());
        }
        match kind {
            "system" if value["subtype"] == "init" => {
                let tools = value["tools"]
                    .as_array()
                    .context("Qoder init omitted its tools array")?;
                ensure!(
                    tools.is_empty(),
                    "Qoder reported enabled tools despite tool restrictions; stopping"
                );
                events.push(AiEvent::Status("Qoder initialized; tools disabled".into()));
            }
            "assistant" => {
                let content = value
                    .pointer("/message/content")
                    .context("Qoder assistant omitted message.content")?;
                let mut text = String::new();
                if let Some(blocks) = content.as_array() {
                    for block in blocks {
                        match block["type"].as_str() {
                            Some("text") => text.push_str(
                                block["text"]
                                    .as_str()
                                    .context("Qoder text block is not a string")?,
                            ),
                            Some("tool_use" | "server_tool_use") => bail!(
                                "Qoder attempted tool use; stopping without executing anything"
                            ),
                            _ => {} // Thinking and other non-text blocks are not displayed.
                        }
                    }
                } else if let Some(content) = content.as_str() {
                    text.push_str(content);
                } else {
                    bail!("Qoder message.content is neither text nor an array");
                }
                let id = value
                    .pointer("/message/id")
                    .or_else(|| value.get("uuid"))
                    .and_then(Value::as_str);
                if let Some(previous) = id.and_then(|id| self.assistants.get(id)) {
                    let suffix = text
                        .strip_prefix(previous.as_str())
                        .context("Qoder revised an already displayed assistant message")?
                        .to_owned();
                    self.text(&suffix, events);
                } else if !self.streamed.is_empty() {
                    let suffix = text
                        .strip_prefix(self.streamed.as_str())
                        .context("Qoder final text differs from streamed text")?
                        .to_owned();
                    self.text(&suffix, events);
                } else if id.is_some() || text != self.last_assistant {
                    self.text(&text, events);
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
                    .context("Qoder stream_event omitted event")?;
                match event["type"].as_str() {
                    Some("message_start") => self.streamed.clear(),
                    Some("content_block_start") => {
                        let block = &event["content_block"];
                        ensure!(
                            !matches!(block["type"].as_str(), Some("tool_use" | "server_tool_use")),
                            "Qoder streamed a tool request; stopping"
                        );
                        if block["type"] == "text" {
                            if let Some(text) = block["text"].as_str() {
                                self.streamed.push_str(text);
                                self.text(text, events);
                            }
                        }
                    }
                    Some("content_block_delta") if event["delta"]["type"] == "text_delta" => {
                        let text = event["delta"]["text"]
                            .as_str()
                            .context("Qoder text_delta omitted text")?;
                        self.streamed.push_str(text);
                        self.text(text, events);
                    }
                    _ => {}
                }
            }
            "error" => {
                self.failed = true;
                let message = value
                    .get("error")
                    .or_else(|| value.get("message"))
                    .map(display_value)
                    .unwrap_or_else(|| "unspecified error".into());
                events.push(AiEvent::Error(format!("Qoder error: {message}")));
            }
            "result" => {
                let is_error = value
                    .get("is_error")
                    .map(|v| {
                        v.as_bool()
                            .context("Qoder result is_error is not a boolean")
                    })
                    .transpose()?;
                let subtype = value
                    .get("subtype")
                    .map(|v| v.as_str().context("Qoder result subtype is not a string"))
                    .transpose()?;
                ensure!(
                    is_error.is_some() || subtype.is_some(),
                    "Qoder result omitted success/error information"
                );
                let errors: Vec<String> = match value.get("errors") {
                    None | Some(Value::Null) => Vec::new(),
                    Some(Value::Array(values)) => values
                        .iter()
                        .map(display_value)
                        .filter(|v| !v.is_empty())
                        .collect(),
                    Some(Value::String(text)) if text.is_empty() => Vec::new(),
                    Some(value) => vec![display_value(value)],
                };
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
                        "Qoder result {}: {}",
                        subtype.unwrap_or("error"),
                        if details.is_empty() {
                            "request failed".into()
                        } else {
                            details.join("; ")
                        }
                    )));
                } else if let Some(text) = value["result"].as_str().filter(|v| !v.is_empty()) {
                    // A result commonly repeats the assistant or the whole streamed answer.
                    if self.transcript.is_empty() {
                        self.text(text, events);
                    } else if let Some(suffix) = text.strip_prefix(self.transcript.as_str()) {
                        let suffix = suffix.to_owned();
                        self.text(&suffix, events);
                    } else if !self.transcript.contains(text.trim()) {
                        self.text("\n", events);
                        self.text(text, events);
                    }
                }
                self.success = Some(success);
                self.result = Some(value);
            }
            _ => {} // Forward-compatible metadata, still subject to all byte/record limits.
        }
        Ok(())
    }

    fn text(&mut self, text: &str, events: &mut Vec<AiEvent>) {
        if !text.is_empty() {
            self.transcript.push_str(text);
            events.push(AiEvent::Text(text.to_owned()));
        }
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
            let mut parser = Protocol::default();
            let mut events = parser.feed(&input.as_bytes()[..split]).unwrap();
            events.extend(parser.feed(&input.as_bytes()[split..]).unwrap());
            events.extend(parser.eof().unwrap());
            assert_eq!(texts(&events), "café 世界\nOK");
            assert_eq!(parser.success, Some(true));
        }
        let mut parser = Protocol::default();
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
        let mut parser = Protocol::default();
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
            let mut parser = Protocol::default();
            let events = parser.feed(format!("{result}\n").as_bytes()).unwrap();
            assert_eq!(parser.success, Some(false));
            assert!(events.iter().any(|e| matches!(e, AiEvent::Error(_))));
            assert!(texts(&events).is_empty());
        }
        let mut parser = Protocol::default();
        let events = parser
            .feed(b"{\"type\":\"result\",\"is_error\":false,\"result\":\"answer\"}\n")
            .unwrap();
        assert_eq!(texts(&events), "answer");
    }

    #[test]
    fn malformed_truncated_overlong_and_tool_records_fail_closed() {
        for input in [
            b"not JSON\n".as_slice(), b"\xff\n", b"[]\n",
            b"{\"type\":\"system\",\"subtype\":\"init\",\"tools\":[\"Bash\"]}\n",
            b"{\"type\":\"assistant\",\"message\":{\"content\":[{\"type\":\"tool_use\",\"name\":\"Bash\",\"input\":{\"command\":\"touch hacked\"}}]}}\n",
        ] {
            assert!(Protocol::default().feed(input).is_err());
        }
        let mut parser = Protocol::default();
        parser.feed(b"{\"type\":").unwrap();
        assert!(parser.eof().is_err());
        assert!(Protocol::default().eof().is_err());
        assert!(
            Protocol::default()
                .feed(&vec![b'x'; MAX_LINE_BYTES + 1])
                .is_err()
        );
        let mut parser = Protocol {
            bytes: MAX_OUTPUT_BYTES,
            ..Protocol::default()
        };
        assert!(parser.feed(b"x").is_err());
    }
}
