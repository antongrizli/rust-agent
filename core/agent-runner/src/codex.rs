//! Codex rollout JSONL. Only completed user turns and their timed items leave this decoder.
use serde_json::{Value, json};
use span_export::SpanRecord;
use std::collections::BTreeMap;

fn id() -> String {
    let mut bytes = [0; 8];
    getrandom::getrandom(&mut bytes).expect("span entropy");
    format!("{:016x}", u64::from_be_bytes(bytes).max(1))
}

// Rollout timestamps are UTC, with millisecond precision.
fn timestamp(s: &str) -> Option<u64> {
    let (date, time) = s.strip_suffix('Z')?.split_once('T')?;
    let mut parts = date.split('-').chain(time.split([':', '.']));
    let mut number = || parts.next()?.parse::<i32>().ok();
    let mut tm: libc::tm = unsafe { std::mem::zeroed() };
    tm.tm_year = number()?.checked_sub(1900)?;
    tm.tm_mon = number()?.checked_sub(1)?;
    tm.tm_mday = number()?;
    tm.tm_hour = number()?;
    tm.tm_min = number()?;
    tm.tm_sec = number()?;
    let ms = number()? as u64;
    let seconds = unsafe { libc::timegm(&mut tm) };
    u64::try_from(seconds)
        .ok()?
        .checked_mul(1000)?
        .checked_add(ms)?
        .checked_mul(1_000_000)
}

struct Turn {
    turn_id: String,
    spans: Vec<SpanRecord>,
    user: bool,
    inputs: Vec<Value>,
    answer: Option<Value>,
    calls: BTreeMap<String, usize>,
}

#[derive(Default)]
pub struct Rollout {
    capture_messages: bool,
    capture_tools: bool,
    pending: Vec<u8>,
    skipping: bool,
    turn: Option<Turn>,
    provider: Option<Value>,
}

// Only text parts from user and final assistant items are eligible for export.
fn redact(text: &str) -> String {
    if text.contains("-----BEGIN ") && text.contains("PRIVATE KEY-----") {
        return "[REDACTED]".into();
    }
    let mut content = String::new();
    for line in text.split_inclusive('\n') {
        let lower = line.to_ascii_lowercase();
        let key_token = lower
            .split(|c: char| !c.is_ascii_alphanumeric() && c != '-')
            .any(|token| token.starts_with("sk-"));
        if key_token
            || [
                "bearer ",
                "authorization:",
                "password=",
                "password:",
                "api_key=",
                "api-key:",
                "token=",
                "api_key:",
            ]
            .iter()
            .any(|key| lower.contains(key))
        {
            content.push_str("[REDACTED]");
            if line.ends_with('\n') {
                content.push('\n')
            }
        } else {
            content.push_str(line);
        }
    }
    content
}

fn message(role: &str, text: &str) -> Value {
    json!({"role":role,"parts":[{"type":"text","content":redact(text)}]})
}

fn clean_tool_value(value: &mut Value) {
    match value {
        Value::Object(map) => {
            for (key, field) in map {
                let key = key.to_ascii_lowercase().replace('-', "_");
                if [
                    "password",
                    "authorization",
                    "api_key",
                    "apikey",
                    "token",
                    "secret",
                    "cookie",
                    "private_key",
                ]
                .iter()
                .any(|k| key.contains(k))
                {
                    *field = json!("[REDACTED]");
                } else {
                    clean_tool_value(field);
                }
            }
        }
        Value::Array(items) => items.iter_mut().for_each(clean_tool_value),
        Value::String(text) => *text = redact(text),
        _ => {}
    }
}

fn tool_field(span: &mut SpanRecord, key: &str, value: &Value) {
    if value.is_null() {
        return;
    }
    let mut parsed = value
        .as_str()
        .and_then(|s| serde_json::from_str::<Value>(s).ok())
        .filter(|v| v.is_object() || v.is_array())
        .unwrap_or_else(|| value.clone());
    clean_tool_value(&mut parsed);
    let text = match parsed {
        Value::String(text) => text,
        other => other.to_string(),
    };
    span.attributes.insert(key.into(), Value::String(text));
}

impl Turn {
    fn tool(
        &mut self,
        name: &Value,
        start: u64,
        end: u64,
        arguments: &Value,
        result: &Value,
    ) -> usize {
        let root = &self.spans[0];
        let mut attributes = BTreeMap::from([
            ("gen_ai.operation.name".into(), json!("execute_tool")),
            ("gen_ai.tool.name".into(), name.clone()),
        ]);
        crate::genai::normalize(&mut attributes);
        let mut span = SpanRecord {
            name: attributes
                .get("gen_ai.tool.name")
                .and_then(Value::as_str)
                .map(|n| format!("execute_tool {n}"))
                .unwrap_or_else(|| "execute_tool".into()),
            kind: "INTERNAL".into(),
            parent_span_id: Some(root.span_id.clone()),
            span_id: id(),
            start_unix_ns: start,
            duration_ns: end.saturating_sub(start).max(1),
            attributes,
            ..root.clone()
        };
        tool_field(&mut span, "gen_ai.tool.call.arguments", arguments);
        tool_field(&mut span, "gen_ai.tool.call.result", result);
        self.spans.push(span);
        self.spans.len() - 1
    }

    fn response_item(&mut self, p: &Value, now: u64) {
        let Some(call) = p["call_id"].as_str() else {
            return;
        };
        match p["type"].as_str() {
            Some("function_call" | "custom_tool_call") => {
                if self.calls.contains_key(call) {
                    return;
                }
                let args = p.get("arguments").unwrap_or(&p["input"]);
                let index = self.tool(&p["name"], now, now, args, &Value::Null);
                let attributes = &mut self.spans[index].attributes;
                if let Some(call) = crate::decoders::responses::label(&p["call_id"]) {
                    attributes.insert("gen_ai.tool.call.id".into(), json!(call));
                }
                attributes.insert("gen_ai.tool.type".into(), json!("function"));
                self.calls.insert(call.to_owned(), index);
            }
            Some("function_call_output" | "custom_tool_call_output") => {
                if let Some(index) = self.calls.get(call) {
                    let span = &mut self.spans[*index];
                    span.duration_ns = now.saturating_sub(span.start_unix_ns).max(1);
                    tool_field(span, "gen_ai.tool.call.result", &p["output"]);
                    if p["status"] == "failed" || p["output"]["success"] == false {
                        span.status = "ERROR".into()
                    }
                }
            }
            _ => {}
        }
    }
}

fn record_usage(root: &mut SpanRecord, payload: &Value) {
    // The rollout stores a cumulative snapshot for this turn alongside each
    // individual response. Replacing the snapshot avoids counting retries twice.
    for (field, attribute) in [
        ("input_tokens", "gen_ai.usage.input_tokens"),
        ("output_tokens", "gen_ai.usage.output_tokens"),
        (
            "cached_input_tokens",
            "gen_ai.usage.cache_read.input_tokens",
        ),
        (
            "cache_write_input_tokens",
            "gen_ai.usage.cache_creation.input_tokens",
        ),
        (
            "reasoning_output_tokens",
            "gen_ai.usage.reasoning.output_tokens",
        ),
        ("total_tokens", "gen_ai.usage.total_tokens"),
    ] {
        if let Some(count) = payload["turn_token_usage"][field].as_u64() {
            root.attributes.insert(attribute.into(), json!(count));
        }
    }
    for (field, attribute) in [
        ("model", "gen_ai.response.model"),
        ("response_id", "gen_ai.response.id"),
    ] {
        if let Some(value) = payload.get(field).filter(|v| v.is_string()) {
            root.attributes.insert(attribute.into(), value.clone());
        }
    }
}

fn item_text(item: &Value) -> Option<String> {
    let text = item["content"]
        .as_array()?
        .iter()
        .filter(|part| matches!(part["type"].as_str(), Some("text" | "Text")))
        .filter_map(|part| part["text"].as_str())
        .collect::<String>();
    (!text.is_empty()).then_some(text)
}

impl Rollout {
    pub fn new(capture_messages: bool) -> Self {
        Self {
            capture_messages,
            ..Self::default()
        }
    }

    pub fn with_tools(mut self, enabled: bool) -> Self {
        self.capture_tools = enabled;
        self
    }

    pub fn push(
        &mut self,
        bytes: &[u8],
        service: &str,
        since: u64,
        mut emit: impl FnMut(Vec<SpanRecord>),
    ) {
        for part in bytes.split_inclusive(|b| *b == b'\n') {
            self.skipping |= self.pending.len() + part.len() > 2 * 1024 * 1024;
            if !self.skipping {
                self.pending.extend_from_slice(part);
            }
            if part.last() != Some(&b'\n') {
                continue;
            }
            if !self.skipping
                && let Ok(row) = serde_json::from_slice::<Value>(&self.pending)
                && let Some(spans) = self.event(&row, service, since)
            {
                emit(spans)
            }
            self.pending.clear();
            self.skipping = false;
        }
    }

    pub fn finish(&mut self, end: u64, outcome: &str) -> Option<Vec<SpanRecord>> {
        let mut turn = self.turn.take()?;
        if !turn.user {
            return None;
        }
        // Tool metadata is normalized when each tool span is created.
        for &index in turn.calls.values() {
            let span = &mut turn.spans[index];
            if !span.attributes.contains_key("gen_ai.tool.call.result") {
                span.duration_ns = end.saturating_sub(span.start_unix_ns).max(1);
                span.attributes
                    .insert("codex.tool.incomplete".into(), json!(true));
            }
        }
        let root = &mut turn.spans[0];
        crate::genai::normalize(&mut root.attributes);
        if !turn.inputs.is_empty() {
            root.attributes.insert(
                "gen_ai.input.messages".into(),
                Value::String(Value::Array(turn.inputs).to_string()),
            );
        }
        if let Some(answer) = turn.answer {
            root.attributes.insert(
                "gen_ai.output.messages".into(),
                Value::String(json!([answer]).to_string()),
            );
        }
        root.duration_ns = end.saturating_sub(root.start_unix_ns).max(1);
        root.attributes
            .insert("codex.turn.outcome".into(), json!(outcome));
        if matches!(outcome, "error" | "interrupted") {
            root.status = "ERROR".into()
        }
        Some(turn.spans)
    }

    fn event(&mut self, row: &Value, service: &str, since: u64) -> Option<Vec<SpanRecord>> {
        let p = &row["payload"];
        let now = timestamp(row["timestamp"].as_str()?)?;
        if row["type"] == "session_meta" {
            self.provider = p.get("model_provider").cloned();
            return None;
        }
        if now < since {
            return None;
        }
        if row["type"] == "event_msg" && p["type"] == "task_started" {
            let turn_id = p["turn_id"].as_str()?.to_owned();
            let trace = p["trace_id"]
                .as_str()
                .filter(|v| v.len() == 32 && u128::from_str_radix(v, 16).is_ok_and(|n| n != 0))
                .map(str::to_owned)
                .unwrap_or_else(|| format!("{}{}", id(), id()));
            let previous = self.finish(now, "interrupted");
            let mut root = SpanRecord {
                service_name: service.into(),
                trace_id: trace,
                span_id: id(),
                parent_span_id: None,
                trace_flags: 1,
                kind: "CLIENT".into(),
                name: "invoke_agent Codex".into(),
                start_unix_ns: now,
                duration_ns: 0,
                status: "UNSET".into(),
                outcome: None,
                attributes: BTreeMap::from([
                    ("gen_ai.operation.name".into(), json!("invoke_agent")),
                    ("gen_ai.agent.name".into(), json!("Codex")),
                ]),
            };
            if let Some(provider) = &self.provider {
                root.attributes
                    .insert("gen_ai.provider.name".into(), provider.clone());
            }
            if let Some(window) = p["model_context_window"].as_u64() {
                root.attributes
                    .insert("gen_ai.request.model_context_window".into(), json!(window));
            }
            self.turn = Some(Turn {
                turn_id,
                spans: vec![root],
                user: false,
                inputs: Vec::new(),
                answer: None,
                calls: BTreeMap::new(),
            });
            return previous;
        }
        let turn = self.turn.as_mut()?;
        if p["turn_id"].as_str().is_some_and(|v| v != turn.turn_id) {
            return None;
        }
        let root = &mut turn.spans[0];
        if row["type"] == "token_usage_record" {
            if p["turn_id"].as_str() == Some(turn.turn_id.as_str()) {
                record_usage(root, p);
            }
            return None;
        }
        if row["type"] == "turn_context" {
            if let Some(effort) = p.get("effort").filter(|v| v.is_string()) {
                root.attributes
                    .insert("gen_ai.request.reasoning_effort".into(), effort.clone());
            }
            root.attributes
                .insert("gen_ai.request.model".into(), p["model"].clone());
            return None;
        }
        if self.capture_tools && row["type"] == "response_item" {
            turn.response_item(p, now);
            return None;
        }
        if row["type"] != "event_msg" {
            return None;
        }
        match p["type"].as_str()? {
            "task_complete" => {
                if let Some(ms) = p["time_to_first_token_ms"].as_u64() {
                    root.attributes
                        .insert("agent.gen_ai.ttft_ms".into(), json!(ms));
                }
                if self.capture_messages
                    && let Some(text) = p["last_agent_message"].as_str().filter(|s| !s.is_empty())
                {
                    turn.answer = Some(message("assistant", text));
                }
                return self.finish(now, "completed");
            }
            "turn_aborted" => return self.finish(now, "cancelled"),
            "error" | "task_failed" => return self.finish(now, "error"),
            "item_completed" => {}
            _ => return None,
        }
        let item = &p["item"];
        let start = p["started_at_ms"]
            .as_u64()
            .and_then(|n| n.checked_mul(1_000_000))
            .unwrap_or(now)
            .clamp(root.start_unix_ns, now.max(root.start_unix_ns));
        let name = match item["type"].as_str()? {
            "UserMessage" => {
                turn.user = true;
                if self.capture_messages
                    && let Some(text) = item_text(item)
                {
                    turn.inputs.push(message("user", &text));
                }
                root.attributes
                    .insert("gen_ai.conversation.id".into(), p["thread_id"].clone());
                "chat.request"
            }
            "AgentMessage" => {
                if self.capture_messages
                    && item["phase"] == "final_answer"
                    && let Some(text) = item_text(item)
                {
                    turn.answer = Some(message("assistant", &text));
                }
                "chat.response"
            }
            "Extension" | "CommandExecution" | "McpToolCall" => {
                let name = item
                    .get("kind")
                    .or_else(|| item.get("tool"))
                    .unwrap_or(&item["type"]);
                if self.capture_tools {
                    if item["id"]
                        .as_str()
                        .is_some_and(|id| turn.calls.contains_key(id))
                    {
                        return None;
                    }
                    let args = item
                        .get("action")
                        .or_else(|| item.get("arguments"))
                        .or_else(|| item.get("command"))
                        .unwrap_or(&item["query"]);
                    let result = item
                        .get("results")
                        .or_else(|| item.get("result"))
                        .or_else(|| item.get("aggregated_output"))
                        .unwrap_or(&item["output"]);
                    let index = turn.tool(name, start, now, args, result);
                    if let Some(id) = crate::decoders::responses::label(&item["id"]) {
                        turn.spans[index]
                            .attributes
                            .insert("gen_ai.tool.call.id".into(), json!(id));
                    }
                    if item["type"] == "Extension" {
                        turn.spans[index]
                            .attributes
                            .insert("gen_ai.tool.type".into(), json!("extension"));
                    }
                    if item["status"] == "failed"
                        || item["exit_code"].as_i64().is_some_and(|n| n != 0)
                    {
                        turn.spans[index].status = "ERROR".into();
                    }
                } else {
                    turn.tool(name, start, now, &Value::Null, &Value::Null);
                }
                return None;
            }
            _ => return None,
        };
        let span = SpanRecord {
            parent_span_id: Some(root.span_id.clone()),
            span_id: id(),
            kind: "INTERNAL".into(),
            name: name.into(),
            start_unix_ns: start,
            duration_ns: now.saturating_sub(start).max(1),
            attributes: BTreeMap::new(),
            ..root.clone()
        };
        turn.spans.push(span);
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    const START: &str = r#"{"timestamp":"2026-12-18T19:26:17.771Z","type":"event_msg","payload":{"type":"task_started","turn_id":"a"}}
{"timestamp":"2026-12-18T19:26:17.835Z","type":"event_msg","payload":{"type":"item_completed","turn_id":"a","item":{"type":"UserMessage","content":"TEST_SECRET"}}}
"#;

    #[test]
    fn rollout_usage_keeps_zeroes_and_ignores_thread_totals() {
        let mut decoder = Rollout::default();
        let mut spans = Vec::new();
        decoder.push(START.as_bytes(), "test", 0, |_| panic!());
        let usage = json!({
            "timestamp":"2026-12-18T19:26:17.900Z","type":"token_usage_record",
            "payload":{"turn_id":"a","turn_token_usage":{"input_tokens":10,"output_tokens":0,
                "cached_input_tokens":0,"reasoning_output_tokens":-1},
                "thread_token_usage":{"input_tokens":900},"private":"TEST_SECRET"}
        });
        for part in format!("{usage}\n").as_bytes().chunks(4) {
            decoder.push(part, "test", 0, |batch| spans.extend(batch));
        }
        assert!(spans.is_empty());
        let spans = decoder
            .finish(1_797_621_978_000_000_000, "interrupted")
            .unwrap();
        let attributes = &spans[0].attributes;
        assert_eq!(attributes["gen_ai.usage.input_tokens"], 10);
        assert_eq!(attributes["gen_ai.usage.output_tokens"], 0);
        assert_eq!(attributes["gen_ai.usage.cache_read.input_tokens"], 0);
        assert_eq!(attributes["gen_ai.usage.total_tokens"], 10);
        assert!(!attributes.contains_key("gen_ai.usage.reasoning.output_tokens"));
        assert!(!format!("{spans:?}").contains("TEST_SECRET"));
    }

    #[test]
    fn split_reads_and_crash_drain_once() {
        let mut decoder = Rollout::default();
        for b in START.as_bytes().chunks(3) {
            decoder.push(b, "test", 0, |_| panic!())
        }
        decoder.push(b"{", "test", 0, |_| panic!());
        let spans = decoder.finish(1797621979000000000, "interrupted").unwrap();
        assert_eq!(spans[0].duration_ns, 1229000000);
        assert_eq!(spans[0].status, "ERROR");
        assert!(!format!("{spans:?}").contains("TEST_SECRET"));
        assert!(decoder.finish(0, "interrupted").is_none());
    }

    #[test]
    fn distinct_turns_ignore_history_and_unrelated_ends() {
        let mut decoder = Rollout::default();
        decoder.push(START.as_bytes(), "test", u64::MAX, |_| panic!());
        assert!(decoder.finish(0, "interrupted").is_none());
        let mut traces = Vec::new();
        for event in ["turn_aborted", "error", "task_complete"] {
            decoder.push(START.as_bytes(), "test", 0, |_| panic!());
            for id in ["other", "a"] {
                let row = json!({"timestamp":"2026-12-18T19:26:24.109Z","type":"event_msg","payload":{"type":event,"turn_id":id,"message":"TEST_SECRET"}});
                decoder.push(format!("{row}\n").as_bytes(), "test", 0, |spans| {
                    assert_eq!(id, "a");
                    traces.push(spans)
                });
            }
        }
        assert_eq!(traces.len(), 3);
        assert_eq!(traces[0][0].attributes["codex.turn.outcome"], "cancelled");
        assert_eq!(traces[1][0].status, "ERROR");
        assert_ne!(traces[1][0].trace_id, traces[2][0].trace_id);
        assert!(!format!("{traces:?}").contains("TEST_SECRET"));
    }

    #[test]
    fn text_is_opt_in_and_limited_to_user_and_final_answer() {
        for capture in [false, true] {
            let mut decoder = Rollout::new(capture);
            let mut spans = Vec::new();
            for payload in [
                json!({"type":"task_started","turn_id":"test"}),
                json!({"type":"item_completed","item":{"type":"UserMessage","content":[
                    {"type":"text","text":"London?\nBearer TEST_SECRET"},
                    {"type":"image","text":"TEST_SECRET"}]}}),
                json!({"type":"item_completed","item":{"type":"AgentMessage","phase":"commentary","content":[{"type":"Text","text":"TEST_SECRET"}]}}),
                json!({"type":"task_complete","last_agent_message":"Rain ☔\npassword=TEST_SECRET"}),
            ] {
                let row = json!({"timestamp":"2026-12-18T19:26:24.109Z","type":"event_msg","payload":payload});
                for chunk in format!("{row}\n").as_bytes().chunks(7) {
                    decoder.push(chunk, "test", 0, |batch| spans.extend(batch));
                }
            }
            assert!(!format!("{spans:?}").contains("TEST_SECRET"));
            for (key, expected) in [
                ("gen_ai.input.messages", "London?\n[REDACTED]"),
                ("gen_ai.output.messages", "Rain ☔\n[REDACTED]"),
            ] {
                assert!(
                    spans[1..]
                        .iter()
                        .all(|span| !span.attributes.contains_key(key))
                );
                assert_eq!(spans[0].attributes.contains_key(key), capture);
                if capture {
                    let messages: Value =
                        serde_json::from_str(spans[0].attributes[key].as_str().unwrap()).unwrap();
                    assert_eq!(messages[0]["parts"][0]["content"], expected);
                }
            }
        }
    }

    #[test]
    fn tool_payloads_are_opt_in_and_match_out_of_order_results() {
        for enabled in [false, true] {
            let mut decoder = Rollout::new(false).with_tools(enabled);
            decoder.push(START.as_bytes(), "test", 0, |_| panic!());
            for payload in [
                json!({"type":"custom_tool_call","name":"exec","input":"search London","call_id":"a"}),
                json!({"type":"function_call","name":"lookup","arguments":r#"{"city":"London","api_key":"TEST_SECRET"}"#,"call_id":"b"}),
                json!({"type":"function_call_output","call_id":"b","output":{"success":false,"error":"offline","password":"TEST_SECRET"}}),
                json!({"type":"custom_tool_call_output","call_id":"a","output":[{"type":"input_text","text":"Cloudy\nBearer TEST_SECRET"}]}),
                json!({"type":"function_call","name":"unfinished","arguments":"{}","call_id":"c"}),
            ] {
                let row = json!({"timestamp":"2026-12-18T19:26:18.000Z","type":"response_item","payload":payload});
                for chunk in format!("{row}\n").as_bytes().chunks(5) {
                    decoder.push(chunk, "test", 0, |_| panic!());
                }
            }
            decoder.push(b"{", "test", 0, |_| panic!());
            let spans = decoder.finish(1797621979000000000, "interrupted").unwrap();
            assert!(!format!("{spans:?}").contains("TEST_SECRET"));
            if enabled {
                assert_eq!(spans.len(), 5);
                assert_eq!(spans[2].name, "execute_tool exec");
                assert!(
                    spans[2].attributes["gen_ai.tool.call.result"]
                        .as_str()
                        .unwrap()
                        .contains("Cloudy")
                );
                assert!(
                    spans[3].attributes["gen_ai.tool.call.arguments"]
                        .as_str()
                        .unwrap()
                        .contains("London")
                );
                assert_eq!(spans[3].status, "ERROR");
                assert_eq!(spans[4].attributes["codex.tool.incomplete"], true);
            } else {
                assert_eq!(spans.len(), 2);
            }
        }
    }
}
