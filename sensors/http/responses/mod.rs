//! One inference per Responses exchange. Only bounded metadata reaches spans.
pub mod commands;
mod deflate;
use crate::{
    http1::{self, Line},
    websocket::parse_ws_header,
};
use serde_json::{Value, json};
use span_export::SpanRecord;
use std::collections::{BTreeMap, HashMap};

const LIMIT: usize = 256 * 1024;
const CONNECTIONS: usize = 64;

pub(crate) fn endpoint(path: &str) -> bool {
    path.ends_with("/responses") || path.ends_with("/chat/completions")
}

pub(crate) fn label(v: &Value) -> Option<String> {
    let s = v.as_str()?;
    (!s.is_empty()
        && s.len() <= 128
        && !s.starts_with("sk-")
        && s.bytes()
            .all(|c| c.is_ascii_alphanumeric() || b"._:/-".contains(&c)))
    .then(|| s.to_owned())
}

// A large response.create may only have its first TLS record captured.
// Accept complete top-level scalar fields before any nested input or tools.
fn request_fields(buf: &[u8]) -> (Option<String>, bool) {
    if let Ok(v) = serde_json::from_slice::<Value>(buf) {
        return (label(&v["model"]), v["generate"] == false);
    }
    let mut model = None;
    let mut warm = false;
    let Some(mut src) = buf.trim_ascii_start().strip_prefix(b"{") else {
        return (None, false);
    };
    for _ in 0..24 {
        let mut keys = serde_json::Deserializer::from_slice(src).into_iter::<String>();
        let Some(Ok(key)) = keys.next() else { break };
        let Some(value) = src[keys.byte_offset()..]
            .trim_ascii_start()
            .strip_prefix(b":")
        else {
            break;
        };
        let mut vals = serde_json::Deserializer::from_slice(value).into_iter::<Value>();
        let Some(Ok(v)) = vals.next() else { break };
        if key == "model" {
            model = label(&v)
        }
        if key == "generate" {
            warm = v == false
        }
        let Some(rest) = value[vals.byte_offset()..]
            .trim_ascii_start()
            .strip_prefix(b",")
        else {
            break;
        };
        src = rest;
    }
    (model, warm)
}

#[derive(Default)]
struct Tool {
    command: Option<u64>,
    name: String,
    start: u64,
    end: u64,
}

#[derive(Default)]
struct Turn {
    chat: bool,
    azure_chat: bool,
    arguments: BTreeMap<String, String>,
    argument_bytes: usize,
    ts: u64,
    wall: u64,
    model: Option<String>,
    actual: Option<String>,
    first: Option<u64>,
    tools: BTreeMap<String, Tool>,
    usage: BTreeMap<String, Value>,
    warm: bool,
    observed: bool,
    missing_start: bool,
    partial: bool,
}
impl Turn {
    fn new(l: &Line) -> Self {
        Self {
            ts: l.ts,
            wall: l.wall_ns as u64,
            ..Self::default()
        }
    }
    fn tool(&mut self, item: &Value, index: usize, ts: u64) {
        let Some(kind) = item["type"].as_str() else {
            return;
        };
        if !matches!(
            kind,
            "function_call"
                | "custom_tool_call"
                | "computer_call"
                | "web_search_call"
                | "file_search_call"
                | "code_interpreter_call"
                | "mcp_call"
                | "image_generation_call"
                | "local_shell_call"
                | "shell_call"
                | "apply_patch_call"
        ) {
            return;
        }
        let key = label(&item["call_id"])
            .or_else(|| label(&item["id"]))
            .unwrap_or_else(|| format!("#{index}"));
        if self.tools.len() >= 128 && !self.tools.contains_key(&key) {
            return;
        }
        let tool = self.tools.entry(key).or_insert_with(|| Tool {
            start: ts,
            ..Tool::default()
        });
        if let Some(name) = label(&item["name"]) {
            tool.name = name
        }
        if tool.name.is_empty() {
            tool.name = kind.into()
        }
        tool.command = commands::requested(item).or(tool.command);
        tool.end = ts;
    }
    fn chat_choices(&mut self, v: &Value, ts: u64) {
        let Some(choices) = v["choices"].as_array() else {
            return;
        };
        for (i, choice) in choices.iter().enumerate() {
            let index = choice["index"].as_u64().unwrap_or(i as u64);
            let msg = choice.get("delta").unwrap_or(&choice["message"]);
            if msg["content"].as_str().is_some_and(|s| !s.is_empty()) {
                self.first.get_or_insert(ts);
            }
            let Some(tools) = msg["tool_calls"].as_array() else {
                continue;
            };
            for (j, call) in tools.iter().enumerate() {
                let key = format!("{}:{}", index, call["index"].as_u64().unwrap_or(j as u64));
                if self.tools.len() >= 128 && !self.tools.contains_key(&key) {
                    self.partial = true;
                    continue;
                }
                let f = &call["function"];
                let tool = self.tools.entry(key.clone()).or_insert_with(|| Tool {
                    start: ts,
                    name: "function_call".into(),
                    ..Default::default()
                });
                tool.end = ts;
                if let Some(name) = label(&f["name"]) {
                    tool.name = name;
                }
                if matches!(tool.name.as_str(), "shell" | "exec_command")
                    && let Some(part) = f["arguments"].as_str()
                {
                    self.argument_bytes = self.argument_bytes.saturating_add(part.len());
                    if self.argument_bytes <= LIMIT {
                        self.arguments.entry(key).or_default().push_str(part);
                    } else {
                        self.arguments.clear();
                        self.partial = true;
                    }
                }
            }
        }
    }

    fn event(&mut self, v: &Value, ts: u64) -> Option<&'static str> {
        let kind = v["type"].as_str().unwrap_or("");
        if self.chat {
            if v.get("error").is_some_and(|e| !e.is_null()) {
                self.observed = true;
                return Some("failed");
            }
            if !v["choices"].is_array() && !v["usage"].is_object() {
                return None;
            }
            self.chat_choices(v, ts);
        } else if !kind.starts_with("response.") && kind != "error" && v["object"] != "response" {
            return None;
        }
        self.observed = true;
        if kind == "response.output_text.delta"
            && v["delta"].as_str().is_some_and(|s| !s.is_empty())
        {
            self.first.get_or_insert(ts);
        }
        if matches!(
            kind,
            "response.output_item.added" | "response.output_item.done"
        ) {
            self.tool(
                &v["item"],
                v["output_index"].as_u64().unwrap_or(0) as usize,
                ts,
            )
        }
        let r = v.get("response").unwrap_or(v);
        if let Some(m) = label(&r["model"]) {
            self.actual = Some(m)
        }
        for (path, name) in [
            ("/prompt_tokens", "input_tokens"),
            ("/completion_tokens", "output_tokens"),
            (
                "/prompt_tokens_details/cached_tokens",
                "cache_read.input_tokens",
            ),
            (
                "/completion_tokens_details/reasoning_tokens",
                "reasoning.output_tokens",
            ),
            ("/input_tokens", "input_tokens"),
            ("/output_tokens", "output_tokens"),
            ("/total_tokens", "total_tokens"),
            (
                "/input_tokens_details/cached_tokens",
                "cache_read.input_tokens",
            ),
            (
                "/output_tokens_details/reasoning_tokens",
                "reasoning.output_tokens",
            ),
        ] {
            if let Some(n) = r["usage"]
                .pointer(path)
                .and_then(Value::as_u64)
                .filter(|n| *n <= i64::MAX as u64)
            {
                self.usage.insert(format!("gen_ai.usage.{name}"), json!(n));
            }
        }
        if let Some(items) = r["output"].as_array() {
            for (i, item) in items.iter().enumerate() {
                self.tool(item, i, ts)
            }
        }
        if self.chat {
            return (v["object"] == "chat.completion"
                || v["choices"]
                    .get(0)
                    .is_some_and(|c| c["message"].is_object()))
            .then_some("completed");
        }
        match kind {
            "response.completed" => Some("completed"),
            "response.failed" | "error" => Some("failed"),
            "response.incomplete" => Some("incomplete"),
            "response.cancelled" => Some("cancelled"),
            _ if r["object"] == "response" && kind.is_empty() => {
                Some(if r["status"] == "completed" {
                    "completed"
                } else {
                    "incomplete"
                })
            }
            _ => None,
        }
    }
    fn finish(
        mut self,
        parent: &SpanRecord,
        end: u64,
        outcome: &str,
        out: &mut Vec<SpanRecord>,
        id: &mut impl FnMut() -> String,
        calls: &mut commands::Calls,
    ) {
        if self.warm || (!self.observed && self.model.is_none() && self.actual.is_none()) {
            return;
        }
        let model = self
            .model
            .as_ref()
            .or(self.actual.as_ref())
            .map_or("openai", String::as_str);
        let provider = if self.azure_chat {
            "az.ai.openai"
        } else {
            "openai"
        };
        let operation = if self.chat { "chat" } else { "responses" };
        for (key, args) in self.arguments {
            if let Some(tool) = self.tools.get_mut(&key) {
                tool.command = commands::requested(&json!({"name":tool.name,"arguments":args}));
            }
        }
        let mut span = SpanRecord {
            service_name: parent.service_name.clone(),
            trace_id: parent.trace_id.clone(),
            span_id: id(),
            parent_span_id: Some(parent.span_id.clone()),
            trace_flags: parent.trace_flags,
            name: format!("{operation} {model}"),
            kind: "CLIENT".into(),
            start_unix_ns: self.wall,
            duration_ns: end.saturating_sub(self.ts),
            attributes: self.usage,
            status: if outcome == "completed" {
                "UNSET"
            } else {
                "ERROR"
            }
            .into(),
            outcome: Some(outcome.into()),
        };
        let a = &mut span.attributes;
        for k in ["gen_ai.system", "gen_ai.provider.name"] {
            a.insert(k.into(), json!(provider));
        }
        a.insert("gen_ai.operation.name".into(), json!(operation));
        if let Some(m) = self.model.take() {
            a.insert("gen_ai.request.model".into(), json!(m));
        }
        if let Some(m) = self.actual.take() {
            a.insert("gen_ai.response.model".into(), json!(m));
        }
        if !self.missing_start
            && let Some(first) = self.first
        {
            let ns = first.saturating_sub(self.ts);
            a.insert(
                "gen_ai.response.time_to_first_token".into(),
                json!(ns as f64 / 1e9),
            );
            a.insert("agent.gen_ai.ttft_ms".into(), json!(ns as f64 / 1e6));
        }
        if self.partial {
            a.insert("agent.gen_ai.capture_partial".into(), json!(true));
        }
        if outcome != "completed" {
            a.insert("error.type".into(), json!(outcome));
        }
        a.insert("agent.gen_ai.tool_calls".into(), json!(self.tools.len()));
        for tool in self.tools.into_values() {
            let mut child = SpanRecord {
                span_id: id(),
                parent_span_id: Some(span.span_id.clone()),
                kind: "INTERNAL".into(),
                name: format!("tool.call {}", tool.name),
                start_unix_ns: self.wall.saturating_add(tool.start.saturating_sub(self.ts)),
                duration_ns: tool.end.saturating_sub(tool.start),
                attributes: BTreeMap::new(),
                status: "UNSET".into(),
                outcome: None,
                ..span.clone()
            };
            child
                .attributes
                .insert("gen_ai.system".into(), json!(provider));
            child
                .attributes
                .insert("gen_ai.provider.name".into(), json!(provider));
            child
                .attributes
                .insert("gen_ai.operation.name".into(), json!("tool_call"));
            child
                .attributes
                .insert("gen_ai.tool.name".into(), json!(tool.name));
            if let Some(key) = tool.command {
                calls.record(key, &child);
            }
            out.push(child);
        }
        out.push(span)
    }
}

#[derive(Default)]
struct Frames {
    compressed: bool,
    active: bool,
    inflate: deflate::Deflate,
    buf: Vec<u8>,
    fragments: Vec<u8>,
    skip: usize,
}
impl Frames {
    fn feed(&mut self, data: &[u8], size: usize) -> Vec<Vec<u8>> {
        let mut messages = vec![];
        let mut budget = LIMIT;
        let bypass = self.skip.min(size);
        self.skip -= bypass;
        if bypass >= data.len() {
            return messages;
        }
        let data = &data[bypass..];
        let missing = size.saturating_sub(data.len() + bypass);
        if self.buf.len() + data.len() > LIMIT {
            self.buf.clear();
            self.fragments.clear();
            self.active = false;
            self.inflate.gap();
            return messages;
        }
        self.buf.extend_from_slice(data);
        let mut pos = 0;
        while let Some(h) = parse_ws_header(&self.buf[pos..]) {
            let frame = &self.buf[pos..];
            let complete = h.total_len <= frame.len();
            if !complete && missing == 0 && h.total_len <= LIMIT {
                break;
            }
            let start = h.total_len - h.payload_len;
            let mut body = frame[start..h.total_len.min(frame.len())].to_vec();
            if frame[1] & 128 != 0 {
                for (i, b) in body.iter_mut().enumerate() {
                    *b ^= frame[start - 4 + i % 4]
                }
            }
            if matches!(h.opcode, 0..=2) {
                let rsv1 = frame[0] & 0x40 != 0;
                if h.opcode != 0 {
                    if self.active && self.compressed {
                        self.inflate.gap();
                    }
                    self.fragments.clear();
                    self.active = true;
                    self.compressed = rsv1;
                }
                if frame[0] & 0x30 != 0
                    || (h.opcode == 0 && rsv1)
                    || (!complete && self.compressed)
                    || self.fragments.len() + body.len() > LIMIT
                {
                    if self.compressed {
                        self.inflate.gap()
                    }
                    self.active = false;
                    self.fragments.clear();
                }
                if self.active {
                    self.fragments.extend(body);
                    if frame[0] & 128 != 0 {
                        self.active = false;
                        let payload = std::mem::take(&mut self.fragments);
                        let message = if self.compressed {
                            self.inflate.decode(payload, budget)
                        } else {
                            Some(payload)
                        };
                        if let Some(message) = message {
                            budget = budget.saturating_sub(message.len());
                            messages.push(message);
                        }
                    }
                }
            }
            if !complete {
                self.skip = h.total_len.saturating_sub(frame.len() + missing);
                pos = self.buf.len();
                break;
            }
            pos += h.total_len;
        }
        self.buf.drain(..pos);
        if missing > 0 {
            self.buf.clear()
        }
        messages
    }
}

/// Incremental chunk framing for HTTP/1 streaming replies.
#[derive(Default)]
struct Chunks {
    header: Vec<u8>,
    remaining: usize,
    delimiter: usize,
    done: bool,
}
impl Chunks {
    fn decode(&mut self, mut data: &[u8]) -> Vec<u8> {
        let mut body = Vec::new();
        while !data.is_empty() && !self.done {
            if self.remaining > 0 {
                let n = data.len().min(self.remaining);
                body.extend_from_slice(&data[..n]);
                self.remaining -= n;
                data = &data[n..];
                if self.remaining == 0 {
                    self.delimiter = 2
                }
            } else if self.delimiter > 0 {
                if data[0] != b"\r\n"[2 - self.delimiter] {
                    self.done = true;
                    break;
                }
                self.delimiter -= 1;
                data = &data[1..];
            } else {
                self.header.push(data[0]);
                data = &data[1..];
                if self.header.len() > 128 {
                    self.done = true;
                    break;
                }
                if self.header.ends_with(b"\r\n") {
                    let size = self
                        .header
                        .split(|b| *b == b';')
                        .next()
                        .unwrap()
                        .trim_ascii();
                    self.remaining = std::str::from_utf8(size)
                        .ok()
                        .and_then(|s| usize::from_str_radix(s, 16).ok())
                        .unwrap_or_default();
                    self.done = self.remaining == 0;
                    self.header.clear();
                }
            }
        }
        body
    }
}

// Keep only a bounded Host field across reads. Skip unrelated lines even
// when their value happens to contain a Host-like suffix.
#[derive(Default)]
struct RequestHeaders {
    host: Vec<u8>,
    skip: bool,
    azure: bool,
}

impl RequestHeaders {
    fn feed<'a>(&mut self, data: &'a [u8]) -> Option<&'a [u8]> {
        const NAME: &[u8] = b"Host:";
        for (i, &byte) in data.iter().enumerate() {
            if byte == b'\n' {
                if !self.skip {
                    if self.host == b"\r" {
                        return Some(&data[i + 1..]);
                    }
                    if let Some(value) = self.host.get(NAME.len()..)
                        && let Ok(text) = std::str::from_utf8(value)
                        && let Some(host) = text.trim().split(':').next()
                    {
                        self.azure = host.to_ascii_lowercase().ends_with(".openai.azure.com");
                    }
                }
                self.host.clear();
                self.skip = false;
            } else if !self.skip {
                let n = self.host.len();
                if (n == 0 && byte == b'\r') || (n < 320 && NAME.get(n)
                    .is_none_or(|expected| byte.eq_ignore_ascii_case(expected)))
                {
                    self.host.push(byte);
                } else {
                    self.skip = true;
                    self.host.clear();
                }
            }
        }
        None
    }
}

#[derive(Default)]
struct Session {
    chunks: Option<Chunks>,
    request_head: bool,
    headers: RequestHeaders,
    response_head: Vec<u8>,
    gap: bool,
    parent: Option<SpanRecord>,
    ws: bool,
    turn: Option<Turn>,
    request: Vec<u8>,
    body: Vec<u8>,
    frames: [Frames; 2],
}
// Some TLS engines expose only whole blocks. At a known capture gap,
// accept only fields terminated before the gap. Never close a partial
// string or number, or scan inside a string for field names.
fn observed_json(data: &[u8], gap: bool) -> Option<Value> {
    match serde_json::from_slice(data) {
        Ok(v) => return Some(v),
        Err(e) if gap && e.is_eof() => (),
        _ => return None,
    }
    let mut end = 0;
    let mut stack = vec![];
    let mut suffix = vec![];
    let (mut quote, mut escape) = (false, false);
    for (i, &c) in data.iter().enumerate() {
        if quote {
            if escape {
                escape = false;
                continue;
            }
            if c == b'\\' {
                escape = true
            }
            if c == b'"' {
                quote = false
            }
            continue;
        }
        match c {
            b'"' => quote = true,
            b'{' => stack.push(b'}'),
            b'[' => stack.push(b']'),
            b'}' | b']' => {
                if stack.pop() != Some(c) {
                    return None;
                }
                end = i + 1;
                suffix.clone_from(&stack);
            }
            b',' => {
                end = i;
                suffix.clone_from(&stack);
            }
            _ => (),
        }
        if stack.len() > 64 {
            return None;
        }
    }
    let mut closed = data[..end].to_vec();
    closed.extend(suffix.into_iter().rev());
    serde_json::from_slice(&closed).ok()
}

impl Session {
    fn finish(
        &mut self,
        ts: u64,
        reason: &str,
        out: &mut Vec<SpanRecord>,
        id: &mut impl FnMut() -> String,
        calls: &mut commands::Calls,
    ) {
        if let (Some(t), Some(p)) = (self.turn.take(), &self.parent) {
            t.finish(p, ts, reason, out, id, calls)
        }
    }
    fn event(
        &mut self,
        bytes: &[u8],
        l: &Line,
        out: &mut Vec<SpanRecord>,
        id: &mut impl FnMut() -> String,
        calls: &mut commands::Calls,
    ) {
        if self.gap
            && let Some(t) = self.turn.as_mut()
        {
            t.partial = true;
        }
        if bytes.trim_ascii() == b"[DONE]" && self.turn.as_ref().is_some_and(|t| t.chat) {
            self.finish(l.ts, "completed", out, id, calls);
            return;
        }
        let Some(v) = observed_json(bytes, self.gap) else {
            return;
        };
        if self.turn.is_none() && v["type"] == "response.created" {
            self.turn = Some(Turn {
                missing_start: true,
                ..Turn::new(l)
            })
        }
        if let Some(t) = &mut self.turn
            && let Some(reason) = t.event(&v, l.ts)
        {
            self.finish(l.ts, reason, out, id, calls)
        }
    }
    fn body(
        &mut self,
        data: &[u8],
        l: &Line,
        out: &mut Vec<SpanRecord>,
        id: &mut impl FnMut() -> String,
        calls: &mut commands::Calls,
    ) {
        if self.body.len() + data.len() > LIMIT {
            self.body.clear();
            return;
        }
        self.body.extend_from_slice(data);
        if self.gap {
            self.body.push(b'\n')
        }
        let mut pos = 0;
        while let Some(end) = self.body[pos..].iter().position(|b| *b == b'\n') {
            let start = pos;
            pos += end + 1;
            let line = self.body[start..pos].trim_ascii();
            if let Some(data) = line.strip_prefix(b"data:") {
                let data = data.to_vec();
                self.event(&data, l, out, id, calls)
            } else if line.starts_with(b"{") {
                let data = line.to_vec();
                self.event(&data, l, out, id, calls)
            }
        }
        self.body.drain(..pos);
        if self.body.trim_ascii_start().starts_with(b"{")
            && self.body.trim_ascii_end().ends_with(b"}")
        {
            let body = std::mem::take(&mut self.body);
            self.event(&body, l, out, id, calls)
        }
    }
}

#[derive(Default)]
pub struct Responses {
    pub(crate) command_host_missing: bool,
    calls: commands::Calls,
    pub(crate) executions: Option<(commands::Commands, SpanRecord, u64)>,
    sessions: HashMap<String, Session>,
}
impl Responses {
    pub(crate) fn reading_chat(&self, conn: &str) -> bool {
        self.sessions
            .get(conn)
            .and_then(|s| s.turn.as_ref())
            .is_some_and(|t| t.chat)
    }

    pub fn process(
        &mut self,
        l: &Line,
        size: usize,
        http: Option<&SpanRecord>,
        out: &mut Vec<SpanRecord>,
        id: &mut impl FnMut() -> String,
    ) {
        if l.dir == 'W'
            && (l.payload.starts_with(b"GET ")
                || l.payload.starts_with(b"POST ")
                || self.sessions.contains_key(&l.conn))
            && let Some((method, path)) = http1::request(&l.payload)
        {
            if let Some(mut old) = self.sessions.remove(&l.conn) {
                old.finish(l.ts, "truncated", out, id, &mut self.calls)
            }
            if !endpoint(&path)
                || !(method == "POST" || (method == "GET" && path.ends_with("/responses")))
            {
                return;
            }
            if self.sessions.len() >= CONNECTIONS {
                let Some(idle) = self
                    .sessions
                    .iter()
                    .find(|(_, s)| s.turn.is_none())
                    .map(|(k, _)| k.clone())
                else {
                    return;
                };
                self.sessions.remove(&idle);
            }
            let mut s = Session {
                ws: method == "GET",
                ..Session::default()
            };
            if !s.ws {
                s.request_head = true;
                s.turn = Some(Turn {
                    chat: path.ends_with("/chat/completions"),
                    ..Turn::new(l)
                })
            }
            self.sessions.insert(l.conn.clone(), s);
        }
        let Some(s) = self.sessions.get_mut(&l.conn) else {
            return;
        };
        let mut data = l.payload.as_slice();
        if s.parent.is_none() {
            if l.dir == 'W' {
                if !s.ws
                    && let Some(t) = &mut s.turn
                    && t.model.is_none()
                    && s.request.len() < 8192
                {
                    if s.request_head {
                        let Some(body) = s.headers.feed(data) else { return };
                        s.request_head = false;
                        t.azure_chat = t.chat && s.headers.azure;
                        s.request.extend_from_slice(&body[..body.len().min(8192)]);
                    } else {
                        s.request
                            .extend_from_slice(&data[..data.len().min(8192 - s.request.len())]);
                    }
                    (t.model, t.warm) = request_fields(&s.request);
                    if t.model.is_some() {
                        s.request.clear()
                    }
                }
                return;
            }
            let Some(p) = http else { return };
            let code = p.attributes["http.response.status_code"]
                .as_u64()
                .unwrap_or_default();
            s.parent = Some(p.clone());
            s.request.clear();
            if code >= 400 || s.ws != (code == 101) {
                s.finish(l.ts, "http_error", out, id, &mut self.calls);
                self.sessions.remove(&l.conn);
                return;
            }
        }
        let mut combined;
        if l.dir == 'R' && (http.is_some() || !s.response_head.is_empty()) {
            if !s.response_head.is_empty() {
                combined = std::mem::take(&mut s.response_head);
                combined.extend_from_slice(data);
                data = &combined;
            }
            let Some(i) = data.windows(4).position(|w| w == b"\r\n\r\n") else {
                if data.len() <= 16384 {
                    s.response_head.extend_from_slice(data);
                } else {
                    s.finish(l.ts, "truncated", out, id, &mut self.calls);
                    self.sessions.remove(&l.conn);
                }
                return;
            };
            if s.ws {
                for (idx, frame) in s.frames.iter_mut().enumerate() {
                    frame.inflate.negotiate(&data[..i], idx == 1);
                }
            }
            if !s.ws
                && data[..i].split(|b| *b == b'\n').any(|h| {
                    h.trim_ascii()
                        .eq_ignore_ascii_case(b"transfer-encoding: chunked")
                })
            {
                s.chunks = Some(Chunks::default());
            }
            data = &data[i + 4..];
            if data.is_empty() {
                return;
            }
        }
        s.gap = size > l.payload.len();
        if s.ws {
            let frame = &s.frames[usize::from(l.dir == 'W')];
            if frame.skip == 0 && frame.buf.is_empty() && data.first() == Some(&0x88) {
                s.finish(l.ts, "truncated", out, id, &mut self.calls);
                self.sessions.remove(&l.conn);
                return;
            }
            for msg in s.frames[usize::from(l.dir == 'W')]
                .feed(data, size.saturating_sub(l.payload.len() - data.len()))
            {
                if l.dir == 'W' {
                    self.command_host_missing |= commands::missing_host(&msg);
                    let (model, warm) = request_fields(&msg);
                    if model.is_none() && !msg.windows(15).any(|w| w == b"response.create") {
                        continue;
                    }
                    s.finish(l.ts, "truncated", out, id, &mut self.calls);
                    s.turn = Some(Turn {
                        model,
                        warm,
                        partial: s.gap,
                        ..Turn::new(l)
                    });
                } else {
                    s.event(&msg, l, out, id, &mut self.calls)
                }
            }
        } else if l.dir == 'R' {
            if let Some(chunks) = &mut s.chunks {
                let body = chunks.decode(data);
                s.body(&body, l, out, id, &mut self.calls);
            } else {
                s.body(data, l, out, id, &mut self.calls);
            }
            if s.turn.is_none() {
                self.sessions.remove(&l.conn);
            }
        }
    }
    pub fn drain(
        &mut self,
        ts: u64,
        reason: &str,
        out: &mut Vec<SpanRecord>,
        id: &mut impl FnMut() -> String,
    ) {
        for mut s in self.sessions.drain().map(|(_, s)| s) {
            s.finish(ts, reason, out, id, &mut self.calls)
        }
        let calls = std::mem::take(&mut self.calls);
        if let Some((commands, root, end)) = self.executions.take() {
            commands.finish(calls, &root, end, reason == "process_crash", out, id);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::stream::LiveDecoder;

    #[test]
    fn host_survives_each_header_split_without_retaining_credentials() {
        let wire = b"POST /chat/completions HTTP/1.1\r\nhOsT: LAB.openai.azure.com:443\r\nAuthorization: SECRET\r\n\r\n{}";
        for split in 1..wire.len() - 2 {
            let mut headers = RequestHeaders::default();
            assert!(headers.feed(&wire[..split]).is_none());
            assert!(!headers.host.windows(6).any(|s| s == b"SECRET"));
            assert_eq!(headers.feed(&wire[split..]), Some(&b"{}"[..]));
            assert!(headers.azure);
        }
        let mut headers = RequestHeaders::default();
        headers.feed(b"X-Host: lab.openai.azure.com\r\n\r\n");
        assert!(!headers.azure);
    }

    #[test]
    fn chat_json_error_and_truncated_stream() {
        for (body, expected) in [
            (
                r#"{"object":"chat.completion","model":"lab","choices":[{"message":{"content":"TEST_SECRET"}}],"usage":{"prompt_tokens":4}}"#,
                "completed",
            ),
            (r#"{"error":{"message":"TEST_SECRET"}}"#, "failed"),
            (
                "data: {\"choices\":[{\"delta\":{\"content\":\"TEST_SECRET",
                "process_crash",
            ),
        ] {
            let mut d = LiveDecoder::new_auto("test".into(), "ssl".into(), false);
            let mut spans = vec![];
            for (dir, bytes) in [
                (
                    'W',
                    "POST /v1/chat/completions HTTP/1.1\r\n\r\n{\"model\":\"test\"}",
                ),
                (
                    'R',
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n\r",
                ),
                ('R', "\n"),
                ('R', body),
            ] {
                spans.extend(d.push_parsed_line(Line {
                    dir,
                    conn: "a".into(),
                    wall_ns: 1,
                    ts: 1,
                    payload: bytes.as_bytes().to_vec(),
                    parent_ctx: None,
                }));
            }
            spans.extend(d.drain_in_flight_on_crash("SIGABRT"));
            let chat = spans.iter().find(|s| s.name == "chat test").unwrap();
            assert_eq!(chat.outcome.as_deref(), Some(expected));
            assert_eq!(chat.status == "ERROR", expected != "completed");
            assert!(!format!("{spans:?}").contains("TEST_SECRET"));
            assert!(d.finish().is_empty());
        }
    }

    #[test]
    fn split_masked_and_fragmented_ws_with_interleaved_ping() {
        let frame = [
            0x01,
            0x82,
            1,
            2,
            3,
            4,
            b'a' ^ 1,
            b'b' ^ 2,
            0x89,
            0,
            0x80,
            1,
            b'c',
            0x81,
            1,
            b'd',
        ];
        for split in 0..=frame.len() {
            let mut f = Frames::default();
            let mut messages = f.feed(&frame[..split], split);
            messages.extend(f.feed(&frame[split..], frame.len() - split));
            assert_eq!(messages, [b"abc".to_vec(), b"d".to_vec()]);
        }
    }

    #[test]
    fn truncated_json_ignores_partial_numbers_and_untrusted_nested_input() {
        let data=br#"{"type":"response.completed","response":{"usage":{"input_tokens":43,"output_tokens":19"#;
        assert!(observed_json(data, false).is_none());
        let v = observed_json(data, true).unwrap();
        assert_eq!(v["response"]["usage"]["input_tokens"], 43);
        assert!(v["response"]["usage"].get("output_tokens").is_none());
        assert_eq!(
            request_fields(br#"{"input":{"model":"TEST_SECRET"},"model":"gpt-4.1","input":["#)
                .0
                .as_deref(),
            Some("gpt-4.1")
        );
        assert_eq!(request_fields(br#"{"model":"sk-TEST_SECRET"}"#).0, None);
    }

    #[test]
    fn split_chunk_headers_and_event_body() {
        let mut chunks = Chunks::default();
        let data = b"4;ok\r\ndata\r\n3\r\n: x\r\n0\r\n\r\n";
        let result: Vec<_> = data.iter().flat_map(|b| chunks.decode(&[*b])).collect();
        assert_eq!(result, b"data: x");
        assert!(chunks.done);
    }

    #[test]
    fn crash_drains_only_once_without_content_or_fabricated_ttft() {
        let mut d = LiveDecoder::new_auto("test".into(), "ssl".into(), false);
        for (dir, bytes) in [
            (
                'W',
                "POST /v1/responses HTTP/1.1\r\nAuthorization: TEST_SECRET\r\n\r",
            ),
            ('W', "\n{\"model\":\"gpt-test\",\"input\":\"TEST_SECRET\"}"),
            (
                'R',
                "HTTP/1.1 200 OK\r\n\r\ndata: {\"type\":\"response.created\"}\n\n",
            ),
            (
                'R',
                "data: {\"type\":\"response.output_text.delta\",\"delta\":\"TEST_SECRET",
            ),
        ] {
            d.push_parsed_line(Line {
                dir,
                conn: "a".into(),
                wall_ns: 1,
                ts: 1,
                payload: bytes.as_bytes().to_vec(),
                parent_ctx: None,
            });
        }
        let spans = d.drain_in_flight_on_crash("SIGABRT");
        let s = spans
            .iter()
            .find(|s| s.name == "responses gpt-test")
            .unwrap();
        assert_eq!(s.attributes["error.type"], "process_crash");
        assert!(s.parent_span_id.is_some());
        assert!(!s.attributes.contains_key("agent.gen_ai.ttft_ms"));
        assert!(!format!("{spans:?}").contains("TEST_SECRET"));
        assert!(d.drain_in_flight_on_crash("SIGABRT").is_empty());
    }
}
