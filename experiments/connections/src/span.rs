//! Continue validated incoming traces. Outbound calls lack a verified local parent.
use agent_trace_context::Context;
use std::time::{Instant, SystemTime, UNIX_EPOCH};

#[derive(Clone, Copy)]
pub enum Role {
    Client,
    Server,
}

#[derive(Clone, Copy)]
pub struct Start {
    pub context: Option<Context>,
    wall: SystemTime,
    monotonic: Instant,
}

pub struct Completed {
    context: Option<Context>,
    start: SystemTime,
    pub duration_ns: u64,
    pub outcome: Outcome,
}

#[derive(Debug, PartialEq, Eq)]
pub enum Outcome {
    Response(u16),
    UnexpectedEof,
    Dropped,
}

impl Start {
    pub fn now() -> Self {
        Self {
            wall: SystemTime::now(),
            monotonic: Instant::now(),
            context: Context::start(None),
        }
    }

    pub fn finish(self, outcome: Outcome) -> Completed {
        Completed {
            start: self.wall,
            context: self.context,
            duration_ns: self.monotonic.elapsed().as_nanos() as u64,
            outcome,
        }
    }
}

impl Completed {
    pub fn emit(
        self,
        role: Role,
        server: std::net::SocketAddrV4,
        request: &crate::request::Request,
    ) {
        let Some(context) = self.context else { return };
        let trace = context.current.trace;
        let span = context.current.span;
        let flags = context.current.flags;
        let Ok(start) = self.start.duration_since(UNIX_EPOCH) else {
            return;
        };
        let (kind, threshold) = match role {
            Role::Client => ("CLIENT", 400),
            Role::Server => ("SERVER", 500),
        };
        let mut attrs = serde_json::json!({
            "network.protocol.version": "1.1",
            "server.address": server.ip().to_string(),
            "server.port": server.port(),
        });
        let (outcome, error) = match self.outcome {
            Outcome::Response(code) => {
                attrs["http.response.status_code"] = code.into();
                ("response", (code >= threshold).then(|| code.to_string()))
            }
            Outcome::Dropped => ("dropped", None),
            Outcome::UnexpectedEof => ("failure", Some("unexpected_eof".to_owned())),
        };
        if let Some(method) = request.method() {
            attrs["http.request.method"] = method.into();
        }
        if let Some(path) = request.path() {
            attrs["url.path"] = path.into();
        }
        let failed = error.is_some();
        if let Some(reason) = error {
            attrs["error.type"] = reason.into();
        }
        let record = serde_json::json!({
            "service.name": "service-a",
            "name": request.method().unwrap_or("HTTP"),
            "kind": kind,
            "trace_id": format!("{trace:032x}"),
            "span_id": format!("{span:016x}"),
            "parent_span_id": context.parent_span_id.map(|id| format!("{id:016x}")),
            "trace_flags": flags,
            "start_unix_ns": start.as_nanos() as u64,
            "duration_ns": self.duration_ns,
            "outcome": outcome,
            "status": if failed { "ERROR" } else { "UNSET" },
            "attributes": attrs,
        });
        let mut line = record.to_string();
        line.push('\n');
        crate::report(line.as_bytes());
    }
}
