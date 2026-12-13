//! Continue validated incoming traces. Outbound calls lack a verified local parent.
use std::time::{Instant, SystemTime, UNIX_EPOCH};

#[derive(Clone, Copy)]
pub enum Role {
    Client,
    Server,
}

#[derive(Clone, Copy)]
pub struct Start {
    wall: SystemTime,
    monotonic: Instant,
}

pub struct Completed {
    start: SystemTime,
    pub duration_ns: u64,
    pub code: u16,
}

impl Start {
    pub fn now() -> Self {
        Self {
            wall: SystemTime::now(),
            monotonic: Instant::now(),
        }
    }

    pub fn finish(self, code: u16) -> Completed {
        Completed {
            start: self.wall,
            duration_ns: self.monotonic.elapsed().as_nanos() as u64,
            code,
        }
    }
}

fn identifiers() -> Option<(u128, u64)> {
    let mut random = [0u8; 24];
    // Fail open if Linux cannot supply IDs immediately.
    let n = unsafe {
        libc::getrandom(
            random.as_mut_ptr().cast(),
            random.len(),
            libc::GRND_NONBLOCK,
        )
    };
    if n != random.len() as isize {
        return None;
    }
    let trace = u128::from_be_bytes(random[..16].try_into().ok()?);
    let span = u64::from_be_bytes(random[16..].try_into().ok()?);
    (trace != 0 && span != 0).then_some((trace, span))
}

impl Completed {
    pub fn emit(
        self,
        role: Role,
        server: std::net::SocketAddrV4,
        request: &crate::request::Request,
    ) {
        let Some((new_trace, span)) = identifiers() else {
            return;
        };
        let remote = match role {
            Role::Server => request.parent(),
            Role::Client => None,
        };
        let trace = remote.map_or(new_trace, |parent| parent.trace);
        let flags = remote.map_or(1, |parent| parent.flags & 1);
        let Ok(start) = self.start.duration_since(UNIX_EPOCH) else {
            return;
        };
        let (kind, threshold) = match role {
            Role::Client => ("CLIENT", 400),
            Role::Server => ("SERVER", 500),
        };
        let failed = self.code >= threshold;
        let mut attrs = serde_json::json!({
            "network.protocol.version": "1.1",
            "http.response.status_code": self.code,
            "server.address": server.ip().to_string(),
            "server.port": server.port(),
        });
        if let Some(method) = request.method() {
            attrs["http.request.method"] = method.into();
        }
        if let Some(path) = request.path() {
            attrs["url.path"] = path.into();
        }
        if failed {
            attrs["error.type"] = self.code.to_string().into();
        }
        let record = serde_json::json!({
            "service.name": "service-a",
            "name": request.method().unwrap_or("HTTP"),
            "kind": kind,
            "trace_id": format!("{trace:032x}"),
            "span_id": format!("{span:016x}"),
            "parent_span_id": remote.map(|parent| format!("{:016x}", parent.span)),
            "trace_flags": flags,
            "start_unix_ns": start.as_nanos() as u64,
            "duration_ns": self.duration_ns,
            "outcome": "response",
            "status": if failed { "ERROR" } else { "UNSET" },
            "attributes": attrs,
        });
        let mut line = record.to_string();
        line.push('\n');
        crate::report(line.as_bytes());
    }
}
