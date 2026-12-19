//! Zero-code async runtime & concurrency anomaly decoder.
//! Consumes `TPOL <dur_ns> <task_ptr>` (Tokio blocking-executor long poll) and
//! `LOCK <dur_ns> <mutex_ptr>` (OS mutex contention wait) emitted by `libtokio_corr.so`
//! through `libtls_preload.so`, attaching them as `INTERNAL` anomaly spans to the active trace.

use crate::http1::Line;
use serde_json::json;
use span_export::SpanRecord;
use std::collections::BTreeMap;

pub struct RuntimeDecoder {
    service: String,
    source: String,
}

impl RuntimeDecoder {
    pub fn new(service: String, source: String) -> Self {
        Self { service, source }
    }

    pub fn process(
        &mut self,
        l: &Line,
        out: &mut Vec<SpanRecord>,
        next_id: &mut dyn FnMut(usize) -> String,
    ) {
        if l.dir != 'W' {
            return;
        }
        if let Some(r) = l.payload.strip_prefix(b"FSYN ") {
            let text = String::from_utf8_lossy(r);
            let mut parts = text.split_whitespace();
            let Some(dur_ns) = parts.next().and_then(|s| s.parse::<u64>().ok()) else { return };
            let fd = parts.next().and_then(|s| s.parse::<i32>().ok()).unwrap_or(-1);
            let (trace_id, span_id, parent_span_id, trace_flags) = match &l.parent_ctx {
                Some((t, parent, f)) => (t.clone(), next_id(8), Some(parent.clone()), *f),
                None => (next_id(16), next_id(8), None, 1),
            };
            let mut attributes = BTreeMap::new();
            attributes.insert("agent.runtime.source".into(), json!(self.source));
            attributes.insert("error.type".into(), json!("blocking_async_io"));
            attributes.insert("io.fsync.duration_ms".into(), json!((dur_ns as f64) / 1_000_000.0));
            attributes.insert("io.fd".into(), json!(fd));
            out.push(SpanRecord {
                service_name: self.service.clone(),
                trace_id,
                span_id,
                parent_span_id,
                trace_flags,
                kind: "INTERNAL".into(),
                name: "tokio.blocking_fsync".into(),
                start_unix_ns: (l.wall_ns as u64).saturating_sub(dur_ns),
                duration_ns: dur_ns,
                status: "ERROR".into(),
                outcome: Some("blocking_async_io".into()),
                attributes,
            });
            return;
        }
        if let Some(r) = l.payload.strip_prefix(b"ALOC ") {
            let Some(bytes) = String::from_utf8_lossy(r).trim().parse::<u64>().ok() else { return };
            let (trace_id, span_id, parent_span_id, trace_flags) = match &l.parent_ctx {
                Some((t, parent, f)) => (t.clone(), next_id(8), Some(parent.clone()), *f),
                None => (next_id(16), next_id(8), None, 1),
            };
            let mut attributes = BTreeMap::new();
            attributes.insert("agent.runtime.source".into(), json!(self.source));
            attributes.insert("memory.alloc.bytes".into(), json!(bytes));
            attributes.insert("memory.alloc.mb".into(), json!((bytes as f64) / (1024.0 * 1024.0)));
            out.push(SpanRecord {
                service_name: self.service.clone(),
                trace_id,
                span_id,
                parent_span_id,
                trace_flags,
                kind: "INTERNAL".into(),
                name: "memory.large_alloc".into(),
                start_unix_ns: l.wall_ns as u64,
                duration_ns: 0,
                status: "UNSET".into(),
                outcome: Some("large_alloc".into()),
                attributes,
            });
            return;
        }
        if let Some(r) = l.payload.strip_prefix(b"PANC ") {
            let addr = String::from_utf8_lossy(r).trim().to_owned();
            let (trace_id, span_id, parent_span_id, trace_flags) = match &l.parent_ctx {
                Some((t, parent, f)) => (t.clone(), next_id(8), Some(parent.clone()), *f),
                None => (next_id(16), next_id(8), None, 1),
            };
            let mut attributes = BTreeMap::new();
            attributes.insert("agent.runtime.source".into(), json!(self.source));
            attributes.insert("error.type".into(), json!("rust_panic"));
            attributes.insert("exception.type".into(), json!("panic"));
            if !addr.is_empty() {
                attributes.insert("rust.panic.exception_address".into(), json!(addr));
            }
            out.push(SpanRecord {
                service_name: self.service.clone(),
                trace_id,
                span_id,
                parent_span_id,
                trace_flags,
                kind: "INTERNAL".into(),
                name: "rust.panic".into(),
                start_unix_ns: l.wall_ns as u64,
                duration_ns: 0,
                status: "ERROR".into(),
                outcome: Some("rust_panic".into()),
                attributes,
            });
            return;
        }
        let (is_tpol, rest) = if let Some(r) = l.payload.strip_prefix(b"TPOL ") {
            (true, r)
        } else if let Some(r) = l.payload.strip_prefix(b"LOCK ") {
            (false, r)
        } else {
            return;
        };

        let text = String::from_utf8_lossy(rest);
        let mut parts = text.split_whitespace();
        let Some(dur_ns) = parts.next().and_then(|s| s.parse::<u64>().ok()) else { return };
        let addr = parts.next().unwrap_or("0x0");

        let (trace_id, span_id, parent_span_id, trace_flags) = match &l.parent_ctx {
            Some((t, parent, f)) => (t.clone(), next_id(8), Some(parent.clone()), *f),
            None => (next_id(16), next_id(8), None, 1),
        };

        let dur_ms = (dur_ns as f64) / 1_000_000.0;
        let mut attributes = BTreeMap::new();
        attributes.insert("agent.runtime.source".into(), json!(self.source));

        let (name, err_type) = if is_tpol {
            attributes.insert("tokio.poll.duration_ms".into(), json!(dur_ms));
            attributes.insert("tokio.task.address".into(), json!(addr));
            attributes.insert("tokio.poll.reason".into(), json!("blocking_async_executor"));
            ("tokio.long_poll", "blocking_async_executor")
        } else {
            attributes.insert("os.mutex.wait_ms".into(), json!(dur_ms));
            attributes.insert("os.mutex.address".into(), json!(addr));
            attributes.insert("error.type".into(), json!("lock_contention"));
            ("lock.contention", "lock_contention")
        };

        out.push(SpanRecord {
            service_name: self.service.clone(),
            trace_id,
            span_id,
            parent_span_id,
            trace_flags,
            kind: "INTERNAL".into(),
            name: name.into(),
            start_unix_ns: (l.wall_ns as u64).saturating_sub(dur_ns),
            duration_ns: dur_ns,
            status: if is_tpol { "UNSET" } else { "ERROR" }.into(),
            outcome: Some(err_type.into()),
            attributes,
        });
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn decodes_tokio_long_poll_and_lock_contention_with_parent_ctx() {
        let mut dec = RuntimeDecoder::new("api-svc".into(), "tokio_corr".into());
        let mut seq = 0u64;
        let mut next_id = |n: usize| { seq += 1; format!("{:0w$x}", seq, w = n * 2) };
        let mut out = vec![];
        let ctx = Some(("1234567890abcdef1234567890abcdef".into(), "abcdef1234567890".into(), 1));

        dec.process(
            &Line {
                dir: 'W',
                ts: 100_000_000,
                conn: "0x2".into(),
                payload: b"TPOL 75000000 0x7f001234".to_vec(),
                wall_ns: 100_000_000,
                parent_ctx: ctx.clone(),
            },
            &mut out,
            &mut next_id,
        );
        dec.process(
            &Line {
                dir: 'W',
                ts: 200_000_000,
                conn: "0x2".into(),
                payload: b"LOCK 18500000 0x7f005678".to_vec(),
                wall_ns: 200_000_000,
                parent_ctx: ctx,
            },
            &mut out,
            &mut next_id,
        );

        assert_eq!(out.len(), 2);
        assert_eq!(out[0].kind, "INTERNAL");
        assert_eq!(out[0].name, "tokio.long_poll");
        assert_eq!(out[0].status, "UNSET");
        assert!(!out[0].attributes.contains_key("error.type"));
        assert_eq!(out[0].duration_ns, 75_000_000);
        assert_eq!(out[0].start_unix_ns, 25_000_000);
        assert_eq!(out[0].parent_span_id.as_deref(), Some("abcdef1234567890"));
        assert_eq!(out[0].attributes["tokio.poll.reason"], "blocking_async_executor");
        assert_eq!(out[0].attributes["tokio.poll.duration_ms"], 75.0);

        assert_eq!(out[1].kind, "INTERNAL");
        assert_eq!(out[1].name, "lock.contention");
        assert_eq!(out[1].status, "ERROR");
        assert_eq!(out[1].duration_ns, 18_500_000);
        assert_eq!(out[1].attributes["os.mutex.wait_ms"], 18.5);
        assert_eq!(out[1].attributes["os.mutex.address"], "0x7f005678");

        // Caught Rust panic (_Unwind_RaiseException -> PANC)
        let mut p_out = vec![];
        dec.process(
            &Line {
                dir: 'W',
                ts: 300_000_000,
                conn: "0x4".into(),
                payload: b"PANC 0x7f009999".to_vec(),
                wall_ns: 300_000_000,
                parent_ctx: Some(("1234567890abcdef1234567890abcdef".into(), "abcdef1234567890".into(), 1)),
            },
            &mut p_out,
            &mut next_id,
        );
        assert_eq!(p_out.len(), 1);
        assert_eq!(p_out[0].kind, "INTERNAL");
        assert_eq!(p_out[0].name, "rust.panic");
        assert_eq!(p_out[0].status, "ERROR");
        assert_eq!(p_out[0].parent_span_id.as_deref(), Some("abcdef1234567890"));
        assert_eq!(p_out[0].attributes["exception.type"], "panic");
        assert_eq!(p_out[0].attributes["rust.panic.exception_address"], "0x7f009999");

        // Blocking fsync & large allocation
        let mut r_out = vec![];
        dec.process(
            &Line {
                dir: 'W',
                ts: 400_000_000,
                conn: "0x2".into(),
                payload: b"FSYN 9000000 17".to_vec(),
                wall_ns: 400_000_000,
                parent_ctx: Some(("1234567890abcdef1234567890abcdef".into(), "abcdef1234567890".into(), 1)),
            },
            &mut r_out,
            &mut next_id,
        );
        dec.process(
            &Line {
                dir: 'W',
                ts: 500_000_000,
                conn: "0x2".into(),
                payload: b"ALOC 33554432".to_vec(),
                wall_ns: 500_000_000,
                parent_ctx: Some(("1234567890abcdef1234567890abcdef".into(), "abcdef1234567890".into(), 1)),
            },
            &mut r_out,
            &mut next_id,
        );
        assert_eq!(r_out.len(), 2);
        assert_eq!(r_out[0].name, "tokio.blocking_fsync");
        assert_eq!(r_out[0].status, "ERROR");
        assert_eq!(r_out[0].attributes["io.fsync.duration_ms"], 9.0);
        assert_eq!(r_out[1].name, "memory.large_alloc");
        assert_eq!(r_out[1].attributes["memory.alloc.mb"], 32.0);
    }
}
