//! Zero-code DNS lookup (`getaddrinfo`) decoder for `LiveDecoder`.
//! Consumes `DNSR <dur_ns> <rc> <host>` emitted by `libtls_preload.so` on
//! `getaddrinfo()` calls (reqwest, hyper, sqlx, tokio::net::lookup_host, rdkafka)
//! with active Tokio/thread trace context already attached.

use crate::http1::Line;
use serde_json::json;
use span_export::SpanRecord;
use std::collections::BTreeMap;

pub struct DnsDecoder {
    service: String,
    source: String,
}

fn gai_err_name(rc: i32) -> &'static str {
    match rc {
        -2 => "EAI_NONAME",
        -3 => "EAI_AGAIN",
        -4 => "EAI_FAIL",
        -5 => "EAI_NODATA",
        -6 => "EAI_FAMILY",
        -7 => "EAI_SOCKTYPE",
        -8 => "EAI_SERVICE",
        -10 => "EAI_MEMORY",
        -11 => "EAI_SYSTEM",
        _ => "DNS_ERROR",
    }
}

impl DnsDecoder {
    pub fn new(service: String, source: String) -> Self {
        Self { service, source }
    }

    pub fn process(
        &mut self,
        l: &Line,
        out: &mut Vec<SpanRecord>,
        next_id: &mut dyn FnMut(usize) -> String,
    ) {
        if l.dir != 'W' || !l.payload.starts_with(b"DNSR ") {
            return;
        }
        let text = String::from_utf8_lossy(&l.payload[5..]);
        let mut parts = text.splitn(3, ' ');
        let Some(dur_ns) = parts.next().and_then(|s| s.parse::<u64>().ok()) else { return };
        let Some(rc) = parts.next().and_then(|s| s.parse::<i32>().ok()) else { return };
        let host = parts.next().unwrap_or("").trim();
        if host.is_empty() {
            return;
        }

        let (trace_id, span_id, parent_span_id, trace_flags) = match &l.parent_ctx {
            Some((t, parent, f)) => (t.clone(), next_id(8), Some(parent.clone()), *f),
            None => (next_id(16), next_id(8), None, 1),
        };

        let mut attributes = BTreeMap::new();
        attributes.insert("network.protocol.name".into(), json!("dns"));
        attributes.insert("dns.question.name".into(), json!(host));
        attributes.insert("agent.dns.source".into(), json!(self.source));

        let (status, outcome) = if rc != 0 {
            attributes.insert("error.type".into(), json!(gai_err_name(rc)));
            attributes.insert("dns.response.code".into(), json!(rc));
            ("ERROR".into(), Some("dns_error".into()))
        } else {
            ("UNSET".into(), Some("ok".into()))
        };

        out.push(SpanRecord {
            service_name: self.service.clone(),
            trace_id,
            span_id,
            parent_span_id,
            trace_flags,
            kind: "CLIENT".into(),
            name: format!("DNS {host}"),
            start_unix_ns: (l.wall_ns as u64).saturating_sub(dur_ns),
            duration_ns: dur_ns,
            status,
            outcome,
            attributes,
        });
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn decodes_dns_lookup_ok_and_error_with_parent_ctx() {
        let mut dec = DnsDecoder::new("api-svc".into(), "preload_dns".into());
        let mut seq = 0u64;
        let mut next_id = |n: usize| { seq += 1; format!("{:0w$x}", seq, w = n * 2) };
        let mut out = vec![];
        let ctx = Some(("aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa".into(), "1111111111111111".into(), 1));

        dec.process(
            &Line {
                dir: 'W',
                ts: 10_000_000,
                conn: "0x3".into(),
                payload: b"DNSR 3500000 0 api.stripe.com".to_vec(),
                wall_ns: 10_000_000,
                parent_ctx: ctx.clone(),
            },
            &mut out,
            &mut next_id,
        );
        dec.process(
            &Line {
                dir: 'W',
                ts: 20_000_000,
                conn: "0x3".into(),
                payload: b"DNSR 8000000 -2 nonexistent.internal".to_vec(),
                wall_ns: 20_000_000,
                parent_ctx: ctx,
            },
            &mut out,
            &mut next_id,
        );

        assert_eq!(out.len(), 2);
        assert_eq!(out[0].kind, "CLIENT");
        assert_eq!(out[0].name, "DNS api.stripe.com");
        assert_eq!(out[0].status, "UNSET");
        assert_eq!(out[0].duration_ns, 3_500_000);
        assert_eq!(out[0].attributes["dns.question.name"], "api.stripe.com");
        assert_eq!(out[0].parent_span_id.as_deref(), Some("1111111111111111"));

        assert_eq!(out[1].name, "DNS nonexistent.internal");
        assert_eq!(out[1].status, "ERROR");
        assert_eq!(out[1].attributes["error.type"], "EAI_NONAME");
    }
}
