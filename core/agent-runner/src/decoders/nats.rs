//! NATS wire-protocol decoder (`PUB`/`HPUB` -> `PRODUCER`, `MSG`/`HMSG` -> `CONSUMER`)
//! with W3C `traceparent` extraction from NATS 2.2+ (`NATS/1.0`) headers and async `parent_ctx`.
//! Never logs message payloads or arbitrary headers.

use crate::http1::{Line, traceparent};
use serde_json::json;
use span_export::SpanRecord;
use std::collections::BTreeMap;

pub struct NatsDecoder {
    service: String,
    source: String,
}

impl NatsDecoder {
    pub fn new(service: String, source: String) -> Self {
        Self { service, source }
    }

    pub fn process(
        &self,
        l: &Line,
        out: &mut Vec<SpanRecord>,
        next_id: &mut dyn FnMut(usize) -> String,
    ) {
        self.process_with_binding(l, out, next_id, &mut false);
    }

    pub(crate) fn process_with_binding(
        &self,
        l: &Line,
        out: &mut Vec<SpanRecord>,
        next_id: &mut dyn FnMut(usize) -> String,
        bound: &mut bool,
    ) {
        let buf = &l.payload;
        let mut pos = 0;
        while pos < buf.len() {
            let Some(nl) = find_crlf(buf, pos) else { break };
            let Ok(line) = std::str::from_utf8(&buf[pos..nl]) else { break };
            let tokens: Vec<&str> = line.split_whitespace().collect();
            let Some(&verb) = tokens.first() else { break };

            let parsed = match (l.dir, verb) {
                ('W', "PUB") if tokens.len() == 3 || tokens.len() == 4 => {
                    let subj = tokens[1];
                    let total = tokens.last().and_then(|s| s.parse::<usize>().ok());
                    total.map(|t| (true, subj, 0usize, t))
                }
                ('W', "HPUB") if tokens.len() == 4 || tokens.len() == 5 => {
                    let subj = tokens[1];
                    let hdr = tokens[tokens.len() - 2].parse::<usize>().ok();
                    let total = tokens[tokens.len() - 1].parse::<usize>().ok();
                    hdr.zip(total).map(|(h, t)| (true, subj, h, t))
                }
                ('R', "MSG") if tokens.len() == 4 || tokens.len() == 5 => {
                    let subj = tokens[1];
                    let total = tokens.last().and_then(|s| s.parse::<usize>().ok());
                    total.map(|t| (false, subj, 0usize, t))
                }
                ('R', "HMSG") if tokens.len() == 5 || tokens.len() == 6 => {
                    let subj = tokens[1];
                    let hdr = tokens[tokens.len() - 2].parse::<usize>().ok();
                    let total = tokens[tokens.len() - 1].parse::<usize>().ok();
                    hdr.zip(total).map(|(h, t)| (false, subj, h, t))
                }
                _ => break,
            };

            let Some((is_producer, subject, hdr_len, total_len)) = parsed else { break };
            let body_start = nl + 2;
            let hdr_end = body_start.saturating_add(hdr_len).min(buf.len());
            let wire_ctx = if hdr_len > 0 && hdr_end > body_start {
                traceparent(&buf[body_start..hdr_end])
            } else {
                None
            };

            let (trace_id, span_id, parent_span_id, trace_flags) = if is_producer {
                match (wire_ctx, &l.parent_ctx) {
                    (Some((t, s, f)), Some((pt, ps, _))) if pt == &t => (t, s, Some(ps.clone()), f),
                    (Some((t, s, f)), _) => (t, s, None, f),
                    (None, Some((pt, ps, pf))) => (pt.clone(), next_id(8), Some(ps.clone()), *pf),
                    (None, None) => (next_id(16), next_id(8), None, 1),
                }
            } else {
                super::consumer_context(wire_ctx, l.parent_ctx.as_ref(), bound, next_id)
            };

            let op = if is_producer { "publish" } else { "receive" };
            let payload_size = total_len.saturating_sub(hdr_len);
            let mut attributes = BTreeMap::new();
            attributes.insert("messaging.system".into(), json!("nats"));
            attributes.insert("messaging.destination.name".into(), json!(subject));
            attributes.insert("messaging.operation.type".into(), json!(op));
            attributes.insert("messaging.message.body.size".into(), json!(payload_size));
            attributes.insert("agent.messaging.source".into(), json!(self.source));

            out.push(SpanRecord {
                service_name: self.service.clone(),
                trace_id,
                span_id,
                parent_span_id,
                trace_flags,
                kind: if is_producer { "PRODUCER" } else { "CONSUMER" }.into(),
                name: format!("{subject} {op}"),
                start_unix_ns: l.wall_ns as u64,
                duration_ns: 0,
                status: "UNSET".into(),
                outcome: Some("ok".into()),
                attributes,
            });

            let next_pos = body_start.saturating_add(total_len).saturating_add(2);
            if next_pos <= pos || next_pos > buf.len() {
                break;
            }
            pos = next_pos;
        }
    }
}

fn find_crlf(buf: &[u8], start: usize) -> Option<usize> {
    let mut i = start;
    while i + 1 < buf.len() {
        if buf[i] == b'\r' && buf[i + 1] == b'\n' {
            return Some(i);
        }
        i += 1;
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn correlates_nats_hpub_producer_and_hmsg_consumer_without_leaking_payload() {
        let dec = NatsDecoder::new("events-svc".into(), "preload_plain_nats".into());
        let mut seq = 0u64;
        let mut next_id = |n: usize| { seq += 1; format!("{:0w$x}", seq, w = n * 2) };

        let tid = "4bf92f3577b34da6a3ce929d0e0e4736";
        let srv_sid = "1111111111111111";
        let pub_sid = "2222222222222222";
        let hdrs = format!("NATS/1.0\r\ntraceparent: 00-{tid}-{pub_sid}-01\r\n\r\n");
        let body = "SECRET_ORDER_PAYLOAD";
        let hpub = format!(
            "HPUB orders.created {} {}\r\n{hdrs}{body}\r\n",
            hdrs.len(),
            hdrs.len() + body.len()
        );
        let hmsg = format!(
            "HMSG orders.created 1 {} {}\r\n{hdrs}{body}\r\n",
            hdrs.len(),
            hdrs.len() + body.len()
        );

        let w = Line {
            dir: 'W',
            ts: 100,
            conn: "0x1".into(),
            payload: hpub.into_bytes(),
            wall_ns: 100,
            parent_ctx: Some((tid.into(), srv_sid.into(), 1)),
        };
        let r = Line {
            dir: 'R',
            ts: 150,
            conn: "0x2".into(),
            payload: hmsg.into_bytes(),
            wall_ns: 150,
            parent_ctx: None,
        };

        let mut spans = vec![];
        dec.process(&w, &mut spans, &mut next_id);
        dec.process(&r, &mut spans, &mut next_id);

        assert_eq!(spans.len(), 2);
        assert_eq!(spans[0].kind, "PRODUCER");
        assert_eq!(spans[0].name, "orders.created publish");
        assert_eq!(spans[0].trace_id, tid);
        assert_eq!(spans[0].span_id, pub_sid);
        assert_eq!(spans[0].parent_span_id.as_deref(), Some(srv_sid));
        assert_eq!(spans[0].attributes["messaging.system"], "nats");
        assert_eq!(spans[0].attributes["messaging.message.body.size"], body.len());

        assert_eq!(spans[1].kind, "CONSUMER");
        assert_eq!(spans[1].name, "orders.created receive");
        assert_eq!(spans[1].trace_id, tid);
        assert_eq!(spans[1].parent_span_id.as_deref(), Some(pub_sid));

        let serialized = serde_json::to_string(&spans).unwrap();
        assert!(!serialized.contains("SECRET_ORDER_PAYLOAD"));
    }

    #[test]
    fn consumer_adopts_in_process_span_id_for_downstream_correlation() {
        let dec = NatsDecoder::new("worker-svc".into(), "preload_plain_nats".into());
        let mut next_id = |n: usize| "9".repeat(n * 2);
        let mut spans = vec![];
        let tid = "4bf92f3577b34da6a3ce929d0e0e4736";
        let pub_sid = "2222222222222222";
        let bound_sid = "7777777777777777";
        let hdr = format!("NATS/1.0\r\ntraceparent: 00-{tid}-{pub_sid}-01\r\n\r\n");
        let body = b"ok";
        let mut hmsg = format!("HMSG jobs.run 1 {} {}\r\n", hdr.len(), hdr.len() + body.len()).into_bytes();
        hmsg.extend_from_slice(hdr.as_bytes());
        hmsg.extend_from_slice(body);
        hmsg.extend_from_slice(b"\r\n");

        dec.process_with_binding(
            &Line {
                dir: 'R',
                ts: 100,
                conn: "fd:5".into(),
                payload: hmsg.repeat(2),
                wall_ns: 100,
                parent_ctx: Some((tid.into(), bound_sid.into(), 1)),
            },
            &mut spans,
            &mut next_id,
            &mut true,
        );
        assert_eq!(spans.len(), 2);
        assert_ne!(spans[1].span_id, bound_sid);
        assert_eq!(spans[1].parent_span_id.as_deref(), Some(pub_sid));
        assert_eq!(spans[0].kind, "CONSUMER");
        assert_eq!(spans[0].trace_id, tid);
        assert_eq!(spans[0].span_id, bound_sid);
        assert_eq!(spans[0].parent_span_id.as_deref(), Some(pub_sid));
    }
}
