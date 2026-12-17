//! RabbitMQ / AMQP 0-9-1 wire-protocol decoder (`Basic.Publish` -> `PRODUCER`,
//! `Basic.Deliver` / `Basic.Get-Ok` -> `CONSUMER`) with W3C `traceparent` extraction
//! from Content-Header `application_headers` and async `parent_ctx`.
//! Never logs message body or arbitrary headers.

use crate::http1::Line;
use crate::http2::parse_traceparent;
use serde_json::json;
use span_export::SpanRecord;
use std::collections::{BTreeMap, HashMap};

const MAX_PENDING: usize = 4096;

struct PendingAmqp {
    is_producer: bool,
    redelivered: bool,
    exchange: String,
    routing_key: String,
    wall_ns: u128,
    parent_ctx: Option<(String, String, u8)>,
}

pub struct AmqpDecoder {
    service: String,
    source: String,
    pending: HashMap<(String, u16, char), PendingAmqp>,
}

impl AmqpDecoder {
    pub fn new(service: String, source: String) -> Self {
        Self {
            service,
            source,
            pending: HashMap::new(),
        }
    }

    pub fn process(
        &mut self,
        l: &Line,
        out: &mut Vec<SpanRecord>,
        next_id: &mut dyn FnMut(usize) -> String,
    ) {
        self.process_with_binding(l, out, next_id, &mut false);
    }

    pub(crate) fn process_with_binding(
        &mut self,
        l: &Line,
        out: &mut Vec<SpanRecord>,
        next_id: &mut dyn FnMut(usize) -> String,
        bound: &mut bool,
    ) {
        let buf = &l.payload;
        let mut pos = 0;
        if buf.len() >= 8 && &buf[..8] == b"AMQP\x00\x00\x09\x01" {
            pos = 8;
        }
        while pos + 8 <= buf.len() {
            let ftype = buf[pos];
            if !(1..=4).contains(&ftype) && ftype != 8 {
                break;
            }
            let channel = u16::from_be_bytes([buf[pos + 1], buf[pos + 2]]);
            let fsize = u32::from_be_bytes([buf[pos + 3], buf[pos + 4], buf[pos + 5], buf[pos + 6]]) as usize;
            let payload_start = pos + 7;
            let payload_end = payload_start.saturating_add(fsize);
            if payload_end >= buf.len() || buf[payload_end] != 0xCE {
                break;
            }
            let frame = &buf[payload_start..payload_end];
            match ftype {
                1 => self.handle_method(l, channel, frame),
                2 => self.handle_header(l, channel, frame, out, next_id, bound),
                _ => {} // Never inspect frame type 3 (Content-Body) or heartbeats.
            }
            pos = payload_end + 1;
        }
    }

    fn handle_method(&mut self, l: &Line, channel: u16, frame: &[u8]) {
        if frame.len() < 4 {
            return;
        }
        let class_id = u16::from_be_bytes([frame[0], frame[1]]);
        let method_id = u16::from_be_bytes([frame[2], frame[3]]);
        if class_id != 60 {
            return;
        }
        let mut i = 4;
        let parsed = match (l.dir, method_id) {
            // Basic.Publish: reserved1(2) + exchange(shortstr) + routing_key(shortstr)
            ('W', 40) => {
                if i + 2 > frame.len() {
                    return;
                }
                i += 2;
                let Some(exchange) = read_shortstr(frame, &mut i) else { return };
                let Some(routing_key) = read_shortstr(frame, &mut i) else { return };
                Some((true, false, exchange, routing_key))
            }
            // Basic.Deliver: consumer_tag(shortstr) + delivery_tag(8) + redelivered(1) + exchange + routing_key
            ('R', 60) => {
                let Some(_) = read_shortstr(frame, &mut i) else { return };
                if i + 9 > frame.len() {
                    return;
                }
                let redelivered = frame[i + 8] & 1 != 0;
                i += 9;
                let Some(exchange) = read_shortstr(frame, &mut i) else { return };
                let Some(routing_key) = read_shortstr(frame, &mut i) else { return };
                Some((false, redelivered, exchange, routing_key))
            }
            // Basic.Get-Ok: delivery_tag(8) + redelivered(1) + exchange + routing_key + message_count(4)
            ('R', 71) => {
                if i + 9 > frame.len() {
                    return;
                }
                let redelivered = frame[i + 8] & 1 != 0;
                i += 9;
                let Some(exchange) = read_shortstr(frame, &mut i) else { return };
                let Some(routing_key) = read_shortstr(frame, &mut i) else { return };
                Some((false, redelivered, exchange, routing_key))
            }
            _ => None,
        };
        if let Some((is_producer, redelivered, exchange, routing_key)) = parsed {
            if self.pending.len() >= MAX_PENDING {
                self.pending.clear();
            }
            self.pending.insert(
                (l.conn.clone(), channel, l.dir),
                PendingAmqp {
                    is_producer,
                    redelivered,
                    exchange,
                    routing_key,
                    wall_ns: l.wall_ns,
                    parent_ctx: if is_producer { l.parent_ctx.clone() } else { None },
                },
            );
        }
    }

    fn handle_header(
        &mut self,
        l: &Line,
        channel: u16,
        frame: &[u8],
        out: &mut Vec<SpanRecord>,
        next_id: &mut dyn FnMut(usize) -> String,
        bound: &mut bool,
    ) {
        if frame.len() < 14 {
            return;
        }
        let class_id = u16::from_be_bytes([frame[0], frame[1]]);
        if class_id != 60 {
            return;
        }
        let Some(p) = self.pending.remove(&(l.conn.clone(), channel, l.dir)) else {
            return;
        };
        let body_size = u64::from_be_bytes(frame[4..12].try_into().unwrap());
        let flags = u16::from_be_bytes([frame[12], frame[13]]);
        let wire_ctx = extract_traceparent_from_props(&frame[14..], flags);

        let (trace_id, span_id, parent_span_id, trace_flags) = if p.is_producer {
            match (wire_ctx, &p.parent_ctx) {
                (Some((t, s, f)), Some((pt, ps, _))) if pt == &t => (t, s, Some(ps.clone()), f),
                (Some((t, s, f)), _) => (t, s, None, f),
                (None, Some((pt, ps, pf))) => (pt.clone(), next_id(8), Some(ps.clone()), *pf),
                (None, None) => (next_id(16), next_id(8), None, 1),
            }
        } else {
            super::consumer_context(wire_ctx, l.parent_ctx.as_ref(), bound, next_id)
        };

        let destination = if !p.exchange.is_empty() {
            p.exchange.clone()
        } else if !p.routing_key.is_empty() {
            p.routing_key.clone()
        } else {
            "default".to_owned()
        };
        let op = if p.is_producer { "publish" } else { "receive" };

        let mut attributes = BTreeMap::new();
        if !p.is_producer {
            attributes.insert("messaging.rabbitmq.message.redelivered".into(), json!(p.redelivered));
        }
        attributes.insert("messaging.system".into(), json!("rabbitmq"));
        attributes.insert("messaging.destination.name".into(), json!(destination));
        attributes.insert("messaging.operation.type".into(), json!(op));
        if !p.routing_key.is_empty() {
            attributes.insert("messaging.rabbitmq.destination.routing_key".into(), json!(p.routing_key));
        }
        attributes.insert("messaging.message.body.size".into(), json!(body_size));
        attributes.insert("agent.messaging.source".into(), json!(self.source));

        out.push(SpanRecord {
            service_name: self.service.clone(),
            trace_id,
            span_id,
            parent_span_id,
            trace_flags,
            kind: if p.is_producer { "PRODUCER" } else { "CONSUMER" }.into(),
            name: format!("{destination} {op}"),
            start_unix_ns: p.wall_ns as u64,
            duration_ns: 0,
            status: "UNSET".into(),
            outcome: Some("ok".into()),
            attributes,
        });
    }
}

fn read_shortstr(buf: &[u8], i: &mut usize) -> Option<String> {
    if *i >= buf.len() {
        return None;
    }
    let n = buf[*i] as usize;
    *i += 1;
    if *i + n > buf.len() {
        return None;
    }
    let s = std::str::from_utf8(&buf[*i..*i + n]).ok()?.to_owned();
    *i += n;
    Some(s)
}

fn extract_traceparent_from_props(buf: &[u8], flags: u16) -> Option<(String, String, u8)> {
    // Bit 13 (0x2000) indicates presence of the `headers` field table.
    if flags & 0x2000 == 0 {
        return None;
    }
    let mut i = 0;
    // Bit 15: content-type (shortstr)
    if flags & 0x8000 != 0 {
        read_shortstr(buf, &mut i)?;
    }
    // Bit 14: content-encoding (shortstr)
    if flags & 0x4000 != 0 {
        read_shortstr(buf, &mut i)?;
    }
    // Bit 13: headers (field-table: u32 length + entries)
    if i + 4 > buf.len() {
        return None;
    }
    let tlen = u32::from_be_bytes([buf[i], buf[i + 1], buf[i + 2], buf[i + 3]]) as usize;
    i += 4;
    let end = i.saturating_add(tlen).min(buf.len());
    while i < end {
        let key = read_shortstr(buf, &mut i)?;
        if i >= end {
            return None;
        }
        let vtype = buf[i];
        i += 1;
        match vtype {
            b'S' => {
                if i + 4 > end {
                    return None;
                }
                let n = u32::from_be_bytes([buf[i], buf[i + 1], buf[i + 2], buf[i + 3]]) as usize;
                i += 4;
                if i + n > end {
                    return None;
                }
                if key.eq_ignore_ascii_case("traceparent")
                    && let Ok(v) = std::str::from_utf8(&buf[i..i + n])
                    && let Some(ctx) = parse_traceparent(v)
                {
                    return Some(ctx);
                }
                i += n;
            }
            b's' => {
                let v = read_shortstr(buf, &mut i)?;
                if key.eq_ignore_ascii_case("traceparent")
                    && let Some(ctx) = parse_traceparent(&v)
                {
                    return Some(ctx);
                }
            }
            b't' | b'b' | b'B' => i += 1,
            b'U' | b'u' => i += 2,
            b'I' | b'i' | b'f' => i += 4,
            b'L' | b'l' | b'd' | b'T' => i += 8,
            b'D' => i += 5,
            b'V' => {}
            b'F' | b'A' => {
                if i + 4 > end {
                    return None;
                }
                let n = u32::from_be_bytes([buf[i], buf[i + 1], buf[i + 2], buf[i + 3]]) as usize;
                i += 4 + n;
            }
            _ => return None,
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    fn amqp_frame(ftype: u8, channel: u16, payload: &[u8]) -> Vec<u8> {
        let mut f = vec![ftype];
        f.extend_from_slice(&channel.to_be_bytes());
        f.extend_from_slice(&(payload.len() as u32).to_be_bytes());
        f.extend_from_slice(payload);
        f.push(0xCE);
        f
    }

    fn shortstr(s: &str) -> Vec<u8> {
        let mut v = vec![s.len() as u8];
        v.extend_from_slice(s.as_bytes());
        v
    }

    fn header_frame(channel: u16, body_len: u64, tp: &str) -> Vec<u8> {
        let mut table = Vec::new();
        table.extend(shortstr("traceparent"));
        table.push(b'S');
        table.extend_from_slice(&(tp.len() as u32).to_be_bytes());
        table.extend_from_slice(tp.as_bytes());

        let mut p = Vec::new();
        p.extend_from_slice(&60u16.to_be_bytes()); // class Basic
        p.extend_from_slice(&0u16.to_be_bytes());  // weight
        p.extend_from_slice(&body_len.to_be_bytes());
        p.extend_from_slice(&0x2000u16.to_be_bytes()); // headers flag only
        p.extend_from_slice(&(table.len() as u32).to_be_bytes());
        p.extend_from_slice(&table);
        amqp_frame(2, channel, &p)
    }

    #[test]
    fn correlates_amqp_publish_and_deliver_without_leaking_body() {
        let mut dec = AmqpDecoder::new("orders-svc".into(), "preload_plain_amqp".into());
        let mut seq = 0u64;
        let mut next_id = |n: usize| { seq += 1; format!("{:0w$x}", seq, w = n * 2) };

        let tid = "4bf92f3577b34da6a3ce929d0e0e4736";
        let srv_sid = "1111111111111111";
        let pub_sid = "2222222222222222";
        let tp = format!("00-{tid}-{pub_sid}-01");
        let secret = b"SECRET_AMQP_CREDIT_CARD";

        // Batched Basic.Publish + Content-Header + Content-Body
        let mut m_pub = vec![];
        m_pub.extend_from_slice(&60u16.to_be_bytes());
        m_pub.extend_from_slice(&40u16.to_be_bytes());
        m_pub.extend_from_slice(&0u16.to_be_bytes());
        m_pub.extend(shortstr("orders.ex"));
        m_pub.extend(shortstr("orders.created"));
        m_pub.push(0); // mandatory/immediate
        let mut wire_pub = amqp_frame(1, 1, &m_pub);
        wire_pub.extend(header_frame(1, secret.len() as u64, &tp));
        wire_pub.extend(amqp_frame(3, 1, secret));

        let mut spans = vec![];
        dec.process(
            &Line {
                dir: 'W', ts: 100, conn: "fd:7".into(), payload: wire_pub, wall_ns: 100,
                parent_ctx: Some((tid.into(), srv_sid.into(), 1)),
            },
            &mut spans,
            &mut next_id,
        );

        // Batched Basic.Deliver + Content-Header + Content-Body
        let mut m_del = vec![];
        m_del.extend_from_slice(&60u16.to_be_bytes());
        m_del.extend_from_slice(&60u16.to_be_bytes());
        m_del.extend(shortstr("ctag-1"));
        m_del.extend_from_slice(&1u64.to_be_bytes());
        m_del.push(1); // redelivered
        m_del.extend(shortstr("orders.ex"));
        m_del.extend(shortstr("orders.created"));
        let mut wire_del = amqp_frame(1, 1, &m_del);
        wire_del.extend(header_frame(1, secret.len() as u64, &tp));
        wire_del.extend(amqp_frame(3, 1, secret));

        dec.process(
            &Line {
                dir: 'R', ts: 200, conn: "fd:8".into(), payload: wire_del, wall_ns: 200,
                parent_ctx: None,
            },
            &mut spans,
            &mut next_id,
        );

        assert_eq!(spans.len(), 2);
        let p = &spans[0];
        let c = &spans[1];
        assert_eq!(p.kind, "PRODUCER");
        assert_eq!(p.name, "orders.ex publish");
        assert_eq!(p.trace_id, tid);
        assert_eq!(p.span_id, pub_sid);
        assert_eq!(p.parent_span_id.as_deref(), Some(srv_sid));
        assert_eq!(p.attributes["messaging.system"], "rabbitmq");
        assert_eq!(p.attributes["messaging.rabbitmq.destination.routing_key"], "orders.created");
        assert_eq!(p.attributes["messaging.message.body.size"], secret.len());

        assert_eq!(c.kind, "CONSUMER");
        assert_eq!(c.attributes["messaging.rabbitmq.message.redelivered"], true);
        assert_eq!(c.name, "orders.ex receive");
        assert_eq!(c.trace_id, tid);
        assert_eq!(c.parent_span_id.as_deref(), Some(pub_sid));

        let serialized = serde_json::to_string(&spans).unwrap();
        assert!(!serialized.contains("SECRET_AMQP"));
    }
}
