//! MQTT 3.1.1 and 5. Packet identifiers are scoped to a connection and sender.
use super::{crashed, http1::Line, operation_span};
use serde_json::json;
use span_export::SpanRecord;
use std::collections::HashMap;

const LIMIT: usize = 65536;
pub struct Decoder {
    service: String,
    fragments: HashMap<(String, char), Line>,
    pending: HashMap<(String, char, u16), (u64, SpanRecord, u8)>,
}

fn frame_len(p: &[u8]) -> Result<Option<(usize, usize)>, ()> {
    let mut size = 0;
    for i in 1..=4 {
        let Some(&b) = p.get(i) else { return Ok(None) };
        size |= ((b & 127) as usize) << (7 * (i - 1));
        if size + i + 1 > LIMIT {
            return Err(());
        }
        if b & 128 == 0 {
            if i > 1 && b == 0 {
                return Err(());
            }
            return Ok(Some((i + 1, i + 1 + size)));
        }
    }
    Err(())
}
impl Decoder {
    pub fn new(service: String) -> Self {
        Self {
            service,
            fragments: HashMap::new(),
            pending: HashMap::new(),
        }
    }
    pub fn process(
        &mut self,
        l: &Line,
        out: &mut Vec<SpanRecord>,
        next: &mut dyn FnMut(usize) -> String,
    ) {
        let dir = if l.dir == 'W' { 'W' } else { 'R' };
        let key = (l.conn.clone(), dir);
        let mut buf = if let Some(mut b) = self.fragments.remove(&key) {
            b.payload.extend_from_slice(&l.payload);
            b
        } else {
            l.clone()
        };
        let mut pos = 0;
        while pos < buf.payload.len() {
            let p = &buf.payload[pos..];
            let Ok(length) = frame_len(p) else { return };
            let Some((header, end)) = length.filter(|(_, end)| *end <= p.len()) else {
                if self.fragments.len() < 128 {
                    buf.payload.drain(..pos);
                    self.fragments.insert(key, buf);
                }
                return;
            };
            let data = &p[header..end];
            if matches!(p[0], 0x40 | 0x50 | 0x62 | 0x70) && data.len() >= 2 {
                let v5 = l.conn.starts_with("0x4d35");
                let valid = if !v5 {
                    data.len() == 2
                } else if data.len() <= 3 {
                    true
                } else {
                    matches!(frame_len(&data[2..]),Ok(Some((_,end))) if end==data.len()-2)
                };
                let sender = if p[0] == 0x62 {
                    dir
                } else if dir == 'W' {
                    'R'
                } else {
                    'W'
                };
                let key = (
                    l.conn.clone(),
                    sender,
                    u16::from_be_bytes([data[0], data[1]]),
                );
                if valid
                    && let Some((_, _, stage)) = self.pending.get_mut(&key)
                    && *stage == p[0]
                {
                    let reason = data.get(2).copied().unwrap_or(0);
                    if reason >= 128 || matches!(p[0], 0x40 | 0x70) {
                        let (start, mut span, _) = self.pending.remove(&key).unwrap();
                        span.duration_ns = l.ts.saturating_sub(start);
                        if reason >= 128 {
                            span.status = "ERROR".into();
                            span.outcome = Some("mqtt_error".into());
                            span.attributes
                                .insert("messaging.mqtt.reason_code".into(), json!(reason));
                            span.attributes
                                .insert("error.type".into(), json!("mqtt.ack"));
                        }
                        out.push(span);
                    } else {
                        *stage = if p[0] == 0x50 { 0x62 } else { 0x70 };
                    }
                }
            } else if p[0] >> 4 == 3 {
                self.publish(&buf, dir, p[0], data, out, next);
            }
            pos += end;
            buf.ts = l.ts;
            buf.wall_ns = l.wall_ns;
            buf.parent_ctx = l.parent_ctx.clone();
        }
    }
    fn publish(
        &mut self,
        l: &Line,
        dir: char,
        flags: u8,
        data: &[u8],
        out: &mut Vec<SpanRecord>,
        next: &mut dyn FnMut(usize) -> String,
    ) {
        let qos = (flags >> 1) & 3;
        if qos > 2 || data.len() < 2 || (qos == 0 && flags & 8 != 0) {
            return;
        }
        let n = u16::from_be_bytes([data[0], data[1]]) as usize;
        if !(1..=512).contains(&n) || data.len() < 2 + n + 2 * usize::from(qos != 0) {
            return;
        }
        let Ok(topic) = std::str::from_utf8(&data[2..2 + n]) else {
            return;
        };
        if topic.contains(['\0', '#', '+']) {
            return;
        }
        let v5 = l.conn.starts_with("0x4d35");
        let mut start = 2 + n + 2 * usize::from(qos != 0);
        if v5 {
            // The property length uses the same variable-byte encoding as Remaining Length.
            let Ok(Some((_, end))) = frame_len(&data[start - 1..]) else {
                return;
            };
            start += end - 1;
            if start > data.len() {
                return;
            }
        }
        let producer = dir == 'W';
        let op = if producer { "publish" } else { "receive" };
        let mut span = operation_span(
            &self.service,
            l,
            if producer { "PRODUCER" } else { "CONSUMER" },
            format!("{topic} {op}"),
            next,
        );
        for (k, v) in [
            ("messaging.system", json!("mqtt")),
            (
                "messaging.mqtt.version",
                json!(if v5 { "5" } else { "3.1.1" }),
            ),
            ("messaging.destination.name", json!(topic)),
            ("messaging.operation.type", json!(op)),
            ("messaging.mqtt.qos", json!(qos)),
            ("messaging.message.body.size", json!(data.len() - start)),
        ] {
            span.attributes.insert(k.into(), v);
        }
        if qos == 0 {
            out.push(span);
            return;
        }
        let id = u16::from_be_bytes([data[2 + n], data[3 + n]]);
        if id == 0 {
            return;
        }
        let key = (l.conn.clone(), dir, id);
        if flags & 8 != 0 && self.pending.contains_key(&key) {
            return;
        }
        if self.pending.len() >= 4096 {
            span.attributes
                .insert("agent.ack.untracked".into(), true.into());
            out.push(span);
        } else {
            self.pending
                .insert(key, (l.ts, span, if qos == 1 { 0x40 } else { 0x50 }));
        }
    }
    pub fn crash(
        &mut self,
        end: u64,
        signal: &str,
        out: &mut Vec<SpanRecord>,
        _: &mut dyn FnMut(usize) -> String,
    ) {
        self.fragments.clear();
        for (_, (ts, span, _)) in self.pending.drain() {
            out.push(crashed(span, ts, end, signal));
        }
    }
}

#[cfg(test)]
mod tests;
