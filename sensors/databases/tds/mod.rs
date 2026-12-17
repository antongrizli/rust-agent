//! TDS 7.x, one outstanding request per connection or SMP session. Only emit
//! allowlisted operations and numeric errors. Never export SQL or parameters.
use super::{crashed, http1::Line, operation_span};
use serde_json::json;
use span_export::SpanRecord;
use std::collections::HashMap;

pub struct Decoder {
    service: String,
    fragments: HashMap<(String, char), Line>,
    pending: HashMap<String, (u64, SpanRecord)>,
}
fn operation(kind: u8, body: &[u8]) -> &'static str {
    if kind == 3 {
        return "RPC";
    }
    let offset = body
        .get(..4)
        .map(|p| u32::from_le_bytes(p.try_into().unwrap()) as usize)
        .filter(|n| *n >= 4 && *n <= body.len())
        .unwrap_or_default();
    let prefix: String = body[offset..]
        .chunks_exact(2)
        .take(32)
        .map(|b| char::from_u32(u16::from_le_bytes([b[0], b[1]]) as u32).unwrap_or(' '))
        .collect();
    match prefix
        .split_whitespace()
        .next()
        .unwrap_or("")
        .to_ascii_uppercase()
        .as_str()
    {
        "SELECT" => "SELECT",
        "INSERT" => "INSERT",
        "DELETE" => "DELETE",
        "UPDATE" => "UPDATE",
        "EXEC" => "EXEC",
        "SET" => "SET",
        _ => "SQL Batch",
    }
}
// Skip only understood metadata. Scanning row bytes for 0xaa could export
// user data as an error number.
fn error_code(mut p: &[u8]) -> Option<u32> {
    if p.first() == Some(&0x81) {
        let cols = u16::from_le_bytes(p.get(1..3)?.try_into().ok()?);
        p = p.get(3..)?;
        for _ in 0..cols {
            p = p.get(6..)?; // user type and flags
            let type_len = match p.first()? {
                0x30 | 0x32 | 0x34 | 0x38 | 0x7f => 1,
                0x26 | 0x68 => 2,
                _ => return None,
            };
            let name_len = usize::from(*p.get(type_len)?);
            p = p.get(type_len + 1 + 2 * name_len..)?;
        }
    }
    if p.len() < 7 || p[0] != 0xaa || u16::from_le_bytes([p[1], p[2]]) < 4 {
        return None;
    }
    Some(u32::from_le_bytes(p[3..7].try_into().ok()?))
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
            // SMP encapsulates TDS packets. Keep the two reassembly layers
            // separate, and never recurse on a nested SMP signature.
            let smp = p[0] == 0x53 && !l.conn.contains('/');
            let length = if smp && p.len() >= 8 {
                let n = u32::from_le_bytes(p[4..8].try_into().unwrap()) as usize;
                if !(16..=65551).contains(&n) {
                    return;
                }
                n
            } else if p.len() < 8 {
                8
            } else {
                u16::from_be_bytes([p[2], p[3]]) as usize
            };
            if length < 8 {
                return;
            }
            if length > p.len() {
                if self.fragments.len() < 128 {
                    buf.payload.drain(..pos);
                    self.fragments.insert(key, buf);
                }
                return;
            }
            if smp {
                let sid = u16::from_le_bytes([p[2], p[3]]);
                let conn = format!("{}/{sid}", l.conn);
                match p[1] {
                    8 if length > 16 => {
                        let inner = Line {
                            conn,
                            payload: p[16..length].to_vec(),
                            ts: buf.ts,
                            wall_ns: buf.wall_ns,
                            dir,
                            parent_ctx: buf.parent_ctx.clone(),
                        };
                        self.process(&inner, out, next);
                    }
                    1 | 4 if length == 16 => {
                        for d in ['R', 'W'] {
                            self.fragments.remove(&(conn.clone(), d));
                        }
                        if let Some((ts, mut span)) = self.pending.remove(&conn) {
                            span.duration_ns = l.ts.saturating_sub(ts);
                            span.status = "ERROR".into();
                            span.outcome = Some("session_closed".into());
                            span.attributes
                                .insert("error.type".into(), json!("tds.session_closed"));
                            out.push(span);
                        }
                    }
                    2 if length == 16 => (),
                    _ => return,
                }
                pos += length;
                buf.ts = l.ts;
                buf.wall_ns = l.wall_ns;
                buf.parent_ctx = l.parent_ctx.clone();
                continue;
            }
            let body = &p[8..length];
            if dir == 'W'
                && matches!(p[0], 1 | 3)
                && !self.pending.contains_key(&l.conn)
                && self.pending.len() < 4096
            {
                let op = operation(p[0], body);
                let mut span = operation_span(&self.service, &buf, "CLIENT", op.into(), next);
                if let Some((_, sid)) = l.conn.rsplit_once('/') {
                    span.attributes
                        .insert("db.mssql.mars.session_id".into(), json!(sid));
                }
                // ssl_data.h reserves bit 47 for decrypted data. Plain TCP
                // socket cookies are masked below that bit before export.
                if let Some(key) = l.conn.split('/').next().and_then(|k| k.strip_prefix("0x"))
                    && let Ok(tag) = u64::from_str_radix(key, 16)
                    && tag >> 47 == (0x5444 << 1 | 1)
                {
                    span.attributes
                        .insert("tls.established".into(), json!(true));
                }
                span.attributes.insert("db.system".into(), json!("mssql"));
                span.attributes
                    .insert("db.operation.name".into(), json!(op));
                self.pending.insert(l.conn.clone(), (buf.ts, span));
            } else if dir == 'R'
                && p[0] == 4
                && let Some((_, span)) = self.pending.get_mut(&l.conn)
            {
                if let Some(code) = error_code(body) {
                    span.attributes
                        .insert("db.response.status_code".into(), json!(code.to_string()));
                    span.status = "ERROR".into();
                }
                // DONE, DONEPROC and DONEINPROC have a 64-bit row count in TDS 7.2+.
                if p[1] & 1 != 0 && body.len() >= 13 {
                    let done = &body[body.len() - 13..];
                    let status = u16::from_le_bytes([done[1], done[2]]);
                    if matches!(done[0], 0xfd..=0xff) && status & 1 == 0 {
                        let (start, mut span) = self.pending.remove(&l.conn).unwrap();
                        span.duration_ns = l.ts.saturating_sub(start);
                        if status & 0x102 != 0 || span.status == "ERROR" {
                            span.status = "ERROR".into();
                            span.outcome = Some("db_error".into());
                            span.attributes
                                .insert("error.type".into(), json!("tds.error"));
                        }
                        out.push(span);
                    }
                }
            }
            pos += length;
            buf.ts = l.ts;
            buf.wall_ns = l.wall_ns;
            buf.parent_ctx = l.parent_ctx.clone();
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
        for (_, (ts, span)) in self.pending.drain() {
            out.push(crashed(span, ts, end, signal));
        }
    }
}

#[test]
fn integer_metadata_before_error() {
    let mut p = [
        129, 1, 0, 0, 0, 0, 0, 1, 0, 38, 4, 0, 170, 4, 0, 198, 31, 0, 0,
    ];
    for i in 0..p.len() {
        assert_eq!(error_code(&p[..i]), None);
    }
    assert_eq!(error_code(&p), Some(8134));
    p[12] = 209;
    assert_eq!(error_code(&p), None);
}

#[cfg(test)]
mod tests;
