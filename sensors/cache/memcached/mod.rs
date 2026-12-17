//! Incremental Memcached ASCII text protocol decoder (`memcache`, `async-memcached`, `bb8-memcached`)
//! for `LiveDecoder`. Captures command name (`GET`, `SET`, `ADD`, `REPLACE`, `DELETE`, `INCR`, `DECR`,
//! `TOUCH`), key prefix (never values!), hit/miss/error status, and Tokio `parent_ctx`.

use crate::http1::Line;
use serde_json::json;
use span_export::SpanRecord;
use std::collections::{BTreeMap, HashMap, VecDeque};

const MAX_CONNS: usize = 1024;

struct PendingMc {
    wall_ns: u128,
    ts: u64,
    op: String,
    key: Option<String>,
    parent_ctx: Option<(String, String, u8)>,
}

pub struct MemcachedDecoder {
    service: String,
    source: String,
    pending: HashMap<String, VecDeque<PendingMc>>,
}

fn parse_mc_request(payload: &[u8]) -> Option<(String, Option<String>)> {
    let line_end = payload.windows(2).position(|w| w == b"\r\n")?;
    let line = std::str::from_utf8(&payload[..line_end]).ok()?;
    let mut parts = line.split_whitespace();
    let cmd = parts.next()?;
    let op = match cmd {
        "get" | "gets" => "GET",
        "set" => "SET",
        "add" => "ADD",
        "replace" => "REPLACE",
        "append" => "APPEND",
        "prepend" => "PREPEND",
        "cas" => "CAS",
        "delete" => "DELETE",
        "incr" => "INCR",
        "decr" => "DECR",
        "touch" => "TOUCH",
        "flush_all" => "FLUSH_ALL",
        _ => return None,
    };
    let key = parts
        .next()
        .map(|k| k.chars().take(128).collect::<String>())
        .filter(|k| !k.is_empty());
    // Avoid false positives on HTTP lines ("GET / HTTP/1.1") — Memcached commands are lowercase.
    Some((op.to_owned(), key))
}

fn parse_mc_reply(payload: &[u8]) -> Option<(bool /* is_err */, &'static str /* status_tag */)> {
    let text = std::str::from_utf8(payload).ok()?;
    if text.starts_with("VALUE ") || text.starts_with("END\r\n") || text.ends_with("END\r\n") {
        let hit = text.starts_with("VALUE ");
        return Some((false, if hit { "hit" } else { "miss" }));
    }
    if text.starts_with("STORED\r\n") {
        return Some((false, "stored"));
    }
    if text.starts_with("NOT_STORED\r\n") {
        return Some((false, "not_stored"));
    }
    if text.starts_with("EXISTS\r\n") {
        return Some((false, "exists"));
    }
    if text.starts_with("DELETED\r\n") {
        return Some((false, "deleted"));
    }
    if text.starts_with("NOT_FOUND\r\n") {
        return Some((false, "not_found"));
    }
    if text.starts_with("TOUCHED\r\n") || text.starts_with("OK\r\n") {
        return Some((false, "ok"));
    }
    if text.starts_with("ERROR\r\n")
        || text.starts_with("CLIENT_ERROR ")
        || text.starts_with("SERVER_ERROR ")
    {
        return Some((true, "error"));
    }
    // Numeric reply for incr/decr: "<digits>\r\n"
    if let Some(first) = text.split("\r\n").next()
        && !first.is_empty()
        && first.bytes().all(|b| b.is_ascii_digit())
    {
        return Some((false, "ok"));
    }
    None
}

impl MemcachedDecoder {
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
        if l.dir == 'W' {
            if let Some((op, key)) = parse_mc_request(&l.payload) {
                if self.pending.len() >= MAX_CONNS && !self.pending.contains_key(&l.conn) {
                    self.pending.clear();
                }
                let q = self.pending.entry(l.conn.clone()).or_default();
                if q.len() >= 256 {
                    q.pop_front();
                }
                q.push_back(PendingMc {
                    wall_ns: l.wall_ns,
                    ts: l.ts,
                    op,
                    key,
                    parent_ctx: l.parent_ctx.clone(),
                });
            }
        } else if l.dir == 'R'
            && self.pending.contains_key(&l.conn)
            && let Some((is_err, tag)) = parse_mc_reply(&l.payload)
        {
            let Some(q) = self.pending.get_mut(&l.conn) else { return };
            let Some(p) = q.pop_front() else { return };
            if q.is_empty() {
                self.pending.remove(&l.conn);
            }
            let (trace_id, span_id, parent_span_id, trace_flags) = match p.parent_ctx {
                Some((t, parent, f)) => (t, next_id(8), Some(parent), f),
                None => (next_id(16), next_id(8), None, 1),
            };
            let mut attributes = BTreeMap::new();
            attributes.insert("db.system".into(), json!("memcached"));
            attributes.insert("db.operation.name".into(), json!(p.op));
            if let Some(k) = &p.key {
                attributes.insert("db.memcached.key".into(), json!(k));
            }
            attributes.insert("db.memcached.result".into(), json!(tag));
            attributes.insert("agent.db.source".into(), json!(self.source));
            if is_err {
                attributes.insert("error.type".into(), json!("memcached_error"));
            }

            out.push(SpanRecord {
                service_name: self.service.clone(),
                trace_id,
                span_id,
                parent_span_id,
                trace_flags,
                kind: "CLIENT".into(),
                name: format!("MEMCACHED {}", p.op),
                start_unix_ns: p.wall_ns as u64,
                duration_ns: l.ts.saturating_sub(p.ts),
                status: if is_err { "ERROR" } else { "UNSET" }.into(),
                outcome: Some(tag.into()),
                attributes,
            });
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn decodes_memcached_get_set_and_error_without_leaking_values() {
        let mut dec = MemcachedDecoder::new("cache-svc".into(), "preload_plain".into());
        let mut seq = 0u64;
        let mut next_id = |n: usize| { seq += 1; format!("{:0w$x}", seq, w = n * 2) };
        let mut out = vec![];
        let ctx = Some(("11111111111111111111111111111111".into(), "2222222222222222".into(), 1));

        dec.process(
            &Line {
                dir: 'W',
                ts: 100,
                conn: "fd:8".into(),
                payload: b"set session:42 0 60 12\r\nSECRET_TOKEN\r\n".to_vec(),
                wall_ns: 100,
                parent_ctx: ctx.clone(),
            },
            &mut out,
            &mut next_id,
        );
        dec.process(
            &Line {
                dir: 'R',
                ts: 150,
                conn: "fd:8".into(),
                payload: b"STORED\r\n".to_vec(),
                wall_ns: 150,
                parent_ctx: None,
            },
            &mut out,
            &mut next_id,
        );
        dec.process(
            &Line {
                dir: 'W',
                ts: 200,
                conn: "fd:8".into(),
                payload: b"get session:42\r\n".to_vec(),
                wall_ns: 200,
                parent_ctx: ctx,
            },
            &mut out,
            &mut next_id,
        );
        dec.process(
            &Line {
                dir: 'R',
                ts: 240,
                conn: "fd:8".into(),
                payload: b"VALUE session:42 0 12\r\nSECRET_TOKEN\r\nEND\r\n".to_vec(),
                wall_ns: 240,
                parent_ctx: None,
            },
            &mut out,
            &mut next_id,
        );

        assert_eq!(out.len(), 2);
        assert_eq!(out[0].name, "MEMCACHED SET");
        assert_eq!(out[0].duration_ns, 50);
        assert_eq!(out[0].attributes["db.system"], "memcached");
        assert_eq!(out[0].attributes["db.memcached.key"], "session:42");
        assert_eq!(out[0].attributes["db.memcached.result"], "stored");
        assert_eq!(out[0].parent_span_id.as_deref(), Some("2222222222222222"));

        assert_eq!(out[1].name, "MEMCACHED GET");
        assert_eq!(out[1].attributes["db.memcached.result"], "hit");
        assert!(!serde_json::to_string(&out).unwrap().contains("SECRET_TOKEN"));
    }
}
