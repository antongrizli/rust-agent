//! Incremental Redis RESP2/RESP3 wire-protocol decoder for `LiveDecoder`.
//! Supports pipelined commands, zero-leak argument sanitization (never logs values or AUTH
//! credentials), error code extraction, crash flush, and async parent-context correlation.

use crate::http1::Line;
use serde_json::json;
use span_export::SpanRecord;
use std::collections::{BTreeMap, HashMap, VecDeque};

const MAX_PENDING_PER_CONN: usize = 512;
const MAX_CONNS: usize = 1024;
const MAX_KEY_LEN: usize = 128;

struct PendingCmd {
    wall_ns: u128,
    ts: u64,
    cmd: String,
    query_text: String,
    parent_ctx: Option<(String, String, u8)>,
}

pub struct RedisDecoder {
    service: String,
    source: String,
    pending: HashMap<String, VecDeque<PendingCmd>>,
    r_bufs: HashMap<String, Vec<u8>>,
}

impl RedisDecoder {
    pub fn new(service: String, source: String) -> Self {
        Self {
            service,
            source,
            pending: HashMap::new(),
            r_bufs: HashMap::new(),
        }
    }

    #[cfg(test)]
    pub fn pending_count(&self) -> usize {
        self.pending.values().map(VecDeque::len).sum()
    }

    fn build_span(
        &self,
        p: PendingCmd,
        end_ts: u64,
        err_code: Option<&str>,
        crash_sig: Option<&str>,
        next_id: &mut dyn FnMut(usize) -> String,
    ) -> SpanRecord {
        let (trace_id, span_id, parent_span_id, trace_flags) = match p.parent_ctx {
            Some((t, parent, f)) => (t, next_id(8), Some(parent), f),
            None => (next_id(16), next_id(8), None, 1),
        };
        let mut attributes = BTreeMap::new();
        attributes.insert("db.system".into(), json!("redis"));
        attributes.insert("db.operation.name".into(), json!(p.cmd));
        attributes.insert("db.query.text".into(), json!(p.query_text));
        attributes.insert("agent.db.source".into(), json!(self.source));

        let (status, outcome) = if let Some(sig) = crash_sig {
            attributes.insert("error.type".into(), json!("process_crash"));
            attributes.insert("process.exit.signal".into(), json!(sig));
            ("ERROR".into(), Some("crash".into()))
        } else if let Some(code) = err_code {
            attributes.insert("db.response.status_code".into(), json!(code));
            attributes.insert("error.type".into(), json!(code));
            ("ERROR".into(), Some("db_error".into()))
        } else {
            ("UNSET".into(), Some("ok".into()))
        };

        SpanRecord {
            service_name: self.service.clone(),
            trace_id,
            span_id,
            parent_span_id,
            trace_flags,
            kind: "CLIENT".into(),
            name: p.cmd,
            start_unix_ns: p.wall_ns as u64,
            duration_ns: end_ts.saturating_sub(p.ts),
            status,
            outcome,
            attributes,
        }
    }

    pub fn process(
        &mut self,
        l: &Line,
        out: &mut Vec<SpanRecord>,
        next_id: &mut dyn FnMut(usize) -> String,
    ) {
        if l.dir == 'W' {
            let cmds = parse_resp_commands(&l.payload);
            if cmds.is_empty() {
                return;
            }
            if self.pending.len() >= MAX_CONNS && !self.pending.contains_key(&l.conn) {
                self.pending.clear();
            }
            let q = self.pending.entry(l.conn.clone()).or_default();
            for (cmd, query_text) in cmds {
                if q.len() >= MAX_PENDING_PER_CONN {
                    q.pop_front();
                }
                q.push_back(PendingCmd {
                    wall_ns: l.wall_ns,
                    ts: l.ts,
                    cmd,
                    query_text,
                    parent_ctx: l.parent_ctx.clone(),
                });
            }
        } else if l.dir == 'R' {
            let has_pending = self
                .pending
                .get(&l.conn)
                .is_some_and(|q| !q.is_empty());
            if !has_pending {
                self.r_bufs.remove(&l.conn);
                return;
            }
            if self.r_bufs.len() >= MAX_CONNS && !self.r_bufs.contains_key(&l.conn) {
                self.r_bufs.clear();
            }
            let rbuf = self.r_bufs.entry(l.conn.clone()).or_default();
            rbuf.extend_from_slice(&l.payload);
            let (replies, consumed) = parse_resp_replies(rbuf, l.payload.len() >= 3800);
            if consumed > 0 {
                rbuf.drain(..consumed);
            }
            if rbuf.len() > 65536 {
                rbuf.clear();
            }
            for err_code in replies {
                let Some(p) = self.pending.get_mut(&l.conn).and_then(VecDeque::pop_front) else {
                    break;
                };
                out.push(self.build_span(p, l.ts, err_code.as_deref(), None, next_id));
            }
        }
    }

    pub fn drain_on_crash(
        &mut self,
        end_ts: u64,
        sig_name: &str,
        out: &mut Vec<SpanRecord>,
        next_id: &mut dyn FnMut(usize) -> String,
    ) {
        let drained: Vec<_> = self.pending.drain().collect();
        for (_, mut q) in drained {
            while let Some(p) = q.pop_front() {
                out.push(self.build_span(p, end_ts, None, Some(sig_name), next_id));
            }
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

fn sanitize_key(raw: &[u8]) -> String {
    let s = String::from_utf8_lossy(raw);
    let mut out = String::with_capacity(s.len().min(MAX_KEY_LEN));
    for ch in s.chars() {
        if out.len() >= MAX_KEY_LEN {
            break;
        }
        if ch.is_ascii_graphic() {
            out.push(ch);
        }
    }
    if out.is_empty() { "?".into() } else { out }
}

/// Parses one or more RESP2 array commands (`*<n>\r\n$<len>\r\n<arg>\r\n...`).
/// Returns `(COMMAND, sanitized_query_text)` pairs. Never includes values or credentials.
fn parse_resp_commands(buf: &[u8]) -> Vec<(String, String)> {
    let mut out = vec![];
    let mut pos = 0;
    while pos < buf.len() && buf[pos] == b'*' {
        let Some(nl) = find_crlf(buf, pos + 1) else { break };
        let Ok(argc) = std::str::from_utf8(&buf[pos + 1..nl])
            .ok()
            .and_then(|s| s.parse::<usize>().ok())
            .ok_or(())
        else {
            break;
        };
        if argc == 0 || argc > 1024 {
            break;
        }
        pos = nl + 2;
        let mut args: Vec<&[u8]> = Vec::with_capacity(argc.min(4));
        let mut ok = true;
        for idx in 0..argc {
            if pos >= buf.len() || buf[pos] != b'$' {
                ok = false;
                break;
            }
            let Some(lnl) = find_crlf(buf, pos + 1) else {
                ok = false;
                break;
            };
            let Some(blen) = std::str::from_utf8(&buf[pos + 1..lnl])
                .ok()
                .and_then(|s| s.parse::<usize>().ok())
            else {
                ok = false;
                break;
            };
            let data_start = lnl + 2;
            let data_end = data_start.saturating_add(blen);
            if data_end + 2 > buf.len() || &buf[data_end..data_end + 2] != b"\r\n" {
                ok = false;
                break;
            }
            if idx < 2 {
                args.push(&buf[data_start..data_end]);
            }
            pos = data_end + 2;
        }
        if !ok || args.is_empty() {
            break;
        }
        let Ok(cmd_str) = std::str::from_utf8(args[0]) else { continue };
        if !cmd_str.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_') {
            continue;
        }
        let cmd = cmd_str.to_ascii_uppercase();
        let query_text = if matches!(cmd.as_str(), "AUTH" | "HELLO" | "ACL") {
            if argc > 1 {
                format!("{cmd} ?")
            } else {
                cmd.clone()
            }
        } else if argc == 1 {
            cmd.clone()
        } else {
            let key = sanitize_key(args[1]);
            if argc == 2 {
                format!("{cmd} {key}")
            } else {
                format!("{cmd} {key} ?")
            }
        };
        out.push((cmd, query_text));
    }
    out
}

/// Parses top-level RESP2/RESP3 replies, returning `(replies, bytes_consumed)`.
fn parse_resp_replies(buf: &[u8], truncated: bool) -> (Vec<Option<String>>, usize) {
    let mut out = vec![];
    let mut pos = 0;
    while pos < buf.len() {
        let Some((next_pos, err)) = skip_resp_value(buf, pos, 0, truncated) else {
            break;
        };
        out.push(err);
        pos = next_pos;
    }
    (out, pos)
}

fn skip_resp_value(
    buf: &[u8],
    pos: usize,
    depth: usize,
    truncated: bool,
) -> Option<(usize, Option<String>)> {
    if pos >= buf.len() || depth > 8 {
        return None;
    }
    let tag = buf[pos];
    let nl = find_crlf(buf, pos + 1)?;
    match tag {
        b'+' | b':' | b'_' => Some((nl + 2, None)),
        b'-' => {
            let line = std::str::from_utf8(&buf[pos + 1..nl]).unwrap_or("ERR");
            let code = line.split_whitespace().next().unwrap_or("ERR").to_owned();
            Some((nl + 2, Some(code)))
        }
        b'$' => {
            let len: isize = std::str::from_utf8(&buf[pos + 1..nl]).ok()?.parse().ok()?;
            if len < 0 {
                return Some((nl + 2, None));
            }
            let end = (nl + 2).checked_add(len as usize)?.checked_add(2)?;
            if end > buf.len() {
                if truncated {
                    // Truncated large bulk string (>4KB capture cap): consume remaining bytes as 1 reply.
                    return Some((buf.len(), None));
                }
                return None;
            }
            Some((end, None))
        }
        b'*' => {
            let cnt: isize = std::str::from_utf8(&buf[pos + 1..nl]).ok()?.parse().ok()?;
            if cnt <= 0 {
                return Some((nl + 2, None));
            }
            let mut cur = nl + 2;
            for _ in 0..cnt {
                let (nxt, _) = skip_resp_value(buf, cur, depth + 1, truncated)?;
                cur = nxt;
            }
            Some((cur, None))
        }
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn decodes_pipelined_commands_sanitizes_secrets_and_correlates_parent() {
        let mut r = RedisDecoder::new("orders-api".into(), "preload_plain_redis".into());
        let mut seq = 0u64;
        let mut next_id = |n: usize| {
            seq += 1;
            format!("{:0w$x}", seq, w = n * 2)
        };

        let w_payload = b"*3\r\n$3\r\nSET\r\n$11\r\ncache:ord-1\r\n$10\r\nTOP_SECRET\r\n*2\r\n$3\r\nGET\r\n$11\r\ncache:ord-1\r\n*2\r\n$4\r\nAUTH\r\n$8\r\nMYPASSWD\r\n".to_vec();
        let w = Line {
            dir: 'W',
            ts: 100,
            conn: "0x100000007".into(),
            payload: w_payload,
            wall_ns: 100,
            parent_ctx: Some((
                "4bf92f3577b34da6a3ce929d0e0e4736".into(),
                "00f067aa0ba902b7".into(),
                1,
            )),
        };
        let mut spans = vec![];
        r.process(&w, &mut spans, &mut next_id);
        assert!(spans.is_empty());
        assert_eq!(r.pending_count(), 3);

        let r_line = Line {
            dir: 'R',
            ts: 500,
            conn: "0x100000007".into(),
            payload: b"+OK\r\n$5\r\nvalue\r\n-WRONGPASS invalid password\r\n".to_vec(),
            wall_ns: 500,
            parent_ctx: None,
        };
        r.process(&r_line, &mut spans, &mut next_id);

        assert_eq!(spans.len(), 3);
        assert_eq!(r.pending_count(), 0);
        assert_eq!(spans[0].name, "SET");
        assert_eq!(spans[0].attributes["db.system"], "redis");
        assert_eq!(spans[0].attributes["db.query.text"], "SET cache:ord-1 ?");
        assert_eq!(spans[0].parent_span_id.as_deref(), Some("00f067aa0ba902b7"));
        assert_eq!(spans[0].trace_id, "4bf92f3577b34da6a3ce929d0e0e4736");
        assert_eq!(spans[0].status, "UNSET");

        assert_eq!(spans[1].name, "GET");
        assert_eq!(spans[1].attributes["db.query.text"], "GET cache:ord-1");
        assert_eq!(spans[1].status, "UNSET");

        assert_eq!(spans[2].name, "AUTH");
        assert_eq!(spans[2].attributes["db.query.text"], "AUTH ?");
        assert_eq!(spans[2].status, "ERROR");
        assert_eq!(spans[2].attributes["error.type"], "WRONGPASS");

        let serialized = serde_json::to_string(&spans).unwrap();
        assert!(!serialized.contains("TOP_SECRET"));
        assert!(!serialized.contains("MYPASSWD"));
    }

    #[test]
    fn reassembles_split_nil_bulk_and_simple_string_replies_without_false_error_or_shift() {
        let mut r = RedisDecoder::new("ecom".into(), "preload_plain_redis".into());
        let mut seq = 0u64;
        let mut next_id = |n: usize| {
            seq += 1;
            format!("{:0w$x}", seq, w = n * 2)
        };
        let mut spans = vec![];

        // 1. RPOPLPUSH returning $-1\r\n split across two reads: "$" (1B) + "-1\r\n" (4B)
        r.process(
            &Line {
                dir: 'W',
                ts: 100,
                conn: "0x10000000b".into(),
                payload: b"*3\r\n$9\r\nRPOPLPUSH\r\n$5\r\nqueue\r\n$4\r\nproc\r\n".to_vec(),
                wall_ns: 100,
                parent_ctx: None,
            },
            &mut spans,
            &mut next_id,
        );
        r.process(
            &Line {
                dir: 'R',
                ts: 150,
                conn: "0x10000000b".into(),
                payload: b"$".to_vec(),
                wall_ns: 150,
                parent_ctx: None,
            },
            &mut spans,
            &mut next_id,
        );
        assert!(spans.is_empty());
        r.process(
            &Line {
                dir: 'R',
                ts: 160,
                conn: "0x10000000b".into(),
                payload: b"-1\r\n".to_vec(),
                wall_ns: 160,
                parent_ctx: None,
            },
            &mut spans,
            &mut next_id,
        );
        assert_eq!(spans.len(), 1);
        assert_eq!(spans[0].name, "RPOPLPUSH");
        assert_eq!(spans[0].status, "UNSET", "$-1 must NOT be misparsed as Redis error '1'");
        assert_eq!(r.pending_count(), 0);

        // 2. Pipelined UNWATCH + PING with split "+OK\r\n" + "$1\r\n2\r\n"
        r.process(
            &Line {
                dir: 'W',
                ts: 200,
                conn: "0x10000000b".into(),
                payload: b"*1\r\n$7\r\nUNWATCH\r\n*2\r\n$4\r\nPING\r\n$1\r\n2\r\n".to_vec(),
                wall_ns: 200,
                parent_ctx: None,
            },
            &mut spans,
            &mut next_id,
        );
        r.process(
            &Line {
                dir: 'R',
                ts: 250,
                conn: "0x10000000b".into(),
                payload: b"+".to_vec(),
                wall_ns: 250,
                parent_ctx: None,
            },
            &mut spans,
            &mut next_id,
        );
        r.process(
            &Line {
                dir: 'R',
                ts: 260,
                conn: "0x10000000b".into(),
                payload: b"OK\r\n$1\r\n2\r\n".to_vec(),
                wall_ns: 260,
                parent_ctx: None,
            },
            &mut spans,
            &mut next_id,
        );
        assert_eq!(spans.len(), 3);
        assert_eq!(r.pending_count(), 0);
        assert_eq!(spans[1].name, "UNWATCH");
        assert_eq!(spans[1].status, "UNSET");
        assert_eq!(spans[2].name, "PING");
        assert_eq!(spans[2].duration_ns, 60);
    }
}
