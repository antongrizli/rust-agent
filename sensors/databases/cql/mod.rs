//! Incremental ScyllaDB / Apache Cassandra CQL Native Protocol v4/v5 decoder
//! for `LiveDecoder`. Supports `QUERY` (0x07), `PREPARE` (0x09) + `RESULT(Prepared)` +
//! `EXECUTE` (0x0A), `BATCH` (0x0D), `Set_keyspace` tracking, `ERROR` (0x00),
//! out-of-order `stream_id` pairing, CQL literal sanitization, and crash flush.

use crate::http1::Line;
use crate::semantic::sanitize_sql_preview;
use serde_json::json;
use span_export::SpanRecord;
use std::collections::{BTreeMap, HashMap};

const MAX_CONNS: usize = 1024;
const MAX_PENDING: usize = 4096;
const MAX_PREPARED: usize = 2048;
const MAX_BUF: usize = 65536;

const OP_ERROR: u8 = 0x00;
const OP_STARTUP: u8 = 0x01;
const OP_OPTIONS: u8 = 0x05;
const OP_QUERY: u8 = 0x07;
const OP_RESULT: u8 = 0x08;
const OP_PREPARE: u8 = 0x09;
const OP_EXECUTE: u8 = 0x0A;
const OP_BATCH: u8 = 0x0D;
const OP_AUTH_RESPONSE: u8 = 0x0F;

struct PendingCql {
    wall_ns: u128,
    ts: u64,
    is_prepare: bool,
    operation: String,
    table: Option<String>,
    cql: String,
    batch_size: Option<u16>,
    parent_ctx: Option<(String, String, u8)>,
}

pub struct CqlDecoder {
    service: String,
    source: String,
    bufs: HashMap<(String, char), Vec<u8>>,
    pending: HashMap<(String, i16), PendingCql>,
    prepared: HashMap<(String, Vec<u8>), String>,
    keyspaces: HashMap<String, String>,
}

fn read_u16_be(b: &[u8], off: usize) -> Option<u16> {
    let s: [u8; 2] = b.get(off..off + 2)?.try_into().ok()?;
    Some(u16::from_be_bytes(s))
}

fn read_i16_be(b: &[u8], off: usize) -> Option<i16> {
    let s: [u8; 2] = b.get(off..off + 2)?.try_into().ok()?;
    Some(i16::from_be_bytes(s))
}

fn read_u32_be(b: &[u8], off: usize) -> Option<u32> {
    let s: [u8; 4] = b.get(off..off + 4)?.try_into().ok()?;
    Some(u32::from_be_bytes(s))
}

fn cql_error_name(code: u32) -> &'static str {
    match code {
        0x0000 => "ServerError",
        0x000A => "ProtocolError",
        0x0100 => "AuthenticationError",
        0x1000 => "Unavailable",
        0x1001 => "Overloaded",
        0x1002 => "IsBootstrapping",
        0x1003 => "TruncateError",
        0x1100 => "WriteTimeout",
        0x1200 => "ReadTimeout",
        0x1300 => "ReadFailure",
        0x1400 => "FunctionFailure",
        0x1500 => "WriteFailure",
        0x2000 => "SyntaxError",
        0x2100 => "Unauthorized",
        0x2200 => "Invalid",
        0x2300 => "ConfigError",
        0x2400 => "AlreadyExists",
        0x2500 => "Unprepared",
        _ => "CqlError",
    }
}

fn parse_cql_meta(sanitized: &str) -> (String, Option<String>) {
    let tokens: Vec<&str> = sanitized.split_whitespace().collect();
    let op = tokens
        .first()
        .map(|t| t.to_ascii_uppercase())
        .unwrap_or_else(|| "QUERY".into());
    let table = match op.as_str() {
        "SELECT" | "DELETE" => tokens
            .windows(2)
            .find(|w| w[0].eq_ignore_ascii_case("FROM"))
            .map(|w| w[1]),
        "INSERT" => tokens
            .windows(2)
            .find(|w| w[0].eq_ignore_ascii_case("INTO"))
            .map(|w| w[1]),
        "UPDATE" => tokens.get(1).copied(),
        "TRUNCATE" => tokens.last().copied(),
        _ => None,
    }
    .map(|t| t.trim_matches(|c| c == '"' || c == ';' || c == '(').to_owned())
    .filter(|t| !t.is_empty());
    (op, table)
}

fn looks_like_cql_header(dir: char, b: &[u8]) -> bool {
    if b.len() < 9 {
        return false;
    }
    let ver = b[0];
    let flags = b[1];
    let op = b[4];
    let body_len = read_u32_be(b, 5).unwrap_or(u32::MAX);
    if flags > 0x1f || body_len > 16 * 1024 * 1024 {
        return false;
    }
    if dir == 'W' {
        matches!(ver, 0x04 | 0x05)
            && matches!(
                op,
                OP_STARTUP | OP_OPTIONS | OP_QUERY | OP_PREPARE | OP_EXECUTE | OP_BATCH | OP_AUTH_RESPONSE
            )
    } else {
        matches!(ver, 0x84 | 0x85) && op <= 0x10
    }
}

impl CqlDecoder {
    pub fn new(service: String, source: String) -> Self {
        Self {
            service,
            source,
            bufs: HashMap::new(),
            pending: HashMap::new(),
            prepared: HashMap::new(),
            keyspaces: HashMap::new(),
        }
    }

    fn build_span(
        &self,
        conn: &str,
        p: PendingCql,
        end_ts: u64,
        err_code: Option<u32>,
        crash_sig: Option<&str>,
        next_id: &mut dyn FnMut(usize) -> String,
    ) -> SpanRecord {
        let (trace_id, span_id, parent_span_id, trace_flags) = match p.parent_ctx {
            Some((t, parent, f)) => (t, next_id(8), Some(parent), f),
            None => (next_id(16), next_id(8), None, 1),
        };
        let name = match &p.table {
            Some(t) => format!("{} {t}", p.operation),
            None => p.operation.clone(),
        };
        let mut attributes = BTreeMap::new();
        attributes.insert("db.system".into(), json!("cassandra"));
        attributes.insert("db.operation.name".into(), json!(p.operation));
        if let Some(t) = p.table {
            attributes.insert("db.collection.name".into(), json!(t));
        }
        if let Some(ks) = self.keyspaces.get(conn) {
            attributes.insert("db.namespace".into(), json!(ks));
        }
        if !p.cql.is_empty() {
            attributes.insert("db.query.text".into(), json!(p.cql));
        }
        if let Some(bs) = p.batch_size {
            attributes.insert("db.cassandra.batch_size".into(), json!(bs));
        }
        attributes.insert("agent.db.source".into(), json!(self.source));

        let (status, outcome) = if let Some(sig) = crash_sig {
            attributes.insert("error.type".into(), json!("process_crash"));
            attributes.insert("process.exit.signal".into(), json!(sig));
            ("ERROR".into(), Some("crash".into()))
        } else if let Some(code) = err_code {
            attributes.insert("db.response.status_code".into(), json!(format!("0x{code:04x}")));
            attributes.insert("error.type".into(), json!(cql_error_name(code)));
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
            name,
            start_unix_ns: p.wall_ns as u64,
            duration_ns: end_ts.saturating_sub(p.ts),
            status,
            outcome,
            attributes,
        }
    }

    fn handle_frame(
        &mut self,
        l: &Line,
        flags: u8,
        stream_id: i16,
        opcode: u8,
        body: &[u8],
        out: &mut Vec<SpanRecord>,
        next_id: &mut dyn FnMut(usize) -> String,
    ) {
        let compressed = (flags & 0x01) != 0;
        if l.dir == 'W' {
            match opcode {
                OP_QUERY | OP_PREPARE => {
                    let cql = if !compressed && body.len() >= 4 {
                        let qlen = read_u32_be(body, 0).unwrap_or(0) as usize;
                        body.get(4..4 + qlen)
                            .and_then(|s| std::str::from_utf8(s).ok())
                            .map(sanitize_sql_preview)
                            .unwrap_or_default()
                    } else {
                        String::new()
                    };
                    let (mut op, table) = parse_cql_meta(&cql);
                    if opcode == OP_PREPARE {
                        op = "PREPARE".into();
                    }
                    if self.pending.len() >= MAX_PENDING {
                        self.pending.clear();
                    }
                    self.pending.insert(
                        (l.conn.clone(), stream_id),
                        PendingCql {
                            wall_ns: l.wall_ns,
                            ts: l.ts,
                            is_prepare: opcode == OP_PREPARE,
                            operation: op,
                            table,
                            cql,
                            batch_size: None,
                            parent_ctx: l.parent_ctx.clone(),
                        },
                    );
                }
                OP_EXECUTE => {
                    let cql = if !compressed && body.len() >= 2 {
                        let id_len = read_u16_be(body, 0).unwrap_or(0) as usize;
                        body.get(2..2 + id_len)
                            .and_then(|id| self.prepared.get(&(l.conn.clone(), id.to_vec())).cloned())
                            .unwrap_or_default()
                    } else {
                        String::new()
                    };
                    let (op, table) = if cql.is_empty() {
                        ("EXECUTE".into(), None)
                    } else {
                        parse_cql_meta(&cql)
                    };
                    if self.pending.len() >= MAX_PENDING {
                        self.pending.clear();
                    }
                    self.pending.insert(
                        (l.conn.clone(), stream_id),
                        PendingCql {
                            wall_ns: l.wall_ns,
                            ts: l.ts,
                            is_prepare: false,
                            operation: op,
                            table,
                            cql,
                            batch_size: None,
                            parent_ctx: l.parent_ctx.clone(),
                        },
                    );
                }
                OP_BATCH => {
                    let batch_size = if !compressed && body.len() >= 3 {
                        read_u16_be(body, 1)
                    } else {
                        None
                    };
                    if self.pending.len() >= MAX_PENDING {
                        self.pending.clear();
                    }
                    self.pending.insert(
                        (l.conn.clone(), stream_id),
                        PendingCql {
                            wall_ns: l.wall_ns,
                            ts: l.ts,
                            is_prepare: false,
                            operation: "BATCH".into(),
                            table: None,
                            cql: String::new(),
                            batch_size,
                            parent_ctx: l.parent_ctx.clone(),
                        },
                    );
                }
                _ => {}
            }
        } else if l.dir == 'R' {
            match opcode {
                OP_RESULT => {
                    let kind = if !compressed && body.len() >= 4 {
                        read_u32_be(body, 0).unwrap_or(0)
                    } else {
                        0
                    };
                    // kind == 3: Set_keyspace
                    if kind == 3 && body.len() >= 6 {
                        let klen = read_u16_be(body, 4).unwrap_or(0) as usize;
                        if let Some(ks) = body.get(6..6 + klen).and_then(|s| std::str::from_utf8(s).ok()) {
                            if self.keyspaces.len() >= MAX_CONNS {
                                self.keyspaces.clear();
                            }
                            self.keyspaces.insert(l.conn.clone(), ks.to_owned());
                        }
                    }
                    if let Some(p) = self.pending.remove(&(l.conn.clone(), stream_id)) {
                        // kind == 4: Prepared -> cache (conn, prepared_id) -> sanitized CQL
                        if p.is_prepare && kind == 4 && body.len() >= 6 {
                            let id_len = read_u16_be(body, 4).unwrap_or(0) as usize;
                            if let Some(id) = body.get(6..6 + id_len) {
                                if self.prepared.len() >= MAX_PREPARED {
                                    self.prepared.clear();
                                }
                                self.prepared.insert((l.conn.clone(), id.to_vec()), p.cql.clone());
                            }
                        }
                        out.push(self.build_span(&l.conn, p, l.ts, None, None, next_id));
                    }
                }
                OP_ERROR => {
                    let code = if !compressed && body.len() >= 4 {
                        read_u32_be(body, 0)
                    } else {
                        Some(0)
                    };
                    if let Some(p) = self.pending.remove(&(l.conn.clone(), stream_id)) {
                        out.push(self.build_span(&l.conn, p, l.ts, code, None, next_id));
                    }
                }
                _ => {}
            }
        }
    }

    pub fn process(
        &mut self,
        l: &Line,
        out: &mut Vec<SpanRecord>,
        next_id: &mut dyn FnMut(usize) -> String,
    ) {
        let key = (l.conn.clone(), l.dir);
        if !self.bufs.contains_key(&key) && !looks_like_cql_header(l.dir, &l.payload) {
            return;
        }
        if self.bufs.len() >= MAX_CONNS && !self.bufs.contains_key(&key) {
            self.bufs.clear();
        }
        let buf = self.bufs.entry(key.clone()).or_default();
        if buf.len() + l.payload.len() > MAX_BUF {
            buf.clear();
            self.bufs.remove(&key);
            return;
        }
        buf.extend_from_slice(&l.payload);

        let mut frames: Vec<(u8, i16, u8, Vec<u8>)> = vec![];
        while buf.len() >= 9 {
            if !looks_like_cql_header(l.dir, buf) {
                buf.clear();
                break;
            }
            let flags = buf[1];
            let stream_id = read_i16_be(buf, 2).unwrap_or(0);
            let opcode = buf[4];
            let body_len = read_u32_be(buf, 5).unwrap_or(0) as usize;
            if buf.len() < 9 + body_len {
                break;
            }
            let raw: Vec<u8> = buf.drain(..9 + body_len).collect();
            frames.push((flags, stream_id, opcode, raw[9..].to_vec()));
        }
        if buf.is_empty() {
            self.bufs.remove(&key);
        }
        for (flags, stream_id, opcode, body) in frames {
            self.handle_frame(l, flags, stream_id, opcode, &body, out, next_id);
        }
    }

    pub fn finish_crash(
        &mut self,
        last_ts: u64,
        sig: &str,
        out: &mut Vec<SpanRecord>,
        next_id: &mut dyn FnMut(usize) -> String,
    ) {
        let items: Vec<_> = self.pending.drain().collect();
        for ((conn, _), p) in items {
            out.push(self.build_span(&conn, p, last_ts, None, Some(sig), next_id));
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn cql_frame(ver: u8, stream: i16, op: u8, body: &[u8]) -> Vec<u8> {
        let mut f = vec![ver, 0];
        f.extend_from_slice(&stream.to_be_bytes());
        f.push(op);
        f.extend_from_slice(&(body.len() as u32).to_be_bytes());
        f.extend_from_slice(body);
        f
    }

    fn cql_long_str(s: &str) -> Vec<u8> {
        let mut b = (s.len() as u32).to_be_bytes().to_vec();
        b.extend_from_slice(s.as_bytes());
        b
    }

    #[test]
    fn decodes_use_keyspace_prepare_execute_batch_and_error() {
        let mut dec = CqlDecoder::new("scylla-svc".into(), "preload_plain".into());
        let mut seq = 0u64;
        let mut next_id = |bytes: usize| {
            seq += 1;
            format!("{:0w$x}", seq, w = bytes * 2)
        };
        let mut out = vec![];
        let ctx = Some(("bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb".into(), "2222222222222222".into(), 1));

        // 1. USE keyspace "events"
        let use_req = cql_frame(0x04, 1, OP_QUERY, &cql_long_str("USE events"));
        let mut use_res_body = 3u32.to_be_bytes().to_vec(); // Set_keyspace
        use_res_body.extend_from_slice(&6u16.to_be_bytes());
        use_res_body.extend_from_slice(b"events");
        let use_res = cql_frame(0x84, 1, OP_RESULT, &use_res_body);

        // 2. PREPARE SELECT * FROM clicks WHERE user_id = 'secret' AND n = 42
        let prep_req = cql_frame(
            0x04,
            2,
            OP_PREPARE,
            &cql_long_str("SELECT * FROM clicks WHERE user_id = 'secret' AND n = 42"),
        );
        let mut prep_res_body = 4u32.to_be_bytes().to_vec(); // Prepared
        prep_res_body.extend_from_slice(&4u16.to_be_bytes());
        prep_res_body.extend_from_slice(b"\xde\xad\xbe\xef");
        let prep_res = cql_frame(0x84, 2, OP_RESULT, &prep_res_body);

        // 3. EXECUTE prepared_id (stream 5) + BATCH of 3 (stream 6, fails with WriteTimeout 0x1100)
        let mut exec_body = 4u16.to_be_bytes().to_vec();
        exec_body.extend_from_slice(b"\xde\xad\xbe\xef");
        let exec_req = cql_frame(0x04, 5, OP_EXECUTE, &exec_body);
        let batch_req = cql_frame(0x04, 6, OP_BATCH, &[0, 0, 3]);

        // Out-of-order: stream 6 errors first, then stream 5 succeeds
        let mut err_body = 0x1100u32.to_be_bytes().to_vec();
        err_body.extend_from_slice(&7u16.to_be_bytes());
        err_body.extend_from_slice(b"timeout");
        let batch_err = cql_frame(0x84, 6, OP_ERROR, &err_body);
        let exec_res = cql_frame(0x84, 5, OP_RESULT, &2u32.to_be_bytes()); // Rows

        for (dir, ts, payload) in [
            ('W', 100, use_req),
            ('R', 110, use_res),
            ('W', 200, prep_req),
            ('R', 220, prep_res),
            ('W', 300, exec_req),
            ('W', 310, batch_req),
            ('R', 350, batch_err),
            ('R', 400, exec_res),
        ] {
            dec.process(
                &Line {
                    dir,
                    ts,
                    conn: "fd:9".into(),
                    payload,
                    wall_ns: ts as u128,
                    parent_ctx: if dir == 'W' { ctx.clone() } else { None },
                },
                &mut out,
                &mut next_id,
            );
        }

        assert_eq!(out.len(), 4);
        // Batch error (stream 6)
        assert_eq!(out[2].name, "BATCH");
        assert_eq!(out[2].status, "ERROR");
        assert_eq!(out[2].attributes["db.system"], "cassandra");
        assert_eq!(out[2].attributes["db.namespace"], "events");
        assert_eq!(out[2].attributes["db.cassandra.batch_size"], 3);
        assert_eq!(out[2].attributes["error.type"], "WriteTimeout");
        assert_eq!(out[2].attributes["db.response.status_code"], "0x1100");

        // Execute prepared SELECT (stream 5)
        assert_eq!(out[3].name, "SELECT clicks");
        assert_eq!(out[3].status, "UNSET");
        assert_eq!(out[3].attributes["db.namespace"], "events");
        assert_eq!(out[3].attributes["db.collection.name"], "clicks");
        assert_eq!(
            out[3].attributes["db.query.text"],
            "SELECT * FROM clicks WHERE user_id = ? AND n = ?"
        );
        assert_eq!(out[3].parent_span_id.as_deref(), Some("2222222222222222"));
        assert!(!serde_json::to_string(&out).unwrap().contains("secret"));
    }
}
