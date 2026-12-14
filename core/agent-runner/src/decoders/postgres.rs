//! Incremental PostgreSQL v3 wire-protocol decoder for `LiveDecoder`.
//! Supports Simple Query (`Q`) and Extended Query (`P`/`B`/`E`/`S` — `tokio-postgres`, `sqlx`),
//! including pipelined queries, prepared statements, error SQLSTATE extraction, SQL sanitization,
//! and async parent-context correlation.

use crate::http1::Line;
use serde_json::json;
use span_export::SpanRecord;
use std::collections::{BTreeMap, HashMap, VecDeque};

const MAX_PENDING_PER_CONN: usize = 512;
const MAX_CONNS: usize = 1024;
const MAX_PREPARED: usize = 2048;
const MAX_SQL_LEN: usize = 1024;

struct PendingQuery {
    wall_ns: u128,
    ts: u64,
    sql: String,
    operation: String,
    table: Option<String>,
    parent_ctx: Option<(String, String, u8)>,
}

pub struct PgDecoder {
    service: String,
    source: String,
    prepared: HashMap<(String, String), String>,
    portals: HashMap<(String, String), String>,
    pending: HashMap<String, VecDeque<PendingQuery>>,
}

impl PgDecoder {
    pub fn new(service: String, source: String) -> Self {
        Self {
            service,
            source,
            prepared: HashMap::new(),
            portals: HashMap::new(),
            pending: HashMap::new(),
        }
    }

    #[cfg(test)]
    pub fn pending_count(&self) -> usize {
        self.pending.values().map(VecDeque::len).sum()
    }

    fn enqueue(&mut self, conn: &str, l: &Line, raw_sql: &str) {
        if self.pending.len() >= MAX_CONNS && !self.pending.contains_key(conn) {
            self.pending.clear();
        }
        let sql = sanitize_sql(raw_sql);
        let (operation, table) = parse_sql_meta(&sql);
        let q = self.pending.entry(conn.to_owned()).or_default();
        if q.len() >= MAX_PENDING_PER_CONN {
            q.pop_front();
        }
        q.push_back(PendingQuery {
            wall_ns: l.wall_ns,
            ts: l.ts,
            sql,
            operation,
            table,
            parent_ctx: l.parent_ctx.clone(),
        });
    }

    fn build_span(
        &self,
        p: PendingQuery,
        end_ts: u64,
        sqlstate: Option<&str>,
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
        attributes.insert("db.system".into(), json!("postgresql"));
        attributes.insert("db.operation.name".into(), json!(p.operation));
        if let Some(table) = p.table {
            attributes.insert("db.collection.name".into(), json!(table));
        }
        attributes.insert("db.query.text".into(), json!(p.sql));
        attributes.insert("agent.db.source".into(), json!(self.source));

        let (status, outcome) = if let Some(sig) = crash_sig {
            attributes.insert("error.type".into(), json!("process_crash"));
            attributes.insert("process.exit.signal".into(), json!(sig));
            ("ERROR".into(), Some("crash".into()))
        } else if let Some(code) = sqlstate {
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
            name,
            start_unix_ns: p.wall_ns as u64,
            duration_ns: end_ts.saturating_sub(p.ts),
            status,
            outcome,
            attributes,
        }
    }

    /// Processes a raw `'R'` or `'W'` event line; pushes any completed PostgreSQL spans into `out`.
    pub fn process(
        &mut self,
        l: &Line,
        out: &mut Vec<SpanRecord>,
        next_id: &mut dyn FnMut(usize) -> String,
    ) {
        let frames = parse_pg_frames(&l.payload);
        if frames.is_empty() {
            return;
        }
        if l.dir == 'W' {
            for (tag, body) in frames {
                match tag {
                    b'Q' => {
                        if let Some((sql, _)) = read_cstr(body)
                            && !sql.trim().is_empty()
                        {
                            self.enqueue(&l.conn, l, sql);
                        }
                    }
                    b'P' => {
                        if let Some((stmt, rest)) = read_cstr(body)
                            && let Some((sql, _)) = read_cstr(rest)
                        {
                            if self.prepared.len() >= MAX_PREPARED {
                                self.prepared.clear();
                            }
                            self.prepared
                                .insert((l.conn.clone(), stmt.to_owned()), sql.to_owned());
                        }
                    }
                    b'B' => {
                        if let Some((portal, rest)) = read_cstr(body)
                            && let Some((stmt, _)) = read_cstr(rest)
                            && let Some(sql) = self.prepared.get(&(l.conn.clone(), stmt.to_owned())).cloned()
                        {
                            if self.portals.len() >= MAX_PREPARED {
                                self.portals.clear();
                            }
                            self.portals.insert((l.conn.clone(), portal.to_owned()), sql);
                        }
                    }
                    b'E' => {
                        if let Some((portal, _)) = read_cstr(body) {
                            let sql = self
                                .portals
                                .get(&(l.conn.clone(), portal.to_owned()))
                                .cloned()
                                .or_else(|| {
                                    self.prepared
                                        .get(&(l.conn.clone(), portal.to_owned()))
                                        .cloned()
                                });
                            if let Some(sql) = sql {
                                self.enqueue(&l.conn, l, &sql);
                            }
                        }
                    }
                    b'C' => {
                        if let Some((&kind, rest)) = body.split_first()
                            && let Some((name, _)) = read_cstr(rest)
                        {
                            if kind == b'S' {
                                self.prepared.remove(&(l.conn.clone(), name.to_owned()));
                            } else if kind == b'P' {
                                self.portals.remove(&(l.conn.clone(), name.to_owned()));
                            }
                        }
                    }
                    _ => {}
                }
            }
        } else if l.dir == 'R' {
            for (tag, body) in frames {
                match tag {
                    b'C' | b'I' => {
                        if let Some(p) = self.pending.get_mut(&l.conn).and_then(VecDeque::pop_front) {
                            out.push(self.build_span(p, l.ts, None, None, next_id));
                        }
                    }
                    b'E' => {
                        let code = extract_error_sqlstate(body).unwrap_or("PGERR");
                        if let Some(p) = self.pending.get_mut(&l.conn).and_then(VecDeque::pop_front) {
                            out.push(self.build_span(p, l.ts, Some(code), None, next_id));
                        }
                    }
                    _ => {}
                }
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

fn is_known_pg_tag(tag: u8) -> bool {
    matches!(
        tag,
        b'Q' | b'P' | b'B' | b'E' | b'S' | b'C' | b'D' | b'H' | b'X'
            | b'1' | b'2' | b'3' | b'T' | b'Z' | b'I' | b'n' | b't' | b's' | b'N' | b'A'
            | b'K' | b'R' | b'v'
    )
}

fn parse_pg_frames(buf: &[u8]) -> Vec<(u8, &[u8])> {
    let mut out = vec![];
    let mut pos = 0;
    while pos + 5 <= buf.len() {
        let tag = buf[pos];
        if !is_known_pg_tag(tag) {
            break;
        }
        let mlen = u32::from_be_bytes([buf[pos + 1], buf[pos + 2], buf[pos + 3], buf[pos + 4]]) as usize;
        if mlen < 4 || pos + 1 + mlen > buf.len() {
            break;
        }
        let body = &buf[pos + 5..pos + 1 + mlen];
        out.push((tag, body));
        pos += 1 + mlen;
    }
    out
}

fn read_cstr(buf: &[u8]) -> Option<(&str, &[u8])> {
    let nul = buf.iter().position(|&b| b == 0)?;
    let s = std::str::from_utf8(&buf[..nul]).ok()?;
    Some((s, &buf[nul + 1..]))
}

fn extract_error_sqlstate(mut body: &[u8]) -> Option<&str> {
    while let Some((&field, rest)) = body.split_first() {
        if field == 0 {
            break;
        }
        let (val, next) = read_cstr(rest)?;
        if field == b'C' {
            return Some(val);
        }
        body = next;
    }
    None
}

fn sanitize_sql(sql: &str) -> String {
    let bytes = sql.as_bytes();
    let mut out = String::with_capacity(sql.len().min(MAX_SQL_LEN));
    let mut i = 0;
    let mut last_space = true;
    while i < bytes.len() && out.len() < MAX_SQL_LEN {
        if bytes[i] == b'-' && i + 1 < bytes.len() && bytes[i + 1] == b'-' {
            i += 2;
            while i < bytes.len() && bytes[i] != b'\n' {
                i += 1;
            }
            if !last_space {
                out.push(' ');
                last_space = true;
            }
            continue;
        }
        if bytes[i] == b'/' && i + 1 < bytes.len() && bytes[i + 1] == b'*' {
            i += 2;
            while i + 1 < bytes.len() && !(bytes[i] == b'*' && bytes[i + 1] == b'/') {
                i += 1;
            }
            i = (i + 2).min(bytes.len());
            if !last_space {
                out.push(' ');
                last_space = true;
            }
            continue;
        }
        if bytes[i] == b'\'' {
            i += 1;
            while i < bytes.len() {
                if bytes[i] == b'\'' {
                    if i + 1 < bytes.len() && bytes[i + 1] == b'\'' {
                        i += 2;
                        continue;
                    }
                    i += 1;
                    break;
                }
                i += 1;
            }
            out.push_str("'?'");
            last_space = false;
            continue;
        }
        if bytes[i].is_ascii_whitespace() {
            if !last_space {
                out.push(' ');
                last_space = true;
            }
            i += 1;
            continue;
        }
        if let Some(ch) = sql[i..].chars().next() {
            out.push(ch);
            i += ch.len_utf8();
            last_space = false;
        } else {
            break;
        }
    }
    while out.ends_with(' ') {
        out.pop();
    }
    out
}

fn clean_ident(tok: &str) -> Option<String> {
    let t = tok.trim_matches(|c: char| matches!(c, '"' | '`' | '(' | ')' | ';' | ','));
    if t.is_empty()
        || !t
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'.' || b == b'-')
    {
        return None;
    }
    let u = t.to_ascii_uppercase();
    if matches!(u.as_str(), "SELECT" | "WHERE" | "SET" | "VALUES" | "AS" | "ONLY") {
        return None;
    }
    Some(t.to_owned())
}

fn parse_sql_meta(clean_sql: &str) -> (String, Option<String>) {
    let tokens: Vec<&str> = clean_sql.split_whitespace().collect();
    if tokens.is_empty() {
        return ("SQL".into(), None);
    }
    let op = tokens[0].trim_end_matches(';').to_ascii_uppercase();
    let table = match op.as_str() {
        "SELECT" | "DELETE" | "WITH" => tokens
            .windows(2)
            .find(|w| w[0].eq_ignore_ascii_case("FROM"))
            .and_then(|w| clean_ident(w[1])),
        "INSERT" => tokens
            .windows(2)
            .find(|w| w[0].eq_ignore_ascii_case("INTO"))
            .and_then(|w| clean_ident(w[1])),
        "UPDATE" => tokens.get(1).and_then(|t| {
            if t.eq_ignore_ascii_case("ONLY") {
                tokens.get(2).and_then(|t2| clean_ident(t2))
            } else {
                clean_ident(t)
            }
        }),
        _ => None,
    };
    (if op.is_empty() { "SQL".into() } else { op }, table)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn pg_msg(tag: u8, body: &[u8]) -> Vec<u8> {
        let len = (body.len() + 4) as u32;
        let mut out = Vec::with_capacity(5 + body.len());
        out.push(tag);
        out.extend_from_slice(&len.to_be_bytes());
        out.extend_from_slice(body);
        out
    }

    #[test]
    fn decodes_extended_pipelined_query_with_parent_context_and_sanitization() {
        let mut pg = PgDecoder::new("orders-api".into(), "preload_plain_pg".into());
        let mut seq = 0u64;
        let mut next_id = |n: usize| {
            seq += 1;
            format!("{:0w$x}", seq, w = n * 2)
        };

        // Parse(stmt="s0", query="SELECT id FROM orders WHERE secret = 'TOPSECRET' AND id = $1") + Bind + Execute + Sync
        let mut w_buf = vec![];
        let mut p_body = b"s0\0SELECT id FROM orders WHERE secret = 'TOPSECRET' AND id = $1\0\x00\x00".to_vec();
        w_buf.extend(pg_msg(b'P', &p_body));
        p_body.clear();
        let b_body = b"\0s0\0\x00\x00\x00\x00\x00\x00";
        w_buf.extend(pg_msg(b'B', b_body));
        let e_body = b"\0\x00\x00\x00\x00";
        w_buf.extend(pg_msg(b'E', e_body));
        w_buf.extend(pg_msg(b'S', &[]));

        let w_line = Line {
            dir: 'W',
            ts: 1000,
            conn: "0x100000005".into(),
            payload: w_buf,
            wall_ns: 1000,
            parent_ctx: Some((
                "4bf92f3577b34da6a3ce929d0e0e4736".into(),
                "00f067aa0ba902b7".into(),
                1,
            )),
        };
        let mut spans = vec![];
        pg.process(&w_line, &mut spans, &mut next_id);
        assert!(spans.is_empty());
        assert_eq!(pg.pending_count(), 1);

        // Backend: ParseComplete('1') + BindComplete('2') + CommandComplete("SELECT 1\0") + ReadyForQuery('I')
        let mut r_buf = vec![];
        r_buf.extend(pg_msg(b'1', &[]));
        r_buf.extend(pg_msg(b'2', &[]));
        r_buf.extend(pg_msg(b'C', b"SELECT 1\0"));
        r_buf.extend(pg_msg(b'Z', b"I"));
        let r_line = Line {
            dir: 'R',
            ts: 5500,
            conn: "0x100000005".into(),
            payload: r_buf,
            wall_ns: 5500,
            parent_ctx: None,
        };
        pg.process(&r_line, &mut spans, &mut next_id);

        assert_eq!(spans.len(), 1);
        assert_eq!(pg.pending_count(), 0);
        let s = &spans[0];
        assert_eq!(s.kind, "CLIENT");
        assert_eq!(s.name, "SELECT orders");
        assert_eq!(s.trace_id, "4bf92f3577b34da6a3ce929d0e0e4736");
        assert_eq!(s.parent_span_id.as_deref(), Some("00f067aa0ba902b7"));
        assert_eq!(s.duration_ns, 4500);
        assert_eq!(s.status, "UNSET");
        assert_eq!(s.attributes["db.system"], "postgresql");
        assert_eq!(s.attributes["db.operation.name"], "SELECT");
        assert_eq!(s.attributes["db.collection.name"], "orders");
        assert_eq!(
            s.attributes["db.query.text"],
            "SELECT id FROM orders WHERE secret = '?' AND id = $1"
        );
        assert!(!serde_json::to_string(s).unwrap().contains("TOPSECRET"));
    }

    #[test]
    fn decodes_simple_query_error_with_sqlstate() {
        let mut pg = PgDecoder::new("svc".into(), "preload_plain_pg".into());
        let mut next_id = |n: usize| "1".repeat(n * 2);
        let w = Line {
            dir: 'W',
            ts: 10,
            conn: "0x1".into(),
            payload: pg_msg(b'Q', b"SELECT * FROM missing_tbl\0"),
            wall_ns: 10,
            parent_ctx: None,
        };
        let r = Line {
            dir: 'R',
            ts: 40,
            conn: "0x1".into(),
            payload: pg_msg(b'E', b"SERROR\0C42P01\0Mrelation missing\0\0"),
            wall_ns: 40,
            parent_ctx: None,
        };
        let mut spans = vec![];
        pg.process(&w, &mut spans, &mut next_id);
        pg.process(&r, &mut spans, &mut next_id);
        assert_eq!(spans.len(), 1);
        assert_eq!(spans[0].status, "ERROR");
        assert_eq!(spans[0].attributes["db.response.status_code"], "42P01");
        assert_eq!(spans[0].attributes["error.type"], "42P01");
    }

    #[test]
    fn decodes_notice_response_before_command_complete_without_queue_shift() {
        let mut pg = PgDecoder::new("svc".into(), "preload_plain_pg".into());
        let mut next_id = |n: usize| "2".repeat(n * 2);
        let mut spans = vec![];

        // CREATE TABLE IF NOT EXISTS on an existing table returns NoticeResponse ('N') + CommandComplete ('C') + ReadyForQuery ('Z')
        let w1 = Line {
            dir: 'W',
            ts: 100,
            conn: "0x1".into(),
            payload: pg_msg(b'Q', b"CREATE TABLE IF NOT EXISTS orders (id INT)\0"),
            wall_ns: 100,
            parent_ctx: None,
        };
        let mut r1_payload = pg_msg(b'N', b"SNOTICE\0C42P07\0Mrelation \"orders\" already exists, skipping\0\0");
        r1_payload.extend(pg_msg(b'C', b"CREATE TABLE\0"));
        r1_payload.extend(pg_msg(b'Z', b"I"));
        let r1 = Line {
            dir: 'R',
            ts: 200,
            conn: "0x1".into(),
            payload: r1_payload,
            wall_ns: 200,
            parent_ctx: None,
        };
        let w2 = Line {
            dir: 'W',
            ts: 500,
            conn: "0x1".into(),
            payload: pg_msg(b'Q', b"SELECT id FROM orders\0"),
            wall_ns: 500,
            parent_ctx: None,
        };
        let mut r2_payload = pg_msg(b'C', b"SELECT 1\0");
        r2_payload.extend(pg_msg(b'Z', b"I"));
        let r2 = Line {
            dir: 'R',
            ts: 650,
            conn: "0x1".into(),
            payload: r2_payload,
            wall_ns: 650,
            parent_ctx: None,
        };

        pg.process(&w1, &mut spans, &mut next_id);
        pg.process(&r1, &mut spans, &mut next_id);
        pg.process(&w2, &mut spans, &mut next_id);
        pg.process(&r2, &mut spans, &mut next_id);

        assert_eq!(spans.len(), 2);
        assert_eq!(pg.pending_count(), 0);
        assert_eq!(spans[0].name, "CREATE");
        assert_eq!(spans[0].duration_ns, 100);
        assert_eq!(spans[1].name, "SELECT orders");
        assert_eq!(spans[1].duration_ns, 150);
    }
}
