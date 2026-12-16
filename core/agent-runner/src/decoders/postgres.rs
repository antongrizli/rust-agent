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
const MAX_FRAME_BUF: usize = 65536;
const CAPTURE_TRUNC_THRESHOLD: usize = 3800;

#[derive(Default)]
struct PgStreamBuf {
    buf: Vec<u8>,
    skip: usize,
}

impl PgStreamBuf {
    fn feed(&mut self, chunk: &[u8], is_write: bool) -> Vec<(u8, Vec<u8>)> {
        let mut slice = chunk;
        if self.skip > 0 {
            if slice.len() <= self.skip {
                self.skip -= slice.len();
                return vec![];
            }
            slice = &slice[self.skip..];
            self.skip = 0;
        }
        self.buf.extend_from_slice(slice);

        let mut out = vec![];
        let mut pos = 0;
        while pos + 5 <= self.buf.len() {
            let tag = self.buf[pos];
            if !is_known_pg_tag(tag) {
                // Lost framing (e.g. startup packet or truncated >4KB capture); resync.
                self.buf.clear();
                return out;
            }
            let mlen = u32::from_be_bytes([
                self.buf[pos + 1],
                self.buf[pos + 2],
                self.buf[pos + 3],
                self.buf[pos + 4],
            ]) as usize;
            if mlen < 4 || mlen > 16 * 1024 * 1024 {
                self.buf.clear();
                return out;
            }
            let total = 1 + mlen;
            // libtls_preload caps each captured write() at ~4KB; if a large Q/P SQL message
            // (e.g. a 5KB migration) was truncated at capture time, emit its captured prefix
            // immediately and clear w_buf so subsequent writes never get appended to it.
            if is_write
                && matches!(tag, b'Q' | b'P')
                && pos + total > self.buf.len()
                && chunk.len() >= CAPTURE_TRUNC_THRESHOLD
            {
                let mut body = self.buf[pos + 5..].to_vec();
                body.push(0);
                out.push((tag, body));
                self.buf.clear();
                return out;
            }
            if total > MAX_FRAME_BUF {
                // Skip oversized frame (e.g. huge DataRow) without losing alignment for trailing 'C'/'Z'.
                let avail = self.buf.len() - pos;
                if avail >= total {
                    pos += total;
                    continue;
                } else {
                    self.skip = total - avail;
                    self.buf.clear();
                    return out;
                }
            }
            if pos + total > self.buf.len() {
                break;
            }
            out.push((tag, self.buf[pos + 5..pos + total].to_vec()));
            pos += total;
        }
        if pos > 0 {
            self.buf.drain(..pos);
        }
        if self.buf.len() > MAX_FRAME_BUF {
            self.buf.clear();
        }
        out
    }
}

struct PendingQuery {
    wall_ns: u128,
    ts: u64,
    sql: String,
    operation: String,
    table: Option<String>,
    parent_ctx: Option<(String, String, u8)>,
    is_ping: bool,
    wait_for_ready: bool,
    error_code: Option<String>,
    last_data_ts: Option<u64>,
}

struct LibpqStartup {
    opened: u64,
    wall_ns: u64,
    duration: u64,
    root: Option<(String, String)>,
}

pub struct PgDecoder {
    startup: HashMap<String, LibpqStartup>,
    service: String,
    source: String,
    prepared: HashMap<(String, String), String>,
    portals: HashMap<(String, String), String>,
    pending: HashMap<String, VecDeque<PendingQuery>>,
    w_bufs: HashMap<String, PgStreamBuf>,
    r_bufs: HashMap<String, PgStreamBuf>,
}

impl PgDecoder {
    pub fn new(service: String, source: String) -> Self {
        Self {
            service,
            source,
            startup: HashMap::new(),
            prepared: HashMap::new(),
            portals: HashMap::new(),
            pending: HashMap::new(),
            w_bufs: HashMap::new(),
            r_bufs: HashMap::new(),
        }
    }

    #[cfg(test)]
    pub fn pending_count(&self) -> usize {
        self.pending.values().map(VecDeque::len).sum()
    }

    fn enqueue(&mut self, conn: &str, l: &Line, raw_sql: &str, wait_for_ready: bool) {
        if self.pending.len() >= MAX_CONNS && !self.pending.contains_key(conn) {
            self.pending.clear();
        }
        let sql = sanitize_sql(raw_sql);
        let is_ping = sql.is_empty();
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
            is_ping,
            wait_for_ready,
            error_code: None,
            last_data_ts: None,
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
        if l.dir == 'W' && let Some(raw) = l.payload.strip_prefix(b"PGOPEN ") {
            self.startup.remove(&l.conn);
            if l.parent_ctx.is_none()
                && let Some(duration) = std::str::from_utf8(raw).ok().and_then(|v| v.parse::<u64>().ok())
            {
                if self.startup.len() >= MAX_CONNS {
                    self.startup.clear();
                }
                self.startup.insert(l.conn.clone(), LibpqStartup {
                    opened: l.ts,
                    wall_ns: (l.wall_ns as u64).saturating_sub(duration),
                    duration,
                    root: None,
                });
            }
            return;
        }
        let start = out.len();
        self.process_frames(l, out, next_id);
        if out.len() == start || self.startup.is_empty() {
            return;
        }
        let Some(mut startup) = self.startup.remove(&l.conn) else { return };
        // A libpq connection may be opened before any HTTP request. Only
        // Diesel's immediate setup pair can inherit this connection span.
        let child = &mut out[start];
        let expected = if startup.root.is_none() {
            "SET TIME ZONE "
        } else {
            "SET CLIENT_ENCODING TO "
        };
        if child.parent_span_id.is_some() || child.name != "SET"
            || !child.attributes["db.query.text"].as_str().is_some_and(|q| q.starts_with(expected))
            || l.ts.saturating_sub(startup.opened) > 5_000_000_000
        {
            return;
        }
        let first = startup.root.is_none();
        let (trace, parent) = startup.root.get_or_insert_with(|| (next_id(16), next_id(8)));
        child.trace_id.clone_from(trace);
        child.parent_span_id = Some(parent.clone());
        if !first {
            return;
        }
        let root = SpanRecord {
            service_name: self.service.clone(),
            trace_id: trace.clone(), span_id: parent.clone(), parent_span_id: None, trace_flags: 1,
            kind: "CLIENT".into(), name: "postgresql.connect".into(),
            start_unix_ns: startup.wall_ns, duration_ns: startup.duration,
            status: "UNSET".into(), outcome: Some("ok".into()),
            attributes: BTreeMap::from([
                ("network.transport".into(), json!("tcp")),
                ("network.protocol.name".into(), json!("postgresql")),
                ("agent.connection.source".into(), json!("PQconnectdb")),
            ]),
        };
        out.push(root);
        self.startup.insert(l.conn.clone(), startup);
    }

    fn process_frames(
        &mut self,
        l: &Line,
        out: &mut Vec<SpanRecord>,
        next_id: &mut dyn FnMut(usize) -> String,
    ) {
        if l.dir == 'W' && l.payload.starts_with(b"PGPQ ") {
            let text = String::from_utf8_lossy(&l.payload[5..]);
            let mut parts = text.splitn(3, ' ');
            let Some(dur_ns) = parts.next().and_then(|s| s.parse::<u64>().ok()) else { return };
            let Some(pq_status) = parts.next().and_then(|s| s.parse::<i32>().ok()) else { return };
            let raw_sql = parts.next().unwrap_or("");
            let sql = sanitize_sql(raw_sql);
            if sql.is_empty() {
                return;
            }
            let (operation, table) = parse_sql_meta(&sql);
            let pending = PendingQuery {
                wall_ns: l.wall_ns.saturating_sub(dur_ns as u128),
                ts: l.ts.saturating_sub(dur_ns),
                sql,
                operation,
                table,
                is_ping: false,
                wait_for_ready: false,
                error_code: None,
                last_data_ts: None,
                parent_ctx: l.parent_ctx.clone(),
            };
            let err_code = if pq_status >= 5 { Some("PGRES_FATAL_ERROR") } else { None };
            let mut sp = self.build_span(pending, l.ts, err_code, None, next_id);
            sp.attributes.insert("agent.db.driver".into(), json!("libpq"));
            out.push(sp);
            return;
        }
        let frames = if l.dir == 'W' {
            if self.w_bufs.len() >= MAX_CONNS && !self.w_bufs.contains_key(&l.conn) {
                self.w_bufs.clear();
            }
            self.w_bufs.entry(l.conn.clone()).or_default().feed(&l.payload, true)
        } else if l.dir == 'R' {
            if self.r_bufs.len() >= MAX_CONNS && !self.r_bufs.contains_key(&l.conn) {
                self.r_bufs.clear();
            }
            self.r_bufs.entry(l.conn.clone()).or_default().feed(&l.payload, false)
        } else {
            return;
        };
        if frames.is_empty() {
            return;
        }
        if l.dir == 'W' {
            for (tag, body) in &frames {
                match *tag {
                    b'Q' => {
                        if let Some((sql, _)) = read_cstr(body)
                            && !sql.trim().is_empty()
                        {
                            let clean = sanitize_sql(sql);
                            let multi = l.payload.len() >= CAPTURE_TRUNC_THRESHOLD
                                || clean.trim_end_matches(';').contains(';');
                            self.enqueue(&l.conn, l, sql, multi);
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
                                self.enqueue(&l.conn, l, &sql, false);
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
            for (tag, body) in &frames {
                match *tag {
                    b'D' => {
                        if let Some(p) = self.pending.get_mut(&l.conn).and_then(VecDeque::front_mut) {
                            p.last_data_ts = Some(l.ts);
                        }
                    }
                    b'C' | b'I' | b's' => {
                        // 'C' = CommandComplete, 'I' = EmptyQueryResponse,
                        // 's' = PortalSuspended (sent by Postgres on Execute with max_rows=1, e.g. sqlx fetch_one()).
                        // For 's', sqlx returns the row to the app immediately on DataRow ('D') and may lazily
                        // drain 's'+'Z' on connection Drop after HTTP 200 OK; use last_data_ts when available.
                        let wait_ready = self
                            .pending
                            .get(&l.conn)
                            .and_then(VecDeque::front)
                            .is_some_and(|p| p.wait_for_ready);
                        if !wait_ready
                            && let Some(p) = self.pending.get_mut(&l.conn).and_then(VecDeque::pop_front)
                            && !p.is_ping
                        {
                            let end_ts = if *tag == b's' {
                                p.last_data_ts.unwrap_or(l.ts)
                            } else {
                                l.ts
                            };
                            out.push(self.build_span(p, end_ts, None, None, next_id));
                        }
                    }
                    b'E' => {
                        let code = extract_error_sqlstate(body).unwrap_or("PGERR");
                        let wait_ready = self
                            .pending
                            .get(&l.conn)
                            .and_then(VecDeque::front)
                            .is_some_and(|p| p.wait_for_ready);
                        if wait_ready {
                            if let Some(p) = self.pending.get_mut(&l.conn).and_then(VecDeque::front_mut) {
                                p.error_code = Some(code.to_owned());
                            }
                        } else if let Some(p) = self.pending.get_mut(&l.conn).and_then(VecDeque::pop_front)
                            && !p.is_ping
                        {
                            out.push(self.build_span(p, l.ts, Some(code), None, next_id));
                        }
                    }
                    b'Z' => {
                        let wait_ready = self
                            .pending
                            .get(&l.conn)
                            .and_then(VecDeque::front)
                            .is_some_and(|p| p.wait_for_ready);
                        if wait_ready
                            && let Some(mut p) = self.pending.get_mut(&l.conn).and_then(VecDeque::pop_front)
                            && !p.is_ping
                        {
                            let err = p.error_code.take();
                            out.push(self.build_span(p, l.ts, err.as_deref(), None, next_id));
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
                if !p.is_ping {
                    out.push(self.build_span(p, end_ts, None, Some(sig_name), next_id));
                }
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
    fn libpq_setup_does_not_claim_user_queries_or_stale_connections() {
        for (marker, ts, sql) in [
            ("PGOPEN invalid", 2, "SET TIME ZONE 'SECRET'"),
            ("PGOPEN 1", 6_000_000_002, "SET TIME ZONE 'SECRET'"),
            ("PGOPEN 1", 2, "SELECT 'SECRET'"),
        ] {
            let mut pg = PgDecoder::new("svc".into(), "plain".into());
            let mut spans = Vec::new();
            for (dir, time, payload) in [
                ('W', 1, marker.as_bytes().to_vec()),
                ('W', ts, pg_msg(b'Q', format!("{sql}\0").as_bytes())),
                ('R', ts + 1, pg_msg(b'C', b"OK\0")),
            ] {
                pg.process(&Line { dir, ts: time, wall_ns: time as u128, conn: "fd:5".into(),
                    payload, parent_ctx: None }, &mut spans, &mut |n| "1".repeat(2*n));
            }
            assert_eq!(spans.len(), 1);
            assert!(spans[0].parent_span_id.is_none());
            assert!(!format!("{spans:?}").contains("SECRET"));
        }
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

    #[test]
    fn reassembles_sqlx_split_header_and_body_reads_and_skips_sqlx_ping() {
        let mut pg = PgDecoder::new("svc".into(), "preload_plain_pg".into());
        let mut next_id = |n: usize| "3".repeat(n * 2);
        let mut spans = vec![];

        // 1. SQLx ping (/* SQLx ping */) followed by EmptyQueryResponse ('I') -> skipped, no queue shift
        pg.process(
            &Line {
                dir: 'W',
                ts: 10,
                conn: "0x7".into(),
                payload: pg_msg(b'Q', b"/* SQLx ping */\0"),
                wall_ns: 10,
                parent_ctx: None,
            },
            &mut spans,
            &mut next_id,
        );
        pg.process(
            &Line {
                dir: 'R',
                ts: 20,
                conn: "0x7".into(),
                payload: pg_msg(b'I', b""),
                wall_ns: 20,
                parent_ctx: None,
            },
            &mut spans,
            &mut next_id,
        );
        assert!(spans.is_empty());
        assert_eq!(pg.pending_count(), 0);

        // 2. Real SQLx query where 'C' (CommandComplete) arrives in two separate read()s: 5B header + body
        let mut p_body = b"sqlx_s_6\0select distinct tag from article\0".to_vec();
        p_body.extend_from_slice(&[0, 0]);
        pg.process(
            &Line {
                dir: 'W',
                ts: 100,
                conn: "0x7".into(),
                payload: pg_msg(b'P', &p_body),
                wall_ns: 100,
                parent_ctx: None,
            },
            &mut spans,
            &mut next_id,
        );
        let mut be = pg_msg(b'B', b"\0sqlx_s_6\0\0\0\0\0\0\0");
        be.extend(pg_msg(b'E', b"\0\0\0\0\0"));
        pg.process(
            &Line {
                dir: 'W',
                ts: 200,
                conn: "0x7".into(),
                payload: be,
                wall_ns: 200,
                parent_ctx: Some(("4bf92f3577b34da6a3ce929d0e0e4736".into(), "00f067aa0ba902b7".into(), 1)),
            },
            &mut spans,
            &mut next_id,
        );

        let full_c = pg_msg(b'C', b"SELECT 3\0");
        // Split exactly at 5 bytes like sqlx does!
        pg.process(
            &Line {
                dir: 'R',
                ts: 300,
                conn: "0x7".into(),
                payload: full_c[..5].to_vec(),
                wall_ns: 300,
                parent_ctx: None,
            },
            &mut spans,
            &mut next_id,
        );
        assert!(spans.is_empty());
        pg.process(
            &Line {
                dir: 'R',
                ts: 350,
                conn: "0x7".into(),
                payload: full_c[5..].to_vec(),
                wall_ns: 350,
                parent_ctx: None,
            },
            &mut spans,
            &mut next_id,
        );

        assert_eq!(spans.len(), 1);
        assert_eq!(pg.pending_count(), 0);
        assert_eq!(spans[0].name, "SELECT article");
        assert_eq!(spans[0].duration_ns, 150);
        assert_eq!(spans[0].parent_span_id.as_deref(), Some("00f067aa0ba902b7"));
    }

    #[test]
    fn anchors_portal_suspended_to_data_row_ts_and_handles_multi_stmt_truncated_simple_query() {
        let mut pg = PgDecoder::new("svc".into(), "preload_plain_pg".into());
        let mut next_id = |n: usize| "4".repeat(n * 2);
        let mut spans = vec![];

        // 1. sqlx::fetch_one(): DataRow ('D') arrives at ts=250, PortalSuspended ('s') drained on Drop at ts=900
        let mut p_body = b"s1\0SELECT id FROM users WHERE id = $1\0".to_vec();
        p_body.extend_from_slice(&[0, 0]);
        pg.process(
            &Line { dir: 'W', ts: 100, conn: "0x9".into(), payload: pg_msg(b'P', &p_body), wall_ns: 100, parent_ctx: None },
            &mut spans,
            &mut next_id,
        );
        let mut be = pg_msg(b'B', b"\0s1\0\0\0\0\0\0\0");
        be.extend(pg_msg(b'E', b"\0\0\0\0\x01"));
        pg.process(
            &Line { dir: 'W', ts: 200, conn: "0x9".into(), payload: be, wall_ns: 200, parent_ctx: None },
            &mut spans,
            &mut next_id,
        );
        pg.process(
            &Line { dir: 'R', ts: 250, conn: "0x9".into(), payload: pg_msg(b'D', b"\0\x01\0\0\0\x011"), wall_ns: 250, parent_ctx: None },
            &mut spans,
            &mut next_id,
        );
        pg.process(
            &Line { dir: 'R', ts: 900, conn: "0x9".into(), payload: pg_msg(b's', b""), wall_ns: 900, parent_ctx: None },
            &mut spans,
            &mut next_id,
        );
        assert_eq!(spans.len(), 1);
        assert_eq!(spans[0].name, "SELECT users");
        assert_eq!(spans[0].duration_ns, 50, "PortalSuspended must anchor end_ts to DataRow ts (250-200=50)");

        // 2. Multi-statement Simple Query ('Q') > 3800B truncated at capture cap emits 1 span on 'Z', ignoring multiple 'C's
        let mut big_sql = b"CREATE TABLE a (id INT); CREATE TABLE b (id INT); ".to_vec();
        big_sql.resize(4000, b' ');
        let mut trunc_q = vec![b'Q'];
        trunc_q.extend_from_slice(&(5075u32).to_be_bytes());
        trunc_q.extend_from_slice(&big_sql);
        pg.process(
            &Line { dir: 'W', ts: 1000, conn: "0x9".into(), payload: trunc_q, wall_ns: 1000, parent_ctx: None },
            &mut spans,
            &mut next_id,
        );
        let mut r_multi = pg_msg(b'C', b"CREATE TABLE\0");
        r_multi.extend(pg_msg(b'C', b"CREATE TABLE\0"));
        pg.process(
            &Line { dir: 'R', ts: 1100, conn: "0x9".into(), payload: r_multi, wall_ns: 1100, parent_ctx: None },
            &mut spans,
            &mut next_id,
        );
        assert_eq!(spans.len(), 1, "multi-statement Q must wait for ReadyForQuery ('Z')");
        pg.process(
            &Line { dir: 'R', ts: 1200, conn: "0x9".into(), payload: pg_msg(b'Z', b"I"), wall_ns: 1200, parent_ctx: None },
            &mut spans,
            &mut next_id,
        );
        assert_eq!(spans.len(), 2);
        assert_eq!(pg.pending_count(), 0);
        assert_eq!(spans[1].name, "CREATE");
        assert_eq!(spans[1].duration_ns, 200);
    }

    #[test]
    fn decodes_diesel_libpq_ffi_events_with_sanitization_and_parent_ctx() {
        let mut pg = PgDecoder::new("diesel-svc".into(), "preload_ffi".into());
        let mut next_id = |n: usize| "5".repeat(n * 2);
        let mut spans = vec![];
        let ctx = Some(("eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee".into(), "5555555555555555".into(), 1));

        pg.process(
            &Line {
                dir: 'W',
                ts: 100_000,
                conn: "0x1".into(),
                payload: b"PGPQ 25000 2 SELECT id FROM posts WHERE author = 'alice'".to_vec(),
                wall_ns: 100_000,
                parent_ctx: ctx.clone(),
            },
            &mut spans,
            &mut next_id,
        );
        pg.process(
            &Line {
                dir: 'W',
                ts: 200_000,
                conn: "0x1".into(),
                payload: b"PGPQ 10000 7 INSERT INTO posts (title) VALUES ('dup')".to_vec(),
                wall_ns: 200_000,
                parent_ctx: ctx,
            },
            &mut spans,
            &mut next_id,
        );

        assert_eq!(spans.len(), 2);
        assert_eq!(spans[0].name, "SELECT posts");
        assert_eq!(spans[0].status, "UNSET");
        assert_eq!(spans[0].duration_ns, 25000);
        assert_eq!(spans[0].attributes["db.system"], "postgresql");
        assert_eq!(spans[0].attributes["agent.db.driver"], "libpq");
        assert_eq!(spans[0].parent_span_id.as_deref(), Some("5555555555555555"));
        assert!(!spans[0].attributes["db.query.text"].as_str().unwrap().contains("alice"));

        assert_eq!(spans[1].name, "INSERT posts");
        assert_eq!(spans[1].status, "ERROR");
        assert_eq!(spans[1].attributes["error.type"], "PGRES_FATAL_ERROR");
    }
}
