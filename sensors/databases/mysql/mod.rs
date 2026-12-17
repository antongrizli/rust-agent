//! Incremental MySQL / MariaDB wire-protocol v10 decoder for `LiveDecoder`.
//! Supports `COM_QUERY` (0x03), `COM_STMT_PREPARE` (0x16), `COM_STMT_EXECUTE` (0x17),
//! `COM_STMT_CLOSE` (0x19), `OK_Packet` (0x00), `ERR_Packet` (0xff with SQLSTATE/errno),
//! SQL sanitization, crash flush, and async parent-context correlation.

use crate::http1::Line;
use serde_json::json;
use span_export::SpanRecord;
use std::collections::{BTreeMap, HashMap, VecDeque};

const MAX_CONNS: usize = 1024;
const MAX_PREPARED: usize = 2048;
const MAX_SQL_LEN: usize = 1024;

struct PendingMysql {
    wall_ns: u128,
    ts: u64,
    sql: String,
    operation: String,
    table: Option<String>,
    parent_ctx: Option<(String, String, u8)>,
}

pub struct MysqlDecoder {
    service: String,
    source: String,
    pending_prepare: HashMap<String, VecDeque<String>>,
    prepared: HashMap<(String, u32), String>,
    pending: HashMap<String, VecDeque<PendingMysql>>,
}

impl MysqlDecoder {
    pub fn new(service: String, source: String) -> Self {
        Self {
            service,
            source,
            pending_prepare: HashMap::new(),
            prepared: HashMap::new(),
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
        if q.len() >= 256 {
            q.pop_front();
        }
        q.push_back(PendingMysql {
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
        p: PendingMysql,
        end_ts: u64,
        err_code: Option<&str>,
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
        attributes.insert("db.system".into(), json!("mysql"));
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
            name,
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
        let pkts = parse_mysql_packets(&l.payload);
        if pkts.is_empty() {
            return;
        }
        if l.dir == 'W' {
            for (seq, body) in pkts {
                if seq != 0 || body.is_empty() {
                    continue;
                }
                match body[0] {
                    0x03 => {
                        // COM_QUERY
                        if let Ok(sql) = std::str::from_utf8(&body[1..])
                            && !sql.trim().is_empty()
                        {
                            self.enqueue(&l.conn, l, sql);
                        }
                    }
                    0x16 => {
                        // COM_STMT_PREPARE
                        if let Ok(sql) = std::str::from_utf8(&body[1..])
                            && !sql.trim().is_empty()
                        {
                            if self.pending_prepare.len() >= MAX_CONNS {
                                self.pending_prepare.clear();
                            }
                            self.pending_prepare
                                .entry(l.conn.clone())
                                .or_default()
                                .push_back(sql.to_owned());
                        }
                    }
                    0x17 => {
                        // COM_STMT_EXECUTE
                        if body.len() >= 5 {
                            let stmt_id = u32::from_le_bytes([body[1], body[2], body[3], body[4]]);
                            if let Some(sql) = self.prepared.get(&(l.conn.clone(), stmt_id)).cloned() {
                                self.enqueue(&l.conn, l, &sql);
                            }
                        }
                    }
                    0x19 => {
                        // COM_STMT_CLOSE
                        if body.len() >= 5 {
                            let stmt_id = u32::from_le_bytes([body[1], body[2], body[3], body[4]]);
                            self.prepared.remove(&(l.conn.clone(), stmt_id));
                        }
                    }
                    _ => {}
                }
            }
        } else if l.dir == 'R' {
            // Check pending COM_STMT_PREPARE response first (seq == 1, status == 0x00, len >= 12)
            if let Some(&(seq, body)) = pkts.first()
                && seq == 1
                && !body.is_empty()
                && self
                    .pending_prepare
                    .get(&l.conn)
                    .is_some_and(|q| !q.is_empty())
            {
                let sql = self
                    .pending_prepare
                    .get_mut(&l.conn)
                    .and_then(VecDeque::pop_front);
                if let Some(sql) = sql
                    && body[0] == 0x00
                    && body.len() >= 12
                {
                    let stmt_id = u32::from_le_bytes([body[1], body[2], body[3], body[4]]);
                    if self.prepared.len() >= MAX_PREPARED {
                        self.prepared.clear();
                    }
                    self.prepared.insert((l.conn.clone(), stmt_id), sql);
                }
                return;
            }

            if !self.pending.get(&l.conn).is_some_and(|q| !q.is_empty()) {
                return;
            }
            // Server response to COM_QUERY / COM_STMT_EXECUTE:
            // - ERR_Packet: body[0] == 0xff
            // - OK_Packet: body[0] == 0x00 (seq == 1)
            // - ResultSet: seq == 1 has column count (1..=250), ends with EOF(0xfe)/OK(0x00) packet
            if let Some(&(_, first)) = pkts.first()
                && !first.is_empty()
            {
                if first[0] == 0xff {
                    let code = extract_err_code(first);
                    if let Some(p) = self.pending.get_mut(&l.conn).and_then(VecDeque::pop_front) {
                        out.push(self.build_span(p, l.ts, Some(&code), None, next_id));
                    }
                } else if first[0] == 0x00 || pkts.iter().any(|(_, b)| b.first().is_some_and(|&t| t == 0xfe)) || first[0] >= 1 && first[0] <= 250 {
                    if let Some(p) = self.pending.get_mut(&l.conn).and_then(VecDeque::pop_front) {
                        out.push(self.build_span(p, l.ts, None, None, next_id));
                    }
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

fn parse_mysql_packets(buf: &[u8]) -> Vec<(u8, &[u8])> {
    let mut out = vec![];
    let mut pos = 0;
    while pos + 4 <= buf.len() {
        let plen = (buf[pos] as usize) | ((buf[pos + 1] as usize) << 8) | ((buf[pos + 2] as usize) << 16);
        let seq = buf[pos + 3];
        if plen == 0 || pos + 4 + plen > buf.len() {
            break;
        }
        out.push((seq, &buf[pos + 4..pos + 4 + plen]));
        pos += 4 + plen;
    }
    out
}

fn extract_err_code(body: &[u8]) -> String {
    // ERR_Packet: 0xff + u16 le errno + optional '#' + 5-byte SQLSTATE
    if body.len() >= 9 && body[3] == b'#' {
        if let Ok(state) = std::str::from_utf8(&body[4..9])
            && state.bytes().all(|b| b.is_ascii_alphanumeric())
        {
            return state.to_owned();
        }
    }
    if body.len() >= 3 {
        let errno = u16::from_le_bytes([body[1], body[2]]);
        return errno.to_string();
    }
    "MYSQL_ERR".into()
}

fn sanitize_sql(sql: &str) -> String {
    let bytes = sql.as_bytes();
    let mut out = String::with_capacity(sql.len().min(MAX_SQL_LEN));
    let mut i = 0;
    let mut last_space = true;
    while i < bytes.len() && out.len() < MAX_SQL_LEN {
        if bytes[i] == b'-' && i + 1 < bytes.len() && bytes[i + 1] == b'-' {
            i += 2;
            while i < bytes.len() && bytes[i] != b'\n' { i += 1; }
            if !last_space { out.push(' '); last_space = true; }
            continue;
        }
        if bytes[i] == b'/' && i + 1 < bytes.len() && bytes[i + 1] == b'*' {
            i += 2;
            while i + 1 < bytes.len() && !(bytes[i] == b'*' && bytes[i + 1] == b'/') { i += 1; }
            i = (i + 2).min(bytes.len());
            if !last_space { out.push(' '); last_space = true; }
            continue;
        }
        if bytes[i] == b'\'' {
            i += 1;
            while i < bytes.len() {
                if bytes[i] == b'\\' && i + 1 < bytes.len() { i += 2; continue; }
                if bytes[i] == b'\'' {
                    if i + 1 < bytes.len() && bytes[i + 1] == b'\'' { i += 2; continue; }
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
            if !last_space { out.push(' '); last_space = true; }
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
    while out.ends_with(' ') { out.pop(); }
    out
}

fn clean_ident(tok: &str) -> Option<String> {
    let t = tok.trim_matches(|c: char| matches!(c, '`' | '"' | '(' | ')' | ';' | ','));
    if t.is_empty() || !t.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'.' || b == b'-') {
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
        "SELECT" | "DELETE" => tokens.windows(2).find(|w| w[0].eq_ignore_ascii_case("FROM")).and_then(|w| clean_ident(w[1])),
        "INSERT" | "REPLACE" => tokens.windows(2).find(|w| w[0].eq_ignore_ascii_case("INTO")).and_then(|w| clean_ident(w[1])),
        "UPDATE" => tokens.get(1).and_then(|t| clean_ident(t)),
        _ => None,
    };
    (if op.is_empty() { "SQL".into() } else { op }, table)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn mysql_pkt(seq: u8, body: &[u8]) -> Vec<u8> {
        let l = body.len();
        let mut out = vec![(l & 0xff) as u8, ((l >> 8) & 0xff) as u8, ((l >> 16) & 0xff) as u8, seq];
        out.extend_from_slice(body);
        out
    }

    #[test]
    fn decodes_com_query_prepared_stmt_and_err_packet_with_parent_ctx() {
        let mut dec = MysqlDecoder::new("billing".into(), "preload_plain_mysql".into());
        let mut seq = 0u64;
        let mut next_id = |n: usize| { seq += 1; format!("{:0w$x}", seq, w = n * 2) };
        let parent = Some(("4bf92f3577b34da6a3ce929d0e0e4736".into(), "00f067aa0ba902b7".into(), 1));

        // 1. COM_STMT_PREPARE -> OK(stmt_id=7) -> COM_STMT_EXECUTE(7) -> OK_Packet
        let mut prep_body = vec![0x16];
        prep_body.extend_from_slice(b"SELECT amount FROM `invoices` WHERE token = 'SECRET' AND id = ?");
        let w_prep = Line { dir: 'W', ts: 10, conn: "0x10".into(), payload: mysql_pkt(0, &prep_body), wall_ns: 10, parent_ctx: parent.clone() };
        let mut ok_prep = vec![0x00];
        ok_prep.extend_from_slice(&7u32.to_le_bytes());
        ok_prep.extend_from_slice(&[0u8; 7]);
        let r_prep = Line { dir: 'R', ts: 12, conn: "0x10".into(), payload: mysql_pkt(1, &ok_prep), wall_ns: 12, parent_ctx: None };

        let mut exec_body = vec![0x17];
        exec_body.extend_from_slice(&7u32.to_le_bytes());
        exec_body.extend_from_slice(&[0u8; 5]);
        let w_exec = Line { dir: 'W', ts: 20, conn: "0x10".into(), payload: mysql_pkt(0, &exec_body), wall_ns: 20, parent_ctx: parent.clone() };
        let r_exec = Line { dir: 'R', ts: 50, conn: "0x10".into(), payload: mysql_pkt(1, &[0x00, 0, 0, 2, 0, 0, 0]), wall_ns: 50, parent_ctx: None };

        // 2. COM_QUERY returning ERR_Packet (errno 1146, SQLSTATE 42S02)
        let mut q_body = vec![0x03];
        q_body.extend_from_slice(b"SELECT * FROM missing_tbl");
        let w_err = Line { dir: 'W', ts: 60, conn: "0x10".into(), payload: mysql_pkt(0, &q_body), wall_ns: 60, parent_ctx: None };
        let mut err_body = vec![0xff];
        err_body.extend_from_slice(&1146u16.to_le_bytes());
        err_body.extend_from_slice(b"#42S02Table doesn't exist");
        let r_err = Line { dir: 'R', ts: 90, conn: "0x10".into(), payload: mysql_pkt(1, &err_body), wall_ns: 90, parent_ctx: None };

        let mut spans = vec![];
        for l in [&w_prep, &r_prep, &w_exec, &r_exec, &w_err, &r_err] {
            dec.process(l, &mut spans, &mut next_id);
        }
        assert_eq!(spans.len(), 2);
        assert_eq!(dec.pending_count(), 0);
        assert_eq!(spans[0].name, "SELECT invoices");
        assert_eq!(spans[0].attributes["db.system"], "mysql");
        assert_eq!(spans[0].parent_span_id.as_deref(), Some("00f067aa0ba902b7"));
        assert!(!serde_json::to_string(&spans[0]).unwrap().contains("SECRET"));

        assert_eq!(spans[1].name, "SELECT missing_tbl");
        assert_eq!(spans[1].status, "ERROR");
        assert_eq!(spans[1].attributes["db.response.status_code"], "42S02");
        assert_eq!(spans[1].attributes["error.type"], "42S02");
    }
}
