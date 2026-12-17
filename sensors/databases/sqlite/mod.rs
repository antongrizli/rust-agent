//! Zero-code SQLite FFI event decoder (`rusqlite`, `sqlx` sqlite, `libsql`, `diesel` sqlite).
//! Consumes `SQLI <dur_ns> <rc> <sql>` events emitted by `libtls_preload.so` on
//! `sqlite3_step`/`sqlite3_reset`/`sqlite3_finalize`/`sqlite3_exec` with active
//! Tokio trace context already attached to `Line.parent_ctx`.

use crate::http1::Line;
use crate::semantic::sanitize_sql_preview;
use serde_json::json;
use span_export::SpanRecord;
use std::collections::BTreeMap;

pub struct SqliteDecoder {
    service: String,
    source: String,
}

fn sqlite_rc_name(rc: i32) -> &'static str {
    match rc & 0xff {
        0 => "SQLITE_OK",
        1 => "SQLITE_ERROR",
        5 => "SQLITE_BUSY",
        6 => "SQLITE_LOCKED",
        8 => "SQLITE_READONLY",
        11 => "SQLITE_CORRUPT",
        13 => "SQLITE_FULL",
        14 => "SQLITE_CANTOPEN",
        19 => "SQLITE_CONSTRAINT",
        20 => "SQLITE_MISMATCH",
        21 => "SQLITE_MISUSE",
        100 => "SQLITE_ROW",
        101 => "SQLITE_DONE",
        _ => "SQLITE_ERROR",
    }
}

fn parse_sql_meta(sanitized: &str) -> (String, Option<String>) {
    let tokens: Vec<&str> = sanitized.split_whitespace().collect();
    let op = tokens
        .first()
        .map(|t| t.to_ascii_uppercase())
        .unwrap_or_else(|| "SQL".into());
    let table = match op.as_str() {
        "SELECT" | "DELETE" => tokens
            .windows(2)
            .find(|w| w[0].eq_ignore_ascii_case("FROM"))
            .map(|w| w[1]),
        "INSERT" | "REPLACE" => tokens
            .windows(2)
            .find(|w| w[0].eq_ignore_ascii_case("INTO"))
            .map(|w| w[1]),
        "UPDATE" => tokens.get(1).copied(),
        _ => None,
    }
    .map(|t| t.trim_matches(|c| c == '"' || c == '`' || c == ';' || c == '(').to_owned())
    .filter(|t| !t.is_empty());
    (op, table)
}

impl SqliteDecoder {
    pub fn new(service: String, source: String) -> Self {
        Self { service, source }
    }

    pub fn process(
        &mut self,
        l: &Line,
        out: &mut Vec<SpanRecord>,
        next_id: &mut dyn FnMut(usize) -> String,
    ) {
        if l.dir != 'W' || !l.payload.starts_with(b"SQLI ") {
            return;
        }
        let text = String::from_utf8_lossy(&l.payload[5..]);
        let mut parts = text.splitn(3, ' ');
        let Some(dur_ns) = parts.next().and_then(|s| s.parse::<u64>().ok()) else { return };
        let Some(rc) = parts.next().and_then(|s| s.parse::<i32>().ok()) else { return };
        let raw_sql = parts.next().unwrap_or("");
        let sql = sanitize_sql_preview(raw_sql);
        if sql.is_empty() {
            return;
        }
        let (op, table) = parse_sql_meta(&sql);
        let name = match &table {
            Some(t) => format!("{op} {t}"),
            None => op.clone(),
        };
        let (trace_id, span_id, parent_span_id, trace_flags) = match &l.parent_ctx {
            Some((t, parent, f)) => (t.clone(), next_id(8), Some(parent.clone()), *f),
            None => (next_id(16), next_id(8), None, 1),
        };

        let mut attributes = BTreeMap::new();
        attributes.insert("db.system".into(), json!("sqlite"));
        attributes.insert("db.operation.name".into(), json!(op));
        if let Some(t) = table {
            attributes.insert("db.collection.name".into(), json!(t));
        }
        attributes.insert("db.query.text".into(), json!(sql));
        attributes.insert("agent.db.source".into(), json!(self.source));

        let is_err = rc != 0 && rc != 100 && rc != 101;
        let (status, outcome) = if is_err {
            attributes.insert("db.response.status_code".into(), json!(rc.to_string()));
            attributes.insert("error.type".into(), json!(sqlite_rc_name(rc)));
            ("ERROR".into(), Some("db_error".into()))
        } else {
            ("UNSET".into(), Some("ok".into()))
        };

        out.push(SpanRecord {
            service_name: self.service.clone(),
            trace_id,
            span_id,
            parent_span_id,
            trace_flags,
            kind: "CLIENT".into(),
            name,
            start_unix_ns: (l.wall_ns as u64).saturating_sub(dur_ns),
            duration_ns: dur_ns,
            status,
            outcome,
            attributes,
        });
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn decodes_sqlite_ffi_ok_and_error_with_sanitization_and_parent_ctx() {
        let mut dec = SqliteDecoder::new("vault-svc".into(), "preload_ffi".into());
        let mut seq = 0u64;
        let mut next_id = |bytes: usize| {
            seq += 1;
            format!("{:0w$x}", seq, w = bytes * 2)
        };
        let mut out = vec![];
        let ctx = Some(("dddddddddddddddddddddddddddddddd".into(), "4444444444444444".into(), 1));

        dec.process(
            &Line {
                dir: 'W',
                ts: 1000,
                conn: "0x1".into(),
                payload: b"SQLI 45000 101 SELECT * FROM ciphers WHERE user_uuid = 'secret-u' AND rev = 7".to_vec(),
                wall_ns: 100_000,
                parent_ctx: ctx.clone(),
            },
            &mut out,
            &mut next_id,
        );
        dec.process(
            &Line {
                dir: 'W',
                ts: 2000,
                conn: "0x2".into(),
                payload: b"SQLI 12000 19 INSERT INTO users (email) VALUES ('a@b.com')".to_vec(),
                wall_ns: 200_000,
                parent_ctx: ctx,
            },
            &mut out,
            &mut next_id,
        );

        assert_eq!(out.len(), 2);
        assert_eq!(out[0].name, "SELECT ciphers");
        assert_eq!(out[0].status, "UNSET");
        assert_eq!(out[0].duration_ns, 45000);
        assert_eq!(out[0].start_unix_ns, 55_000);
        assert_eq!(out[0].attributes["db.system"], "sqlite");
        assert_eq!(out[0].attributes["db.collection.name"], "ciphers");
        assert_eq!(out[0].attributes["db.query.text"], "SELECT * FROM ciphers WHERE user_uuid = ? AND rev = ?");
        assert_eq!(out[0].parent_span_id.as_deref(), Some("4444444444444444"));

        assert_eq!(out[1].name, "INSERT users");
        assert_eq!(out[1].status, "ERROR");
        assert_eq!(out[1].attributes["db.response.status_code"], "19");
        assert_eq!(out[1].attributes["error.type"], "SQLITE_CONSTRAINT");
        assert!(!serde_json::to_string(&out).unwrap().contains("secret-u"));
        assert!(!serde_json::to_string(&out).unwrap().contains("a@b.com"));
    }
}
