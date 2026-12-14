//! PostgreSQL SQL sanitization, OpenTelemetry database semantic attributes, and
//! async-context-aware `tokio-postgres` instrumentation (`feature = "postgres"`).

use serde_json::json;

use crate::span::Attributes;

const MAX_SQL_LEN: usize = 1024;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SqlMeta {
    pub operation: String,
    pub table: Option<String>,
}

impl SqlMeta {
    pub fn span_name(&self) -> String {
        match &self.table {
            Some(t) => format!("{} {t}", self.operation),
            None => self.operation.clone(),
        }
    }
}

/// Sanitizes a SQL query by replacing single-quoted string literals with `'?'`,
/// removing SQL comments, collapsing whitespace, and bounding length so PII/secrets
/// never leak into spans.
pub fn sanitize_sql(sql: &str) -> String {
    let bytes = sql.as_bytes();
    let mut out = String::with_capacity(sql.len().min(MAX_SQL_LEN));
    let mut i = 0;
    let mut last_space = true;

    while i < bytes.len() && out.len() < MAX_SQL_LEN {
        // Line comment: -- ... \n
        if bytes[i] == b'-' && i + 1 < bytes.len() && bytes[i + 1] == b'-' {
            i += 2;
            while i < bytes.len() && bytes[i] != b'\n' {
                i += 1;
            }
            if !last_space && out.len() < MAX_SQL_LEN {
                out.push(' ');
                last_space = true;
            }
            continue;
        }
        // Block comment: /* ... */
        if bytes[i] == b'/' && i + 1 < bytes.len() && bytes[i + 1] == b'*' {
            i += 2;
            while i + 1 < bytes.len() && !(bytes[i] == b'*' && bytes[i + 1] == b'/') {
                i += 1;
            }
            i = (i + 2).min(bytes.len());
            if !last_space && out.len() < MAX_SQL_LEN {
                out.push(' ');
                last_space = true;
            }
            continue;
        }
        // Single-quoted string literal (handles '' escapes)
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
        // Whitespace normalization
        if bytes[i].is_ascii_whitespace() {
            if !last_space && out.len() < MAX_SQL_LEN {
                out.push(' ');
                last_space = true;
            }
            i += 1;
            continue;
        }
        // Copy UTF-8 char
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
    let trimmed = tok
        .trim_matches(|c: char| c == '"' || c == '`' || c == '(' || c == ')' || c == ';' || c == ',');
    if trimmed.is_empty()
        || !trimmed
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'.' || b == b'-')
    {
        return None;
    }
    let upper = trimmed.to_ascii_uppercase();
    if matches!(
        upper.as_str(),
        "SELECT" | "WHERE" | "SET" | "VALUES" | "AS" | "ONLY" | "IF" | "NOT" | "EXISTS"
    ) {
        return None;
    }
    Some(trimmed.to_owned())
}

/// Extracts the primary SQL operation (verb) and target table name (best effort).
pub fn parse_sql_meta(sql: &str) -> SqlMeta {
    let clean = sanitize_sql(sql);
    let tokens: Vec<&str> = clean.split_whitespace().collect();
    if tokens.is_empty() {
        return SqlMeta {
            operation: "SQL".into(),
            table: None,
        };
    }
    let op = tokens[0].trim_end_matches(';').to_ascii_uppercase();
    let table = match op.as_str() {
        "SELECT" | "DELETE" => {
            tokens
                .windows(2)
                .find(|w| w[0].eq_ignore_ascii_case("FROM"))
                .and_then(|w| clean_ident(w[1]))
        }
        "INSERT" => {
            tokens
                .windows(2)
                .find(|w| w[0].eq_ignore_ascii_case("INTO"))
                .and_then(|w| clean_ident(w[1]))
        }
        "UPDATE" => tokens
            .get(1)
            .and_then(|t| {
                if t.eq_ignore_ascii_case("ONLY") {
                    tokens.get(2).and_then(|t2| clean_ident(t2))
                } else {
                    clean_ident(t)
                }
            }),
        "WITH" => {
            tokens
                .windows(2)
                .find(|w| w[0].eq_ignore_ascii_case("FROM"))
                .and_then(|w| clean_ident(w[1]))
        }
        _ => None,
    };
    SqlMeta {
        operation: if op.is_empty() { "SQL".into() } else { op },
        table,
    }
}

/// Builds OpenTelemetry Database semantic convention attributes for a PostgreSQL query.
pub fn db_attributes(
    sql: &str,
    db_name: Option<&str>,
    server_addr: Option<&str>,
    server_port: Option<u16>,
) -> (SqlMeta, Attributes) {
    let sanitized = sanitize_sql(sql);
    let meta = parse_sql_meta(&sanitized);
    let mut attrs = Attributes::new();
    attrs.insert("db.system".into(), json!("postgresql"));
    attrs.insert("db.operation.name".into(), json!(meta.operation));
    if let Some(table) = &meta.table {
        attrs.insert("db.collection.name".into(), json!(table));
    }
    attrs.insert("db.query.text".into(), json!(sanitized));
    if let Some(db) = db_name {
        attrs.insert("db.namespace".into(), json!(db));
    }
    if let Some(addr) = server_addr {
        attrs.insert("server.address".into(), json!(addr));
    }
    if let Some(port) = server_port {
        attrs.insert("server.port".into(), json!(port));
    }
    (meta, attrs)
}

#[cfg(feature = "postgres")]
mod client {
    use serde_json::json;
    use tokio_postgres::types::ToSql;
    use tokio_postgres::{Client, Error, Row};

    use super::db_attributes;
    use crate::scope;
    use crate::span::{Attributes, Kind, Outcome, Recorder};

    /// Async-context-aware wrapper around `tokio_postgres::Client`.
    ///
    /// Automatically reads `scope::current()` (propagated across `tokio::join!` and
    /// `scope::spawn`) and records a child `CLIENT` span for every PostgreSQL query.
    pub struct TracedClient {
        client: Client,
        recorder: Recorder,
        db_name: Option<String>,
        server_addr: Option<String>,
        server_port: Option<u16>,
    }

    impl TracedClient {
        pub fn new(client: Client, recorder: Recorder) -> Self {
            crate::bridge::notify_sdk_mode(crate::bridge::SDK_MODE_POSTGRES);
            Self {
                client,
                recorder,
                db_name: None,
                server_addr: None,
                server_port: None,
            }
        }

        pub fn with_database(mut self, db_name: impl Into<String>) -> Self {
            self.db_name = Some(db_name.into());
            self
        }

        pub fn with_server(mut self, addr: impl Into<String>, port: u16) -> Self {
            self.server_addr = Some(addr.into());
            self.server_port = Some(port);
            self
        }

        pub fn inner(&self) -> &Client {
            &self.client
        }

        fn start_span(&self, sql: &str) -> crate::span::ActiveSpan {
            let parent = scope::current();
            let mut span = self.recorder.start(Kind::Client, parent.as_ref());
            let (meta, attrs) = db_attributes(
                sql,
                self.db_name.as_deref(),
                self.server_addr.as_deref(),
                self.server_port,
            );
            span.set_request(meta.span_name(), attrs);
            span
        }

        fn finish_result<T>(span: crate::span::ActiveSpan, res: Result<T, Error>) -> Result<T, Error> {
            match res {
                Ok(val) => {
                    span.finish(Outcome::Ok, Attributes::new());
                    Ok(val)
                }
                Err(err) => {
                    let mut attrs = Attributes::new();
                    if let Some(code) = err.code() {
                        attrs.insert("db.response.status_code".into(), json!(code.code()));
                        attrs.insert("error.type".into(), json!(code.code()));
                    } else {
                        attrs.insert("error.type".into(), json!("db_error"));
                    }
                    span.finish(Outcome::Failure("db_error"), attrs);
                    Err(err)
                }
            }
        }

        pub async fn query(
            &self,
            sql: &str,
            params: &[&(dyn ToSql + Sync)],
        ) -> Result<Vec<Row>, Error> {
            let span = self.start_span(sql);
            let ctx = span.context().clone();
            let res = scope::within(ctx, self.client.query(sql, params)).await;
            Self::finish_result(span, res)
        }

        pub async fn query_one(
            &self,
            sql: &str,
            params: &[&(dyn ToSql + Sync)],
        ) -> Result<Row, Error> {
            let span = self.start_span(sql);
            let ctx = span.context().clone();
            let res = scope::within(ctx, self.client.query_one(sql, params)).await;
            Self::finish_result(span, res)
        }

        pub async fn query_opt(
            &self,
            sql: &str,
            params: &[&(dyn ToSql + Sync)],
        ) -> Result<Option<Row>, Error> {
            let span = self.start_span(sql);
            let ctx = span.context().clone();
            let res = scope::within(ctx, self.client.query_opt(sql, params)).await;
            Self::finish_result(span, res)
        }

        pub async fn execute(
            &self,
            sql: &str,
            params: &[&(dyn ToSql + Sync)],
        ) -> Result<u64, Error> {
            let span = self.start_span(sql);
            let ctx = span.context().clone();
            let res = scope::within(ctx, self.client.execute(sql, params)).await;
            Self::finish_result(span, res)
        }

        pub async fn batch_execute(&self, sql: &str) -> Result<(), Error> {
            let span = self.start_span(sql);
            let ctx = span.context().clone();
            let res = scope::within(ctx, self.client.batch_execute(sql)).await;
            Self::finish_result(span, res)
        }
    }
}

#[cfg(feature = "postgres")]
pub use client::TracedClient;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sanitizes_literals_and_comments_without_leaking_secrets() {
        let raw = "SELECT id, email FROM \"users\" -- secret comment\nWHERE password = 's3cr''et' AND token = 'Bearer XYZ' /* hidden */";
        let s = sanitize_sql(raw);
        assert_eq!(
            s,
            "SELECT id, email FROM \"users\" WHERE password = '?' AND token = '?'"
        );
        assert!(!s.contains("secret"));
        assert!(!s.contains("XYZ"));
        assert!(!s.contains("hidden"));
    }

    #[test]
    fn extracts_operation_and_table() {
        let m1 = parse_sql_meta("SELECT * FROM public.orders WHERE id = $1");
        assert_eq!(m1.operation, "SELECT");
        assert_eq!(m1.table.as_deref(), Some("public.orders"));
        assert_eq!(m1.span_name(), "SELECT public.orders");

        let m2 = parse_sql_meta("INSERT INTO audit_log (msg) VALUES ('hello')");
        assert_eq!(m2.operation, "INSERT");
        assert_eq!(m2.table.as_deref(), Some("audit_log"));

        let m3 = parse_sql_meta("UPDATE ONLY inventory SET qty = qty - 1 WHERE sku = $1");
        assert_eq!(m3.operation, "UPDATE");
        assert_eq!(m3.table.as_deref(), Some("inventory"));

        let m4 = parse_sql_meta("DELETE FROM sessions WHERE expired = true");
        assert_eq!(m4.operation, "DELETE");
        assert_eq!(m4.table.as_deref(), Some("sessions"));
    }
}
