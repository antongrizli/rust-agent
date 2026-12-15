//! Turns plaintext captured at the TLS boundary into span records.
//! Only method, path without query, status and trace ids leave this module.
use serde_json::{Value, json};
use std::collections::{HashMap, VecDeque};

#[derive(Clone)]
pub struct Line {
    /// B is a read with a newly bound broker consumer ID, normalized at dispatch.
    pub dir: char,
    pub ts: u64,
    pub conn: String,
    pub payload: Vec<u8>,
    pub wall_ns: u128,
    pub parent_ctx: Option<(String, String, u8)>,
}

pub fn decode(s: &str) -> Vec<u8> {
    let b = s.as_bytes();
    let (mut out, mut i) = (vec![], 0);
    while i < b.len() {
        if b[i] == b'\\' && i + 1 < b.len() {
            match b[i + 1] {
                b'x' if i + 3 < b.len() => {
                    if let Ok(v) = u8::from_str_radix(&s[i + 2..i + 4], 16) {
                        out.push(v);
                        i += 4;
                        continue;
                    }
                }
                b'r' => { out.push(b'\r'); i += 2; continue; }
                b'n' => { out.push(b'\n'); i += 2; continue; }
                b't' => { out.push(b'\t'); i += 2; continue; }
                b'\\' => { out.push(b'\\'); i += 2; continue; }
                _ => {}
            }
        }
        out.push(b[i]);
        i += 1;
    }
    out
}

fn parse_tid_ctx(tok: &str) -> Option<(String, String, u8)> {
    parse_context(tok.split_once('@')?.1)
}

fn parse_context(raw: &str) -> Option<(String, String, u8)> {
    let mut parts = raw.split('-');
    let (tid, sid, fl) = (parts.next()?, parts.next()?, parts.next()?);
    if parts.next().is_some() {
        return None;
    }
    let hex = |s: &str, n: usize| s.len() == n && s.bytes().all(|b| b.is_ascii_hexdigit());
    if !hex(tid, 32) || !hex(sid, 16) || !hex(fl, 2) {
        return None;
    }
    if tid.bytes().all(|b| b == b'0') || sid.bytes().all(|b| b == b'0') {
        return None;
    }
    let flags = u8::from_str_radix(fl, 16).ok()?;
    Some((tid.to_ascii_lowercase(), sid.to_ascii_lowercase(), flags))
}

pub fn is_request_prefix(b: &[u8]) -> bool {
    const PREFIXES: &[&[u8]] = &[
        b"GET ", b"POST ", b"PUT ", b"DELETE ", b"PATCH ", b"HEAD ", b"OPTIONS ",
    ];
    PREFIXES.iter().any(|p| b.starts_with(p)) && !b.contains(&b'\n')
}

pub fn parse_line(l: &str, wall_ns: u128) -> Option<Line> {
    let mut p = l.splitn(6, ' ');
    let dir = p.next()?.chars().next().filter(|c| matches!(*c, 'R' | 'W' | 'B'))?;
    let ts = p.next()?.parse().ok()?;
    let tid_field = p.next()?; // thread id or tid@trace_id-span_id-flags
    let parent_ctx = parse_tid_ctx(tid_field);
    let conn = p.next()?.to_owned();
    p.next()?; // total length
    Some(Line { dir, ts, conn, payload: decode(p.next().unwrap_or("")), wall_ns, parent_ctx })
}

const METHODS: [&str; 7] = ["GET", "POST", "PUT", "DELETE", "PATCH", "HEAD", "OPTIONS"];

#[allow(dead_code)]
struct Pending {
    wall_ns: u128,
    ts: u64,
    method: String,
    path: String,
    ctx: Option<(String, String, u8)>,
}

#[derive(Clone, Default, Debug, PartialEq, Eq)]
pub(crate) struct HttpMeta {
    pub host: Option<String>,
    pub user_agent: Option<String>,
    pub amz_target: Option<String>,
    pub aws_sigv4: Option<(String, String)>,
    pub clickhouse_db: Option<String>,
    pub clickhouse_format: Option<String>,
    pub has_clickhouse_hdr: bool,
    pub query: Option<String>,
    pub body_preview: Option<String>,
    pub grpc_encoding: Option<String>,
}

fn trunc_utf8(s: &str, max_bytes: usize) -> String {
    if s.len() <= max_bytes {
        return s.to_owned();
    }
    let mut end = max_bytes;
    while end > 0 && !s.is_char_boundary(end) {
        end -= 1;
    }
    s[..end].to_owned()
}

/// Parses `Authorization: AWS4-HMAC-SHA256 Credential=<key>/<date>/<region>/<service>/aws4_request`
/// and returns `(region, service)` without retaining the access key or signature.
pub(crate) fn parse_aws_sigv4(auth_val: &str) -> Option<(String, String)> {
    let trimmed = auth_val.trim();
    if trimmed.len() < 16 || !trimmed[..16].eq_ignore_ascii_case("AWS4-HMAC-SHA256") {
        return None;
    }
    let cred_pos = trimmed.find("Credential=")?;
    let rest = &trimmed[cred_pos + "Credential=".len()..];
    let scope = rest.split([',', ' ', '\t', '\r', '\n']).next()?;
    let parts: Vec<&str> = scope.split('/').collect();
    if parts.len() != 5 || parts[4] != "aws4_request" {
        return None;
    }
    let (region, service) = (parts[2], parts[3]);
    let valid = |s: &str| {
        !s.is_empty()
            && s.len() <= 64
            && s.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
    };
    if !valid(region) || !valid(service) {
        return None;
    }
    Some((region.to_ascii_lowercase(), service.to_ascii_lowercase()))
}

pub(crate) fn extract_meta(payload: &[u8]) -> HttpMeta {
    let mut meta = HttpMeta::default();
    let (head_bytes, body_bytes) = match payload.windows(4).position(|w| w == b"\r\n\r\n") {
        Some(idx) => (&payload[..idx], &payload[idx + 4..]),
        None => (payload, &[][..]),
    };
    let head = String::from_utf8_lossy(head_bytes);
    let mut lines = head.split("\r\n");
    if let Some(req_line) = lines.next() {
        let mut parts = req_line.split(' ');
        let _method = parts.next();
        if let Some(target) = parts.next()
            && let Some((_, q)) = target.split_once('?')
        {
            let q = q.split('#').next().unwrap_or("");
            if !q.is_empty() {
                meta.query = Some(trunc_utf8(q, 512));
            }
        }
    }
    for hline in lines {
        let Some((k, v)) = hline.split_once(':') else { continue };
        let val = v.trim();
        if val.is_empty() {
            continue;
        }
        let kl = k.trim().to_ascii_lowercase();
        match kl.as_str() {
            "host" => meta.host = Some(trunc_utf8(val, 256)),
            "user-agent" => meta.user_agent = Some(trunc_utf8(val, 256)),
            "x-amz-target" => meta.amz_target = Some(trunc_utf8(val, 256)),
            "authorization" => {
                if let Some(sig) = parse_aws_sigv4(val) {
                    meta.aws_sigv4 = Some(sig);
                }
            }
            "x-clickhouse-database" => {
                meta.clickhouse_db = Some(trunc_utf8(val, 128));
                meta.has_clickhouse_hdr = true;
            }
            "x-clickhouse-format" => {
                meta.clickhouse_format = Some(trunc_utf8(val, 64));
                meta.has_clickhouse_hdr = true;
            }
            "grpc-encoding" => meta.grpc_encoding = Some(trunc_utf8(val, 64)),
            _ if kl.starts_with("x-clickhouse-") => meta.has_clickhouse_hdr = true,
            _ => {}
        }
    }
    if !body_bytes.is_empty() {
        let preview = String::from_utf8_lossy(&body_bytes[..body_bytes.len().min(512)]);
        let trimmed = preview.trim();
        if !trimmed.is_empty() {
            meta.body_preview = Some(trunc_utf8(trimmed, 512));
        }
    }
    meta
}

pub(crate) fn request(p: &[u8]) -> Option<(String, String)> {
    let line = std::str::from_utf8(p.split(|b| *b == b'\r').next()?).ok()?;
    let mut t = line.split(' ');
    let (m, target, v) = (t.next()?, t.next()?, t.next()?);
    if !METHODS.contains(&m) || !v.starts_with("HTTP/1.") {
        return None;
    }
    Some((m.to_owned(), target.split(['?', '#']).next()?.to_owned()))
}

pub(crate) fn status(p: &[u8]) -> Option<u16> {
    let line = std::str::from_utf8(p.split(|b| *b == b'\r').next()?).ok()?;
    let mut t = line.split(' ');
    t.next().filter(|v| v.starts_with("HTTP/1."))?;
    t.next()?.parse().ok()
}

pub(crate) fn traceparent(p: &[u8]) -> Option<(String, String, u8)> {
    // Scan bytes without allocating a lower-case copy of the entire payload.
    let mut offset = 0;
    for part in p.split_inclusive(|&b| b == b':') {
        offset += part.len();
        if part.len() < 12 || !part[part.len() - 12..].eq_ignore_ascii_case(b"traceparent:") {
            continue;
        }
        let rest = &p[offset..];
        let start = rest.iter().position(|b| !b.is_ascii_whitespace())?;
        let v = rest.get(start..start + 55)?;
        return parse_context(std::str::from_utf8(v.strip_prefix(b"00-")?).ok()?);
    }
    None
}

#[cfg(test)]
pub fn spans(lines: &[Line], server: bool, service: &str, rnd: &mut dyn FnMut(usize) -> String) -> Vec<Value> {
    spans_with_source(lines, server, service, "ebpf_ssl_uprobe", false, rnd)
}

#[allow(dead_code)]
pub fn spans_with_source(
    lines: &[Line],
    server: bool,
    service: &str,
    source: &str,
    fifo_pairing: bool,
    rnd: &mut dyn FnMut(usize) -> String,
) -> Vec<Value> {
    let (req_dir, res_dir) = if server { ('R', 'W') } else { ('W', 'R') };
    let mut pending: HashMap<&str, Pending> = HashMap::new();
    let mut queue: VecDeque<Pending> = VecDeque::new();
    let mut out = vec![];
    for l in lines {
        if l.dir == req_dir {
            if let Some((method, path)) = request(&l.payload) {
                let item = Pending { wall_ns: l.wall_ns, ts: l.ts, method, path, ctx: traceparent(&l.payload) };
                if fifo_pairing {
                    queue.push_back(item);
                } else {
                    pending.insert(&l.conn, item);
                }
            }
        } else if l.dir == res_dir {
            let Some(code) = status(&l.payload) else { continue };
            let Some(p) = (if fifo_pairing { queue.pop_front() } else { pending.remove(l.conn.as_str()) }) else {
                continue;
            };
            let (trace, span, parent, flags) = match (&p.ctx, server) {
                (Some((t, s, f)), true) => (t.clone(), rnd(8), Some(s.clone()), *f),
                (Some((t, s, f)), false) => (t.clone(), s.clone(), None, *f),
                (None, _) => (rnd(16), rnd(8), None, 1),
            };
            let mut v = json!({
                "service.name": service, "trace_id": trace, "span_id": span, "trace_flags": flags,
                "kind": if server { "SERVER" } else { "CLIENT" }, "name": p.method,
                "start_unix_ns": p.wall_ns as u64, "duration_ns": l.ts.saturating_sub(p.ts),
                "status": if code >= 500 { "ERROR" } else { "UNSET" }, "outcome": "response",
                "attributes": {
                    "agent.https.source": source,
                    "agent.http.duration_boundary": "response_write_or_read",
                    "http.request.method": p.method, "http.response.status_code": code,
                    "network.protocol.version": "1.1", "url.path": p.path, "url.scheme": "https"
                }
            });
            if let Some(parent) = parent {
                v["parent_span_id"] = json!(parent);
            }
            out.push(v);
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn line(dir: char, ts: u64, payload: &str) -> Line {
        Line { dir, ts, conn: "0x1".into(), payload: decode(payload), wall_ns: ts as u128, parent_ctx: None }
    }

    #[test]
    fn decodes_escapes() {
        assert_eq!(decode(r"a\x0d\x0ab\\"), b"a\r\nb\\");
    }

    #[test]
    fn server_span_without_leaking_query_or_secret() {
        let req = r"GET /orders/1?token=SECRET HTTP/1.1\x0d\x0atraceparent: 00-00000000000000000000000000000001-0000000000000001-01\x0d\x0aAuthorization: SECRET\x0d\x0a";
        let lines = [line('R', 100, req), line('W', 4100, r"HTTP/1.1 503 Busy\x0d\x0a")];
        let mut n = 0;
        let mut rnd = |b: usize| { n += 1; format!("{:0w$x}", n, w = b * 2) };
        let s = spans(&lines, true, "svc", &mut rnd);
        assert_eq!(s.len(), 1);
        let v = &s[0];
        assert_eq!(v["duration_ns"], 4000);
        assert_eq!(v["status"], "ERROR");
        assert_eq!(v["parent_span_id"], "0000000000000001");
        assert_eq!(v["attributes"]["url.path"], "/orders/1");
        assert!(!v.to_string().contains("SECRET"));
    }

    #[test]
    fn traceparent_handles_mixed_case_binary_body_and_truncation() {
        let header = b"Host: api\r\nTrAcEpArEnT:\t00-AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA-BBBBBBBBBBBBBBBB-0F";
        for n in 0..header.len() {
            assert!(traceparent(&header[..n]).is_none());
        }
        let mut data = header.to_vec();
        data.extend_from_slice(b"\r\n\r\n\xff");
        assert_eq!(traceparent(&data), Some(("a".repeat(32), "b".repeat(16), 15)));
        for invalid in [b'G', 0xff] {
            let mut bad = header.to_vec();
            *bad.last_mut().unwrap() = invalid;
            assert!(traceparent(&bad).is_none());
        }
    }

    #[test]
    fn client_uses_own_span_id_from_header() {
        let req = r"GET /x HTTP/1.1\x0d\x0atraceparent: 00-0000000000000000000000000000000a-000000000000000b-01\x0d\x0a";
        let lines = [line('W', 1, req), line('R', 2, r"HTTP/1.1 200 OK\x0d\x0a")];
        let s = spans(&lines, false, "svc", &mut |b| "0".repeat(b * 2));
        assert_eq!(s[0]["span_id"], "000000000000000b");
        assert!(s[0].get("parent_span_id").is_none());
        assert_eq!(s[0]["kind"], "CLIENT");
    }

    #[test]
    fn fifo_pairing_matches_separate_rustls_keys() {
        let req1 = r"GET /orders/1?token=SECRET HTTP/1.1\x0d\x0atraceparent: 00-00000000000000000000000000000001-0000000000000001-01\x0d\x0a";
        let req2 = r"GET /orders/2?token=SECRET HTTP/1.1\x0d\x0atraceparent: 00-00000000000000000000000000000002-0000000000000002-01\x0d\x0a";
        let lines = [
            Line { dir: 'R', ts: 10, conn: "0xdec".into(), payload: decode(req1), wall_ns: 10, parent_ctx: None },
            Line { dir: 'W', ts: 25, conn: "0xenc".into(), payload: decode(r"HTTP/1.1 200 OK\x0d\x0a"), wall_ns: 25, parent_ctx: None },
            Line { dir: 'R', ts: 40, conn: "0xdec".into(), payload: decode(req2), wall_ns: 40, parent_ctx: None },
            Line { dir: 'W', ts: 70, conn: "0xenc".into(), payload: decode(r"HTTP/1.1 503 Busy\x0d\x0a"), wall_ns: 70, parent_ctx: None },
        ];
        let mut n = 0;
        let mut rnd = |b: usize| { n += 1; format!("{:0w$x}", n, w = b * 2) };
        let s = spans_with_source(&lines, true, "svc", "ebpf_rustls_ring_uprobe", true, &mut rnd);
        assert_eq!(s.len(), 2);
        assert_eq!(s[0]["attributes"]["agent.https.source"], "ebpf_rustls_ring_uprobe");
        assert_eq!(s[0]["attributes"]["http.response.status_code"], 200);
        assert_eq!(s[1]["attributes"]["http.response.status_code"], 503);
        assert_eq!(s[1]["duration_ns"], 30);
        assert!(!serde_json::to_string(&s).unwrap().contains("SECRET"));
    }

    #[test]
    fn ignores_unpaired_and_garbage() {
        let lines = [line('W', 1, r"HTTP/1.1 200 OK\x0d\x0a"), line('R', 2, "\\x16\\x03\\x01")];
        assert!(spans(&lines, true, "s", &mut |b| "1".repeat(b * 2)).is_empty());
        assert!(parse_line("bad", 0).is_none());
        let plain = parse_line("R 5 1 0xabc 3 GET /", 0).unwrap();
        assert!(plain.parent_ctx.is_none());
        let tagged = parse_line(
            "W 5 42@4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01 0xabc 3 GET /",
            0,
        )
        .unwrap();
        assert_eq!(
            tagged.parent_ctx,
            Some((
                "4bf92f3577b34da6a3ce929d0e0e4736".into(),
                "00f067aa0ba902b7".into(),
                1
            ))
        );
    }

    #[test]
    fn extract_meta_parses_aws_sigv4_without_leaking_key() {
        let raw = b"POST / HTTP/1.1\r\nHost: dynamodb.us-east-1.amazonaws.com\r\nX-Amz-Target: DynamoDB_20120810.GetItem\r\nAuthorization: AWS4-HMAC-SHA256 Credential=AKIAIOSFODNN7EXAMPLE/20261214/us-east-1/dynamodb/aws4_request, SignedHeaders=host;x-amz-date, Signature=deadbeef\r\n\r\n";
        let m = extract_meta(raw);
        assert_eq!(m.host.as_deref(), Some("dynamodb.us-east-1.amazonaws.com"));
        assert_eq!(m.amz_target.as_deref(), Some("DynamoDB_20120810.GetItem"));
        assert_eq!(m.aws_sigv4, Some(("us-east-1".into(), "dynamodb".into())));
        let dbg = format!("{m:?}");
        assert!(!dbg.contains("AKIAIOSFODNN7EXAMPLE"));
        assert!(!dbg.contains("deadbeef"));
        // Malformed SigV4 must return None and not panic.
        assert_eq!(parse_aws_sigv4("AWS4-HMAC-SHA256 Credential=AKIA/bad"), None);
        assert_eq!(parse_aws_sigv4("Bearer secret-token"), None);
    }

    #[test]
    fn extract_meta_parses_clickhouse_headers_and_query() {
        let raw = b"POST /?database=analytics&query=SELECT%201 HTTP/1.1\r\nHost: ch:8123\r\nX-ClickHouse-Format: JSONEachRow\r\nUser-Agent: clickhouse-rs/0.13\r\n\r\nSELECT * FROM events";
        let m = extract_meta(raw);
        assert!(m.has_clickhouse_hdr);
        assert_eq!(m.clickhouse_format.as_deref(), Some("JSONEachRow"));
        assert_eq!(m.user_agent.as_deref(), Some("clickhouse-rs/0.13"));
        assert_eq!(m.query.as_deref(), Some("database=analytics&query=SELECT%201"));
        assert_eq!(m.body_preview.as_deref(), Some("SELECT * FROM events"));
    }
}
