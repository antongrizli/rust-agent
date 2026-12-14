//! Turns plaintext captured at the TLS boundary into span records.
//! Only method, path without query, status and trace ids leave this module.
use serde_json::{Value, json};
use std::collections::{HashMap, VecDeque};

#[derive(Clone)]
pub struct Line {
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
    let (_, raw) = tok.split_once('@')?;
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
    let dir = p.next()?.chars().next().filter(|c| *c == 'R' || *c == 'W')?;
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

pub(crate) fn request(p: &[u8]) -> Option<(String, String)> {
    let line = std::str::from_utf8(p.split(|b| *b == b'\r').next()?).ok()?;
    let mut t = line.split(' ');
    let (m, target, v) = (t.next()?, t.next()?, t.next().unwrap_or("HTTP/1.1"));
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
    let text = String::from_utf8_lossy(p).to_ascii_lowercase();
    let v = text.split("traceparent:").nth(1)?.trim_start();
    let v = v.get(..55)?;
    let f: Vec<&str> = v.split('-').collect();
    let hex = |s: &str, n: usize| s.len() == n && s.bytes().all(|b| b.is_ascii_hexdigit());
    if f.len() != 4 || f[0] != "00" || !hex(f[1], 32) || !hex(f[2], 16) || !hex(f[3], 2) {
        return None;
    }
    if f[1].bytes().all(|b| b == b'0') || f[2].bytes().all(|b| b == b'0') {
        return None;
    }
    Some((f[1].into(), f[2].into(), u8::from_str_radix(f[3], 16).ok()?))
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
}
