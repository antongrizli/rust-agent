//! Bounded-memory incremental HTTP/1.1 + HTTP/2 streaming decoder with crash span closing.
//! Never retains completed raw lines; caps in-flight state for long-running services.
use crate::{http1, http2};
use serde_json::json;
use span_export::SpanRecord;
use std::collections::{BTreeMap, HashMap, VecDeque};

const MAX_PENDING: usize = 4096;
const MAX_CONNS: usize = 1024;

struct Pending {
    is_server: bool,
    wall_ns: u128,
    ts: u64,
    method: String,
    path: String,
    proto: &'static str,
    ctx: Option<(String, String, u8)>,
}

pub struct LiveDecoder {
    service: String,
    source: String,
    fifo_h1: bool,
    http_server: bool,
    http_client: bool,
    traceparent_extract: bool,
    pending_r: HashMap<String, http1::Line>,
    h1_by_conn: HashMap<(bool, String), Pending>,
    h1_fifo_srv: VecDeque<Pending>,
    h1_fifo_cli: VecDeque<Pending>,
    h2_conns: HashMap<String, bool>,
    h2_decoders: HashMap<(String, char), http2::Hpack>,
    h2_continuations: HashMap<(String, char, u32), Vec<u8>>,
    h2_pending: HashMap<(bool, u32), Pending>,
    last_ts: u64,
    crash_signal: Option<i32>,
    rnd_seq: u64,
}

impl LiveDecoder {
    /// Auto-detects SERVER and CLIENT spans per connection/stream direction.
    pub fn new_auto(service: String, source: String, fifo_h1: bool) -> Self {
        Self {
            service,
            source,
            fifo_h1,
            http_server: true,
            http_client: true,
            traceparent_extract: true,
            pending_r: HashMap::new(),
            h1_by_conn: HashMap::new(),
            h1_fifo_srv: VecDeque::new(),
            h1_fifo_cli: VecDeque::new(),
            h2_conns: HashMap::new(),
            h2_decoders: HashMap::new(),
            h2_continuations: HashMap::new(),
            h2_pending: HashMap::new(),
            last_ts: 0,
            crash_signal: None,
            rnd_seq: 0,
        }
    }

    #[cfg(test)]
    pub fn new(server: bool, service: String, source: String, fifo_h1: bool) -> Self {
        Self::new_auto(service, source, fifo_h1).with_sensors(server, !server, true)
    }

    pub fn with_sensors(mut self, http_server: bool, http_client: bool, traceparent_extract: bool) -> Self {
        self.http_server = http_server;
        self.http_client = http_client;
        self.traceparent_extract = traceparent_extract;
        self
    }

    pub fn crash_signal(&self) -> Option<i32> {
        self.crash_signal
    }

    #[cfg(test)]
    pub fn pending_count(&self) -> usize {
        self.h1_by_conn.len() + self.h1_fifo_srv.len() + self.h1_fifo_cli.len() + self.h2_pending.len()
    }

    fn next_id(&mut self, bytes: usize) -> String {
        self.rnd_seq = self.rnd_seq.wrapping_add(1);
        let mut b = vec![0u8; bytes];
        if std::fs::File::open("/dev/urandom")
            .and_then(|mut f| std::io::Read::read_exact(&mut f, &mut b))
            .is_ok()
            && b.iter().any(|x| *x != 0)
        {
            return b.iter().map(|x| format!("{x:02x}")).collect();
        }
        format!("{:0w$x}", self.rnd_seq | 1, w = bytes * 2)
    }

    fn build_span(&mut self, p: Pending, end_ts: u64, status_code: Option<u16>, crash_sig: Option<&str>) -> SpanRecord {
        let ctx = if self.traceparent_extract { &p.ctx } else { &None };
        let (trace_id, span_id, parent_span_id, trace_flags) = match (ctx, p.is_server) {
            (Some((t, s, f)), true) => (t.clone(), self.next_id(8), Some(s.clone()), *f),
            (Some((t, s, f)), false) => (t.clone(), s.clone(), None, *f),
            (None, _) => (self.next_id(16), self.next_id(8), None, 1),
        };
        let mut attributes = BTreeMap::new();
        attributes.insert("agent.https.source".into(), json!(self.source));
        attributes.insert(
            "agent.http.duration_boundary".into(),
            json!(if p.proto == "2" { "response_headers" } else { "response_write_or_read" }),
        );
        attributes.insert("http.request.method".into(), json!(p.method));
        attributes.insert("network.protocol.version".into(), json!(p.proto));
        attributes.insert("url.path".into(), json!(p.path));
        attributes.insert("url.scheme".into(), json!("https"));
        if let Some(code) = status_code {
            attributes.insert("http.response.status_code".into(), json!(code));
        }
        let (status, outcome) = if let Some(sig) = crash_sig {
            attributes.insert("error.type".into(), json!("process_crash"));
            attributes.insert("process.exit.signal".into(), json!(sig));
            ("ERROR".into(), Some("crash".into()))
        } else {
            let err = status_code.is_some_and(|c| c >= 500);
            (if err { "ERROR" } else { "UNSET" }.into(), Some("response".into()))
        };
        SpanRecord {
            service_name: self.service.clone(),
            trace_id,
            span_id,
            parent_span_id,
            trace_flags,
            kind: if p.is_server { "SERVER" } else { "CLIENT" }.into(),
            name: p.method,
            start_unix_ns: p.wall_ns as u64,
            duration_ns: end_ts.saturating_sub(p.ts),
            status,
            outcome,
            attributes,
        }
    }

    fn process_h1(&mut self, l: &http1::Line, out: &mut Vec<SpanRecord>) {
        if let Some((method, path)) = http1::request(&l.payload) {
            let is_server = l.dir == 'R';
            if (is_server && !self.http_server) || (!is_server && !self.http_client) {
                return;
            }
            let item = Pending {
                is_server,
                wall_ns: l.wall_ns,
                ts: l.ts,
                method,
                path,
                proto: "1.1",
                ctx: http1::traceparent(&l.payload),
            };
            if self.fifo_h1 {
                let q = if is_server { &mut self.h1_fifo_srv } else { &mut self.h1_fifo_cli };
                if q.len() >= MAX_PENDING {
                    q.pop_front();
                }
                q.push_back(item);
            } else {
                if self.h1_by_conn.len() >= MAX_PENDING {
                    self.h1_by_conn.clear();
                }
                self.h1_by_conn.insert((is_server, l.conn.clone()), item);
            }
        } else if let Some(code) = http1::status(&l.payload) {
            let is_server = l.dir == 'W';
            let p = if self.fifo_h1 {
                let q = if is_server { &mut self.h1_fifo_srv } else { &mut self.h1_fifo_cli };
                q.pop_front()
            } else {
                self.h1_by_conn.remove(&(is_server, l.conn.clone()))
            };
            if let Some(p) = p {
                out.push(self.build_span(p, l.ts, Some(code), None));
            }
        }
    }

    fn process_h2(&mut self, l: &http1::Line, out: &mut Vec<SpanRecord>) {
        if self.h2_conns.len() >= MAX_CONNS {
            self.h2_conns.clear();
            self.h2_decoders.clear();
        }
        let is_h2 = self.h2_conns.entry(l.conn.clone()).or_insert(false);
        if !*is_h2 {
            if http2::looks_like_h2_record(&l.payload) {
                *is_h2 = true;
            } else {
                return;
            }
        }
        let frags = http2::extract_header_fragments(&l.payload);
        if frags.is_empty() {
            return;
        }
        let dec = self
            .h2_decoders
            .entry((l.conn.clone(), l.dir))
            .or_insert_with(http2::Hpack::new);
        let mut completed: Vec<(Pending, u16)> = vec![];
        for frag in frags {
            let key = (l.conn.clone(), l.dir, frag.stream);
            let assembled: Vec<u8>;
            let block: &[u8] = if frag.kind == 1 && frag.end_headers && !self.h2_continuations.contains_key(&key) {
                frag.block
            } else {
                if self.h2_continuations.len() >= MAX_PENDING {
                    self.h2_continuations.clear();
                }
                let entry = self.h2_continuations.entry(key.clone()).or_default();
                if entry.len() + frag.block.len() <= 65536 {
                    entry.extend_from_slice(frag.block);
                }
                if !frag.end_headers {
                    continue;
                }
                assembled = self.h2_continuations.remove(&key).unwrap_or_default();
                &assembled
            };
            let Some(hdrs) = dec.decode_block(block) else { continue };
            let stream_id = frag.stream;
            let (mut method, mut path, mut status_code, mut ctx) = (None, None, None, None);
            for (k, v) in hdrs {
                match k.as_str() {
                    ":method" => method = Some(v),
                    ":path" => path = Some(v.split(['?', '#']).next().unwrap_or("/").to_owned()),
                    ":status" => status_code = v.parse::<u16>().ok(),
                    "traceparent" => ctx = http2::parse_traceparent(&v),
                    _ => {}
                }
            }
            if let (Some(method), Some(path)) = (method, path) {
                let is_server = l.dir == 'R';
                if (is_server && self.http_server) || (!is_server && self.http_client) {
                    if self.h2_pending.len() >= MAX_PENDING {
                        self.h2_pending.clear();
                    }
                    self.h2_pending.insert(
                        (is_server, stream_id),
                        Pending { is_server, wall_ns: l.wall_ns, ts: l.ts, method, path, proto: "2", ctx },
                    );
                }
            } else if let Some(code) = status_code {
                let is_server = l.dir == 'W';
                if let Some(p) = self.h2_pending.remove(&(is_server, stream_id)) {
                    completed.push((p, code));
                }
            }
        }
        for (p, code) in completed {
            out.push(self.build_span(p, l.ts, Some(code), None));
        }
    }

    fn dispatch(&mut self, line: http1::Line, out: &mut Vec<SpanRecord>) {
        self.last_ts = self.last_ts.max(line.ts);
        if !self.http_server && !self.http_client {
            return;
        }
        self.process_h1(&line, out);
        self.process_h2(&line, out);
    }

    /// Feed a single raw line; returns any newly completed spans immediately.
    pub fn push_line(&mut self, wall_ns: u128, raw: &str) -> Vec<SpanRecord> {
        let mut out = vec![];
        if let Some(rest) = raw.strip_prefix("CRASH ") {
            if let Ok(sig) = rest.trim().parse::<i32>() {
                self.crash_signal = Some(sig);
            }
            return out;
        }
        let Some(line) = http1::parse_line(raw, wall_ns) else { return out };
        if line.dir == 'R' {
            let body = line.payload.len().saturating_sub(15);
            if let Some(prev) = self.pending_r.remove(&line.conn) {
                let is_dup = prev.payload.len() == line.payload.len()
                    && line.ts.saturating_sub(prev.ts) < 500_000
                    && body >= 16
                    && prev.payload[..body] == line.payload[..body];
                if is_dup {
                    self.dispatch(line, &mut out);
                } else {
                    self.dispatch(prev, &mut out);
                    self.pending_r.insert(line.conn.clone(), line);
                }
            } else {
                if self.pending_r.len() >= MAX_CONNS {
                    self.pending_r.clear();
                }
                self.pending_r.insert(line.conn.clone(), line);
            }
        } else {
            let pending: Vec<_> = self.pending_r.drain().map(|(_, v)| v).collect();
            for p in pending {
                self.dispatch(p, &mut out);
            }
            self.dispatch(line, &mut out);
        }
        out
    }

    pub fn finish(&mut self) -> Vec<SpanRecord> {
        let mut out = vec![];
        let pending: Vec<_> = self.pending_r.drain().map(|(_, v)| v).collect();
        for p in pending {
            self.dispatch(p, &mut out);
        }
        out
    }

    /// Closes all still-open in-flight HTTP requests as ERROR crash spans.
    pub fn drain_in_flight_on_crash(&mut self, sig_name: &str) -> Vec<SpanRecord> {
        let mut out = self.finish();
        let end_ts = self.last_ts;
        let h1_c: Vec<_> = self.h1_by_conn.drain().map(|(_, v)| v).collect();
        let h1_fs: Vec<_> = self.h1_fifo_srv.drain(..).collect();
        let h1_fc: Vec<_> = self.h1_fifo_cli.drain(..).collect();
        let h2_p: Vec<_> = self.h2_pending.drain().map(|(_, v)| v).collect();
        for p in h1_c.into_iter().chain(h1_fs).chain(h1_fc).chain(h2_p) {
            out.push(self.build_span(p, end_ts, None, Some(sig_name)));
        }
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bounded_memory_over_many_requests() {
        let mut dec = LiveDecoder::new(true, "svc".into(), "preload_ssl_interpose".into(), false);
        let mut emitted = 0;
        for i in 0..2000u64 {
            let req = format!("R {} 1 0x1 32 GET /items/{i} HTTP/1.1\\x0d\\x0a\\x0d\\x0a", i * 10 + 1);
            let res = format!("W {} 1 0x1 18 HTTP/1.1 200 OK\\x0d\\x0a\\x0d\\x0a", i * 10 + 5);
            emitted += dec.push_line(i as u128, &req).len();
            emitted += dec.push_line(i as u128, &res).len();
        }
        emitted += dec.finish().len();
        assert_eq!(emitted, 2000);
        assert_eq!(dec.pending_count(), 0);
    }

    #[test]
    fn closes_in_flight_requests_as_error_on_crash() {
        let mut dec = LiveDecoder::new(true, "svc".into(), "preload_rustls_trampoline".into(), true);
        let r1 = "R 100 1 0xdec 32 GET /ok HTTP/1.1\\x0d\\x0a\\x0d\\x0a";
        let w1 = "W 150 1 0xenc 18 HTTP/1.1 200 OK\\x0d\\x0a\\x0d\\x0a";
        let r2 = "R 200 1 0xdec 35 GET /boom?token=SECRET HTTP/1.1\\x0d\\x0a\\x0d\\x0a";
        assert!(dec.push_line(100, r1).is_empty());
        let ok = dec.push_line(150, w1);
        assert_eq!(ok.len(), 1);
        assert_eq!(ok[0].status, "UNSET");
        assert!(dec.push_line(200, r2).is_empty());
        assert!(dec.push_line(210, "CRASH 6").is_empty());
        assert_eq!(dec.crash_signal(), Some(6));
        let crashed = dec.drain_in_flight_on_crash("SIGABRT");
        assert_eq!(crashed.len(), 1);
        assert_eq!(crashed[0].status, "ERROR");
        assert_eq!(crashed[0].outcome.as_deref(), Some("crash"));
        assert_eq!(crashed[0].attributes["url.path"], "/boom");
        assert_eq!(crashed[0].attributes["error.type"], "process_crash");
        assert_eq!(crashed[0].attributes["process.exit.signal"], "SIGABRT");
        assert!(!serde_json::to_string(&crashed).unwrap().contains("SECRET"));
    }

    #[test]
    fn reassembles_http2_headers_and_continuation_frames() {
        let frame = |kind: u8, flags: u8, stream: u32, payload: &[u8]| -> Vec<u8> {
            let len = payload.len();
            let mut f = vec![
                ((len >> 16) & 0xff) as u8, ((len >> 8) & 0xff) as u8, (len & 0xff) as u8,
                kind, flags,
                ((stream >> 24) & 0x7f) as u8, ((stream >> 16) & 0xff) as u8,
                ((stream >> 8) & 0xff) as u8, (stream & 0xff) as u8,
            ];
            f.extend_from_slice(payload);
            f
        };
        let to_esc = |b: &[u8]| -> String {
            b.iter().map(|c| format!("\\x{c:02x}")).collect()
        };
        // Split request headers across HEADERS (flags=0x01 END_STREAM, no END_HEADERS) + CONTINUATION (flags=0x04 END_HEADERS).
        let part1 = [0x82u8, 0x87]; // :method: GET, :scheme: https
        let mut part2 = vec![0x04u8, 10];
        part2.extend_from_slice(b"/cont/path");
        let mut r1 = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n".to_vec();
        r1.extend(frame(1, 0x01, 1, &part1));
        let r2 = frame(9, 0x04, 1, &part2);
        let w1 = frame(1, 0x05, 1, &[0x88]); // :status: 200

        let mut dec = LiveDecoder::new(true, "svc".into(), "preload_rustls_trampoline".into(), true);
        assert!(dec.push_line(10, &format!("R 10 1 0xdec {} {}", r1.len(), to_esc(&r1))).is_empty());
        assert!(dec.push_line(20, &format!("R 20 1 0xdec {} {}", r2.len(), to_esc(&r2))).is_empty());
        let sp = dec.push_line(30, &format!("W 30 1 0xenc {} {}", w1.len(), to_esc(&w1)));
        assert_eq!(sp.len(), 1);
        assert_eq!(sp[0].attributes["url.path"], "/cont/path");
        assert_eq!(sp[0].attributes["http.response.status_code"], 200);
        assert_eq!(sp[0].attributes["network.protocol.version"], "2");
        assert_eq!(dec.pending_count(), 0);
    }

    #[test]
    fn auto_detects_simultaneous_server_and_client_h1_and_h2() {
        let mut dec = LiveDecoder::new_auto("gateway".into(), "preload_rustls_trampoline".into(), true);
        // Incoming SERVER HTTP/1.1 request, while handling it the server makes an outgoing CLIENT HTTP/1.1 call!
        let mut spans = vec![];
        spans.extend(dec.push_line(1, "R 10 1 0xdec1 40 GET /api/orders HTTP/1.1\\x0d\\x0a\\x0d\\x0a"));
        spans.extend(dec.push_line(2, "W 20 1 0xenc2 40 GET /upstream/inv HTTP/1.1\\x0d\\x0a\\x0d\\x0a"));
        spans.extend(dec.push_line(3, "R 30 1 0xdec2 20 HTTP/1.1 200 OK\\x0d\\x0a\\x0d\\x0a"));
        spans.extend(dec.push_line(4, "W 40 1 0xenc1 22 HTTP/1.1 201 Created\\x0d\\x0a\\x0d\\x0a"));
        spans.extend(dec.finish());
        assert_eq!(spans.len(), 2);
        let cli = spans.iter().find(|s| s.kind == "CLIENT").unwrap();
        let srv = spans.iter().find(|s| s.kind == "SERVER").unwrap();
        assert_eq!(cli.attributes["url.path"], "/upstream/inv");
        assert_eq!(cli.attributes["http.response.status_code"], 200);
        assert_eq!(srv.attributes["url.path"], "/api/orders");
        assert_eq!(srv.attributes["http.response.status_code"], 201);
        assert_eq!(dec.pending_count(), 0);
    }
}
