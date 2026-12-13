use http::{HeaderMap, HeaderName, HeaderValue, Method, Uri, Version};
use rust_agent::{
    attributes::{self, Policy},
    context,
    span::{Kind, Outcome, Record, Recorder},
};
use std::{
    io::Write,
    sync::mpsc::Receiver,
    time::{Duration, Instant, SystemTime},
};
use url::Url;

const LIMIT: usize = 16384;
const NAMES: [&str; 4] = ["content-type", "content-length", "host", "traceparent"];

pub struct Event {
    pub kind: Kind,
    start: Instant,
    wall: SystemTime,
    pub elapsed: Duration,
    outcome: Outcome,
    method: Method,
    path_len: usize,
    // Only the path and selected fields enter the queue. Each field is
    // encoded as its index, 2-byte length and bytes, separated by direction.
    fields: Vec<u8>,
    response_offset: usize,
}
fn collect(out: &mut Vec<u8>, headers: &[httparse::Header<'_>], names: usize) {
    let mut counts = [0; 4];
    for h in headers {
        if let Some(i) = NAMES[..names]
            .iter()
            .position(|name| name.eq_ignore_ascii_case(h.name))
        {
            if i < 2 && (h.value.len() > 256 || counts[i] >= 4) {
                continue;
            }
            counts[i] += 1;
            out.push(i as u8);
            out.extend_from_slice(&(h.value.len() as u16).to_ne_bytes());
            out.extend_from_slice(h.value);
        }
    }
}
fn unpack(mut bytes: &[u8]) -> Option<HeaderMap> {
    let mut map = HeaderMap::new();
    while !bytes.is_empty() {
        let n = u16::from_ne_bytes([bytes[1], bytes[2]]) as usize;
        let name = HeaderName::from_static(NAMES[bytes[0] as usize]);
        map.append(name, HeaderValue::from_bytes(&bytes[3..3 + n]).ok()?);
        bytes = &bytes[3 + n..];
    }
    Some(map)
}

impl Event {
    pub fn diagnostic(&self) -> (&'static str, u64) {
        match self.outcome {
            Outcome::Response(code) => ("response", code.into()),
            Outcome::Failure(reason) => (reason, 0),
            Outcome::Dropped => ("dropped", 0),
        }
    }
    fn record(self, recorder: &Recorder, policy: &Policy) -> Option<Record> {
        let path = std::str::from_utf8(&self.fields[..self.path_len]).ok()?;
        let request = unpack(&self.fields[self.path_len..self.response_offset])?;
        let response = unpack(&self.fields[self.response_offset..])?;
        let (name, attrs) = match self.kind {
            Kind::Server => attributes::server(
                &self.method,
                &path.parse::<Uri>().ok()?,
                None,
                Version::HTTP_11,
                &request,
                policy,
            ),
            Kind::Client => {
                let host = request.get("host")?.to_str().ok()?;
                let url = Url::parse(&format!("http://{host}{path}")).ok()?;
                attributes::client(&self.method, &url, &request, policy)
            }
        };
        let parent = if self.kind == Kind::Server {
            context::extract(&request)
        } else {
            None
        };
        let mut span = recorder.start_at(self.kind, parent.as_ref(), self.start, self.wall);
        span.set_request(name, attrs);
        let response_attrs = if matches!(self.outcome, Outcome::Response(_)) {
            attributes::response(Some(Version::HTTP_11), &response, policy)
        } else {
            Default::default()
        };
        span.into_record(self.outcome, response_attrs, self.elapsed)
    }
}

pub fn export(rx: Receiver<Event>, service: &str) {
    let recorder = Recorder::new(service);
    let policy = Policy::default();
    let mut out = std::io::stderr();
    let mut line = Vec::with_capacity(4096);
    // Batch ready records only. Never wait for another request to flush.
    while let Ok(first) = rx.recv() {
        line.clear();
        for event in std::iter::once(first).chain(rx.try_iter().take(3)) {
            let Some(record) = event.record(&recorder, &policy) else {
                continue;
            };
            let offset = line.len();
            if serde_json::to_writer(&mut line, &record).is_ok() {
                line.push(b'\n');
            } else {
                line.truncate(offset)
            }
        }
        if out.write_all(&line).is_err() {
            break;
        }
    }
}

pub struct Exchange {
    pub kind: Kind,
    buf: Vec<u8>,
    start: Option<(Instant, SystemTime)>,
    waiting: bool,
    event: Option<Event>,
}

impl Exchange {
    pub fn new(kind: Kind) -> Self {
        Self {
            kind,
            buf: Vec::new(),
            start: None,
            waiting: false,
            event: None,
        }
    }
    pub fn active(&self) -> bool {
        self.event.is_some()
    }
    pub fn wants(&mut self, request: bool) -> bool {
        if request == self.waiting {
            return false;
        }
        if request && self.start.is_none() {
            self.start = Some((Instant::now(), SystemTime::now()))
        }
        true
    }
    pub fn feed(&mut self, data: &[u8]) -> bool {
        if self.buf.is_empty() {
            self.buf.reserve(384);
        }
        for &byte in data {
            self.buf.push(byte);
            if self.buf.len() == LIMIT
                || self.buf.ends_with(b"\r\n\r\n")
                || (self.buf.len() == 1 && !byte.is_ascii_alphabetic())
            {
                return true;
            }
        }
        false
    }
    pub fn parse(&mut self, request: bool, rate: f64) -> Result<Option<Event>, ()> {
        let result = if request {
            self.request(rate).map(|_| None)
        } else {
            self.response()
        };
        self.buf.fill(0);
        self.buf.clear();
        result.ok_or(())
    }
    fn request(&mut self, rate: f64) -> Option<()> {
        let mut raw = [httparse::EMPTY_HEADER; 96];
        let mut req = httparse::Request::new(&mut raw);
        if !req.parse(&self.buf).ok()?.is_complete() || req.version != Some(1) {
            return None;
        }
        let method = Method::from_bytes(req.method?.as_bytes()).ok()?;
        let path = req.path?;
        if !path.starts_with('/') || path.contains('#') || method == Method::CONNECT {
            return None;
        }
        let path = path.split_once('?').map_or(path, |p| p.0);
        let mut host = false;
        for h in req.headers.iter() {
            if h.name.eq_ignore_ascii_case("upgrade") || h.name.eq_ignore_ascii_case("expect") {
                return None;
            }
            if h.name.eq_ignore_ascii_case("host") {
                if host || h.value.contains(&b'@') {
                    return None;
                }
                std::str::from_utf8(h.value)
                    .ok()?
                    .parse::<http::uri::Authority>()
                    .ok()?;
                host = true;
            }
        }
        if !host {
            return None;
        }
        let (start, wall) = self.start.take()?;
        self.waiting = true;
        if rate < 1.0 && rand::random::<f64>() >= rate {
            return Some(());
        }
        let mut fields = Vec::with_capacity(path.len() + 192);
        fields.extend_from_slice(path.as_bytes());
        collect(
            &mut fields,
            req.headers,
            if self.kind == Kind::Server { 4 } else { 3 },
        );
        self.event = Some(Event {
            kind: self.kind,
            start,
            wall,
            elapsed: Duration::ZERO,
            outcome: Outcome::Dropped,
            method,
            path_len: path.len(),
            response_offset: fields.len(),
            fields,
        });
        Some(())
    }
    fn response(&mut self) -> Option<Option<Event>> {
        let mut raw = [httparse::EMPTY_HEADER; 96];
        let mut res = httparse::Response::new(&mut raw);
        if !res.parse(&self.buf).ok()?.is_complete() || res.version != Some(1) {
            return None;
        }
        let code = res.code?;
        if !(200..600).contains(&code) {
            return None;
        }
        if let Some(event) = &mut self.event {
            collect(&mut event.fields, res.headers, 2)
        }
        Some(self.end(Outcome::Response(code)))
    }
    pub fn end(&mut self, outcome: Outcome) -> Option<Event> {
        self.waiting = false;
        let mut event = self.event.take()?;
        event.outcome = outcome;
        event.elapsed = event.start.elapsed();
        Some(event)
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn fragmented_headers_and_keep_alive() {
        let mut rows = Vec::new();
        let mut x = Exchange::new(Kind::Server);
        for path in ["/v2/items/a%20b", "/other/slug-9"] {
            let req = format!(
                "POST {path}?private=SECRET HTTP/1.1\r\nHost: example.org\r\nAuthorization: SECRET\r\nContent-Length: 6\r\n\r\n"
            );
            let reply = "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nSet-Cookie: SECRET\r\n\r\n";
            for (request, head) in [(true, req.as_str()), (false, reply)] {
                for b in head.as_bytes().chunks(1) {
                    assert!(x.wants(request));
                    if x.feed(b) {
                        if let Some(event) = x.parse(request, 1.0).unwrap() {
                            assert!(!event.fields.windows(6).any(|s| s == b"SECRET"));
                            let elapsed = event.elapsed.as_nanos() as u64;
                            let row = event
                                .record(&Recorder::new("test"), &Policy::default())
                                .unwrap();
                            assert_eq!(row.duration_ns, elapsed);
                            rows.push(row);
                        }
                    }
                }
                assert!(!x.wants(request));
            }
        }

        assert_eq!(rows.len(), 2);
        assert_eq!(rows[0].attributes["url.path"], "/v2/items/a%20b");
        assert!(!serde_json::to_string(&rows).unwrap().contains("SECRET"));
    }

    #[test]
    fn reject_unsupported_or_oversized_input() {
        for input in [
            &b"\x16\x03\x01"[..],
            b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n",
            b"GET / HTTP/1.1\r\nHost: a\r\nHost: b\r\n\r\n",
            &vec![b'a'; LIMIT + 1],
        ] {
            let mut x = Exchange::new(Kind::Client);
            assert!(x.wants(true) && x.feed(input));
            assert!(x.parse(true, 1.0).is_err());
        }
    }

    #[test]
    fn sampling_keeps_message_boundaries() {
        let mut x = Exchange::new(Kind::Client);
        for rate in [0.0, 1.0, 0.0] {
            assert!(x.wants(true) && x.feed(b"GET / HTTP/1.1\r\nHost: a\r\n\r\n"));
            assert!(x.parse(true, rate).unwrap().is_none());
            assert!(x.wants(false) && x.feed(b"HTTP/1.1 200 OK\r\n\r\n"));
            assert_eq!(x.parse(false, rate).unwrap().is_some(), rate == 1.0);
        }
    }
}
