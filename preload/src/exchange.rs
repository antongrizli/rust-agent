use http::{HeaderMap, HeaderName, HeaderValue, Method, Uri, Version};
use rust_agent::{
    attributes::{self, Policy},
    context,
    span::{ActiveSpan, Kind, Outcome, Recorder},
};
use std::{
    io::Write,
    time::{Instant, SystemTime},
};
use url::Url;

const LIMIT: usize = 16384;
pub struct Config {
    recorder: Recorder,
    policy: Policy,
}

impl Config {
    pub fn load() -> Option<Self> {
        if std::env::var("RUST_AGENT_ENABLED").as_deref() != Ok("1") {
            return None;
        }
        let service =
            std::env::var("RUST_AGENT_SERVICE_NAME").unwrap_or_else(|_| "unknown_service".into());
        let (recorder, rx) = Recorder::bounded(&service, 2048);
        let stats = recorder.clone();
        std::thread::Builder::new()
            .name("rust-agent-json".into())
            .spawn(move || {
                let mut lost = 0;
                let mut out = std::io::stderr();
                for record in rx {
                    let total = stats.lost();
                    if lost != total {
                        let _ = writeln!(out, "rust-agent queue_lost={total}");
                        lost = total;
                    }
                    if let Ok(mut line) = serde_json::to_vec(&record) {
                        line.push(b'\n');
                        if out.write_all(&line).is_err() {
                            break;
                        }
                    }
                }
            })
            .ok()?;
        Some(Self {
            recorder,
            policy: Policy::default(),
        })
    }
}

// One request in flight per HTTP/1.1 connection. Do not retain bytes after CRLF CRLF.
pub struct Exchange {
    pub kind: Kind,
    buf: Vec<u8>,
    start: Option<(Instant, SystemTime)>,
    span: Option<ActiveSpan>,
}

fn headers(raw: &[httparse::Header<'_>]) -> Option<HeaderMap> {
    let mut map = HeaderMap::new();
    for h in raw {
        map.append(
            HeaderName::from_bytes(h.name.as_bytes()).ok()?,
            HeaderValue::from_bytes(h.value).ok()?,
        );
    }
    Some(map)
}

impl Exchange {
    pub fn new(kind: Kind) -> Self {
        Self {
            kind,
            buf: Vec::new(),
            start: None,
            span: None,
        }
    }
    pub fn wants(&mut self, request: bool) -> bool {
        if request != self.span.is_none() {
            return false;
        }
        if request && self.start.is_none() {
            self.start = Some((Instant::now(), SystemTime::now()))
        }
        true
    }
    pub fn feed(&mut self, data: &[u8]) -> bool {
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
    pub fn parse(&mut self, request: bool, cfg: &Config) -> bool {
        let ok = if request {
            self.request(cfg)
        } else {
            self.response(cfg)
        };
        self.buf.fill(0);
        self.buf.clear();
        ok.is_some()
    }
    fn request(&mut self, cfg: &Config) -> Option<()> {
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
        let uri = path.parse::<Uri>().ok()?;
        let h = headers(req.headers)?;
        if h.contains_key("upgrade")
            || h.contains_key("expect")
            || h.get_all("host").iter().count() != 1
        {
            return None;
        }
        let host = h.get("host")?.to_str().ok()?;
        host.parse::<http::uri::Authority>().ok()?;
        if host.contains('@') {
            return None;
        }
        let (name, attrs) = match self.kind {
            Kind::Server => {
                attributes::server(&method, &uri, None, Version::HTTP_11, &h, &cfg.policy)
            }
            Kind::Client => {
                let url = Url::parse(&format!("http://{host}{}", uri.path())).ok()?;
                attributes::client(&method, &url, &h, &cfg.policy)
            }
        };
        let parent = if self.kind == Kind::Server {
            context::extract(&h)
        } else {
            None
        };
        let (instant, wall) = self.start.take()?;
        let mut span = cfg
            .recorder
            .start_at(self.kind, parent.as_ref(), instant, wall);
        span.set_request(name, attrs);
        self.span = Some(span);
        Some(())
    }
    fn response(&mut self, cfg: &Config) -> Option<()> {
        let mut raw = [httparse::EMPTY_HEADER; 96];
        let mut res = httparse::Response::new(&mut raw);
        if !res.parse(&self.buf).ok()?.is_complete() || res.version != Some(1) {
            return None;
        }
        let code = res.code?;
        if !(200..600).contains(&code) {
            return None;
        }
        let attrs =
            attributes::response(Some(Version::HTTP_11), &headers(res.headers)?, &cfg.policy);
        self.span.take()?.finish(Outcome::Response(code), attrs);
        Some(())
    }
    pub fn end(&mut self, outcome: Outcome) {
        if let Some(span) = self.span.take() {
            span.finish(outcome, Default::default())
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    fn config() -> Config {
        Config {
            recorder: Recorder::new("test"),
            policy: Policy::default(),
        }
    }

    #[test]
    fn fragmented_headers_and_keep_alive() {
        let cfg = config();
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
                        assert!(x.parse(request, &cfg))
                    }
                }
                assert!(!x.wants(request));
            }
        }
        let rows = cfg.recorder.records();
        assert_eq!(rows.len(), 2);
        assert_eq!(rows[0].attributes["url.path"], "/v2/items/a%20b");
        assert!(!serde_json::to_string(&rows).unwrap().contains("SECRET"));
    }

    #[test]
    fn reject_unsupported_or_oversized_input() {
        let cfg = config();
        for input in [
            &b"\x16\x03\x01"[..],
            b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n",
            b"GET / HTTP/1.1\r\nHost: a\r\nHost: b\r\n\r\n",
            &vec![b'a'; LIMIT + 1],
        ] {
            let mut x = Exchange::new(Kind::Client);
            assert!(x.wants(true) && x.feed(input));
            assert!(!x.parse(true, &cfg));
        }
        assert!(cfg.recorder.records().is_empty());
    }
}
