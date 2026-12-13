use crate::{
    framing::Body,
    settings::{Sensor, Sensors},
};
use http::{HeaderMap, HeaderName, HeaderValue, Method, Uri, Version};
use rust_agent::{
    attributes::{self, Policy},
    context,
    span::{Kind, Outcome, Record, Recorder},
};
use std::{
    collections::{HashSet, VecDeque},
    io::Write,
    net::SocketAddr,
    sync::{Arc, mpsc::Receiver},
    time::{Duration, Instant, SystemTime},
};
use url::Url;

const LIMIT: usize = 16384;
const DEPTH: usize = 32;
#[derive(Clone, Copy, Default)]
pub struct Endpoints {
    pub local: Option<SocketAddr>,
    pub peer: Option<SocketAddr>,
}
#[derive(Default)]
struct Size {
    wire: u64,
    body: u64,
}

pub struct Event {
    pub kind: Kind,
    start: Instant,
    wall: SystemTime,
    pub elapsed: Duration,
    outcome: Outcome,
    method: Method,
    query_mask: u16,
    configured_route: bool,
    path_len: usize,
    fields: Vec<u8>,
    response_offset: usize,
    endpoints: Endpoints,
    request: Size,
    response: Size,
}

const INTERNAL: [&str; 3] = ["host", "traceparent", "tracestate"];
fn collect(
    out: &mut Vec<u8>,
    headers: &[httparse::Header<'_>],
    s: &Sensor,
    request: bool,
    kind: Kind,
) {
    let names = if request {
        &s.request_headers
    } else {
        &s.response_headers
    };
    let mut counts = [0; 16];
    for h in headers {
        let (index, value) = if request
            && let Some(i) = INTERNAL
                .iter()
                .position(|name| name.eq_ignore_ascii_case(h.name))
        {
            if i > 0 && kind == Kind::Client {
                continue;
            }
            (16 + i, h.value)
        } else if let Some(i) = names.iter().position(|n| n.eq_ignore_ascii_case(h.name)) {
            if h.value.len() > s.max_value_bytes || counts[i] >= s.max_values {
                continue;
            }
            counts[i] += 1;
            (
                i,
                if s.mask_headers.contains(&names[i]) {
                    &b"[REDACTED]"[..]
                } else {
                    h.value
                },
            )
        } else {
            continue;
        };
        out.push(index as u8);
        out.extend_from_slice(&(value.len() as u16).to_ne_bytes());
        out.extend_from_slice(value);
    }
}
fn unpack(mut bytes: &[u8], names: &[String]) -> Option<HeaderMap> {
    let mut map = HeaderMap::new();
    while !bytes.is_empty() {
        let n = u16::from_ne_bytes([bytes[1], bytes[2]]) as usize;
        let i = bytes[0] as usize;
        let name = if i >= 16 {
            HeaderName::from_static(INTERNAL[i - 16])
        } else {
            HeaderName::from_bytes(names.get(i)?.as_bytes()).ok()?
        };
        map.append(name, HeaderValue::from_bytes(&bytes[3..3 + n]).ok()?);
        bytes = &bytes[3 + n..];
    }
    Some(map)
}

struct Builder {
    policy: Policy,
    routes: HashSet<String>,
}
impl Builder {
    fn new(s: &Sensor) -> Self {
        Self {
            policy: s.policy(),
            routes: HashSet::new(),
        }
    }
}
impl Event {
    pub fn diagnostic(&self) -> (&'static str, u64) {
        match self.outcome {
            Outcome::Response(code) => ("response", code.into()),
            Outcome::Failure(reason) => (reason, 0),
            Outcome::Dropped => ("dropped", 0),
        }
    }
    fn record(self, recorder: &Recorder, builder: &mut Builder, s: &Sensor) -> Option<Record> {
        let policy = &builder.policy;
        let path = std::str::from_utf8(&self.fields[..self.path_len]).ok()?;
        let request = unpack(
            &self.fields[self.path_len..self.response_offset],
            &policy.request_headers,
        )?;
        let response = unpack(
            &self.fields[self.response_offset..],
            &policy.response_headers,
        )?;
        let (mut name, mut attrs) = match self.kind {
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
        if self.query_mask != 0 {
            let masked = s
                .query_keys
                .iter()
                .enumerate()
                .filter(|(i, _)| self.query_mask & (1 << i) != 0)
                .map(|(_, key)| format!("{key}=[REDACTED]"))
                .collect::<Vec<_>>()
                .join("&");
            attrs.insert("url.query".into(), masked.into());
        }
        if s.normalization.enabled && self.kind == Kind::Server {
            let route = if path.len() > 256 {
                "{other}"
            } else if builder.routes.contains(path) {
                path
            } else if builder.routes.len() < s.normalization.max_routes {
                builder.routes.insert(path.to_owned());
                path
            } else {
                "{other}"
            };
            name.push(' ');
            name.push_str(route);
            if self.configured_route && route == path {
                attrs.insert("http.route".into(), route.into());
            }
        }
        attrs.insert("network.protocol.name".into(), "http".into());
        attrs.insert("network.transport".into(), "tcp".into());
        attrs.insert("url.scheme".into(), "http".into());
        for (prefix, size) in [
            ("http.request", &self.request),
            ("http.response", &self.response),
        ] {
            if size.wire != 0 {
                attrs.insert(format!("{prefix}.size"), size.wire.into());
                attrs.insert(format!("{prefix}.body.size"), size.body.into());
            }
        }
        if let Some(peer) = self.endpoints.peer {
            attributes::add_peer(&mut attrs, peer);
            attrs.insert(
                "network.type".into(),
                if peer.is_ipv4() { "ipv4" } else { "ipv6" }.into(),
            );
            if self.kind == Kind::Server {
                attrs.insert("client.address".into(), peer.ip().to_string().into());
                attrs.insert("client.port".into(), peer.port().into());
            }
        }
        if let Some(local) = self.endpoints.local {
            attrs.insert(
                "network.local.address".into(),
                local.ip().to_string().into(),
            );
            attrs.insert("network.local.port".into(), local.port().into());
        }
        if let Some(agent) = request.get("user-agent").and_then(|v| v.to_str().ok()) {
            attrs.insert("user_agent.original".into(), agent.into());
        }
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

pub fn export(rx: Receiver<Event>, service: &str, sensors: Arc<Sensors>) {
    let recorder = Recorder::new(service);
    let mut builders = [Kind::Server, Kind::Client].map(|kind| Builder::new(sensors.get(kind)));
    let mut out = std::io::stderr();
    let mut line = Vec::with_capacity(4096);
    // Batch ready records only. Never wait for another request to flush.
    while let Ok(first) = rx.recv() {
        line.clear();
        for event in std::iter::once(first).chain(rx.try_iter().take(3)) {
            let kind = event.kind;
            let Some(record) = event.record(
                &recorder,
                &mut builders[usize::from(kind == Kind::Client)],
                sensors.get(kind),
            ) else {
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

struct Pending {
    head: bool,
    event: Option<Event>,
    status: Option<u16>,
}
#[derive(Default)]
struct Stream {
    buf: Vec<u8>,
    body: Body,
}
impl Stream {
    fn header(&mut self, bytes: &mut &[u8]) -> Result<bool, ()> {
        if self.buf.is_empty() {
            self.buf.reserve(384)
        }
        while let Some((&b, tail)) = bytes.split_first() {
            if self.buf.is_empty() && !b.is_ascii_alphabetic() {
                return Err(());
            }
            *bytes = tail;
            self.buf.push(b);
            if self.buf.ends_with(b"\r\n\r\n") {
                return Ok(true);
            }
            if self.buf.len() >= LIMIT {
                return Err(());
            }
        }
        Ok(false)
    }
    fn clear(&mut self) {
        self.buf.fill(0);
        self.buf.clear()
    }
}

pub struct Exchange {
    pub kind: Kind,
    pub endpoints: Endpoints,
    input: Stream,
    output: Stream,
    start: Option<(Instant, SystemTime)>,
    pending: VecDeque<Pending>,
}
impl Exchange {
    pub fn new(kind: Kind) -> Self {
        Self {
            kind,
            endpoints: Endpoints::default(),
            input: Stream::default(),
            output: Stream::default(),
            start: None,
            pending: VecDeque::new(),
        }
    }
    pub fn active(&self) -> bool {
        !self.pending.is_empty()
    }
    pub fn feed(
        &mut self,
        request: bool,
        mut data: &[u8],
        s: &Sensor,
        rate: f64,
        emit: &mut impl FnMut(Event),
        mut log: impl FnMut(&'static str),
    ) -> Result<(), ()> {
        while !data.is_empty() {
            let stream = if request {
                &mut self.input
            } else {
                &mut self.output
            };
            if !stream.body.done() {
                let before = data.len();
                let mut payload = 0;
                stream
                    .body
                    .consume(&mut stream.buf, &mut data, &mut payload)?;
                let p = if request {
                    self.pending.back_mut()
                } else {
                    self.pending.front_mut()
                }
                .ok_or(())?;
                if let Some(e) = &mut p.event {
                    let size = if request {
                        &mut e.request
                    } else {
                        &mut e.response
                    };
                    size.body += payload;
                    size.wire += (before - data.len()) as u64;
                }
                if !request && stream.body.done() {
                    self.finish(emit)?
                }
                continue;
            }
            if request && self.start.is_none() {
                self.start = Some((Instant::now(), SystemTime::now()))
            }
            if !stream.header(&mut data)? {
                break;
            }
            if request {
                if self.pending.len() >= DEPTH {
                    return Err(());
                }
                let mut raw = [httparse::EMPTY_HEADER; 96];
                let mut r = httparse::Request::new(&mut raw);
                if !r.parse(&stream.buf).map_err(|_| ())?.is_complete() || r.version != Some(1) {
                    return Err(());
                }
                let method = Method::from_bytes(r.method.ok_or(())?.as_bytes()).map_err(|_| ())?;
                let path = r.path.ok_or(())?;
                if !path.starts_with('/') || path.contains('#') || method == Method::CONNECT {
                    return Err(());
                }
                let (path, query) = path.split_once('?').unwrap_or((path, ""));
                let mut hosts = r
                    .headers
                    .iter()
                    .filter(|h| h.name.eq_ignore_ascii_case("host"));
                let host = hosts.next().ok_or(())?.value;
                if hosts.next().is_some() || host.contains(&b'@') {
                    return Err(());
                }
                std::str::from_utf8(host)
                    .map_err(|_| ())?
                    .parse::<http::uri::Authority>()
                    .map_err(|_| ())?;
                stream.body = Body::from_headers(r.headers, true)?;
                let (start, wall) = self.start.take().ok_or(())?;
                let head = method == Method::HEAD;
                let event = if s.exclude_paths.iter().any(|p| p == path) {
                    log("excluded");
                    None
                } else if rate < 1.0 && rand::random::<f64>() >= rate {
                    log("sampled_out");
                    None
                } else {
                    log("request");
                    let mut query_mask = 0u16;
                    if !s.query_keys.is_empty() {
                        for pair in query.split('&') {
                            let key = pair.split('=').next().unwrap_or("");
                            if let Some(i) = s.query_keys.iter().position(|k| k == key) {
                                query_mask |= 1 << i
                            }
                        }
                    }
                    let (path, configured_route) = s.normalization.path(path);
                    let mut fields = Vec::with_capacity(path.len() + 192);
                    fields.extend_from_slice(path.as_bytes());
                    collect(&mut fields, r.headers, s, true, self.kind);
                    Some(Event {
                        kind: self.kind,
                        start,
                        wall,
                        elapsed: Duration::ZERO,
                        outcome: Outcome::Dropped,
                        method,
                        query_mask,
                        configured_route,
                        path_len: path.len(),
                        response_offset: fields.len(),
                        fields,
                        endpoints: self.endpoints,
                        request: Size {
                            wire: stream.buf.len() as u64,
                            body: 0,
                        },
                        response: Size::default(),
                    })
                };
                self.pending.push_back(Pending {
                    head,
                    event,
                    status: None,
                });
                stream.clear();
            } else {
                let p = self.pending.front_mut().ok_or(())?;
                let mut raw = [httparse::EMPTY_HEADER; 96];
                let mut r = httparse::Response::new(&mut raw);
                if !r.parse(&stream.buf).map_err(|_| ())?.is_complete() || r.version != Some(1) {
                    return Err(());
                }
                let code = r.code.ok_or(())?;
                if !(100..600).contains(&code) {
                    return Err(());
                }
                if let Some(e) = &mut p.event {
                    e.response.wire += stream.buf.len() as u64
                }
                if code < 200 && code != 101 {
                    stream.clear();
                    continue;
                }
                p.status = Some(code);
                stream.body = if p.head || matches!(code, 101 | 204 | 304) {
                    Body::Done
                } else {
                    Body::from_headers(r.headers, false)?
                };
                if let Some(e) = &mut p.event {
                    collect(&mut e.fields, r.headers, s, false, self.kind)
                }
                stream.clear();
                if stream.body.done() {
                    self.finish(emit)?
                }
                if code == 101 {
                    return Err(());
                }
            }
        }
        Ok(())
    }
    fn finish(&mut self, emit: &mut impl FnMut(Event)) -> Result<(), ()> {
        let p = self.pending.pop_front().ok_or(())?;
        let code = p.status.ok_or(())?;
        if let Some(mut e) = p.event {
            e.elapsed = e.start.elapsed();
            e.outcome = Outcome::Response(code);
            emit(e)
        }
        // A final response before the upload completes makes further pairing ambiguous.
        if self.pending.is_empty() && !self.input.body.done() {
            return Err(());
        }
        Ok(())
    }
    pub fn end(&mut self, eof: bool, mut emit: impl FnMut(Event)) {
        if eof && matches!(self.output.body, Body::Close) {
            let _ = self.finish(&mut emit);
        }
        for p in self.pending.drain(..) {
            if let Some(mut e) = p.event {
                e.elapsed = e.start.elapsed();
                e.outcome = if eof && self.kind == Kind::Client {
                    Outcome::Failure("unexpected_eof")
                } else {
                    Outcome::Dropped
                };
                emit(e)
            }
        }
    }
}

#[cfg(test)]
mod tests;
