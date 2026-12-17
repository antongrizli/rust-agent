use crate::{
    config::Runtime,
    metrics::{Connection, Measurement, Stats},
};
use crate::{
    framing::Body,
    settings::{Sensor, Sensors},
};
use http::{HeaderMap, HeaderName, HeaderValue, Method, Uri, Version};
use rust_agent::{
    attributes::{self, Policy},
    context,
    span::{Attributes, Kind, Outcome, Record, Recorder},
};
use serde::{Serialize, Serializer, ser::SerializeMap};
use std::sync::atomic::{
    AtomicBool,
    Ordering::{Acquire, Relaxed},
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

#[derive(Default)]
struct Timing {
    request_headers: Duration,
    request_done: Option<Duration>,
    first_byte: Option<Duration>,
    response_headers: Option<Duration>,
    connect: Option<Duration>,
    observed: Option<Duration>,
    first_io: Option<Duration>,
    reused: bool,
}
pub struct Event {
    timing: Timing,
    lease: Option<crate::metrics::Fields>,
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
fn unpack(mut bytes: &[u8], names: &[String], map: &mut HeaderMap) -> Option<()> {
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
    Some(())
}

struct Builder {
    request: HeaderMap,
    response: HeaderMap,
    policy: Policy,
    routes: HashSet<String>,
}
impl Builder {
    fn new(s: &Sensor) -> Self {
        Self {
            request: HeaderMap::new(),
            response: HeaderMap::new(),
            policy: s.policy(),
            routes: HashSet::new(),
        }
    }
}
// Keep fixed numeric and endpoint fields out of the owned attribute tree.
struct WireAttrs {
    scheme: &'static str,
    base: Attributes,
    kind: Kind,
    timing: Timing,
    elapsed: Duration,
    request: Size,
    response: Size,
    endpoints: Endpoints,
}
impl Serialize for WireAttrs {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        let mut map = serializer.serialize_map(None)?;
        for (key, value) in &self.base {
            map.serialize_entry(key, value)?;
        }
        let t = &self.timing;
        for (key, time) in [
            ("agent.http.request_headers_ns", Some(t.request_headers)),
            ("agent.http.request_complete_ns", t.request_done),
            ("agent.http.ttfb_ns", t.first_byte),
            ("agent.http.response_headers_ns", t.response_headers),
            (
                "agent.http.response_body_ns",
                t.response_headers.and_then(|v| self.elapsed.checked_sub(v)),
            ),
            ("agent.tcp.connect_ns", t.connect),
            ("agent.tcp.connect_observed_ns", t.observed),
            ("agent.tcp.connect_to_first_io_ns", t.first_io),
        ] {
            if let Some(value) = time {
                map.serialize_entry(key, &(value.as_nanos() as u64))?;
            }
        }
        map.serialize_entry("agent.http.connection_reused", &t.reused)?;
        map.serialize_entry("network.protocol.name", "http")?;
        map.serialize_entry("network.transport", "tcp")?;
        // Server attributes already include the scheme.
        if self.kind == Kind::Client {
            map.serialize_entry("url.scheme", self.scheme)?;
        }
        if self.scheme == "https" {
            map.serialize_entry("agent.https.source", "configured_loopback_proxy")?;
        }
        for (wire, body, size) in [
            ("http.request.size", "http.request.body.size", &self.request),
            (
                "http.response.size",
                "http.response.body.size",
                &self.response,
            ),
        ] {
            if size.wire != 0 {
                map.serialize_entry(wire, &size.wire)?;
                map.serialize_entry(body, &size.body)?;
            }
        }
        if let Some(peer) = self.endpoints.peer {
            map.serialize_entry("network.peer.address", &peer.ip())?;
            map.serialize_entry("network.peer.port", &peer.port())?;
            map.serialize_entry("network.type", if peer.is_ipv4() { "ipv4" } else { "ipv6" })?;
            if self.kind == Kind::Server {
                map.serialize_entry("client.address", &peer.ip())?;
                map.serialize_entry("client.port", &peer.port())?;
            }
        }
        if let Some(local) = self.endpoints.local {
            map.serialize_entry("network.local.address", &local.ip())?;
            map.serialize_entry("network.local.port", &local.port())?;
        }
        map.end()
    }
}

impl Event {
    fn budget_ok(&mut self) -> bool {
        self.lease
            .as_mut()
            .is_none_or(|lease| lease.retain(self.fields.capacity()))
    }
    pub fn diagnostic(&self) -> (&'static str, u64) {
        match self.outcome {
            Outcome::Response(code) => ("response", code.into()),
            Outcome::Failure(reason) => (reason, 0),
            Outcome::Ok => ("ok", 0),
            Outcome::Dropped => ("dropped", 0),
        }
    }
    fn record(
        self,
        recorder: &Recorder,
        builder: &mut Builder,
        s: &Sensor,
    ) -> Option<Record<WireAttrs>> {
        let result = self.build_record(recorder, builder, s);
        // Release values even after malformed input, retain only the table capacity.
        builder.request.clear();
        builder.response.clear();
        result
    }
    fn build_record(
        self,
        recorder: &Recorder,
        builder: &mut Builder,
        s: &Sensor,
    ) -> Option<Record<WireAttrs>> {
        let policy = &builder.policy;
        let path = std::str::from_utf8(&self.fields[..self.path_len]).ok()?;
        let request = &mut builder.request;
        let response = &mut builder.response;
        unpack(
            &self.fields[self.path_len..self.response_offset],
            &policy.request_headers,
            request,
        )?;
        unpack(
            &self.fields[self.response_offset..],
            &policy.response_headers,
            response,
        )?;
        // A forwarding header alone never proves that the external leg used TLS.
        let endpoint = match self.kind {
            Kind::Server => self.endpoints.local,
            Kind::Client | Kind::Internal | Kind::Producer | Kind::Consumer => self.endpoints.peer,
        };
        let scheme = if !s.https_proxy_endpoints.is_empty()
            && self.endpoints.peer.is_some_and(|p| p.ip().is_loopback())
            && endpoint.is_some_and(|a| s.https_proxy_endpoints.contains(&a))
        {
            "https"
        } else {
            "http"
        };
        let (mut name, mut attrs) = match self.kind {
            Kind::Server => attributes::server_with_scheme(
                &self.method,
                &path.parse::<Uri>().ok()?,
                None,
                Version::HTTP_11,
                request,
                policy,
                scheme,
            ),
            Kind::Client | Kind::Internal | Kind::Producer | Kind::Consumer => {
                let host = request.get("host")?.to_str().ok()?;
                let url = Url::parse(&format!("{scheme}://{host}{path}")).ok()?;
                attributes::client(&self.method, &url, request, policy)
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
        if let Some(agent) = request.get("user-agent").and_then(|v| v.to_str().ok()) {
            attrs.insert("user_agent.original".into(), agent.into());
        }
        let parent = if self.kind == Kind::Server {
            context::extract(request)
        } else {
            None
        };
        let mut span = recorder.start_at(self.kind, parent.as_ref(), self.start, self.wall);
        if matches!(self.outcome, Outcome::Response(_)) {
            // SERVER already carries the request protocol version.
            let version = (self.kind == Kind::Client).then_some(Version::HTTP_11);
            attributes::extend_response(&mut attrs, version, response, policy);
        }
        span.set_request(name, attrs);
        Some(
            span.into_record(self.outcome, Attributes::new(), self.elapsed)?
                .map_attributes(|base| WireAttrs {
                    scheme,
                    base,
                    kind: self.kind,
                    timing: self.timing,
                    elapsed: self.elapsed,
                    request: self.request,
                    response: self.response,
                    endpoints: self.endpoints,
                }),
        )
    }
}

// Optional per-phase thread CPU sampling. No clock reads on the default path.
fn phase(clock: &mut Option<u64>, counter: &std::sync::atomic::AtomicU64) {
    if let Some(start) = *clock {
        *clock = crate::metrics::export_cpu();
        if let Some(end) = *clock {
            counter.fetch_add(end.saturating_sub(start), Relaxed);
        }
    }
}

pub fn export(
    rx: Receiver<Option<Event>>,
    service: &str,
    sensors: Arc<Sensors>,
    stats: &Stats,
    params: &Runtime,
    stopping: &AtomicBool,
    mut otlp: Option<span_export::OtlpHttpExporter>,
) {
    use span_export::SpanExporter;
    let mut spans = Vec::with_capacity(4);
    let recorder = Recorder::new(service);
    let mut builders = [Kind::Server, Kind::Client].map(|kind| Builder::new(sensors.get(kind)));
    let mut out = std::io::stderr();
    let mut line = Vec::with_capacity(4096);
    let interval = Duration::from_millis(params.metrics_interval_ms);
    let mut last = Instant::now();
    loop {
        let stop = stopping.load(Acquire);
        let drained = stop && stats.queued.load(Relaxed) == 0;
        if !interval.is_zero() && (drained || last.elapsed() >= interval) {
            let snapshot = stats.snapshot(service, params.queue_capacity, drained);
            if writeln!(out, "{snapshot}").is_err() {
                stats.write_errors.fetch_add(1, Relaxed);
            }
            last = Instant::now();
        }
        if drained {
            break;
        }
        let first = if interval.is_zero() {
            match rx.recv() {
                Ok(e) => e,
                Err(_) => break,
            }
        } else {
            match rx.recv_timeout(interval.saturating_sub(last.elapsed())) {
                Ok(e) => e,
                Err(std::sync::mpsc::RecvTimeoutError::Timeout) => continue,
                Err(_) => break,
            }
        };
        let Some(first) = first else { continue };
        line.clear();
        let mut batch = 0;
        let mut clock = if params.profile_export {
            crate::metrics::export_cpu()
        } else {
            None
        };
        for event in std::iter::once(first).chain(rx.try_iter().take(3).flatten()) {
            stats.queued.fetch_sub(1, Relaxed);
            let kind = event.kind;
            let builder = &mut builders[usize::from(kind == Kind::Client)];
            let result = {
                #[cfg(feature = "alloc-profile")]
                let _scope = crate::alloc_profile::Scope::enter(crate::alloc_profile::Phase::Build);
                event.record(&recorder, builder, sensors.get(kind))
            };
            let Some(record) = result else {
                stats.failed.fetch_add(1, Relaxed);
                continue;
            };
            phase(&mut clock, &stats.build_cpu);
            if otlp.is_some() {
                match span_export::SpanRecord::from_sensor(&record) {
                    Ok(span) => {
                        spans.push(span);
                        batch += 1;
                    }
                    Err(_) => {
                        stats.failed.fetch_add(1, Relaxed);
                    }
                }
                continue;
            }
            let offset = line.len();
            let encoded = {
                #[cfg(feature = "alloc-profile")]
                let _scope = crate::alloc_profile::Scope::enter(crate::alloc_profile::Phase::Json);
                serde_json::to_writer(&mut line, &record)
            };
            if encoded.is_ok() {
                line.push(b'\n');
                batch += 1
            } else {
                line.truncate(offset);
                stats.failed.fetch_add(1, Relaxed);
            }
            phase(&mut clock, &stats.json_cpu);
            drop(record);
            phase(&mut clock, &stats.drop_cpu);
        }
        if batch == 0 {
            continue;
        }
        let wall = params.profile_export.then(Instant::now);
        let result = if let Some(exporter) = &mut otlp {
            let result = exporter
                .export_batch(&spans)
                .map_err(|_| std::io::ErrorKind::Other);
            spans.clear();
            result
        } else {
            out.write_all(&line).map_err(|e| e.kind())
        };
        if let Some(start) = wall {
            stats
                .write_wall
                .fetch_add(start.elapsed().as_nanos() as u64, Relaxed);
            stats.writes.fetch_add(1, Relaxed);
            phase(&mut clock, &stats.write_cpu);
        }
        if result.is_err() {
            stats.failed.fetch_add(batch, Relaxed);
            let failures = stats.write_errors.fetch_add(1, Relaxed) + 1;
            if otlp.is_some() && failures.is_power_of_two() {
                let _ = writeln!(
                    out,
                    "rust-agent: OTLP trace export failed ({failures} batches)"
                );
            }
            std::thread::sleep(Duration::from_millis(10));
        } else {
            stats.exported.fetch_add(batch, Relaxed);
        }
    }
}

struct Pending {
    start: Instant,
    measurement: Option<Measurement>,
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
    // Borrow complete headers directly. Only fragmented headers need scratch storage.
    fn header<'a, 'b: 'a>(
        buf: &'a mut Vec<u8>,
        bytes: &mut &'b [u8],
    ) -> Result<Option<&'a [u8]>, ()> {
        const END: &[u8] = b"\r\n\r\n";
        if buf.is_empty() && bytes.first().is_some_and(|b| !b.is_ascii_alphabetic()) {
            return Err(());
        }
        let room = LIMIT - buf.len();
        let chunk = &bytes[..bytes.len().min(room)];
        // A delimiter straddling the boundary precedes any in the new chunk.
        let end = (1..=buf.len().min(3))
            .rev()
            .find(|&n| buf.ends_with(&END[..n]) && chunk.starts_with(&END[n..]))
            .map(|n| END.len() - n)
            .or_else(|| memchr::memmem::find(chunk, END).map(|pos| pos + END.len()));
        let Some(n) = end else {
            if chunk.len() == room {
                return Err(());
            }
            buf.extend_from_slice(chunk);
            *bytes = &[];
            return Ok(None);
        };
        let (head, rest) = bytes.split_at(n);
        *bytes = rest;
        if buf.is_empty() {
            return Ok(Some(head));
        }
        buf.extend_from_slice(head);
        Ok(Some(buf))
    }
    fn clear(&mut self) {
        self.buf.fill(0);
        self.buf.clear()
    }
}

pub struct Exchange {
    pub kind: Kind,
    pub endpoints: Endpoints,
    pub connection: Option<Connection>,
    pub connecting: Option<Instant>,
    pub connected: Option<Duration>,
    pub observed: Option<Duration>,
    pub first_io: Option<Duration>,
    pub metrics: bool,
    reused: bool,
    input: Stream,
    output: Stream,
    start: Option<(Instant, Option<SystemTime>)>,
    pending: VecDeque<Pending>,
}
impl Exchange {
    pub fn new(kind: Kind) -> Self {
        Self {
            kind,
            endpoints: Endpoints::default(),
            connection: None,
            connecting: None,
            connected: None,
            observed: None,
            first_io: None,
            metrics: false,
            reused: false,
            input: Stream::default(),
            output: Stream::default(),
            start: None,
            pending: VecDeque::new(),
        }
    }
    pub fn active(&self) -> bool {
        !self.pending.is_empty()
    }
    // One read may contain multiple requests, including sampled-out ones.
    pub fn resolve_pending_endpoints(&mut self, lookup: impl FnOnce() -> Endpoints) {
        let mut events = self.pending.iter_mut().filter_map(|p| p.event.as_mut());
        if let Some(first) = events.next() {
            self.endpoints = lookup();
            first.endpoints = self.endpoints;
            for e in events {
                e.endpoints = self.endpoints;
            }
        }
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
                if let Some(m) = &mut p.measurement {
                    if request {
                        m.request += payload
                    } else {
                        m.response += payload
                    }
                }
                if let Some(e) = &mut p.event {
                    if request && stream.body.done() {
                        e.timing.request_done = Some(e.start.elapsed());
                    }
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
                let start = Instant::now();
                let sampled = rate >= 1.0 || (rate > 0.0 && rand::random::<f64>() < rate);
                self.start = Some((start, sampled.then(SystemTime::now)))
            }
            if !request
                && stream.buf.is_empty()
                && let Some(p) = self.pending.front_mut()
                && (p
                    .event
                    .as_ref()
                    .is_some_and(|e| e.timing.first_byte.is_none())
                    || p.measurement.as_ref().is_some_and(|m| m.first.is_none()))
            {
                let elapsed = p.start.elapsed();
                if let Some(e) = &mut p.event {
                    e.timing.first_byte.get_or_insert(elapsed);
                }
                if let Some(m) = &mut p.measurement {
                    m.first.get_or_insert(elapsed);
                }
            }
            let Some(header) = Stream::header(&mut stream.buf, &mut data)? else {
                break;
            };
            if request {
                if self.pending.len() >= DEPTH {
                    return Err(());
                }
                let mut raw = [httparse::EMPTY_HEADER; 96];
                let mut r = httparse::Request::new(&mut raw);
                if !r.parse(header).map_err(|_| ())?.is_complete() || r.version != Some(1) {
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
                let excluded = s.exclude_paths.iter().any(|p| p == path);
                let measurement = if !excluded && self.metrics {
                    self.connection.as_ref().map(|c| Measurement::new(c, start))
                } else {
                    None
                };
                let reused = std::mem::replace(&mut self.reused, true);
                let mut event = if excluded {
                    log("excluded");
                    None
                } else if let Some(wall) = wall {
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
                    let elapsed = start.elapsed();
                    Some(Event {
                        lease: self.connection.as_ref().map(crate::metrics::Fields::new),
                        timing: Timing {
                            request_headers: elapsed,
                            request_done: stream.body.done().then_some(elapsed),
                            observed: if reused { None } else { self.observed },
                            connect: if reused { None } else { self.connected },
                            first_io: if reused { None } else { self.first_io },
                            reused,
                            ..Timing::default()
                        },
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
                            wire: header.len() as u64,
                            body: 0,
                        },
                        response: Size::default(),
                    })
                } else {
                    if let Some(c) = &self.connection {
                        c.stats().sampled_out.fetch_add(1, Relaxed);
                    }
                    log("sampled_out");
                    None
                };
                if let Some(e) = &mut event
                    && !e.budget_ok()
                {
                    event = None;
                    log("field_limit");
                }
                // Most connections have just one outstanding request. Keep
                // the allocation for keep-alive and grow only for pipelining.
                if self.pending.capacity() == 0 {
                    self.pending.reserve_exact(1);
                }
                self.pending.push_back(Pending {
                    start,
                    measurement,
                    head,
                    event,
                    status: None,
                });
                stream.clear();
            } else {
                let p = self.pending.front_mut().ok_or(())?;
                let mut raw = [httparse::EMPTY_HEADER; 96];
                let mut r = httparse::Response::new(&mut raw);
                if !r.parse(header).map_err(|_| ())?.is_complete() || r.version != Some(1) {
                    return Err(());
                }
                let code = r.code.ok_or(())?;
                if !(100..600).contains(&code) {
                    return Err(());
                }
                if let Some(e) = &mut p.event {
                    e.response.wire += header.len() as u64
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
                    e.timing.response_headers = Some(e.start.elapsed());
                    collect(&mut e.fields, r.headers, s, false, self.kind);
                    if !e.budget_ok() {
                        p.event = None;
                        log("field_limit");
                    }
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
        if let Some(m) = p.measurement {
            m.finish(Outcome::Response(code))
        }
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
        let outcome = if eof && self.kind == Kind::Client {
            Outcome::Failure("unexpected_eof")
        } else {
            Outcome::Dropped
        };
        self.abort(outcome, emit)
    }
    pub fn abort(&mut self, outcome: Outcome, mut emit: impl FnMut(Event)) {
        for p in self.pending.drain(..) {
            if let Some(m) = p.measurement {
                m.finish(outcome)
            }
            if let Some(mut e) = p.event {
                e.elapsed = e.start.elapsed();
                e.outcome = outcome;
                emit(e)
            }
        }
    }
}

#[cfg(test)]
mod tests;
