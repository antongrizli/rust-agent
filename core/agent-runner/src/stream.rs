//! Bounded-memory incremental HTTP/1.1 + HTTP/2 streaming decoder with crash span closing.
//! Never retains completed raw lines; caps in-flight state for long-running services.
use crate::decoders::tokio_events::{self, TokioCorrelator};
use crate::{amqp, cql, dns, http1, http2, http3, kafka, memcached, mongodb, mqtt, mysql, nats, tds, postgres, redis, runtime, semantic, sqlite, websocket};
use serde_json::json;
pub use span_export::SpanRecord;
use std::collections::{BTreeMap, HashMap, HashSet, VecDeque};
use std::sync::{Arc, Mutex};
use std::net::SocketAddr;

const MAX_PENDING: usize = 4096;
const MAX_CONNS: usize = 1024;
// Match the fd range cached by tls-preload so live peers survive socket churn.
const MAX_PEERS: usize = 4096;

fn otlp_path(method: &str, path: &str) -> bool {
    method == "POST" && matches!(path, "/v1/traces" | "/v1/logs" | "/v1/metrics")
}

fn otlp_media_type(value: &str) -> bool {
    let mime = value.split(';').next().unwrap_or("").trim();
    mime.eq_ignore_ascii_case("application/x-protobuf") ||
        mime.eq_ignore_ascii_case("application/json")
}

fn otlp_headers(buf: &[u8]) -> bool {
    buf.split(|&b| b == b'\n').take_while(|line| !line.is_empty() && *line != b"\r")
        .any(|line| std::str::from_utf8(line).ok().and_then(|v| v.split_once(':'))
            .is_some_and(|(key, value)| key.eq_ignore_ascii_case("content-type") && otlp_media_type(value)))
}

// Retain only incomplete propagation/media fields. Never buffer a request
// body or unrelated headers such as Authorization while waiting for the rest.
fn header_tail(buf: &[u8]) -> Option<Vec<u8>> {
    if buf.starts_with(b"\r\n") || buf.windows(4).any(|p| p == b"\r\n\r\n") {
        return None;
    }
    let tail = buf.rsplit(|&b| b == b'\n').next()?;
    let keep = tail.len() <= 128 && [b"traceparent:".as_slice(), b"content-type:"].iter()
        .any(|field| {
            let n = field.len().min(tail.len());
            tail[..n].eq_ignore_ascii_case(&field[..n])
        });
    Some(if keep { tail.to_vec() } else { Vec::new() })
}

#[path = "../../correlation/relay.rs"]
mod relay;

struct Pending {
    relay: relay::Relay,
    header_tail: Option<Vec<u8>>,
    sdk_write: bool,
    request_owner: Option<[u8; 16]>,
    native_covered: bool,
    is_server: bool,
    is_grpc: bool,
    http_status: Option<u16>,
    wall_ns: u128,
    ts: u64,
    method: String,
    path: String,
    proto: &'static str,
    conn_fd: Option<i32>,
    ctx: Option<(String, String, u8)>,
    parent_ctx: Option<(String, String, u8)>,
    assigned_server_ctx: Option<(String, String, Option<String>, u8)>,
    meta: http1::HttpMeta,
    grpc_req_frames: u32,
    grpc_res_frames: u32,
    grpc_message: Option<String>,
    is_plain: bool,
}

fn gen_id(rnd_seq: &mut u64, bytes: usize) -> String {
    // All decoders request either an 8-byte span ID or a 16-byte trace ID.
    let mut raw = [0u8; 16];
    let id = &mut raw[..bytes];
    if getrandom::getrandom(id).is_ok() && id.iter().any(|&b| b != 0) {
        const HEX: &[u8; 16] = b"0123456789abcdef";
        let mut encoded = String::with_capacity(bytes * 2);
        for &b in id.iter() {
            encoded.push(HEX[(b >> 4) as usize] as char);
            encoded.push(HEX[(b & 15) as usize] as char);
        }
        return encoded;
    }
    *rnd_seq = rnd_seq.wrapping_add(1).max(1);
    format!("{:0w$x}", *rnd_seq, w = bytes * 2)
}

#[path = "../../correlation/mod.rs"]
pub(crate) mod correlation;
#[path = "../../../sensors/http/grpc/mod.rs"]
mod grpc;
use grpc::{grpc_status_name, parse_grpc_path};

pub struct LiveDecoder {
    responses: crate::decoders::responses::Responses,
    response_parts: HashMap<(char, [u8; 16]), Vec<u8>>,
    tls_records: HashMap<(char, [u8; 16]), http1::Line>,
    startup: Option<HttpStartup>,
    background: HashMap<String, BackgroundTask>,
    cli_parent: Option<(String, String, u8)>,
    service: String,
    source: String,
    fifo_h1: bool,
    http_server: bool,
    http_client: bool,
    grpc_server: bool,
    grpc_client: bool,
    native_otel: bool,
    dns_enabled: bool,
    memcached_enabled: bool,
    panic_enabled: bool,
    traceparent_extract: bool,
    postgres_enabled: bool,
    pg: postgres::PgDecoder,
    redis_enabled: bool,
    redis: redis::RedisDecoder,
    mysql_enabled: bool,
    mysql: mysql::MysqlDecoder,
    nats_enabled: bool,
    nats: nats::NatsDecoder,
    nats_owners: HashMap<(String,String),(u64,String)>,
    kafka_enabled: bool,
    kafka: kafka::KafkaDecoder,
    rabbitmq_enabled: bool,
    amqp: amqp::AmqpDecoder,
    mongodb_enabled: bool,
    mongo: mongodb::MongoDecoder,
    mqtt: Option<mqtt::Decoder>,
    tds: Option<tds::Decoder>,
    cql_enabled: bool,
    cql: cql::CqlDecoder,
    websocket_enabled: bool,
    ws: websocket::WebSocketDecoder,
    sqlite_enabled: bool,
    sqlite: sqlite::SqliteDecoder,
    http3_enabled: bool,
    h3: http3::Http3Decoder,
    runtime: runtime::RuntimeDecoder,
    dns: dns::DnsDecoder,
    memcached: memcached::MemcachedDecoder,
    peers: HashMap<String, (String, u16)>,
    loopback: HashMap<String, (SocketAddr, SocketAddr)>,
    loopback_fd: HashMap<(SocketAddr, SocketAddr), String>,
    emitted_sdk: HashSet<(String, String)>,
    pending_r: HashMap<String, http1::Line>,
    h1_partial_req: HashMap<String, http1::Line>,
    h1_by_conn: HashMap<(bool, String), Pending>,
    h1_fifo_srv: VecDeque<Pending>,
    h1_fifo_cli: VecDeque<Pending>,
    h2_conns: HashSet<String>,
    h2_decoders: HashMap<(String, char), http2::Hpack>,
    h2_continuations: HashMap<(String, char, u32), Vec<u8>>,
    h2_pending: HashMap<(String, bool, u32), Pending>,
    last_ts: u64,
    crash_signal: Option<i32>,
    rnd_seq: u64,
    tokio_corr: Option<Arc<Mutex<TokioCorrelator>>>,
}

// Only emit a task root when the capture includes at least one completed
// child. The map is bounded and drained at normal or fatal process exit.
struct BackgroundTask {
    root: SpanRecord,
    observed: bool,
}

/// Opt-in launch interval for HTTP/1 services. Keep only the root after the
/// first request, since a poll or query may finish after serving has begun.
struct HttpStartup {
    root: SpanRecord,
    end: Option<u64>,
    has_children: bool,
    exported: bool,
}

impl HttpStartup {
    fn correlate(&mut self, spans: &mut [SpanRecord]) {
        for span in spans {
            if span.parent_span_id.is_some()
                || span.start_unix_ns < self.root.start_unix_ns
                || self.end.is_some_and(|end| span.start_unix_ns >= end)
            {
                continue;
            }
            let attrs = &span.attributes;
            if (span.kind == "CLIENT" && (attrs.contains_key("db.system")
                || attrs.contains_key("db.system.name") || attrs.contains_key("dns.question.name")))
                || (span.kind == "INTERNAL" && attrs.contains_key("agent.runtime.source"))
            {
                span.trace_id.clone_from(&self.root.trace_id);
                span.parent_span_id = Some(self.root.span_id.clone());
                self.has_children = true;
            }
        }
    }

    fn emit_if_ready(&mut self, out: &mut Vec<SpanRecord>) {
        if let Some(end) = self.end && self.has_children && !self.exported {
            self.root.duration_ns = end.saturating_sub(self.root.start_unix_ns);
            out.push(self.root.clone());
            self.exported = true;
        }
    }
}

/// One launch of a single-command client. Never record argv or prompt text.
pub fn cli_root(service: &str, start_unix_ns: u64) -> SpanRecord {
    launch_root(service, start_unix_ns, "cli.run")
}

fn launch_root(service: &str, start_unix_ns: u64, name: &str) -> SpanRecord {
    let mut seq = start_unix_ns;
    SpanRecord {
        service_name: service.into(),
        trace_id: gen_id(&mut seq, 16),
        span_id: gen_id(&mut seq, 8),
        parent_span_id: None,
        trace_flags: 1,
        kind: "CLIENT".into(),
        name: name.into(),
        start_unix_ns,
        duration_ns: 0,
        status: "UNSET".into(),
        outcome: None,
        attributes: Default::default(),
    }
}

impl LiveDecoder {
    pub fn with_http_startup(mut self, start: u64) -> Self {
        self.startup = Some(HttpStartup {
            root: launch_root(&self.service, start, "process.startup"),
            end: None,
            has_children: false,
            exported: false,
        });
        self
    }

    pub fn with_cli_root(mut self, root: Option<&SpanRecord>) -> Self {
        self.cli_parent = root.map(|r| (r.trace_id.clone(), r.span_id.clone(), r.trace_flags));
        self
    }

    /// Auto-detects SERVER and CLIENT spans per connection/stream direction.
    pub fn new_auto(service: String, source: String, fifo_h1: bool) -> Self {
        let pg = postgres::PgDecoder::new(service.clone(), source.clone());
        let redis = redis::RedisDecoder::new(service.clone(), source.clone());
        let mysql = mysql::MysqlDecoder::new(service.clone(), source.clone());
        let nats = nats::NatsDecoder::new(service.clone(), source.clone());
        let kafka = kafka::KafkaDecoder::new(service.clone(), source.clone());
        let amqp = amqp::AmqpDecoder::new(service.clone(), source.clone());
        let mongo = mongodb::MongoDecoder::new(service.clone(), source.clone());
        let mqtt = Some(mqtt::Decoder::new(service.clone()));
        let tds = Some(tds::Decoder::new(service.clone()));
        let cql = cql::CqlDecoder::new(service.clone(), source.clone());
        let ws = websocket::WebSocketDecoder::new(service.clone(), source.clone());
        let sqlite = sqlite::SqliteDecoder::new(service.clone(), source.clone());
        let h3 = http3::Http3Decoder::new(service.clone(), source.clone());
        let runtime = runtime::RuntimeDecoder::new(service.clone(), source.clone());
        let dns = dns::DnsDecoder::new(service.clone(), source.clone());
        let memcached = memcached::MemcachedDecoder::new(service.clone(), source.clone());
        Self {
            responses: Default::default(),
            response_parts: HashMap::new(),
            tls_records: HashMap::new(),
            startup: None,
            background: HashMap::new(),
            cli_parent: None,
            service,
            source,
            fifo_h1,
            http_server: true,
            http_client: true,
            grpc_server: true,
            grpc_client: true,
            native_otel: false,
            dns_enabled: true,
            memcached_enabled: true,
            panic_enabled: true,
            traceparent_extract: true,
            postgres_enabled: true,
            pg,
            redis_enabled: true,
            redis,
            mysql_enabled: true,
            mysql,
            nats_enabled: true,
            nats,
            nats_owners: HashMap::new(),
            kafka_enabled: true,
            kafka,
            rabbitmq_enabled: true,
            amqp,
            mongodb_enabled: true,
            mongo,
            mqtt, tds,
            cql_enabled: true,
            cql,
            websocket_enabled: true,
            ws,
            sqlite_enabled: true,
            sqlite,
            http3_enabled: true,
            h3,
            runtime,
            dns,
            memcached,
            peers: HashMap::new(),
            loopback: HashMap::new(),
            loopback_fd: HashMap::new(),
            emitted_sdk: HashSet::new(),
            pending_r: HashMap::new(),
            h1_partial_req: HashMap::new(),
            h1_by_conn: HashMap::new(),
            h1_fifo_srv: VecDeque::new(),
            h1_fifo_cli: VecDeque::new(),
            h2_conns: HashSet::new(),
            h2_decoders: HashMap::new(),
            h2_continuations: HashMap::new(),
            h2_pending: HashMap::new(),
            last_ts: 0,
            crash_signal: None,
            rnd_seq: 0,
            tokio_corr: None,
        }
    }

    #[cfg(test)]
    pub fn new(server: bool, service: String, source: String, fifo_h1: bool) -> Self {
        Self::new_auto(service, source, fifo_h1).with_sensors(server, !server, true)
    }

    pub fn with_auxiliary(mut self, dns: bool, memcached: bool, panic: bool) -> Self {
        self.dns_enabled = dns;
        self.memcached_enabled = memcached;
        self.panic_enabled = panic;
        self
    }

    pub fn with_native_otel(mut self, enabled: bool) -> Self {
        self.native_otel = enabled;
        self
    }

    pub fn with_sensors(mut self, http_server: bool, http_client: bool, traceparent_extract: bool) -> Self {
        self.http_server = http_server;
        self.http_client = http_client;
        self.grpc_server = http_server;
        self.grpc_client = http_client;
        self.traceparent_extract = traceparent_extract;
        self
    }

    pub fn with_grpc(mut self, server: bool, client: bool) -> Self {
        self.grpc_server = server;
        self.grpc_client = client;
        self
    }

    pub fn with_postgres(mut self, enabled: bool) -> Self {
        self.postgres_enabled = enabled;
        self
    }

    pub fn with_redis(mut self, enabled: bool) -> Self {
        self.redis_enabled = enabled;
        self
    }

    pub fn with_mysql(mut self, enabled: bool) -> Self {
        self.mysql_enabled = enabled;
        self
    }

    pub fn with_nats(mut self, enabled: bool) -> Self {
        self.nats_enabled = enabled;
        self
    }

    pub fn with_kafka(mut self, enabled: bool) -> Self {
        self.kafka_enabled = enabled;
        self
    }

    pub fn with_rabbitmq(mut self, enabled: bool) -> Self {
        self.rabbitmq_enabled = enabled;
        self
    }

    pub fn with_mongodb(mut self, enabled: bool) -> Self {
        self.mongodb_enabled = enabled;
        self
    }

    pub fn with_mqtt(mut self, enabled: bool) -> Self {
        self.mqtt = enabled.then(|| mqtt::Decoder::new(self.service.clone()));
        self
    }

    pub fn with_tds(mut self, enabled: bool) -> Self {
        self.tds = enabled.then(|| tds::Decoder::new(self.service.clone()));
        self
    }

    pub fn with_cql(mut self, enabled: bool) -> Self {
        self.cql_enabled = enabled;
        self
    }

    pub fn with_websocket(mut self, enabled: bool) -> Self {
        self.websocket_enabled = enabled;
        self
    }

    pub fn with_sqlite(mut self, enabled: bool) -> Self {
        self.sqlite_enabled = enabled;
        self
    }

    pub fn http3_stats(&self) -> Option<serde_json::Value> {
        self.http3_enabled.then(|| self.h3.stats())
    }

    pub fn with_http3_fallback_wait_ms(mut self, ms: u64) -> Self {
        self.h3.set_fallback_wait_ms(ms);
        self
    }

    pub fn with_http3(mut self, enabled: bool) -> Self {
        self.http3_enabled = enabled;
        self
    }

    #[allow(dead_code)]
    pub fn with_tokio_correlator(mut self, corr: Arc<Mutex<TokioCorrelator>>) -> Self {
        self.tokio_corr = Some(corr);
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
        gen_id(&mut self.rnd_seq, bytes)
    }

    fn build_span(
        &mut self,
        mut p: Pending,
        end_ts: u64,
        status_code: Option<u16>,
        grpc_status: Option<u16>,
        crash_sig: Option<&str>,
    ) -> SpanRecord {
        let (trace_id, span_id, parent_span_id, trace_flags) = self.http_context(&mut p);
        let mut attributes = BTreeMap::new();
        attributes.insert("agent.https.source".into(), json!(self.source));
        if p.relay.matched {
            attributes.insert("agent.correlation.source".into(), json!("chat_messages"));
        }
        attributes.insert("network.protocol.version".into(), json!(p.proto));
        if let Some(code) = status_code {
            attributes.insert("http.response.status_code".into(), json!(code));
        }

        let mut kind = if p.is_server { "SERVER" } else { "CLIENT" };
        let name = if p.is_grpc {
            attributes.insert("rpc.system".into(), json!("grpc"));
            attributes.insert("agent.http.duration_boundary".into(), json!("grpc_trailers"));
            if let Some(enc) = &p.meta.grpc_encoding
                && !enc.eq_ignore_ascii_case("identity")
            {
                attributes.insert("rpc.grpc.encoding".into(), json!(enc));
            }
            if let Some(msg) = &p.grpc_message
                && !msg.is_empty()
            {
                attributes.insert("rpc.grpc.message".into(), json!(msg));
            }
            if p.grpc_req_frames > 1 || p.grpc_res_frames > 1 {
                attributes.insert("rpc.grpc.streaming".into(), json!(true));
                attributes.insert("rpc.grpc.request.frames".into(), json!(p.grpc_req_frames));
                attributes.insert("rpc.grpc.response.frames".into(), json!(p.grpc_res_frames));
            }
            if let Some((svc, meth)) = parse_grpc_path(&p.path) {
                attributes.insert("rpc.service".into(), json!(svc));
                attributes.insert("rpc.method".into(), json!(meth));
                if let Some(enr) = semantic::enrich_grpc(svc, meth) {
                    for (k, v) in enr.attrs {
                        attributes.insert(k.into(), v);
                    }
                }
                format!("{svc}/{meth}")
            } else {
                attributes.insert("url.path".into(), json!(p.path));
                p.path.clone()
            }
        } else {
            attributes.insert(
                "agent.http.duration_boundary".into(),
                json!(if p.proto == "2" { "response_headers" } else { "response_write_or_read" }),
            );
            attributes.insert("http.request.method".into(), json!(p.method));
            attributes.insert("url.path".into(), json!(p.path));
            attributes.insert("url.scheme".into(), json!(if p.is_plain { "http" } else { "https" }));
            if !p.is_server && !(p.method == "POST" && crate::decoders::responses::endpoint(&p.path))
                && let Some(enr) = semantic::enrich_http_client(&p.method, &p.path, &p.meta)
            {
                for (k, v) in enr.attrs {
                    attributes.insert(k.into(), v);
                }
                if let Some(ko) = enr.kind_override {
                    kind = ko;
                }
                enr.span_name.unwrap_or(p.method)
            } else {
                p.method
            }
        };

        let (status, outcome) = if let Some(sig) = crash_sig {
            attributes.insert("error.type".into(), json!("process_crash"));
            attributes.insert("process.exit.signal".into(), json!(sig));
            ("ERROR".into(), Some("crash".into()))
        } else if p.is_grpc {
            let gcode = grpc_status.unwrap_or_else(|| if status_code.is_some_and(|c| c >= 400) { 2 } else { 0 });
            attributes.insert("rpc.grpc.status_code".into(), json!(gcode));
            let is_err = if p.is_server {
                matches!(gcode, 2 | 4 | 12 | 13 | 14 | 15) || status_code.is_some_and(|c| c >= 500)
            } else {
                gcode != 0 || status_code.is_some_and(|c| c >= 400)
            };
            if is_err {
                attributes.insert("error.type".into(), json!(grpc_status_name(gcode)));
                ("ERROR".into(), Some("grpc_error".into()))
            } else {
                ("UNSET".into(), Some("response".into()))
            }
        } else {
            let clickhouse = attributes.get("db.system").and_then(|v| v.as_str()) == Some("clickhouse");
            let err = status_code.is_some_and(|c| c >= 500 || (clickhouse && c >= 400));
            if clickhouse && let Some(code) = status_code.filter(|c| *c >= 400) {
                attributes.insert("error.type".into(), json!(code.to_string()));
            }
            (if err { "ERROR" } else { "UNSET" }.into(), Some("response".into()))
        };
        SpanRecord {
            service_name: self.service.clone(),
            trace_id,
            span_id,
            parent_span_id,
            trace_flags,
            kind: kind.into(),
            name,
            start_unix_ns: p.wall_ns as u64,
            duration_ns: end_ts.saturating_sub(p.ts),
            status,
            outcome,
            attributes,
        }
    }

    // Actix/awc injects the SDK client ID without attaching it. The
    // synchronous write still runs under the local SDK server context.
    fn process_h1(&mut self, l: &http1::Line, out: &mut Vec<SpanRecord>, sdk_write: bool, request_owner: Option<[u8; 16]>) {
        // Plain sockets retain the same key in both directions even when
        // rustls hooks on other connections need the FIFO fallback.
        let fifo = self.fifo_h1 && !l.conn.starts_with("fd:") && !l.conn.starts_with("0x10000");
        // Reassemble HTTP/1.1 request lines split across two read() calls
        // (e.g. hyper_util::server::conn::auto 24-byte peek cutting off "POST /v1/auth/login HTTP").
        let merged_storage;
        let l = if l.dir == 'R' {
            if let Some(mut prev) = self.h1_partial_req.remove(&l.conn) {
                prev.payload.extend_from_slice(&l.payload);
                if prev.payload.len() < 4096
                    && !prev.payload.contains(&b'\n')
                    && http1::request(&prev.payload).is_none()
                {
                    self.h1_partial_req.insert(l.conn.clone(), prev);
                    return;
                }
                merged_storage = prev;
                &merged_storage
            } else if l.payload.len() <= 64
                && http1::is_request_prefix(&l.payload)
                && http1::request(&l.payload).is_none()
            {
                if self.h1_partial_req.len() >= MAX_CONNS {
                    self.h1_partial_req.clear();
                }
                self.h1_partial_req.insert(l.conn.clone(), l.clone());
                return;
            } else {
                l
            }
        } else {
            l
        };
        if let Some((method, path)) = http1::request(&l.payload) {
            let is_server = l.dir == 'R';
            if (is_server && !self.http_server) || (!is_server && !self.http_client) {
                return;
            }
            if is_server && let Some(startup) = &mut self.startup {
                startup.end.get_or_insert(l.wall_ns as u64);
            }
            let conn_fd = tokio_events::parse_conn_fd(&l.conn);
            let ctx = http1::traceparent(&l.payload);
            let mut parent_ctx = if is_server { None } else { l.parent_ctx.clone() };
            let mut assigned_server_ctx = if is_server
                && let Some((in_t, in_s, in_f)) = &l.parent_ctx
            {
                if self.traceparent_extract
                    && let Some((wt, ws, wf)) = &ctx
                {
                    Some((wt.clone(), in_s.clone(), Some(ws.clone()), *wf))
                } else {
                    Some((in_t.clone(), in_s.clone(), None, *in_f))
                }
            } else {
                None
            };
            if let Some(corr) = self.tokio_corr.clone() {
                if is_server {
                    let pre = assigned_server_ctx.clone().unwrap_or_else(|| {
                        if self.traceparent_extract
                            && let Some((t, s, f)) = &ctx
                        {
                            (t.clone(), self.next_id(8), Some(s.clone()), *f)
                        } else {
                            (self.next_id(16), self.next_id(8), None, 1)
                        }
                    });
                    if let Some(fd) = conn_fd
                        && let Ok(mut c) = corr.lock()
                    {
                        c.register_server(fd, &path, (pre.0.clone(), pre.1.clone(), pre.3));
                    }
                    assigned_server_ctx = Some(pre);
                } else if parent_ctx.is_none()
                    && let Some(fd) = conn_fd
                    && let Ok(mut c) = corr.lock()
                {
                    parent_ctx = c.resolve_client(fd, &path);
                }
            }
            let native_covered = self.native_otel && !is_server &&
                ((otlp_path(&method, &path) && otlp_headers(&l.payload))
                 || (sdk_write && self.native_http_pair(&l.parent_ctx, &ctx, request_owner)));
            let chat = !fifo && self.cli_parent.is_none() && method == "POST" && path.ends_with("/chat/completions");
            if chat && is_server && assigned_server_ctx.is_none() {
                let wire = ctx.as_ref().filter(|_| self.traceparent_extract);
                assigned_server_ctx = Some(match wire {
                    Some((trace, parent, flags)) => (trace.clone(), self.next_id(8), Some(parent.clone()), *flags),
                    None => (self.next_id(16), self.next_id(8), None, 1),
                });
            }
            let item = Pending {
                relay: if chat { relay::Relay::new(&l.payload) } else { Default::default() },
                header_tail: header_tail(&l.payload),
                sdk_write,
                request_owner,
                native_covered,
                is_server,
                is_grpc: false,
                http_status: None,
                wall_ns: l.wall_ns,
                ts: l.ts,
                method,
                path,
                proto: "1.1",
                conn_fd,
                ctx,
                parent_ctx,
                assigned_server_ctx,
                meta: if is_server {
                    http1::HttpMeta::default()
                } else {
                    http1::extract_meta(&l.payload)
                },
                grpc_req_frames: 0,
                grpc_res_frames: 0,
                grpc_message: None,
                is_plain: l.conn.starts_with("0x10000") || l.conn.starts_with("fd:"),
            };
            if fifo {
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
                if chat && !is_server { self.bind_relay(&l.conn); }
            }
        } else if let Some(code) = http1::status(&l.payload) {
            if (100..200).contains(&code) && code != 101 {
                return;
            }
            let is_server = l.dir == 'W';
            let p = if fifo {
                let q = if is_server { &mut self.h1_fifo_srv } else { &mut self.h1_fifo_cli };
                q.pop_front()
            } else {
                self.h1_by_conn.remove(&(is_server, l.conn.clone()))
            };
            if let Some(p) = p {
                if self.covered_by_native(&p) { return; }
                let sp = self.build_span(p, l.ts, Some(code), None, None);
                if self.emitted_sdk.is_empty() || !self.emitted_sdk.contains(&(sp.trace_id.clone(), sp.span_id.clone())) {
                    out.push(sp);
                }
            }
        } else {
            let server = l.dir == 'R';
            let target = if fifo {
                if server { self.h1_fifo_srv.back_mut() } else { self.h1_fifo_cli.back_mut() }
            } else {
                self.h1_by_conn.get_mut(&(server, l.conn.clone()))
            };
            let Some(p) = target else { return };
            let relay = !server && p.relay.pending();
            p.relay.feed(&l.payload);
            let Some(mut buf) = p.header_tail.take() else {
                if relay { self.bind_relay(&l.conn); }
                return;
            };
            buf.extend_from_slice(&l.payload);
            p.header_tail = header_tail(&buf);
            if self.native_otel && !server && otlp_path(&p.method, &p.path) && otlp_headers(&buf) {
                p.native_covered = true;
            }
            if (!server || self.traceparent_extract) && p.ctx.is_none()
                && let Some((t, id, f)) = http1::traceparent(&buf)
            {
                p.ctx = Some((t.clone(), id.clone(), f));
                if let Some((_, assigned, _, _)) = &p.assigned_server_ctx {
                    p.assigned_server_ctx = Some((t, assigned.clone(), Some(id), f));
                }
                if !server && p.sdk_write && self.native_otel {
                    let (parent, wire, owner) = (p.parent_ctx.clone(), p.ctx.clone(), p.request_owner);
                    if self.native_http_pair(&parent, &wire, owner) {
                        let client = if fifo { self.h1_fifo_cli.back_mut() }
                            else { self.h1_by_conn.get_mut(&(false, l.conn.clone())) };
                        if let Some(client) = client { client.native_covered = true; }
                    }
                }
            }
            if relay { self.bind_relay(&l.conn); }
        }
    }

    fn process_h2(&mut self, l: &http1::Line, out: &mut Vec<SpanRecord>, bound: &mut bool) {
        if !self.h2_conns.contains(&l.conn) {
            if !http2::looks_like_h2_record(&l.payload) {
                return;
            }
            if self.h2_conns.len() >= MAX_CONNS {
                self.h2_conns.clear();
                self.h2_decoders.clear();
            }
            self.h2_conns.insert(l.conn.clone());
        }
        // Plain sockets and OpenSSL share a key across directions. Rustls
        // encryption and decryption hooks can report unrelated key addresses.
        let conn = if self.fifo_h1 && !l.conn.starts_with("fd:") && !l.conn.starts_with("0x10000") {
            ""
        } else {
            l.conn.as_str()
        };
        let key_for = |server, stream| (conn.to_owned(), server, stream);
        let data_frames = http2::extract_data_frames(&l.payload);
        let frags = http2::extract_header_fragments(&l.payload);
        if frags.is_empty() && data_frames.is_empty() {
            return;
        }
        // Apply DATA frames for already-open streams first (covers DATA + trailing HEADERS in one packet),
        // and remember any unmatched DATA frames to apply after new request HEADERS are inserted
        // (covers request HEADERS + DATA in one packet).
        let mut deferred_data: Vec<u32> = vec![];
        for df in data_frames {
            let mut matched = false;
            if l.dir == 'R' {
                if let Some(p) = self.h2_pending.get_mut(&key_for(true, df.stream))
                    && p.is_grpc
                {
                    p.grpc_req_frames = p.grpc_req_frames.saturating_add(1);
                    matched = true;
                }
                if let Some(p) = self.h2_pending.get_mut(&key_for(false, df.stream))
                    && p.is_grpc
                {
                    p.grpc_res_frames = p.grpc_res_frames.saturating_add(1);
                    matched = true;
                }
            } else {
                if let Some(p) = self.h2_pending.get_mut(&key_for(true, df.stream))
                    && p.is_grpc
                {
                    p.grpc_res_frames = p.grpc_res_frames.saturating_add(1);
                    matched = true;
                }
                if let Some(p) = self.h2_pending.get_mut(&key_for(false, df.stream))
                    && p.is_grpc
                {
                    p.grpc_req_frames = p.grpc_req_frames.saturating_add(1);
                    matched = true;
                }
            }
            if !matched {
                deferred_data.push(df.stream);
            }
        }
        if frags.is_empty() {
            return;
        }
        let dec = self
            .h2_decoders
            .entry((l.conn.clone(), l.dir))
            .or_insert_with(http2::Hpack::new);
        let mut completed: Vec<(Pending, Option<u16>, Option<u16>)> = vec![];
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
            let (mut is_grpc, mut grpc_status, mut grpc_message) = (false, None, None);
            let mut otlp_type = false;
            let mut meta = http1::HttpMeta::default();
            for (k, v) in hdrs {
                match k.as_str() {
                    ":method" => method = Some(v),
                    ":path" => {
                        if let Some((_, q)) = v.split_once('?') {
                            let q = q.split('#').next().unwrap_or("");
                            if !q.is_empty() {
                                meta.query = Some(q.chars().take(512).collect());
                            }
                        }
                        path = Some(v.split(['?', '#']).next().unwrap_or("/").to_owned());
                    }
                    ":authority" | "host" => meta.host = Some(v.chars().take(256).collect()),
                    "user-agent" => meta.user_agent = Some(v.chars().take(256).collect()),
                    "x-amz-target" => meta.amz_target = Some(v.chars().take(256).collect()),
                    "authorization" => {
                        if let Some(sig) = http1::parse_aws_sigv4(&v) {
                            meta.aws_sigv4 = Some(sig);
                        }
                    }
                    "x-clickhouse-database" => {
                        meta.clickhouse_db = Some(v.chars().take(128).collect());
                        meta.has_clickhouse_hdr = true;
                    }
                    "x-clickhouse-format" => {
                        meta.clickhouse_format = Some(v.chars().take(64).collect());
                        meta.has_clickhouse_hdr = true;
                    }
                    "grpc-encoding" => meta.grpc_encoding = Some(v.chars().take(64).collect()),
                    ":status" => status_code = v.parse::<u16>().ok(),
                    "traceparent" => ctx = http2::parse_traceparent(&v),
                    "content-type" => {
                        otlp_type = otlp_media_type(&v);
                        if v.to_ascii_lowercase().starts_with("application/grpc") {
                            is_grpc = true;
                        }
                    }
                    "grpc-status" => grpc_status = v.trim().parse::<u16>().ok(),
                    "grpc-message" => {
                        let decoded = semantic::percent_decode(v.trim(), false, 256);
                        if !decoded.is_empty() {
                            grpc_message = Some(decoded);
                        }
                    }
                    other if other.starts_with("x-clickhouse-") => meta.has_clickhouse_hdr = true,
                    _ => {}
                }
            }
            if let (Some(method), Some(path)) = (method, path) {
                let is_server = l.dir == 'R';
                let enabled = match (is_grpc, is_server) {
                    (true, true) => self.grpc_server,
                    (true, false) => self.grpc_client,
                    (false, true) => self.http_server,
                    (false, false) => self.http_client,
                };
                if enabled {
                    if self.h2_pending.len() >= MAX_PENDING {
                        self.h2_pending.clear();
                    }
                    let conn_fd = tokio_events::parse_conn_fd(&l.conn);
                    let mut parent_ctx = if is_server { None } else { l.parent_ctx.clone() };
                    // On h2c loopback, both sides can be observed without changing
                    // a vectored write. Match a live stream on the exact reverse
                    // socket pair. Never override an explicit W3C context.
                    if is_server && is_grpc && ctx.is_none() && self.traceparent_extract
                        && let Some(&(local, remote)) = self.loopback.get(&l.conn)
                        && let Some(client_fd) = self.loopback_fd.get(&(remote, local))
                        && let Some(client) = self.h2_pending.get_mut(&(client_fd.clone(), false, stream_id))
                        && client.is_grpc && client.path == path && client.method == method
                        && client.ts <= l.ts && client.ctx.is_none()
                    {
                        let (tid, flags) = client.parent_ctx.as_ref()
                            .map(|(tid, _, flags)| (tid.clone(), *flags))
                            .unwrap_or_else(|| (gen_id(&mut self.rnd_seq, 16), 1));
                        ctx = Some((tid, gen_id(&mut self.rnd_seq, 8), flags));
                        client.ctx = ctx.clone();
                    }
                    // The preload scanner can bind the first traceparent in
                    // this read. Never reuse that ID for another stream.
                    let mut assigned_server_ctx = match (&l.parent_ctx, &ctx) {
                        (Some((t, id, _)), Some((wt, parent, flags)))
                            if is_server && *bound && self.traceparent_extract && t == wt && id != parent =>
                        {
                            *bound = false;
                            Some((t.clone(), id.clone(), Some(parent.clone()), *flags))
                        }
                        _ => None,
                    };
                    if let Some(corr) = self.tokio_corr.clone() {
                        if is_server {
                            let pre = assigned_server_ctx.unwrap_or_else(|| {
                                if self.traceparent_extract
                                    && let Some((t, s, f)) = &ctx
                                {
                                    (t.clone(), gen_id(&mut self.rnd_seq, 8), Some(s.clone()), *f)
                                } else {
                                    (gen_id(&mut self.rnd_seq, 16), gen_id(&mut self.rnd_seq, 8), None, 1)
                                }
                            });
                            if let Some(fd) = conn_fd
                                && let Ok(mut c) = corr.lock()
                            {
                                c.register_server(fd, &path, (pre.0.clone(), pre.1.clone(), pre.3));
                            }
                            assigned_server_ctx = Some(pre);
                        } else if parent_ctx.is_none()
                            && let Some(fd) = conn_fd
                            && let Ok(mut c) = corr.lock()
                        {
                            parent_ctx = c.resolve_client(fd, &path);
                        }
                    }
                    self.h2_pending.insert(
                        key_for(is_server, stream_id),
                        Pending {
                            relay: Default::default(),
                            header_tail: None,
                            sdk_write: false,
                            request_owner: None,
                            native_covered: !is_server && otlp_type && otlp_path(&method, &path),
                            is_server,
                            is_grpc,
                            http_status: None,
                            wall_ns: l.wall_ns,
                            ts: l.ts,
                            method,
                            path,
                            proto: "2",
                            conn_fd,
                            ctx,
                            parent_ctx,
                            assigned_server_ctx,
                            meta,
                            grpc_req_frames: 0,
                            grpc_res_frames: 0,
                            grpc_message: None,
                            is_plain: l.conn.starts_with("0x10000") || l.conn.starts_with("fd:"),
                        },
                    );
                }
            } else if status_code.is_some() || grpc_status.is_some() {
                let is_server = l.dir == 'W';
                let finish_grpc = self
                    .h2_pending
                    .get(&key_for(is_server, stream_id))
                    .is_some_and(|p| p.is_grpc);
                if finish_grpc {
                    if let Some(p) = self.h2_pending.get_mut(&key_for(is_server, stream_id)) {
                        if let Some(code) = status_code {
                            p.http_status = Some(code);
                        }
                        if let Some(msg) = grpc_message {
                            p.grpc_message = Some(msg);
                        }
                    }
                    if grpc_status.is_some() || frag.end_stream {
                        if let Some(p) = self.h2_pending.remove(&key_for(is_server, stream_id)) {
                            let hcode = p.http_status.or(status_code);
                            completed.push((p, hcode, grpc_status));
                        }
                    }
                } else if let Some(code) = status_code
                    && let Some(p) = self.h2_pending.remove(&key_for(is_server, stream_id))
                {
                    completed.push((p, Some(code), None));
                }
            }
        }
        for stream_id in deferred_data {
            let is_server = l.dir == 'R';
            if let Some(p) = self.h2_pending.get_mut(&key_for(is_server, stream_id))
                && p.is_grpc
            {
                p.grpc_req_frames = p.grpc_req_frames.saturating_add(1);
            }
        }
        for (p, code, gcode) in completed {
            if self.covered_by_native(&p) { continue; }
            let sp = self.build_span(p, l.ts, code, gcode, None);
            if self.emitted_sdk.is_empty() || !self.emitted_sdk.contains(&(sp.trace_id.clone(), sp.span_id.clone())) {
                out.push(sp);
            }
        }
    }

    fn dispatch(&mut self, line: http1::Line, out: &mut Vec<SpanRecord>) {
        let size = line.payload.len();
        self.dispatch_record(line, size, out);
    }

    fn dispatch_record(&mut self, mut line: http1::Line, mut size: usize, out: &mut Vec<SpanRecord>) {
        // A task token is local to the capture, never a remote traceparent.
        // Leave initialization to process.startup until the first request.
        if line.dir == 'T' {
            let Some(n) = line.payload.len().checked_sub(16) else { return };
            let Ok(id) = std::str::from_utf8(&line.payload[n..]) else { return };
            if !id.bytes().all(|b| b.is_ascii_hexdigit()) || id == "0000000000000000" { return; }
            if line.parent_ctx.is_none() && self.startup.as_ref().is_none_or(|s| s.end.is_some())
                && (self.background.len() < MAX_CONNS || self.background.contains_key(id))
            {
                let task = self.background.entry(id.to_owned()).or_insert_with(|| {
                    let mut span = launch_root(&self.service, line.wall_ns as u64, "tokio.background_task");
                    span.span_id = id.to_owned();
                    BackgroundTask { root: span, observed: false }
                });
                let root = &task.root;
                line.parent_ctx = Some((root.trace_id.clone(), root.span_id.clone(), root.trace_flags));
            }
            line.payload.truncate(n);
            size = n;
            line.dir = 'W';
        }
        // TL1 marker 3 appends the provisional inbound span ID to the
        // captured bytes. Remove it before any protocol decoder runs.
        let request_owner = if line.dir == 'P' {
            let Some(n) = line.payload.len().checked_sub(16) else { return };
            let id: [u8; 16] = line.payload[n..].try_into().unwrap();
            line.payload.truncate(n);
            Some(id)
        } else { None };
        let sdk_write = matches!(line.dir, 'N' | 'P');
        if sdk_write { line.dir = 'W'; }
        let mut bound = line.dir == 'B';
        if bound {
            line.dir = 'R';
        }
        self.last_ts = self.last_ts.max(line.ts);
        if line.dir == 'W'
            && let Some(rest) = line.payload.strip_prefix(b"PEER ")
        {
            let text = String::from_utf8_lossy(rest);
            let mut parts = text.split_whitespace();
            if let (Some(addr), Some(port)) = (parts.next(), parts.next().and_then(|p| p.parse::<u16>().ok())) {
                if self.peers.len() >= MAX_PEERS && !self.peers.contains_key(&line.conn) {
                    self.peers.clear();
                    self.loopback.clear();
                    self.loopback_fd.clear();
                }
                if let Some(old) = self.loopback.remove(&line.conn)
                    && self.loopback_fd.get(&old) == Some(&line.conn)
                {
                    self.loopback_fd.remove(&old);
                }
                if let (Ok(remote), Some(local), Some(local_port)) = (
                    addr.parse::<std::net::IpAddr>(),
                    parts.next().and_then(|v| v.parse::<std::net::IpAddr>().ok()),
                    parts.next().and_then(|v| v.parse::<u16>().ok()),
                ) && remote.is_loopback() && local.is_loopback() && local_port != 0 && port != 0 {
                    let endpoints = (SocketAddr::new(local, local_port), SocketAddr::new(remote, port));
                    self.loopback.insert(line.conn.clone(), endpoints);
                    self.loopback_fd.insert(endpoints, line.conn.clone());
                }
                self.peers.insert(line.conn, (addr.to_owned(), port));
            }
            return;
        }
        if line.conn == crate::decoders::lmdb::CHANNEL {
            if line.parent_ctx.is_none() {
                line.parent_ctx.clone_from(&self.cli_parent);
            }
            crate::decoders::lmdb::process(&line, &self.service, out, &mut |n| gen_id(&mut self.rnd_seq, n));
            return;
        }
        let start_out = out.len();
        if self.http_server || self.http_client {
            self.process_h1(&line, out, sdk_write, request_owner);
        }
        if self.http_server || self.http_client || self.grpc_server || self.grpc_client {
            self.process_h2(&line, out, &mut bound);
        }
        if self.postgres_enabled
            || self.redis_enabled
            || self.mysql_enabled
            || self.nats_enabled
            || self.kafka_enabled
            || self.rabbitmq_enabled
            || self.mongodb_enabled
            || self.cql_enabled
            || self.websocket_enabled
            || self.sqlite_enabled
            || self.http3_enabled
        {
            let mut rnd_seq = self.rnd_seq;
            let mut next_id = |bytes| gen_id(&mut rnd_seq, bytes);
            if self.postgres_enabled {
                self.pg.process(&line, out, &mut next_id);
            }
            if self.redis_enabled {
                self.redis.process(&line, out, &mut next_id);
            }
            if self.mysql_enabled {
                self.mysql.process(&line, out, &mut next_id);
            }
            if self.nats_enabled {
                let start=out.len();
                self.nats.process_with_binding(&line, out, &mut next_id, &mut bound);
                if line.dir=='W' && !self.nats_owners.is_empty() {
                    for span in &mut out[start..] {
                        let key=(span.trace_id.clone(),span.span_id.clone());
                        if let Some((ts,parent))=self.nats_owners.remove(&key)
                            && line.ts.saturating_sub(ts)<5_000_000_000 {
                            span.parent_span_id=Some(parent);
                        }
                    }
                }
            }
            if self.kafka_enabled {
                self.kafka.process_with_binding(&line, out, &mut next_id, &mut bound);
            }
            if self.rabbitmq_enabled {
                self.amqp.process_with_binding(&line, out, &mut next_id, &mut bound);
            }
            if self.mongodb_enabled {
                self.mongo.process(&line, out, &mut next_id);
            }
            if self.cql_enabled {
                self.cql.process(&line, out, &mut next_id);
            }
            if self.websocket_enabled {
                self.ws.process(&line, out, &mut next_id);
                if let Some(upgrade) = out[start_out..].iter().find(|sp| {
                    sp.attributes.get("http.response.status_code").and_then(|v| v.as_u64()) == Some(101)
                }) {
                    self.ws.bind_upgrade(&line.conn, upgrade);
                }
            }

            if self.http3_enabled {
                self.h3.process(&line, out, &mut next_id);
            }
            // Background lookups and runtime events can precede the first request.
            // Never replace an actual task binding or infer ownership from timing.
            if line.parent_ctx.is_none() && (matches!(line.conn.as_str(), "0x2" | "0x3") || line.payload.starts_with(b"SQLI ")) {
                line.parent_ctx.clone_from(&self.cli_parent);
            }
            if self.sqlite_enabled { self.sqlite.process(&line, out, &mut next_id); }
            if self.panic_enabled || !line.payload.starts_with(b"PANC ") {
                self.runtime.process(&line, out, &mut next_id);
            }
            if self.dns_enabled { self.dns.process(&line, out, &mut next_id); }
            if self.memcached_enabled { self.memcached.process(&line, out, &mut next_id); }
            self.rnd_seq = rnd_seq;
        }
        if self.http_client {
            let http = out[start_out..].iter().find(|s| s.kind == "CLIENT" &&
                s.attributes.get("url.path").and_then(|v| v.as_str()).is_some_and(crate::decoders::responses::endpoint) &&
                s.attributes.contains_key("http.response.status_code")).cloned();
            self.responses.process(&line, size, http.as_ref(), out, &mut || gen_id(&mut self.rnd_seq, 8));
        }
        if let Some((addr, port)) = self.peers.get(&line.conn) {
            for sp in &mut out[start_out..] {
                if sp.kind == "CLIENT" || sp.kind == "PRODUCER" {
                    sp.attributes.entry("server.address".into()).or_insert_with(|| json!(addr));
                    sp.attributes.entry("server.port".into()).or_insert_with(|| json!(*port));
                }
            }
        }
        self.observe_background(&out[start_out..]);
        if let Some(startup) = &mut self.startup {
            if startup.end.is_none() {
                startup.root.duration_ns = startup.root.duration_ns.max(
                    (line.wall_ns as u64).saturating_sub(startup.root.start_unix_ns));
            }
            startup.correlate(&mut out[start_out..]);
            startup.emit_if_ready(out);
        }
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
        if let Some(rest) = raw.strip_prefix("SPAN ") {
            if let Some(mut rec) = SpanRecord::from_json_line(rest) {
                crate::genai::normalize(&mut rec.attributes);
                if rec.service_name.is_empty() {
                    rec.service_name = self.service.clone();
                }
                if self.emitted_sdk.len() >= MAX_PENDING {
                    self.emitted_sdk.clear();
                }
                self.emitted_sdk.insert((rec.trace_id.clone(), rec.span_id.clone()));
                out.push(rec);
            }
            return out;
        }
        let Some(line) = http1::parse_line(raw, wall_ns) else { return out };
        self.push_parsed_into(line, &mut out);
        out
    }

    /// Feed a pre-parsed `http1::Line` (e.g. from binary `TLS1` framing) without string decoding.
    pub fn push_parsed_line(&mut self, line: http1::Line) -> Vec<SpanRecord> {
        let mut out = vec![];
        self.push_parsed_into(line, &mut out);
        out
    }

    // AES-GCM sees different key objects in the two directions. Match the
    // ciphertext prefix to the socket record instead of using global FIFO.
    // The wire event arrives first on read and last on write.
    fn tls_record(&mut self, line: http1::Line, out: &mut Vec<SpanRecord>) {
        const BLOCK: &str = "0x544c530000000000";
        let Some(tag) = line.payload.get(..16) else { return };
        let key = (line.dir, <[u8; 16]>::try_from(tag).unwrap());
        if (line.dir == 'W') == (line.conn == BLOCK) {
            if self.tls_records.len() >= MAX_CONNS { self.tls_records.clear(); }
            self.tls_records.insert(key, line);
            return;
        }
        let Some(other) = self.tls_records.remove(&key) else { return };
        let (wire, mut plain) = if line.conn == BLOCK { (other, line) } else { (line, other) };
        if wire.payload.len() != 18 || wire.ts.abs_diff(plain.ts) > 30_000_000_000 { return; }
        // TLS 1.3 AES-GCM, unpadded application data: tag + inner type.
        let len = u16::from_be_bytes([wire.payload[16], wire.payload[17]]) as usize;
        if !(18..=16401).contains(&len) { return; }
        let size = len - 17;
        plain.payload.drain(..16);
        if let Some(mut prefix) = self.response_parts.remove(&key) {
            prefix.extend_from_slice(&plain.payload);
            plain.payload = prefix;
        }
        plain.payload.truncate(size);
        self.last_ts = self.last_ts.max(plain.ts);
        plain.conn = wire.conn;
        let frame = self.websocket_enabled && self.ws.tls_record(&plain, size, out, &mut |n| gen_id(&mut self.rnd_seq, n));
        if !frame && (http1::request(&plain.payload).is_some() || http1::status(&plain.payload).is_some()) {
            self.dispatch_record(plain, size, out);
        } else if self.http_client {
            self.responses.process(&plain, size, None, out, &mut || gen_id(&mut self.rnd_seq, 8));
        }
    }

    /// Append completed spans to a caller-owned buffer for reuse between events.
    pub fn push_parsed_into(&mut self, line: http1::Line, out: &mut Vec<SpanRecord>) {
        if line.conn == "0x544c540000000000" {
            if let Some(tag) = line.payload.get(..16) {
                let key = <[u8; 16]>::try_from(tag).unwrap();
                if line.dir == 'W' || self.tls_records.contains_key(&('R', key)) {
                    if self.response_parts.len() >= 64 { self.response_parts.clear(); }
                    let data = self.response_parts.entry((line.dir, key)).or_default();
                    if data.len() + line.payload.len() - 16 <= 16384 {
                        data.extend_from_slice(&line.payload[16..]);
                    }
                }
            }
            return;
        }
        if line.conn.len() == 18 && (line.conn == "0x544c530000000000" || line.conn.starts_with("0x544c57")) {
            self.tls_record(line, out);
            return;
        }
        // Static rustls may encrypt publications from multiple tasks together.
        // Consume the local ownership event by exact generated wire ID.
        if line.conn=="0x4e41000000000001" && line.dir=='W' {
            if self.nats_enabled && line.payload.len()==16 && line.payload.iter().all(u8::is_ascii_hexdigit)
                && let Some((tid,parent,_))=line.parent_ctx {
                if self.nats_owners.len()>=MAX_PENDING {
                    self.nats_owners.retain(|_,(ts,_)|line.ts.saturating_sub(*ts)<5_000_000_000);
                }
                if self.nats_owners.len()<MAX_PENDING {
                    self.nats_owners.insert((tid,String::from_utf8_lossy(&line.payload).into_owned()),(line.ts,parent));
                }
            }
            return;
        }
        if line.conn == "0x4b46000000000001" && line.dir=='W' {
            if self.kafka_enabled { self.kafka.bind_owner(&line); }
            return;
        }
        // Dedicated sensor keys keep binary fragments out of HTTP deduplication
        // and prevent other protocol classifiers from interpreting row data.
        if line.conn == "0x544c540000000000" {
            if let Some(tag) = line.payload.get(..16) {
                let key = <[u8; 16]>::try_from(tag).unwrap();
                if line.dir == 'W' || self.tls_records.contains_key(&('R', key)) {
                    if self.response_parts.len() >= 64 { self.response_parts.clear(); }
                    let data = self.response_parts.entry((line.dir, key)).or_default();
                    if data.len() + line.payload.len() - 16 <= 16384 {
                        data.extend_from_slice(&line.payload[16..]);
                    }
                }
            }
            return;
        }
        if line.conn.len() == 18 && (line.conn.starts_with("0x4d51") || line.conn.starts_with("0x4d35") || line.conn.starts_with("0x5444")) {
            self.flush_pending_reads(out);
            self.last_ts = self.last_ts.max(line.ts);
            let mut next = |bytes| gen_id(&mut self.rnd_seq, bytes);
            if line.conn.starts_with("0x4d51") || line.conn.starts_with("0x4d35") {
                if let Some(d) = &mut self.mqtt { d.process(&line, out, &mut next); }
            } else if let Some(d) = &mut self.tds { d.process(&line, out, &mut next); }
            return;
        }
        // QUIC packets carry directional CIDs and must be applied in
        // capture order, before a subsequent packet uses a newly issued ID.
        if matches!(line.conn.as_str(), "0x7" | "0x8") {
            if self.http3_enabled {
                if line.conn == "0x8" {
                    // A server-side request may still be in the read deduplication queue.
                    self.flush_pending_reads(out);
                }
                self.last_ts = self.last_ts.max(line.ts);
                self.h3.process(&line, out, &mut |n| gen_id(&mut self.rnd_seq, n));
            }
            return;
        }
        // An SSE terminal event must reach the watcher before the process exits.
        if line.dir == 'R' && self.responses.reading_chat(&line.conn) {
            self.dispatch(line, out);
            return;
        }
        if matches!(line.dir, 'R' | 'B') {
            let body = line.payload.len().saturating_sub(15);
            if let Some(prev) = self.pending_r.remove(&line.conn) {
                // Consecutive NATS deliveries may be byte-identical, including
                // the producer traceparent. Each delivery gets its own span.
                let delivery = self.nats_enabled &&
                    (line.payload.starts_with(b"HMSG ") || line.payload.starts_with(b"MSG "));
                let is_dup = !delivery && prev.payload.len() == line.payload.len()
                    && line.ts.saturating_sub(prev.ts) < 500_000
                    && body >= 16
                    && prev.payload[..body] == line.payload[..body];
                if is_dup {
                    self.dispatch(line, out);
                } else {
                    self.dispatch(prev, out);
                    self.pending_r.insert(line.conn.clone(), line);
                }
            } else {
                if self.pending_r.len() >= MAX_CONNS {
                    self.pending_r.clear();
                }
                self.pending_r.insert(line.conn.clone(), line);
            }
        } else {
            self.flush_pending_reads(out);
            self.dispatch(line, out);
        }
    }

    fn flush_pending_reads(&mut self, out: &mut Vec<SpanRecord>) {
        if self.pending_r.is_empty() {
            return;
        }
        // Dispatch does not buffer reads. Keep the table capacity for the next burst.
        let mut pending = std::mem::take(&mut self.pending_r);
        for (_, line) in pending.drain() {
            self.dispatch(line, out);
        }
        self.pending_r = pending;
    }

    pub fn command_host_missing(&self) -> bool {
        self.responses.command_host_missing
    }

    pub fn set_commands(&mut self, commands: crate::decoders::responses::commands::Commands, root: &SpanRecord, end: u64) {
        self.responses.executions = Some((commands, root.clone(), end));
    }

    // Replies can complete on another poll. Use the context saved at write
    // time and cover exactly the observed work, including overlapping calls.
    fn observe_background(&mut self, spans: &[SpanRecord]) {
        if self.background.is_empty() { return; }
        for span in spans {
            if let Some(parent) = &span.parent_span_id
                && let Some(task) = self.background.get_mut(parent)
                && task.root.trace_id == span.trace_id
            {
                let root = &mut task.root;
                let mut end = span.start_unix_ns.saturating_add(span.duration_ns);
                if task.observed {
                    end = end.max(root.start_unix_ns.saturating_add(root.duration_ns));
                }
                task.observed = true;
                root.start_unix_ns = root.start_unix_ns.min(span.start_unix_ns);
                root.duration_ns = end - root.start_unix_ns;
            }
        }
    }

    fn drain_background(&mut self, out: &mut Vec<SpanRecord>) {
        self.observe_background(out);
        out.extend(self.background.drain().filter_map(|(_, task)| task.observed.then_some(task.root)));
    }

    pub fn finish(&mut self) -> Vec<SpanRecord> {
        let mut out = self.finish_capture(None);
        self.drain_background(&mut out);
        out
    }

    fn finish_capture(&mut self, signal: Option<&str>) -> Vec<SpanRecord> {
        let mut out = vec![];
        self.tls_records.clear();
        self.response_parts.clear();
        self.flush_pending_reads(&mut out);
        if let Some(mut startup) = self.startup.take() && startup.end.is_none() {
            startup.end = Some(startup.root.start_unix_ns + startup.root.duration_ns);
            if signal.is_some() {
                startup.root.status = "ERROR".into();
            }
            startup.emit_if_ready(&mut out);
        }
        self.responses.drain(self.last_ts, if signal.is_some() { "process_crash" } else { "truncated" },
            &mut out, &mut || gen_id(&mut self.rnd_seq, 8));
        self.h3.drain(signal, self.last_ts, &mut out, &mut |n| gen_id(&mut self.rnd_seq, n));
        out
    }

    /// Closes all still-open in-flight HTTP requests as ERROR crash spans.
    pub fn drain_in_flight_on_crash(&mut self, sig_name: &str) -> Vec<SpanRecord> {
        let mut out = self.finish_capture(Some(sig_name));
        let end_ts = self.last_ts;
        let mut next = |bytes| gen_id(&mut self.rnd_seq, bytes);
        if let Some(d) = &mut self.mqtt { d.crash(end_ts, sig_name, &mut out, &mut next); }
        if let Some(d) = &mut self.tds { d.crash(end_ts, sig_name, &mut out, &mut next); }
        let h1_c: Vec<_> = self.h1_by_conn.drain().map(|(_, v)| v).collect();
        let h1_fs: Vec<_> = self.h1_fifo_srv.drain(..).collect();
        let h1_fc: Vec<_> = self.h1_fifo_cli.drain(..).collect();
        let h2_p: Vec<_> = self.h2_pending.drain().map(|(_, v)| v).collect();
        for p in h1_c.into_iter().chain(h1_fs).chain(h1_fc).chain(h2_p) {
            if self.covered_by_native(&p) { continue; }
            out.push(self.build_span(p, end_ts, None, None, Some(sig_name)));
        }
        if self.postgres_enabled || self.redis_enabled || self.mysql_enabled || self.mongodb_enabled || self.cql_enabled || self.kafka_enabled {
            let mut rnd_seq = self.rnd_seq;
            let mut next_id = |bytes| gen_id(&mut rnd_seq, bytes);
            if self.kafka_enabled {
                self.kafka.drain_on_crash(end_ts, sig_name, &mut out, &mut next_id);
            }
            if self.postgres_enabled {
                self.pg.drain_on_crash(end_ts, sig_name, &mut out, &mut next_id);
            }
            if self.redis_enabled {
                self.redis.drain_on_crash(end_ts, sig_name, &mut out, &mut next_id);
            }
            if self.mysql_enabled {
                self.mysql.drain_on_crash(end_ts, sig_name, &mut out, &mut next_id);
            }
            if self.mongodb_enabled {
                self.mongo.finish_crash(end_ts, sig_name, &mut out, &mut next_id);
            }
            if self.cql_enabled {
                self.cql.finish_crash(end_ts, sig_name, &mut out, &mut next_id);
            }
            self.rnd_seq = rnd_seq;
        }
        self.drain_background(&mut out);
        out
    }
}

/// Read one binary `TLS1` frame (`\x1eTL1` + 28B header + optional 48B ctx + raw payload).
pub fn read_tls1_frame(r: &mut impl std::io::Read, wall_ns: u128) -> std::io::Result<Option<http1::Line>> {
    let mut hdr = [0u8; 32];
    r.read_exact(&mut hdr)?;
    if &hdr[..4] != b"\x1eTL1" {
        return Err(std::io::Error::new(std::io::ErrorKind::InvalidData, "bad TLS1 magic"));
    }
    let dir = hdr[4] as char;
    let has_ctx = hdr[5] != 0;
    let flags = hdr[6] & 0x01;
    let ts = u64::from_le_bytes(hdr[8..16].try_into().unwrap());
    let key = u64::from_le_bytes(hdr[16..24].try_into().unwrap());
    let cap_len = u16::from_le_bytes(hdr[28..30].try_into().unwrap()) as usize;
    let max_len = if (dir, has_ctx, hdr[7]) == ('W', false, 4) { 4096 + 16 } else { 4096 };
    if (dir != 'R' && dir != 'W') || cap_len > max_len {
        return Err(std::io::Error::new(std::io::ErrorKind::InvalidData, "invalid TLS1 header"));
    }
    let dir = match (dir, has_ctx, hdr[7]) {
        ('R', true, 1) => 'B',
        ('W', true, 2) => 'N',
        ('W', true, 3) => 'P',
        ('W', false, 4) => 'T',
        _ => dir,
    };
    let parent_ctx = if has_ctx {
        let mut cbuf = [0u8; 48];
        r.read_exact(&mut cbuf)?;
        let tid = std::str::from_utf8(&cbuf[..32]).ok().map(|s| s.to_ascii_lowercase());
        let sid = std::str::from_utf8(&cbuf[32..48]).ok().map(|s| s.to_ascii_lowercase());
        tid.zip(sid).map(|(t, s)| (t, s, flags))
    } else {
        None
    };
    let mut payload = vec![0u8; cap_len];
    r.read_exact(&mut payload)?;
    Ok(Some(http1::Line {
        dir,
        ts,
        conn: format!("0x{key:x}"),
        payload,
        wall_ns,
        parent_ctx,
    }))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn event(dir: char, conn: &str, data: &str, parent: Option<(String, String, u8)>) -> http1::Line {
        http1::Line {
            dir, ts: 1, wall_ns: 1, conn: conn.into(),
            payload: data.as_bytes().to_vec(), parent_ctx: parent,
        }
    }

    #[test]
    fn http_startup_drains_on_crash_and_leaves_later_lookups_unbound() {
        let decoder = || LiveDecoder::new_auto("api".into(), "preload".into(), false)
            .with_http_startup(10);
        let lookup = |wall_ns| http1::Line {
            wall_ns, ..event('W', "0x3", "DNSR 2 0 db.local", None)
        };
        let mut dec = decoder();
        let child = dec.push_parsed_line(lookup(20)).pop().unwrap();
        let root = dec.drain_in_flight_on_crash("SIGABRT").pop().unwrap();
        assert_eq!(root.name, "process.startup");
        assert_eq!(root.status, "ERROR");
        assert_eq!(root.duration_ns, 10);
        assert_eq!(child.parent_span_id.as_ref(), Some(&root.span_id));
        assert!(dec.finish().is_empty());

        let mut dec = decoder();
        let mut request = event('R', "fd:9", "GET / HTTP/1.1\r\nHost: local\r\n\r\n", None);
        request.wall_ns = 30;
        dec.push_parsed_line(request);
        let spans = dec.push_parsed_line(lookup(32));
        assert_eq!(spans.len(), 1);
        assert_eq!(spans[0].parent_span_id, None);
        assert!(dec.finish().is_empty());
    }

    #[test]
    fn tls_record_rejects_mismatches_and_drains_only_matched_requests() {
        let root = cli_root("client", 1);
        let mut dec = LiveDecoder::new_auto("client".into(), "test".into(), false)
            .with_cli_root(Some(&root));
        let block = event('W', "0x544c530000000000",
            "0123456789abcdefGET /hello?secret=TEST_SECRET HTTP/1.1\r\n", None);
        let wire = event('W', "0x544c570000000123", "0123456789abcdef\0Q", None);
        let mut wrong = wire.clone();
        wrong.payload[0] ^= 1;
        dec.push_parsed_line(block.clone());
        dec.push_parsed_line(wrong);
        assert!(dec.drain_in_flight_on_crash("SIGABRT").is_empty());
        dec.push_parsed_line(wire.clone());
        assert_eq!(dec.pending_count(), 0);
        dec.push_parsed_line(block.clone());
        let mut short = wire.clone();
        short.payload.pop();
        dec.push_parsed_line(short);
        assert_eq!(dec.pending_count(), 0);
        dec.push_parsed_line(block);
        dec.push_parsed_line(wire);
        let spans = dec.drain_in_flight_on_crash("SIGABRT");
        assert_eq!(spans.len(), 1);
        assert_eq!(spans[0].parent_span_id.as_ref(), Some(&root.span_id));
        assert_eq!(spans[0].attributes["url.scheme"], "https");
        assert_eq!(spans[0].status, "ERROR");
        assert!(!format!("{spans:?}").contains("TEST_SECRET"));
    }

    #[test]
    fn cli_preserves_explicit_context_and_drains_a_split_request_on_crash() {
        let root = cli_root("client", 1);
        let mut dec = LiveDecoder::new_auto("client".into(), "test".into(), false)
            .with_cli_root(Some(&root));
        let task = ("ab".repeat(16), "cd".repeat(8), 0);
        let dns = dec.push_parsed_line(event('W', "0x3", "DNSR 1000 0 local", Some(task.clone())));
        assert_eq!(dns[0].trace_id, task.0);
        assert_eq!(dns[0].parent_span_id.as_ref(), Some(&task.1));
        let request = "POST /v1/responses HTTP/1.1\r\nAuthorization: TEST_SECRET\r\ntracepar";
        dec.push_parsed_line(event('W', "fd:5", request, None));
        let tail = format!("ent:00-{}-1234567890abcdef-01\r\n\r\n", root.trace_id);
        dec.push_parsed_line(event('W', "fd:5", &tail, None));
        let spans = dec.drain_in_flight_on_crash("SIGSYS");
        assert_eq!(spans.len(), 1);
        assert_eq!(spans[0].status, "ERROR");
        assert_eq!(spans[0].span_id, "1234567890abcdef");
        assert_eq!(spans[0].parent_span_id.as_ref(), Some(&root.span_id));
        assert!(!format!("{spans:?}").contains("TEST_SECRET"));
        assert!(dec.drain_in_flight_on_crash("SIGSYS").is_empty());
    }

    #[test]
    fn native_owner_selects_only_its_headerless_request() {
        let tid = "aa".repeat(16);
        let owner = "22".repeat(8);
        let sibling = "33".repeat(8);
        let payload = format!("POST /quote HTTP/1.1\r\ntraceparent: 00-{tid}-4444444444444444-01\r\n\r\n{owner}");
        let mut frame = vec![0u8; 32];
        frame[..4].copy_from_slice(b"\x1eTL1");
        frame[4..8].copy_from_slice(&[b'W', 1, 1, 3]);
        frame[28..30].copy_from_slice(&(payload.len() as u16).to_le_bytes());
        frame.extend_from_slice(format!("{tid}5555555555555555{payload}").as_bytes());
        assert!(read_tls1_frame(&mut &frame[..frame.len()-1], 1).is_err());
        for stale in [false, true] {
            let mut d = LiveDecoder::new_auto("test".into(), "ssl".into(), false).with_native_otel(true);
            let request = "GET / HTTP/1.1\r\nAuthorization: TEST_SECRET\r\n\r\n";
            if !stale {
                d.push_parsed_line(event('R', "fd:1", request, Some(("bb".repeat(16), owner.clone(), 1))));
            }
            // Even a unique trace match must not override a stale owner.
            let incoming = format!("GET / HTTP/1.1\r\ntraceparent: 00-{tid}-6666666666666666-01\r\n\r\n");
            d.push_parsed_line(event('R', "fd:2", if stale { &incoming } else { request },
                Some((if stale { tid.clone() } else { "cc".repeat(16) }, sibling.clone(), 1))));
            d.push_parsed_line(read_tls1_frame(&mut frame.as_slice(), 1).unwrap().unwrap());
            let spans = d.drain_in_flight_on_crash("SIGABRT");
            assert_eq!(spans.len(), if stale { 2 } else { 1 });
            assert!(spans.iter().any(|s| s.span_id == sibling));
            assert!(spans.iter().all(|s| !format!("{:?}", s.attributes).contains("TEST_SECRET")));
            assert!(d.drain_in_flight_on_crash("SIGABRT").is_empty());
        }
    }

    #[test]
    fn native_pair_needs_sensor_provenance_and_unambiguous_propagation() {
        let tid = "aa".repeat(16);
        let remote = "11".repeat(8);
        let server = "22".repeat(8);
        let client = "33".repeat(8);
        let request = format!("GET / HTTP/1.1\r\ntraceparent: 00-{tid}-{remote}-01\r\n\r\n");
        for (dir, incoming, wire, expected) in [
            ('N', 1, client.as_str(), 0),
            ('W', 1, client.as_str(), 2),
            ('N', 2, client.as_str(), 3),
            ('N', 0, client.as_str(), 1),
            ('N', 1, remote.as_str(), 2),
            ('N', 1, "truncated", 2),
        ] {
            let mut d = LiveDecoder::new_auto("test".into(), "ssl".into(), false).with_native_otel(true);
            for fd in 0..incoming {
                d.push_parsed_line(event('R', &format!("fd:{fd}"), &request, None));
            }
            let outbound = format!("GET /x HTTP/1.1\r\ntraceparent: 00-{tid}-{wire}-01\r\n\r\n");
            d.push_parsed_line(event(dir, "fd:9", &outbound, Some((tid.clone(), server.clone(), 1))));
            assert_eq!(d.drain_in_flight_on_crash("SIGABRT").len(), expected);
            assert!(d.drain_in_flight_on_crash("SIGABRT").is_empty());
        }
    }

    #[test]
    fn otlp_http_filter_consumes_only_outbound_exports_and_drains_once() {
        for path in ["/v1/traces", "/v1/logs", "/v1/metrics"] {
            for (enabled, dir, method, media, suppressed) in [
                (true, 'W', "POST", "application/x-protobuf", true),
                (true, 'W', "POST", "Application/Json; charset=utf-8", true),
                (false, 'W', "POST", "application/x-protobuf", false),
                (true, 'R', "POST", "application/x-protobuf", false),
                (true, 'W', "GET", "application/json", false),
                (true, 'W', "POST", "text/plain", false),
            ] {
                let mut d = LiveDecoder::new_auto("test".into(), "ssl".into(), false).with_native_otel(enabled);
                let req = format!("{method} {path} HTTP/1.1\r\nContent-Type: {media}\r\n\r\n");
                d.push_parsed_line(event(dir, "fd:3", &req, None));
                assert_eq!(d.drain_in_flight_on_crash("SIGABRT").is_empty(), suppressed);
            }
        }
        let mut d = LiveDecoder::new_auto("test".into(), "ssl".into(), true).with_native_otel(true);
        let mut spans = vec![];
        for (dir, data) in [
            ('W', "POST /v1/traces HTTP/1.1\r\nAuthorization: TEST_SECRET\r\nContent-T"),
            ('W', "ype: application/x-protobuf\r\n\r\n"),
            ('R', "HTTP/1.1 503 Failure\r\n\r\n"),
            ('W', "POST /v1/traces/other HTTP/1.1\r\nContent-Type: application/json\r\n\r\n"),
            ('R', "HTTP/1.1 201 Created\r\n\r\n"),
        ] {
            d.push_parsed_into(event(dir, "fd:8", data, None), &mut spans);
        }
        spans.extend(d.finish());
        assert_eq!(spans.len(), 1);
        assert_eq!(spans[0].attributes["http.response.status_code"], 201);
        assert!(!format!("{spans:?}").contains("TEST_SECRET"));
    }

    #[test]
    fn native_otel_crash_dedup_is_exact_and_sampling_is_respected() {
        let tid = "de".repeat(16);
        let sid = "af".repeat(8);
        let req = format!(
            "GET /items HTTP/1.1\r\ntraceparent: 00-{tid}-{sid}-01\r\nAuthorization: Bearer TEST_SECRET\r\n\r\n"
        );
        let run = |enabled, wire: &str, parent: String, flags| {
            let mut d =
                LiveDecoder::new_auto("test".into(), "ssl".into(), false).with_native_otel(enabled);
            let line = http1::Line {
                dir: 'W',
                ts: 1,
                wall_ns: 1,
                conn: "fd:8".into(),
                payload: wire.as_bytes().to_vec(),
                parent_ctx: Some((tid.clone(), parent, flags)),
            };
            assert!(d.push_parsed_line(line).is_empty());
            let spans = d.drain_in_flight_on_crash("SIGABRT");
            assert!(d.drain_in_flight_on_crash("SIGABRT").is_empty());
            assert!(!format!("{spans:?}").contains("TEST_SECRET"));
            spans
        };
        assert!(run(true, &req, sid.clone(), 1).is_empty());
        assert_eq!(run(false, &req, sid.clone(), 1).len(), 1);
        assert!(run(true, "GET / HTTP/1.1\r\n\r\n", sid.clone(), 0).is_empty());
        let uncovered = run(true, &req, "12".repeat(8), 1);
        assert_eq!(uncovered.len(), 1);
        assert_eq!(uncovered[0].span_id, sid);
        assert_eq!(uncovered[0].parent_span_id, Some("12".repeat(8)));
        // A truncated traceparent is not evidence that the SDK owns a request.
        let truncated = run(true, &req[..req.find(&sid).unwrap() + 5], sid.clone(), 1);
        assert_eq!(truncated.len(), 1);
        assert_eq!(truncated[0].parent_span_id, Some(sid));
    }


    #[test]
    fn loopback_mapping_expires_on_fd_reuse_and_ignores_remote_peers() {
        let mut dec = LiveDecoder::new_auto("svc".into(), "plain".into(), false);
        dec.push_line(1, "W 1 1 fd:7 35 PEER 127.0.0.1 9000 127.0.0.1 8001");
        assert_eq!(dec.loopback.len(), 1);
        dec.push_line(2, "W 2 1 fd:7 35 PEER 10.1.1.1 9000 127.0.0.1 8001");
        assert!(dec.loopback.is_empty() && dec.loopback_fd.is_empty());
        dec.push_line(3, "W 3 1 fd:8 23 PEER ::1 9000 ::1 8002");
        assert_eq!(dec.loopback_fd.len(), 1);
        dec.push_line(4, "W 4 1 fd:8 15 PEER ::1 9000");
        assert!(dec.loopback.is_empty() && dec.loopback_fd.is_empty());
    }

    #[test]
    fn clickhouse_bad_request_is_an_error_without_recording_literals() {
        let mut dec = LiveDecoder::new_auto("svc".into(), "plain".into(), false);
        dec.push_line(1, r"W 1 1 0x1 80 GET /?query=SELECT%20%27SECRET%27 HTTP/1.1\x0d\x0aX-ClickHouse-User: default\x0d\x0a\x0d\x0a");
        dec.push_line(2, "R 2 1 0x1 12 HTTP/1.1 400");
        let spans = dec.finish();
        assert_eq!(spans[0].status, "ERROR");
        assert_eq!(spans[0].attributes["error.type"], "400");
        assert!(!format!("{spans:?}").contains("SECRET"));
    }

    #[test]
    fn informational_status_does_not_consume_request() {
        for fifo in [false, true] {
            let mut dec = LiveDecoder::new_auto("svc".into(), "plain".into(), fifo);
            dec.push_line(1, "R 1 1 0x1 24 POST /ok HTTP/1.1\\x0d\\x0a\\x0d\\x0a");
            assert!(dec.push_line(2, "W 2 1 0x1 12 HTTP/1.1 100").is_empty());
            let spans = dec.push_line(3, "W 3 1 0x1 12 HTTP/1.1 200");
            assert_eq!(spans[0].attributes["http.response.status_code"], 200);
        }
    }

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

    #[test]
    fn correlates_hybrid_async_postgres_and_outgoing_http_to_server_parent() {
        let to_esc = |b: &[u8]| -> String { b.iter().map(|c| format!("\\x{c:02x}")).collect() };
        let pg_msg = |tag: u8, body: &[u8]| -> Vec<u8> {
            let len = (body.len() + 4) as u32;
            let mut out = vec![tag];
            out.extend_from_slice(&len.to_be_bytes());
            out.extend_from_slice(body);
            out
        };

        let trace_id = "4bf92f3577b34da6a3ce929d0e0e4736";
        let srv_span = "1111111111111111";
        let cli_span = "2222222222222222";
        let tag = format!("7@{trace_id}-{srv_span}-01");

        let mut dec = LiveDecoder::new_auto("orders-api".into(), "preload_ssl_interpose".into(), false);
        let mut spans = vec![];

        // 1. Two parallel PostgreSQL queries on different connections carrying the async SERVER parent context.
        let q1 = pg_msg(b'Q', b"SELECT * FROM orders WHERE id = 42\0");
        let q2 = pg_msg(b'Q', b"SELECT * FROM inventory WHERE sku = 'A1'\0");
        spans.extend(dec.push_line(10, &format!("W 10 {tag} 0x100000005 {} {}", q1.len(), to_esc(&q1))));
        spans.extend(dec.push_line(12, &format!("W 12 {tag} 0x100000006 {} {}", q2.len(), to_esc(&q2))));

        // 2. Outgoing HTTP CLIENT call carrying traceparent (with cli_span) + async parent tag (srv_span).
        let out_req = format!(
            "POST /notify HTTP/1.1\\x0d\\x0atraceparent: 00-{trace_id}-{cli_span}-01\\x0d\\x0a\\x0d\\x0a"
        );
        spans.extend(dec.push_line(15, &format!("W 15 {tag} 0x200 {} {out_req}", out_req.len())));

        // 3. Both DB responses and HTTP response complete out-of-order.
        let ok_db = pg_msg(b'C', b"SELECT 1\0");
        spans.extend(dec.push_line(20, &format!("R 20 7 0x100000006 {} {}", ok_db.len(), to_esc(&ok_db))));
        spans.extend(dec.push_line(25, &format!("R 25 7 0x100000005 {} {}", ok_db.len(), to_esc(&ok_db))));
        spans.extend(dec.push_line(30, "R 30 7 0x200 18 HTTP/1.1 202 OK\\x0d\\x0a\\x0d\\x0a"));

        // 4. Hybrid SDK emits the authoritative SERVER span via `SPAN <json>`.
        let srv_json = format!(
            r#"SPAN {{"service.name":"orders-api","trace_id":"{trace_id}","span_id":"{srv_span}","trace_flags":1,"kind":"SERVER","name":"POST /orders","start_unix_ns":5,"duration_ns":35,"status":"UNSET","outcome":"response","attributes":{{"url.path":"/orders"}}}}"#
        );
        spans.extend(dec.push_line(40, &srv_json));
        spans.extend(dec.finish());

        assert_eq!(spans.len(), 4);
        assert!(spans.iter().all(|s| s.trace_id == trace_id));
        let db_spans: Vec<_> = spans
            .iter()
            .filter(|s| s.attributes.get("db.system").and_then(|v| v.as_str()) == Some("postgresql"))
            .collect();
        assert_eq!(db_spans.len(), 2);
        for db in &db_spans {
            assert_eq!(db.parent_span_id.as_deref(), Some(srv_span));
            assert_eq!(db.kind, "CLIENT");
        }
        let http_cli = spans
            .iter()
            .find(|s| s.kind == "CLIENT" && s.attributes.get("url.path").and_then(|v| v.as_str()) == Some("/notify"))
            .unwrap();
        assert_eq!(http_cli.span_id, cli_span);
        assert_eq!(http_cli.parent_span_id.as_deref(), Some(srv_span));
    }

    #[test]
    fn decodes_grpc_ok_and_error_trailers_with_async_parent_correlation() {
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
        let lit = |k: &str, v: &str| -> Vec<u8> {
            let mut b = vec![0x00, k.len() as u8];
            b.extend_from_slice(k.as_bytes());
            b.push(v.len() as u8);
            b.extend_from_slice(v.as_bytes());
            b
        };
        let to_esc = |b: &[u8]| -> String { b.iter().map(|c| format!("\\x{c:02x}")).collect() };

        let trace_id = "4bf92f3577b34da6a3ce929d0e0e4736";
        let srv_span = "1111111111111111";
        let tag = format!("9@{trace_id}-{srv_span}-01");

        // Stream 1: gRPC OK (separate response HEADERS :status 200, then trailers grpc-status: 0)
        let mut req1_hdr = vec![0x83]; // :method: POST
        req1_hdr.extend(lit(":path", "/shop.OrderService/CreateOrder"));
        req1_hdr.extend(lit("content-type", "application/grpc+proto"));
        let mut w1 = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n".to_vec();
        w1.extend(frame(1, 0x04, 1, &req1_hdr));

        // Stream 3: gRPC UNAVAILABLE (14) in trailers
        let mut req3_hdr = vec![0x83]; // :method: POST
        req3_hdr.extend(lit(":path", "/shop.PaymentService/Charge"));
        req3_hdr.extend(lit("content-type", "application/grpc"));
        let w3 = frame(1, 0x04, 3, &req3_hdr);

        // Response headers (:status 200, NO END_STREAM) must NOT close the gRPC spans yet!
        let r1_hdr = frame(1, 0x04, 1, &[0x88]);
        let r3_hdr = frame(1, 0x04, 3, &[0x88]);
        // Trailers with END_STREAM (0x05 = END_STREAM | END_HEADERS)
        let r1_trl = frame(1, 0x05, 1, &lit("grpc-status", "0"));
        let r3_trl = frame(1, 0x05, 3, &lit("grpc-status", "14"));

        let mut dec = LiveDecoder::new_auto("gateway".into(), "preload_h2c".into(), false);
        let mut spans = vec![];
        spans.extend(dec.push_line(10, &format!("W 10 {tag} 0x100000009 {} {}", w1.len(), to_esc(&w1))));
        spans.extend(dec.push_line(12, &format!("W 12 {tag} 0x100000009 {} {}", w3.len(), to_esc(&w3))));
        spans.extend(dec.push_line(20, &format!("R 20 9 0x100000009 {} {}", r1_hdr.len(), to_esc(&r1_hdr))));
        spans.extend(dec.push_line(22, &format!("R 22 9 0x100000009 {} {}", r3_hdr.len(), to_esc(&r3_hdr))));
        assert!(spans.is_empty(), "gRPC spans must wait for trailers");
        spans.extend(dec.push_line(30, &format!("R 30 9 0x100000009 {} {}", r1_trl.len(), to_esc(&r1_trl))));
        spans.extend(dec.push_line(35, &format!("R 35 9 0x100000009 {} {}", r3_trl.len(), to_esc(&r3_trl))));
        spans.extend(dec.finish());

        assert_eq!(spans.len(), 2);
        let ok = spans.iter().find(|s| s.name == "shop.OrderService/CreateOrder").unwrap();
        assert_eq!(ok.kind, "CLIENT");
        assert_eq!(ok.status, "UNSET");
        assert_eq!(ok.trace_id, trace_id);
        assert_eq!(ok.parent_span_id.as_deref(), Some(srv_span));
        assert_eq!(ok.attributes["rpc.system"], "grpc");
        assert_eq!(ok.attributes["rpc.service"], "shop.OrderService");
        assert_eq!(ok.attributes["rpc.method"], "CreateOrder");
        assert_eq!(ok.attributes["rpc.grpc.status_code"], 0);
        assert_eq!(ok.attributes["http.response.status_code"], 200);
        assert_eq!(ok.duration_ns, 20);

        let err = spans.iter().find(|s| s.name == "shop.PaymentService/Charge").unwrap();
        assert_eq!(err.kind, "CLIENT");
        assert_eq!(err.status, "ERROR");
        assert_eq!(err.attributes["rpc.grpc.status_code"], 14);
        assert_eq!(err.attributes["error.type"], "UNAVAILABLE");
        assert_eq!(err.parent_span_id.as_deref(), Some(srv_span));
        assert_eq!(dec.pending_count(), 0);
    }

    #[test]
    fn correlates_http1_client_to_server_via_tke1_binary_stream() {
        let corr = Arc::new(Mutex::new(TokioCorrelator::new()));
        let mut dec = LiveDecoder::new_auto("svc-a".into(), "preload_plain".into(), false)
            .with_tokio_correlator(corr.clone());

        // 1. Server receives GET /a/42 on fd:7 BEFORE TKE1 in arrives (out-of-order).
        let mut spans = vec![];
        spans.extend(dec.push_line(10, "R 10 1 fd:7 30 GET /a/42 HTTP/1.1\\r\\n\\r\\n"));

        // 2. Client sends GET /b/42 on fd:9 BEFORE TKE1 out arrives (out-of-order).
        spans.extend(dec.push_line(20, "W 20 2 fd:9 30 GET /b/42 HTTP/1.1\\r\\n\\r\\n"));

        // 3. Binary TKE1 stream delivers `in` (root=77) and `out` (parent=77), plus unlinked `out` (parent=0).
        let wire = [
            tokio_events::tests::encode_tke1(true, 77, 0, 0x100, 7, 0, "/a/42", "server"),
            tokio_events::tests::encode_tke1(false, 0, 77, 0x200, 9, 0, "/b/42", "wake"),
            tokio_events::tests::encode_tke1(false, 0, 0, 0x300, 11, 0, "/b/99", "none"),
        ]
        .concat();
        let mut slice = wire.as_slice();
        while let Some(ev) = tokio_events::read_event(&mut slice).unwrap() {
            corr.lock().unwrap().push_event(&ev);
        }

        // 4. Client /b/42 finishes BEFORE server /a/42 finishes (normal gateway A -> B flow).
        spans.extend(dec.push_line(30, "R 30 2 fd:9 17 HTTP/1.1 200 OK\\r\\n\\r\\n"));
        spans.extend(dec.push_line(40, "W 40 1 fd:7 17 HTTP/1.1 200 OK\\r\\n\\r\\n"));

        // 5. Independent background client /b/99 on fd:11 must stay unlinked.
        spans.extend(dec.push_line(50, "W 50 3 fd:11 30 GET /b/99 HTTP/1.1\\r\\n\\r\\n"));
        spans.extend(dec.push_line(60, "R 60 3 fd:11 17 HTTP/1.1 200 OK\\r\\n\\r\\n"));
        spans.extend(dec.finish());

        assert_eq!(spans.len(), 3);
        let srv = spans.iter().find(|s| s.kind == "SERVER").unwrap();
        let linked = spans
            .iter()
            .find(|s| s.kind == "CLIENT" && s.attributes["url.path"] == "/b/42")
            .unwrap();
        let bg = spans
            .iter()
            .find(|s| s.kind == "CLIENT" && s.attributes["url.path"] == "/b/99")
            .unwrap();

        assert_eq!(linked.trace_id, srv.trace_id);
        assert_eq!(linked.parent_span_id.as_deref(), Some(srv.span_id.as_str()));
        assert_eq!(bg.parent_span_id, None);
        assert_ne!(bg.trace_id, srv.trace_id);
    }

    #[test]
    fn server_adopts_in_process_span_id_and_links_db_and_broker_children() {
        let mut dec = LiveDecoder::new_auto("orders-api".into(), "preload_plain".into(), false);
        let trace1 = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
        let srv1 = "1111111111111111";
        let tag1 = format!("7@{trace1}-{srv1}-01");

        // 1. Incoming SERVER without remote traceparent, stamped in-process by libtls_preload + libtokio_corr.
        let mut spans = vec![];
        spans.extend(dec.push_line(10, &format!("R 10 {tag1} 0x100000004 32 GET /orders HTTP/1.1\\r\\n\\r\\n")));
        // Outgoing Redis GET inside the same Tokio task carries the exact same tag1.
        spans.extend(dec.push_line(15, &format!("W 15 {tag1} 0x100000005 23 *2\\r\\n$3\\r\\nGET\\r\\n$3\\r\\nfoo\\r\\n")));
        spans.extend(dec.push_line(20, "R 20 7 0x100000005 8 $2\\r\\nok\\r\\n"));
        // Outgoing NATS PUB inside the same Tokio task carries tag1.
        spans.extend(dec.push_line(25, &format!("W 25 {tag1} 0x100000006 20 PUB orders 2\\r\\nok\\r\\n")));
        spans.extend(dec.push_line(30, "W 30 7 0x100000004 17 HTTP/1.1 200 OK\\r\\n\\r\\n"));

        // 2. Incoming SERVER WITH remote traceparent AND in-process server_span_id.
        let trace2 = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
        let remote_parent = "2222222222222222";
        let srv2 = "3333333333333333";
        let tag2 = format!("8@{trace2}-{srv2}-01");
        let req2 = format!(
            "GET /checkout HTTP/1.1\\r\\ntraceparent: 00-{trace2}-{remote_parent}-01\\r\\n\\r\\n"
        );
        spans.extend(dec.push_line(40, &format!("R 40 {tag2} 0x100000007 {} {req2}", req2.len())));
        spans.extend(dec.push_line(50, "W 50 8 0x100000007 17 HTTP/1.1 200 OK\\r\\n\\r\\n"));
        spans.extend(dec.finish());

        let s1 = spans.iter().find(|s| s.kind == "SERVER" && s.attributes["url.path"] == "/orders").unwrap();
        let redis = spans.iter().find(|s| s.attributes.get("db.system").and_then(|v| v.as_str()) == Some("redis")).unwrap();
        let nats = spans.iter().find(|s| s.attributes.get("messaging.system").and_then(|v| v.as_str()) == Some("nats")).unwrap();
        assert_eq!(s1.trace_id, trace1);
        assert_eq!(s1.span_id, srv1);
        assert_eq!(s1.parent_span_id, None);
        assert_eq!(redis.trace_id, trace1);
        assert_eq!(redis.parent_span_id.as_deref(), Some(srv1));
        assert_eq!(nats.trace_id, trace1);
        assert_eq!(nats.parent_span_id.as_deref(), Some(srv1));

        let s2 = spans.iter().find(|s| s.kind == "SERVER" && s.attributes["url.path"] == "/checkout").unwrap();
        assert_eq!(s2.trace_id, trace2);
        assert_eq!(s2.span_id, srv2);
        assert_eq!(s2.parent_span_id.as_deref(), Some(remote_parent));
    }

    #[test]
    fn background_tasks_drain_on_crash_without_claiming_unmarked_commands() {
        let mut dec = LiveDecoder::new_auto("jobs".into(), "test".into(), false);
        let token = "aaaaaaaaaaaaaaaa";
        let ping = "*1\r\n$4\r\nPING\r\n";
        dec.push_parsed_line(event('T', "fd:1", "short", None));
        dec.push_parsed_line(event('T', "fd:2", "ignored1111111111111111", None));
        dec.push_parsed_line(event('W', "fd:3", ping, None));
        dec.push_parsed_line(event('R', "fd:3", "+PONG\r\n", None));
        let out = dec.push_parsed_line(event('T', "fd:4", &format!("{ping}{token}"), None));
        assert_eq!(out.len(), 1);
        assert!(out[0].parent_span_id.is_none());
        let spans = dec.drain_in_flight_on_crash("SIGABRT");
        assert_eq!(spans.len(), 2);
        let child = spans.iter().find(|s| s.name == "PING").unwrap();
        assert_eq!(child.status, "ERROR");
        assert_eq!(child.parent_span_id.as_deref(), Some(token));
        let root = spans.iter().find(|s| s.span_id == token).unwrap();
        assert_eq!(root.trace_id, child.trace_id);
        assert!(dec.finish().is_empty());
    }

    #[test]
    fn decodes_binary_tls1_frames_directly_into_live_decoder() {
        fn enc_tls1(dir: u8, ts: u64, key: u64, ctx: Option<(&str, &str, u8)>, payload: &[u8]) -> Vec<u8> {
            let mut f = vec![0u8; 32];
            f[..4].copy_from_slice(b"\x1eTL1");
            f[4] = dir;
            f[5] = u8::from(ctx.is_some());
            f[6] = ctx.map_or(0, |c| c.2);
            f[8..16].copy_from_slice(&ts.to_le_bytes());
            f[16..24].copy_from_slice(&key.to_le_bytes());
            f[24..28].copy_from_slice(&(payload.len() as u32).to_le_bytes());
            f[28..30].copy_from_slice(&(payload.len() as u16).to_le_bytes());
            if let Some((t, s, _)) = ctx {
                f.extend_from_slice(t.as_bytes());
                f.extend_from_slice(s.as_bytes());
            }
            f.extend_from_slice(payload);
            f
        }
        let tid = "cccccccccccccccccccccccccccccccc";
        let sid = "4444444444444444";
        let mut task = enc_tls1(b'W', 80, 4, None, &[b'a'; 4096 + 16]);
        task[7] = 4;
        let marked = read_tls1_frame(&mut task.as_slice(), 0).unwrap().unwrap();
        assert_eq!(marked.dir, 'T');
        assert!(marked.parent_ctx.is_none());
        assert!(read_tls1_frame(&mut &task[..task.len() - 1], 0).is_err());
        task[7] = 0;
        assert!(read_tls1_frame(&mut task.as_slice(), 0).is_err());
        let mut broker = enc_tls1(b'R', 90, 4, Some((tid, sid, 1)), b"MSG a 1 0\r\n\r\n");
        broker[7] = 1;
        let bound = read_tls1_frame(&mut broker.as_slice(), 0).unwrap().unwrap();
        assert_eq!(bound.dir, 'B');
        assert_eq!(bound.parent_ctx, Some((tid.into(), sid.into(), 1)));
        assert_eq!(http1::parse_line("B 90 1 0x4 0 ", 0).unwrap().dir, 'B');
        let wire = [
            enc_tls1(b'R', 100, 0x100000004, Some((tid, sid, 1)), b"GET /bin HTTP/1.1\r\n\r\n"),
            enc_tls1(b'W', 110, 0x100000005, Some((tid, sid, 1)), b"*2\r\n$3\r\nGET\r\n$1\r\nk\r\n"),
            enc_tls1(b'R', 120, 0x100000005, None, b"$2\r\nok\r\n"),
            enc_tls1(b'W', 130, 0x100000004, None, b"HTTP/1.1 200 OK\r\n\r\n"),
        ]
        .concat();
        let mut slice = wire.as_slice();
        let mut dec = LiveDecoder::new_auto("bin-svc".into(), "preload_plain".into(), false);
        let mut spans = vec![];
        while !slice.is_empty() {
            let line = read_tls1_frame(&mut slice, 1000).unwrap().unwrap();
            spans.extend(dec.push_parsed_line(line));
        }
        spans.extend(dec.finish());
        assert_eq!(spans.len(), 2);
        let srv = spans.iter().find(|s| s.kind == "SERVER").unwrap();
        let redis = spans.iter().find(|s| s.kind == "CLIENT").unwrap();
        assert_eq!(srv.trace_id, tid);
        assert_eq!(srv.span_id, sid);
        assert_eq!(redis.trace_id, tid);
        assert_eq!(redis.parent_span_id.as_deref(), Some(sid));
    }

    #[test]
    fn reassembles_hyper_util_24byte_peek_for_long_paths_and_auth_routes() {
        let mut dec = LiveDecoder::new_auto("axum-svc".into(), "preload_plain".into(), false);
        let mut spans = vec![];
        let tid1 = "11111111111111111111111111111111";
        let sid1 = "aaaaaaaaaaaaaaaa";
        // Case 1: 24-byte peek cuts off "HTTP/1.1" mid-token ("POST /v1/auth/login HTTP")
        spans.extend(dec.push_line(
            1000,
            &format!("R 1000 1@{tid1}-{sid1}-01 0x10000000d 24 POST /v1/auth/login HTTP"),
        ));
        spans.extend(dec.push_line(
            1010,
            &format!("R 1010 1@{tid1}-{sid1}-01 0x10000000d 42 /1.1\\r\\nHost: 127.0.0.1\\r\\n\\r\\n"),
        ));
        spans.extend(dec.push_line(
            1500,
            "W 1500 1 0x10000000d 19 HTTP/1.1 200 OK\\r\\n\\r\\n",
        ));

        // Case 2: 24-byte peek cuts off mid-UUID ("GET /products/179a6860-0")
        let tid2 = "22222222222222222222222222222222";
        let sid2 = "bbbbbbbbbbbbbbbb";
        spans.extend(dec.push_line(
            2000,
            &format!("R 2000 1@{tid2}-{sid2}-01 0x10000000e 24 GET /products/179a6860-0"),
        ));
        spans.extend(dec.push_line(
            2010,
            &format!("R 2010 1@{tid2}-{sid2}-01 0x10000000e 60 95b-41da-bc5e-a00ac7e19518 HTTP/1.1\\r\\nHost: localhost\\r\\n\\r\\n"),
        ));
        spans.extend(dec.push_line(
            2400,
            "W 2400 1 0x10000000e 19 HTTP/1.1 200 OK\\r\\n\\r\\n",
        ));
        spans.extend(dec.finish());

        assert_eq!(spans.len(), 2);
        assert_eq!(spans[0].attributes["url.path"], "/v1/auth/login");
        assert_eq!(spans[0].trace_id, tid1);
        assert_eq!(spans[0].span_id, sid1);
        assert_eq!(spans[0].duration_ns, 500);

        assert_eq!(
            spans[1].attributes["url.path"],
            "/products/179a6860-095b-41da-bc5e-a00ac7e19518"
        );
        assert_eq!(spans[1].trace_id, tid2);
        assert_eq!(spans[1].span_id, sid2);
        assert_eq!(spans[1].duration_ns, 400);
    }

    #[test]
    fn server_spans_are_never_misclassified_as_es_or_qdrant() {
        let mut dec = LiveDecoder::new_auto("my-api".into(), "preload_plain".into(), false);
        let mut spans = vec![];
        spans.extend(dec.push_line(
            1000,
            "R 1000 1 0x100000010 55 POST /orders/_search HTTP/1.1\\r\\nHost: localhost\\r\\n\\r\\n",
        ));
        spans.extend(dec.push_line(
            1200,
            "W 1200 1 0x100000010 19 HTTP/1.1 200 OK\\r\\n\\r\\n",
        ));
        spans.extend(dec.finish());
        assert_eq!(spans.len(), 1);
        assert_eq!(spans[0].kind, "SERVER");
        assert_eq!(spans[0].name, "POST");
        assert!(spans[0].attributes.get("db.system").is_none());
    }

    #[test]
    fn aws_and_clickhouse_client_spans_enriched_end_to_end() {
        let mut dec = LiveDecoder::new_auto("worker".into(), "preload_tls".into(), false);
        let mut spans = vec![];
        // Outgoing AWS DynamoDB client call
        spans.extend(dec.push_line(
            1000,
            "W 1000 1 0x1 200 POST / HTTP/1.1\\r\\nHost: dynamodb.us-east-1.amazonaws.com\\r\\nX-Amz-Target: DynamoDB_20120810.PutItem\\r\\nAuthorization: AWS4-HMAC-SHA256 Credential=AKIASECRET/20261214/us-east-1/dynamodb/aws4_request\\r\\n\\r\\n",
        ));
        spans.extend(dec.push_line(1300, "R 1300 1 0x1 19 HTTP/1.1 200 OK\\r\\n\\r\\n"));

        // Outgoing ClickHouse HTTP client call
        spans.extend(dec.push_line(
            2000,
            "W 2000 1 0x2 140 POST /?database=metrics HTTP/1.1\\r\\nHost: ch:8123\\r\\nX-ClickHouse-Format: JSONEachRow\\r\\n\\r\\nSELECT count() FROM hits WHERE user = 'bob'",
        ));
        spans.extend(dec.push_line(2400, "R 2400 1 0x2 19 HTTP/1.1 200 OK\\r\\n\\r\\n"));
        spans.extend(dec.finish());

        assert_eq!(spans.len(), 2);
        let aws = &spans[0];
        assert_eq!(aws.kind, "CLIENT");
        assert_eq!(aws.name, "DynamoDB.PutItem");
        assert_eq!(aws.attributes["cloud.provider"], "aws");
        assert_eq!(aws.attributes["rpc.service"], "DynamoDB");
        assert_eq!(aws.attributes["rpc.method"], "PutItem");
        assert!(!serde_json::to_string(aws).unwrap().contains("AKIASECRET"));

        let ch = &spans[1];
        assert_eq!(ch.kind, "CLIENT");
        assert_eq!(ch.name, "SELECT metrics");
        assert_eq!(ch.attributes["db.system"], "clickhouse");
        assert_eq!(ch.attributes["db.namespace"], "metrics");
        assert_eq!(ch.attributes["db.query.text"], "SELECT count() FROM hits WHERE user = ?");
    }

    #[test]
    fn grpc_tonic_encoding_message_streaming_and_qdrant() {
        fn h2_frame(kind: u8, flags: u8, stream: u32, payload: &[u8]) -> Vec<u8> {
            let len = payload.len();
            let mut f = vec![
                ((len >> 16) & 0xff) as u8, ((len >> 8) & 0xff) as u8, (len & 0xff) as u8,
                kind, flags,
                ((stream >> 24) & 0x7f) as u8, ((stream >> 16) & 0xff) as u8,
                ((stream >> 8) & 0xff) as u8, (stream & 0xff) as u8,
            ];
            f.extend_from_slice(payload);
            f
        }
        fn lit_hdr(name: &[u8], val: &[u8]) -> Vec<u8> {
            let mut b = vec![0x00, name.len() as u8];
            b.extend_from_slice(name);
            b.push(val.len() as u8);
            b.extend_from_slice(val);
            b
        }

        let mut req_hdrs = vec![0x83]; // :method POST
        req_hdrs.extend(lit_hdr(b":path", b"/qdrant.Points/Search"));
        req_hdrs.extend(lit_hdr(b"content-type", b"application/grpc"));
        req_hdrs.extend(lit_hdr(b"grpc-encoding", b"gzip"));

        let mut w1 = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n".to_vec();
        w1.extend(h2_frame(1, 0x04, 1, &req_hdrs)); // HEADERS END_HEADERS
        w1.extend(h2_frame(0, 0x00, 1, b"\x01\x00\x00\x00\x02hi")); // DATA #1
        w1.extend(h2_frame(0, 0x01, 1, b"\x01\x00\x00\x00\x02ok")); // DATA #2 END_STREAM

        let mut r1 = h2_frame(1, 0x04, 1, &[0x88]); // :status 200
        r1.extend(h2_frame(0, 0x00, 1, b"chunk1"));
        r1.extend(h2_frame(0, 0x00, 1, b"chunk2"));
        r1.extend(h2_frame(0, 0x00, 1, b"chunk3"));

        let mut trailers = lit_hdr(b"grpc-status", b"3");
        trailers.extend(lit_hdr(b"grpc-message", b"invalid%20vector%20dim"));
        let r2 = h2_frame(1, 0x05, 1, &trailers); // HEADERS END_HEADERS|END_STREAM

        let mut dec = LiveDecoder::new_auto("search-svc".into(), "preload_tls".into(), false);
        let mut spans = vec![];
        spans.extend(dec.push_parsed_line(http1::Line {
            dir: 'W', ts: 100, conn: "0x100000020".into(), payload: w1, wall_ns: 100, parent_ctx: None,
        }));
        spans.extend(dec.push_parsed_line(http1::Line {
            dir: 'R', ts: 200, conn: "0x100000020".into(), payload: r1, wall_ns: 200, parent_ctx: None,
        }));
        spans.extend(dec.push_parsed_line(http1::Line {
            dir: 'R', ts: 350, conn: "0x100000020".into(), payload: r2, wall_ns: 350, parent_ctx: None,
        }));
        spans.extend(dec.finish());

        assert_eq!(spans.len(), 1);
        let sp = &spans[0];
        assert_eq!(sp.kind, "CLIENT");
        assert_eq!(sp.name, "qdrant.Points/Search");
        assert_eq!(sp.status, "ERROR");
        assert_eq!(sp.attributes["rpc.system"], "grpc");
        assert_eq!(sp.attributes["rpc.grpc.status_code"], 3);
        assert_eq!(sp.attributes["rpc.grpc.encoding"], "gzip");
        assert_eq!(sp.attributes["rpc.grpc.message"], "invalid vector dim");
        assert_eq!(sp.attributes["rpc.grpc.streaming"], true);
        assert_eq!(sp.attributes["rpc.grpc.request.frames"], 2);
        assert_eq!(sp.attributes["rpc.grpc.response.frames"], 3);
        assert_eq!(sp.attributes["db.system"], "qdrant");
        assert_eq!(sp.attributes["db.operation.name"], "Search");
    }

    #[test]
    fn grpc_h2_server_registers_with_tokio_correlator() {
        let corr = Arc::new(Mutex::new(TokioCorrelator::new()));
        // Simulate Tokio task 777 polling fd 20 (incoming gRPC server) and fd 21 (outgoing client)
        {
            let mut c = corr.lock().unwrap();
            c.push_event(&tokio_events::Tke1Event {
                incoming: true,
                root: 777,
                parent: 0,
                task: 777,
                fd: 20,
                calls: 1,
                path: "/orders.Svc/Create".into(),
                reason: String::new(),
            });
            c.push_event(&tokio_events::Tke1Event {
                incoming: false,
                root: 777,
                parent: 777,
                task: 777,
                fd: 21,
                calls: 1,
                path: "/downstream".into(),
                reason: String::new(),
            });
        }
        let mut req_hdrs = vec![0x83, 0x00, 5];
        req_hdrs.extend_from_slice(b":path");
        let p = b"/orders.Svc/Create";
        req_hdrs.push(p.len() as u8);
        req_hdrs.extend_from_slice(p);
        req_hdrs.extend_from_slice(&[0x00, 12]);
        req_hdrs.extend_from_slice(b"content-type");
        req_hdrs.push(16);
        req_hdrs.extend_from_slice(b"application/grpc");

        let mut r_buf = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n".to_vec();
        let len = req_hdrs.len();
        r_buf.extend_from_slice(&[0, 0, len as u8, 1, 0x05, 0, 0, 0, 1]);
        r_buf.extend_from_slice(&req_hdrs);

        let mut dec = LiveDecoder::new_auto("grpc-srv".into(), "preload_plain".into(), false)
            .with_tokio_correlator(corr.clone());
        let _ = dec.push_parsed_line(http1::Line {
            dir: 'R', ts: 100, conn: "fd:20".into(), payload: r_buf, wall_ns: 100, parent_ctx: None,
        });
        // Flush pending_r (ring dedup buffer) with an outgoing client write on fd 21.
        let _ = dec.push_parsed_line(http1::Line {
            dir: 'W', ts: 150, conn: "fd:21".into(), payload: b"GET /downstream HTTP/1.1\r\n\r\n".to_vec(), wall_ns: 150, parent_ctx: None,
        });
        let spans = dec.push_parsed_line(http1::Line {
            dir: 'R', ts: 180, conn: "fd:21".into(), payload: b"HTTP/1.1 200 OK\r\n\r\n".to_vec(), wall_ns: 180, parent_ctx: None,
        });
        let mut all = spans;
        all.extend(dec.finish());
        let client_span = all.iter().find(|s| s.kind == "CLIENT").expect("client span");
        assert!(
            client_span.parent_span_id.is_some(),
            "H2/gRPC SERVER must register with TokioCorrelator so downstream CLIENT inherits parent_span_id"
        );
    }

    #[test]
    fn correlates_full_polyglot_trace_http_dns_sqlite_libpq_rdkafka_and_runtime_anomalies() {
        let mut dec = LiveDecoder::new_auto("polyglot-svc".into(), "preload_ffi".into(), false);
        let mut spans = vec![];
        let tid = "99999999999999999999999999999999";
        let sid = "8888888888888888";
        let tag = format!("1@{tid}-{sid}-01");

        // Incoming HTTP SERVER span adopts (tid, sid)
        spans.extend(dec.push_line(
            1000,
            &format!("R 1000 {tag} 0x100000005 40 GET /checkout HTTP/1.1\\r\\nHost: api\\r\\n\\r\\n"),
        ));
        // Downstream DNS, SQLite, Diesel/libpq, rdkafka, tokio.long_poll, lock.contention
        spans.extend(dec.push_line(1100, &format!("W 1100 {tag} 0x3 30 DNSR 2000000 0 db.prod.internal")));
        spans.extend(dec.push_line(1200, &format!("W 1200 {tag} 0x4 50 SQLI 40000 101 SELECT id FROM cache WHERE k = 'x'")));
        spans.extend(dec.push_line(1300, &format!("W 1300 {tag} 0x5 50 PGPQ 90000 2 INSERT INTO orders (v) VALUES ('s')")));
        spans.extend(dec.push_line(1400, &format!("W 1400 {tag} 0x6 40 KFKC publish 0 1 -1 64 orders.placed")));
        spans.extend(dec.push_line(1500, &format!("W 1500 {tag} 0x2 30 TPOL 60000000 0x7f001111")));
        spans.extend(dec.push_line(1600, &format!("W 1600 {tag} 0x2 30 LOCK 12000000 0x7f002222")));
        spans.extend(dec.push_line(2000, "W 2000 1 0x100000005 19 HTTP/1.1 200 OK\\r\\n\\r\\n"));
        spans.extend(dec.finish());

        assert_eq!(spans.len(), 7);
        for sp in &spans {
            assert_eq!(sp.trace_id, tid);
        }
        let srv = spans.iter().find(|s| s.kind == "SERVER").unwrap();
        assert_eq!(srv.span_id, sid);
        for child_name in [
            "DNS db.prod.internal",
            "SELECT cache",
            "INSERT orders",
            "orders.placed publish",
            "tokio.long_poll",
            "lock.contention",
        ] {
            let child = spans.iter().find(|s| s.name == child_name).expect(child_name);
            assert_eq!(child.parent_span_id.as_deref(), Some(sid), "{child_name} must link to SERVER");
        }
    }

    #[test]
    fn live_peer_survives_socket_churn_and_updates_on_fd_reuse() {
        let mut dec = LiveDecoder::new_auto("svc".into(), "preload_plain".into(), false);
        for fd in 3..4096 {
            dec.push_line(90, &format!("W 90 1 0x10000{fd:04x} 18 PEER 10.0.1.5 6379"));
        }
        assert_eq!(dec.peers["0x100000003"].1, 6379);
        dec.push_line(91, "W 91 1 0x100000003 18 PEER 10.0.1.6 8080");
        assert_eq!(dec.peers["0x100000003"], ("10.0.1.6".to_owned(), 8080));
    }

    #[test]
    fn attaches_peer_server_address_and_port_to_client_spans() {
        let mut dec = LiveDecoder::new_auto("orders-svc".into(), "preload_plain".into(), false);
        let mut spans = vec![];
        spans.extend(dec.push_line(90, "W 90 1 0x100000009 20 PEER 10.0.1.5 6379"));
        spans.extend(dec.push_line(100, "W 100 1 0x100000009 18 *2\\r\\n$3\\r\\nGET\\r\\n$1\\r\\nk\\r\\n"));
        spans.extend(dec.push_line(140, "R 140 1 0x100000009 8 $2\\r\\nok\\r\\n"));
        spans.extend(dec.finish());
        assert_eq!(spans.len(), 1);
        assert_eq!(spans[0].attributes["server.address"], "10.0.1.5");
        assert_eq!(spans[0].attributes["server.port"], 6379);
    }
}
