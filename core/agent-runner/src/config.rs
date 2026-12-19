//! Agent configuration: JSON config file + standard OpenTelemetry OTEL_* env vars + auto-detection.
//! Precedence: defaults < config file < OTEL_* env vars < explicit CLI flags.
use crate::sampler::{Sampler, SamplerKind};
use crate::strategy::Mode;
use serde_json::Value;
use span_export::{parse_otel_headers, parse_otel_resource_attributes};
use std::collections::BTreeMap;
use std::env;
use std::fs;
use std::path::{Path, PathBuf};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ExporterKind {
    Jsonl,
    Otlp,
    OneAgent,
}

#[derive(Clone, Debug)]
pub struct SensorsConfig {
    pub mode: Mode,
    pub roles: SensorRoles,
    pub http_server: bool,
    pub http_client: bool,
    pub traceparent_extract: bool,
    pub traceparent_inject: bool,
    pub tls_rustls: bool,
    pub tls_openssl: bool,
    pub http_plain: bool,
    pub postgres: bool,
    pub redis: bool,
    pub mysql: bool,
    pub nats: bool,
    pub kafka: bool,
    pub rabbitmq: bool,
    pub mongodb: bool,
    pub cql: bool,
    pub mqtt: bool,
    pub tds: bool,
    pub websocket: bool,
    pub sqlite: bool,
    pub lmdb: bool,
    pub quic: bool,
    pub http3_fallback_wait_ms: u64,
    pub grpc: bool,
    pub codex: bool,
    pub codex_capture_messages: bool,
    pub codex_capture_tools: bool,
    pub native_otel: bool,
    pub dns: bool,
    pub memcached: bool,
    pub lock_contention: bool,
    pub long_poll: bool,
    pub blocking_fsync: bool,
    pub large_alloc: bool,
    pub rust_panic: bool,

    pub tokio_corr: String,
    pub static_memfd: bool,
    pub tower_events: bool,
    pub metrics: bool,
    pub crash_flush: bool,
    pub signatures_file: Option<PathBuf>,
}

// Shared decoders stay active while either direction is enabled.
#[derive(Clone, Debug, Default)]
pub struct SensorRoles {
    disabled: std::collections::BTreeSet<&'static str>,
}

const PAIRS: &[(&str, &str, &str)] = &[
    ("grpc", "grpc_client", "grpc_server"),
    ("kafka", "kafka_producer", "kafka_consumer"),
    ("mqtt", "mqtt_producer", "mqtt_consumer"),
    ("nats", "nats_producer", "nats_consumer"),
    ("rabbitmq", "rabbitmq_producer", "rabbitmq_consumer"),
    ("websocket", "websocket_send", "websocket_receive"),
];

const CLIENTS: &[&str] = &[
    "postgres", "mysql", "mongodb", "tds", "cql", "redis", "sqlite", "lmdb", "memcached", "dns",
];

const EXTRA: &[&str] = &[
    "http1_client", "http1_server", "http2_client", "http2_server", "http3_client", "http3_server",
    "clickhouse", "elasticsearch", "opensearch", "qdrant", "graphql",
    "aws_sqs_producer", "aws_sqs_consumer", "aws_sns_producer",
    "gcp_pubsub_producer", "gcp_pubsub_consumer", "servicebus",
    "aws", "gcp", "azure", "openai", "azure_openai", "anthropic", "gemini", "ollama",
];

impl SensorRoles {
    fn set(&mut self, key: &'static str, enabled: bool) {
        if enabled {
            self.disabled.remove(key);
        } else {
            self.disabled.insert(key);
        }
    }

    pub fn settings(&self) -> impl Iterator<Item = (&'static str, bool)> {
        PAIRS.iter().flat_map(|&(_, first, second)| [first, second])
            .chain(EXTRA.iter().copied())
            .map(|name| (name, self.enabled(name)))
    }

    pub fn enabled(&self, key: &str) -> bool {
        !self.disabled.contains(key)
    }
}

impl SensorsConfig {
    fn names(&mut self) -> Vec<&'static str> {
        let mut names: Vec<_> = self.switches().map(|(key, _)| key).collect();
        names.extend(self.roles.settings().map(|(key, _)| key));
        names
    }

    fn set_switch(&mut self, name: &str, enabled: bool) -> bool {
        let name = match name.strip_suffix("_client") {
            Some(client) if CLIENTS.contains(&client) => client,
            _ => name,
        };
        for &(group, first, second) in PAIRS {
            if name == group || name == first || name == second {
                if name != second {
                    self.roles.set(first, enabled);
                }
                if name != first {
                    self.roles.set(second, enabled);
                }
                let active = self.roles.enabled(first) || self.roles.enabled(second);
                if let Some((_, switch)) = self.switches().find(|(key, _)| *key == group) {
                    *switch = active;
                    return true;
                }
            }
        }
        if let Some(&key) = EXTRA.iter().find(|&&key| key == name) {
            self.roles.set(key, enabled);
            return true;
        }
        if let Some((_, switch)) = self.switches().find(|(key, _)| *key == name) {
            *switch = enabled;
            return true;
        }
        false
    }

    /// Apply role controls after classification, including crash drains and Tower records.
    pub fn allows_span(&self, span: &span_export::SpanRecord) -> bool {
        if self.roles.disabled.is_empty() && self.http_client && self.http_server && self.grpc {
            return true;
        }
        let attr = |key: &str| span.attributes.get(key).and_then(Value::as_str);
        let server = span.kind == "SERVER";
        let allowed = |key| self.roles.enabled(key);
        if attr("rpc.system") == Some("grpc") {
            if !self.grpc || !allowed(if server { "grpc_server" } else { "grpc_client" }) {
                return false;
            }
        } else if attr("http.request.method").is_some() {
            let enabled = if server { self.http_server } else { self.http_client };
            if !enabled {
                return false;
            }
            let version = match (attr("network.protocol.version"), server) {
                (Some("1" | "1.0" | "1.1"), true) => "http1_server",
                (Some("1" | "1.0" | "1.1"), false) => "http1_client",
                (Some("2"), true) => "http2_server",
                (Some("2"), false) => "http2_client",
                (Some("3"), true) => "http3_server",
                (Some("3"), false) => "http3_client",
                _ => "",
            };
            if !allowed(version) {
                return false;
            }
        }
        if self.roles.disabled.is_empty() {
            return true;
        }
        if let Some(system) = attr("messaging.system") {
            let cloud_role = match (system, span.kind.as_str()) {
                ("aws_sqs", "PRODUCER") => Some("aws_sqs_producer"),
                ("aws_sqs", "CONSUMER") => Some("aws_sqs_consumer"),
                ("aws_sns", "PRODUCER") => Some("aws_sns_producer"),
                ("gcp_pubsub", "PRODUCER") => Some("gcp_pubsub_producer"),
                ("gcp_pubsub", "CONSUMER") => Some("gcp_pubsub_consumer"),
                ("servicebus", _) => Some("servicebus"),
                _ => None,
            };
            if cloud_role.is_some_and(|role| !allowed(role)) {
                return false;
            }
            for &(group, send, receive) in PAIRS {
                if system == group {
                    return match span.kind.as_str() {
                        "PRODUCER" => allowed(send),
                        "CONSUMER" => allowed(receive),
                        _ => true,
                    };
                }
            }
        }
        let provider = match attr("gen_ai.system") {
            Some("az.ai.openai") => Some("azure_openai"),
            Some("gcp.gemini") => Some("gemini"),
            other => other,
        };
        provider.is_none_or(allowed)
            && attr("cloud.provider").is_none_or(allowed)
            && attr("db.system").is_none_or(allowed)
            && (allowed("graphql") || attr("graphql.operation.type").is_none())
    }

    fn apply_sensor_list(&mut self, value: &str) -> Result<(), String> {
        let mut next = self.clone();
        for (index, clause) in value.split(';').enumerate() {
            if clause.trim().is_empty() {
                continue;
            }
            let position = index + 1;
            let invalid = || format!("RUST_AGENT_SENSORS clause {position}: expected enable:name or disable:name");
            let (action, names) = clause.split_once(':').ok_or_else(invalid)?;
            let enabled = match action.trim().to_ascii_lowercase().as_str() {
                "enable" => true,
                "disable" => false,
                _ => return Err(invalid()),
            };
            for (item, raw) in names.split(',').enumerate() {
                let name = raw.trim().to_ascii_lowercase();
                match name.as_str() {
                    "http" => {
                        next.http_server = enabled;
                        next.http_client = enabled;
                    }
                    "tokio_corr" => next.tokio_corr = if enabled { "on" } else { "off" }.into(),
                    _ if next.set_switch(&name, enabled) => {}
                    _ => return Err(format!(
                        "RUST_AGENT_SENSORS clause {position}, item {}: unknown or empty sensor",
                        item + 1
                    )),
                }
            }
        }
        *self = next;
        Ok(())
    }

    // One registry for JSON and environment forms of each boolean switch.
    fn switches(&mut self) -> impl Iterator<Item = (&'static str, &mut bool)> {
        [
            ("http_server", &mut self.http_server),
            ("http_client", &mut self.http_client),
            ("traceparent_extract", &mut self.traceparent_extract),
            ("traceparent_inject", &mut self.traceparent_inject),
            ("tls_rustls", &mut self.tls_rustls),
            ("tls_openssl", &mut self.tls_openssl),
            ("http_plain", &mut self.http_plain),
            ("postgres", &mut self.postgres),
            ("redis", &mut self.redis),
            ("mysql", &mut self.mysql),
            ("nats", &mut self.nats),
            ("kafka", &mut self.kafka),
            ("rabbitmq", &mut self.rabbitmq),
            ("mongodb", &mut self.mongodb),
            ("cql", &mut self.cql),
            ("mqtt", &mut self.mqtt),
            ("tds", &mut self.tds),
            ("websocket", &mut self.websocket),
            ("sqlite", &mut self.sqlite),
            ("lmdb", &mut self.lmdb),
            ("quic", &mut self.quic),
            ("grpc", &mut self.grpc),
            ("codex", &mut self.codex),
            ("codex_capture_messages", &mut self.codex_capture_messages),
            ("codex_capture_tools", &mut self.codex_capture_tools),
            ("native_otel", &mut self.native_otel),
            ("dns", &mut self.dns),
            ("memcached", &mut self.memcached),
            ("lock_contention", &mut self.lock_contention),
            ("long_poll", &mut self.long_poll),
            ("blocking_fsync", &mut self.blocking_fsync),
            ("large_alloc", &mut self.large_alloc),
            ("rust_panic", &mut self.rust_panic),
            ("static_memfd", &mut self.static_memfd),
            ("tower_events", &mut self.tower_events),
            ("metrics", &mut self.metrics),
            ("crash_flush", &mut self.crash_flush),
        ].into_iter()
    }
}

impl Default for SensorsConfig {
    fn default() -> Self {
        Self {
            mode: Mode::Auto,
            roles: SensorRoles::default(),
            http_server: true,
            http_client: true,
            traceparent_extract: true,
            traceparent_inject: true,
            tls_rustls: true,
            tls_openssl: true,
            http_plain: true,
            postgres: true,
            redis: true,
            mysql: true,
            nats: true,
            kafka: true,
            rabbitmq: true,
            mongodb: true,
            cql: true,
            mqtt: true,
            tds: true,
            websocket: true,
            sqlite: true,
            lmdb: true,
            quic: true,
            http3_fallback_wait_ms: crate::http3::DEFAULT_FALLBACK_WAIT_MS,
            grpc: true,
            codex: true,
            codex_capture_messages: false,
            codex_capture_tools: false,
            native_otel: false,
            dns: true,
            memcached: true,
            lock_contention: true,
            long_poll: true,
            blocking_fsync: true,
            large_alloc: true,
            rust_panic: true,

            tokio_corr: "auto".into(),
            static_memfd: true,
            tower_events: true,
            metrics: true,
            crash_flush: true,
            signatures_file: None,
        }
    }
}

#[derive(Clone, Debug)]
pub struct OtlpSettings {
    pub traces_endpoint: String,
    pub metrics_endpoint: Option<String>,
    pub traces_headers: Vec<(String, String)>,
    pub metrics_headers: Vec<(String, String)>,
    pub traces_certificate: Option<PathBuf>,
    pub metrics_certificate: Option<PathBuf>,
    pub timeout_ms: u64,
}

impl Default for OtlpSettings {
    fn default() -> Self {
        Self {
            traces_endpoint: "http://127.0.0.1:4318/v1/traces".into(),
            metrics_endpoint: None,
            traces_headers: Vec::new(),
            metrics_headers: Vec::new(),
            traces_certificate: None,
            metrics_certificate: None,
            timeout_ms: 3000,
        }
    }
}

#[derive(Clone, Debug)]
pub struct AgentConfig {
    pub service_name: Option<String>,
    pub resource_attributes: BTreeMap<String, String>,
    pub exporter: ExporterKind,
    pub jsonl_path: String,
    pub otlp: OtlpSettings,
    pub batch_size: Option<usize>,
    pub flush_ms: u64,
    pub max_queue_size: usize,
    pub otlp_buffer_bytes: usize,
    pub shutdown_ms: u64,
    pub sampler: Sampler,
    pub sensors: SensorsConfig,
    pub config_source: Option<String>,
}

impl Default for AgentConfig {
    fn default() -> Self {
        Self {
            service_name: None,
            resource_attributes: BTreeMap::new(),
            exporter: ExporterKind::Jsonl,
            jsonl_path: "rust-agent-spans.jsonl".into(),
            otlp: OtlpSettings::default(),
            batch_size: None,
            flush_ms: 200,
            max_queue_size: 2048,
            otlp_buffer_bytes: 10 * 1024 * 1024,
            shutdown_ms: 2000,
            sampler: Sampler::default(),
            sensors: SensorsConfig::default(),
            config_source: None,
        }
    }
}

fn append_signal_path(base: &str, signal_path: &str) -> String {
    let trimmed = base.trim_end_matches('/');
    if trimmed.ends_with(signal_path) {
        trimmed.to_owned()
    } else {
        format!("{trimmed}{signal_path}")
    }
}

fn parse_exporter_kind(s: &str) -> Option<ExporterKind> {
    match s.trim().to_ascii_lowercase().as_str() {
        "jsonl" => Some(ExporterKind::Jsonl),
        "otlp" | "otlp_http" | "otlp/http" => Some(ExporterKind::Otlp),
        "oneagent" => Some(ExporterKind::OneAgent),
        _ => None,
    }
}

fn parse_mode(s: &str) -> Option<Mode> {
    match s.trim().to_ascii_lowercase().as_str() {
        "auto" => Some(Mode::Auto),
        "preload" => Some(Mode::Preload),
        "tower" => Some(Mode::Tower),
        _ => None,
    }
}

impl AgentConfig {
    // Resolve only after all config sources, including CLI exporter overrides.
    pub fn resolved_batch_size(&self) -> usize {
        self.batch_size.unwrap_or(match self.exporter {
            ExporterKind::Otlp => 256,
            ExporterKind::Jsonl | ExporterKind::OneAgent => 32,
        })
    }


    /// Auto-discovers config file path: explicit `--config` > `RUST_AGENT_CONFIG` > `./rust-agent.json` > `/etc/rust-agent/config.json`.
    pub fn discover_config_path(cli_path: Option<&Path>) -> Option<PathBuf> {
        if let Some(p) = cli_path {
            return Some(p.to_path_buf());
        }
        if let Ok(p) = env::var("RUST_AGENT_CONFIG")
            && !p.is_empty()
        {
            return Some(PathBuf::from(p));
        }
        for candidate in [Path::new("rust-agent.json"), Path::new("/etc/rust-agent/config.json")] {
            if candidate.is_file() {
                return Some(candidate.to_path_buf());
            }
        }
        None
    }

    pub fn apply_json_str(&mut self, raw: &str, source: &str) -> Result<(), String> {
        let root: Value = serde_json::from_str(raw).map_err(|e| format!("parse {source}: {e}"))?;
        if !root.is_object() {
            return Err(format!("parse {source}: root must be a JSON object"));
        }
        self.config_source = Some(source.to_owned());

        if let Some(svc) = root.get("service").and_then(Value::as_object) {
            if let Some(n) = svc.get("name").and_then(Value::as_str).filter(|s| !s.is_empty()) {
                self.service_name = Some(n.to_owned());
            }
            if let Some(attrs) = svc.get("resource_attributes").and_then(Value::as_object) {
                for (k, v) in attrs {
                    if let Some(s) = v.as_str() {
                        self.resource_attributes.insert(k.clone(), s.to_owned());
                    }
                }
            }
        }
        if let Some(exp) = root.get("exporter").and_then(Value::as_object) {
            if let Some(k) = exp.get("kind").and_then(Value::as_str) {
                self.exporter = parse_exporter_kind(k).ok_or_else(|| format!("unknown exporter kind: {k}"))?;
            }
            if let Some(p) = exp.get("jsonl_path").and_then(Value::as_str) {
                self.jsonl_path = p.to_owned();
            }
            if let Some(otlp) = exp.get("otlp").and_then(Value::as_object) {
                if let Some(base) = otlp.get("endpoint").and_then(Value::as_str).filter(|s| !s.is_empty()) {
                    self.otlp.traces_endpoint = append_signal_path(base, "/v1/traces");
                    if self.otlp.metrics_endpoint.is_none() {
                        self.otlp.metrics_endpoint = Some(append_signal_path(base, "/v1/metrics"));
                    }
                }
                if let Some(t) = otlp.get("traces_endpoint").and_then(Value::as_str).filter(|s| !s.is_empty()) {
                    self.otlp.traces_endpoint = t.to_owned();
                }
                if let Some(m) = otlp.get("metrics_endpoint").and_then(Value::as_str).filter(|s| !s.is_empty()) {
                    self.otlp.metrics_endpoint = Some(m.to_owned());
                }
                if let Some(hdrs) = otlp.get("headers").and_then(Value::as_object) {
                    for (k, v) in hdrs {
                        if let Some(s) = v.as_str() {
                            self.otlp.traces_headers.push((k.clone(), s.to_owned()));
                            self.otlp.metrics_headers.push((k.clone(), s.to_owned()));
                        }
                    }
                }
                if let Some(cert) = otlp.get("certificate").and_then(Value::as_str).filter(|s| !s.is_empty()) {
                    let p = PathBuf::from(cert);
                    self.otlp.traces_certificate = Some(p.clone());
                    self.otlp.metrics_certificate = Some(p);
                }
                if let Some(ms) = otlp.get("timeout_ms").and_then(Value::as_u64) {
                    self.otlp.timeout_ms = ms;
                }
            }
            if let Some(b) = exp.get("batch").and_then(Value::as_object) {
                if let Some(v) = b.get("max_batch_size").and_then(Value::as_u64) { self.batch_size = Some(v as usize); }
                if let Some(v) = b.get("flush_interval_ms").and_then(Value::as_u64) { self.flush_ms = v; }
                if let Some(v) = b.get("otlp_buffer_bytes").and_then(Value::as_u64) { self.otlp_buffer_bytes = v as usize; }
                if let Some(v) = b.get("max_queue_size").and_then(Value::as_u64) { self.max_queue_size = v as usize; }
                if let Some(v) = b.get("shutdown_timeout_ms").and_then(Value::as_u64) { self.shutdown_ms = v; }
            }
        }
        if let Some(s) = root.get("sensors").and_then(Value::as_object) {
            for name in self.sensors.names() {
                let alias = format!("RUST_AGENT_{}", name.to_ascii_uppercase());
                match (s.get(name), s.get(&alias)) {
                    (Some(_), Some(_)) => return Err(format!("duplicate sensors.{name} and {alias}")),
                    (Some(v), _) | (_, Some(v)) => {
                        let enabled = v.as_bool().ok_or_else(|| format!("sensors.{name} must be true or false"))?;
                        self.sensors.set_switch(name, enabled);
                    }
                    _ => {}
                }
            }
            if let Some(m) = s.get("mode").and_then(Value::as_str) {
                self.sensors.mode = parse_mode(m).ok_or_else(|| format!("unknown sensors.mode: {m}"))?;
            }
            if let Some(ms) = s.get("http3_fallback_wait_ms").and_then(Value::as_u64) {
                self.sensors.http3_fallback_wait_ms = ms;
            }
            if let Some(v) = s.get("tokio_corr").or_else(|| s.get("RUST_AGENT_TOKIO_CORR")) {
                self.sensors.tokio_corr = match v {
                    Value::Bool(true) => "on",
                    Value::Bool(false) => "off",
                    Value::String(mode) if matches!(mode.as_str(), "auto" | "on" | "off") => mode,
                    _ => return Err("sensors.tokio_corr must be auto, on, off, true or false".into()),
                }.to_owned();
            }
            if let Some(v) = s.get("signatures_file").and_then(Value::as_str).filter(|p| !p.is_empty()) {
                self.sensors.signatures_file = Some(PathBuf::from(v));
            }
        }
        if let Some(sm) = root.get("sampler").and_then(Value::as_object) {
            if let Some(k) = sm.get("kind").and_then(Value::as_str) {
                self.sampler.kind = SamplerKind::parse(k).ok_or_else(|| format!("unknown sampler.kind: {k}"))?;
            }
            if let Some(r) = sm.get("ratio").and_then(Value::as_f64) {
                self.sampler.ratio = r.clamp(0.0, 1.0);
            }
            if let Some(e) = sm.get("always_sample_errors").and_then(Value::as_bool) {
                self.sampler.always_sample_errors = e;
            }
        }
        Ok(())
    }

    pub fn apply_file(&mut self, path: &Path) -> Result<(), String> {
        let raw = fs::read_to_string(path).map_err(|e| format!("read {}: {e}", path.display()))?;
        self.apply_json_str(&raw, &path.display().to_string())
    }

    /// Individual sensor variables override the grouped RUST_AGENT_SENSORS setting.
    pub fn apply_env<F>(&mut self, get: F) -> Result<(), String>
    where
        F: Fn(&str) -> Option<String>,
    {
        if let Some(list) = get("RUST_AGENT_SENSORS") {
            self.sensors.apply_sensor_list(&list)?;
        }
        if let Some(v) = get("RUST_AGENT_INJECT_W3C") {
            self.sensors.traceparent_inject = !matches!(v.to_ascii_lowercase().as_str(), "0" | "false" | "off");
        }
        for name in self.sensors.names() {
            if let Some(v) = get(&format!("RUST_AGENT_{}", name.to_ascii_uppercase())) {
                match v.to_ascii_lowercase().as_str() {
                    "true" | "1" | "on" => { self.sensors.set_switch(name, true); }
                    "false" | "0" | "off" => { self.sensors.set_switch(name, false); }
                    _ => {}
                }
            }
        }
        if get("RUST_AGENT_NO_STATIC_MEMFD").as_deref() == Some("1") {
            self.sensors.static_memfd = false;
        }
        if let Some(v) = get("OTEL_SERVICE_NAME").filter(|s| !s.is_empty()) {
            self.service_name = Some(v);
        }
        if let Some(v) = get("OTEL_RESOURCE_ATTRIBUTES") {
            let parsed = parse_otel_resource_attributes(&v);
            if let Some(svc) = parsed.get("service.name")
                && self.service_name.is_none()
            {
                self.service_name = Some(svc.clone());
            }
            self.resource_attributes.extend(parsed);
        }
        if let Some(v) = get("OTEL_TRACES_EXPORTER")
            && let Some(k) = parse_exporter_kind(&v)
        {
            self.exporter = k;
        }
        if let Some(base) = get("OTEL_EXPORTER_OTLP_ENDPOINT").filter(|s| !s.is_empty()) {
            self.exporter = ExporterKind::Otlp;
            self.otlp.traces_endpoint = append_signal_path(&base, "/v1/traces");
            if self.sensors.metrics {
                self.otlp.metrics_endpoint = Some(append_signal_path(&base, "/v1/metrics"));
            }
        }
        if let Some(ep) = get("OTEL_EXPORTER_OTLP_TRACES_ENDPOINT").filter(|s| !s.is_empty()) {
            self.exporter = ExporterKind::Otlp;
            self.otlp.traces_endpoint = ep;
        }
        if let Some(ep) = get("OTEL_EXPORTER_OTLP_METRICS_ENDPOINT").filter(|s| !s.is_empty()) {
            self.otlp.metrics_endpoint = Some(ep);
        }
        if let Some(h) = get("OTEL_EXPORTER_OTLP_HEADERS") {
            let parsed = parse_otel_headers(&h);
            self.otlp.traces_headers.extend(parsed.clone());
            self.otlp.metrics_headers.extend(parsed);
        }
        if let Some(h) = get("OTEL_EXPORTER_OTLP_TRACES_HEADERS") {
            self.otlp.traces_headers.extend(parse_otel_headers(&h));
        }
        if let Some(h) = get("OTEL_EXPORTER_OTLP_METRICS_HEADERS") {
            self.otlp.metrics_headers.extend(parse_otel_headers(&h));
        }
        if let Some(c) = get("OTEL_EXPORTER_OTLP_CERTIFICATE").filter(|s| !s.is_empty()) {
            let p = PathBuf::from(c);
            self.otlp.traces_certificate = Some(p.clone());
            self.otlp.metrics_certificate = Some(p);
        }
        if let Some(c) = get("OTEL_EXPORTER_OTLP_TRACES_CERTIFICATE").filter(|s| !s.is_empty()) {
            self.otlp.traces_certificate = Some(PathBuf::from(c));
        }
        if let Some(c) = get("OTEL_EXPORTER_OTLP_METRICS_CERTIFICATE").filter(|s| !s.is_empty()) {
            self.otlp.metrics_certificate = Some(PathBuf::from(c));
        }
        if let Some(ms) = get("OTEL_EXPORTER_OTLP_TIMEOUT").and_then(|s| s.parse::<u64>().ok()) {
            self.otlp.timeout_ms = ms;
        }
        if let Some(n) = get("OTEL_BSP_MAX_EXPORT_BATCH_SIZE").and_then(|s| s.parse::<usize>().ok()) {
            self.batch_size = Some(n);
        }
        if let Some(ms) = get("OTEL_BSP_SCHEDULE_DELAY").and_then(|s| s.parse::<u64>().ok()) {
            self.flush_ms = ms;
        }
        if let Some(n) = get("RUST_AGENT_OTLP_BUFFER_BYTES").and_then(|s| s.parse::<usize>().ok()) {
            self.otlp_buffer_bytes = n;
        }
        if let Some(n) = get("OTEL_BSP_MAX_QUEUE_SIZE").and_then(|s| s.parse::<usize>().ok()) {
            self.max_queue_size = n;
        }
        if let Some(k) = get("OTEL_TRACES_SAMPLER").and_then(|s| SamplerKind::parse(&s)) {
            self.sampler.kind = k;
        }
        if let Some(r) = get("OTEL_TRACES_SAMPLER_ARG").and_then(|s| s.parse::<f64>().ok()) {
            self.sampler.ratio = r.clamp(0.0, 1.0);
        }
        if let Some(m) = get("RUST_AGENT_MODE").and_then(|s| parse_mode(&s)) {
            self.sensors.mode = m;
        }
        if let Some(tc) = get("RUST_AGENT_TOKIO_CORR") {
            match tc.to_ascii_lowercase().as_str() {
                "auto" => self.sensors.tokio_corr = "auto".into(),
                "true" | "on" | "1" => self.sensors.tokio_corr = "on".into(),
                "false" | "off" | "0" => self.sensors.tokio_corr = "off".into(),
                _ => {}
            }
        }
        Ok(())
    }

    /// Automatically derives service.name and standard OTel process/host resource attributes from the target binary.
    pub fn apply_app_autodetect(&mut self, target_bin: &str) {
        let exe_name = Path::new(target_bin)
            .file_name()
            .and_then(|s| s.to_str())
            .filter(|s| !s.is_empty())
            .unwrap_or("unknown_service");
        if self.service_name.is_none() {
            self.service_name = Some(exe_name.to_owned());
        }
        self.resource_attributes
            .entry("process.executable.name".into())
            .or_insert_with(|| exe_name.to_owned());
        self.resource_attributes
            .entry("process.executable.path".into())
            .or_insert_with(|| target_bin.to_owned());
        self.resource_attributes
            .entry("os.type".into())
            .or_insert_with(|| "linux".into());
        self.resource_attributes
            .entry("host.arch".into())
            .or_insert_with(|| env::consts::ARCH.into());
        if !self.resource_attributes.contains_key("host.name") {
            let hostname = env::var("HOSTNAME")
                .ok()
                .filter(|s| !s.is_empty())
                .or_else(|| {
                    fs::read_to_string("/etc/hostname")
                        .ok()
                        .map(|s| s.trim().to_owned())
                        .filter(|s| !s.is_empty())
                });
            if let Some(h) = hostname {
                self.resource_attributes.insert("host.name".into(), h);
            }
        }
    }

    pub fn resolved_service_name(&self) -> String {
        self.service_name.clone().unwrap_or_else(|| "unknown_service".into())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn roles_can_be_overridden_independently() {
        for &(group, first, second) in PAIRS {
            let mut cfg = AgentConfig::default();
            let list = format!("disable:{group};enable:{first}");
            cfg.apply_env(|key| (key == "RUST_AGENT_SENSORS").then(|| list.clone())).unwrap();
            assert!(cfg.sensors.roles.enabled(first));
            assert!(!cfg.sensors.roles.enabled(second));
            assert!(*cfg.sensors.switches().find(|(key, _)| *key == group).unwrap().1);
            let json = serde_json::json!({"sensors": {(group):true, (first):false}});
            cfg.apply_json_str(&json.to_string(), "roles").unwrap();
            assert!(!cfg.sensors.roles.enabled(first));
            assert!(cfg.sensors.roles.enabled(second));
            let var = format!("RUST_AGENT_{}", second.to_ascii_uppercase());
            cfg.apply_env(|key| (key == var).then(|| "false".into())).unwrap();
            assert!(!*cfg.sensors.switches().find(|(key, _)| *key == group).unwrap().1);
        }
    }

    #[test]
    fn grouped_sensors_override_json_before_individual_variables() {
        let mut cfg = AgentConfig::default();
        cfg.apply_json_str(r#"{"sensors":{"http_client":false,"metrics":false,"redis":false}}"#, "test").unwrap();
        cfg.apply_env(|key| Some(match key {
            "RUST_AGENT_SENSORS" => " disable:http ; ENABLE: HTTP, grpc,metrics ;disable:mqtt,dns,tokio_corr;",
            "RUST_AGENT_DNS" => "true",
            "OTEL_EXPORTER_OTLP_ENDPOINT" => "http://collector:4318",
            _ => return None,
        }.into())).unwrap();
        assert!(cfg.sensors.http_client && cfg.sensors.http_server && cfg.sensors.grpc);
        assert!(cfg.sensors.dns && !cfg.sensors.mqtt && !cfg.sensors.redis);
        assert_eq!(cfg.sensors.tokio_corr, "off");
        assert_eq!(cfg.otlp.metrics_endpoint.as_deref(), Some("http://collector:4318/v1/metrics"));
    }

    #[test]
    fn malformed_sensor_lists_fail_atomically_without_echoing_input() {
        let mut cfg = AgentConfig::default();
        for value in ["disable:dns;enable:TEST_SECRET", "allow:http", "disable:", "enable", "disable:dns,"] {
            let error = cfg.apply_env(|key| (key == "RUST_AGENT_SENSORS").then(|| value.into())).unwrap_err();
            assert!(error.contains("RUST_AGENT_SENSORS") && !error.contains("TEST_SECRET"));
            assert!(cfg.sensors.dns);
        }
        cfg.sensors.apply_sensor_list("  ").unwrap();
        assert!(cfg.sensors.dns);
    }

    #[test]
    fn all_sensor_switches_are_documented_and_configurable() {
        let example: Value = serde_json::from_str(include_str!("../../../deploy/rust-agent.example.json")).unwrap();
        let mut cfg = AgentConfig::default();
        for (name, default) in SensorsConfig::default().switches() {
            assert_eq!(example["sensors"][name].as_bool(), Some(*default), "{name}");
            let key = format!("RUST_AGENT_{}", name.to_ascii_uppercase());
            for value in [true, false] {
                let action = if value { "enable" } else { "disable" };
                cfg.sensors.apply_sensor_list(&format!("{action}:{name}")).unwrap();
                assert_eq!(*cfg.sensors.switches().find(|(k, _)| *k == name).unwrap().1, value);
                for field in [name, key.as_str()] {
                    let json = serde_json::json!({"sensors":{(field):value}});
                    cfg.apply_json_str(&json.to_string(), "test").unwrap();
                    assert_eq!(*cfg.sensors.switches().find(|(k,_)| *k == name).unwrap().1, value);
                }
                cfg.apply_env(|k| (k == key).then(|| (!value).to_string())).unwrap();
                assert_eq!(*cfg.sensors.switches().find(|(k,_)| *k == name).unwrap().1, !value);
            }
        }
        cfg.apply_json_str(r#"{"sensors":{"tokio_corr":false}}"#, "test").unwrap();
        assert_eq!(cfg.sensors.tokio_corr, "off");
        cfg.apply_env(|k| (k == "RUST_AGENT_TOKIO_CORR").then(|| "true".into())).unwrap();
        assert_eq!(cfg.sensors.tokio_corr, "on");
        assert!(cfg.apply_json_str(r#"{"sensors":{"native_otel":"false"}}"#, "invalid").is_err());
        assert!(cfg.apply_json_str(r#"{"sensors":{"native_otel":true,"RUST_AGENT_NATIVE_OTEL":false}}"#, "duplicate").is_err());
    }

    #[test]
    fn otlp_buffer_budget_accepts_byte_limits_and_explicit_disable() {
        let mut cfg = AgentConfig::default();
        assert_eq!(cfg.otlp_buffer_bytes, 10 * 1024 * 1024);
        cfg.apply_json_str(r#"{"exporter":{"kind":"otlp","batch":{"otlp_buffer_bytes":4096}}}"#, "test").unwrap();
        assert_eq!(cfg.otlp_buffer_bytes, 4096);
        cfg.apply_env(|key| (key == "RUST_AGENT_OTLP_BUFFER_BYTES").then(|| "0".into())).unwrap();
        assert_eq!(cfg.otlp_buffer_bytes, 0);
        assert_eq!(cfg.max_queue_size, 2048);
    }

    #[test]
    fn deployment_example_accepts_high_load_buffer_override() {
        let mut cfg = AgentConfig::default();
        cfg.apply_json_str(
            include_str!("../../../deploy/rust-agent.example.json"),
            "deploy/rust-agent.example.json",
        ).unwrap();
        assert_eq!(cfg.exporter, ExporterKind::Otlp);
        assert_eq!(cfg.otlp_buffer_bytes, 10 * 1024 * 1024);
        cfg.apply_env(|key| (key == "RUST_AGENT_OTLP_BUFFER_BYTES").then(|| "16777216".into())).unwrap();
        assert_eq!(cfg.otlp_buffer_bytes, 16 * 1024 * 1024);
        assert_eq!(cfg.resolved_batch_size(), 256);
        assert_eq!(cfg.max_queue_size, 2048);
    }

    #[test]
    fn otlp_batch_default_respects_explicit_limits_and_exporter_changes() {
        let mut cfg = AgentConfig::default();
        assert_eq!(cfg.resolved_batch_size(), 32);
        cfg.exporter = ExporterKind::Otlp;
        assert_eq!(cfg.resolved_batch_size(), 256);
        cfg.exporter = ExporterKind::OneAgent;
        assert_eq!(cfg.resolved_batch_size(), 32);
        cfg.apply_json_str(r#"{"exporter":{"kind":"otlp","batch":{"max_batch_size":32}}}"#, "test").unwrap();
        assert_eq!(cfg.resolved_batch_size(), 32);
        cfg.apply_env(|k| (k == "OTEL_BSP_MAX_EXPORT_BATCH_SIZE").then(|| "64".into())).unwrap();
        assert_eq!(cfg.resolved_batch_size(), 64);
    }

    #[test]
    fn json_config_and_otel_env_precedence_and_sensors() {
        let mut cfg = AgentConfig::default();
        cfg.apply_json_str(
            r#"{
                "service": { "name": "from-file", "resource_attributes": { "deployment.environment": "staging" } },
                "exporter": {
                    "kind": "otlp",
                    "otlp": { "endpoint": "https://otel.local:4318", "headers": { "x-file": "1" }, "timeout_ms": 5000 },
                    "batch": { "max_batch_size": 64, "flush_interval_ms": 500 }
                },
                "sensors": {
                    "http_server": true,
                    "http3_fallback_wait_ms": 1250,
                    "http_client": false,
                    "traceparent_extract": false,
                    "traceparent_inject": true,
                    "tls_openssl": false,
                    "kafka": false,
                    "rabbitmq": false,
                    "metrics": false,
                    "crash_flush": false
                }
            }"#,
            "test.json",
        )
        .unwrap();

        assert_eq!(cfg.service_name.as_deref(), Some("from-file"));
        assert_eq!(cfg.sensors.http3_fallback_wait_ms, 1250);
        assert_eq!(cfg.otlp.traces_endpoint, "https://otel.local:4318/v1/traces");
        assert_eq!(cfg.otlp.metrics_endpoint.as_deref(), Some("https://otel.local:4318/v1/metrics"));
        assert!(!cfg.sensors.http_client);
        assert!(!cfg.sensors.traceparent_extract);
        assert!(cfg.sensors.traceparent_inject);
        assert!(!cfg.sensors.tls_openssl);
        assert!(!cfg.sensors.kafka);
        assert!(!cfg.sensors.rabbitmq);
        assert!(!cfg.sensors.metrics);
        assert!(!cfg.sensors.crash_flush);

        // Standard OTEL_* env vars override file config.
        let mut env_map = BTreeMap::new();
        env_map.insert("OTEL_SERVICE_NAME", "from-env");
        env_map.insert("OTEL_EXPORTER_OTLP_TRACES_ENDPOINT", "https://prod.otel:4318/v1/traces");
        env_map.insert("OTEL_EXPORTER_OTLP_HEADERS", "Authorization=Bearer%20tok");
        env_map.insert("OTEL_RESOURCE_ATTRIBUTES", "deployment.environment=prod,service.version=2.1");
        cfg.apply_env(|k| env_map.get(k).map(|s| (*s).to_owned())).unwrap();

        assert_eq!(cfg.service_name.as_deref(), Some("from-env"));
        assert_eq!(cfg.otlp.traces_endpoint, "https://prod.otel:4318/v1/traces");
        assert!(cfg.otlp.traces_headers.contains(&("Authorization".into(), "Bearer tok".into())));
        assert_eq!(cfg.resource_attributes.get("deployment.environment").map(String::as_str), Some("prod"));
        assert_eq!(cfg.resource_attributes.get("service.version").map(String::as_str), Some("2.1"));
    }

    #[test]
    fn autodetects_service_name_and_resource_from_binary() {
        let mut cfg = AgentConfig::default();
        cfg.apply_app_autodetect("/usr/local/bin/orders-api");
        assert_eq!(cfg.resolved_service_name(), "orders-api");
        assert_eq!(cfg.resource_attributes.get("process.executable.name").map(String::as_str), Some("orders-api"));
        assert_eq!(cfg.resource_attributes.get("os.type").map(String::as_str), Some("linux"));
    }
}
