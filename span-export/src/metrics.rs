//! OpenTelemetry OTLP/HTTP JSON Metrics exporter (/v1/metrics) for TCP/TLS/agent counters.
use crate::otlp::HttpTransport;
use serde_json::{Value, json};
use std::collections::BTreeMap;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

#[derive(Debug, Clone)]
pub struct MetricSnapshot {
    pub service_name: String,
    pub start_unix_ns: u64,
    pub time_unix_ns: u64,
    pub counters: BTreeMap<String, u64>,
}

impl MetricSnapshot {
    /// Parses a JSON metrics snapshot line emitted by `librust_agent_preload.so` on stderr.
    pub fn from_preload_json(line: &str, service_name: &str, start_unix_ns: u64) -> Option<Self> {
        let v: Value = serde_json::from_str(line).ok()?;
        if !v.is_object() || v.get("span_id").is_some() {
            return None;
        }
        let mut counters = BTreeMap::new();
        for (section, obj) in v.as_object()? {
            if let Some(map) = obj.as_object() {
                for (k, val) in map {
                    if let Some(n) = val.as_u64() {
                        counters.insert(format!("rust_agent.{section}.{k}"), n);
                    }
                }
            }
        }
        if counters.is_empty() {
            return None;
        }
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(start_unix_ns, |d| d.as_nanos() as u64);
        Some(Self {
            service_name: service_name.to_owned(),
            start_unix_ns,
            time_unix_ns: now,
            counters,
        })
    }
}

/// Encodes a MetricSnapshot into standard OTLP/HTTP JSON ExportMetricsServiceRequest.
pub fn encode_otlp_metrics_json(snap: &MetricSnapshot) -> Value {
    let metrics: Vec<Value> = snap
        .counters
        .iter()
        .map(|(name, val)| {
            json!({
                "name": name,
                "sum": {
                    "aggregationTemporality": 2,
                    "isMonotonic": true,
                    "dataPoints": [{
                        "startTimeUnixNano": snap.start_unix_ns.to_string(),
                        "timeUnixNano": snap.time_unix_ns.to_string(),
                        "asInt": val.to_string()
                    }]
                }
            })
        })
        .collect();
    json!({
        "resourceMetrics": [{
            "resource": {
                "attributes": [
                    { "key": "service.name", "value": { "stringValue": snap.service_name } },
                    { "key": "telemetry.sdk.name", "value": { "stringValue": "rust-agent" } },
                    { "key": "telemetry.sdk.language", "value": { "stringValue": "rust" } }
                ]
            },
            "scopeMetrics": [{
                "scope": { "name": "rust-agent", "version": "0.1.0" },
                "metrics": metrics
            }]
        }]
    })
}

pub struct OtlpMetricsExporter {
    transport: HttpTransport,
    headers: Vec<(String, String)>,
}

impl OtlpMetricsExporter {
    /// Parses `http://host:port/v1/metrics` or `https://host:port/v1/metrics`.
    pub fn from_endpoint(endpoint: &str) -> Result<Self, String> {
        let transport = HttpTransport::parse(endpoint, "/v1/metrics", Duration::from_secs(2))?;
        Ok(Self { transport, headers: Vec::new() })
    }

    pub fn with_headers(mut self, headers: Vec<(String, String)>) -> Self {
        self.headers = headers;
        self
    }

    #[cfg(feature = "tls")]
    pub fn with_ca_der(mut self, ca_der: &[u8]) -> Result<Self, String> {
        self.transport.set_ca_der(ca_der)?;
        Ok(self)
    }

    pub fn export_snapshot(&self, snap: &MetricSnapshot) -> Result<(), String> {
        let body = serde_json::to_vec(&encode_otlp_metrics_json(snap)).map_err(|e| e.to_string())?;
        let wire = self.transport.build_post(&body, &self.headers);
        self.transport
            .send_once(&wire)
            .map(|_| ())
            .map_err(|e| format!("OTLP metrics export failed: {e}"))
    }
}
