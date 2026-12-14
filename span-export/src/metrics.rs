//! OpenTelemetry OTLP/HTTP JSON Metrics exporter (/v1/metrics) for TCP/TLS/agent counters.
use serde_json::{Value, json};
use std::collections::BTreeMap;
use std::io::{Read, Write};
use std::net::TcpStream;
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
    addr: String,
    host: String,
    path: String,
    timeout: Duration,
}

impl OtlpMetricsExporter {
    pub fn from_endpoint(endpoint: &str) -> Result<Self, String> {
        let rest = endpoint
            .strip_prefix("http://")
            .ok_or_else(|| "OtlpMetricsExporter requires an http:// endpoint".to_owned())?;
        let (host_port, path) = match rest.find('/') {
            Some(i) => (&rest[..i], rest[i..].to_owned()),
            None => (rest, "/v1/metrics".to_owned()),
        };
        let addr = if host_port.contains(':') {
            host_port.to_owned()
        } else {
            format!("{host_port}:80")
        };
        Ok(Self {
            addr,
            host: host_port.to_owned(),
            path,
            timeout: Duration::from_secs(2),
        })
    }

    pub fn export_snapshot(&self, snap: &MetricSnapshot) -> Result<(), String> {
        let body = serde_json::to_vec(&encode_otlp_metrics_json(snap)).map_err(|e| e.to_string())?;
        let req = format!(
            "POST {} HTTP/1.1\r\nHost: {}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
            self.path,
            self.host,
            body.len()
        );
        let mut wire = req.into_bytes();
        wire.extend_from_slice(&body);
        let mut stream = TcpStream::connect(&self.addr).map_err(|e| e.to_string())?;
        let _ = stream.set_read_timeout(Some(self.timeout));
        let _ = stream.set_write_timeout(Some(self.timeout));
        stream.write_all(&wire).map_err(|e| e.to_string())?;
        stream.flush().map_err(|e| e.to_string())?;
        let mut resp = [0u8; 256];
        let n = stream.read(&mut resp).map_err(|e| e.to_string())?;
        let line = std::str::from_utf8(&resp[..n]).ok().and_then(|s| s.lines().next()).unwrap_or("");
        let code: u16 = line.split_whitespace().nth(1).and_then(|c| c.parse().ok()).unwrap_or(0);
        if (200..300).contains(&code) {
            Ok(())
        } else {
            Err(format!("OTLP metrics endpoint returned {code}"))
        }
    }
}
