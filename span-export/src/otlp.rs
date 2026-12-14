//! OpenTelemetry OTLP/HTTP JSON exporter (/v1/traces) with zero external HTTP dependencies.
use crate::{exporter::SpanExporter, model::SpanRecord};
use serde_json::{Value, json};
use std::collections::BTreeMap;
use std::io::{Read, Write};
use std::net::TcpStream;
use std::time::Duration;

fn otlp_any_value(v: &Value) -> Value {
    match v {
        Value::String(s) => json!({ "stringValue": s }),
        Value::Bool(b) => json!({ "boolValue": b }),
        Value::Number(n) => {
            if let Some(i) = n.as_i64() {
                json!({ "intValue": i.to_string() })
            } else if let Some(u) = n.as_u64() {
                json!({ "intValue": u.to_string() })
            } else {
                json!({ "doubleValue": n.as_f64().unwrap_or(0.0) })
            }
        }
        _ => json!({ "stringValue": v.to_string() }),
    }
}

/// Encodes a batch of SpanRecords into a standard OTLP/HTTP JSON ExportTraceServiceRequest.
pub fn encode_otlp_json(batch: &[SpanRecord]) -> Value {
    let mut by_service: BTreeMap<&str, Vec<Value>> = BTreeMap::new();
    for s in batch {
        let kind = match s.kind.as_str() {
            "SERVER" => 2,
            "CLIENT" => 3,
            "PRODUCER" => 4,
            "CONSUMER" => 5,
            _ => 1,
        };
        let status_code = match s.status.as_str() {
            "OK" => 1,
            "ERROR" => 2,
            _ => 0,
        };
        let attrs: Vec<Value> = s
            .attributes
            .iter()
            .map(|(k, v)| json!({ "key": k, "value": otlp_any_value(v) }))
            .collect();
        let mut span = json!({
            "traceId": s.trace_id,
            "spanId": s.span_id,
            "name": s.name,
            "kind": kind,
            "startTimeUnixNano": s.start_unix_ns.to_string(),
            "endTimeUnixNano": s.end_unix_ns().to_string(),
            "attributes": attrs,
            "status": { "code": status_code }
        });
        if let Some(p) = &s.parent_span_id {
            span["parentSpanId"] = json!(p);
        }
        by_service.entry(&s.service_name).or_default().push(span);
    }
    let resource_spans: Vec<Value> = by_service
        .into_iter()
        .map(|(svc, spans)| {
            json!({
                "resource": {
                    "attributes": [
                        { "key": "service.name", "value": { "stringValue": svc } }
                    ]
                },
                "scopeSpans": [{
                    "scope": { "name": "rust-agent", "version": "0.1.0" },
                    "spans": spans
                }]
            })
        })
        .collect();
    json!({ "resourceSpans": resource_spans })
}

pub struct OtlpHttpExporter {
    addr: String,
    host: String,
    path: String,
    headers: Vec<(String, String)>,
    timeout: Duration,
}

impl OtlpHttpExporter {
    /// Parses `http://host:port/v1/traces` (plaintext HTTP/1.1 collector endpoint).
    pub fn from_endpoint(endpoint: &str, headers: Vec<(String, String)>) -> Result<Self, String> {
        let rest = endpoint
            .strip_prefix("http://")
            .ok_or_else(|| "OtlpHttpExporter requires an http:// endpoint".to_owned())?;
        let (host_port, path) = match rest.find('/') {
            Some(i) => (&rest[..i], rest[i..].to_owned()),
            None => (rest, "/v1/traces".to_owned()),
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
            headers,
            timeout: Duration::from_secs(3),
        })
    }
}

impl SpanExporter for OtlpHttpExporter {
    fn name(&self) -> &'static str {
        "otlp_http_json"
    }

    fn export_batch(&mut self, batch: &[SpanRecord]) -> Result<(), String> {
        let body = serde_json::to_vec(&encode_otlp_json(batch)).map_err(|e| e.to_string())?;
        let mut stream = TcpStream::connect(&self.addr).map_err(|e| e.to_string())?;
        let _ = stream.set_read_timeout(Some(self.timeout));
        let _ = stream.set_write_timeout(Some(self.timeout));
        let mut req = format!(
            "POST {} HTTP/1.1\r\nHost: {}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n",
            self.path,
            self.host,
            body.len()
        );
        for (k, v) in &self.headers {
            req.push_str(&format!("{k}: {v}\r\n"));
        }
        req.push_str("\r\n");
        let mut wire = req.into_bytes();
        wire.extend_from_slice(&body);
        stream.write_all(&wire).map_err(|e| e.to_string())?;
        stream.flush().map_err(|e| e.to_string())?;
        let mut resp = [0u8; 256];
        let n = stream.read(&mut resp).map_err(|e| e.to_string())?;
        let status_line = std::str::from_utf8(&resp[..n])
            .ok()
            .and_then(|s| s.lines().next())
            .unwrap_or("");
        let code: u16 = status_line
            .split_whitespace()
            .nth(1)
            .and_then(|c| c.parse().ok())
            .unwrap_or(0);
        if (200..300).contains(&code) {
            Ok(())
        } else {
            Err(format!("OTLP endpoint returned status {code} ({status_line})"))
        }
    }
}
