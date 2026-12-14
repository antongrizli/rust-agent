//! Dynatrace OneAgent SDK adapter abstraction.
//! Implement `OneAgentSink` to bind directly to `liboneagent_sdk.so` C-API calls
//! without touching capture, batching, or protocol parsing.
use crate::{exporter::SpanExporter, model::SpanRecord};
use serde::Serialize;
use std::fs::{File, OpenOptions};
use std::io::{self, Write};
use std::path::Path;

#[derive(Debug, Clone, Serialize)]
pub struct OneAgentWebRequest {
    pub sdk_call: &'static str,
    pub service_name: String,
    pub method: String,
    pub url_or_path: String,
    pub status_code: Option<u16>,
    pub start_unix_ns: u64,
    pub duration_ns: u64,
    pub traceparent: Option<String>,
    pub error: bool,
}

/// Minimal adapter trait matching Dynatrace OneAgent SDK web request tracers.
pub trait OneAgentSink: Send + 'static {
    fn trace_incoming_web_request(&mut self, req: &OneAgentWebRequest) -> Result<(), String>;
    fn trace_outgoing_web_request(&mut self, req: &OneAgentWebRequest) -> Result<(), String>;
    fn flush(&mut self) -> Result<(), String> {
        Ok(())
    }
}

pub struct OneAgentExporter<S: OneAgentSink> {
    sink: S,
}

impl<S: OneAgentSink> OneAgentExporter<S> {
    pub fn new(sink: S) -> Self {
        Self { sink }
    }
}

fn to_oneagent(s: &SpanRecord) -> OneAgentWebRequest {
    let method = s
        .attributes
        .get("http.request.method")
        .and_then(|v| v.as_str())
        .unwrap_or(&s.name)
        .to_owned();
    let url_or_path = s
        .attributes
        .get("url.full")
        .or_else(|| s.attributes.get("url.path"))
        .and_then(|v| v.as_str())
        .unwrap_or("/")
        .to_owned();
    let status_code = s
        .attributes
        .get("http.response.status_code")
        .and_then(|v| v.as_u64())
        .map(|v| v as u16);
    let tag_id = s.parent_span_id.as_deref().unwrap_or(&s.span_id);
    let traceparent = Some(format!("00-{}-{}-{:02x}", s.trace_id, tag_id, s.trace_flags));
    let sdk_call = if s.kind == "CLIENT" {
        "onesdk_outgoingwebrequesttracer_create"
    } else {
        "onesdk_incomingwebrequesttracer_create"
    };
    OneAgentWebRequest {
        sdk_call,
        service_name: s.service_name.clone(),
        method,
        url_or_path,
        status_code,
        start_unix_ns: s.start_unix_ns,
        duration_ns: s.duration_ns,
        traceparent,
        error: s.status == "ERROR",
    }
}

impl<S: OneAgentSink> SpanExporter for OneAgentExporter<S> {
    fn name(&self) -> &'static str {
        "oneagent_sdk"
    }

    fn export_batch(&mut self, batch: &[SpanRecord]) -> Result<(), String> {
        for span in batch {
            let req = to_oneagent(span);
            if span.kind == "CLIENT" {
                self.sink.trace_outgoing_web_request(&req)?;
            } else {
                self.sink.trace_incoming_web_request(&req)?;
            }
        }
        self.sink.flush()
    }
}

/// NDJSON sink recording mapped OneAgent SDK calls for testing or sidecar bridges.
pub struct JsonOneAgentSink<W: Write + Send + 'static> {
    writer: W,
}

impl<W: Write + Send + 'static> JsonOneAgentSink<W> {
    pub fn new(writer: W) -> Self {
        Self { writer }
    }
}

impl JsonOneAgentSink<File> {
    pub fn open(path: impl AsRef<Path>) -> io::Result<Self> {
        let f = OpenOptions::new().create(true).append(true).open(path)?;
        Ok(Self { writer: f })
    }
}

impl<W: Write + Send + 'static> OneAgentSink for JsonOneAgentSink<W> {
    fn trace_incoming_web_request(&mut self, req: &OneAgentWebRequest) -> Result<(), String> {
        let line = serde_json::to_string(req).map_err(|e| e.to_string())?;
        writeln!(self.writer, "{line}").map_err(|e| e.to_string())
    }

    fn trace_outgoing_web_request(&mut self, req: &OneAgentWebRequest) -> Result<(), String> {
        let line = serde_json::to_string(req).map_err(|e| e.to_string())?;
        writeln!(self.writer, "{line}").map_err(|e| e.to_string())
    }

    fn flush(&mut self) -> Result<(), String> {
        self.writer.flush().map_err(|e| e.to_string())
    }
}
