//! Universal pluggable exporter trait and built-in JSONL / fan-out adapters.
use crate::model::SpanRecord;
use std::fs::{File, OpenOptions};
use std::io::{self, Write};
use std::path::Path;

/// Single extension point for plugging in any telemetry SDK (OpenTelemetry, OneAgent, Datadog, etc.).
pub trait SpanExporter: Send + 'static {
    fn name(&self) -> &'static str;
    fn export_batch(&mut self, batch: &[SpanRecord]) -> Result<(), String>;
    fn shutdown(&mut self) {}
}

pub struct JsonlExporter<W: Write + Send + 'static> {
    writer: W,
}

impl<W: Write + Send + 'static> JsonlExporter<W> {
    pub fn new(writer: W) -> Self {
        Self { writer }
    }
}

impl JsonlExporter<File> {
    pub fn open(path: impl AsRef<Path>) -> io::Result<Self> {
        let f = OpenOptions::new().create(true).append(true).open(path)?;
        Ok(Self { writer: f })
    }
}

impl<W: Write + Send + 'static> SpanExporter for JsonlExporter<W> {
    fn name(&self) -> &'static str {
        "jsonl"
    }

    fn export_batch(&mut self, batch: &[SpanRecord]) -> Result<(), String> {
        for span in batch {
            let line = serde_json::to_string(span).map_err(|e| e.to_string())?;
            writeln!(self.writer, "{line}").map_err(|e| e.to_string())?;
        }
        self.writer.flush().map_err(|e| e.to_string())
    }
}

/// Fan-out exporter: sends each batch to multiple SDK adapters simultaneously.
pub struct MultiExporter {
    exporters: Vec<Box<dyn SpanExporter>>,
}

impl MultiExporter {
    pub fn new(exporters: Vec<Box<dyn SpanExporter>>) -> Self {
        Self { exporters }
    }
}

impl SpanExporter for MultiExporter {
    fn name(&self) -> &'static str {
        "multi"
    }

    fn export_batch(&mut self, batch: &[SpanRecord]) -> Result<(), String> {
        let mut errs = vec![];
        for exp in &mut self.exporters {
            if let Err(e) = exp.export_batch(batch) {
                errs.push(format!("{}: {e}", exp.name()));
            }
        }
        if errs.is_empty() { Ok(()) } else { Err(errs.join("; ")) }
    }

    fn shutdown(&mut self) {
        for exp in &mut self.exporters {
            exp.shutdown();
        }
    }
}
