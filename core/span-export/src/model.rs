//! Canonical span record shared across capture sensors and SDK adapters.
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::BTreeMap;

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct SpanRecord {
    #[serde(rename = "service.name")]
    pub service_name: String,
    pub trace_id: String,
    pub span_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub parent_span_id: Option<String>,
    #[serde(default = "default_flags")]
    pub trace_flags: u8,
    pub kind: String,
    pub name: String,
    pub start_unix_ns: u64,
    pub duration_ns: u64,
    pub status: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub outcome: Option<String>,
    #[serde(default)]
    pub attributes: BTreeMap<String, Value>,
}

fn default_flags() -> u8 {
    1
}

impl SpanRecord {
    pub fn end_unix_ns(&self) -> u64 {
        self.start_unix_ns.saturating_add(self.duration_ns)
    }

    /// Convert a sensor record using the same schema as the JSONL bridge.
    pub fn from_sensor(record: &impl Serialize) -> serde_json::Result<Self> {
        serde_json::from_value(serde_json::to_value(record)?)
    }

    pub fn from_json_line(line: &str) -> Option<Self> {
        serde_json::from_str::<Self>(line).ok()
    }
}
