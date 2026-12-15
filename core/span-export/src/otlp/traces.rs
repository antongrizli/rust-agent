//! Borrow span data until serialization. In particular, never build a JSON
//! object per attribute or clone the attribute tree into each enclosing level.
use crate::SpanRecord;
use serde::{Serialize, Serializer};
use serde_json::Value;
use std::borrow::Cow;
use std::collections::BTreeMap;

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub(super) struct Request<'a> {
    resource_spans: Vec<ResourceSpans<'a>>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct ResourceSpans<'a> {
    resource: Resource<'a>,
    scope_spans: [ScopeSpans<'a>; 1],
}

#[derive(Serialize)]
struct Resource<'a> {
    attributes: Vec<Attribute<'a>>,
}

#[derive(Serialize)]
struct ScopeSpans<'a> {
    scope: Scope,
    spans: Vec<Span<'a>>,
}

#[derive(Serialize)]
struct Scope {
    name: &'static str,
    version: &'static str,
}

#[derive(Serialize)]
struct Attribute<'a> {
    key: &'a str,
    value: AnyValue<'a>,
}

#[derive(Serialize)]
enum AnyValue<'a> {
    #[serde(rename = "stringValue")]
    Text(Cow<'a, str>),
    #[serde(rename = "boolValue")]
    Bool(bool),
    #[serde(rename = "intValue")]
    Integer(Decimal<&'a serde_json::Number>),
    #[serde(rename = "doubleValue")]
    Double(f64),
}

// OTLP JSON encodes 64-bit integers as strings. collect_str writes them
// directly into the JSON writer without a temporary heap allocation.
struct Decimal<T>(T);

impl<T: std::fmt::Display> Serialize for Decimal<T> {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.collect_str(&self.0)
    }
}

struct Attributes<'a>(&'a BTreeMap<String, Value>);

impl Serialize for Attributes<'_> {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.collect_seq(self.0.iter().map(|(key, value)| Attribute {
            key,
            value: match value {
                Value::String(s) => AnyValue::Text(Cow::Borrowed(s)),
                Value::Bool(b) => AnyValue::Bool(*b),
                Value::Number(n) if n.is_i64() || n.is_u64() => AnyValue::Integer(Decimal(n)),
                Value::Number(n) => AnyValue::Double(n.as_f64().unwrap_or_default()),
                other => AnyValue::Text(Cow::Owned(other.to_string())),
            },
        }))
    }
}

#[derive(Serialize)]
struct Status<'a> {
    code: u8,
    #[serde(skip_serializing_if = "Option::is_none")]
    message: Option<&'a str>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct Span<'a> {
    trace_id: &'a str,
    span_id: &'a str,
    #[serde(skip_serializing_if = "Option::is_none")]
    parent_span_id: Option<&'a str>,
    flags: u8,
    name: Cow<'a, str>,
    kind: u8,
    start_time_unix_nano: Decimal<u64>,
    end_time_unix_nano: Decimal<u64>,
    attributes: Attributes<'a>,
    status: Status<'a>,
}

impl<'a> From<&'a SpanRecord> for Span<'a> {
    fn from(s: &'a SpanRecord) -> Self {
        let name = match s.attributes.get("url.path").and_then(Value::as_str) {
            Some(path) if !s.name.contains(' ') => Cow::Owned(format!("{} {}", s.name, path)),
            _ => Cow::Borrowed(s.name.as_str()),
        };
        let code = match s.status.as_str() {
            "OK" => 1,
            "ERROR" => 2,
            _ => 0,
        };
        Self {
            trace_id: &s.trace_id,
            span_id: &s.span_id,
            parent_span_id: s.parent_span_id.as_deref(),
            flags: s.trace_flags,
            name,
            kind: match s.kind.as_str() {
                "SERVER" => 2,
                "CLIENT" => 3,
                "PRODUCER" => 4,
                "CONSUMER" => 5,
                _ => 1,
            },
            start_time_unix_nano: Decimal(s.start_unix_ns),
            end_time_unix_nano: Decimal(s.start_unix_ns.saturating_add(s.duration_ns.max(1))),
            attributes: Attributes(&s.attributes),
            status: Status {
                code,
                message: if code == 2 {
                    s.attributes.get("error.type").and_then(Value::as_str)
                } else {
                    None
                },
            },
        }
    }
}

pub(super) fn request<'a>(
    batch: &'a [SpanRecord],
    extra: &'a BTreeMap<String, String>,
) -> Request<'a> {
    let mut groups = BTreeMap::<&str, Vec<Span>>::new();
    for span in batch {
        groups
            .entry(&span.service_name)
            .or_default()
            .push(Span::from(span));
    }
    let resource_spans = groups
        .into_iter()
        .map(|(service, spans)| {
            let attributes = [
                ("service.name", service),
                ("telemetry.sdk.name", "rust-agent"),
                ("telemetry.sdk.language", "rust"),
                ("telemetry.sdk.version", "0.1.0"),
            ]
            .into_iter()
            .chain(
                extra
                    .iter()
                    .filter(|(k, _)| k.as_str() != "service.name")
                    .map(|(k, v)| (k.as_str(), v.as_str())),
            )
            .map(|(key, text)| Attribute {
                key,
                value: AnyValue::Text(Cow::Borrowed(text)),
            })
            .collect();
            ResourceSpans {
                resource: Resource { attributes },
                scope_spans: [ScopeSpans {
                    scope: Scope {
                        name: "rust-agent",
                        version: "0.1.0",
                    },
                    spans,
                }],
            }
        })
        .collect();
    Request { resource_spans }
}
