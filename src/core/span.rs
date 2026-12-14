use std::collections::BTreeMap;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, mpsc};
use std::time::{Instant, SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Serialize};

use crate::context::{Context, encode_hex};

pub type Attributes = BTreeMap<String, serde_json::Value>;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "UPPERCASE")]
pub enum Kind {
    Server,
    Client,
    Internal,
    Producer,
    Consumer,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Outcome {
    Response(u16),
    Ok,
    Failure(&'static str),
    Dropped,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Record<A = Attributes> {
    #[serde(rename = "service.name")]
    pub service_name: String,
    pub trace_id: String,
    pub span_id: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub parent_span_id: Option<String>,
    pub trace_flags: u8,
    pub kind: Kind,
    pub name: String,
    pub start_unix_ns: u64,
    pub duration_ns: u64,
    pub status: String,
    pub outcome: String,
    pub attributes: A,
}

impl Record {
    /// Keep the common envelope when an exporter serializes additional attributes.
    pub fn map_attributes<A>(self, f: impl FnOnce(Attributes) -> A) -> Record<A> {
        Record {
            service_name: self.service_name,
            trace_id: self.trace_id,
            span_id: self.span_id,
            parent_span_id: self.parent_span_id,
            trace_flags: self.trace_flags,
            kind: self.kind,
            name: self.name,
            start_unix_ns: self.start_unix_ns,
            duration_ns: self.duration_ns,
            status: self.status,
            outcome: self.outcome,
            attributes: f(self.attributes),
        }
    }
}

#[derive(Clone, Debug)]
pub struct Recorder {
    service: Arc<str>,
    sink: Arc<Sink>,
}

#[derive(Debug)]
enum Sink {
    Memory(Mutex<Vec<Record>>),
    Queue(mpsc::SyncSender<Record>, AtomicU64),
    Hybrid(Mutex<Vec<Record>>),
}

impl Recorder {
    pub fn new(service: &str) -> Recorder {
        Recorder {
            service: Arc::from(service),
            sink: Arc::new(Sink::Memory(Mutex::new(Vec::new()))),
        }
    }

    /// Hybrid recorder: streams completed spans into `libtls_preload.so` when loaded
    /// (O(1) memory), and falls back to in-memory storage when running standalone/in tests.
    pub fn hybrid(service: &str) -> Recorder {
        Recorder {
            service: Arc::from(service),
            sink: Arc::new(Sink::Hybrid(Mutex::new(Vec::new()))),
        }
    }

    /// Streaming recorders never retain a second in-memory history.
    pub fn bounded(service: &str, capacity: usize) -> (Self, mpsc::Receiver<Record>) {
        let (tx, rx) = mpsc::sync_channel(capacity);
        (
            Self {
                service: Arc::from(service),
                sink: Arc::new(Sink::Queue(tx, AtomicU64::new(0))),
            },
            rx,
        )
    }

    pub fn lost(&self) -> u64 {
        match self.sink.as_ref() {
            Sink::Memory(_) | Sink::Hybrid(_) => 0,
            Sink::Queue(_, lost) => lost.load(Ordering::Relaxed),
        }
    }

    pub fn records(&self) -> Vec<Record> {
        match self.sink.as_ref() {
            Sink::Memory(records) | Sink::Hybrid(records) => {
                records.lock().unwrap_or_else(|e| e.into_inner()).clone()
            }
            Sink::Queue(_, _) => Vec::new(),
        }
    }

    pub fn start(&self, kind: Kind, parent: Option<&Context>) -> ActiveSpan {
        self.start_at(kind, parent, Instant::now(), SystemTime::now())
    }

    pub fn start_at(
        &self,
        kind: Kind,
        parent: Option<&Context>,
        started_at: Instant,
        wall: SystemTime,
    ) -> ActiveSpan {
        let context = Context::child(parent);
        let parent_span_id = parent.map(|p| encode_hex(&p.span_id));
        let start_unix_ns = wall
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos() as u64)
            .unwrap_or(0);
        ActiveSpan {
            context,
            pending: Some(PendingSpan {
                recorder: self.clone(),
                parent_span_id,
                kind,
                name: String::from("HTTP"),
                start_unix_ns,
                started_at,
                attributes: Attributes::new(),
            }),
        }
    }

    fn push(&self, record: Record) {
        match self.sink.as_ref() {
            Sink::Memory(records) => records
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .push(record),
            Sink::Queue(tx, lost) => {
                if tx.try_send(record).is_err() {
                    lost.fetch_add(1, Ordering::Relaxed);
                }
            }
            Sink::Hybrid(records) => {
                if !crate::bridge::emit_record(&record) {
                    records
                        .lock()
                        .unwrap_or_else(|e| e.into_inner())
                        .push(record);
                }
            }
        }
    }
}

struct PendingSpan {
    recorder: Recorder,
    parent_span_id: Option<String>,
    kind: Kind,
    name: String,
    start_unix_ns: u64,
    started_at: Instant,
    attributes: Attributes,
}

pub struct ActiveSpan {
    context: Context,
    pending: Option<PendingSpan>,
}

impl ActiveSpan {
    pub fn context(&self) -> &Context {
        &self.context
    }

    pub fn set_request(&mut self, name: String, attrs: Attributes) {
        if let Some(pending) = self.pending.as_mut() {
            pending.name = name;
            if pending.attributes.is_empty() {
                pending.attributes = attrs;
            } else {
                pending.attributes.extend(attrs);
            }
        }
    }

    /// Build a record using the duration measured before asynchronous export.
    pub fn into_record(
        mut self,
        outcome: Outcome,
        attrs: Attributes,
        elapsed: std::time::Duration,
    ) -> Option<Record> {
        let pending = self.pending.take()?;
        Some(
            build(
                pending,
                &self.context,
                outcome,
                attrs,
                elapsed.as_nanos() as u64,
            )
            .1,
        )
    }

    pub fn finish(mut self, outcome: Outcome, attrs: Attributes) {
        if let Some(pending) = self.pending.take() {
            complete(pending, &self.context, outcome, attrs);
        }
    }
}

impl Drop for ActiveSpan {
    fn drop(&mut self) {
        if let Some(pending) = self.pending.take() {
            complete(pending, &self.context, Outcome::Dropped, Attributes::new());
        }
    }
}

fn complete(pending: PendingSpan, context: &Context, outcome: Outcome, attrs: Attributes) {
    let elapsed = pending.started_at.elapsed().as_nanos() as u64;
    let (recorder, record) = build(pending, context, outcome, attrs, elapsed);
    recorder.push(record);
}

fn build(
    mut pending: PendingSpan,
    context: &Context,
    outcome: Outcome,
    response_attrs: Attributes,
    duration_ns: u64,
) -> (Recorder, Record) {
    pending.attributes.extend(response_attrs);

    let (outcome_str, status_str) = match outcome {
        Outcome::Response(code) => {
            pending.attributes.insert(
                "http.response.status_code".to_owned(),
                serde_json::json!(code),
            );
            let is_error = match pending.kind {
                Kind::Server => code >= 500,
                Kind::Client => code >= 400,
                Kind::Internal | Kind::Producer | Kind::Consumer => false,
            };
            if is_error {
                pending
                    .attributes
                    .insert("error.type".to_owned(), serde_json::json!(code.to_string()));
                ("response", "ERROR")
            } else {
                pending.attributes.remove("error.type");
                ("response", "UNSET")
            }
        }
        Outcome::Ok => {
            pending.attributes.remove("error.type");
            ("ok", "UNSET")
        }
        Outcome::Failure(reason) => {
            pending.attributes.remove("http.response.status_code");
            pending
                .attributes
                .entry("error.type".to_owned())
                .or_insert_with(|| serde_json::json!(reason));
            ("failure", "ERROR")
        }
        Outcome::Dropped => {
            pending.attributes.remove("http.response.status_code");
            pending.attributes.remove("error.type");
            ("dropped", "UNSET")
        }
    };

    let record = Record {
        service_name: pending.recorder.service.to_string(),
        trace_id: context.trace_id_hex(),
        span_id: context.span_id_hex(),
        parent_span_id: pending.parent_span_id,
        trace_flags: context.flags,
        kind: pending.kind,
        name: pending.name,
        start_unix_ns: pending.start_unix_ns,
        duration_ns,
        status: status_str.to_owned(),
        outcome: outcome_str.to_owned(),
        attributes: pending.attributes,
    };
    (pending.recorder, record)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bounded_overflow() {
        let (rec, rx) = Recorder::bounded("test", 1);
        for _ in 0..2 {
            drop(rec.start(Kind::Client, None));
        }
        assert_eq!(rec.lost(), 1);
        assert!(rec.records().is_empty());
        assert_eq!(rx.try_recv().unwrap().outcome, "dropped");
        drop(rx);
        drop(rec.start(Kind::Client, None));
        assert_eq!(rec.lost(), 2);
    }

    #[test]
    fn status_by_role() {
        let rec = Recorder::new("svc");

        for (kind, code, expected_status, expected_err) in [
            (Kind::Server, 200, "UNSET", None),
            (Kind::Server, 302, "UNSET", None),
            (Kind::Server, 404, "UNSET", None),
            (Kind::Server, 503, "ERROR", Some("503")),
            (Kind::Client, 200, "UNSET", None),
            (Kind::Client, 302, "UNSET", None),
            (Kind::Client, 404, "ERROR", Some("404")),
            (Kind::Client, 503, "ERROR", Some("503")),
        ] {
            let mut span = rec.start(kind, None);
            span.set_request("GET".to_owned(), Attributes::new());
            span.finish(Outcome::Response(code), Attributes::new());
            let record = rec.records().pop().unwrap();
            let row = serde_json::to_value(&record).unwrap();
            assert_eq!(row["status"], expected_status);
            assert_eq!(row["outcome"], "response");
            assert_eq!(row["attributes"]["http.response.status_code"], code);
            match expected_err {
                Some(err) => assert_eq!(row["attributes"]["error.type"], err),
                None => assert!(row["attributes"].get("error.type").is_none()),
            }
        }

        let span = rec.start(Kind::Client, None);
        span.finish(Outcome::Failure("timeout"), Attributes::new());
        let timeout = serde_json::to_value(rec.records().pop().unwrap()).unwrap();
        assert_eq!(timeout["status"], "ERROR");
        assert_eq!(timeout["outcome"], "failure");
        assert_eq!(timeout["attributes"]["error.type"], "timeout");
        assert!(
            timeout["attributes"]
                .get("http.response.status_code")
                .is_none()
        );
    }

    #[test]
    fn finish_once() {
        let rec = Recorder::new("svc");
        let clone = rec.clone();

        let mut s1 = rec.start(Kind::Server, None);
        s1.set_request("GET".to_owned(), Attributes::new());
        s1.finish(Outcome::Response(404), Attributes::new());

        {
            let mut s2 = clone.start(Kind::Client, None);
            s2.set_request("GET".to_owned(), Attributes::new());
            // Dropped without calling finish.
        }

        let rows: Vec<serde_json::Value> = rec
            .records()
            .into_iter()
            .map(|r| serde_json::to_value(r).unwrap())
            .collect();
        assert_eq!(rows.len(), 2);
        assert_eq!(rows[0]["status"], "UNSET");
        assert_eq!(rows[1]["outcome"], "dropped");
        assert_eq!(rows[1]["status"], "UNSET");
        assert!(
            rows[1]["attributes"]
                .get("http.response.status_code")
                .is_none()
        );
        assert!(rows[1]["attributes"].get("error.type").is_none());

        let mut c404 = rec.start(Kind::Client, None);
        c404.set_request("GET".to_owned(), Attributes::new());
        c404.finish(Outcome::Response(404), Attributes::new());
        let client_404 = serde_json::to_value(rec.records().pop().unwrap()).unwrap();
        assert_eq!(client_404["attributes"]["error.type"], "404");
    }

    #[test]
    fn record_json() {
        let rec = Recorder::new("service-a");
        let root_span = rec.start(Kind::Server, None);
        let root_ctx = root_span.context().clone();
        root_span.finish(Outcome::Response(200), Attributes::new());

        let child_span = rec.start(Kind::Client, Some(&root_ctx));
        child_span.finish(Outcome::Response(200), Attributes::new());

        let records = rec.records();
        let root_json = serde_json::to_value(&records[0]).unwrap();
        assert_eq!(root_json["service.name"], "service-a");
        assert_eq!(root_json["kind"], "SERVER");
        assert_eq!(root_json["trace_id"].as_str().unwrap().len(), 32);
        assert_eq!(root_json["span_id"].as_str().unwrap().len(), 16);
        assert!(root_json.get("parent_span_id").is_none());
        assert!(root_json["start_unix_ns"].is_u64());
        assert!(root_json["duration_ns"].is_u64());

        let child_json = serde_json::to_value(&records[1]).unwrap();
        assert_eq!(child_json["kind"], "CLIENT");
        assert_eq!(child_json["trace_id"], root_json["trace_id"]);
        assert_eq!(child_json["parent_span_id"], root_json["span_id"]);
        assert_ne!(child_json["span_id"], root_json["span_id"]);
    }
}
