//! Universal continuous batched span export library with pluggable SDK adapters
//! (OpenTelemetry OTLP/HTTP JSON, Dynatrace OneAgent SDK, JSONL, MultiExporter).
pub mod batch;
pub mod exporter;
pub mod metrics;
pub mod model;
pub mod oneagent;
pub mod otlp;

pub use batch::{BatchConfig, BatchProcessor, BatchStats};
pub use exporter::{JsonlExporter, MultiExporter, SpanExporter};
pub use metrics::{MetricSnapshot, OtlpMetricsExporter, encode_otlp_metrics_json};
pub use model::SpanRecord;
pub use oneagent::{JsonOneAgentSink, OneAgentExporter, OneAgentSink, OneAgentWebRequest};
pub use otlp::{OtlpHttpExporter, encode_otlp_json};

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    use std::collections::BTreeMap;
    use std::io::{Read, Write};
    use std::net::TcpListener;
    use std::sync::{Arc, Mutex};
    use std::thread;
    use std::time::Duration;

    fn sample_span(kind: &str, path: &str, code: u16) -> SpanRecord {
        let mut attributes = BTreeMap::new();
        attributes.insert("http.request.method".into(), json!("GET"));
        attributes.insert("url.path".into(), json!(path));
        attributes.insert("http.response.status_code".into(), json!(code));
        SpanRecord {
            service_name: "orders".into(),
            trace_id: "00000000000000000000000000000001".into(),
            span_id: "0000000000000002".into(),
            parent_span_id: (kind == "SERVER").then(|| "0000000000000001".into()),
            trace_flags: 1,
            kind: kind.into(),
            name: "GET".into(),
            start_unix_ns: 1_000_000,
            duration_ns: 5_000,
            status: if code >= 500 { "ERROR" } else { "UNSET" }.into(),
            outcome: Some("response".into()),
            attributes,
        }
    }

    struct MemExporter {
        batches: Arc<Mutex<Vec<usize>>>,
    }
    impl SpanExporter for MemExporter {
        fn name(&self) -> &'static str { "mem" }
        fn export_batch(&mut self, batch: &[SpanRecord]) -> Result<(), String> {
            self.batches.lock().unwrap().push(batch.len());
            Ok(())
        }
    }

    #[test]
    fn continuous_batching_flushes_by_size_and_timer_before_shutdown() {
        let batches = Arc::new(Mutex::new(vec![]));
        let proc = BatchProcessor::start(
            Box::new(MemExporter { batches: batches.clone() }),
            BatchConfig { max_batch_size: 2, flush_interval: Duration::from_millis(50), max_queue_size: 16 },
        );
        proc.enqueue(sample_span("SERVER", "/1", 200));
        proc.enqueue(sample_span("SERVER", "/2", 200));
        proc.enqueue(sample_span("SERVER", "/3", 503));
        // Wait for timer flush while processor is still running (before shutdown!).
        thread::sleep(Duration::from_millis(120));
        let mid = proc.stats();
        assert_eq!(mid.exported, 3);
        assert_eq!(*batches.lock().unwrap(), vec![2, 1]);
        let end = proc.shutdown();
        assert_eq!((end.enqueued, end.exported, end.dropped, end.batches, end.errors), (3, 3, 0, 2, 0));
    }

    #[test]
    fn otlp_http_exporter_sends_valid_v1_traces_payload() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let received = Arc::new(Mutex::new(String::new()));
        let rec2 = received.clone();
        let srv = thread::spawn(move || {
            let (mut s, _) = listener.accept().unwrap();
            let mut buf = vec![0u8; 8192];
            let n = s.read(&mut buf).unwrap();
            *rec2.lock().unwrap() = String::from_utf8_lossy(&buf[..n]).into_owned();
            let _ = s.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\n{}");
        });
        let mut exp = OtlpHttpExporter::from_endpoint(
            &format!("http://127.0.0.1:{port}/v1/traces"),
            vec![("X-Test".into(), "1".into())],
        )
        .unwrap();
        exp.export_batch(&[sample_span("SERVER", "/orders/1", 200), sample_span("CLIENT", "/stock/1", 503)])
            .unwrap();
        srv.join().unwrap();
        let req = received.lock().unwrap();
        assert!(req.starts_with("POST /v1/traces HTTP/1.1"));
        assert!(req.contains("X-Test: 1"));
        let body: serde_json::Value = serde_json::from_str(req.split("\r\n\r\n").nth(1).unwrap()).unwrap();
        let spans = body["resourceSpans"][0]["scopeSpans"][0]["spans"].as_array().unwrap();
        assert_eq!(spans.len(), 2);
        assert_eq!(spans[0]["kind"], 2);
        assert_eq!(spans[1]["kind"], 3);
        assert_eq!(spans[1]["status"]["code"], 2);
    }

    #[test]
    fn oneagent_adapter_maps_incoming_and_outgoing_web_requests() {
        struct Capture(Arc<Mutex<Vec<OneAgentWebRequest>>>);
        impl OneAgentSink for Capture {
            fn trace_incoming_web_request(&mut self, req: &OneAgentWebRequest) -> Result<(), String> {
                self.0.lock().unwrap().push(req.clone());
                Ok(())
            }
            fn trace_outgoing_web_request(&mut self, req: &OneAgentWebRequest) -> Result<(), String> {
                self.0.lock().unwrap().push(req.clone());
                Ok(())
            }
        }
        let calls = Arc::new(Mutex::new(vec![]));
        let mut exp = OneAgentExporter::new(Capture(calls.clone()));
        exp.export_batch(&[sample_span("SERVER", "/orders/1", 200), sample_span("CLIENT", "/stock/1", 503)])
            .unwrap();
        let c = calls.lock().unwrap();
        assert_eq!(c.len(), 2);
        assert_eq!(c[0].sdk_call, "onesdk_incomingwebrequesttracer_create");
        assert!(!c[0].error);
        assert_eq!(c[1].sdk_call, "onesdk_outgoingwebrequesttracer_create");
        assert!(c[1].error);
        assert_eq!(c[1].status_code, Some(503));
    }

    #[test]
    fn shutdown_with_timeout_does_not_hang_on_stalled_exporter() {
        struct StalledExporter;
        impl SpanExporter for StalledExporter {
            fn name(&self) -> &'static str { "stalled" }
            fn export_batch(&mut self, _batch: &[SpanRecord]) -> Result<(), String> {
                thread::sleep(Duration::from_secs(10));
                Ok(())
            }
        }
        let proc = BatchProcessor::start(
            Box::new(StalledExporter),
            BatchConfig { max_batch_size: 1, flush_interval: Duration::from_millis(50), max_queue_size: 8 },
        );
        proc.enqueue(sample_span("SERVER", "/slow", 200));
        thread::sleep(Duration::from_millis(30));
        let start = std::time::Instant::now();
        let _ = proc.shutdown_with_timeout(Duration::from_millis(120));
        assert!(start.elapsed() < Duration::from_millis(600));
    }

    #[test]
    fn otlp_retries_on_transient_503_and_succeeds() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let srv = thread::spawn(move || {
            for attempt in 0..2 {
                let (mut s, _) = listener.accept().unwrap();
                let mut buf = [0u8; 4096];
                let _ = s.read(&mut buf);
                if attempt == 0 {
                    let _ = s.write_all(b"HTTP/1.1 503 Busy\r\nContent-Length: 0\r\n\r\n");
                } else {
                    let _ = s.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\n{}");
                }
            }
        });
        let mut exp = OtlpHttpExporter::from_endpoint(&format!("http://127.0.0.1:{port}/v1/traces"), vec![])
            .unwrap()
            .with_retries(2, Duration::from_millis(10));
        exp.export_batch(&[sample_span("SERVER", "/retry", 200)]).unwrap();
        srv.join().unwrap();
    }

    #[test]
    fn otlp_metrics_parses_preload_snapshot_and_posts_v1_metrics() {
        let preload_line = r#"{"final":true,"agent":{"created":0,"dropped":0},"tls.server":{"client_hello":3,"tls13":3}}"#;
        let snap = MetricSnapshot::from_preload_json(preload_line, "orders", 1_000).unwrap();
        assert_eq!(snap.counters.get("rust_agent.tls.server.client_hello"), Some(&3));
        assert_eq!(snap.counters.get("rust_agent.tls.server.tls13"), Some(&3));

        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let received = Arc::new(Mutex::new(String::new()));
        let rec2 = received.clone();
        let srv = thread::spawn(move || {
            let (mut s, _) = listener.accept().unwrap();
            let mut buf = vec![0u8; 8192];
            let n = s.read(&mut buf).unwrap();
            *rec2.lock().unwrap() = String::from_utf8_lossy(&buf[..n]).into_owned();
            let _ = s.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\n{}");
        });
        let exp = OtlpMetricsExporter::from_endpoint(&format!("http://127.0.0.1:{port}/v1/metrics")).unwrap();
        exp.export_snapshot(&snap).unwrap();
        srv.join().unwrap();
        let req = received.lock().unwrap();
        assert!(req.starts_with("POST /v1/metrics HTTP/1.1"));
        let body: serde_json::Value = serde_json::from_str(req.split("\r\n\r\n").nth(1).unwrap()).unwrap();
        let metrics = body["resourceMetrics"][0]["scopeMetrics"][0]["metrics"].as_array().unwrap();
        assert!(metrics.len() >= 4);
    }
}
