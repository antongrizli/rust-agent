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
pub use metrics::{
    MetricSnapshot, OtlpMetricsExporter, encode_otlp_metrics_json, encode_otlp_metrics_json_with_resource,
};
pub use model::SpanRecord;
pub use oneagent::{JsonOneAgentSink, OneAgentExporter, OneAgentSink, OneAgentWebRequest};
pub use otlp::{
    OtlpHttpExporter, encode_otlp_json, encode_otlp_json_with_resource, parse_otel_headers,
    parse_otel_resource_attributes,
};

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

    pub(crate) fn sample_span(kind: &str, path: &str, code: u16) -> SpanRecord {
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
    fn otlp_preserves_types_escaping_order_and_error_context() {
        let mut a = sample_span("SERVER", "/a\"\n", 503);
        a.attributes.extend([
            ("a".into(), json!(-42)),
            ("b".into(), json!(u64::MAX)),
            ("c".into(), json!(2.5)),
            ("d".into(), json!(false)),
            ("e".into(), json!(["é", "\\"])),
            ("error.type".into(), json!("bad\nrequest")),
            ("f".into(), json!(null)),
        ]);
        let mut other = sample_span("CLIENT", "/b", 200);
        other.service_name = "alpha".into();
        let extra = BTreeMap::from([("service.name".into(), "ignored".into()), ("env".into(), "dev".into())]);
        let encoded = encode_otlp_json_with_resource(&[a, other, sample_span("CONSUMER", "/c", 200)], &extra);
        let groups = encoded["resourceSpans"].as_array().unwrap();
        assert_eq!(groups.len(), 2);
        assert_eq!(groups[0]["resource"]["attributes"][0]["value"]["stringValue"], "alpha");
        let resource = &groups[1]["resource"]["attributes"];
        assert_eq!(resource.as_array().unwrap().len(), 5);
        assert_eq!(resource[4], json!({"key":"env","value":{"stringValue":"dev"}}));
        let spans = &groups[1]["scopeSpans"][0]["spans"];
        assert_eq!(spans[1]["kind"], 5);
        assert!(spans[1].get("parentSpanId").is_none());
        let first = &spans[0];
        assert_eq!(first["parentSpanId"], "0000000000000001");
        assert_eq!(first["name"], "GET /a\"\n");
        assert_eq!(first["status"], json!({"code":2,"message":"bad\nrequest"}));
        let attrs = first["attributes"].as_array().unwrap();
        for (i, expected) in [
            json!({"intValue":"-42"}), json!({"intValue":u64::MAX.to_string()}),
            json!({"doubleValue":2.5}), json!({"boolValue":false}),
            json!({"stringValue":json!(["é", "\\"]).to_string()}),
            json!({"stringValue":"bad\nrequest"}), json!({"stringValue":"null"}),
        ].iter().enumerate() {
            assert_eq!(attrs[i]["value"], *expected);
        }
        assert_eq!(encode_otlp_json(&[]), json!({"resourceSpans":[]}));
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
    fn otlp_byte_buffer_preserves_order_resources_and_delivery_stats() {
        use std::io::{BufRead, BufReader};
        for limit in [0, 1, 10 * 1024 * 1024] {
            let listener = TcpListener::bind("127.0.0.1:0").unwrap();
            let endpoint = format!("http://{}/v1/traces", listener.local_addr().unwrap());
            let server = thread::spawn(move || {
                for (i, status) in [200, 503, 200].into_iter().enumerate() {
                    let (mut socket, _) = listener.accept().unwrap();
                    let mut reader = BufReader::new(&mut socket);
                    let mut length = 0;
                    loop {
                        let mut line = String::new();
                        assert!(reader.read_line(&mut line).unwrap() > 0);
                        if line == "\r\n" { break; }
                        if let Some(value) = line.strip_prefix("Content-Length: ") {
                            length = value.trim().parse().unwrap();
                        }
                    }
                    let mut body = vec![0; length];
                    reader.read_exact(&mut body).unwrap();
                    let json: serde_json::Value = serde_json::from_slice(&body).unwrap();
                    let resource = &json["resourceSpans"][0];
                    assert!(resource["resource"]["attributes"].as_array().unwrap().iter()
                        .any(|a| a["key"] == "region" && a["value"]["stringValue"] == "test"));
                    assert_eq!(resource["scopeSpans"][0]["spans"][0]["spanId"], format!("{:016x}", i + 1));
                    write!(socket, "HTTP/1.1 {status} Test\r\nContent-Length: 0\r\n\r\n").unwrap();
                }
            });
            let exp = OtlpHttpExporter::from_endpoint(&endpoint, vec![]).unwrap()
                .with_retries(0, Duration::ZERO)
                .with_resource_attributes(BTreeMap::from([("region".into(), "test".into())]));
            let processor = BatchProcessor::start_otlp(
                exp, BatchConfig { max_batch_size: 1, ..BatchConfig::default() }, limit,
            );
            for i in 1..=3 {
                let mut span = sample_span("SERVER", "/buffer", 200);
                span.span_id = format!("{i:016x}");
                assert!(processor.enqueue(span));
            }
            let stats = processor.shutdown();
            assert_eq!((stats.enqueued, stats.exported, stats.batches, stats.errors, stats.dropped),
                       (3, 2, 2, 1, 0));
            server.join().unwrap();
        }
    }

    #[test]
    fn buffered_shutdown_deadline_includes_the_http_sender() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let endpoint = format!("http://{}/v1/traces", listener.local_addr().unwrap());
        let (ready, waiting) = std::sync::mpsc::channel();
        let (release, resume) = std::sync::mpsc::channel();
        let server = thread::spawn(move || {
            let (mut socket, _) = listener.accept().unwrap();
            ready.send(()).unwrap();
            resume.recv_timeout(Duration::from_secs(3)).unwrap();
            socket.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n").unwrap();
        });
        let exp = OtlpHttpExporter::from_endpoint(&endpoint, vec![]).unwrap()
            .with_retries(0, Duration::ZERO);
        let processor = BatchProcessor::start_otlp(
            exp, BatchConfig { max_batch_size: 1, ..BatchConfig::default() }, 4096,
        );
        assert!(processor.enqueue(sample_span("SERVER", "/slow", 200)));
        waiting.recv_timeout(Duration::from_secs(2)).unwrap();
        let start = std::time::Instant::now();
        let stats = processor.shutdown_with_timeout(Duration::from_millis(50));
        assert!(start.elapsed() < Duration::from_secs(1));
        assert_eq!((stats.enqueued, stats.exported), (1, 0));
        release.send(()).unwrap();
        server.join().unwrap();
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

    #[cfg(feature = "tls")]
    #[test]
    fn otlp_https_exports_traces_and_metrics_over_tls() {
        use rustls::ServerConfig;
        use rustls_pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
        use std::process::Command;

        let dir = std::env::temp_dir().join(format!("span-export-tls-{}", std::process::id()));
        let _ = std::fs::create_dir_all(&dir);
        let ca_key = dir.join("ca.key");
        let ca_pem = dir.join("ca.pem");
        let ca_der_path = dir.join("ca.der");
        let leaf_key_pem = dir.join("leaf.key");
        let leaf_key_der = dir.join("leaf.key.der");
        let leaf_csr = dir.join("leaf.csr");
        let leaf_der_path = dir.join("leaf.der");
        let ext_file = dir.join("ext.cnf");
        std::fs::write(
            &ext_file,
            "basicConstraints=CA:FALSE\nkeyUsage=digitalSignature\nextendedKeyUsage=serverAuth\nsubjectAltName=IP:127.0.0.1,DNS:localhost\n",
        )
        .unwrap();

        let run = |args: &[&str]| {
            let st = Command::new("openssl").args(args).status().expect("openssl required");
            assert!(st.success(), "openssl failed: {args:?}");
        };
        run(&[
            "req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1",
            "-nodes", "-days", "1", "-subj", "/CN=Test CA",
            "-addext", "basicConstraints=critical,CA:TRUE",
            "-addext", "keyUsage=critical,keyCertSign,cRLSign",
            "-keyout", ca_key.to_str().unwrap(),
            "-out", ca_pem.to_str().unwrap(),
        ]);
        run(&["x509", "-in", ca_pem.to_str().unwrap(), "-outform", "DER", "-out", ca_der_path.to_str().unwrap()]);
        run(&[
            "req", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1",
            "-nodes", "-subj", "/CN=localhost",
            "-keyout", leaf_key_pem.to_str().unwrap(),
            "-out", leaf_csr.to_str().unwrap(),
        ]);
        run(&[
            "x509", "-req", "-in", leaf_csr.to_str().unwrap(),
            "-CA", ca_pem.to_str().unwrap(), "-CAkey", ca_key.to_str().unwrap(), "-CAcreateserial",
            "-days", "1", "-extfile", ext_file.to_str().unwrap(),
            "-outform", "DER", "-out", leaf_der_path.to_str().unwrap(),
        ]);
        run(&[
            "pkcs8", "-topk8", "-nocrypt", "-in", leaf_key_pem.to_str().unwrap(),
            "-outform", "DER", "-out", leaf_key_der.to_str().unwrap(),
        ]);

        let ca_pem_bytes = std::fs::read(&ca_pem).unwrap();
        let ca_der = std::fs::read(&ca_der_path).unwrap();
        let cert_der = std::fs::read(&leaf_der_path).unwrap();
        let key_der = std::fs::read(&leaf_key_der).unwrap();
        let _ = std::fs::remove_dir_all(&dir);

        #[allow(deprecated)]
        let srv_cfg = Arc::new(
            ServerConfig::builder_with_provider(rustls::crypto::ring::default_provider().into())
                .with_safe_default_protocol_versions()
                .unwrap()
                .with_no_client_auth()
                .with_single_cert(
                    vec![CertificateDer::from(cert_der.clone())],
                    PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(key_der)),
                )
                .unwrap(),
        );

        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let received = Arc::new(Mutex::new(Vec::<String>::new()));
        let rec2 = received.clone();
        let srv = thread::spawn(move || {
            for _ in 0..2 {
                let (stream, _) = listener.accept().unwrap();
                let conn = rustls::ServerConnection::new(srv_cfg.clone()).unwrap();
                let mut tls = rustls::StreamOwned::new(conn, stream);
                let mut buf = vec![0u8; 8192];
                let n = tls.read(&mut buf).unwrap();
                rec2.lock().unwrap().push(String::from_utf8_lossy(&buf[..n]).into_owned());
                let _ = tls.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\n{}");
                let _ = tls.flush();
            }
        });

        let mut trace_exp = OtlpHttpExporter::from_endpoint(
            &format!("https://127.0.0.1:{port}/v1/traces"),
            parse_otel_headers("Authorization=Bearer%20test,x-tenant=prod"),
        )
        .unwrap()
        .with_ca_pem(&ca_pem_bytes)
        .unwrap()
        .with_resource_attributes(parse_otel_resource_attributes("deployment.environment=prod,host.name=node-1"));
        trace_exp.export_batch(&[sample_span("SERVER", "/tls", 200)]).unwrap();

        let metrics_exp = OtlpMetricsExporter::from_endpoint(
            &format!("https://127.0.0.1:{port}/v1/metrics"),
        )
        .unwrap()
        .with_ca_der(&ca_der)
        .unwrap();
        let snap = MetricSnapshot::from_preload_json(
            r#"{"tls.server":{"tls13":1}}"#, "orders", 1_000,
        )
        .unwrap();
        metrics_exp.export_snapshot(&snap).unwrap();

        srv.join().unwrap();
        let reqs = received.lock().unwrap();
        assert_eq!(reqs.len(), 2);
        assert!(reqs[0].starts_with("POST /v1/traces HTTP/1.1"));
        assert!(reqs[0].contains("Authorization: Bearer test"));
        assert!(reqs[0].contains("x-tenant: prod"));
        assert!(reqs[0].contains("deployment.environment"));
        assert!(reqs[1].starts_with("POST /v1/metrics HTTP/1.1"));
    }
}
