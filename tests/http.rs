mod support;

use std::sync::{Arc, Mutex};

use axum::Router;
use axum::body::Body;
use axum::extract::Path;
use axum::http::{HeaderValue, Request, StatusCode};
use axum::response::IntoResponse;
use axum::routing::get;
use tokio::sync::oneshot;
use tower::ServiceExt;

use rust_agent::attributes::Policy;
use rust_agent::context::Context;
use rust_agent::scope;
use rust_agent::span::Recorder;

const SAMPLE_P: &str = "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01";

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn server_route() {
    let recorder = Recorder::new("service-a");
    let captured_ctx: Arc<Mutex<Option<Context>>> = Arc::new(Mutex::new(None));
    let ctx_slot = captured_ctx.clone();

    let app = Router::new().route(
        "/orders/{id}",
        get(move |Path(id): Path<u64>| {
            let ctx_slot = ctx_slot.clone();
            async move {
                *ctx_slot.lock().unwrap() = scope::current();
                (
                    [(http::header::CONTENT_TYPE, "text/plain")],
                    format!("order-{id}"),
                )
                    .into_response()
            }
        }),
    );

    let (addr, handle) = support::server::serve(support::server::observe(
        app,
        recorder.clone(),
        Policy::default(),
    ))
    .await;

    let client = reqwest::Client::builder().no_proxy().build().unwrap();
    let resp = client
        .get(format!("http://{addr}/orders/42?token=SECRET"))
        .header("traceparent", SAMPLE_P)
        .header("content-type", "application/json")
        .header("authorization", "Bearer SECRET")
        .send()
        .await
        .unwrap();

    assert_eq!(resp.status(), StatusCode::OK);
    assert_eq!(resp.text().await.unwrap(), "order-42");

    handle.abort();
    let _ = handle.await;

    let records = recorder.records();
    assert_eq!(records.len(), 1);
    let row = serde_json::to_value(&records[0]).unwrap();
    assert_eq!(row["parent_span_id"], "00f067aa0ba902b7");
    assert_eq!(row["trace_id"], "4bf92f3577b34da6a3ce929d0e0e4736");
    assert_eq!(row["name"], "GET /orders/{id}");
    assert_eq!(row["attributes"]["url.path"], "/orders/42");
    assert_eq!(row["attributes"]["http.route"], "/orders/{id}");
    assert_eq!(row["attributes"]["http.response.status_code"], 200);
    assert_eq!(
        row["attributes"]["http.request.header.content-type"],
        serde_json::json!(["application/json"])
    );
    assert_eq!(
        row["attributes"]["http.response.header.content-type"],
        serde_json::json!(["text/plain"])
    );
    assert!(row["attributes"].get("network.peer.address").is_some());
    assert!(!serde_json::to_string(&row).unwrap().contains("SECRET"));

    let inner = captured_ctx.lock().unwrap().clone().expect("active scope");
    assert_eq!(inner.span_id_hex(), row["span_id"].as_str().unwrap());
    assert_eq!(inner.trace_id_hex(), row["trace_id"].as_str().unwrap());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn server_fallback() {
    let recorder = Recorder::new("service-a");
    let app = Router::new().route("/orders/{id}", get(|| async { "ok" }));

    let (addr, handle) = support::server::serve(support::server::observe(
        app,
        recorder.clone(),
        Policy::default(),
    ))
    .await;

    let client = reqwest::Client::builder().no_proxy().build().unwrap();
    let resp = client
        .get(format!("http://{addr}/does-not-exist"))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::NOT_FOUND);

    handle.abort();
    let _ = handle.await;

    let records = recorder.records();
    assert_eq!(records.len(), 1);
    let fallback = serde_json::to_value(&records[0]).unwrap();
    assert_eq!(fallback["name"], "GET");
    assert!(fallback.get("parent_span_id").is_none());
    assert_eq!(fallback["attributes"]["url.path"], "/does-not-exist");
    assert!(fallback["attributes"].get("http.route").is_none());
    assert_eq!(fallback["attributes"]["http.response.status_code"], 404);
    assert_eq!(fallback["status"], "UNSET");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn server_drop() {
    let recorder = Recorder::new("service-a");
    let (entered_tx, entered_rx) = oneshot::channel::<()>();
    let entered_tx = Arc::new(Mutex::new(Some(entered_tx)));

    let app = Router::new().route(
        "/hang",
        get(move || {
            let entered_tx = entered_tx.clone();
            async move {
                if let Some(tx) = entered_tx.lock().unwrap().take() {
                    let _ = tx.send(());
                }
                std::future::pending::<&'static str>().await
            }
        }),
    );

    let router = support::server::observe(app, recorder.clone(), Policy::default());
    let req = Request::builder()
        .uri("/hang")
        .header("host", HeaderValue::from_static("127.0.0.1:8080"))
        .body(Body::empty())
        .unwrap();

    let mut fut = Box::pin(router.oneshot(req));
    tokio::select! {
        _ = &mut fut => panic!("handler should stay pending"),
        _ = entered_rx => {}
    }
    drop(fut);

    let records = recorder.records();
    assert_eq!(records.len(), 1);
    let dropped = serde_json::to_value(&records[0]).unwrap();
    assert_eq!(dropped["outcome"], "dropped");
    assert_eq!(dropped["status"], "UNSET");
    assert!(
        dropped["attributes"]
            .get("http.response.status_code")
            .is_none()
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn client_headers() {
    use std::time::Duration;

    type WireLog = Arc<Mutex<Vec<(String, Vec<String>, Vec<String>)>>>;
    let wire: WireLog = Arc::new(Mutex::new(Vec::new()));
    let wire_ref = wire.clone();

    let (body_tx, body_rx) = oneshot::channel::<()>();

    let app = Router::new()
        .route(
            "/ok",
            get({
                let wire_ref = wire_ref.clone();
                move |req: Request<Body>| {
                    let wire_ref = wire_ref.clone();
                    async move {
                        let tps: Vec<String> = req
                            .headers()
                            .get_all("traceparent")
                            .iter()
                            .map(|v| v.to_str().unwrap().to_owned())
                            .collect();
                        let tss: Vec<String> = req
                            .headers()
                            .get_all("tracestate")
                            .iter()
                            .map(|v| v.to_str().unwrap().to_owned())
                            .collect();
                        wire_ref.lock().unwrap().push(("/ok".to_owned(), tps, tss));
                        StatusCode::OK
                    }
                }
            }),
        )
        .route("/not-found", get(|| async { StatusCode::NOT_FOUND }))
        .route(
            "/redirect",
            get(|| async { (StatusCode::FOUND, [(http::header::LOCATION, "/ok")]) }),
        );

    let (addr, handle) = support::server::serve(app).await;

    let recorder = Recorder::new("service-a");
    let client = support::client::ObservedClient::new(recorder.clone(), Policy::default()).unwrap();

    // 1. Scoped call replaces stale traceparent & tracestate.
    let server_ctx = Context::child(None);
    let server_trace = server_ctx.trace_id_hex();
    let req = client
        .client()
        .get(format!("http://{addr}/ok"))
        .header("traceparent", SAMPLE_P)
        .header("tracestate", "stale=1")
        .build()
        .unwrap();
    let resp = scope::within(server_ctx.clone(), client.execute(req))
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);

    let rows = recorder.records();
    let client_span_id = rows[0].span_id.clone();
    assert_eq!(rows[0].trace_id, server_trace);
    assert_eq!(
        rows[0].parent_span_id.as_deref(),
        Some(server_ctx.span_id_hex().as_str())
    );

    let captured = wire.lock().unwrap().clone();
    assert_eq!(captured.len(), 1);
    assert_eq!(captured[0].1.len(), 1);
    assert!(captured[0].2.is_empty());
    let parts: Vec<&str> = captured[0].1[0].split('-').collect();
    let wire_trace = parts[1];
    let wire_parent = parts[2];
    assert_eq!(wire_parent, client_span_id);
    assert_eq!(wire_trace, server_trace);

    // 2. Root CLIENT outside scope + 404 + 302 without following redirect.
    let root_req = client
        .client()
        .get(format!("http://{addr}/not-found"))
        .build()
        .unwrap();
    let resp_404 = client.execute(root_req).await.unwrap();
    assert_eq!(resp_404.status(), StatusCode::NOT_FOUND);

    let redir_req = client
        .client()
        .get(format!("http://{addr}/redirect"))
        .build()
        .unwrap();
    let resp_302 = client.execute(redir_req).await.unwrap();
    assert_eq!(resp_302.status(), StatusCode::FOUND);

    let rows = recorder.records();
    assert_eq!(rows.len(), 3);
    assert!(rows[1].parent_span_id.is_none());
    assert_eq!(rows[1].status, "ERROR");
    assert_eq!(rows[1].attributes["error.type"], "404");
    assert_eq!(rows[2].status, "UNSET");
    assert_eq!(rows[2].attributes["http.response.status_code"], 302);

    handle.abort();
    let _ = handle.await;

    // 3. Delayed body: span must be recorded immediately after headers arrive, before body finishes.
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let raw_addr = listener.local_addr().unwrap();
    let raw_server = tokio::spawn(async move {
        let (sock, _) = listener.accept().await.unwrap();
        let mut buf = [0u8; 512];
        loop {
            sock.readable().await.unwrap();
            match sock.try_read(&mut buf) {
                Ok(_) => break,
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => continue,
                Err(e) => panic!("read failed: {e}"),
            }
        }
        let head = b"HTTP/1.1 200 OK\r\nContent-Length: 4\r\n\r\n";
        let mut off = 0;
        while off < head.len() {
            sock.writable().await.unwrap();
            match sock.try_write(&head[off..]) {
                Ok(n) => off += n,
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => continue,
                Err(e) => panic!("write head failed: {e}"),
            }
        }
        let _ = body_rx.await;
        let body = b"done";
        let mut off = 0;
        while off < body.len() {
            sock.writable().await.unwrap();
            match sock.try_write(&body[off..]) {
                Ok(n) => off += n,
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => continue,
                Err(e) => panic!("write body failed: {e}"),
            }
        }
    });

    let slow_req = client
        .client()
        .get(format!("http://{raw_addr}/stream"))
        .timeout(Duration::from_secs(5))
        .build()
        .unwrap();
    let slow_resp = client.execute(slow_req).await.unwrap();
    assert_eq!(slow_resp.status(), StatusCode::OK);
    // Span is already recorded before releasing the body!
    assert_eq!(recorder.records().len(), 4);
    let _ = body_tx.send(());
    assert_eq!(slow_resp.text().await.unwrap(), "done");
    let _ = raw_server.await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn client_timeout() {
    use std::time::Duration;

    let app = Router::new().route(
        "/slow",
        get(|| async {
            tokio::time::sleep(Duration::from_secs(5)).await;
            "late"
        }),
    );
    let (addr, handle) = support::server::serve(app).await;

    let recorder = Recorder::new("service-a");
    let client = support::client::ObservedClient::new(recorder.clone(), Policy::default()).unwrap();
    let req = client
        .client()
        .get(format!("http://{addr}/slow"))
        .timeout(Duration::from_millis(50))
        .build()
        .unwrap();

    let err = client.execute(req).await.unwrap_err();
    assert!(err.is_timeout());

    handle.abort();
    let _ = handle.await;

    let records = recorder.records();
    assert_eq!(records.len(), 1);
    let timeout = serde_json::to_value(&records[0]).unwrap();
    assert_eq!(timeout["outcome"], "failure");
    assert_eq!(timeout["status"], "ERROR");
    assert_eq!(timeout["attributes"]["error.type"], "timeout");
    assert!(
        timeout["attributes"]
            .get("http.response.status_code")
            .is_none()
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn client_drop() {
    let (received_tx, received_rx) = oneshot::channel::<()>();
    let received_tx = Arc::new(Mutex::new(Some(received_tx)));

    let app = Router::new().route(
        "/hang",
        get(move || {
            let received_tx = received_tx.clone();
            async move {
                if let Some(tx) = received_tx.lock().unwrap().take() {
                    let _ = tx.send(());
                }
                std::future::pending::<&'static str>().await
            }
        }),
    );
    let (addr, handle) = support::server::serve(app).await;

    let recorder = Recorder::new("service-a");
    let client = support::client::ObservedClient::new(recorder.clone(), Policy::default()).unwrap();
    let req = client
        .client()
        .get(format!("http://{addr}/hang"))
        .build()
        .unwrap();

    let task = tokio::spawn(async move { client.execute(req).await });
    received_rx.await.unwrap();
    task.abort();
    let _ = task.await;

    handle.abort();
    let _ = handle.await;

    let cancelled: Vec<serde_json::Value> = recorder
        .records()
        .into_iter()
        .map(|r| serde_json::to_value(r).unwrap())
        .collect();
    assert_eq!(cancelled.len(), 1);
    assert_eq!(cancelled[0]["outcome"], "dropped");
    assert_eq!(cancelled[0]["status"], "UNSET");
    assert!(
        cancelled[0]["attributes"]
            .get("http.response.status_code")
            .is_none()
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn client_connect() {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let closed_addr = listener.local_addr().unwrap();
    drop(listener);

    let recorder = Recorder::new("service-a");
    let client = support::client::ObservedClient::new(recorder.clone(), Policy::default()).unwrap();
    let req = client
        .client()
        .get(format!("http://{closed_addr}/unreachable"))
        .build()
        .unwrap();

    let err = client.execute(req).await.unwrap_err();
    assert!(err.is_connect());

    let records = recorder.records();
    assert_eq!(records.len(), 1);
    let failed = serde_json::to_value(&records[0]).unwrap();
    assert_eq!(failed["outcome"], "failure");
    assert_eq!(failed["status"], "ERROR");
    assert_eq!(failed["attributes"]["error.type"], "connect");
    assert!(
        failed["attributes"]
            .get("http.response.status_code")
            .is_none()
    );
}

fn parse_wire_traceparent(headers: &http::HeaderMap) -> (String, String, u8) {
    let values: Vec<_> = headers.get_all("traceparent").iter().collect();
    assert_eq!(values.len(), 1, "expected exactly one traceparent on wire");
    let raw = values[0].to_str().unwrap();
    let parts: Vec<&str> = raw.split('-').collect();
    assert_eq!(parts.len(), 4, "unexpected traceparent format: {raw}");
    assert_eq!(parts[0], "00");
    assert_eq!(parts[1].len(), 32);
    assert_eq!(parts[2].len(), 16);
    let flags = u8::from_str_radix(parts[3], 16).unwrap();
    (parts[1].to_owned(), parts[2].to_owned(), flags)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn e2e_single() {
    use std::collections::HashSet;

    use rust_agent::span::Kind;

    let mut headers = http::HeaderMap::new();
    headers.insert("traceparent", HeaderValue::from_static(SAMPLE_P));
    headers.insert(
        "tracestate",
        HeaderValue::from_static("rojo=00f067aa0ba902b7,congo=t61rcWkgMzE"),
    );

    let single = support::fixture::run_case(vec![headers]).await;
    assert_eq!(single.a.len(), 3);
    assert_eq!(single.b.len(), 2);
    assert_eq!(single.wire.len(), 2);
    assert_eq!(single.responses.len(), 1);
    assert_eq!(single.responses[0].status, 200);
    assert_eq!(
        single.responses[0].body,
        "order=0;stock=200;price=503;SECRET"
    );
    assert_eq!(
        single.responses[0]
            .headers
            .get("set-cookie")
            .unwrap()
            .to_str()
            .unwrap(),
        "a_resp=SECRET"
    );

    let serialized_records =
        serde_json::to_string(&(&single.a, &single.b)).expect("serialize records");
    assert!(!serialized_records.contains("SECRET"));
    assert!(!serialized_records.contains("x-test-order"));

    let s = single
        .a
        .iter()
        .find(|r| r.kind == Kind::Server)
        .expect("server span S");
    assert_eq!(s.name, "GET /orders/{id}");
    assert_eq!(s.trace_id, "4bf92f3577b34da6a3ce929d0e0e4736");
    assert_eq!(s.parent_span_id.as_deref(), Some("00f067aa0ba902b7"));
    assert_eq!(s.trace_flags, 1);
    assert_eq!(s.attributes["http.response.status_code"], 200);
    assert_eq!(s.status, "UNSET");

    let children_of_s: Vec<_> = single
        .a
        .iter()
        .filter(|r| r.kind == Kind::Client && r.parent_span_id.as_deref() == Some(&s.span_id))
        .collect();
    assert_eq!(children_of_s.len(), 2);

    let expected_client_ids: HashSet<String> =
        children_of_s.iter().map(|c| c.span_id.clone()).collect();
    let mut observed_parent_ids = HashSet::new();

    for wire in &single.wire {
        assert_eq!(
            wire.headers.get("x-test-order").unwrap().to_str().unwrap(),
            "0"
        );
        assert_eq!(
            wire.headers.get("authorization").unwrap().to_str().unwrap(),
            "Bearer SECRET"
        );
        assert_eq!(
            wire.headers.get("tracestate").unwrap().to_str().unwrap(),
            "rojo=00f067aa0ba902b7,congo=t61rcWkgMzE"
        );
        let (wire_trace, wire_parent, wire_flags) = parse_wire_traceparent(&wire.headers);
        assert_eq!(wire_trace, s.trace_id);
        assert_eq!(wire_flags, 1);
        observed_parent_ids.insert(wire_parent.clone());

        let client_span = children_of_s
            .iter()
            .find(|c| c.span_id == wire_parent)
            .expect("matching CLIENT span on A");
        let b_span = single
            .b
            .iter()
            .find(|b| b.parent_span_id.as_deref() == Some(wire_parent.as_str()))
            .expect("matching SERVER span on B");
        assert_eq!(b_span.trace_id, s.trace_id);
        assert_eq!(b_span.attributes["url.path"], wire.path);
        assert!(
            client_span.attributes["url.full"]
                .as_str()
                .unwrap()
                .ends_with(&wire.path)
        );
        if wire.path == "/stock" {
            assert_eq!(client_span.attributes["http.response.status_code"], 200);
            assert_eq!(client_span.status, "UNSET");
            assert_eq!(b_span.attributes["http.response.status_code"], 200);
            assert_eq!(b_span.status, "UNSET");
        } else {
            assert_eq!(wire.path, "/price");
            assert_eq!(client_span.attributes["http.response.status_code"], 503);
            assert_eq!(client_span.status, "ERROR");
            assert_eq!(b_span.attributes["http.response.status_code"], 503);
            assert_eq!(b_span.status, "ERROR");
        }
    }

    assert_eq!(observed_parent_ids, expected_client_ids);
    let unique_span_ids: HashSet<&str> = single
        .a
        .iter()
        .chain(single.b.iter())
        .map(|r| r.span_id.as_str())
        .collect();
    assert_eq!(unique_span_ids.len(), 5);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn e2e_roots() {
    use std::collections::HashSet;

    use rust_agent::span::Kind;

    let missing = http::HeaderMap::new();
    let mut corrupted = http::HeaderMap::new();
    corrupted.insert(
        "traceparent",
        HeaderValue::from_static("00-00000000000000000000000000000000-00f067aa0ba902b7-01"),
    );
    corrupted.insert("tracestate", HeaderValue::from_static("dropme=1"));

    let capture = support::fixture::run_case(vec![missing, corrupted]).await;
    assert_eq!(capture.a.len(), 6);
    assert_eq!(capture.b.len(), 4);
    assert_eq!(capture.wire.len(), 4);

    let servers: Vec<_> = capture
        .a
        .iter()
        .filter(|r| r.kind == Kind::Server)
        .collect();
    assert_eq!(servers.len(), 2);
    for s in &servers {
        assert!(s.parent_span_id.is_none());
        assert_eq!(s.trace_flags, 1);
    }
    assert_ne!(servers[0].trace_id, servers[1].trace_id);
    for wire in &capture.wire {
        assert!(wire.headers.get("tracestate").is_none());
        let (_, _, flags) = parse_wire_traceparent(&wire.headers);
        assert_eq!(flags, 1);
    }

    let unique_span_ids: HashSet<&str> = capture
        .a
        .iter()
        .chain(capture.b.iter())
        .map(|r| r.span_id.as_str())
        .collect();
    assert_eq!(unique_span_ids.len(), 10);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn e2e_parallel() {
    use std::collections::{HashMap, HashSet};

    use rust_agent::span::Kind;

    let shared_trace = "4bf92f3577b34da6a3ce929d0e0e4736";
    let mut inputs = Vec::with_capacity(100);
    let mut expected_inputs: HashMap<usize, (String, String, u8, String)> = HashMap::new();

    for i in 0..100usize {
        let trace_id = if i < 2 {
            shared_trace.to_owned()
        } else {
            format!("{:032x}", i + 0x1000)
        };
        let parent_id = format!("{:016x}", i + 1);
        let flags: u8 = if i % 5 == 0 { 0 } else { 1 };
        let tracestate = format!("order=o{i}");

        let mut headers = http::HeaderMap::new();
        headers.insert(
            "traceparent",
            HeaderValue::from_str(&format!("00-{trace_id}-{parent_id}-{flags:02x}")).unwrap(),
        );
        headers.insert("tracestate", HeaderValue::from_str(&tracestate).unwrap());
        inputs.push(headers);
        expected_inputs.insert(i, (trace_id, parent_id, flags, tracestate));
    }

    let batch = support::fixture::run_case(inputs).await;
    assert_eq!(batch.a.len() + batch.b.len(), 500);
    assert_eq!(batch.a.len(), 300);
    assert_eq!(batch.b.len(), 200);
    assert_eq!(batch.wire.len(), 200);
    assert_eq!(batch.responses.len(), 100);

    let serialized_records =
        serde_json::to_string(&(&batch.a, &batch.b)).expect("serialize records");
    assert!(!serialized_records.contains("SECRET"));
    assert!(!serialized_records.contains("x-test-order"));

    let unique_span_ids: HashSet<&str> = batch
        .a
        .iter()
        .chain(batch.b.iter())
        .map(|r| r.span_id.as_str())
        .collect();
    assert_eq!(unique_span_ids.len(), 500);

    let mut accounted_spans: HashSet<&str> = HashSet::new();

    for resp in &batch.responses {
        assert_eq!(resp.status, 200);
        assert_eq!(
            resp.body,
            format!("order={};stock=200;price=503;SECRET", resp.order_id)
        );
    }

    for (order_id, (exp_trace, exp_parent, exp_flags, exp_state)) in &expected_inputs {
        let s_matches: Vec<_> = batch
            .a
            .iter()
            .filter(|r| {
                r.kind == Kind::Server && r.parent_span_id.as_deref() == Some(exp_parent.as_str())
            })
            .collect();
        assert_eq!(
            s_matches.len(),
            1,
            "missing/duplicate S for order {order_id}"
        );
        let s = s_matches[0];
        assert!(accounted_spans.insert(s.span_id.as_str()));
        assert_eq!(&s.trace_id, exp_trace);
        assert_eq!(s.trace_flags, *exp_flags);
        assert_eq!(s.attributes["url.path"], format!("/orders/{order_id}"));
        assert_eq!(s.attributes["http.route"], "/orders/{id}");
        assert_eq!(s.attributes["http.response.status_code"], 200);
        assert_eq!(s.status, "UNSET");

        let children_of_s: Vec<_> = batch
            .a
            .iter()
            .filter(|r| r.kind == Kind::Client && r.parent_span_id.as_deref() == Some(&s.span_id))
            .collect();
        assert_eq!(children_of_s.len(), 2);
        let expected_client_ids: HashSet<String> =
            children_of_s.iter().map(|c| c.span_id.clone()).collect();

        let order_wire: Vec<_> = batch
            .wire
            .iter()
            .filter(|w| {
                w.headers.get("x-test-order").and_then(|v| v.to_str().ok())
                    == Some(&order_id.to_string())
            })
            .collect();
        assert_eq!(
            order_wire.len(),
            2,
            "expected 2 wire calls for order {order_id}"
        );

        let mut observed_parent_ids = HashSet::new();
        let mut seen_paths = HashSet::new();
        for w in order_wire {
            assert!(seen_paths.insert(w.path.as_str()));
            assert_eq!(
                w.headers.get("tracestate").unwrap().to_str().unwrap(),
                exp_state
            );
            let (wire_trace, wire_parent, wire_flags) = parse_wire_traceparent(&w.headers);
            assert_eq!(&wire_trace, exp_trace);
            assert_eq!(wire_flags, *exp_flags);
            observed_parent_ids.insert(wire_parent.clone());

            let c = children_of_s
                .iter()
                .find(|c| c.span_id == wire_parent)
                .expect("wire parent must match C of this order's S");
            assert!(accounted_spans.insert(c.span_id.as_str()));
            assert_eq!(&c.trace_id, exp_trace);
            assert_eq!(c.trace_flags, *exp_flags);

            let b_matches: Vec<_> = batch
                .b
                .iter()
                .filter(|b| b.parent_span_id.as_deref() == Some(wire_parent.as_str()))
                .collect();
            assert_eq!(b_matches.len(), 1);
            let b = b_matches[0];
            assert!(accounted_spans.insert(b.span_id.as_str()));
            assert_eq!(&b.trace_id, exp_trace);
            assert_eq!(b.trace_flags, *exp_flags);
            assert_eq!(b.attributes["url.path"], w.path);
            if w.path == "/stock" {
                assert_eq!(c.attributes["http.response.status_code"], 200);
                assert_eq!(b.attributes["http.response.status_code"], 200);
                assert_eq!(c.status, "UNSET");
                assert_eq!(b.status, "UNSET");
            } else {
                assert_eq!(w.path, "/price");
                assert_eq!(c.attributes["http.response.status_code"], 503);
                assert_eq!(b.attributes["http.response.status_code"], 503);
                assert_eq!(c.status, "ERROR");
                assert_eq!(b.status, "ERROR");
            }
        }
        assert_eq!(observed_parent_ids, expected_client_ids);
    }

    // Ensure zero unaccounted spans.
    assert_eq!(accounted_spans.len(), 500);
}
