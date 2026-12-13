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
