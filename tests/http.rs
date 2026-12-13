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
