use std::sync::{Arc, Mutex};
use std::time::Duration;

use axum::Router;
use axum::extract::{Path, Request, State};
use axum::http::{HeaderMap, HeaderValue, StatusCode};
use axum::middleware::{self, Next};
use axum::response::IntoResponse;
use axum::routing::get;
use tokio::sync::{Barrier, Semaphore};

use rust_agent::attributes::Policy;
use rust_agent::span::{Record, Recorder};

use crate::support::client::ObservedClient;
use crate::support::server;

#[derive(Clone, Debug)]
pub struct WireCapture {
    pub path: String,
    pub headers: HeaderMap,
}

#[derive(Clone, Debug)]
pub struct ResponseCapture {
    pub order_id: usize,
    pub status: u16,
    pub headers: HeaderMap,
    pub body: String,
}

#[derive(Clone, Debug)]
pub struct Capture {
    pub a: Vec<Record>,
    pub b: Vec<Record>,
    pub responses: Vec<ResponseCapture>,
    pub wire: Vec<WireCapture>,
}

pub async fn run_case(inputs: Vec<HeaderMap>) -> Capture {
    let rec_a = Recorder::new("service-a");
    let rec_b = Recorder::new("service-b");
    let policy = Policy::default();

    let wire: Arc<Mutex<Vec<WireCapture>>> = Arc::new(Mutex::new(Vec::new()));
    let wire_ref = wire.clone();
    let single_barrier = (inputs.len() == 1).then(|| Arc::new(Barrier::new(2)));

    let b_stock_barrier = single_barrier.clone();
    let b_price_barrier = single_barrier.clone();
    let b_routes = Router::new()
        .route(
            "/stock",
            get(move || {
                let barrier = b_stock_barrier.clone();
                async move {
                    if let Some(b) = barrier {
                        b.wait().await;
                    }
                    (
                        StatusCode::OK,
                        [
                            (http::header::CONTENT_TYPE, "text/plain"),
                            (http::header::SET_COOKIE, "b_stock=SECRET"),
                        ],
                        "stock-SECRET",
                    )
                        .into_response()
                }
            }),
        )
        .route(
            "/price",
            get(move || {
                let barrier = b_price_barrier.clone();
                async move {
                    if let Some(b) = barrier {
                        b.wait().await;
                    }
                    (
                        StatusCode::SERVICE_UNAVAILABLE,
                        [
                            (http::header::CONTENT_TYPE, "text/plain"),
                            (http::header::SET_COOKIE, "b_price=SECRET"),
                        ],
                        "price-SECRET",
                    )
                        .into_response()
                }
            }),
        );

    // Capture raw wire headers on B BEFORE `observe` extracts or touches anything.
    let b_observed = server::observe(b_routes, rec_b.clone(), policy.clone()).layer(
        middleware::from_fn(move |req: Request, next: Next| {
            let wire_ref = wire_ref.clone();
            async move {
                wire_ref.lock().unwrap().push(WireCapture {
                    path: req.uri().path().to_owned(),
                    headers: req.headers().clone(),
                });
                next.run(req).await
            }
        }),
    );
    let (addr_b, handle_b) = server::serve(b_observed).await;

    let client_a = ObservedClient::new(rec_a.clone(), policy.clone()).unwrap();
    let base_b = format!("http://{addr_b}");
    // Keep simultaneous outbound connects below macOS default kern.ipc.somaxconn (128).
    let outbound_limit = Arc::new(Semaphore::new(64));

    let a_routes =
        Router::new()
            .route(
                "/orders/{id}",
                get(
                    |Path(id): Path<usize>,
                     State((client, base, limit)): State<(
                        ObservedClient,
                        String,
                        Arc<Semaphore>,
                    )>| async move {
                        let req_stock = client
                            .client()
                            .get(format!("{base}/stock?token=SECRET"))
                            .header("x-test-order", id.to_string())
                            .header("authorization", "Bearer SECRET")
                            .header("cookie", "sid=SECRET")
                            .build()
                            .unwrap();
                        let req_price = client
                            .client()
                            .get(format!("{base}/price?token=SECRET"))
                            .header("x-test-order", id.to_string())
                            .header("authorization", "Bearer SECRET")
                            .header("cookie", "sid=SECRET")
                            .build()
                            .unwrap();

                        let run_stock = async {
                            let _permit = limit.acquire().await.unwrap();
                            client.execute(req_stock).await
                        };
                        let run_price = async {
                            let _permit = limit.acquire().await.unwrap();
                            client.execute(req_price).await
                        };

                        let (stock_res, price_res) = tokio::join!(run_stock, run_price);
                        let stock_status = stock_res.unwrap().status().as_u16();
                        let price_status = price_res.unwrap().status().as_u16();

                        (
                            StatusCode::OK,
                            [
                                (http::header::CONTENT_TYPE, "text/plain"),
                                (http::header::SET_COOKIE, "a_resp=SECRET"),
                            ],
                            format!("order={id};stock={stock_status};price={price_status};SECRET"),
                        )
                            .into_response()
                    },
                ),
            )
            .with_state((client_a, base_b, outbound_limit));

    let a_observed = server::observe(a_routes, rec_a.clone(), policy);
    let (addr_a, handle_a) = server::serve(a_observed).await;

    let external = reqwest::Client::builder()
        .no_proxy()
        .timeout(Duration::from_secs(10))
        .build()
        .unwrap();

    let tasks: Vec<_> = inputs
        .into_iter()
        .enumerate()
        .map(|(order_id, mut headers)| {
            let external = external.clone();
            let url = format!("http://{addr_a}/orders/{order_id}?token=SECRET");
            headers.insert(
                http::header::AUTHORIZATION,
                HeaderValue::from_static("Bearer SECRET"),
            );
            headers.insert(http::header::COOKIE, HeaderValue::from_static("ext=SECRET"));
            tokio::spawn(async move {
                let mut builder = external.get(url);
                for (name, value) in &headers {
                    builder = builder.header(name, value);
                }
                let resp = builder.send().await.unwrap();
                let status = resp.status().as_u16();
                let resp_headers = resp.headers().clone();
                let body = resp.text().await.unwrap();
                ResponseCapture {
                    order_id,
                    status,
                    headers: resp_headers,
                    body,
                }
            })
        })
        .collect();

    let mut responses = Vec::with_capacity(tasks.len());
    for task in tasks {
        let res = tokio::time::timeout(Duration::from_secs(15), task)
            .await
            .expect("e2e request timed out")
            .unwrap();
        responses.push(res);
    }

    handle_a.abort();
    handle_b.abort();
    let _ = handle_a.await;
    let _ = handle_b.await;

    Capture {
        a: rec_a.records(),
        b: rec_b.records(),
        responses,
        wire: wire.lock().unwrap().clone(),
    }
}
