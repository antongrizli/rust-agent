//! Control for dispatch.py. The request carries no diagnostic headers or body.
use axum::{Router, routing::get};

#[tokio::main(worker_threads = 2)]
async fn main() {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}/", listener.local_addr().unwrap());
    let app = Router::new().route("/", get(|| async { "ok" }));
    let server = tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    let client = reqwest::Client::builder()
        .no_proxy()
        .http1_only()
        .build()
        .unwrap();
    for _ in 0..2 {
        let request = client.get(&url);
        tokio::spawn(async move {
            eprintln!("caller {:?}", tokio::task::id());
            let response = request.send().await.unwrap();
            assert_eq!(response.text().await.unwrap(), "ok");
        })
        .await
        .unwrap();
    }
    server.abort();
}
