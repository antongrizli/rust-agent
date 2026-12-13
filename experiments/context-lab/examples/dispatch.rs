//! Control for dispatch.py. The request carries no diagnostic headers or body.
use axum::{Router, routing::get};

fn main() {
    let mut builder = if std::env::args().nth(1).as_deref() == Some("single") {
        tokio::runtime::Builder::new_current_thread()
    } else {
        let mut builder = tokio::runtime::Builder::new_multi_thread();
        builder.worker_threads(2);
        builder
    };
    builder.enable_all().build().unwrap().block_on(run());
}

async fn run() {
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
