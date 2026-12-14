// Cancel an in-flight HTTP request only after the downstream server received it.
// The second attempt uses the same pooled client. No trace headers or agent API.
use axum::{
    Router,
    extract::{Path, State},
    routing::get,
};
use std::sync::Arc;
use tokio::sync::Notify;

#[derive(Clone)]
struct Backend {
    port: u16,
    client: reqwest::Client,
    started: Arc<Vec<Notify>>,
}

async fn forward(State(b): State<Backend>, Path(id): Path<usize>) -> String {
    let get = |kind| {
        b.client
            .get(format!("http://127.0.0.1:{}/{kind}/{id}", b.port))
            .send()
    };
    tokio::select! {
        _ = b.started[id].notified() => {}
        result = get("slow") => panic!("unexpected completion {result:?}"),
    }
    get("retry").await.unwrap().text().await.unwrap()
}

#[tokio::main(worker_threads = 2)]
async fn main() {
    let a = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let b = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = a.local_addr().unwrap().port();
    let client = reqwest::Client::builder().no_proxy().build().unwrap();
    let started = Arc::new((0..120).map(|_| Notify::new()).collect::<Vec<_>>());
    let upstream = Router::new()
        .route("/a/{id}", get(forward))
        .with_state(Backend {
            port: b.local_addr().unwrap().port(),
            client: client.clone(),
            started: started.clone(),
        });
    let downstream = Router::new()
        .route(
            "/slow/{id}",
            get(move |Path(id): Path<usize>| async move {
                started[id].notify_one();
                std::future::pending::<String>().await
            }),
        )
        .route(
            "/retry/{id}",
            get(|Path(id): Path<String>| async move { id }),
        );
    tokio::spawn(async move { axum::serve(a, upstream).await.unwrap() });
    tokio::spawn(async move { axum::serve(b, downstream).await.unwrap() });
    for round in 0..10 {
        let mut jobs = tokio::task::JoinSet::new();
        for id in round * 12..round * 12 + 12 {
            let client = client.clone();
            jobs.spawn(async move {
                let body = client
                    .get(format!("http://127.0.0.1:{port}/a/{id}"))
                    .send()
                    .await
                    .unwrap()
                    .text()
                    .await
                    .unwrap();
                assert_eq!(body, id.to_string());
            });
        }
        while let Some(r) = jobs.join_next().await {
            r.unwrap();
        }
    }
}
