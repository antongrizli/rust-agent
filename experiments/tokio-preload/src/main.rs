use axum::{
    Router,
    extract::{Path, State},
    routing::get,
};
use std::time::Duration;

async fn forward(
    State((client, port)): State<(reqwest::Client, u16)>,
    Path(id): Path<u32>,
) -> String {
    tokio::time::sleep(Duration::from_millis(if id % 2 == 0 { 16 } else { 3 })).await;
    let call = async move {
        client
            .get(format!("http://127.0.0.1:{port}/b/{id}"))
            .send()
            .await
            .unwrap()
            .text()
            .await
            .unwrap()
    };
    if id % 2 == 0 {
        tokio::spawn(call).await.unwrap()
    } else {
        call.await
    }
}

#[tokio::main(worker_threads = 2)]
async fn main() {
    let a = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let b = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = a.local_addr().unwrap().port();
    let client = reqwest::Client::builder().no_proxy().build().unwrap();
    let b_port = b.local_addr().unwrap().port();
    let router = Router::new()
        .route("/a/{id}", get(forward))
        .with_state((client.clone(), b.local_addr().unwrap().port()));
    tokio::spawn(async move { axum::serve(a, router).await.unwrap() });
    tokio::spawn(async move {
        axum::serve(
            b,
            Router::new().route("/b/{id}", get(|Path(id): Path<String>| async move { id })),
        )
        .await
        .unwrap()
    });
    for round in 0..10 {
        let mut tasks = tokio::task::JoinSet::new();
        for id in round * 12..round * 12 + 12 {
            let client = client.clone();
            tasks.spawn(async move {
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
        // Background traffic to B shares the same pool but has no server parent.
        let background = client.clone();
        tasks.spawn(async move {
            let id = 1000 + round;
            let body = background
                .get(format!("http://127.0.0.1:{b_port}/b/{id}"))
                .send()
                .await
                .unwrap()
                .text()
                .await
                .unwrap();
            assert_eq!(body, id.to_string());
        });
        while let Some(r) = tasks.join_next().await {
            r.unwrap();
        }
    }
}
