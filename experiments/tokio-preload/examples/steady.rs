// Run the server and the load generator in separate processes.
use axum::{
    Router,
    extract::{Path, State},
    routing::get,
};
use std::time::Instant;

async fn forward(State(client): State<reqwest::Client>, Path(id): Path<u64>) -> String {
    let request = async move {
        client
            .get(format!("http://127.0.0.1:19082/b/{id}"))
            .send()
            .await
            .unwrap()
            .text()
            .await
            .unwrap()
    };
    if id % 2 == 0 {
        tokio::spawn(request).await.unwrap()
    } else {
        request.await
    }
}

#[tokio::main(worker_threads = 4)]
async fn main() {
    let client = reqwest::Client::builder().no_proxy().build().unwrap();
    if let Some(duration) = std::env::args().nth(1) {
        let duration = duration.parse::<u64>().unwrap();
        let concurrency = std::env::args()
            .nth(2)
            .map_or(16, |n| n.parse::<u64>().unwrap());
        assert!((1..=512).contains(&concurrency));
        let start = Instant::now();
        let mut jobs = tokio::task::JoinSet::new();
        for index in 0..concurrency {
            let client = client.clone();
            jobs.spawn(async move {
                let mut times = Vec::new();
                let mut id = index;
                while start.elapsed().as_secs() < duration {
                    let before = Instant::now();
                    let body = client
                        .get(format!("http://127.0.0.1:19081/a/{id}"))
                        .send()
                        .await
                        .unwrap()
                        .text()
                        .await
                        .unwrap();
                    assert_eq!(body, id.to_string());
                    times.push(before.elapsed().as_micros());
                    id += concurrency;
                }
                times
            });
        }
        let mut samples = Vec::new();
        while let Some(r) = jobs.join_next().await {
            samples.extend(r.unwrap());
        }
        let elapsed = start.elapsed().as_secs_f64();
        samples.sort_unstable();
        let n = samples.len();
        println!("{n} {elapsed} {} {}", samples[n / 2], samples[n * 99 / 100]);
        return;
    }
    let a = tokio::net::TcpListener::bind("127.0.0.1:19081")
        .await
        .unwrap();
    let b = tokio::net::TcpListener::bind("127.0.0.1:19082")
        .await
        .unwrap();
    let upstream = Router::new()
        .route("/a/{id}", get(forward))
        .with_state(client);
    let downstream =
        Router::new().route("/b/{id}", get(|Path(id): Path<String>| async move { id }));
    tokio::spawn(async move { axum::serve(b, downstream).await.unwrap() });
    println!("ready");
    let server = axum::serve(a, upstream);
    if let Some(path) = std::env::var_os("STEADY_SHUTDOWN_FILE") {
        server
            .with_graceful_shutdown(async move {
                while !std::path::Path::new(&path).exists() {
                    tokio::time::sleep(std::time::Duration::from_millis(20)).await;
                }
            })
            .await
            .unwrap();
    } else {
        server.await.unwrap();
    }
}
