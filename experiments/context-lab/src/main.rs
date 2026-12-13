//! Explicit synthetic context in a separate lab. The release fixture stays untouched.
use axum::body::Body;
use hyper::{Request, Response, body::Incoming, server::conn::http1, service::service_fn};
use hyper_util::rt::TokioIo;
use reqwest::Client;
use std::{convert::Infallible, time::Duration};
use tokio::{net::TcpListener, task};

tokio::task_local! {
    static REQUEST: u64;
}

fn active() -> Option<u64> {
    REQUEST.try_with(|id| *id).ok()
}

async fn branch(client: &Client, url: &str, child: u64) -> task::Id {
    let parent = active().expect("missing request context");
    let task = task::id();
    let header = format!("00-4bf92f3577b34da6a3ce929d0e0e4736-{child:016x}-01");
    let response = client
        .get(url)
        .header("traceparent", &header)
        .send()
        .await
        .unwrap();
    let seen = response.text().await.unwrap();
    assert_eq!(seen, header);
    assert_eq!(active(), Some(parent));
    assert_eq!(task::id(), task);
    println!("request={parent} client={child} task={task} verified_by_receiver=true");
    task
}

async fn handle(
    req: Request<Incoming>,
    client: Client,
    url: String,
) -> Result<Response<Body>, Infallible> {
    assert_eq!(active(), None);
    let id = req.uri().path()[1..].parse::<u64>().unwrap();
    let handler = task::id();
    REQUEST
        .scope(id, async {
            let (a, b) = tokio::join!(
                branch(&client, &url, id * 10 + 1),
                branch(&client, &url, id * 10 + 2)
            );
            assert_eq!((a, b), (handler, handler));

            let (other, inherited) = tokio::spawn(async { (task::id(), active()) })
                .await
                .unwrap();
            assert_ne!(other, handler);
            assert_eq!(inherited, None);
            let snapshot = active().unwrap();
            let propagated = tokio::spawn(REQUEST.scope(snapshot, async {
                task::yield_now().await;
                active()
            }))
            .await
            .unwrap();
            assert_eq!(propagated, Some(id));
            println!(
                "handler={handler} spawned={other} implicit={inherited:?} explicit={propagated:?}"
            );
        })
        .await;
    assert_eq!(active(), None);
    Ok(Response::new(Body::from(handler.to_string())))
}

async fn run() {
    let receiver = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}/", receiver.local_addr().unwrap());
    let app = axum::Router::new().route(
        "/",
        axum::routing::get(|h: hyper::HeaderMap| async move {
            h["traceparent"].to_str().unwrap().to_owned()
        }),
    );
    let downstream = tokio::spawn(async move { axum::serve(receiver, app).await.unwrap() });

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let server = tokio::spawn(async move {
        // Exactly one accepted TCP stream. A reconnect would time out the test.
        let (stream, _) = listener.accept().await.unwrap();
        let client = Client::builder().no_proxy().build().unwrap();
        let service = service_fn(move |req| handle(req, client.clone(), url.clone()));
        http1::Builder::new()
            .serve_connection(TokioIo::new(stream), service)
            .await
            .unwrap();
    });
    let outside = Client::builder().no_proxy().build().unwrap();
    let mut tasks = Vec::new();
    for id in 1..=2 {
        let response = outside
            .get(format!("http://{address}/{id}"))
            .send()
            .await
            .unwrap();
        tasks.push(response.text().await.unwrap());
    }
    assert_eq!(tasks[0], tasks[1]);
    drop(outside);
    server.await.unwrap();
    downstream.abort();
    println!("one connection, two requests, four distinct client IDs");
}

#[tokio::main(worker_threads = 2)]
async fn main() {
    tokio::time::timeout(Duration::from_secs(15), run())
        .await
        .expect("lab timed out");
}
