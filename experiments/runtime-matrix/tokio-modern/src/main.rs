//! Tokio 1.54.2 (multi_thread) + Axum 0.8 + Reqwest 0.13 + Redis + NATS.
//! Zero-code inside-process correlation test: Redis GET and NATS PUB run inside
//! the HTTP handler (including across tokio::spawn) with ZERO SDK and ZERO traceparent on NATS.
use axum::{Router, extract::Path, routing::get};
use std::io::{Read, Write};
use std::net::TcpListener;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener as AsyncTcpListener, TcpStream as AsyncTcpStream};

const TRACE_ID_LEN: usize = 16;

fn rand_hex(nbytes: usize) -> String {
    let mut b = vec![0u8; nbytes];
    std::fs::File::open("/dev/urandom")
        .and_then(|mut f| std::io::Read::read_exact(&mut f, &mut b))
        .unwrap();
    b[0] |= 1;
    b.iter().map(|x| format!("{x:02x}")).collect()
}

fn start_mock_redis() -> u16 {
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = l.local_addr().unwrap().port();
    std::thread::spawn(move || {
        if let Ok((mut s, _)) = l.accept() {
            let mut buf = [0u8; 512];
            let _ = s.read(&mut buf);
            let _ = s.write_all(b"$2\r\nok\r\n");
        }
    });
    port
}

fn start_mock_nats(trace_id: String, parent_span: String) -> u16 {
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = l.local_addr().unwrap().port();
    std::thread::spawn(move || {
        if let Ok((mut s, _)) = l.accept() {
            let mut buf = [0u8; 1024];
            let _ = s.read(&mut buf);
            let hdr = format!("NATS/1.0\r\ntraceparent: 00-{trace_id}-{parent_span}-01\r\n\r\n");
            let body = "SECRET_NATS_MODERN";
            let msg = format!(
                "HMSG modern.events 1 {} {}\r\n{hdr}{body}\r\n",
                hdr.len(),
                hdr.len() + body.len()
            );
            let _ = s.write_all(msg.as_bytes());
        }
    });
    port
}

#[tokio::main(flavor = "multi_thread", worker_threads = 2)]
async fn main() {
    let trace_id = rand_hex(TRACE_ID_LEN);
    let parent_span = rand_hex(8);
    let redis_port = start_mock_redis();
    let nats_port = start_mock_nats(trace_id.clone(), parent_span.clone());

    let listener = AsyncTcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let app = Router::new().route(
        "/modern/{id}",
        get(move |Path(id): Path<String>| async move {
            // 1. Redis GET directly inside the HTTP handler task
            let mut rs = AsyncTcpStream::connect(("127.0.0.1", redis_port)).await.unwrap();
            rs.write_all(b"*2\r\n$3\r\nGET\r\n$11\r\nsecret:user\r\n").await.unwrap();
            let mut rbuf = [0u8; 64];
            let _ = rs.read(&mut rbuf).await;

            // 2. NATS PUB inside a spawned child task (zero SDK, no manual traceparent!)
            tokio::spawn(async move {
                let mut ns = AsyncTcpStream::connect(("127.0.0.1", nats_port)).await.unwrap();
                let body = "SECRET_NATS_MODERN";
                let pub_msg = format!("PUB modern.events {}\r\n{body}\r\n", body.len());
                ns.write_all(pub_msg.as_bytes()).await.unwrap();
                let mut nbuf = [0u8; 512];
                let _ = ns.read(&mut nbuf).await;
            })
            .await
            .unwrap();

            format!("modern:{id}")
        }),
    );
    tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });

    let client = reqwest::Client::builder().no_proxy().build().unwrap();
    let resp = client
        .get(format!("http://{addr}/modern/42"))
        .header("traceparent", format!("00-{trace_id}-{parent_span}-01"))
        .send()
        .await
        .unwrap()
        .text()
        .await
        .unwrap();
    assert_eq!(resp, "modern:42");

    println!("tokio-modern ok");
}
