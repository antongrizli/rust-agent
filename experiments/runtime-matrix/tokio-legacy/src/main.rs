//! Tokio 1.43 (current_thread) + Axum 0.7 + Reqwest 0.12 + PostgreSQL v3 wire.
//! Zero-code inside-process correlation test: Postgres SELECT runs inside the HTTP handler.
use axum::{extract::Path, routing::get, Router};
use std::io::{Read, Write};
use std::net::TcpListener;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener as AsyncTcpListener, TcpStream as AsyncTcpStream};

const TRACE_ID: &str = "22222222222222222222222222222222";
const PARENT_SPAN: &str = "2222222222222222";

fn start_mock_pg() -> u16 {
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = l.local_addr().unwrap().port();
    std::thread::spawn(move || {
        if let Ok((mut s, _)) = l.accept() {
            let mut buf = [0u8; 512];
            let _ = s.read(&mut buf);
            let mut resp = Vec::new();
            let tag = b"SELECT 1\0";
            resp.push(b'C');
            resp.extend_from_slice(&((4 + tag.len()) as u32).to_be_bytes());
            resp.extend_from_slice(tag);
            resp.extend_from_slice(&[b'Z', 0, 0, 0, 5, b'I']);
            let _ = s.write_all(&resp);
        }
    });
    port
}

#[tokio::main(flavor = "current_thread")]
async fn main() {
    let pg_port = start_mock_pg();

    let listener = AsyncTcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let app = Router::new().route(
        "/legacy/:id",
        get(move |Path(id): Path<String>| async move {
            // PostgreSQL Simple Query inside the HTTP handler task (zero SDK!)
            let mut ps = AsyncTcpStream::connect(("127.0.0.1", pg_port)).await.unwrap();
            let sql = b"SELECT * FROM accounts WHERE token = 'SECRET_PG_TOK'\0";
            let mut pkt = vec![b'Q'];
            pkt.extend_from_slice(&((4 + sql.len()) as u32).to_be_bytes());
            pkt.extend_from_slice(sql);
            ps.write_all(&pkt).await.unwrap();
            let mut rbuf = [0u8; 128];
            let _ = ps.read(&mut rbuf).await;
            format!("legacy:{id}")
        }),
    );
    tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });

    let client = reqwest::Client::builder().no_proxy().build().unwrap();
    let resp = client
        .get(format!("http://{addr}/legacy/7"))
        .header("traceparent", format!("00-{TRACE_ID}-{PARENT_SPAN}-01"))
        .send()
        .await
        .unwrap()
        .text()
        .await
        .unwrap();
    assert_eq!(resp, "legacy:7");

    println!("tokio-legacy ok");
}
