use sqlx::Connection;
use std::io::{Read, Write};
use std::net::TcpStream;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

mod blocking;

#[tokio::main(flavor = "current_thread")]
async fn main() {
    if std::env::var("SQLITE_BLOCKING").as_deref() == Ok("1") {
        let barrier = std::sync::Arc::new(std::sync::Barrier::new(2));
        let threads = [1, 2].map(|id| {
            let barrier = barrier.clone();
            std::thread::spawn(move || blocking::run(id, barrier))
        });
        for thread in threads {
            thread.join().unwrap();
        }
        return;
    }
    let mut listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let reuse = std::env::var("SQLITE_REUSE").as_deref() == Ok("1");
    let mut connection = None;
    for id in 1..=if reuse { 3 } else { 1 } {
        let client = start_client(addr, id);
        (connection, listener) = tokio::spawn(async move {
            let (mut socket, _) = listener.accept().await.unwrap();
            let mut request = Vec::new();
            while !request.ends_with(b"\r\n\r\n") {
                let mut buf = [0; 512];
                let n = socket.read(&mut buf).await.unwrap();
                assert!(n > 0);
                request.extend_from_slice(&buf[..n]);
            }
            let mut db = match connection {
                Some(db) => db,
                None => sqlx::SqliteConnection::connect("sqlite::memory:")
                    .await
                    .unwrap(),
            };
            run_queries(&mut db).await;
            socket
                .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
                .await
                .unwrap();
            drop(socket);
            (Some(db), listener)
        })
        .await
        .unwrap();
        client.join().unwrap();
    }
    connection.unwrap().close().await.unwrap();
}

async fn queries() {
    let mut db = sqlx::SqliteConnection::connect("sqlite::memory:")
        .await
        .unwrap();
    run_queries(&mut db).await;
    db.close().await.unwrap();
}

async fn run_queries(connection: &mut sqlx::SqliteConnection) {
    let db = rusqlite::Connection::open_in_memory().unwrap();
    let value: String = db
        .query_row("SELECT 'SECRET_rusqlite' AS via_rusqlite", [], |row| {
            row.get(0)
        })
        .unwrap();
    assert_eq!(value, "SECRET_rusqlite");
    drop(db);
    let values: Vec<String> = sqlx::query_scalar("SELECT 'SECRET_sqlx' AS via_sqlx")
        .fetch_all(connection)
        .await
        .unwrap();
    assert_eq!(values, ["SECRET_sqlx"]);
}

fn start_client(addr: std::net::SocketAddr, id: u8) -> std::thread::JoinHandle<()> {
    std::thread::spawn(move || {
        let mut socket = TcpStream::connect(addr).unwrap();
        let request = format!(
            "GET /sqlite HTTP/1.1\r\nHost: localhost\r\ntraceparent: 00-{id:032x}-{id:016x}-01\r\nConnection: close\r\n\r\n"
        );
        socket.write_all(request.as_bytes()).unwrap();
        let mut response = String::new();
        socket.read_to_string(&mut response).unwrap();
        assert!(response.starts_with("HTTP/1.1 200"));
    })
}
