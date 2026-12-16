use redis::Commands;
use std::io::{Read, Write};
use std::net::TcpStream;
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::TcpListener,
};

#[tokio::main(flavor = "current_thread")]
async fn main() {
    if std::env::var("REDIS_BLOCKING").as_deref() == Ok("1") {
        run(true).await;
    } else {
        tokio::spawn(run(false)).await.unwrap();
    }
}

async fn run(blocking: bool) {
    let mut db = redis::Client::open("redis://127.0.0.1/")
        .unwrap()
        .get_connection()
        .unwrap();
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    for (index, case) in ["hit", "miss", "error"].into_iter().enumerate() {
        let client = std::thread::spawn(move || {
            let mut socket = TcpStream::connect(addr).unwrap();
            let id = index + 1;
            socket.write_all(format!("GET /redis/{case} HTTP/1.1\r\nHost: localhost\r\ntraceparent: 00-{id:032x}-{id:016x}-01\r\nConnection: close\r\n\r\n").as_bytes()).unwrap();
            let mut response = String::new();
            socket.read_to_string(&mut response).unwrap();
            assert!(response.starts_with("HTTP/1.1 200"));
        });
        let (mut socket, _) = listener.accept().await.unwrap();
        let reply = b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
        if blocking {
            let mut socket = socket.into_std().unwrap();
            socket.set_nonblocking(false).unwrap();
            let mut request = Vec::new();
            while !request.ends_with(b"\r\n\r\n") {
                let mut buf = [0; 512];
                let n = socket.read(&mut buf).unwrap();
                assert!(n > 0);
                request.extend_from_slice(&buf[..n]);
            }
            query(&mut db, case);
            socket.write_all(reply).unwrap();
        } else {
            let mut request = Vec::new();
            while !request.ends_with(b"\r\n\r\n") {
                let mut buf = [0; 512];
                let n = socket.read(&mut buf).await.unwrap();
                assert!(n > 0);
                request.extend_from_slice(&buf[..n]);
            }
            query(&mut db, case);
            socket.write_all(reply).await.unwrap();
            drop(socket);
        }
        client.join().unwrap();
    }
}

fn query(db: &mut redis::Connection, case: &str) {
    let result: redis::RedisResult<Option<String>> = db.get(format!("matrix:{case}"));
    match case {
        "hit" => assert_eq!(result.unwrap().as_deref(), Some("SECRET_value")),
        "miss" => assert_eq!(result.unwrap(), None),
        _ => assert_eq!(result.unwrap_err().code(), Some("WRONGTYPE")),
    }
}
