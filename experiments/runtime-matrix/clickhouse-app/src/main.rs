use std::io::{Read, Write};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::TcpListener,
};

#[tokio::main(flavor = "current_thread")]
async fn main() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let client = std::thread::spawn(move || {
        let mut s = std::net::TcpStream::connect(addr).unwrap();
        s.write_all(b"GET /analytics HTTP/1.1\r\nHost: localhost\r\ntraceparent: 00-0123456789abcdef0123456789abcdef-1234567890abcdef-01\r\nConnection: close\r\n\r\n").unwrap();
        let mut response = String::new();
        s.read_to_string(&mut response).unwrap();
        assert!(response.starts_with("HTTP/1.1 200"));
    });
    tokio::spawn(async move {
        let (mut socket, _) = listener.accept().await.unwrap();
        let mut req = vec![];
        while !req.ends_with(b"\r\n\r\n") {
            let mut buf = [0; 512];
            let n = socket.read(&mut buf).await.unwrap();
            assert!(n > 0);
            req.extend_from_slice(&buf[..n]);
        }
        let db = clickhouse::Client::default()
            .with_url("http://127.0.0.1:8123")
            .with_database("default")
            .with_user("default")
            .with_password("SECRET_pass");
        let value = db
            .query("SELECT ?")
            .bind("SECRET_ch")
            .fetch_one::<String>()
            .await
            .unwrap();
        assert_eq!(value, "SECRET_ch");
        let err = db
            .query("SELECT toUInt64('SECRET_invalid')")
            .fetch_one::<u64>()
            .await
            .unwrap_err();
        assert!(err.to_string().contains("Code:"), "{err}");
        socket
            .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
            .await
            .unwrap();
    })
    .await
    .unwrap();
    client.join().unwrap();
}
