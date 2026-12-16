use std::{
    io::{Read, Write},
    net::TcpStream,
    sync::Arc,
    thread,
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::TcpListener,
    sync::Barrier,
};

const URL: &str = "mysql://root:SECRET_password@127.0.0.1:3306/mysql?prefer_socket=false";
const VALUE: &str = "SECRET_bind";
const BAD: &str = "SIGNAL SQLSTATE '45000' SET MESSAGE_TEXT = 'SECRET_invalid'";

async fn run(sync: bool, lane: &str, barrier: &Barrier) {
    let query = format!("SELECT ? AS {lane}");
    if sync {
        use mysql::prelude::Queryable;
        let mut conn = mysql::Conn::new(URL).unwrap();
        conn.query_drop("BEGIN").unwrap();
        barrier.wait().await;
        let value: Option<String> = conn.exec_first(query, (VALUE,)).unwrap();
        assert_eq!(value.as_deref(), Some(VALUE));
        assert!(matches!(conn.query_drop(BAD), Err(mysql::Error::MySqlError(e)) if e.code == 1644));
        conn.query_drop("ROLLBACK").unwrap();
    } else {
        use mysql_async::prelude::Queryable;
        let mut conn = mysql_async::Conn::new(mysql_async::Opts::from_url(URL).unwrap())
            .await
            .unwrap();
        conn.query_drop("BEGIN").await.unwrap();
        barrier.wait().await;
        let value: Option<String> = conn.exec_first(query, (VALUE,)).await.unwrap();
        assert_eq!(value.as_deref(), Some(VALUE));
        assert!(
            matches!(conn.query_drop(BAD).await, Err(mysql_async::Error::Server(e)) if e.code == 1644)
        );
        conn.query_drop("ROLLBACK").await.unwrap();
        conn.disconnect().await.unwrap();
    }
}

#[tokio::main(flavor = "current_thread")]
async fn main() {
    let sync = match std::env::args().nth(1).unwrap().as_str() {
        "mysql" => true,
        "mysql_async" => false,
        _ => panic!("unknown driver"),
    };
    let count = if std::env::var("MYSQL_SINGLE").as_deref() == Ok("1") {
        1
    } else {
        2
    };
    let barrier = Arc::new(Barrier::new(count));
    let mut tasks = Vec::new();
    for (id, lane) in [(1, "alpha"), (2, "beta")].into_iter().take(count) {
        let (listener, client) = start_request(id, lane).await;
        let barrier = barrier.clone();
        let server = tokio::spawn(async move {
            let mut socket = accept_request(listener).await;
            run(sync, lane, &barrier).await;
            respond(&mut socket).await;
        });
        tasks.push((server, client));
    }
    for (server, client) in tasks {
        server.await.unwrap();
        client.join().unwrap();
    }
}

async fn start_request(id: u8, lane: &'static str) -> (TcpListener, thread::JoinHandle<()>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let client = thread::spawn(move || {
        let mut socket = TcpStream::connect(addr).unwrap();
        let request = format!(
            "GET /mysql/{lane} HTTP/1.1\r\nHost: localhost\r\ntraceparent: 00-{id:032x}-{id:016x}-01\r\nConnection: close\r\n\r\n"
        );
        socket.write_all(request.as_bytes()).unwrap();
        let mut response = String::new();
        socket.read_to_string(&mut response).unwrap();
        assert!(response.starts_with("HTTP/1.1 200"));
    });
    (listener, client)
}

async fn accept_request(listener: TcpListener) -> tokio::net::TcpStream {
    let (mut socket, _) = listener.accept().await.unwrap();
    let mut request = Vec::new();
    while !request.ends_with(b"\r\n\r\n") {
        let mut buf = [0; 512];
        let n = socket.read(&mut buf).await.unwrap();
        assert!(n > 0);
        request.extend_from_slice(&buf[..n]);
    }
    socket
}

async fn respond(socket: &mut tokio::net::TcpStream) {
    socket
        .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
        .await
        .unwrap();
}
