use mongodb::{
    Client,
    bson::{Document, doc},
    error::ErrorKind,
};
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

async fn run(client: Client, lane: &str, barrier: &Barrier) {
    let collection = client.database("matrix").collection::<Document>(lane);
    barrier.wait().await;
    let value = doc! {"_id": lane, "token": "SECRET_document"};
    collection.insert_one(value.clone()).await.unwrap();
    let result = collection
        .find_one(doc! {"token": "SECRET_document"})
        .await
        .unwrap();
    assert_eq!(result, Some(value));

    let error = collection
        .find_one(doc! {"$unknown": "SECRET_invalid"})
        .await
        .unwrap_err();
    assert!(matches!(*error.kind, ErrorKind::Command(ref command) if command.code == 2));
}

#[tokio::main(flavor = "current_thread")]
async fn main() {
    let driver = Client::with_uri_str(
        "mongodb://127.0.0.1:27017/?directConnection=true&serverSelectionTimeoutMS=5000",
    )
    .await
    .unwrap();
    let count = if std::env::var("MONGO_SINGLE").as_deref() == Ok("1") {
        1
    } else {
        2
    };
    let barrier = Arc::new(Barrier::new(count));
    let mut tasks = Vec::new();
    for (id, lane) in [(1, "alpha"), (2, "beta")].into_iter().take(count) {
        let (listener, client) = start_request(id, lane).await;
        let (driver, barrier) = (driver.clone(), barrier.clone());
        let server = tokio::spawn(async move {
            let mut socket = accept_request(listener).await;
            run(driver, lane, &barrier).await;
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
            "GET /mongo/{lane} HTTP/1.1\r\nHost: localhost\r\ntraceparent: 00-{id:032x}-{id:016x}-01\r\nConnection: close\r\n\r\n"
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
