use scylla::{
    client::{session::Session, session_builder::SessionBuilder},
    errors::{DbError, ExecutionError, RequestAttemptError},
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

async fn connect() -> Arc<Session> {
    Arc::new(
        SessionBuilder::new()
            .known_node("127.0.0.1:9042")
            .fetch_schema_metadata(false)
            .build()
            .await
            .unwrap(),
    )
}

#[tokio::main(flavor = "current_thread")]
async fn main() {
    let session = if std::env::var("SCYLLA_SHARED").as_deref() == Ok("1") {
        let (listener, client) = start_request(3, "warmup").await;
        let session = tokio::spawn(async move {
            let mut socket = accept_request(listener).await;
            let session = connect().await;
            respond(&mut socket).await;
            session
        })
        .await
        .unwrap();
        client.join().unwrap();
        Some(session)
    } else {
        None
    };
    let barrier = Arc::new(Barrier::new(2));
    let mut tasks = Vec::new();
    for (id, lane) in [(1, "alpha"), (2, "beta")] {
        let (listener, client) = start_request(id, lane).await;
        let (session, barrier) = (session.clone(), barrier.clone());
        let server = tokio::spawn(async move {
            let mut socket = accept_request(listener).await;
            let session = match session {
                Some(shared) => shared,
                None => connect().await,
            };
            barrier.wait().await;
            let query = format!("SELECT key AS {lane} FROM system.local");
            let rows = session
                .query_unpaged(query.clone(), ())
                .await
                .unwrap()
                .into_rows_result()
                .unwrap();
            assert_eq!(rows.single_row::<(String,)>().unwrap().0, "local");
            let prepared = session
                .prepare(format!("{query} WHERE key = ?"))
                .await
                .unwrap();
            let rows = session
                .execute_unpaged(&prepared, ("SECRET_bind",))
                .await
                .unwrap()
                .into_rows_result()
                .unwrap();
            assert_eq!(rows.rows_num(), 0);
            let bad =
                format!("SELECT missing AS {lane} FROM system.local WHERE key = 'SECRET_invalid'");
            let err = session.query_unpaged(bad, ()).await.unwrap_err();
            assert!(
                matches!(
                    err,
                    ExecutionError::LastAttemptError(RequestAttemptError::DbError(
                        DbError::Invalid,
                        _
                    ))
                ),
                "{err}"
            );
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
            "GET /scylla/{lane} HTTP/1.1\r\nHost: localhost\r\ntraceparent: 00-{id:032x}-{id:016x}-01\r\nConnection: close\r\n\r\n"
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
