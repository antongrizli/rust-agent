//! Two independent processes. Each can initiate calls or serve its peer.
use axum::{
    Router,
    extract::{Path, State},
    routing::get,
};
use std::{collections::BTreeMap, sync::Arc, time::Duration};
use tokio::{
    net::{TcpListener, TcpStream},
    sync::Mutex,
    task::JoinSet,
};

#[derive(Clone)]
struct App {
    peer: u16,
    gates: Arc<Mutex<BTreeMap<u32, Arc<tokio::sync::Notify>>>>,
    pool: Arc<Mutex<Vec<TcpStream>>>,
}

async fn send(s: &TcpStream, mut data: &[u8]) {
    while !data.is_empty() {
        s.writable().await.unwrap();
        match s.try_write(data) {
            Ok(0) => panic!("closed"),
            Ok(n) => data = &data[n..],
            Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => continue,
            Err(e) => panic!("{e}"),
        }
    }
}

async fn read(s: &TcpStream, buf: &mut [u8]) -> usize {
    loop {
        s.readable().await.unwrap();
        match s.try_read(buf) {
            Ok(0) => panic!("peer closed early"),
            Ok(n) => return n,
            Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => continue,
            Err(e) => panic!("{e}"),
        }
    }
}

async fn hop(
    State(app): State<App>,
    Path((id, leg)): Path<(u32, u32)>,
) -> (axum::http::StatusCode, String) {
    // Complete the second branch first, independently of connection order.
    tokio::time::sleep(Duration::from_millis(if leg == 0 { 12 } else { 1 })).await;
    use axum::http::StatusCode;
    if matches!(leg, 2 | 4) {
        let gate = app.gates.lock().await.entry(id).or_default().clone();
        if leg == 2 {
            tokio::time::timeout(Duration::from_secs(3), gate.notified())
                .await
                .unwrap();
            app.gates.lock().await.remove(&id);
        } else {
            gate.notify_one();
        }
    }
    let status = match leg {
        1 if id % 7 == 0 => StatusCode::SERVICE_UNAVAILABLE,
        2 => StatusCode::GATEWAY_TIMEOUT,
        3 => StatusCode::SERVICE_UNAVAILABLE,
        _ => StatusCode::OK,
    };
    (status, format!("{id}/{leg}"))
}

async fn call(app: App, id: u32, leg: u32) {
    let cached = app.pool.lock().await.pop();
    let socket = match cached {
        Some(s) => s,
        None => TcpStream::connect(("127.0.0.1", app.peer)).await.unwrap(),
    };
    let key = format!("{id}/{leg}");
    let request = format!("GET /hop/{key} HTTP/1.1\r\nHost: peer\r\n\r\n");
    send(&socket, request.as_bytes()).await;
    let status = match leg {
        1 if id % 7 == 0 => 503,
        3 => 503,
        _ => 200,
    };
    receive(&socket, &key, status).await;
    app.pool.lock().await.push(socket);
}

async fn receive(socket: &TcpStream, key: &str, status: u16) {
    let mut buf = [0; 1024];
    let mut n = 0;
    loop {
        n += read(socket, &mut buf[n..]).await;
        if let Some(pos) = buf[..n].windows(4).position(|w| w == b"\r\n\r\n") {
            if n >= pos + 4 + key.len() {
                assert!(buf.starts_with(format!("HTTP/1.1 {status} ").as_bytes()));
                assert_eq!(&buf[pos + 4..n], key.as_bytes());
                break;
            }
        }
    }
}

// Cancel the waiting task while keeping the transport alive. A different
// socket carries the retries, so the late reply can be drained and verified.
async fn retry(State(app): State<App>, Path(id): Path<u32>) -> String {
    let delayed = Arc::new(TcpStream::connect(("127.0.0.1", app.peer)).await.unwrap());
    let key = format!("{id}/2");
    send(
        &delayed,
        format!("GET /hop/{key} HTTP/1.1\r\nHost: peer\r\n\r\n").as_bytes(),
    )
    .await;
    let reader = delayed.clone();
    let pending_key = key.clone();
    let mut waiter = tokio::spawn(async move { receive(&reader, &pending_key, 504).await });
    assert!(
        tokio::time::timeout(Duration::from_millis(5), &mut waiter)
            .await
            .is_err()
    );
    waiter.abort();
    assert!(waiter.await.unwrap_err().is_cancelled());
    for leg in [3, 4] {
        tokio::spawn(call(app.clone(), id, leg)).await.unwrap();
    }
    receive(&delayed, &key, 504).await;
    id.to_string()
}

async fn start(State(app): State<App>, Path(id): Path<u32>) -> String {
    let mut jobs = JoinSet::new();
    for leg in 0..2 {
        let app = app.clone();
        jobs.spawn(async move {
            tokio::task::yield_now().await;
            if leg == 1 {
                tokio::spawn(call(app, id, leg)).await.unwrap();
            } else {
                call(app, id, leg).await;
            }
        });
    }
    while let Some(done) = jobs.join_next().await {
        done.unwrap();
    }
    id.to_string()
}

type Exchanges = BTreeMap<u8, Vec<(bool, Vec<u8>)>>;
fn script() -> Exchanges {
    let bytes = std::fs::read("/tmp/pair.bin").unwrap();
    let mut rest = bytes.as_slice();
    let mut steps = Exchanges::new();
    while !rest.is_empty() {
        let n = u16::from_be_bytes([rest[2], rest[3]]) as usize;
        steps
            .entry(rest[0])
            .or_default()
            .push((rest[1] == b'W', rest[4..4 + n].to_vec()));
        rest = &rest[4 + n..];
    }
    steps
}

async fn exchange(socket: &TcpStream, steps: Vec<(bool, Vec<u8>)>, initiator: bool) {
    for (write, data) in steps {
        if write == initiator {
            send(socket, &data).await;
        } else {
            let mut reply = vec![0; data.len()];
            let mut n = 0;
            while n < reply.len() {
                n += read(socket, &mut reply[n..]).await;
            }
            assert_eq!(reply, data);
        }
    }
}

// Only answer the test name. The container has no external network.
async fn dns(socket: tokio::net::UdpSocket) {
    let mut buffer = [0; 512];
    loop {
        let (size, from) = socket.recv_from(&mut buffer).await.unwrap();
        assert!(from.ip().is_loopback());
        let question = b"\x04peer\x04test\x00";
        let end = 12 + question.len();
        assert!(size >= end + 4);
        assert_eq!(&buffer[12..end], question);
        let mut reply = buffer[..end + 4].to_vec();
        reply[2..12].copy_from_slice(&[0x81, 0x80, 0, 1, 0, 0, 0, 0, 0, 0]);
        if buffer[end..end + 2] == [0, 1] {
            reply[7] = 1;
            reply.extend_from_slice(&[0xc0, 12, 0, 1, 0, 1, 0, 0, 0, 1, 0, 4, 127, 0, 0, 1]);
        }
        socket.send_to(&reply, from).await.unwrap();
    }
}

async fn matrix() -> String {
    use std::net::ToSocketAddrs;
    let host = ("peer.test", 0)
        .to_socket_addrs()
        .unwrap()
        .next()
        .unwrap()
        .ip();
    assert!(host.is_loopback());
    let mut sockets = Vec::new();
    let mut plan = script();
    let mut mux = Vec::new();
    // Open the same stream numbers on both connections before reading replies.
    for id in [22, 23] {
        let s = TcpStream::connect((host, 21000 + id as u16)).await.unwrap();
        let mut steps = plan.remove(&id).unwrap();
        send(&s, &steps.remove(0).1).await;
        mux.push((s, steps));
    }
    for (s, steps) in mux.into_iter().rev() {
        exchange(&s, steps, true).await;
        sockets.push(s);
    }
    for (id, steps) in plan {
        let s = TcpStream::connect((host, 21000 + id as u16)).await.unwrap();
        exchange(&s, steps, true).await;
        sockets.push(s);
    }
    "ok".into()
}

#[tokio::main(worker_threads = 4)]
async fn main() {
    let port: u16 = std::env::args().nth(1).unwrap().parse().unwrap();
    let mut peers = JoinSet::new();
    if std::env::var_os("SERVE_WIRE").is_some() {
        let resolver = tokio::net::UdpSocket::bind("127.0.0.1:53").await.unwrap();
        tokio::spawn(dns(resolver));
        for (id, steps) in script() {
            let listener = TcpListener::bind(("127.0.0.1", 21000 + id as u16))
                .await
                .unwrap();
            peers.spawn(async move {
                let (s, _) = listener.accept().await.unwrap();
                exchange(&s, steps, false).await;
                s
            });
        }
    }
    let app = App {
        peer: 38001 - port,
        gates: Default::default(),
        pool: Default::default(),
    };
    let listener = TcpListener::bind(("127.0.0.1", port)).await.unwrap();
    println!("ready");
    axum::serve(
        listener,
        Router::new()
            .route("/start/{id}", get(start))
            .route("/retry/{id}", get(retry))
            .route("/hop/{id}/{leg}", get(hop))
            .route("/matrix", get(matrix))
            .with_state(app),
    )
    .with_graceful_shutdown(async {
        while !std::path::Path::new("/tmp/stop").exists() {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .unwrap();
    while let Some(job) = peers.join_next().await {
        job.unwrap();
    }
}
