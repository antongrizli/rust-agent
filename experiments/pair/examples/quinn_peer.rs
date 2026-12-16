//! Loopback test peer for secure. Measurements belong to this endpoint only.
#[path = "../tests/common/mod.rs"]
mod common;
use common::{endpoints, settings};
use std::{
    fs,
    sync::Arc,
    time::{Duration, Instant},
};
use tokio::{sync::Barrier, task::JoinSet};

fn record(request: &[u8], reply: &[u8], start: Instant) {
    let elapsed = start.elapsed().as_nanos();
    // Only the four static QPACK status codes used by this test fixture.
    let status = match reply {
        [1, 3, 0, 0, 0xd9] => 200,
        [1, 3, 0, 0, 0xdb] => 404,
        [1, 3, 0, 0, 0xdc] => 503,
        [1, 3, 0, 0, 0xda] => 304,
        _ => panic!("unexpected response in HTTP/3 fixture"),
    };
    // check_pair.py places the W3C value last, even for Huffman field names.
    let tp = std::str::from_utf8(&request[request.len() - 55..]).unwrap();
    let parts: Vec<_> = tp.split('-').collect();
    assert!(matches!(parts.as_slice(), ["00", _, _, "01"]));
    for (part, n) in [(parts[1], 32), (parts[2], 16)] {
        assert!(part.len() == n && part.bytes().all(|c| c.is_ascii_hexdigit()));
    }
    println!("{} {} {status} {elapsed}", parts[1], parts[2]);
}

#[tokio::main(worker_threads = 2)]
async fn main() {
    let serving = std::env::args().nth(1).unwrap() == "server";
    let (client, server) = endpoints(true, if serving { 21443 } else { 0 });
    let requests = Arc::new(
        (0..4)
            .map(|i| fs::read(format!("request-{i}.h3")).unwrap())
            .collect::<Vec<_>>(),
    );
    let mut tasks = JoinSet::new();
    if serving {
        println!("ready");
        let barrier = Arc::new(Barrier::new(4));
        for _ in 0..4 {
            let incoming = server.accept().await.unwrap();
            let requests = requests.clone();
            let barrier = barrier.clone();
            tasks.spawn(async move {
                let conn = incoming.await.unwrap();
                let _control = settings(&conn).await;
                let (mut tx, mut rx) = conn.accept_bi().await.unwrap();
                let start = Instant::now();
                let request = rx.read_to_end(4096).await.unwrap();
                let lane = requests.iter().position(|v| v == &request).unwrap();
                barrier.wait().await;
                // Vary completion order independently from secure.rs.
                tokio::time::sleep(Duration::from_millis([12, 24, 6, 18][lane])).await;
                let reply = [1, 3, 0, 0, [0xd9, 0xdb, 0xdc, 0xda][lane]];
                tx.write_all(&reply).await.unwrap();
                tx.finish().unwrap();
                record(&request, &reply, start);
                conn.closed().await;
            });
        }
    } else {
        for request in requests.iter().rev() {
            let request = request.clone();
            let connecting = client
                .connect("127.0.0.1:21443".parse().unwrap(), "localhost")
                .unwrap();
            tasks.spawn(async move {
                let conn = connecting.await.unwrap();
                let _control = settings(&conn).await;
                let (mut tx, mut rx) = conn.open_bi().await.unwrap();
                let start = Instant::now();
                tx.write_all(&request).await.unwrap();
                tx.finish().unwrap();
                let reply = rx.read_to_end(4096).await.unwrap();
                record(&request, &reply, start);
                conn.close(0u32.into(), b"done");
            });
        }
    }
    while let Some(done) = tasks.join_next().await {
        done.unwrap();
    }
    client.wait_idle().await;
}
