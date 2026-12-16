//! Reference measurements only. No agent, probes, or SDK in either endpoint.
mod common;
use common::{endpoints, settings};
use quinn::RecvStream;
use std::{
    collections::{HashMap, HashSet},
    future::poll_fn,
    sync::{Arc, Mutex},
    task::Poll,
    time::Duration,
};
use tokio::task::JoinSet;

// The peer is gated until this returns. Drop the pending read, then resume on
// the same stream. A cancelled waiter must not count as a completed response.
async fn cancel_waiter(rx: &mut RecvStream, ordered: bool) {
    let mut read = std::pin::pin!(rx.read_chunk(32, ordered));
    poll_fn(|cx| {
        assert!(read.as_mut().poll(cx).is_pending());
        Poll::Ready(())
    })
    .await;
}

async fn exchange(aes: bool) {
    let (client, server) = endpoints(aes, 0);
    let mut tasks = JoinSet::new();
    let barrier = Arc::new(tokio::sync::Barrier::new(8));
    let statuses = [0xd9, 0xdb, 0xdc, 0xda];
    // Match halves through a local table, without passing the expected
    // response to the task reading it. All connections reuse stream zero.
    let pending = Arc::new(Mutex::new(HashMap::new()));
    for lane in 0..statuses.len() {
        let connection = client
            .connect(server.local_addr().unwrap(), "localhost")
            .unwrap();
        let gate = barrier.clone();
        let pending = pending.clone();
        tasks.spawn(async move {
            let conn = connection.await.unwrap();
            let id = conn.stable_id();
            let _control = settings(&conn).await;
            let (mut tx, mut rx) = conn.open_bi().await.unwrap();
            assert_eq!(u64::from(tx.id()), 0);
            assert_eq!(tx.id(), rx.id());
            assert!(pending.lock().unwrap().insert((true, id, tx.id()), lane).is_none());
            // GET https://localhost/N, literal :path.
            let mut request = vec![0, 0, 0xd1, 0xd7, 0x51, 2, b'/', b'0' + lane as u8, 0x50, 9];
            request.extend_from_slice(b"localhost");
            tx.write_all(&[1, request.len() as u8]).await.unwrap();
            tx.write_all(&request).await.unwrap();
            tx.finish().unwrap();
            let ordered = lane % 2 == 0;
            cancel_waiter(&mut rx, ordered).await;
            let reader_conn = conn.clone();
            let sender_task = tokio::task::id();
            let received = tokio::spawn(async move {
                assert_ne!(tokio::task::id(), sender_task);
            gate.wait().await;
            let mut reply = [None; 5];
            let mut chunks = 0;
            let mut polls = 0;
            loop {
                let mut read = std::pin::pin!(rx.read_chunk(2, ordered));
                let result = poll_fn(|cx| {
                    polls += 1;
                    read.as_mut().poll(cx)
                }).await.unwrap();
                let Some(chunk) = result else { break };
                chunks += 1;
                let start = usize::try_from(chunk.offset).unwrap();
                for (offset, byte) in chunk.bytes.iter().enumerate() {
                    assert!(reply[start + offset].replace(*byte).is_none());
                }
            }
            assert!(chunks >= 3 && polls > chunks);
            let key = (true, reader_conn.stable_id(), rx.id());
            let lane = pending.lock().unwrap().remove(&key).unwrap();
            assert_eq!(reply.map(Option::unwrap), [1, 3, 0, 0, statuses[lane]]);
            println!("aes={aes} lane={lane} ordered={ordered} cancelled=1 polls={polls} chunks={chunks} eof=1");
            lane
            }).await.unwrap();
            assert_eq!(received, lane);
            assert_eq!(conn.stable_id(), id);
            conn.close(0u32.into(), b"done");
            (true, id, lane)
        });
    }
    for _ in statuses {
        let incoming = server.accept().await.unwrap();
        let gate = barrier.clone();
        let pending = pending.clone();
        tasks.spawn(async move {
            let conn = incoming.await.unwrap();
            let id = conn.stable_id();
            let _control = settings(&conn).await;
            let (mut tx, mut rx) = conn.accept_bi().await.unwrap();
            assert_eq!(u64::from(rx.id()), 0);
            assert_eq!(tx.id(), rx.id());
            let request = rx.read_to_end(128).await.unwrap();
            assert_eq!(request[0], 1);
            assert_eq!(usize::from(request[1]), request.len() - 2);
            let lane = usize::from(request[9] - b'0');
            assert!(
                pending
                    .lock()
                    .unwrap()
                    .insert((false, id, rx.id()), lane)
                    .is_none()
            );
            let writer_conn = conn.clone();
            let receiver_task = tokio::task::id();
            let sent = tokio::spawn(async move {
                assert_ne!(tokio::task::id(), receiver_task);
                gate.wait().await;
                let key = (false, writer_conn.stable_id(), tx.id());
                let lane = pending.lock().unwrap().remove(&key).unwrap();
                tx.write_all(&[1, 3]).await.unwrap();
                tx.write_all(&[0, 0, statuses[lane]]).await.unwrap();
                tx.finish().unwrap();
                lane
            })
            .await
            .unwrap();
            assert_eq!(sent, lane);
            conn.closed().await;
            assert_eq!(conn.stable_id(), id);
            (false, id, lane)
        });
    }
    let mut connections = HashSet::new();
    let mut completions = HashSet::new();
    while let Some(task) = tasks.join_next().await {
        let (client, id, lane) = task.unwrap();
        assert!(connections.insert((client, id)));
        assert!(completions.insert((client, lane)));
    }
    assert_eq!(completions.len(), 8);
    assert!(pending.lock().unwrap().is_empty());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "scripts/test-pair.sh generates a temporary certificate and key"]
async fn stream_zero_is_scoped_to_its_connection() {
    for aes in [true, false] {
        tokio::time::timeout(Duration::from_secs(5), exchange(aes))
            .await
            .unwrap();
    }
}
