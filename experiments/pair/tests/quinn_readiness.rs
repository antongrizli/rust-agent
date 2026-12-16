//! Transport-only control. Count notifications of one read future, not all Tokio tasks.
mod common;

use common::{endpoints, settings};
use std::{
    pin::pin,
    sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    },
    task::{Context, Poll, Wake, Waker},
    time::Duration,
};
use tokio::sync::Notify;

#[derive(Default)]
struct Reader {
    wakes: AtomicUsize,
    notified: Notify,
}

impl Wake for Reader {
    fn wake(self: Arc<Self>) {
        self.wakes.fetch_add(1, Ordering::SeqCst);
        self.notified.notify_one();
    }
}

#[derive(Clone, Copy, Debug)]
enum Schedule {
    Buffered,
    Waiting,
    Split,
}

async fn exchange(
    client: &quinn::Connection,
    server: &quinn::Connection,
    schedule: Schedule,
    frame: &[u8],
) {
    let (mut request, mut response) = client.open_bi().await.unwrap();
    // HEADERS with GET, https, / and authority localhost.
    let get = b"\x01\x10\x00\x00\xd1\xd7\xc1\x50\x09localhost";
    request.write_all(get).await.unwrap();
    request.finish().unwrap();
    let (mut reply, mut incoming) = server.accept_bi().await.unwrap();
    assert_eq!(response.id(), reply.id());
    assert_eq!(incoming.read_to_end(4096).await.unwrap(), get);

    let reader = Arc::new(Reader::default());
    let waker = Waker::from(reader.clone());
    let mut read = pin!(response.read_to_end(4096));
    let mut poll = || read.as_mut().poll(&mut Context::from_waker(&waker));
    if !matches!(schedule, Schedule::Buffered) {
        assert!(poll().is_pending());
    }
    if matches!(schedule, Schedule::Split) {
        reply.write_all(&frame[..4]).await.unwrap();
        reader.notified.notified().await;
        assert!(poll().is_pending());
        reply.write_all(&frame[4..]).await.unwrap();
    } else {
        reply.write_all(frame).await.unwrap();
    }
    reply.finish().unwrap();
    // Wait for transport acknowledgement before the final poll. This makes
    // the order deterministic without a sleep or a second consumer.
    assert_eq!(reply.stopped().await.unwrap(), None);
    let Poll::Ready(Ok(bytes)) = poll() else {
        panic!("read did not finish after ACK for {schedule:?}");
    };
    assert_eq!(bytes, frame);
    let expected = match schedule {
        Schedule::Buffered => 0,
        Schedule::Waiting => 1,
        Schedule::Split => 2,
    };
    assert_eq!(
        reader.wakes.load(Ordering::SeqCst),
        expected,
        "{schedule:?}"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "requires PAIR_CERT_DIR, run scripts/test-quinn-replay.sh"]
async fn read_notifications_depend_on_poll_order() {
    tokio::time::timeout(Duration::from_secs(15), async {
        let (client, server) = endpoints(true, 0);
        let connect = client
            .connect(server.local_addr().unwrap(), "localhost")
            .unwrap();
        let (a, b) = tokio::join!(connect, async { server.accept().await.unwrap().await });
        let (a, b) = (a.unwrap(), b.unwrap());
        let _controls = (settings(&a).await, settings(&b).await);
        for schedule in [Schedule::Buffered, Schedule::Waiting, Schedule::Split] {
            for code in [0xd9, 0xda, 0xdb, 0xdc] {
                // 200, 304, 404, 503
                exchange(&a, &b, schedule, &[1, 3, 0, 0, code]).await;
            }
            // Same length, but FIN one byte before the declared end of HEADERS.
            exchange(&a, &b, schedule, &[1, 4, 0, 0, 0xd9]).await;
        }
    })
    .await
    .expect("Quinn readiness test timed out");
}
