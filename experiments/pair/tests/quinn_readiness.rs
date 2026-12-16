//! Quinn delivery controls and offline replay of this test’s own responses.
#[path = "quinn_readiness/ack_delivery.rs"]
mod ack_delivery;
mod common;

use agent_runner::decoders::{http1::Line, http3::Http3Decoder};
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

const GET: &[u8] = b"\x01\x10\x00\x00\xd1\xd7\xc1\x50\x09localhost";

// Replay the test's HTTP/3 bytes. The CID pair, stream 0 and IMMEDIATE_ACK
// are synthetic, with the same split points as the test writes.
fn replay_status(bytes: &[u8], split_at: Option<usize>, expected: Option<u64>) {
    let mut decoder = Http3Decoder::new("client".into(), "reference".into());
    let mut spans = Vec::new();
    let mut push = |ts, dir, payload| {
        let line = Line {
            dir,
            conn: "0x7".into(),
            ts,
            wall_ns: u128::from(ts),
            payload,
            parent_ctx: None,
        };
        decoder.process(&line, &mut spans, &mut |n| "1".repeat(2 * n));
        spans.len()
    };
    assert_eq!(push(1, 'W', vec![1, 1, 7, 8]), 0);
    assert_eq!(push(2, 'W', [&[1, 0, 7, 0x1f, 0x09, 0], GET].concat()), 0);
    if let Some(at) = split_at {
        let (head, tail) = bytes.split_at(at);
        assert_eq!(push(3, 'R', [&[1, 0, 8, 0x1f, 0x08, 0], head].concat()), 0);
        let offset = u8::try_from(at).unwrap();
        assert!(offset < 64); // one-byte QUIC varint
        push(4, 'R', [&[1, 0, 8, 0x1f, 0x0d, 0, offset], tail].concat());
    } else {
        push(3, 'R', [&[1, 0, 8, 0x1f, 0x09, 0], bytes].concat());
    }
    assert_eq!(spans.len(), usize::from(expected.is_some()));
    if let Some(code) = expected {
        assert_eq!(spans[0].attributes["http.response.status_code"], code);
    }
}

async fn request_stream(
    client: &quinn::Connection,
    server: &quinn::Connection,
) -> (quinn::SendStream, quinn::RecvStream) {
    let (mut request, response) = client.open_bi().await.unwrap();
    // HEADERS with GET, https, / and authority localhost.
    request.write_all(GET).await.unwrap();
    request.finish().unwrap();
    let (reply, mut incoming) = server.accept_bi().await.unwrap();
    assert_eq!(response.id(), reply.id());
    assert_eq!(incoming.read_to_end(4096).await.unwrap(), GET);
    (reply, response)
}

async fn exchange(
    client: &quinn::Connection,
    server: &quinn::Connection,
    schedule: Schedule,
    frame: &[u8],
    status: Option<u64>,
) {
    let (mut reply, mut response) = request_stream(client, server).await;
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
    replay_status(
        &bytes,
        matches!(schedule, Schedule::Split).then_some(4),
        status,
    );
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

// Keep several replies open at once. There is no HTTP parser in either endpoint.
async fn check_sender_completion(client: &quinn::Connection, server: &quinn::Connection) {
    let (mut delayed, mut early_reader) = request_stream(client, server).await;
    let (mut hints, mut late_reader) = request_stream(client, server).await;
    let (mut malformed, mut invalid_reader) = request_stream(client, server).await;
    let (cancelled, mut cancel_reader) = request_stream(client, server).await;

    // The final status can be read while stopped() is still pending.
    let mut stopped = pin!(delayed.stopped());
    let mut received = Vec::new();
    for code in [0xd8, 0xdc] {
        // 103, then 503
        let frame = [1, 3, 0, 0, code];
        delayed.write_all(&frame).await.unwrap();
        let mut data = [0; 5];
        early_reader.read_exact(&mut data).await.unwrap();
        assert_eq!(data, frame);
        received.extend(data);
        assert!(
            stopped
                .as_mut()
                .poll(&mut Context::from_waker(Waker::noop()))
                .is_pending()
        );
    }

    replay_status(&received, Some(5), Some(503));

    // An informational response alone and a duplicate status also get ACKs,
    // even before the receiving application polls either stream.
    let interim = [1, 3, 0, 0, 0xd8];
    let duplicate = [1, 4, 0, 0, 0xd9, 0xdc];
    hints.write_all(&interim).await.unwrap();
    malformed.write_all(&duplicate).await.unwrap();
    malformed.finish().unwrap();
    hints.finish().unwrap();
    assert_eq!(malformed.stopped().await.unwrap(), None);
    assert_eq!(hints.stopped().await.unwrap(), None);
    let malformed_bytes = invalid_reader.read_to_end(4096).await.unwrap();
    assert_eq!(malformed_bytes, duplicate);
    replay_status(&malformed_bytes, None, None);
    let interim_only = late_reader.read_to_end(4096).await.unwrap();
    assert_eq!(interim_only, interim);
    replay_status(&interim_only, None, None);

    // H3_REQUEST_CANCELLED is a stream error, even though 0x10c fits in u16.
    let cancelled_code = quinn::VarInt::from_u32(0x10c);
    cancel_reader.stop(cancelled_code).unwrap();
    assert_eq!(cancelled.stopped().await.unwrap(), Some(cancelled_code));
    delayed.finish().unwrap();
    assert_eq!(stopped.await.unwrap(), None);
    assert!(early_reader.read_to_end(4096).await.unwrap().is_empty());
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
        check_sender_completion(&a, &b).await;
        for schedule in [Schedule::Buffered, Schedule::Waiting, Schedule::Split] {
            for (code, status) in [(0xd9, 200), (0xda, 304), (0xdb, 404), (0xdc, 503)] {
                exchange(&a, &b, schedule, &[1, 3, 0, 0, code], Some(status)).await;
            }
            // Same length, but FIN one byte before the declared end of HEADERS.
            exchange(&a, &b, schedule, &[1, 4, 0, 0, 0xd9], None).await;
        }
    })
    .await
    .expect("Quinn readiness test timed out");
}
