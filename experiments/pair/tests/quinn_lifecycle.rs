//! Controlled Quinn reference. Only this test records its own synthetic
//! frames. Replay through the agent decoder proves correlation, not capture.
mod common;
use agent_runner::decoders::{http1::Line, http3::Http3Decoder};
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

// No lane number, expected status or task identifier is passed to the decoder.
struct Fragment {
    client: bool,
    connection: usize,
    stream: quinn::StreamId,
    dir: char,
    offset: u64,
    data: Vec<u8>,
}

// Independent reference path: reconstruct only the test's own messages,
// then supply the existing request and a status-only completion separately.
fn verify_status_replay(events: &[Fragment]) {
    let mut streams = HashMap::new();
    for event in events {
        let pair = streams.entry((event.client, event.connection, u64::from(event.stream)))
            .or_insert_with(|| [Vec::new(), Vec::new()]);
        let response = event.client == (event.dir == 'R');
        pair[usize::from(response)].push(event);
    }
    let mut decoder = agent_runner::stream::LiveDecoder::new_auto(
        "reference".into(), "preload_rustls_trampoline".into(), false);
    let mut spans = Vec::new();
    let mut completions = Vec::new();
    for ((client, _, stream), parts) in streams {
        let [request, reply] = parts.map(|mut chunks| {
            chunks.sort_by_key(|e| e.offset);
            let mut bytes = vec![];
            for chunk in chunks {
                assert_eq!(bytes.len() as u64, chunk.offset);
                bytes.extend_from_slice(&chunk.data);
            }
            bytes
        });
        let code: u16 = match reply.as_slice() {
            [1, 3, 0, 0, 0xd9] => 200,
            [1, 3, 0, 0, 0xda] => 304,
            [1, 3, 0, 0, 0xdb] => 404,
            [1, 3, 0, 0, 0xdc] => 503,
            _ => panic!("missing final status"),
        };
        let mut status = b"QHS1".to_vec();
        status.extend(stream.to_be_bytes());
        status.extend(code.to_be_bytes());
        status.extend_from_slice(&request[request.len()-55..]);
        let mut payload = vec![0x08, 0]; // STREAM 0, length implicit
        payload.extend(request);
        decoder.push_parsed_into(Line {
            dir: if client { 'W' } else { 'R' }, conn: format!("0x1{}", completions.len()),
            payload, ts: 1, wall_ns: 1, parent_ctx: None,
        }, &mut spans);
        completions.push(Line {
            dir: if client { 'R' } else { 'W' }, conn: "0x8".into(),
            payload: status, ts: 2, wall_ns: 2, parent_ctx: None,
        });
    }
    for event in completions.into_iter().rev() {
        decoder.push_parsed_into(event, &mut spans);
    }
    spans.extend(decoder.finish());
    assert_eq!(decoder.http3_stats().unwrap()["quinn_statuses"], 8);
    verify_spans(&spans);
}

fn verify_replay(events: &[Fragment]) {
    let mut dec = Http3Decoder::new("quinn-reference".into(), "reference".into());
    let mut connections = HashMap::new();
    let mut spans = Vec::new();
    let mut next = 100;
    for (i, event) in events.iter().enumerate() {
        // The barrier keeps all four connections alive simultaneously.
        let connection = *connections
            .entry((event.client, event.connection))
            .or_insert_with(|| dec.open_connection());
        let line = Line {
            dir: event.dir,
            conn: String::new(),
            payload: event.data.clone(),
            ts: i as u64,
            wall_ns: i as u128,
            parent_ctx: None,
        };
        dec.process_stream_chunk(
            connection,
            u64::from(event.stream),
            event.offset,
            &line,
            &mut spans,
            &mut |n| {
                next += 1;
                format!("{next:0width$x}", width = n * 2)
            },
        );
    }
    assert_eq!(connections.len(), 8);
    verify_spans(&spans);
}

fn verify_spans(spans: &[agent_runner::stream::SpanRecord]) {
    assert_eq!(spans.len(), 8);
    for (lane, status) in [200, 404, 503, 304].into_iter().enumerate() {
        let tid = format!("{:032x}", lane + 1);
        let find = |kind| {
            spans
                .iter()
                .find(|s| s.trace_id == tid && s.kind == kind)
                .unwrap()
        };
        let client = find("CLIENT");
        let server = find("SERVER");
        assert!(client.parent_span_id.is_none());
        assert_eq!(client.span_id, format!("{:016x}", lane + 10));
        assert_eq!(server.parent_span_id.as_ref(), Some(&client.span_id));
        for span in [client, server] {
            assert_eq!(span.attributes["url.path"], format!("/{lane}"));
            assert_eq!(span.attributes["http.response.status_code"], status);
            assert_eq!(span.outcome.as_deref(), Some("response"));
        }
    }
}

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
    let events = Arc::new(Mutex::new(Vec::new()));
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
        let events = events.clone();
        tasks.spawn(async move {
            let conn = connection.await.unwrap();
            let id = conn.stable_id();
            let control = settings(&conn).await;
            let (mut tx, mut rx) = conn.open_bi().await.unwrap();
            assert_eq!(u64::from(tx.id()), 0);
            assert_eq!(tx.id(), rx.id());
            assert_eq!(control.id().index(), tx.id().index());
            assert_ne!(control.id(), tx.id());
            assert!(pending.lock().unwrap().insert((true, id, tx.id()), lane).is_none());
            // GET https://localhost/N, literal :path.
            let mut request = vec![0, 0, 0xd1, 0xd7, 0x51, 2, b'/', b'0' + lane as u8, 0x50, 9];
            request.extend_from_slice(b"localhost");
            request.extend_from_slice(b"\x27\x04traceparent\x37");
            request.extend_from_slice(format!("00-{:032x}-{:016x}-01", lane + 1, lane + 10).as_bytes());
            let header = [1, 0x40, request.len() as u8];
            tx.write_all(&header).await.unwrap();
            tx.write_all(&request).await.unwrap();
            for (offset, data) in [(0, header.to_vec()), (header.len() as u64, request)] {
                events.lock().unwrap().push(Fragment {
                    client: true, connection: id, stream: tx.id(), dir: 'W', offset, data,
                });
            }
            tx.finish().unwrap();
            let ordered = lane % 2 == 0;
            cancel_waiter(&mut rx, ordered).await;
            let reader_conn = conn.clone();
            let sender_task = tokio::task::id();
            let received = tokio::spawn(async move {
                assert_ne!(tokio::task::id(), sender_task);
                let stream = rx.id();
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
                    events.lock().unwrap().push(Fragment {
                        client: true, connection: reader_conn.stable_id(), stream,
                        dir: 'R', offset: chunk.offset, data: chunk.bytes.to_vec(),
                    });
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
        let events = events.clone();
        tasks.spawn(async move {
            let conn = incoming.await.unwrap();
            let id = conn.stable_id();
            let control = settings(&conn).await;
            let (mut tx, mut rx) = conn.accept_bi().await.unwrap();
            assert_eq!(u64::from(rx.id()), 0);
            assert_eq!(tx.id(), rx.id());
            assert_eq!(control.id().index(), tx.id().index());
            assert_ne!(control.id(), tx.id());
            let request = rx.read_to_end(128).await.unwrap();
            assert_eq!(request[0], 1);
            assert_eq!(request[1], 0x40);
            assert_eq!(usize::from(request[2]), request.len() - 3);
            let lane = usize::from(request[10] - b'0');
            events.lock().unwrap().push(Fragment {
                client: false,
                connection: id,
                stream: rx.id(),
                dir: 'R',
                offset: 0,
                data: request,
            });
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
                for (offset, data) in [(0, vec![1, 3]), (2, vec![0, 0, statuses[lane]])] {
                    tx.write_all(&data).await.unwrap();
                    events.lock().unwrap().push(Fragment {
                        client: false,
                        connection: writer_conn.stable_id(),
                        stream: tx.id(),
                        dir: 'W',
                        offset,
                        data,
                    });
                }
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
    verify_status_replay(&events.lock().unwrap());
    verify_replay(&events.lock().unwrap());
    println!("QUINN_REFERENCE_REPLAY_OK aes={aes} traces=4 spans=8");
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
