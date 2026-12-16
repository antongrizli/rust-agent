//! Single-stream control for the AES-GCM response-size experiment.
//! Only the test supervisor reads the public Quinn transmission counters.
#[path = "../tests/common/mod.rs"]
mod common;
use std::time::Duration;

// The DATAGRAM payload resembles a STREAM carrying a 200. It is opaque.
const OPAQUE: &[u8] = &[0x0b, 0, 5, 1, 3, 0, 0, 0xd9];

fn main() {
    let datagram = std::env::var("PAIR_QUINN_DATAGRAM").as_deref() == Ok("1");
    let mut runtime = if datagram {
        // Queue both writes before the connection driver is polled again.
        tokio::runtime::Builder::new_current_thread()
    } else {
        let mut builder = tokio::runtime::Builder::new_multi_thread();
        builder.worker_threads(2);
        builder
    };
    runtime
        .enable_all()
        .build()
        .unwrap()
        .block_on(exchange(datagram));
}

async fn exchange(datagram: bool) {
    let len: usize = std::env::args().nth(2).unwrap().parse().unwrap();
    let code: u8 = std::env::args().nth(3).unwrap().parse().unwrap();
    let delay: u64 = std::env::args().nth(4).unwrap().parse().unwrap();
    assert!(matches!(len, 5 | 12 | 13) && (0xd9..=0xdc).contains(&code));
    // Keep :status identical, varying only a literal field named x.
    let mut reply = vec![1, (len - 2) as u8, 0, 0, code];
    if len > 5 {
        reply.extend([0x21, b'x', (len - 8) as u8]);
        reply.resize(len, b'a');
    }
    let mut fields = vec![0, 0, 0xd1, 0xd7, 0xc1, 0x50, 9];
    fields.extend(b"localhost");
    fields.extend(b"\x27\x04traceparent\x37");
    fields.extend(b"00-11111111111111111111111111111111-2222222222222222-01");
    let mut request = vec![1, 0x40, fields.len() as u8];
    request.extend(fields);
    let server = std::env::args().nth(1).unwrap() == "server";
    let (client, endpoint) = common::endpoints(true, if server { 21445 } else { 0 });
    if server {
        println!("ready");
        let c = endpoint.accept().await.unwrap().await.unwrap();
        let _settings = common::settings(&c).await;
        let (mut tx, mut rx) = c.accept_bi().await.unwrap();
        assert_eq!(rx.read_to_end(4096).await.unwrap(), request);
        tokio::time::sleep(Duration::from_millis(delay)).await;
        let before = c.stats();
        if datagram {
            c.send_datagram(OPAQUE.into()).unwrap();
        }
        tx.write_all(&reply).await.unwrap();
        tx.finish().unwrap();
        // Sample as soon as the driver has sent the reply, before close
        // traffic can change the UDP counters on the same connection.
        let after = tokio::time::timeout(Duration::from_millis(250), async {
            loop {
                tokio::task::yield_now().await;
                let stats = c.stats();
                if stats.frame_tx.stream > before.frame_tx.stream {
                    break stats;
                }
            }
        })
        .await
        .expect("response STREAM was never sent");
        println!(
            "{} {} {} {} {}",
            after.udp_tx.datagrams - before.udp_tx.datagrams,
            after.udp_tx.bytes - before.udp_tx.bytes,
            after.frame_tx.acks - before.frame_tx.acks,
            after.frame_tx.stream - before.frame_tx.stream,
            after.frame_tx.datagram - before.frame_tx.datagram
        );
        c.closed().await;
    } else {
        let c = client
            .connect("127.0.0.1:21445".parse().unwrap(), "localhost")
            .unwrap()
            .await
            .unwrap();
        let _settings = common::settings(&c).await;
        let (mut tx, mut rx) = c.open_bi().await.unwrap();
        tx.write_all(&request).await.unwrap();
        tx.finish().unwrap();
        assert_eq!(rx.read_to_end(4096).await.unwrap(), reply);
        if datagram {
            assert_eq!(c.read_datagram().await.unwrap().as_ref(), OPAQUE);
        }
        tokio::time::sleep(Duration::from_millis(14)).await;
        c.close(0u32.into(), b"done");
        client.wait_idle().await;
    }
}
