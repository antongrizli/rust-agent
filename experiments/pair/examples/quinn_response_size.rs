//! Single-stream control for the AES-GCM response-size experiment.
//! Only the test supervisor reads the public Quinn transmission counters.
#[path = "../tests/common/mod.rs"]
mod common;
use std::time::Duration;
#[tokio::main(worker_threads = 2)]
async fn main() {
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
        tx.write_all(&reply).await.unwrap();
        tx.finish().unwrap();
        // The client holds the connection open. Reject multi-datagram
        // samples in the supervisor rather than attributing them to STREAM.
        tokio::time::sleep(Duration::from_millis(4)).await;
        let after = c.stats();
        println!(
            "{} {} {} {}",
            after.udp_tx.datagrams - before.udp_tx.datagrams,
            after.udp_tx.bytes - before.udp_tx.bytes,
            after.frame_tx.acks - before.frame_tx.acks,
            after.frame_tx.stream - before.frame_tx.stream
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
        tokio::time::sleep(Duration::from_millis(14)).await;
        c.close(0u32.into(), b"done");
        client.wait_idle().await;
    }
}
