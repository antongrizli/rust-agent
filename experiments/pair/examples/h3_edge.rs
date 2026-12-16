//! Test client only. One AES-128-GCM connection, concurrent HTTP/3 streams.
use quinn::{Endpoint, crypto::rustls::QuicClientConfig};
use rustls::{crypto::ring::cipher_suite::TLS13_AES_128_GCM_SHA256, pki_types::CertificateDer};
use std::sync::Arc;
use tokio::task::JoinSet;

#[tokio::main(worker_threads = 2)]
async fn main() {
    #[allow(deprecated)]
    let mut provider = rustls::crypto::ring::default_provider();
    provider.cipher_suites = vec![TLS13_AES_128_GCM_SHA256];
    let mut roots = rustls::RootCertStore::empty();
    roots
        .add(CertificateDer::from(
            std::fs::read("/tmp/cert.der").unwrap(),
        ))
        .unwrap();
    let mut tls = rustls::ClientConfig::builder_with_provider(Arc::new(provider))
        .with_protocol_versions(&[&rustls::version::TLS13])
        .unwrap()
        .with_root_certificates(roots)
        .with_no_client_auth();
    tls.alpn_protocols = vec![b"h3".to_vec()];
    let mut client = Endpoint::client("127.0.0.1:0".parse().unwrap()).unwrap();
    client.set_default_client_config(quinn::ClientConfig::new(Arc::new(
        QuicClientConfig::try_from(tls).unwrap(),
    )));
    let conn = client
        .connect("127.0.0.1:21443".parse().unwrap(), "localhost")
        .unwrap()
        .await
        .unwrap();
    let mut settings = conn.open_uni().await.unwrap();
    settings.write_all(&[0, 4, 0]).await.unwrap();
    let mut tasks = JoinSet::new();
    for n in 1..=16 {
        let c = conn.clone();
        tasks.spawn(async move {
            let path = format!("/hop/{n}/{}", if n % 2 == 0 { 0 } else { 3 });
            let tp = format!("00-{:032x}-{n:016x}-01", 1 + (n - 1) / 4);
            // Static QPACK GET https://localhost, literal path and traceparent.
            let mut fields = b"\x00\x00\xd1\xd7\x50\x09localhost\x51".to_vec();
            fields.push(path.len() as u8);
            fields.extend(path.as_bytes());
            fields.extend(b"\x27\x04traceparent\x37");
            fields.extend(tp.as_bytes());
            let mut frame = vec![1];
            frame.extend((0x4000 | fields.len() as u16).to_be_bytes());
            frame.extend(fields);
            let (mut tx, mut rx) = c.open_bi().await.unwrap();
            tx.write_all(&frame).await.unwrap();
            tx.finish().unwrap();
            let reply = rx.read_to_end(16384).await.unwrap();
            assert!(reply.ends_with(path.strip_prefix("/hop/").unwrap().as_bytes()));
        });
    }
    while let Some(task) = tasks.join_next().await {
        task.unwrap();
    }
    conn.close(0u32.into(), b"done");
    client.wait_idle().await;
}
