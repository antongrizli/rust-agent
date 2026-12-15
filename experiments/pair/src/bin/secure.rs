//! TLS 1.3 over TCP and QUIC. The HTTP/3 fixture uses static QPACK.
use quinn::{
    Endpoint,
    crypto::rustls::{QuicClientConfig, QuicServerConfig},
};
use rustls::pki_types::{CertificateDer, PrivatePkcs8KeyDer};
use std::{fs, sync::Arc};

async fn settings(c: &quinn::Connection) -> quinn::SendStream {
    let mut control = c.open_uni().await.unwrap();
    control.write_all(&[0, 4, 0]).await.unwrap(); // Control stream, empty SETTINGS
    control
}

fn https_server(tls: rustls::ServerConfig) {
    use std::io::{BufRead, BufReader, Write};
    let listener = std::net::TcpListener::bind("127.0.0.1:21444").unwrap();
    println!("ready");
    let (socket, _) = listener.accept().unwrap();
    let session = rustls::ServerConnection::new(Arc::new(tls)).unwrap();
    let mut stream = rustls::StreamOwned::new(session, socket);
    let mut lines = BufReader::new(&mut stream).lines();
    assert_eq!(lines.next().unwrap().unwrap(), "GET /secure HTTP/1.1");
    assert!(
        lines
            .map(Result::unwrap)
            .take_while(|line| !line.is_empty())
            .any(|line| line.starts_with("traceparent: "))
    );
    stream
        .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok")
        .unwrap();
    stream.flush().unwrap();
    stream.conn.send_close_notify();
    stream.flush().unwrap();
}

fn https_client(tls: rustls::ClientConfig) {
    use std::io::{Read, Write};
    let socket = std::net::TcpStream::connect("127.0.0.1:21444").unwrap();
    let session =
        rustls::ClientConnection::new(Arc::new(tls), "localhost".try_into().unwrap()).unwrap();
    let mut stream = rustls::StreamOwned::new(session, socket);
    stream.write_all(b"GET /secure HTTP/1.1\r\nHost: localhost\r\ntraceparent: 00-33333333333333333333333333333303-cccccccccccccccc-01\r\n\r\n").unwrap();
    let mut buf = String::new();
    stream.read_to_string(&mut buf).unwrap();
    assert!(buf.starts_with("HTTP/1.1 200 ") && buf.ends_with("\r\n\r\nok"));
}

#[tokio::main(worker_threads = 2)]
async fn main() {
    let https = std::env::args().nth(2).as_deref() == Some("https");
    // Match the ring backend instrumented by the agent.
    #[allow(deprecated)]
    let mut provider = rustls::crypto::ring::default_provider();
    provider.cipher_suites = vec![
        rustls::crypto::ring::cipher_suite::TLS13_CHACHA20_POLY1305_SHA256,
        rustls::crypto::ring::cipher_suite::TLS13_AES_128_GCM_SHA256,
    ];
    let certificate = CertificateDer::from(fs::read("cert.der").unwrap());
    let addr = "127.0.0.1:21443".parse().unwrap();

    let response = [1, 3, 0, 0, 0xd9]; // HEADERS, static :status 200
    if std::env::args().nth(1).unwrap() == "server" {
        let key = PrivatePkcs8KeyDer::from(fs::read("key.der").unwrap());
        let mut tls = rustls::ServerConfig::builder_with_provider(Arc::new(provider))
            .with_protocol_versions(&[&rustls::version::TLS13])
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(vec![certificate], key.into())
            .unwrap();
        if https {
            tls.alpn_protocols = vec![b"http/1.1".to_vec()];
            return https_server(tls);
        }
        let request = fs::read("request.h3").unwrap();
        tls.alpn_protocols = vec![b"h3".to_vec()];
        let cfg =
            quinn::ServerConfig::with_crypto(Arc::new(QuicServerConfig::try_from(tls).unwrap()));
        let endpoint = Endpoint::server(cfg, addr).unwrap();
        println!("ready");
        let conn = endpoint.accept().await.unwrap().await.unwrap();
        let _control = settings(&conn).await;
        let (mut tx, mut rx) = conn.accept_bi().await.unwrap();
        let bytes = rx.read_to_end(4096).await.unwrap();
        assert_eq!(bytes, request);

        tx.write_all(&response).await.unwrap();
        tx.finish().unwrap();
        conn.closed().await;
    } else {
        let mut roots = rustls::RootCertStore::empty();
        roots.add(certificate).unwrap();
        let mut tls = rustls::ClientConfig::builder_with_provider(Arc::new(provider))
            .with_protocol_versions(&[&rustls::version::TLS13])
            .unwrap()
            .with_root_certificates(roots)
            .with_no_client_auth();
        if https {
            tls.alpn_protocols = vec![b"http/1.1".to_vec()];
            return https_client(tls);
        }
        let request = fs::read("request.h3").unwrap();
        tls.alpn_protocols = vec![b"h3".to_vec()];
        let cfg = quinn::ClientConfig::new(Arc::new(QuicClientConfig::try_from(tls).unwrap()));
        let mut endpoint = Endpoint::client("127.0.0.1:0".parse().unwrap()).unwrap();
        endpoint.set_default_client_config(cfg);
        let conn = endpoint.connect(addr, "localhost").unwrap().await.unwrap();
        let _control = settings(&conn).await;
        let (mut tx, mut rx) = conn.open_bi().await.unwrap();
        tx.write_all(&request).await.unwrap();
        tx.finish().unwrap();
        let bytes = rx.read_to_end(4096).await.unwrap();
        assert_eq!(bytes, response);

        conn.close(0u32.into(), b"done");
        endpoint.wait_idle().await;
    }
}
