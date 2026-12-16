use quinn::{
    Connection, Endpoint, SendStream,
    crypto::rustls::{QuicClientConfig, QuicServerConfig},
};
use rustls::pki_types::{CertificateDer, PrivatePkcs8KeyDer};
use std::{fs, sync::Arc};

pub fn configs(aes: bool) -> (quinn::ClientConfig, quinn::ServerConfig) {
    use rustls::crypto::ring::cipher_suite::*;
    #[allow(deprecated)]
    let mut provider = rustls::crypto::ring::default_provider();
    provider.cipher_suites = vec![TLS13_AES_128_GCM_SHA256];
    if !aes {
        // Quinn requires AES-128 for Initial packets. Prefer ChaCha for 1-RTT.
        provider
            .cipher_suites
            .insert(0, TLS13_CHACHA20_POLY1305_SHA256);
    }
    let provider = Arc::new(provider);
    let dir = std::path::PathBuf::from(std::env::var_os("PAIR_CERT_DIR").unwrap());
    let cert = CertificateDer::from(fs::read(dir.join("cert.der")).unwrap());
    let key = PrivatePkcs8KeyDer::from(fs::read(dir.join("key.der")).unwrap());
    let mut roots = rustls::RootCertStore::empty();
    roots.add(cert.clone()).unwrap();
    let mut server_tls = rustls::ServerConfig::builder_with_provider(provider.clone())
        .with_protocol_versions(&[&rustls::version::TLS13])
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(vec![cert], key.into())
        .unwrap();
    let mut client_tls = rustls::ClientConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])
        .unwrap()
        .with_root_certificates(roots)
        .with_no_client_auth();
    server_tls.alpn_protocols = vec![b"h3".to_vec()];
    client_tls.alpn_protocols = server_tls.alpn_protocols.clone();
    (
        quinn::ClientConfig::new(Arc::new(QuicClientConfig::try_from(client_tls).unwrap())),
        quinn::ServerConfig::with_crypto(Arc::new(QuicServerConfig::try_from(server_tls).unwrap())),
    )
}

pub fn endpoints(aes: bool, port: u16) -> (Endpoint, Endpoint) {
    let (client_config, server_config) = configs(aes);
    let addr = "127.0.0.1:0".parse().unwrap();
    let server = Endpoint::server(
        server_config,
        std::net::SocketAddr::from(([127, 0, 0, 1], port)),
    )
    .unwrap();
    let mut client = Endpoint::client(addr).unwrap();
    client.set_default_client_config(client_config);
    (client, server)
}

pub async fn settings(c: &Connection) -> SendStream {
    let mut tx = c.open_uni().await.unwrap();
    tx.write_all(&[0, 4, 0]).await.unwrap();
    tx
}
