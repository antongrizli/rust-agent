//! Minimal silent HTTPS endpoint using rustls default aws-lc-rs backend. No agent dependency.
use rustls::pki_types::{CertificateDer, PrivateKeyDer, ServerName};
use rustls::{ClientConfig, ClientConnection, RootCertStore, ServerConfig, ServerConnection, StreamOwned};
use std::io::{Read, Result, Write};
use std::net::{TcpListener, TcpStream};
use std::sync::Arc;
use std::{env, fs};

fn server_cfg() -> Arc<ServerConfig> {
    let cert = CertificateDer::from(fs::read("cert.der").unwrap());
    let key = PrivateKeyDer::Pkcs8(fs::read("key.der").unwrap().into());
    let mut cfg = ServerConfig::builder()
        .with_no_client_auth()
        .with_single_cert(vec![cert], key)
        .unwrap();
    cfg.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
    Arc::new(cfg)
}

fn client_cfg() -> Arc<ClientConfig> {
    let mut roots = RootCertStore::empty();
    roots.add(CertificateDer::from(fs::read("cert.der").unwrap())).unwrap();
    let mut cfg = ClientConfig::builder()
        .with_root_certificates(roots)
        .with_no_client_auth();
    cfg.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
    Arc::new(cfg)
}

fn exchange<T: Read + Write>(io: &mut T, server: bool) -> Result<()> {
    let pairs = [
        (
            "GET /TLS_TEST_ONLY/1?token=SECRET HTTP/1.1\r\nHost: localhost:443\r\ntraceparent: 00-00000000000000000000000000000001-0000000000000001-01\r\nAuthorization: SECRET\r\n\r\n",
            "HTTP/1.1 200 OK\r\nContent-Length: 2\r\nSet-Cookie: SECRET\r\n\r\nok",
        ),
        (
            "GET /TLS_TEST_ONLY/2?token=SECRET HTTP/1.1\r\nHost: localhost:443\r\ntraceparent: 00-00000000000000000000000000000002-0000000000000002-01\r\nAuthorization: SECRET\r\n\r\n",
            "HTTP/1.1 503 Busy\r\nContent-Length: 2\r\nSet-Cookie: SECRET\r\n\r\nok",
        ),
    ];
    for (req, res) in pairs {
        if server {
            let mut buf = vec![0u8; req.len()];
            io.read_exact(&mut buf)?;
            assert_eq!(buf, req.as_bytes());
            io.write_all(res.as_bytes())?;
            io.flush()?;
        } else {
            io.write_all(req.as_bytes())?;
            io.flush()?;
            let mut buf = vec![0u8; res.len()];
            io.read_exact(&mut buf)?;
            assert_eq!(buf, res.as_bytes());
        }
    }
    Ok(())
}

fn main() -> Result<()> {
    let target = env::args().nth(1).unwrap();
    if target == "server" {
        let listener = TcpListener::bind("127.0.0.1:0")?;
        println!("{}", listener.local_addr()?.port());
        let (tcp, _) = listener.accept()?;
        let mut io = StreamOwned::new(ServerConnection::new(server_cfg()).unwrap(), tcp);
        exchange(&mut io, true)?;
    } else {
        let tcp = TcpStream::connect(("127.0.0.1", target.parse::<u16>().unwrap()))?;
        let name = ServerName::try_from("localhost").unwrap();
        let mut io = StreamOwned::new(ClientConnection::new(client_cfg(), name).unwrap(), tcp);
        exchange(&mut io, false)?;
    }
    println!("ok");
    Ok(())
}
