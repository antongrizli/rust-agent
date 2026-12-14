//! Standalone loopback HTTPS endpoints. No agent dependency.
#[cfg(any(feature = "native", feature = "rustls"))]
use std::fs;
use std::{
    env,
    io::{Read, Write},
    net::{TcpListener, TcpStream},
    time::Instant,
};

trait Stream: Read + Write {}
impl<T: Read + Write> Stream for T {}
type Result<T> = std::result::Result<T, Box<dyn std::error::Error>>;

#[cfg(not(feature = "plain"))]
fn protocol() -> Option<&'static str> {
    match env::var("CASE").as_deref() {
        Ok("h2") => Some("h2"),
        Ok("single" | "pipeline" | "split") => Some("http/1.1"),
        _ => None,
    }
}

#[cfg(feature = "plain")]
fn negotiate(tcp: TcpStream, _: bool, _: &str) -> Result<Box<dyn Stream>> {
    Ok(Box::new(tcp))
}

#[cfg(feature = "openssl")]
fn negotiate(tcp: TcpStream, server: bool, host: &str) -> Result<Box<dyn Stream>> {
    use openssl::ssl::{SslAcceptor, SslConnector, SslFiletype, SslMethod};
    if server {
        let mut tls = SslAcceptor::mozilla_intermediate_v5(SslMethod::tls())?;
        if let Some(proto) = protocol() {
            tls.set_alpn_select_callback(move |_, offered| {
                let wire = if proto == "h2" {
                    &b"\x02h2"[..]
                } else {
                    &b"\x08http/1.1"[..]
                };
                openssl::ssl::select_next_proto(wire, offered).ok_or(openssl::ssl::AlpnError::NOACK)
            });
        }
        tls.set_certificate_file("cert.pem", SslFiletype::PEM)?;
        tls.set_private_key_file("key.pem", SslFiletype::PEM)?;
        Ok(Box::new(tls.build().accept(tcp)?))
    } else {
        let mut tls = SslConnector::builder(SslMethod::tls())?;
        if let Some(proto) = protocol() {
            tls.set_alpn_protos(if proto == "h2" {
                b"\x02h2"
            } else {
                b"\x08http/1.1"
            })?;
        }
        tls.set_ca_file("cert.pem")?;
        Ok(Box::new(tls.build().connect(host, tcp)?))
    }
}
#[cfg(feature = "native")]
fn negotiate(tcp: TcpStream, server: bool, host: &str) -> Result<Box<dyn Stream>> {
    use native_tls::{Certificate, Identity, TlsAcceptor, TlsConnector};
    let cert = fs::read("cert.pem")?;
    if server {
        let identity = Identity::from_pkcs8(&cert, &fs::read("key.pem")?)?;
        let mut tls = TlsAcceptor::builder(identity);
        if let Some(proto) = protocol() {
            tls.accept_alpn(&[proto]);
        }
        Ok(Box::new(tls.build()?.accept(tcp)?))
    } else {
        let mut builder = TlsConnector::builder();
        if let Some(proto) = protocol() {
            builder.request_alpns(&[proto]);
        }
        let tls = builder
            .add_root_certificate(Certificate::from_pem(&cert)?)
            .build()?;
        Ok(Box::new(tls.connect(host, tcp)?))
    }
}
#[cfg(feature = "rustls")]
fn negotiate(mut tcp: TcpStream, server: bool, host: &str) -> Result<Box<dyn Stream>> {
    use rustls::{
        ClientConfig, ClientConnection, RootCertStore, ServerConfig, ServerConnection, StreamOwned,
        pki_types::{CertificateDer, PrivatePkcs8KeyDer},
    };
    // The local compatibility fixture intentionally exercises the ring provider.
    #[allow(deprecated)]
    let provider = rustls::crypto::ring::default_provider().into();
    let cert = CertificateDer::from(fs::read("cert.der")?);
    if server {
        let key = PrivatePkcs8KeyDer::from(fs::read("key.der")?);
        let mut tls = ServerConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()?
            .with_no_client_auth()
            .with_single_cert(vec![cert], key.into())?;
        if let Some(proto) = protocol() {
            tls.alpn_protocols.push(proto.as_bytes().to_vec());
        }
        let mut conn = ServerConnection::new(tls.into())?;
        while conn.is_handshaking() {
            conn.complete_io(&mut tcp)?;
        }
        Ok(Box::new(StreamOwned::new(conn, tcp)))
    } else {
        let mut roots = RootCertStore::empty();
        roots.add(cert)?;
        let mut tls = ClientConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()?
            .with_root_certificates(roots)
            .with_no_client_auth();
        if let Some(proto) = protocol() {
            tls.alpn_protocols.push(proto.as_bytes().to_vec());
        }
        let mut conn = ClientConnection::new(tls.into(), host.to_owned().try_into()?)?;
        while conn.is_handshaking() {
            conn.complete_io(&mut tcp)?;
        }
        Ok(Box::new(StreamOwned::new(conn, tcp)))
    }
}

fn main() -> Result<()> {
    let target = env::args().nth(1).unwrap();
    let server = target == "server";
    let tcp = if server {
        let listener = TcpListener::bind("127.0.0.1:0")?;
        println!("{}", listener.local_addr()?.port());
        listener.accept()?.0
    } else {
        TcpStream::connect(("127.0.0.1", target.parse::<u16>()?))?
    };
    let host = env::args().nth(2).unwrap_or_else(|| "localhost".into());
    let start = Instant::now();
    let Ok(mut io) = negotiate(tcp, server, &host) else {
        println!("rejected");
        return Ok(());
    };
    let setup_us = start.elapsed().as_micros();
    if env::var_os("CASE").is_some() {
        // Fixed synthetic messages generated by the local peer. Each pair is
        // one client write followed by one server write, either may be empty.
        let script = std::fs::read("exchange.bin")?;
        let mut input = script.as_slice();
        while !input.is_empty() {
            for from_client in [true, false] {
                let mut len = [0; 2];
                input.read_exact(&mut len)?;
                let (message, rest) = input.split_at(u16::from_be_bytes(len) as usize);
                input = rest;
                if message.is_empty() {
                    continue;
                }
                if from_client != server {
                    io.write_all(message)?;
                    io.flush()?;
                } else {
                    let mut received = vec![0; message.len()];
                    io.read_exact(&mut received)?;
                    assert_eq!(received, message);
                }
            }
        }
        println!("ok {setup_us}");
        return Ok(());
    }
    for (id, status) in [(1, "200 OK"), (2, "503 Busy")] {
        let req = format!(
            "GET /TLS_TEST_ONLY/{id}?token=SECRET HTTP/1.1\r\nHost: localhost:443\r\n\
             traceparent: 00-{id:032x}-{id:016x}-01\r\nAuthorization: SECRET\r\n\r\n"
        );
        let res = format!("HTTP/1.1 {status}\r\nContent-Length: 2\r\nSet-Cookie: SECRET\r\n\r\nok");
        let (req, res) = (req.as_bytes(), res.as_bytes());
        let (write, read) = if server { (res, req) } else { (req, res) };
        if !server {
            io.write_all(write)?;
            io.flush()?
        }
        let mut buf = vec![0; read.len()];
        io.read_exact(&mut buf)?;
        assert_eq!(buf, read);
        if server {
            io.write_all(write)?;
            io.flush()?
        }
    }
    println!("ok {setup_us}");
    Ok(())
}
