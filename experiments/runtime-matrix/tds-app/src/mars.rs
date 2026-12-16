// Tiberius 0.12 has no public MARS transport. Keep its login codec on
// an in-memory stream and run both SMP sessions over one native TLS stream.
use super::*;
use native_tls::{Protocol, TlsConnector, TlsStream};
use std::io::{self, Read, Write};
use std::net::TcpStream;

#[derive(Debug)]
struct Framed {
    tcp: TcpStream,
    handshake: bool,
    remaining: usize,
}

impl Read for Framed {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if !self.handshake || buf.is_empty() {
            return self.tcp.read(buf);
        }
        if self.remaining == 0 {
            let mut h = [0; 8];
            self.tcp.read_exact(&mut h)?;
            assert!(matches!(h[0], 4 | 18));
            self.remaining = usize::from(u16::from_be_bytes([h[2], h[3]]))
                .checked_sub(8)
                .unwrap();
            assert!(self.remaining > 0);
        }
        let limit = self.remaining.min(buf.len());
        let n = self.tcp.read(&mut buf[..limit])?;
        self.remaining -= n;
        Ok(n)
    }
}
impl Write for Framed {
    fn write(&mut self, p: &[u8]) -> io::Result<usize> {
        if !self.handshake {
            return self.tcp.write(p);
        }
        let mut h = [18, 1, 0, 0, 0, 0, 1, 0];
        h[2..4].copy_from_slice(&u16::try_from(p.len() + 8).unwrap().to_be_bytes());
        self.tcp.write_all(&h)?;
        self.tcp.write_all(p)?;
        Ok(p.len())
    }
    fn flush(&mut self) -> io::Result<()> {
        self.tcp.flush()
    }
}

fn option(p: &[u8], kind: u8) -> usize {
    let slot = p[8..]
        .chunks_exact(5)
        .take_while(|f| f[0] != 255)
        .find(|f| f[0] == kind)
        .unwrap();
    assert_eq!(&slot[3..], &[0, 1]);
    8 + usize::from(u16::from_be_bytes([slot[1], slot[2]]))
}

async fn local_packet(s: &mut tokio::io::DuplexStream) -> Vec<u8> {
    let mut p = vec![0; 8];
    s.read_exact(&mut p).await.unwrap();
    p.resize(usize::from(u16::from_be_bytes([p[2], p[3]])), 0);
    s.read_exact(&mut p[8..]).await.unwrap();
    p
}

fn packet(s: &mut impl Read) -> Vec<u8> {
    let mut p = vec![0; 8];
    s.read_exact(&mut p).unwrap();
    p.resize(usize::from(u16::from_be_bytes([p[2], p[3]])), 0);
    s.read_exact(&mut p[8..]).unwrap();
    p
}

async fn login(mut config: Config, tcp: tokio::net::TcpStream) -> TlsStream<Framed> {
    let mut tcp = tcp.into_std().unwrap();
    tcp.set_nonblocking(false).unwrap();
    tcp.set_read_timeout(Some(std::time::Duration::from_secs(8)))
        .unwrap();
    let (client, mut codec) = tokio::io::duplex(65536);
    // Only the in-process codec sees an unencrypted stream.
    config.encryption(tiberius::EncryptionLevel::NotSupported);
    let auth = Client::connect(config, client.compat_write());
    let transport = async {
        let mut pre = local_packet(&mut codec).await;
        assert_eq!(pre[0], 18);
        let mars = option(&pre, 4);
        let enc = option(&pre, 1);
        pre[mars] = 1;
        pre[enc] = 1;
        tcp.write_all(&pre).unwrap();
        let mut response = packet(&mut tcp);
        assert_eq!(response[option(&response, 4)], 1);
        let enc = option(&response, 1);
        assert!(matches!(response[enc], 1 | 3));
        // The isolated Developer image generates its own self-signed cert.
        let mut tls = TlsConnector::builder()
            .danger_accept_invalid_certs(true)
            .danger_accept_invalid_hostnames(true)
            .min_protocol_version(Some(Protocol::Tlsv12))
            .build()
            .unwrap()
            .connect(
                "localhost",
                Framed {
                    tcp,
                    handshake: true,
                    remaining: 0,
                },
            )
            .unwrap();
        assert_eq!(tls.get_ref().remaining, 0);
        tls.get_mut().handshake = false;
        response[enc] = 2;
        codec.write_all(&response).await.unwrap();
        let login = local_packet(&mut codec).await;
        assert_eq!(login[0], 16);
        tls.write_all(&login).unwrap();
        loop {
            let p = packet(&mut tls);
            codec.write_all(&p).await.unwrap();
            if p[1] & 1 != 0 {
                break;
            }
        }
        tls
    };
    let (result, tls) = tokio::join!(auth, transport);
    drop(result.unwrap());
    tls
}
fn smp(flag: u8, id: u16, seq: u32, p: &[u8]) -> Vec<u8> {
    let mut data = vec![83, flag];
    data.extend(id.to_le_bytes());
    data.extend((16 + p.len() as u32).to_le_bytes());
    data.extend(seq.to_le_bytes());
    data.extend(4u32.to_le_bytes());
    data.extend(p);
    data
}
pub async fn exercise(config: Config, tcp: tokio::net::TcpStream) {
    let mut socket = login(config, tcp).await;
    for sid in [0, 1] {
        socket.write_all(&smp(1, sid, 0, &[])).unwrap();
    }
    for (sid, sql) in [(0, "SELECT 1"), (1, "SELECT 1/0")] {
        let mut p = vec![
            1, 1, 0, 0, 0, 0, 1, 0, 22, 0, 0, 0, 18, 0, 0, 0, 2, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1, 0,
            0, 0,
        ];
        p.extend(sql.encode_utf16().flat_map(u16::to_le_bytes));
        let len = p.len() as u16;
        p[2..4].copy_from_slice(&len.to_be_bytes());
        socket.write_all(&smp(8, sid, 1, &p)).unwrap();
    }
    let mut done = [false; 2];
    while !done.iter().all(|v| *v) {
        let mut h = [0; 16];
        socket.read_exact(&mut h).unwrap();
        assert_eq!(h[0], 83);
        let sid = u16::from_le_bytes([h[2], h[3]]) as usize;
        let n = u32::from_le_bytes(h[4..8].try_into().unwrap()) as usize;
        assert!((16..=65551).contains(&n));
        let mut p = vec![0; n - 16];
        socket.read_exact(&mut p).unwrap();
        if h[1] == 8 && p[1] & 1 != 0 {
            assert_eq!(p[p.len() - 12] & 2 != 0, sid == 1);
            done[sid] = true;
        }
    }
    for sid in [0, 1] {
        socket.write_all(&smp(4, sid, 1, &[])).unwrap();
    }
}
