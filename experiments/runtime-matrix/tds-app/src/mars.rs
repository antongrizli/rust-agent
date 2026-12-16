// Tiberius 0.12 has no public MARS mode. Negotiate the prelogin bit on
// this test transport, use its encrypted login, then drive SMP explicitly.
use super::*;
use std::{
    pin::Pin,
    task::{Context, Poll},
};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
struct Login(tokio::net::TcpStream, bool);
impl AsyncRead for Login {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.0).poll_read(cx, buf)
    }
}
impl AsyncWrite for Login {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        p: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        if self.1 {
            return Pin::new(&mut self.0).poll_write(cx, p);
        }
        assert_eq!(p[0], 18);
        let mut data = p.to_vec();
        let field = p[8..].chunks_exact(5).find(|f| f[0] == 4).unwrap();
        data[8 + u16::from_be_bytes([field[1], field[2]]) as usize] = 1;
        let r = Pin::new(&mut self.0).poll_write(cx, &data);
        if let Poll::Ready(Ok(n)) = r {
            assert_eq!(n, p.len());
            self.1 = true;
        }
        r
    }
    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.0).poll_flush(cx)
    }
    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.0).poll_shutdown(cx)
    }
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
pub async fn exercise(mut config: Config, tcp: tokio::net::TcpStream) {
    config.encryption(tiberius::EncryptionLevel::Off);
    let mut stream = Login(tcp, false);
    let client = Client::connect(config, (&mut stream).compat_write())
        .await
        .unwrap();
    drop(client);
    let socket = &mut stream.0;
    for sid in [0, 1] {
        socket.write_all(&smp(1, sid, 0, &[])).await.unwrap();
    }
    for (sid, sql) in [(0, "SELECT 1"), (1, "SELECT 1/0")] {
        let mut p = vec![
            1, 1, 0, 0, 0, 0, 1, 0, 22, 0, 0, 0, 18, 0, 0, 0, 2, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1, 0,
            0, 0,
        ];
        p.extend(sql.encode_utf16().flat_map(u16::to_le_bytes));
        let len = p.len() as u16;
        p[2..4].copy_from_slice(&len.to_be_bytes());
        socket.write_all(&smp(8, sid, 1, &p)).await.unwrap();
    }
    let mut done = [false; 2];
    while !done.iter().all(|v| *v) {
        let mut h = [0; 16];
        socket.read_exact(&mut h).await.unwrap();
        assert_eq!(h[0], 83);
        let sid = u16::from_le_bytes([h[2], h[3]]) as usize;
        let n = u32::from_le_bytes(h[4..8].try_into().unwrap()) as usize;
        assert!((16..=65551).contains(&n));
        let mut p = vec![0; n - 16];
        socket.read_exact(&mut p).await.unwrap();
        if h[1] == 8 && p[1] & 1 != 0 {
            assert_eq!(p[p.len() - 12] & 2 != 0, sid == 1);
            done[sid] = true;
        }
    }
    for sid in [0, 1] {
        socket.write_all(&smp(4, sid, 1, &[])).await.unwrap();
    }
}
