//! smol 2.x (non-Tokio async-io / async-executor runtime) + HTTP/1.1 + MySQL v10 wire.
use smol::io::{AsyncReadExt, AsyncWriteExt};
use smol::net::{TcpListener, TcpStream};

fn rand_hex(nbytes: usize) -> String {
    let mut b = vec![0u8; nbytes];
    std::fs::File::open("/dev/urandom")
        .and_then(|mut f| std::io::Read::read_exact(&mut f, &mut b))
        .unwrap();
    b[0] |= 1;
    b.iter().map(|x| format!("{x:02x}")).collect()
}

fn main() {
    smol::block_on(async {
        // 1. Async HTTP/1.1 server on smol
        let http_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let http_addr = http_listener.local_addr().unwrap();
        let http_srv = smol::spawn(async move {
            if let Ok((mut s, _)) = http_listener.accept().await {
                let mut buf = [0u8; 1024];
                let _ = s.read(&mut buf).await;
                let _ = s
                    .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 7\r\nConnection: close\r\n\r\nsmol:ok")
                    .await;
            }
        });

        // 2. Async mock MySQL v10 server on smol
        let mysql_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let mysql_addr = mysql_listener.local_addr().unwrap();
        let mysql_srv = smol::spawn(async move {
            if let Ok((mut s, _)) = mysql_listener.accept().await {
                let mut buf = [0u8; 512];
                let _ = s.read(&mut buf).await;
                // MySQL OK packet: len=7, seq=1, header=0x00
                let _ = s.write_all(&[7, 0, 0, 1, 0x00, 0, 0, 2, 0, 0, 0]).await;
            }
        });

        // HTTP/1.1 client on smol
        let trace_id = rand_hex(16);
        let parent_span = rand_hex(8);
        let mut hc = TcpStream::connect(http_addr).await.unwrap();
        let req = format!(
            "GET /smol/ping HTTP/1.1\r\nHost: localhost\r\ntraceparent: 00-{trace_id}-{parent_span}-01\r\nConnection: close\r\n\r\n"
        );
        hc.write_all(req.as_bytes()).await.unwrap();
        let mut hresp = String::new();
        hc.read_to_string(&mut hresp).await.unwrap();
        assert!(hresp.contains("smol:ok"), "{hresp}");

        // MySQL COM_QUERY (0x03) on smol with secret literal that must be sanitized
        let mut mc = TcpStream::connect(mysql_addr).await.unwrap();
        let sql = b"SELECT id FROM sessions WHERE secret = 'SECRET_MYSQL_SMOL'";
        let plen = 1 + sql.len();
        let mut pkt = vec![(plen & 0xff) as u8, ((plen >> 8) & 0xff) as u8, ((plen >> 16) & 0xff) as u8, 0, 0x03];
        pkt.extend_from_slice(sql);
        mc.write_all(&pkt).await.unwrap();
        let mut mbuf = [0u8; 64];
        let _ = mc.read(&mut mbuf).await;

        http_srv.await;
        mysql_srv.await;
        println!("smol-app ok");
    });
}
