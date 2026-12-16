use std::io::{Read, Write};
use std::net::TcpListener;

pub fn run(id: u8, barrier: std::sync::Arc<std::sync::Barrier>) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let client = super::start_client(addr, id);
    let (mut socket, _) = listener.accept().unwrap();
    // Force traceparent into a continuation read on both connections.
    let mut first = [0; b"GET /sqlite HTTP/1.1\r\n".len()];
    socket.read_exact(&mut first).unwrap();
    assert_eq!(&first, b"GET /sqlite HTTP/1.1\r\n");
    let mut request = Vec::new();
    while !request.ends_with(b"\r\n\r\n") {
        let mut buf = [0; 512];
        let n = socket.read(&mut buf).unwrap();
        assert!(n > 0);
        request.extend_from_slice(&buf[..n]);
    }
    barrier.wait();
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap()
        .block_on(super::queries());
    socket
        .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
        .unwrap();
    drop(socket);
    client.join().unwrap();
}
