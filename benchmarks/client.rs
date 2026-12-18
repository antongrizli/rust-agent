use std::io::{Read, Write};
use std::net::TcpStream;
use std::time::Instant;

fn request() {
    let mut socket = TcpStream::connect("127.0.0.1:8080").unwrap();
    socket
        .write_all(b"GET /orders HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
        .unwrap();
    let mut reply = Vec::new();
    socket.read_to_end(&mut reply).unwrap();
    assert!(reply.starts_with(b"HTTP/1.1 200 ") && reply.ends_with(b"ok\n"));
}

fn main() {
    for _ in 0..500 {
        request();
    }
    let mut samples = Vec::with_capacity(10000);
    let start = Instant::now();
    for _ in 0..10000 {
        let t = Instant::now();
        request();
        samples.push(t.elapsed());
    }
    let rate = 10000.0 / start.elapsed().as_secs_f64();
    samples.sort_unstable();
    println!(
        "{rate:.0},{:.2},{:.2}",
        samples[4999].as_secs_f64() * 1e6,
        samples[9899].as_secs_f64() * 1e6
    );
}
