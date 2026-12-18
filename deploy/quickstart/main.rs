use std::io::{BufRead, BufReader, Write};
use std::net::TcpListener;

fn main() -> std::io::Result<()> {
    let limit = std::env::args()
        .nth(1)
        .map(|s| s.parse().unwrap())
        .unwrap_or(usize::MAX);
    for stream in TcpListener::bind("0.0.0.0:8080")?.incoming().take(limit) {
        let mut socket = stream?;
        for line in BufReader::new(&socket).lines() {
            if line?.is_empty() {
                break;
            }
        }
        let _ = socket
            .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 3\r\nConnection: close\r\n\r\nok\n");
    }
    Ok(())
}
