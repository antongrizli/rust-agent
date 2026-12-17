// Uninstrumented application for the dual-libc release test.
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::os::unix::ffi::OsStrExt;

fn main() {
    let args: Vec<_> = std::env::args_os().collect();
    assert_eq!(args[0], "orders-alias");
    assert_eq!(args[1], "");
    assert_eq!(args[2], "--service");
    assert_eq!(args[3].as_bytes(), b"\xff");
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    println!("{}", listener.local_addr().unwrap().port());
    let (mut client, _) = listener.accept().unwrap();
    let mut request = BufReader::new(&client);
    let mut line = String::new();
    while !line.ends_with("\r\n\r\n") {
        assert!(request.read_line(&mut line).unwrap() > 0);
    }
    let mut redis = TcpStream::connect(std::env::var("CACHE").unwrap()).unwrap();
    redis.write_all(b"*2\r\n$3\r\nGET\r\n$7\r\ncatalog\r\n").unwrap();
    let mut reply = [0; 8];
    redis.read_exact(&mut reply).unwrap();
    assert_eq!(&reply, b"$2\r\nok\r\n");
    client.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok").unwrap();
}
