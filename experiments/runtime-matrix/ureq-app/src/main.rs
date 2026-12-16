use std::io::{BufRead, BufReader, Write};
use std::net::TcpListener;

fn main() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let server = std::thread::spawn(move || {
        for status in [200, 503] {
            let (mut socket, _) = listener.accept().unwrap();
            let mut lines = BufReader::new(&socket).lines();
            assert_eq!(
                lines.next().unwrap().unwrap(),
                format!("GET /ureq/{status} HTTP/1.1")
            );
            while !lines.next().unwrap().unwrap().is_empty() {}
            let reason = if status == 200 {
                "OK"
            } else {
                "Service Unavailable"
            };
            let response = format!(
                "HTTP/1.1 {status} {reason}\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok"
            );
            if std::env::var("UREQ_SPLIT_STATUS").as_deref() == Ok("1") {
                let (prefix, rest) = response.as_bytes().split_at(b"HTTP/1.1 ".len());
                socket.write_all(prefix).unwrap();
                socket.write_all(rest).unwrap();
            } else {
                socket.write_all(response.as_bytes()).unwrap();
            }
        }
    });
    let agent = ureq::Agent::config_builder()
        .proxy(None)
        .http_status_as_error(false)
        .build()
        .new_agent();
    for status in [200u16, 503] {
        let mut response = agent
            .get(format!("http://{addr}/ureq/{status}"))
            .header("Authorization", "Bearer SECRET_UREQ")
            .header("traceparent", format!("00-{status:032x}-{status:016x}-01"))
            .call()
            .unwrap();
        assert_eq!(response.status(), status);
        assert_eq!(response.body_mut().read_to_string().unwrap(), "ok");
    }
    server.join().unwrap();
}
