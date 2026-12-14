//! Actix-rt 2 (LocalSet !Send runtime) + Actix-web 4 + RabbitMQ AMQP 0-9-1 wire.
use actix_web::{App, HttpResponse, HttpServer, get, web};
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};

fn rand_hex(nbytes: usize) -> String {
    let mut b = vec![0u8; nbytes];
    std::fs::File::open("/dev/urandom")
        .and_then(|mut f| std::io::Read::read_exact(&mut f, &mut b))
        .unwrap();
    b[0] |= 1;
    b.iter().map(|x| format!("{x:02x}")).collect()
}

fn amqp_frame(ftype: u8, ch: u16, payload: &[u8]) -> Vec<u8> {
    let mut f = vec![ftype];
    f.extend_from_slice(&ch.to_be_bytes());
    f.extend_from_slice(&(payload.len() as u32).to_be_bytes());
    f.extend_from_slice(payload);
    f.push(0xCE);
    f
}

fn shortstr(s: &str) -> Vec<u8> {
    let mut v = vec![s.len() as u8];
    v.extend_from_slice(s.as_bytes());
    v
}

fn amqp_header(ch: u16, body_len: u64, tp: &str) -> Vec<u8> {
    let mut tbl = shortstr("traceparent");
    tbl.push(b'S');
    tbl.extend_from_slice(&(tp.len() as u32).to_be_bytes());
    tbl.extend_from_slice(tp.as_bytes());
    let mut p = Vec::new();
    p.extend_from_slice(&60u16.to_be_bytes());
    p.extend_from_slice(&0u16.to_be_bytes());
    p.extend_from_slice(&body_len.to_be_bytes());
    p.extend_from_slice(&0x2000u16.to_be_bytes());
    p.extend_from_slice(&(tbl.len() as u32).to_be_bytes());
    p.extend_from_slice(&tbl);
    amqp_frame(2, ch, &p)
}

fn start_mock_amqp(trace_id: String, pub_span: String) -> u16 {
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = l.local_addr().unwrap().port();
    std::thread::spawn(move || {
        if let Ok((mut s, _)) = l.accept() {
            let mut buf = [0u8; 2048];
            let _ = s.read(&mut buf);
            let tp = format!("00-{trace_id}-{pub_span}-01");
            let mut m = Vec::new();
            m.extend_from_slice(&60u16.to_be_bytes());
            m.extend_from_slice(&60u16.to_be_bytes());
            m.extend(shortstr("actix-consumer"));
            m.extend_from_slice(&1u64.to_be_bytes());
            m.push(0);
            m.extend(shortstr("actix.ex"));
            m.extend(shortstr("jobs.run"));
            let mut wire = amqp_frame(1, 1, &m);
            wire.extend(amqp_header(1, 16, &tp));
            wire.extend(amqp_frame(3, 1, b"SECRET_ACTIX_MSG"));
            let _ = s.write_all(&wire);
        }
    });
    port
}

#[get("/actix/{id}")]
async fn work(path: web::Path<String>) -> HttpResponse {
    HttpResponse::Ok().body(format!("actix:{}", path.into_inner()))
}

#[actix_web::main]
async fn main() {
    let http_trace_id = rand_hex(16);
    let http_span_id = rand_hex(8);
    let amqp_trace_id = rand_hex(16);
    let amqp_pub_span = rand_hex(8);
    let amqp_port = start_mock_amqp(amqp_trace_id.clone(), amqp_pub_span.clone());
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();

    let server = HttpServer::new(|| App::new().service(work))
        .workers(1)
        .listen(listener)
        .unwrap()
        .run();
    let handle = server.handle();
    let srv_task = actix_web::rt::spawn(server);

    // Run blocking TCP client on a separate OS thread so actix-rt's single-threaded LocalSet
    // can poll and serve the incoming HTTP connection.
    let client_done = actix_web::rt::task::spawn_blocking(move || {
        // 1. HTTP/1.1 request to Actix-web server
        let mut hs = TcpStream::connect(addr).unwrap();
        let req = format!(
            "GET /actix/99 HTTP/1.1\r\nHost: localhost\r\ntraceparent: 00-{http_trace_id}-{http_span_id}-01\r\nConnection: close\r\n\r\n"
        );
        hs.write_all(req.as_bytes()).unwrap();
        let mut hresp = String::new();
        hs.read_to_string(&mut hresp).unwrap();
        assert!(hresp.contains("actix:99"), "{hresp}");

        // 2. RabbitMQ AMQP 0-9-1 Basic.Publish + Basic.Deliver (distinct trace_id & span_id)
        let mut amq = TcpStream::connect(("127.0.0.1", amqp_port)).unwrap();
        let tp = format!("00-{amqp_trace_id}-{amqp_pub_span}-01");
        let mut m = Vec::new();
        m.extend_from_slice(&60u16.to_be_bytes());
        m.extend_from_slice(&40u16.to_be_bytes());
        m.extend_from_slice(&0u16.to_be_bytes());
        m.extend(shortstr("actix.ex"));
        m.extend(shortstr("jobs.run"));
        m.push(0);
        let mut wire = b"AMQP\x00\x00\x09\x01".to_vec();
        wire.extend(amqp_frame(1, 1, &m));
        wire.extend(amqp_header(1, 16, &tp));
        wire.extend(amqp_frame(3, 1, b"SECRET_ACTIX_MSG"));
        amq.write_all(&wire).unwrap();
        let mut abuf = [0u8; 2048];
        let _ = amq.read(&mut abuf);
    });
    client_done.await.unwrap();

    handle.stop(true).await;
    let _ = srv_task.await;
    println!("actix-app ok");
}
