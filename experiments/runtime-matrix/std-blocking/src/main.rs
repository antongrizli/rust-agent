//! Pure std::thread / std::net (zero async runtime) + HTTP/1.1 + Kafka Produce/Fetch.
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

fn put_varint(out: &mut Vec<u8>, v: i64) {
    let mut u = ((v << 1) ^ (v >> 63)) as u64;
    loop {
        let mut b = (u & 0x7f) as u8;
        u >>= 7;
        if u != 0 {
            b |= 0x80;
        }
        out.push(b);
        if u == 0 {
            break;
        }
    }
}

fn kafka_batch(key: &[u8], val: &[u8], tp: &str) -> Vec<u8> {
    let mut rec = vec![0u8];
    put_varint(&mut rec, 0);
    put_varint(&mut rec, 0);
    put_varint(&mut rec, key.len() as i64);
    rec.extend_from_slice(key);
    put_varint(&mut rec, val.len() as i64);
    rec.extend_from_slice(val);
    put_varint(&mut rec, 1);
    put_varint(&mut rec, 11);
    rec.extend_from_slice(b"traceparent");
    put_varint(&mut rec, tp.len() as i64);
    rec.extend_from_slice(tp.as_bytes());

    let mut rec_framed = Vec::new();
    put_varint(&mut rec_framed, rec.len() as i64);
    rec_framed.extend_from_slice(&rec);

    let mut batch = vec![0u8; 61];
    batch[16] = 2;
    batch[57..61].copy_from_slice(&1i32.to_be_bytes());
    batch.extend_from_slice(&rec_framed);
    // RecordBatch v2 excludes baseOffset (8) and batchLength (4) from its length.
    let length = i32::try_from(batch.len() - 12).unwrap();
    batch[8..12].copy_from_slice(&length.to_be_bytes());
    batch
}

fn kafka_frame(body: &[u8]) -> Vec<u8> {
    let mut out = (body.len() as u32).to_be_bytes().to_vec();
    out.extend_from_slice(body);
    out
}

fn main() {
    let http_trace_id = rand_hex(16);
    let http_span_id = rand_hex(8);
    let kafka_trace_id = rand_hex(16);
    let kafka_pub_span = rand_hex(8);
    let http_tp = format!("00-{http_trace_id}-{http_span_id}-01");
    let kafka_tp = format!("00-{kafka_trace_id}-{kafka_pub_span}-01");
    let batch = kafka_batch(b"SECRET_STD_KEY", b"SECRET_STD_VAL", &kafka_tp);

    // 1. Pure std::thread HTTP/1.1 server
    let http_l = TcpListener::bind("127.0.0.1:0").unwrap();
    let http_addr = http_l.local_addr().unwrap();
    let http_t = std::thread::spawn(move || {
        if let Ok((mut s, _)) = http_l.accept() {
            let mut buf = [0u8; 1024];
            let _ = s.read(&mut buf);
            let _ = s.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 6\r\nConnection: close\r\n\r\nstd:ok");
        }
    });

    // 2. Pure std::thread mock Kafka broker
    let kafka_l = TcpListener::bind("127.0.0.1:0").unwrap();
    let kafka_addr = kafka_l.local_addr().unwrap();
    let batch_srv = batch.clone();
    let kafka_t = std::thread::spawn(move || {
        if let Ok((mut s, _)) = kafka_l.accept() {
            let mut buf = [0u8; 2048];
            let _ = s.read(&mut buf);
            let mut presp = Vec::new();
            presp.extend_from_slice(&42i32.to_be_bytes());
            presp.extend_from_slice(&1i32.to_be_bytes());
            presp.extend_from_slice(&10i16.to_be_bytes());
            presp.extend_from_slice(b"std.events");
            presp.extend_from_slice(&1i32.to_be_bytes());
            presp.extend_from_slice(&0i32.to_be_bytes());
            presp.extend_from_slice(&0i16.to_be_bytes());
            let _ = s.write_all(&kafka_frame(&presp));

            let _ = s.read(&mut buf);
            let mut fresp = Vec::new();
            fresp.extend_from_slice(&43i32.to_be_bytes());
            fresp.extend_from_slice(&0i32.to_be_bytes());
            fresp.extend_from_slice(&0i16.to_be_bytes());
            fresp.extend_from_slice(&0i32.to_be_bytes());
            fresp.extend_from_slice(&1i32.to_be_bytes());
            fresp.extend_from_slice(&10i16.to_be_bytes());
            fresp.extend_from_slice(b"std.events");
            fresp.extend_from_slice(&1i32.to_be_bytes());
            fresp.extend_from_slice(&0i32.to_be_bytes());
            fresp.extend_from_slice(&0i16.to_be_bytes());
            fresp.extend_from_slice(&10i64.to_be_bytes());
            fresp.extend_from_slice(&10i64.to_be_bytes());
            fresp.extend_from_slice(&0i64.to_be_bytes());
            fresp.extend_from_slice(&0i32.to_be_bytes());
            fresp.extend_from_slice(&(batch_srv.len() as i32).to_be_bytes());
            fresp.extend_from_slice(&batch_srv);
            let _ = s.write_all(&kafka_frame(&fresp));
        }
    });

    // HTTP/1.1 client
    let mut hc = TcpStream::connect(http_addr).unwrap();
    let req = format!(
        "GET /std/ping HTTP/1.1\r\nHost: localhost\r\ntraceparent: {http_tp}\r\nConnection: close\r\n\r\n"
    );
    hc.write_all(req.as_bytes()).unwrap();
    let mut hresp = String::new();
    hc.read_to_string(&mut hresp).unwrap();
    assert!(hresp.contains("std:ok"), "{hresp}");

    // Kafka Produce + Fetch client
    let mut kc = TcpStream::connect(kafka_addr).unwrap();
    let mut preq = Vec::new();
    preq.extend_from_slice(&0i16.to_be_bytes());
    preq.extend_from_slice(&7i16.to_be_bytes());
    preq.extend_from_slice(&42i32.to_be_bytes());
    preq.extend_from_slice(&12i16.to_be_bytes());
    preq.extend_from_slice(b"std-blocking");
    preq.extend_from_slice(&(-1i16).to_be_bytes());
    preq.extend_from_slice(&1i16.to_be_bytes());
    preq.extend_from_slice(&5000i32.to_be_bytes());
    preq.extend_from_slice(&1i32.to_be_bytes());
    preq.extend_from_slice(&10i16.to_be_bytes());
    preq.extend_from_slice(b"std.events");
    preq.extend_from_slice(&1i32.to_be_bytes());
    preq.extend_from_slice(&0i32.to_be_bytes());
    preq.extend_from_slice(&(batch.len() as i32).to_be_bytes());
    preq.extend_from_slice(&batch);
    kc.write_all(&kafka_frame(&preq)).unwrap();
    let mut kbuf = [0u8; 2048];
    let _ = kc.read(&mut kbuf);

    let mut freq = Vec::new();
    freq.extend_from_slice(&1i16.to_be_bytes());
    freq.extend_from_slice(&7i16.to_be_bytes());
    freq.extend_from_slice(&43i32.to_be_bytes());
    freq.extend_from_slice(&12i16.to_be_bytes());
    freq.extend_from_slice(b"std-blocking");
    kc.write_all(&kafka_frame(&freq)).unwrap();
    let _ = kc.read(&mut kbuf);

    http_t.join().unwrap();
    kafka_t.join().unwrap();
    println!("std-blocking ok");
}

#[test]
fn kafka_batch_length_locates_next_batch() {
    // Kafka readers advance past the base offset and length before applying batchLength.
    let mut partition = kafka_batch(b"k", b"v", "short");
    let mut second = kafka_batch(b"key", &[0; 256], "longer");
    second[..8].copy_from_slice(&42i64.to_be_bytes());
    partition.extend_from_slice(&second);
    for offset in [0, 42] {
        assert_eq!(i64::from_be_bytes(partition[..8].try_into().unwrap()), offset);
        let len = u32::from_be_bytes(partition[8..12].try_into().unwrap()) as usize;
        assert!(len >= 49, "truncated RecordBatch v2 header: {len}");
        partition.drain(..12 + len);
    }
    assert!(partition.is_empty());
}
