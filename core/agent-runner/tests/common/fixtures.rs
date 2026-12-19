#![allow(dead_code)]

use crate::common::hierarchy::{TreeNode, node};
use agent_runner::decoders::http1::Line;
use agent_runner::decoders::tokio_events::{Tke1Event, TokioCorrelator};
use agent_runner::stream::LiveDecoder;
use span_export::SpanRecord;
use std::sync::{Arc, Mutex};

pub struct SensorScenario {
    pub name: &'static str,
    pub allowed_roots: Vec<&'static str>,
    pub expected_trees: Vec<TreeNode>,
    pub spans: Vec<SpanRecord>,
}

// Record the exact wire inputs once, outside the measured replay loop.
thread_local! {
    static RECORDING: std::cell::RefCell<Option<Vec<Line>>> = const { std::cell::RefCell::new(None) };
}

pub fn record_inputs(make: fn(u128, &str) -> SensorScenario) -> (SensorScenario, Vec<Line>) {
    RECORDING.set(Some(Vec::new()));
    let scenario = make(1_750_000_000_000_000_000, "replay");
    (scenario, RECORDING.take().unwrap())
}

fn line(
    dir: char,
    ts: u64,
    base_wall_ns: u128,
    conn: &str,
    payload: Vec<u8>,
    parent_ctx: Option<(String, String, u8)>,
) -> Line {
    let event = Line {
        dir,
        ts,
        conn: conn.to_owned(),
        payload,
        wall_ns: base_wall_ns + ts as u128,
        parent_ctx,
    };
    RECORDING.with_borrow_mut(|recording| {
        if let Some(lines) = recording {
            lines.push(event.clone());
        }
    });
    event
}

fn h2_frame(ftype: u8, flags: u8, stream_id: u32, payload: &[u8]) -> Vec<u8> {
    let len = payload.len();
    let mut f = vec![
        ((len >> 16) & 0xff) as u8,
        ((len >> 8) & 0xff) as u8,
        (len & 0xff) as u8,
        ftype,
        flags,
        ((stream_id >> 24) & 0x7f) as u8,
        ((stream_id >> 16) & 0xff) as u8,
        ((stream_id >> 8) & 0xff) as u8,
        (stream_id & 0xff) as u8,
    ];
    f.extend_from_slice(payload);
    f
}

fn hpack_lit(out: &mut Vec<u8>, name: &str, val: &str) {
    out.push(0x00);
    out.push(name.len() as u8);
    out.extend_from_slice(name.as_bytes());
    out.push(val.len() as u8);
    out.extend_from_slice(val.as_bytes());
}

fn put_quic_varint(out: &mut Vec<u8>, v: u64) {
    if v < 64 {
        out.push(v as u8);
    } else if v < 16384 {
        out.extend_from_slice(&((v as u16) | 0x4000).to_be_bytes());
    } else {
        out.extend_from_slice(&((v as u32) | 0x8000_0000).to_be_bytes());
    }
}

fn qpack_lit_name_ref(out: &mut Vec<u8>, static_idx: u8, val: &str) {
    out.push(0x50 | static_idx);
    out.push(val.len() as u8);
    out.extend_from_slice(val.as_bytes());
}

fn qpack_lit(out: &mut Vec<u8>, name: &str, val: &str) {
    if name.len() < 7 {
        out.push(0x20 | (name.len() as u8));
    } else {
        out.push(0x27);
        out.push((name.len() - 7) as u8);
    }
    out.extend_from_slice(name.as_bytes());
    out.push(val.len() as u8);
    out.extend_from_slice(val.as_bytes());
}

fn quic_stream_h3_headers(stream_id: u64, qpack_payload: &[u8]) -> Vec<u8> {
    let mut h3 = vec![0x01]; // HEADERS
    put_quic_varint(&mut h3, qpack_payload.len() as u64);
    h3.extend_from_slice(qpack_payload);

    let mut pkt = vec![0x0a]; // STREAM frame with LEN bit
    put_quic_varint(&mut pkt, stream_id);
    put_quic_varint(&mut pkt, h3.len() as u64);
    pkt.extend_from_slice(&h3);
    pkt
}

fn put_kafka_varint(out: &mut Vec<u8>, v: i64) {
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

fn kafka_record_batch_v2(key: &[u8], val: &[u8], tp: &str) -> Vec<u8> {
    let mut rec = Vec::new();
    rec.push(0); // attributes
    put_kafka_varint(&mut rec, 0); // ts delta
    put_kafka_varint(&mut rec, 0); // offset delta
    put_kafka_varint(&mut rec, key.len() as i64);
    rec.extend_from_slice(key);
    put_kafka_varint(&mut rec, val.len() as i64);
    rec.extend_from_slice(val);
    put_kafka_varint(&mut rec, 1); // 1 header
    put_kafka_varint(&mut rec, "traceparent".len() as i64);
    rec.extend_from_slice(b"traceparent");
    put_kafka_varint(&mut rec, tp.len() as i64);
    rec.extend_from_slice(tp.as_bytes());

    let mut rec_framed = Vec::new();
    put_kafka_varint(&mut rec_framed, rec.len() as i64);
    rec_framed.extend_from_slice(&rec);

    let mut batch = vec![0u8; 61];
    batch[16] = 2; // magic = 2
    batch[57..61].copy_from_slice(&1i32.to_be_bytes()); // 1 record
    batch.extend_from_slice(&rec_framed);
    let len = (batch.len() - 12) as u32;
    batch[8..12].copy_from_slice(&len.to_be_bytes());
    batch
}

fn kafka_frame(body: &[u8]) -> Vec<u8> {
    let mut out = (body.len() as u32).to_be_bytes().to_vec();
    out.extend_from_slice(body);
    out
}

fn kafka_produce_req_v3(corr_id: i32, client_id: &str, topic: &str, batch: &[u8]) -> Vec<u8> {
    let mut b = Vec::new();
    b.extend_from_slice(&0i16.to_be_bytes()); // api_key = Produce
    b.extend_from_slice(&3i16.to_be_bytes()); // api_ver = 3
    b.extend_from_slice(&corr_id.to_be_bytes());
    b.extend_from_slice(&(client_id.len() as i16).to_be_bytes());
    b.extend_from_slice(client_id.as_bytes());
    b.extend_from_slice(&(-1i16).to_be_bytes()); // transactional_id = null
    b.extend_from_slice(&1i16.to_be_bytes()); // acks
    b.extend_from_slice(&1000i32.to_be_bytes()); // timeout_ms
    b.extend_from_slice(&1i32.to_be_bytes()); // 1 topic
    b.extend_from_slice(&(topic.len() as i16).to_be_bytes());
    b.extend_from_slice(topic.as_bytes());
    b.extend_from_slice(&1i32.to_be_bytes()); // 1 partition
    b.extend_from_slice(&0i32.to_be_bytes()); // partition 0
    b.extend_from_slice(&(batch.len() as i32).to_be_bytes());
    b.extend_from_slice(batch);
    kafka_frame(&b)
}

fn kafka_produce_res_v3(corr_id: i32, topic: &str, error_code: i16) -> Vec<u8> {
    let mut b = Vec::new();
    b.extend_from_slice(&corr_id.to_be_bytes());
    b.extend_from_slice(&1i32.to_be_bytes()); // 1 topic
    b.extend_from_slice(&(topic.len() as i16).to_be_bytes());
    b.extend_from_slice(topic.as_bytes());
    b.extend_from_slice(&1i32.to_be_bytes()); // 1 partition
    b.extend_from_slice(&0i32.to_be_bytes()); // partition 0
    b.extend_from_slice(&error_code.to_be_bytes());
    b.extend_from_slice(&0i64.to_be_bytes()); // base_offset
    b.extend_from_slice(&(-1i64).to_be_bytes()); // log_append_time
    b.extend_from_slice(&0i32.to_be_bytes()); // throttle_time_ms
    kafka_frame(&b)
}

fn kafka_flexible_header(api: i16, version: i16, corr: i32) -> Vec<u8> {
    let mut req = api.to_be_bytes().to_vec();
    req.extend(version.to_be_bytes());
    req.extend(corr.to_be_bytes());
    req.extend([0, 0, 0]); // empty client id, no tagged fields
    req
}

fn kafka_metadata_v12(topic: &str, uuid: [u8; 16]) -> Vec<u8> {
    let mut res = 6i32.to_be_bytes().to_vec();
    res.extend([0; 5]); // header tags and throttle
    res.extend([1, 0]); // empty broker array and null cluster id
    res.extend([0; 4]); // controller
    res.extend([2, 0, 0, (topic.len() + 1) as u8]);
    res.extend(topic.as_bytes());
    res.extend(uuid);
    res.extend([0, 1]); // external topic, no partitions
    res.extend([0; 6]); // authorized operations, topic tags and response tags
    kafka_frame(&res)
}

fn kafka_fetch_v16(uuid: [u8; 16], batch: &[u8]) -> Vec<u8> {
    let mut res = 8i32.to_be_bytes().to_vec();
    res.extend([0; 11]); // header tags, throttle, error and session
    res.push(2);
    res.extend(uuid);
    res.push(2);
    res.extend([0; 30]); // partition, error, watermark, stable and start offsets
    res.push(1); // no aborted transactions
    res.extend((-1i32).to_be_bytes());
    let n = batch.len() + 1;
    assert!((128..16384).contains(&n));
    res.extend([(n as u8) | 128, (n >> 7) as u8]);
    res.extend(batch);
    res.extend([0; 3]); // partition, topic and response tags
    kafka_frame(&res)
}

fn kafka_fetch_req_v4(corr_id: i32, client_id: &str) -> Vec<u8> {
    let mut b = Vec::new();
    b.extend_from_slice(&1i16.to_be_bytes()); // api_key = Fetch
    b.extend_from_slice(&4i16.to_be_bytes()); // api_ver = 4
    b.extend_from_slice(&corr_id.to_be_bytes());
    b.extend_from_slice(&(client_id.len() as i16).to_be_bytes());
    b.extend_from_slice(client_id.as_bytes());
    b.extend_from_slice(&(-1i32).to_be_bytes()); // replica_id
    b.extend_from_slice(&100i32.to_be_bytes()); // max_wait_ms
    b.extend_from_slice(&1i32.to_be_bytes()); // min_bytes
    b.extend_from_slice(&1024i32.to_be_bytes()); // max_bytes
    b.push(0); // isolation_level
    b.extend_from_slice(&0i32.to_be_bytes()); // 0 topics (minimal)
    kafka_frame(&b)
}

fn kafka_fetch_res_v4(corr_id: i32, topic: &str, batch: &[u8]) -> Vec<u8> {
    let mut b = Vec::new();
    b.extend_from_slice(&corr_id.to_be_bytes());
    b.extend_from_slice(&0i32.to_be_bytes()); // throttle_time_ms
    b.extend_from_slice(&1i32.to_be_bytes()); // 1 topic
    b.extend_from_slice(&(topic.len() as i16).to_be_bytes());
    b.extend_from_slice(topic.as_bytes());
    b.extend_from_slice(&1i32.to_be_bytes()); // 1 partition
    b.extend_from_slice(&0i32.to_be_bytes()); // partition 0
    b.extend_from_slice(&0i16.to_be_bytes()); // error_code
    b.extend_from_slice(&1i64.to_be_bytes()); // high_watermark
    b.extend_from_slice(&1i64.to_be_bytes()); // last_stable_offset
    b.extend_from_slice(&0i32.to_be_bytes()); // aborted_txns count
    b.extend_from_slice(&(batch.len() as i32).to_be_bytes());
    b.extend_from_slice(batch);
    kafka_frame(&b)
}

fn amqp_frame(ftype: u8, channel: u16, payload: &[u8]) -> Vec<u8> {
    let mut f = vec![ftype];
    f.extend_from_slice(&channel.to_be_bytes());
    f.extend_from_slice(&(payload.len() as u32).to_be_bytes());
    f.extend_from_slice(payload);
    f.push(0xCE);
    f
}

fn amqp_shortstr(s: &str) -> Vec<u8> {
    let mut v = vec![s.len() as u8];
    v.extend_from_slice(s.as_bytes());
    v
}

fn amqp_header_frame(channel: u16, body_len: u64, tp: &str) -> Vec<u8> {
    let mut table = Vec::new();
    table.extend(amqp_shortstr("traceparent"));
    table.push(b'S');
    table.extend_from_slice(&(tp.len() as u32).to_be_bytes());
    table.extend_from_slice(tp.as_bytes());

    let mut p = Vec::new();
    p.extend_from_slice(&60u16.to_be_bytes()); // class Basic
    p.extend_from_slice(&0u16.to_be_bytes()); // weight
    p.extend_from_slice(&body_len.to_be_bytes());
    p.extend_from_slice(&0x2000u16.to_be_bytes()); // headers flag
    p.extend_from_slice(&(table.len() as u32).to_be_bytes());
    p.extend_from_slice(&table);
    amqp_frame(2, channel, &p)
}

fn pg_msg(tag: u8, body: &[u8]) -> Vec<u8> {
    let mut out = vec![tag];
    out.extend_from_slice(&((body.len() + 4) as u32).to_be_bytes());
    out.extend_from_slice(body);
    out
}

fn mysql_pkt(seq: u8, body: &[u8]) -> Vec<u8> {
    let l = body.len();
    let mut out = vec![
        (l & 0xff) as u8,
        ((l >> 8) & 0xff) as u8,
        ((l >> 16) & 0xff) as u8,
        seq,
    ];
    out.extend_from_slice(body);
    out
}

fn bson_str(key: &str, val: &str) -> Vec<u8> {
    let mut v = vec![0x02];
    v.extend_from_slice(key.as_bytes());
    v.push(0);
    v.extend_from_slice(&((val.len() + 1) as i32).to_le_bytes());
    v.extend_from_slice(val.as_bytes());
    v.push(0);
    v
}

fn bson_i32(key: &str, val: i32) -> Vec<u8> {
    let mut v = vec![0x10];
    v.extend_from_slice(key.as_bytes());
    v.push(0);
    v.extend_from_slice(&val.to_le_bytes());
    v
}

fn bson_doc(fields: &[Vec<u8>]) -> Vec<u8> {
    let body_len: usize = fields.iter().map(Vec::len).sum();
    let total = (4 + body_len + 1) as i32;
    let mut out = total.to_le_bytes().to_vec();
    for f in fields {
        out.extend_from_slice(f);
    }
    out.push(0);
    out
}

fn mongo_op_msg(req_id: i32, resp_to: i32, doc: &[u8]) -> Vec<u8> {
    let total = (16 + 4 + 1 + doc.len()) as i32;
    let mut pkt = Vec::with_capacity(total as usize);
    pkt.extend_from_slice(&total.to_le_bytes());
    pkt.extend_from_slice(&req_id.to_le_bytes());
    pkt.extend_from_slice(&resp_to.to_le_bytes());
    pkt.extend_from_slice(&2013i32.to_le_bytes()); // OP_MSG
    pkt.extend_from_slice(&0u32.to_le_bytes()); // flagBits
    pkt.push(0x00); // section kind 0
    pkt.extend_from_slice(doc);
    pkt
}

fn cql_frame(ver: u8, stream: i16, op: u8, body: &[u8]) -> Vec<u8> {
    let mut f = vec![ver, 0];
    f.extend_from_slice(&stream.to_be_bytes());
    f.push(op);
    f.extend_from_slice(&(body.len() as u32).to_be_bytes());
    f.extend_from_slice(body);
    f
}

fn cql_long_str(s: &str) -> Vec<u8> {
    let mut b = (s.len() as u32).to_be_bytes().to_vec();
    b.extend_from_slice(s.as_bytes());
    b
}

fn ws_frame(opcode: u8, mask: Option<[u8; 4]>, payload: &[u8]) -> Vec<u8> {
    let mut f = vec![0x80 | (opcode & 0x0f)];
    let mbit = if mask.is_some() { 0x80 } else { 0x00 };
    f.push(mbit | (payload.len() as u8));
    if let Some(k) = mask {
        f.extend_from_slice(&k);
        for (i, &b) in payload.iter().enumerate() {
            f.push(b ^ k[i % 4]);
        }
    } else {
        f.extend_from_slice(payload);
    }
    f
}

pub fn scenario_http1(base_wall_ns: u128, service: &str) -> SensorScenario {
    let mut dec = LiveDecoder::new_auto(service.into(), "preload_plain".into(), false);
    let mut spans = Vec::new();
    let tid = "11111111111111111111111111111101";
    let srv_sid = "1111111111110001";
    let cli_sid = "1111111111110002";
    let srv_ctx = Some((tid.into(), srv_sid.into(), 1));

    let mut push = |line| dec.push_parsed_into(line, &mut spans);

    // Split 24B peek incoming SERVER request
    push(line(
        'R',
        10_000,
        base_wall_ns,
        "fd:10",
        b"POST /v1/orders HTTP".to_vec(),
        srv_ctx.clone(),
    ));
    push(line(
        'R',
        11_000,
        base_wall_ns,
        "fd:10",
        b"/1.1\r\nHost: api.local\r\n\r\n".to_vec(),
        srv_ctx.clone(),
    ));

    push(line(
        'W',
        19_000,
        base_wall_ns,
        "fd:11",
        b"PEER 10.0.0.8 8080".to_vec(),
        None,
    ));
    // Outgoing HTTP/1.1 CLIENT with W3C traceparent
    let cli_req = format!(
        "GET /v1/inventory HTTP/1.1\r\nHost: inv.local\r\nTraceParent: 00-{tid}-{cli_sid}-01\r\n\r\n"
    );
    push(line(
        'W',
        20_000,
        base_wall_ns,
        "fd:11",
        cli_req.clone().into_bytes(),
        srv_ctx.clone(),
    ));
    // Remote SERVER receiving that same traceparent
    push(line(
        'R',
        22_000,
        base_wall_ns,
        "fd:12",
        cli_req.into_bytes(),
        None,
    ));
    push(line(
        'W',
        30_000,
        base_wall_ns,
        "fd:12",
        b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok".to_vec(),
        None,
    ));
    push(line(
        'R',
        32_000,
        base_wall_ns,
        "fd:11",
        b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok".to_vec(),
        None,
    ));
    push(line(
        'W',
        40_000,
        base_wall_ns,
        "fd:10",
        b"HTTP/1.1 201 Created\r\nContent-Length: 2\r\n\r\nok".to_vec(),
        None,
    ));

    // Standalone top-level CLIENT entrypoint (e.g. CLI/cron job)
    push(line(
        'W',
        50_000,
        base_wall_ns,
        "fd:13",
        b"GET /cron/ping HTTP/1.1\r\nHost: health.local\r\n\r\n".to_vec(),
        None,
    ));
    push(line(
        'R',
        60_000,
        base_wall_ns,
        "fd:13",
        b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok".to_vec(),
        None,
    ));
    spans.extend(dec.finish());

    SensorScenario {
        name: "http1_server_client_w3c",
        allowed_roots: vec!["SERVER", "CLIENT"],
        expected_trees: vec![
            node(
                "SERVER",
                "POST",
                vec![node("CLIENT", "GET", vec![node("SERVER", "GET", vec![])])],
            ),
            node("CLIENT", "GET", vec![]),
        ],
        spans,
    }
}

// Four parent/child pairs span multiple 7-span OTLP batches in the live matrix.
pub const POOL_REQUESTS: u64 = 4;

pub fn scenario_http1_pool(base_wall_ns: u128, service: &str) -> SensorScenario {
    let mut dec = LiveDecoder::new_auto(service.into(), "preload_plain".into(), false);
    let mut spans = Vec::new();
    for i in 1..=POOL_REQUESTS {
        let ctx = Some((format!("{:032x}", 800 + i), format!("{:016x}", 900 + i), 1));
        let base = i * 100_000;
        for (dir, ts, fd, data) in [
            (
                'R',
                base,
                "fd:70",
                format!("GET /a/{i} HTTP/1.1\r\nHost: api\r\n\r\n"),
            ),
            (
                'W',
                base + 10000,
                "fd:71",
                format!("GET /b/{i} HTTP/1.1\r\nHost: backend\r\n\r\n"),
            ),
            (
                'R',
                base + 20000,
                "fd:71",
                if i == 1 { "HTTP/1.1 503".into() } else { "HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n".into() },
            ),
            (
                'W',
                base + 30000,
                "fd:70",
                if i == 1 { "HTTP/1.1 503".into() } else { "HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n".into() },
            ),
        ] {
            dec.push_parsed_into(
                line(dir, ts, base_wall_ns, fd, data.into_bytes(), ctx.clone()),
                &mut spans,
            );
        }
    }
    spans.extend(dec.finish());
    SensorScenario {
        name: "http1_pool",
        allowed_roots: vec!["SERVER"],
        expected_trees: (0..POOL_REQUESTS)
            .map(|_| node("SERVER", "GET", vec![node("CLIENT", "GET", vec![])]))
            .collect(),
        spans,
    }
}

pub fn grpc_correlator() -> Arc<Mutex<TokioCorrelator>> {
    let corr = Arc::new(Mutex::new(TokioCorrelator::default()));
    {
        let mut c = corr.lock().unwrap();
        c.push_event(&Tke1Event {
            incoming: true,
            root: 777,
            parent: 777,
            task: 777,
            fd: 20,
            calls: 1,
            path: "/orders.Svc/Create".into(),
            reason: String::new(),
        });
        c.push_event(&Tke1Event {
            incoming: false,
            root: 777,
            parent: 777,
            task: 777,
            fd: 21,
            calls: 1,
            path: "/qdrant.Points/Search".into(),
            reason: String::new(),
        });
    }
    corr
}

pub fn scenario_tonic_loopback(base_wall_ns: u128, service: &str) -> SensorScenario {
    let mut dec = LiveDecoder::new_auto(service.into(), "preload_plain".into(), false);
    let mut spans = Vec::new();
    let mut headers = vec![0x83];
    hpack_lit(&mut headers, ":path", "/grpc.health.v1.Health/Check");
    hpack_lit(&mut headers, "content-type", "application/grpc");
    let mut response = vec![0x88];
    hpack_lit(&mut response, "grpc-status", "0");
    // Two simultaneous connections reuse the same stream number and path.
    for i in [1, 2] {
        let fd = format!("fd:{}", 100 + i);
        let peer = format!("PEER 127.0.0.1 9000 127.0.0.1 800{i}");
        let mut req = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n".to_vec();
        req.extend(h2_frame(1, 5, 1, &headers));
        for (ts, payload) in [(100, peer.into_bytes()), (200, req)] {
            spans.extend(dec.push_parsed_line(line('W', ts, base_wall_ns, &fd, payload, None)));
        }
    }
    for i in [2, 1] {
        let fd = format!("fd:{}", 200 + i);
        let client = format!("fd:{}", 100 + i);
        let peer = format!("PEER 127.0.0.1 800{i} 127.0.0.1 9000");
        let mut req = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n".to_vec();
        req.extend(h2_frame(1, 5, 1, &headers));
        for (dir, ts, key, payload) in [
            ('W', 300, &fd, peer.into_bytes()),
            ('R', 400, &fd, req),
            ('W', 500, &fd, h2_frame(1, 5, 1, &response)),
            ('R', 600, &client, h2_frame(1, 5, 1, &response)),
        ] {
            spans.extend(dec.push_parsed_line(line(dir, ts, base_wall_ns, key, payload, None)));
        }
    }
    spans.extend(dec.finish());
    let name = "grpc.health.v1.Health/Check";
    SensorScenario {
        name: "tonic_loopback",
        allowed_roots: vec!["CLIENT"],
        expected_trees: vec![node("CLIENT", name, vec![node("SERVER", name, vec![])]); 2],
        spans,
    }
}

pub fn scenario_http2_grpc(base_wall_ns: u128, service: &str) -> SensorScenario {
    let corr = grpc_correlator();
    let mut dec = LiveDecoder::new_auto(service.into(), "preload_plain".into(), false)
        .with_tokio_correlator(corr);
    let mut spans = Vec::new();

    // Incoming gRPC SERVER on fd:20 (stream 1)
    let mut srv_req_h = vec![0x83]; // :method POST
    hpack_lit(&mut srv_req_h, ":path", "/orders.Svc/Create");
    hpack_lit(&mut srv_req_h, "content-type", "application/grpc");
    let mut srv_in = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n".to_vec();
    srv_in.extend_from_slice(&h2_frame(1, 0x04, 1, &srv_req_h));
    srv_in.extend_from_slice(&h2_frame(0, 0x00, 1, &[0, 0, 0, 0, 2, b'a', b'b']));
    srv_in.extend_from_slice(&h2_frame(0, 0x01, 1, &[0, 0, 0, 0, 2, b'c', b'd']));
    spans.extend(dec.push_parsed_line(line('R', 10_000, base_wall_ns, "fd:20", srv_in, None)));

    // Downstream gRPC CLIENT on fd:21 (semantic Qdrant gRPC, correlated via TokioCorrelator)
    let mut cli_req_h = vec![0x83]; // :method POST
    hpack_lit(&mut cli_req_h, ":path", "/qdrant.Points/Search");
    hpack_lit(&mut cli_req_h, "content-type", "application/grpc");
    let mut cli_out = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n".to_vec();
    cli_out.extend_from_slice(&h2_frame(1, 0x04, 1, &cli_req_h));
    cli_out.extend_from_slice(&h2_frame(0, 0x00, 1, &[0, 0, 0, 0, 1, 42]));
    cli_out.extend_from_slice(&h2_frame(0, 0x01, 1, &[]));
    spans.extend(dec.push_parsed_line(line('W', 20_000, base_wall_ns, "fd:21", cli_out, None)));

    let mut cli_res_h = vec![0x88]; // :status 200
    hpack_lit(&mut cli_res_h, "grpc-status", "14");
    spans.extend(dec.push_parsed_line(line(
        'R',
        30_000,
        base_wall_ns,
        "fd:21",
        h2_frame(1, 0x05, 1, &cli_res_h),
        None,
    )));

    // gRPC SERVER response headers + trailers
    let mut srv_res_h = vec![0x88]; // :status 200
    hpack_lit(&mut srv_res_h, "content-type", "application/grpc");
    let mut srv_trailers = Vec::new();
    hpack_lit(&mut srv_trailers, "grpc-status", "0");
    let mut srv_out = h2_frame(1, 0x04, 1, &srv_res_h);
    srv_out.extend_from_slice(&h2_frame(1, 0x05, 1, &srv_trailers));
    spans.extend(dec.push_parsed_line(line('W', 40_000, base_wall_ns, "fd:20", srv_out, None)));
    spans.extend(dec.finish());

    SensorScenario {
        name: "http2_grpc_tonic",
        allowed_roots: vec!["SERVER"],
        expected_trees: vec![node(
            "SERVER",
            "orders.Svc/Create",
            vec![node("CLIENT", "qdrant.Points/Search", vec![])],
        )],
        spans,
    }
}

pub fn scenario_http3(base_wall_ns: u128, service: &str) -> SensorScenario {
    let mut dec = LiveDecoder::new_auto(service.into(), "preload_rustls_quic".into(), false);
    let mut spans = Vec::new();
    let tid = "22222222222222222222222222222202";
    let srv_sid = "2222222222220001";
    let srv_ctx = Some((tid.into(), srv_sid.into(), 1));

    // HTTP/1.1 SERVER parent -> HTTP/3 CLIENT child (AWS DynamoDB over QUIC)
    spans.extend(dec.push_parsed_line(line(
        'R',
        10_000,
        base_wall_ns,
        "fd:30",
        b"GET /edge HTTP/1.1\r\nHost: edge.local\r\n\r\n".to_vec(),
        srv_ctx.clone(),
    )));

    let mut q4 = vec![0x00, 0x00];
    q4.push(0xc0 | 20); // :method POST
    q4.push(0xc0 | 1); // :path /
    qpack_lit_name_ref(&mut q4, 0, "dynamodb.us-east-1.amazonaws.com");
    qpack_lit(&mut q4, "x-amz-target", "DynamoDB_20120810.GetItem");
    qpack_lit(
        &mut q4,
        "traceparent",
        &format!("00-{tid}-2222222222220002-01"),
    );
    let w4 = quic_stream_h3_headers(4, &q4);
    // Quinn may coalesce ACK_ECN and the response STREAM.
    let mut r4 = vec![3, 9, 10, 0, 3, 10, 0, 0];
    r4.extend(quic_stream_h3_headers(4, &[0x00, 0x00, 0xc0 | 25])); // :status 200

    spans.extend(dec.push_parsed_line(line(
        'W',
        20_000,
        base_wall_ns,
        "quic:1",
        w4.clone(),
        srv_ctx,
    )));
    spans.extend(dec.push_parsed_line(line('R', 21000, base_wall_ns, "quic:2", w4, None)));
    spans.extend(dec.push_parsed_line(line('W', 29000, base_wall_ns, "quic:2", r4.clone(), None)));
    spans.extend(dec.push_parsed_line(line('R', 30_000, base_wall_ns, "quic:1", r4, None)));
    spans.extend(dec.push_parsed_line(line(
        'W',
        40_000,
        base_wall_ns,
        "fd:30",
        b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok".to_vec(),
        None,
    )));
    spans.extend(dec.finish());

    SensorScenario {
        name: "http3_quic",
        allowed_roots: vec!["SERVER"],
        expected_trees: vec![node(
            "SERVER",
            "GET",
            vec![node(
                "CLIENT",
                "DynamoDB.GetItem",
                vec![node("SERVER", "POST", vec![])],
            )],
        )],
        spans,
    }
}

pub fn scenario_kafka(base_wall_ns: u128, service: &str) -> SensorScenario {
    let mut dec = LiveDecoder::new_auto(service.into(), "preload_plain".into(), false);
    let mut spans = Vec::new();
    let tid = "33333333333333333333333333333303";
    let srv_sid = "3333333333330001";
    let pub_sid = "3333333333330002";
    let srv_ctx = Some((tid.into(), srv_sid.into(), 1));
    let tp = format!("00-{tid}-{pub_sid}-01");

    // HTTP SERVER -> Kafka PRODUCER (wire v3) -> Kafka CONSUMER (Fetch v4 with W3C header)
    spans.extend(dec.push_parsed_line(line(
        'R',
        10_000,
        base_wall_ns,
        "fd:40",
        b"POST /events HTTP/1.1\r\nHost: api.local\r\n\r\n".to_vec(),
        srv_ctx.clone(),
    )));

    let batch = kafka_record_batch_v2(b"k1", b"order-payload", &tp);
    spans.extend(dec.push_parsed_line(line(
        'W',
        20_000,
        base_wall_ns,
        "fd:41",
        kafka_produce_req_v3(7, "orders-prod", "orders.events", &batch),
        srv_ctx.clone(),
    )));
    spans.extend(dec.push_parsed_line(line(
        'R',
        25_000,
        base_wall_ns,
        "fd:41",
        kafka_produce_res_v3(7, "orders.events", 0),
        None,
    )));

    // Current librdkafka uses metadata v12 and identifies Fetch v16 topics by UUID.
    let uuid = [0x42; 16];
    spans.extend(dec.push_parsed_line(line('W', 26_000, base_wall_ns, "fd:41",
        kafka_frame(&kafka_flexible_header(3, 12, 6)), None)));
    spans.extend(dec.push_parsed_line(line('R', 27_000, base_wall_ns, "fd:41",
        kafka_metadata_v12("orders.events", uuid), None)));
    spans.extend(dec.push_parsed_line(line('W', 30_000, base_wall_ns, "fd:42",
        kafka_frame(&kafka_flexible_header(1, 16, 8)), None)));
    let fetch = kafka_fetch_v16(uuid, &batch);
    for chunk in [&fetch[..8], &fetch[8..]] {
        spans.extend(dec.push_parsed_line(line(
            'R', 35_000, base_wall_ns, "fd:42", chunk.to_vec(), srv_ctx.clone(),
        )));
    }

    // Each fetch must recover the producer context from the encoded record alone.
    let records = &batch[61..];
    let len = records.len() as u16;
    assert!((61..128).contains(&len));
    let mut gzip = vec![0x1f, 0x8b, 8, 0, 0, 0, 0, 0, 0, 0xff, 1];
    gzip.extend(len.to_le_bytes());
    gzip.extend((!len).to_le_bytes());
    gzip.extend(records);
    gzip.extend([0; 8]); // decoder ignores trailer
    let mut snappy = vec![len as u8, 60 << 2, len as u8 - 1];
    snappy.extend(records);
    let mut lz4 = vec![4, 0x22, 0x4d, 0x18, 0x60, 0x40, 0x82];
    lz4.extend((u32::from(len) | 0x80000000).to_le_bytes());
    lz4.extend(records);
    lz4.extend([0; 4]);
    for (codec, payload) in [(1u8, gzip), (2, snappy), (3, lz4)] {
        let mut encoded = batch[..61].to_vec();
        encoded[22] = codec;
        encoded.extend(payload);
        let size = (encoded.len() - 12) as u32;
        encoded[8..12].copy_from_slice(&size.to_be_bytes());
        let id = 8 + i32::from(codec);
        let ts = 35000 + u64::from(codec) * 500;
        spans.extend(dec.push_parsed_line(line(
            'W',
            ts,
            base_wall_ns,
            "fd:42",
            kafka_fetch_req_v4(id, "orders-cons"),
            None,
        )));
        spans.extend(dec.push_parsed_line(line(
            'R',
            ts + 250,
            base_wall_ns,
            "fd:42",
            kafka_fetch_res_v4(id, "orders.events", &encoded),
            srv_ctx.clone(),
        )));
    }

    // Also librdkafka FFI publish attached to same SERVER
    spans.extend(dec.push_parsed_line(line(
        'W',
        38_000,
        base_wall_ns,
        "0x6",
        b"KFKC publish 0 1 -1 64 orders.audit".to_vec(),
        srv_ctx,
    )));

    spans.extend(dec.push_parsed_line(line(
        'W',
        45_000,
        base_wall_ns,
        "fd:40",
        b"HTTP/1.1 202 Accepted\r\nContent-Length: 2\r\n\r\nok".to_vec(),
        None,
    )));
    spans.extend(dec.finish());

    SensorScenario {
        name: "kafka_producer_consumer",
        allowed_roots: vec!["SERVER"],
        expected_trees: vec![node(
            "SERVER",
            "POST",
            vec![
                node(
                    "PRODUCER",
                    "orders.events publish",
                    vec![node("CONSUMER", "orders.events receive", vec![]); 4],
                ),
                node("PRODUCER", "orders.audit publish", vec![]),
            ],
        )],
        spans,
    }
}

pub fn scenario_nats_amqp(base_wall_ns: u128, service: &str) -> SensorScenario {
    let mut dec = LiveDecoder::new_auto(service.into(), "preload_plain".into(), false);
    let mut spans = Vec::new();
    let tid = "44444444444444444444444444444404";
    let srv_sid = "4444444444440001";
    let nats_pub_sid = "4444444444440002";
    let amqp_pub_sid = "4444444444440003";
    let srv_ctx = Some((tid.into(), srv_sid.into(), 1));

    spans.extend(dec.push_parsed_line(line(
        'R',
        10_000,
        base_wall_ns,
        "fd:50",
        b"POST /notify HTTP/1.1\r\nHost: api.local\r\n\r\n".to_vec(),
        srv_ctx.clone(),
    )));

    // NATS HPUB -> HMSG
    let nats_hdrs = format!("NATS/1.0\r\ntraceparent: 00-{tid}-{nats_pub_sid}-01\r\n\r\n");
    let body = "hello";
    let hpub = format!(
        "HPUB alerts.new {} {}\r\n{nats_hdrs}{body}\r\n",
        nats_hdrs.len(),
        nats_hdrs.len() + body.len()
    );
    let hmsg = format!(
        "HMSG alerts.new 1 {} {}\r\n{nats_hdrs}{body}\r\n",
        nats_hdrs.len(),
        nats_hdrs.len() + body.len()
    );
    spans.extend(dec.push_parsed_line(line(
        'W',
        20_000,
        base_wall_ns,
        "fd:51",
        hpub.into_bytes(),
        srv_ctx.clone(),
    )));
    spans.extend(dec.push_parsed_line(line(
        'R',
        25_000,
        base_wall_ns,
        "fd:52",
        hmsg.as_bytes().to_vec(),
        srv_ctx.clone(),
    )));

    spans.extend(dec.push_parsed_line(line('R', 26_000, base_wall_ns, "fd:52", hmsg.into_bytes(), None)));

    // AMQP Basic.Publish -> Basic.Deliver followed by redelivery
    let amqp_tp = format!("00-{tid}-{amqp_pub_sid}-01");
    let mut m_pub = Vec::new();
    m_pub.extend_from_slice(&60u16.to_be_bytes());
    m_pub.extend_from_slice(&40u16.to_be_bytes());
    m_pub.extend_from_slice(&0u16.to_be_bytes());
    m_pub.extend(amqp_shortstr("jobs.ex"));
    m_pub.extend(amqp_shortstr("jobs.run"));
    m_pub.push(0);
    let mut pub_wire = amqp_frame(1, 1, &m_pub);
    pub_wire.extend(amqp_header_frame(1, 4, &amqp_tp));
    pub_wire.extend(amqp_frame(3, 1, b"data"));

    let mut m_del = Vec::new();
    m_del.extend_from_slice(&60u16.to_be_bytes());
    m_del.extend_from_slice(&60u16.to_be_bytes());
    m_del.extend(amqp_shortstr("ctag"));
    m_del.extend_from_slice(&1u64.to_be_bytes());
    let redelivery = m_del.len();
    m_del.push(0);
    m_del.extend(amqp_shortstr("jobs.ex"));
    m_del.extend(amqp_shortstr("jobs.run"));
    let mut del_wire = amqp_frame(1, 1, &m_del);
    del_wire.extend(amqp_header_frame(1, 4, &amqp_tp));
    del_wire.extend(amqp_frame(3, 1, b"data"));

    spans.extend(dec.push_parsed_line(line('W', 30_000, base_wall_ns, "fd:53", pub_wire, srv_ctx.clone())));
    spans.extend(dec.push_parsed_line(line('R', 35_000, base_wall_ns, "fd:54", del_wire.clone(), srv_ctx.clone())));
    del_wire[7 + redelivery] = 1;
    spans.extend(dec.push_parsed_line(line('R', 36_000, base_wall_ns, "fd:54", del_wire, None)));

    spans.extend(dec.push_parsed_line(line(
        'W',
        45_000,
        base_wall_ns,
        "fd:50",
        b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok".to_vec(),
        None,
    )));
    spans.extend(dec.finish());

    SensorScenario {
        name: "nats_and_amqp",
        allowed_roots: vec!["SERVER"],
        expected_trees: vec![node(
            "SERVER",
            "POST",
            vec![
                node(
                    "PRODUCER",
                    "alerts.new publish",
                    vec![node("CONSUMER", "alerts.new receive", vec![]); 2],
                ),
                node(
                    "PRODUCER",
                    "jobs.ex publish",
                    vec![node("CONSUMER", "jobs.ex receive", vec![]); 2],
                ),
            ],
        )],
        spans,
    }
}

pub fn scenario_libpq_startup(base_wall_ns: u128, service: &str) -> SensorScenario {
    let mut dec = LiveDecoder::new_auto(service.into(), "preload_plain".into(), false)
        .with_http_startup(base_wall_ns as u64);
    let mut spans = Vec::new();
    spans.extend(dec.push_parsed_line(line(
        'W', 500, base_wall_ns, "0x3", b"DNSR 100 0 db.local".to_vec(), None,
    )));
    for (ts, dir, payload) in [
        (1000, 'W', b"PGOPEN 900".to_vec()),
        (1100, 'W', pg_msg(b'Q', b"SET TIME ZONE 'UTC'\0")),
        (1200, 'R', pg_msg(b'C', b"SET\0")),
        (1300, 'W', pg_msg(b'Q', b"SET CLIENT_ENCODING TO 'UTF8'\0")),
        (1400, 'R', pg_msg(b'C', b"SET\0")),
        (1500, 'W', pg_msg(b'Q', b"BEGIN\0")),
        (1600, 'R', pg_msg(b'C', b"BEGIN\0")),
        (1700, 'W', pg_msg(b'Q', b"CREATE TABLE __diesel_schema_migrations (version TEXT)\0")),
        (1800, 'R', pg_msg(b'C', b"CREATE TABLE\0")),
        (1900, 'W', pg_msg(b'Q', b"COMMIT\0")),
        (2000, 'R', pg_msg(b'C', b"COMMIT\0")),
    ] {
        spans.extend(dec.push_parsed_line(line(dir, ts, base_wall_ns, "fd:99", payload, None)));
    }
    let request = Some(("ac".repeat(16), "bc".repeat(8), 1));
    // A poll that started during launch can finish after the first request.
    spans.extend(dec.push_parsed_line(line(
        'R', 100_000_000, base_wall_ns, "fd:80", b"GET /alive HTTP/1.1\r\nHost: local\r\n\r\n".to_vec(), request.clone(),
    )));
    spans.extend(dec.push_parsed_line(line(
        'W', 102_000_000, base_wall_ns, "fd:99", pg_msg(b'Q', b"SELECT 1\0"), request,
    )));
    spans.extend(dec.push_parsed_line(line(
        'R', 103_000_000, base_wall_ns, "fd:99", pg_msg(b'C', b"SELECT 1\0"), None,
    )));
    spans.extend(dec.push_parsed_line(line(
        'W', 110_000_000, base_wall_ns, "fd:80", b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n".to_vec(), None,
    )));
    spans.extend(dec.push_parsed_line(line(
        'W', 120_000_000, base_wall_ns, "0x2", b"TPOL 75000000 0x7f001234".to_vec(), None,
    )));
    spans.extend(dec.finish());
    SensorScenario {
        name: "libpq_startup",
        allowed_roots: vec!["CLIENT", "SERVER"],
        expected_trees: vec![
            node("CLIENT", "postgresql.connect", vec![
                node("CLIENT", "SET", vec![]), node("CLIENT", "SET", vec![]),
            ]),
            node("CLIENT", "process.startup", vec![
                node("CLIENT", "DNS db.local", vec![]),
                node("CLIENT", "BEGIN", vec![]),
                node("CLIENT", "CREATE", vec![]),
                node("CLIENT", "COMMIT", vec![]),
                node("INTERNAL", "tokio.long_poll", vec![]),
            ]),
            node("SERVER", "GET", vec![node("CLIENT", "SELECT", vec![])]),
        ],
        spans,
    }
}

pub fn scenario_background_tasks(base_wall_ns: u128, service: &str) -> SensorScenario {
    let mut dec = LiveDecoder::new_auto(service.into(), "preload_plain".into(), false);
    let mut spans = Vec::new();
    // Two workers interleave writes. Replies carry no current task and must
    // resolve via the pending command, including a split empty dequeue.
    for (dir, ts, conn, bytes) in [
        ('T', 100, "fd:90", &b"*1\r\n$7\r\nUNWATCH\r\n*2\r\n$4\r\nPING\r\n$1\r\n7\r\naaaaaaaaaaaaaaaa"[..]),
        ('T', 120, "fd:91", b"*1\r\n$4\r\nPING\r\nbbbbbbbbbbbbbbbb"),
        ('R', 130, "fd:91", b"+PONG\r\n"),
        ('R', 140, "fd:90", b"+OK\r\n$1\r\n7\r\n"),
        ('T', 150, "fd:90", b"*3\r\n$9\r\nRPOPLPUSH\r\n$4\r\njobs\r\n$4\r\nbusy\r\naaaaaaaaaaaaaaaa"),
        ('R', 160, "fd:90", b"$"),
        ('R', 170, "fd:90", b"-1\r\n"),
    ] {
        spans.extend(dec.push_parsed_line(line(dir, ts, base_wall_ns, conn, bytes.to_vec(), None)));
    }
    spans.extend(dec.finish());
    SensorScenario {
        name: "background_tasks",
        allowed_roots: vec!["CLIENT"],
        expected_trees: vec![
            node("CLIENT", "tokio.background_task", vec![
                node("CLIENT", "UNWATCH", vec![]),
                node("CLIENT", "PING", vec![]),
                node("CLIENT", "RPOPLPUSH", vec![]),
            ]),
            node("CLIENT", "tokio.background_task", vec![node("CLIENT", "PING", vec![])]),
        ],
        spans,
    }
}

pub fn scenario_databases_and_caches(base_wall_ns: u128, service: &str) -> SensorScenario {
    let mut dec = LiveDecoder::new_auto(service.into(), "preload_plain".into(), false);
    let mut spans = Vec::new();
    let tid = "55555555555555555555555555555505";
    let srv_sid = "5555555555550001";
    let srv_ctx = Some((tid.into(), srv_sid.into(), 1));

    spans.extend(dec.push_parsed_line(line(
        'R',
        10_000,
        base_wall_ns,
        "fd:60",
        b"GET /catalog HTTP/1.1\r\nHost: api.local\r\n\r\n".to_vec(),
        srv_ctx.clone(),
    )));

    spans.extend(dec.push_parsed_line(line(
        'W', 11_000, base_wall_ns, "fd:69",
        b"GET /?database=default&query=SELECT%20%27SECRET_CH%27 HTTP/1.1\r\nHost: db\r\nX-ClickHouse-User: default\r\n\r\n".to_vec(),
        srv_ctx.clone(),
    )));
    spans.extend(dec.push_parsed_line(line(
        'R', 12_000, base_wall_ns, "fd:69",
        b"HTTP/1.1 400 Bad Request\r\n\r\n".to_vec(), None,
    )));

    // 1. PostgreSQL Simple Query
    spans.extend(dec.push_parsed_line(line(
        'W',
        15_000,
        base_wall_ns,
        "fd:61",
        pg_msg(b'Q', b"SELECT * FROM products WHERE id = 1\0"),
        srv_ctx.clone(),
    )));
    let mut pg_res = pg_msg(b'C', b"SELECT 1\0");
    pg_res.extend(pg_msg(b'Z', b"I"));
    spans.extend(dec.push_parsed_line(line('R', 18_000, base_wall_ns, "fd:61", pg_res, None)));

    let mut extended = pg_msg(
        b'P',
        b"s0\0SELECT id FROM orders WHERE token = 'TEST_SECRET'\0\0\0",
    );
    extended.extend(pg_msg(b'B', b"\0s0\0\0\0\0\0\0\0"));
    extended.extend(pg_msg(b'E', &[0; 5]));
    extended.extend(pg_msg(b'S', &[]));
    let mut response = pg_msg(b'1', &[]);
    response.extend(pg_msg(b'2', &[]));
    response.extend(pg_msg(b'C', b"SELECT 1\0"));
    response.extend(pg_msg(b'Z', b"I"));
    spans.extend(dec.push_parsed_line(line(
        'W',
        18500,
        base_wall_ns,
        "fd:61",
        extended,
        srv_ctx.clone(),
    )));
    spans.extend(dec.push_parsed_line(line('R', 19000, base_wall_ns, "fd:61", response, None)));

    // 2. Redis GET + SET pipeline
    spans.extend(
        dec.push_parsed_line(line(
            'W',
            20_000,
            base_wall_ns,
            "fd:62",
            b"*2\r\n$3\r\nGET\r\n$7\r\ncatalog\r\n*3\r\n$3\r\nSET\r\n$7\r\ncatalog\r\n$2\r\nok\r\n"
                .to_vec(),
            srv_ctx.clone(),
        )),
    );
    spans.extend(dec.push_parsed_line(line(
        'R',
        22_000,
        base_wall_ns,
        "fd:62",
        b"$2\r\nok\r\n+OK\r\n".to_vec(),
        None,
    )));

    // 3. MySQL COM_QUERY
    let mut my_q = vec![0x03];
    my_q.extend_from_slice(b"SELECT name FROM accounts WHERE id = 5");
    spans.extend(dec.push_parsed_line(line(
        'W',
        24_000,
        base_wall_ns,
        "fd:63",
        mysql_pkt(0, &my_q),
        srv_ctx.clone(),
    )));
    spans.extend(dec.push_parsed_line(line(
        'R',
        26_000,
        base_wall_ns,
        "fd:63",
        mysql_pkt(1, &[0x00, 0, 0, 2, 0, 0, 0]),
        None,
    )));

    // 4. MongoDB OP_MSG find
    let mg_req = mongo_op_msg(
        10,
        0,
        &bson_doc(&[bson_str("find", "reviews"), bson_str("$db", "shop")]),
    );
    let mg_rep = mongo_op_msg(20, 10, &bson_doc(&[bson_i32("ok", 1)]));
    spans.extend(dec.push_parsed_line(line(
        'W',
        28_000,
        base_wall_ns,
        "fd:64",
        mg_req,
        srv_ctx.clone(),
    )));
    spans.extend(dec.push_parsed_line(line('R', 30_000, base_wall_ns, "fd:64", mg_rep, None)));

    // 5. CQL/Scylla QUERY
    let mut cql_req = cql_frame(0x04, 1, 0x07, &cql_long_str("SELECT * FROM metrics"));
    cql_req.extend(cql_frame(0x04, 2, 0x07, &cql_long_str("SELECT * FROM system.local")));
    // Compact Rows frames arrive together, in reverse stream order.
    let mut cql_res = cql_frame(0x84, 2, 0x08, &2u32.to_be_bytes());
    cql_res.extend(cql_frame(0x84, 1, 0x08, &2u32.to_be_bytes()));
    spans.extend(dec.push_parsed_line(line(
        'W',
        32_000,
        base_wall_ns,
        "fd:65",
        cql_req,
        srv_ctx.clone(),
    )));
    spans.extend(dec.push_parsed_line(line('R', 34_000, base_wall_ns, "fd:65", cql_res, None)));

    // 6. Memcached GET
    spans.extend(dec.push_parsed_line(line(
        'W',
        36_000,
        base_wall_ns,
        "fd:66",
        b"get session:1\r\n".to_vec(),
        srv_ctx.clone(),
    )));
    spans.extend(dec.push_parsed_line(line(
        'R',
        38_000,
        base_wall_ns,
        "fd:66",
        b"END\r\n".to_vec(),
        None,
    )));

    // 7. SQLite FFI
    spans.extend(dec.push_parsed_line(line(
        'W',
        40_000,
        base_wall_ns,
        "0x4",
        b"SQLI 15000 101 SELECT * FROM local_cache WHERE k = 'a'".to_vec(),
        srv_ctx.clone(),
    )));
    spans.extend(dec.push_parsed_line(line(
        'W',
        42_000,
        base_wall_ns,
        "0x4",
        b"SQLI 500 5 SELECT * FROM busy_cache WHERE k = 'SECRET_busy'".to_vec(),
        srv_ctx.clone(),
    )));
    spans.extend(dec.push_parsed_line(line(
        'W', 44_000, base_wall_ns, "0x4c4d444200000001",
        b"LMDB 750 ok".to_vec(), srv_ctx,
    )));

    spans.extend(dec.push_parsed_line(line(
        'W',
        50_000,
        base_wall_ns,
        "fd:60",
        b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok".to_vec(),
        None,
    )));
    spans.extend(dec.finish());

    SensorScenario {
        name: "databases_and_caches",
        allowed_roots: vec!["SERVER"],
        expected_trees: vec![node(
            "SERVER",
            "GET",
            vec![
                node("CLIENT", "SELECT default", vec![]),
                node("CLIENT", "SELECT products", vec![]),
                node("CLIENT", "SELECT orders", vec![]),
                node("CLIENT", "SET", vec![]),
                node("CLIENT", "GET", vec![]),
                node("CLIENT", "SELECT accounts", vec![]),
                node("CLIENT", "find reviews", vec![]),
                node("CLIENT", "SELECT metrics", vec![]),
                node("CLIENT", "SELECT system.local", vec![]),
                node("CLIENT", "MEMCACHED GET", vec![]),
                node("CLIENT", "SELECT local_cache", vec![]),
                node("CLIENT", "SELECT busy_cache", vec![]),
                node("CLIENT", "LMDB COMMIT", vec![]),
            ],
        )],
        spans,
    }
}

pub fn scenario_dns_ws_semantic(base_wall_ns: u128, service: &str) -> SensorScenario {
    let mut dec = LiveDecoder::new_auto(service.into(), "preload_plain".into(), false);
    let mut spans = Vec::new();
    let tid = "66666666666666666666666666666606";
    let srv_sid = "6666666666660001";
    let srv_ctx = Some((tid.into(), srv_sid.into(), 1));

    spans.extend(dec.push_parsed_line(line(
        'R',
        10_000,
        base_wall_ns,
        "fd:70",
        b"POST /assist HTTP/1.1\r\nHost: api.local\r\n\r\n".to_vec(),
        srv_ctx.clone(),
    )));

    // 1. DNS lookup
    spans.extend(dec.push_parsed_line(line(
        'W',
        15_000,
        base_wall_ns,
        "0x3",
        b"DNSR 2500000 0 api.openai.com".to_vec(),
        srv_ctx.clone(),
    )));

    // 2. Semantic HTTP Client: OpenAI chat completions
    spans.extend(dec.push_parsed_line(line(
        'W',
        20_000,
        base_wall_ns,
        "fd:71",
        b"POST /v1/chat/completions HTTP/1.1\r\nHost: api.openai.com\r\nContent-Type: application/json\r\n\r\n{\"model\":\"gpt-4o\",\"messages\":[]}".to_vec(),
        srv_ctx.clone(),
    )));
    spans.extend(dec.push_parsed_line(line(
        'R',
        25_000,
        base_wall_ns,
        "fd:71",
        b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n\r\n{\"object\":\"chat.completion\",\"choices\":[{\"message\":{\"content\":\"ok\"}}]}".to_vec(),
        None,
    )));

    // 3. WebSocket upgrade + send frame
    spans.extend(dec.push_parsed_line(line(
        'W',
        30_000,
        base_wall_ns,
        "fd:72",
        b"GET /ws/stream HTTP/1.1\r\nHost: ws.local\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\r\n".to_vec(),
        srv_ctx.clone(),
    )));
    spans.extend(dec.push_parsed_line(line(
        'R',
        32_000,
        base_wall_ns,
        "fd:72",
        b"HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\r\n".to_vec(),
        None,
    )));
    spans.extend(dec.push_parsed_line(line(
        'W',
        35_000,
        base_wall_ns,
        "fd:72",
        ws_frame(0x1, Some([1, 2, 3, 4]), b"hi"),
        None,
    )));
    spans.extend(dec.push_parsed_line(line(
        'R',
        36000,
        base_wall_ns,
        "fd:72",
        ws_frame(1, None, b"reply"),
        None,
    )));
    spans.extend(dec.push_parsed_line(line(
        'W',
        36500,
        base_wall_ns,
        "0x3",
        b"DNSR 1000 -2 missing.invalid".to_vec(),
        srv_ctx.clone(),
    )));
    for (index,(method,host,path,body)) in [
        ("PUT","my-bucket.s3.eu-west-1.amazonaws.com","/file",""),
        ("POST","pubsub.googleapis.com","/v1/projects/p/topics/t:publish",""),
        ("PUT","acct.blob.core.windows.net","/container/file.bin",""),
        ("POST","api.local","/graphql",r#"{"operationName":"CreateOrder","query":"mutation CreateOrder { id }","variables":{"card":"TEST_SECRET"}}"#),
    ].into_iter().enumerate(){
        let ts=37000+index as u64*1500;
        let conn=format!("fd:{}",73+index);
        let req=format!("{method} {path} HTTP/1.1\r\nHost: {host}\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{body}",body.len());
        spans.extend(dec.push_parsed_line(line('W',ts,base_wall_ns,&conn,req.into_bytes(),srv_ctx.clone())));
        spans.extend(dec.push_parsed_line(line('R',ts+500,base_wall_ns,&conn,b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n".to_vec(),None)));
    }
    spans.extend(dec.push_parsed_line(line(
        'W',
        45_000,
        base_wall_ns,
        "fd:70",
        b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok".to_vec(),
        None,
    )));
    spans.extend(dec.finish());

    SensorScenario {
        name: "dns_ws_semantic",
        allowed_roots: vec!["SERVER"],
        expected_trees: vec![node(
            "SERVER",
            "POST",
            vec![
                node("CLIENT", "DNS api.openai.com", vec![]),
                node("CLIENT", "POST", vec![node("CLIENT", "chat gpt-4o", vec![])]),
                node("CLIENT", "GET", vec![
                    node("PRODUCER", "ws send /ws/stream", vec![]),
                    node("CONSUMER", "ws receive /ws/stream", vec![]),
                ]),
                node("CLIENT", "DNS missing.invalid", vec![]),
                node("CLIENT", "S3.PutObject", vec![]),
                node("PRODUCER", "PubSub.publish", vec![]),
                node("CLIENT", "AzureBlob.PUT", vec![]),
                node("CLIENT", "graphql mutation CreateOrder", vec![]),
            ],
        )],
        spans,
    }
}

pub fn scenario_runtime_anomalies(base_wall_ns: u128, service: &str) -> SensorScenario {
    let mut dec = LiveDecoder::new_auto(service.into(), "tokio_corr".into(), false);
    let mut spans = Vec::new();
    let tid = "77777777777777777777777777777707";
    let srv_sid = "7777777777770001";
    let srv_ctx = Some((tid.into(), srv_sid.into(), 1));

    spans.extend(dec.push_parsed_line(line(
        'R',
        100_000_000,
        base_wall_ns,
        "fd:80",
        b"POST /heavy HTTP/1.1\r\nHost: api.local\r\n\r\n".to_vec(),
        srv_ctx.clone(),
    )));
    spans.extend(dec.push_parsed_line(line(
        'W',
        120_000_000,
        base_wall_ns,
        "0x2",
        b"TPOL 15000000 0x7f001111".to_vec(),
        srv_ctx.clone(),
    )));
    spans.extend(dec.push_parsed_line(line(
        'W',
        140_000_000,
        base_wall_ns,
        "0x2",
        b"LOCK 8000000 0x7f002222".to_vec(),
        srv_ctx.clone(),
    )));
    // A worker carries the server context on its first outbound operation only.
    spans.extend(dec.push_parsed_line(line(
        'W',
        145_000_000,
        base_wall_ns,
        "fd:81",
        b"*2\r\n$3\r\nGET\r\n$5\r\nprobe\r\n".to_vec(),
        srv_ctx.clone(),
    )));
    spans.extend(dec.push_parsed_line(line(
        'R',
        148_000_000,
        base_wall_ns,
        "fd:81",
        b"$-1\r\n".to_vec(),
        None,
    )));
    spans.extend(dec.push_parsed_line(line(
        'W',
        160_000_000,
        base_wall_ns,
        "0x2",
        b"FSYN 5000000 9".to_vec(),
        srv_ctx.clone(),
    )));
    spans.extend(dec.push_parsed_line(line(
        'W',
        170_000_000,
        base_wall_ns,
        "0x2",
        b"ALOC 67108864".to_vec(),
        srv_ctx.clone(),
    )));
    spans.extend(dec.push_parsed_line(line(
        'W',
        180_000_000,
        base_wall_ns,
        "0x2",
        b"PANC 1".to_vec(),
        srv_ctx,
    )));
    spans.extend(dec.push_parsed_line(line(
        'W',
        200_000_000,
        base_wall_ns,
        "fd:80",
        b"HTTP/1.1 500 Internal Server Error\r\nContent-Length: 3\r\n\r\nerr".to_vec(),
        None,
    )));
    spans.extend(dec.finish());

    SensorScenario {
        name: "runtime_anomalies",
        allowed_roots: vec!["SERVER"],
        expected_trees: vec![node(
            "SERVER",
            "POST",
            vec![
                node("INTERNAL", "tokio.long_poll", vec![]),
                node("INTERNAL", "lock.contention", vec![]),
                node("CLIENT", "GET", vec![]),
                node("INTERNAL", "tokio.blocking_fsync", vec![]),
                node("INTERNAL", "memory.large_alloc", vec![]),
                node("INTERNAL", "rust.panic", vec![]),
            ],
        )],
        spans,
    }
}

pub fn scenario_crash_draining(base_wall_ns: u128, service: &str) -> SensorScenario {
    let mut dec = LiveDecoder::new_auto(service.into(), "preload_plain".into(), false);
    let mut spans = Vec::new();
    let tid = "88888888888888888888888888888808";
    let srv_sid = "8888888888880001";
    let srv_ctx = Some((tid.into(), srv_sid.into(), 1));

    spans.extend(dec.push_parsed_line(line(
        'R',
        10_000,
        base_wall_ns,
        "fd:90",
        b"POST /crash HTTP/1.1\r\nHost: api.local\r\n\r\n".to_vec(),
        srv_ctx.clone(),
    )));
    spans.extend(dec.push_parsed_line(line(
        'W',
        20_000,
        base_wall_ns,
        "fd:91",
        pg_msg(b'Q', b"UPDATE orders SET status = 'paid'\0"),
        srv_ctx.clone(),
    )));
    let batch = kafka_record_batch_v2(b"key", b"TEST_SECRET", &format!("00-{tid}-8888888888880002-01"));
    spans.extend(dec.push_parsed_line(line('W', 21_000, base_wall_ns, "fd:92",
        kafka_produce_req_v3(42, "worker", "jobs", &batch), srv_ctx)));
    let ack = kafka_produce_res_v3(42, "jobs", 0);
    spans.extend(dec.push_parsed_line(line('R', 22_000, base_wall_ns, "fd:92",
        ack[..8].to_vec(), None)));
    spans.extend(dec.drain_in_flight_on_crash("SIGSEGV"));

    SensorScenario {
        name: "crash_draining",
        allowed_roots: vec!["SERVER"],
        expected_trees: vec![node(
            "SERVER",
            "POST",
            vec![node("CLIENT", "UPDATE orders", vec![]), node("PRODUCER", "jobs publish", vec![])],
        )],
        spans,
    }
}

pub fn run_all_sensor_scenarios(base_wall_ns: u128, service: &str) -> Vec<SensorScenario> {
    vec![
        scenario_cli(base_wall_ns, service),
        scenario_vaes_https(base_wall_ns, service),
        scenario_tls_records(base_wall_ns, service),
        scenario_responses(base_wall_ns, service),
        scenario_commands(base_wall_ns, service),
        scenario_chat(base_wall_ns, service),
        scenario_codex(base_wall_ns, service),
        scenario_relay(base_wall_ns, service),
        scenario_http1(base_wall_ns, service),
        scenario_native_otel(base_wall_ns, service),
        scenario_http1_pool(base_wall_ns, service),
        scenario_http2_grpc(base_wall_ns, service),
        scenario_tonic_loopback(base_wall_ns, service),
        scenario_http3(base_wall_ns, service),
        scenario_http3_parallel(base_wall_ns, service).0,
        scenario_http3_request_only(base_wall_ns, service),
        scenario_quinn_status(base_wall_ns, service),
        scenario_quinn_probe(base_wall_ns, service),
        scenario_kafka(base_wall_ns, service),
        scenario_nats_amqp(base_wall_ns, service),
        scenario_databases_and_caches(base_wall_ns, service),
        scenario_background_tasks(base_wall_ns, service),
        scenario_libpq_startup(base_wall_ns, service),
        scenario_multiplexed(base_wall_ns, service),
        scenario_compressed_tls(base_wall_ns, service),
        scenario_concurrent_kafka(base_wall_ns, service),
        scenario_mqtt_tds(base_wall_ns, service),
        scenario_shared_cql(base_wall_ns, service),
        scenario_shared_producers(base_wall_ns, service),
        scenario_dns_ws_semantic(base_wall_ns, service),
        scenario_runtime_anomalies(base_wall_ns, service),
        scenario_crash_draining(base_wall_ns, service),
    ]
}

/// Overlapping stream IDs on distinct connections, sharing one task per read.
pub fn scenario_http2_mux(base: u128, service: &str) -> SensorScenario {
    let mut dec = LiveDecoder::new_auto(service.into(), "preload_plain".into(), false);
    let mut spans = Vec::new();
    let tid = "99999999999999999999999999999999";
    let ctx = Some((tid.into(), "1111111111111111".into(), 1));
    let mut push = |dir, ts, fd: &str, bytes, parent| {
        dec.push_parsed_into(line(dir, ts, base, fd, bytes, parent), &mut spans);
    };
    push('R', 1, "fd:5", b"GET /mux HTTP/1.1\r\n\r\n".to_vec(), ctx.clone());
    for (i, (client, server)) in [("fd:6", "fd:7"), ("fd:8", "fd:9")].into_iter().enumerate() {
        let mut bytes = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n".to_vec();
        for stream in [1, 3] {
            let mut headers = vec![0x82, 0x86];
            hpack_lit(&mut headers, ":path", &format!("/{i}/{stream}"));
            let id = i * 10 + stream as usize;
            hpack_lit(&mut headers, "traceparent", &format!("00-{tid}-{id:016x}-01"));
            bytes.extend(h2_frame(1, 5, stream, &headers));
        }
        push('W', 10, client, bytes.clone(), ctx.clone());
        push('R', 20, server, bytes, ctx.clone());
    }
    for (client, server) in [("fd:8", "fd:9"), ("fd:6", "fd:7")] {
        let mut bytes = h2_frame(1, 5, 3, &[0x8d]);
        bytes.extend(h2_frame(1, 5, 1, &[0x88]));
        push('W', 30, server, bytes.clone(), None);
        push('R', 40, client, bytes, None);
    }
    push('W', 50, "fd:5", b"HTTP/1.1 200 OK\r\n\r\n".to_vec(), None);
    spans.extend(dec.finish());
    SensorScenario {
        name: "http2_mux",
        spans,
        allowed_roots: vec!["SERVER"],
        expected_trees: vec![node("SERVER", "GET", vec![
            node("CLIENT", "GET", vec![node("SERVER", "GET", vec![])]); 4
        ])],
    }
}

/// Four QUIC connections reuse stream 0. Both peers rotate the destination
/// used for their replies before those replies arrive in reverse order.
pub fn scenario_http3_parallel(base: u128, service: &str) -> (SensorScenario, serde_json::Value) {
    let mut dec = LiveDecoder::new_auto(service.into(), "preload_rustls_trampoline".into(), false);
    let mut spans = Vec::new();
    let tid = "77777777777777777777777777777777";
    let root = Some((tid.into(), "1111111111111111".into(), 1));
    let mut push = |dir, ts, key: &str, data, ctx| {
        dec.push_parsed_into(line(dir, ts, base, key, data, ctx), &mut spans);
    };
    push('R', 1, "fd:55", b"GET /parallel HTTP/1.1\r\n\r\n".to_vec(), root.clone());
    // The fallback may see only a prefix before the complete routed event.
    // It must not create another child or bind a partial traceparent.
    push('W', 9, "0x100", vec![0x0a, 0, 9, 1, 7, 0, 0, 0xd1], root.clone());
    for id in 1u8..=4 {
        push('W', 10, "0x7", vec![1, 1, id, id + 10], None);
        push('R', 11, "0x7", vec![1, 1, id + 10, id], None);
        let mut headers = vec![0, 0, 0xd1, 0xd7];
        if id == 1 {
            // Static :path name reference with a Huffman-coded /lane/1 value.
            headers.extend([0x51, 0x85, 0x62, 0x81, 0xd4, 0x56, 0x03]);
        } else {
            qpack_lit_name_ref(&mut headers, 1, &format!("/lane/{id}"));
        }
        qpack_lit(&mut headers, "traceparent", &format!("00-{tid}-{id:016x}-01"));
        let mut request = vec![1, 0, id, 0x18, 1, 0, 1, id + 20];
        request.extend([0; 16]);
        if id == 2 {
            // Only the first fragment runs in the parent task. Split before
            // the HEADERS length, then resume on another task without context.
            request.extend([0x0a, 0, 1, 1]);
            push('W', 12, "0x7", request, root.clone());
            let mut tail = vec![1, 0, id, 0x0d, 0, 1];
            put_quic_varint(&mut tail, headers.len() as u64);
            tail.extend(headers);
            push('W', 14, "0x7", tail, None);
        } else {
            let frame = quic_stream_h3_headers(0, &headers);
            request.extend_from_slice(&frame);
            // Only the originating task sees the real parent. The connection
            // task may see no context, or the outbound span itself.
            if id == 1 {
                push('W', 11, "0x1234", frame.clone(), root.clone());
            }
            let context = match id {
                1 => None,
                3 => Some((tid.into(), format!("{id:016x}"), 1)),
                _ => root.clone(),
            };
            push('W', 12, "0x7", request, context);
            if id == 3 {
                push('W', 13, "0x1234", frame, root.clone());
            }
        }
    }
    for (id, status) in [(4, 0xda), (3, 0xdc), (2, 0xdb), (1, 0xd9)] {
        let mut reply = vec![1, 0, id + 20];
        if id == 4 {
            // Early Hints must not complete the request or hide the final status.
            let mut hints = reply.clone();
            hints.extend(quic_stream_h3_headers(0, &[0, 0, 0xd8]));
            push('R', 15, "0x7", hints, None);
            reply.extend([0x0f, 0, 5, 5, 1, 3, 0, 0, status]);
        } else if id == 1 || id == 3 {
            // STREAM 0, offset 2 arrives first and is retransmitted.
            let mut tail = reply.clone();
            tail.extend([0x0f, 0, 2, 3, 0, 0, status]);
            push('R', 18, "0x7", tail.clone(), None);
            push('R', 19, "0x7", tail, None);
            reply.extend([0x0a, 0, 2, 1, 3]);
        } else {
            // Cancellation on stream 4 and opaque frames precede stream 0.
            reply.extend([4, 4, 0x41, 0x0c, 0, 5, 4, 0x41, 0x0c]);
            reply.extend([6, 0, 3, 0xaa, 0xbb, 0xcc, 7, 8]);
            reply.extend(quic_stream_h3_headers(0, &[0, 0, 0xd9])); // opaque token, not a 200
            // MAX_DATA and MAX_STREAM_DATA can precede HEADERS in one packet.
            reply.extend([0x10, 0x40, 0x80, 0x11, 0, 0x40, 0x80]);
            reply.push(0x1f); // Quinn IMMEDIATE_ACK has no payload.
            // ACK_FREQUENCY, then a DATAGRAM whose opaque body looks like
            // an HTTP 200 on this stream. The real STREAM carries 404.
            reply.extend([0x40, 0xaf, 0, 2, 0x80, 0, 0x61, 0xa8, 1]);
            reply.extend([0x31, 8, 0x0b, 0, 5, 1, 3, 0, 0, 0xd9]);
            reply.extend(quic_stream_h3_headers(0, &[0, 0, status]));
        }
        push('R', 20, "0x7", reply, None);
    }
    push('W', 30, "fd:55", b"HTTP/1.1 200 OK\r\n\r\n".to_vec(), None);
    spans.extend(dec.finish());
    (SensorScenario {
        name: "parallel_quic",
        spans,
        allowed_roots: vec!["SERVER"],
        expected_trees: vec![node("SERVER", "GET", vec![node("CLIENT", "GET", vec![]); 4])],
    }, dec.http3_stats().unwrap())
}

pub fn scenario_quinn_probe(base: u128, service: &str) -> SensorScenario {
    use agent_runner::quinn_probe::ProbeRequest;
    let mut headers = vec![0, 0, 0xd1, 0xd7];
    qpack_lit_name_ref(&mut headers, 1, "/health?token=TEST_SECRET");
    qpack_lit_name_ref(&mut headers, 0, "localhost");
    qpack_lit(&mut headers, "traceparent",
        "00-9bb4a4fd425f43ceb947007ba6186c51-a0abf17360264ff4-01");
    let packet = quic_stream_h3_headers(0, &headers);
    let mut request = vec![1];
    put_quic_varint(&mut request, headers.len() as u64);
    request.extend(headers);
    let client = ProbeRequest::parse(request).unwrap()
        .complete(service, base, 30_000_000, vec![1, 3, 0, 0, 0xdc]).unwrap();
    // Independent SERVER observation is supplied only by the hierarchy test.
    let mut server = LiveDecoder::new_auto(service.into(), "reference".into(), false);
    let mut spans = vec![client];
    server.push_parsed_into(line('R', 1_000_000, base, "quic:1", packet, None), &mut spans);
    server.push_parsed_into(line('W', 25_000_000, base, "quic:1",
        quic_stream_h3_headers(0, &[0, 0, 0xdc]), None), &mut spans);
    spans.extend(server.finish());
    SensorScenario {
        name: "quinn_probe",
        spans,
        allowed_roots: vec!["CLIENT"],
        expected_trees: vec![node("CLIENT", "GET", vec![node("SERVER", "GET", vec![])])],
    }
}

pub fn scenario_quinn_status(base: u128, service: &str) -> SensorScenario {
    let mut spans = vec![];
    let tid = "ecd947cf878a41348bc1faef26c48835";
    let root = Some((tid.into(), "1111111111111111".into(), 1));
    for server in [false, true] {
        let mut dec = LiveDecoder::new_auto(service.into(), "preload_rustls_trampoline".into(), false);
        if !server {
            dec.push_parsed_into(line('R', 1, base, "fd:55",
                b"GET /parent HTTP/1.1\r\n\r\n".to_vec(), root.clone()), &mut spans);
        }
        for id in 1..=4 {
            let mut headers = vec![0, 0, 0xd1, 0xd7];
            qpack_lit_name_ref(&mut headers, 1, &format!("/async/{id}?token=TEST_SECRET"));
            qpack_lit(&mut headers, "traceparent", &format!("00-{tid}-{id:016x}-01"));
            let dir = if server { 'R' } else { 'W' };
            let frame = quic_stream_h3_headers(0, &headers);
            dec.push_parsed_into(line(dir, 10 + id, base, &format!("0x1{id}"), frame.clone(),
                if server { None } else { root.clone() }), &mut spans);
            // Two requests also have a connection-scoped observation.
            // Their final status still refers to the original traceparent.
            if id % 2 == 0 {
                let cid = id as u8;
                dec.push_parsed_into(line(dir, 10 + id, base, "0x7",
                    vec![1, 1, cid, cid + 10], None), &mut spans);
                let mut packet = vec![1, 0, cid];
                packet.extend(frame);
                dec.push_parsed_into(line(dir, 10 + id, base, "0x7", packet, None), &mut spans);
            }
        }
        for (id, status) in [(3, 503u16), (1, 200), (4, 304), (2, 404)] {
            let mut event = b"QHS1".to_vec();
            event.extend(0u64.to_be_bytes());
            event.extend(status.to_be_bytes());
            event.extend(format!("00-{tid}-{id:016x}-01").bytes());
            dec.push_parsed_into(line(if server { 'W' } else { 'R' }, 30 + spans.len() as u64,
                base, "0x8", event, None), &mut spans);
        }
        if !server {
            dec.push_parsed_into(line('W', 60, base, "fd:55",
                b"HTTP/1.1 200 OK\r\n\r\n".to_vec(), None), &mut spans);
        }
        spans.extend(dec.finish());
        let stats = dec.http3_stats().unwrap();
        assert_eq!(stats["requests"], 4);
        assert_eq!(stats["duplicate_observations"], 2);
        assert_eq!(stats["quinn_statuses"], 4);
        assert_eq!(stats["completed"], 4);
    }
    SensorScenario {
        name: "quinn_status",
        spans,
        allowed_roots: vec!["SERVER"],
        expected_trees: vec![node("SERVER", "GET",
            vec![node("CLIENT", "GET", vec![node("SERVER", "GET", vec![])]); 4])],
    }
}

pub fn scenario_http3_request_only(base: u128, service: &str) -> SensorScenario {
    let mut dec = LiveDecoder::new_auto(service.into(), "preload_rustls_trampoline".into(), false);
    let tid = "77777777777777777777777777777778";
    let root = Some((tid.into(), "1111111111111111".into(), 1));
    let mut spans = dec.push_parsed_line(line('R', 1, base, "fd:55",
        b"GET /parent HTTP/1.1\r\n\r\n".to_vec(), root.clone()));
    for id in 1u8..=4 {
        let mut headers = vec![0, 0, 0xd1, 0xd7];
        qpack_lit_name_ref(&mut headers, 1, &format!("/lane/{id}"));
        qpack_lit(&mut headers, "traceparent", &format!("00-{tid}-{id:016x}-01"));
        if id == 4 {
            // Trailing field cut off after complete traceparent (ARM64 16-byte block truncation).
            qpack_lit_name_ref(&mut headers, 0, "localhost");
        }
        let mut frame = quic_stream_h3_headers(0, &headers);
        if id == 4 {
            frame.truncate(frame.len() - 4);
        }
        dec.push_parsed_into(line('W', 10, base, "0x1234",
            frame, root.clone()), &mut spans);
        if id == 1 {
            // Only one candidate is outstanding. A malformed section must not
            // complete it, even with a plausible status in the next section.
            let bad = vec![0x08, 0, 1, 4, 0, 0, 0xd8, 0xdc, 1, 3, 0, 0, 0xd9];
            dec.push_parsed_into(line('R', 10, base, "0x5678", bad, None), &mut spans);
            assert_eq!(dec.http3_stats().unwrap()["responses"], 0);
        }
    }
    dec.push_parsed_into(line('W', 30, base, "fd:55",
        b"HTTP/1.1 200 OK\r\n\r\n".to_vec(), None), &mut spans);
    // Advance the capture clock without closing the process.
    dec.push_parsed_into(line('W', 30_000_000_010, base, "fd:99",
        vec![0], None), &mut spans);
    let stats = dec.http3_stats().unwrap();
    assert_eq!(stats["expired"], 4);
    assert_eq!(stats["fallback_partial_headers"], 1);
    assert!(dec.finish().is_empty());
    SensorScenario {
        name: "http3_request_only",
        spans,
        allowed_roots: vec!["SERVER"],
        expected_trees: vec![node("SERVER", "GET", vec![node("CLIENT", "GET", vec![]); 4])],
    }
}

pub fn scenario_shared_cql(base: u128, service: &str) -> SensorScenario {
    let mut dec = LiveDecoder::new_auto(service.into(), "preload_plain".into(), false);
    let mut spans = Vec::new();
    let mut expected_trees = Vec::new();
    for (stream, method, table) in [(1, "GET", "alpha"), (2, "POST", "beta")] {
        let ctx = Some((format!("{:032x}", 1800 + stream), format!("{:016x}", 1800 + stream), 1));
        spans.extend(dec.push_parsed_line(line('R', 1000, base, &format!("fd:{stream}"),
            format!("{method} /shared HTTP/1.1\r\nHost: local\r\n\r\n").into_bytes(), ctx.clone())));
        let query = cql_long_str(&format!("SELECT * FROM {table}"));
        spans.extend(dec.push_parsed_line(line('W', 2000, base, "fd:90",
            cql_frame(4, stream, 7, &query), ctx)));
        expected_trees.push(node("SERVER", method, vec![node("CLIENT", &format!("SELECT {table}"), vec![])]));
    }
    for stream in [2, 1] {
        spans.extend(dec.push_parsed_line(line('R', 3000, base, "fd:90",
            cql_frame(0x84, stream, 8, &2u32.to_be_bytes()), None)));
        spans.extend(dec.push_parsed_line(line('W', 4000, base, &format!("fd:{stream}"),
            b"HTTP/1.1 204 No Content\r\n\r\n".to_vec(), None)));
    }
    spans.extend(dec.finish());
    SensorScenario { name: "shared_cql", allowed_roots: vec!["SERVER"], expected_trees, spans }
}

/// Replay two sequential HTTP requests over the same connections, including
/// the W3C IDs emitted after the broker transport adds a publication header.
pub fn scenario_shared_producers(base: u128, service: &str) -> SensorScenario {
    let mut dec = LiveDecoder::new_auto(service.into(), "preload_plain".into(), false);
    let mut spans = Vec::new();
    let mut expected_trees = Vec::new();
    for request in 1..=2u64 {
        let tid = format!("abcd{request:028x}");
        let client = format!("b001{request:012x}");
        let server = format!("b002{request:012x}");
        let owner = Some((tid.clone(), server, 1));
        let mut ts = 100_000 * request;
        let mut push = |dir, fd: &str, data: Vec<u8>, ctx| {
            ts += 1000;
            spans.extend(dec.push_parsed_line(line(dir, ts, base, fd, data, ctx)));
        };
        let req = format!("GET /orders HTTP/1.1\r\nHost: local\r\ntraceparent: 00-{tid}-{client}-01\r\n\r\n");
        push('W', "fd:201", req.as_bytes().to_vec(), None);
        push('R', "fd:202", req.into_bytes(), owner.clone());
        let mut children = Vec::new();
        for (i, topic) in ["events", "work", "updates"].iter().enumerate() {
            let tp = format!("00-{tid}-b1{i:02x}{request:012x}-01");
            let body = "TEST_SECRET_012345";
            match i {
                0 => {
                    let batch = kafka_record_batch_v2(b"", body.as_bytes(), &tp);
                    push('W', "fd:203", kafka_produce_req_v3(1, "pub", topic, &batch), owner.clone());
                    push('R', "fd:203", kafka_produce_res_v3(1, topic, 0), None);
                    push('W', "fd:204", kafka_fetch_req_v4(2, "sub"), None);
                    push('R', "fd:204", kafka_fetch_res_v4(2, topic, &batch), None);
                }
                1 => {
                    for (dir, method) in [('W', 40), ('R', 60)] {
                        let mut payload = vec![0, 60, 0, method];
                        if dir == 'W' {
                            payload.extend([0, 0]);
                        } else {
                            payload.extend([0; 10]);
                        }
                        payload.extend(amqp_shortstr(""));
                        payload.extend(amqp_shortstr(topic));
                        if dir == 'W' {
                            payload.push(0);
                        }
                        let mut frame = amqp_frame(1, 1, &payload);
                        frame.extend(amqp_header_frame(1, body.len() as u64, &tp));
                        frame.extend(amqp_frame(3, 1, body.as_bytes()));
                        push(dir, "fd:205", frame, if dir == 'W' { owner.clone() } else { None });
                    }
                }
                _ => {
                    let h = format!("NATS/1.0\r\ntraceparent: {tp}\r\n\r\n");
                    let tail = format!("{} {}\r\n{h}{body}\r\n", h.len(), h.len() + body.len());
                    push('W', "fd:206", format!("HPUB {topic} {tail}").into_bytes(), owner.clone());
                    push('R', "fd:206", format!("HMSG {topic} 1 {tail}").into_bytes(), None);
                }
            }
            children.push(node("PRODUCER", &format!("{topic} publish"),
                vec![node("CONSUMER", &format!("{topic} receive"), vec![])]));
        }
        let status = if request == 1 { "200 OK" } else { "503 Service Unavailable" };
        let response = format!("HTTP/1.1 {status}\r\nContent-Length: 0\r\n\r\n");
        push('W', "fd:202", response.as_bytes().to_vec(), None);
        push('R', "fd:201", response.into_bytes(), None);
        expected_trees.push(node("CLIENT", "GET", vec![node("SERVER", "GET", children)]));
    }
    spans.extend(dec.finish());
    SensorScenario { name: "shared_producers", allowed_roots: vec!["CLIENT"], expected_trees, spans }
}

pub fn scenario_mqtt_tds(base: u128, service: &str) -> SensorScenario {
    let mut dec = LiveDecoder::new_auto(service.into(), "preload_plain".into(), false);
    let mut spans = Vec::new();
    let mut ts = 0;
    let mut push = |dir, fd: &str, data: &[u8]| {
        ts += 1000;
        let ctx = Some((
            "acde0000000000000000000000000001".into(),
            "acde000000000002".into(),
            1,
        ));
        spans.extend(dec.push_parsed_line(line(dir, ts, base, fd, data.to_vec(), ctx)));
    };
    push('R', "fd:302", b"GET /run HTTP/1.1\r\nHost: local\r\n\r\n");
    let mqtt = "0x4d51000000000001";
    let tds = "0x5444000000000001";
    push('W', mqtt, b"2\x0a\0\x06ord");
    push('W', mqtt, b"ers\0\x01");
    push('R', mqtt, b"0\x08\0\x06orders@\x02\0\x01");
    push('W', tds, b"\x01\x01\0\x14\0\0\x01\0S\0E\0L\0E\0C\0T\0");
    push(
        'R',
        tds,
        &[
            4, 1, 0, 21, 0, 0, 1, 0, 253, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
        ],
    );
    push('W', "fd:302", b"HTTP/1.1 204 No Content\r\n\r\n");
    spans.extend(dec.finish());
    SensorScenario {
        name: "mqtt_tds",
        allowed_roots: vec!["SERVER"],
        spans,
        expected_trees: vec![node(
            "SERVER",
            "GET",
            vec![
                node("PRODUCER", "orders publish", vec![]),
                node("CONSUMER", "orders receive", vec![]),
                node("CLIENT", "SELECT", vec![]),
            ],
        )],
    }
}

pub fn scenario_concurrent_kafka(base: u128, service: &str) -> SensorScenario {
    let mut dec = LiveDecoder::new_auto(service.into(), "preload_plain".into(), false);
    let mut spans = Vec::new();
    let mut expected_trees = Vec::new();
    let mut ts = 0;
    let mut push = |dir, fd: &str, data: Vec<u8>, ctx| {
        ts += 1000;
        spans.extend(dec.push_parsed_line(line(dir, ts, base, fd, data, ctx)));
    };
    let mut inflight = vec![];
    for (id, method, topic) in [(1, "GET", "alpha"), (2, "POST", "beta")] {
        let tid = format!("bcde{id:028x}");
        let ctx = Some((tid.clone(), format!("b001{id:012x}"), 1));
        let fd = format!("fd:{id}");
        push(
            'R',
            &fd,
            format!("{method} /orders HTTP/1.1\r\nHost: local\r\n\r\n").into_bytes(),
            ctx.clone(),
        );
        let tp = format!("00-{tid}-b002{id:012x}-01");
        let batch = kafka_record_batch_v2(b"", b"TEST_SECRET_012345", &tp);
        push(
            'W',
            "fd:310",
            kafka_produce_req_v3(id, "pub", topic, &batch),
            ctx,
        );
        inflight.push((id, topic, batch, fd));
        expected_trees.push(node(
            "SERVER",
            method,
            vec![node(
                "PRODUCER",
                &format!("{topic} publish"),
                vec![node("CONSUMER", &format!("{topic} receive"), vec![])],
            )],
        ));
    }
    for (id, topic, batch, fd) in inflight.into_iter().rev() {
        push('R', "fd:310", kafka_produce_res_v3(id, topic, 0), None);
        push('W', "fd:311", kafka_fetch_req_v4(id, "sub"), None);
        push('R', "fd:311", kafka_fetch_res_v4(id, topic, &batch), None);
        push('W', &fd, b"HTTP/1.1 204 No Content\r\n\r\n".to_vec(), None);
    }
    spans.extend(dec.finish());
    SensorScenario {
        name: "concurrent_kafka",
        allowed_roots: vec!["SERVER"],
        spans,
        expected_trees,
    }
}
pub fn scenario_multiplexed(base: u128, service: &str) -> SensorScenario {
    multiplexed(base, service, false)
}

pub fn scenario_compressed_tls(base: u128, service: &str) -> SensorScenario {
    multiplexed(base, service, true)
}

fn multiplexed(base: u128, service: &str, encrypted: bool) -> SensorScenario {
    fn smp(sid: u8, body: &[u8]) -> Vec<u8> {
        let mut p = vec![
            83,
            8,
            sid,
            0,
            (16 + body.len()) as u8,
            0,
            0,
            0,
            1,
            0,
            0,
            0,
            4,
            0,
            0,
            0,
        ];
        p.extend(body);
        p
    }
    let mut dec = LiveDecoder::new_auto(service.into(), "preload_plain".into(), false);
    let mut spans = vec![];
    let mut expected_trees = vec![];
    let mut ts = 0;
    let mut push = |dir, fd: &str, data: Vec<u8>, ctx| {
        ts += 1000;
        spans.extend(dec.push_parsed_line(line(dir, ts, base, fd, data, ctx)));
    };
    let mut records = vec![];
    let mut writes = vec![];
    let mut reads = vec![];
    let tds = if encrypted { "0x5444800000000031" } else { "0x5444000000000031" };
    for (id, method, topic, op) in [(1, "GET", "alpha", "SELECT"), (2, "POST", "beta", "RPC")] {
        let tid = if encrypted { format!("ddef{id:028x}") } else { format!("cdef{id:028x}") };
        let ctx = Some((tid.clone(), format!("c001{id:012x}"), 1));
        push(
            'R',
            &format!("fd:{id}"),
            format!("{method} /orders HTTP/1.1\r\nHost: local\r\n\r\n").into_bytes(),
            ctx.clone(),
        );
        let sql = if id == 1 {
            b"\x01\x01\0\x14\0\0\x01\0S\0E\0L\0E\0C\0T\0".as_slice()
        } else {
            b"\x03\x01\0\x08\0\0\x01\0"
        };
        push('W', tds, smp(id, sql), ctx.clone());
        let ksid = format!("c002{id:012x}");
        push(
            'W',
            "0x4b46000000000001",
            ksid.as_bytes().to_vec(),
            ctx.clone(),
        );
        let body: &[u8] = if encrypted && id == 2 { b"TEST_SECRET*" } else { b"TEST_SECRET" };
        let mut batch = kafka_record_batch_v2(b"", body, &format!("00-{tid}-{ksid}-01"));
        if id == 1 {
            records = batch;
            records[60] = 2;
        } else {
            batch[65] = 2;
            records.extend_from_slice(&batch[61..]);
        }
        let nsid = format!("c003{id:012x}");
        push(
            'W',
            "0x4e41000000000001",
            nsid.as_bytes().to_vec(),
            ctx.clone(),
        );
        let body = if encrypted { "abc" } else { "TEST_SECRET" };
        let custom = if encrypted && id == 2 { "X-Correlation: TEST_SECRET\r\n" } else { "" };
        let hdr = format!("NATS/1.0\r\n{custom}traceparent: 00-{tid}-{nsid}-01\r\n\r\n");
        writes.extend(
            format!(
                "HPUB {topic} {} {}\r\n{hdr}{body}\r\n",
                hdr.len(),
                hdr.len() + body.len()
            )
            .bytes(),
        );
        reads.extend(
            format!(
                "HMSG {topic} {id} {} {}\r\n{hdr}{body}\r\n",
                hdr.len(),
                hdr.len() + body.len()
            )
            .bytes(),
        );
        let mqtt = format!("0x4d3500000000000{id}");
        push('W', &mqtt, b"4\x06\0\x01q\0\x01\0".to_vec(), ctx);
        push('R', &mqtt, b"P\x02\0\x01".to_vec(), None);
        push('W', &mqtt, b"b\x02\0\x01".to_vec(), None);
        push('R', &mqtt, b"p\x02\0\x01".to_vec(), None);
        let pair = |name: &str| {
            node(
                "PRODUCER",
                &format!("{name} publish"),
                vec![node("CONSUMER", &format!("{name} receive"), vec![])],
            )
        };
        expected_trees.push(node(
            "SERVER",
            method,
            vec![
                pair("jobs"),
                pair(topic),
                node("CLIENT", op, vec![]),
                node("PRODUCER", "q publish", vec![]),
            ],
        ));
    }
    if encrypted {
        let compressed = zstd::bulk::compress(&records[61..], 1).unwrap();
        records.truncate(61);
        records[22] = 4;
        records.extend(compressed);
    }
    let batch_len = (records.len() - 12) as u32;
    records[8..12].copy_from_slice(&batch_len.to_be_bytes());
    push(
        'W',
        "fd:410",
        kafka_produce_req_v3(1, "pub", "jobs", &records),
        None,
    );
    push('R', "fd:410", kafka_produce_res_v3(1, "jobs", 0), None);
    push('W', "fd:411", kafka_fetch_req_v4(2, "sub"), None);
    push('R', "fd:411", kafka_fetch_res_v4(2, "jobs", &records), None);
    // PlaintextSink and CommonState can expose distinct connection keys.
    // The W3C IDs must correlate these deliveries independently of that key.
    let sink = if encrypted { "0x711000" } else { "fd:412" };
    let reader = if encrypted { "0x712000" } else { "fd:412" };
    push('W', sink, writes, None);
    push('R', reader, reads, None);
    for id in [2, 1] {
        push(
            'R',
            tds,
            smp(
                id,
                &[
                    4, 1, 0, 21, 0, 0, 1, 0, 253, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
                ],
            ),
            None,
        );
        push(
            'W',
            &format!("fd:{id}"),
            b"HTTP/1.1 204 No Content\r\n\r\n".to_vec(),
            None,
        );
    }
    spans.extend(dec.finish());
    SensorScenario {
        name: if encrypted { "compressed_tls" } else { "multiplexed" },
        allowed_roots: vec!["SERVER"],
        spans,
        expected_trees,
    }
}

/// Supply the SDK records separately, as they arrive from the native exporter.
/// Two identical paths: one covered by a native client, one uncovered.
pub fn scenario_native_otel(base: u128, service: &str) -> SensorScenario {
    let mut dec =
        LiveDecoder::new_auto(service.into(), "test".into(), false).with_native_otel(true);
    let tid = "ab".repeat(16);
    let root = "11".repeat(8);
    let reconcile = "22".repeat(8);
    let sdk = "33".repeat(8);
    let mut spans = vec![];
    // Actix attaches its SERVER span and awc injects a distinct CLIENT ID.
    // The local SDK context survives the split write only on its first piece.
    let server = "55".repeat(8);
    let client = "66".repeat(8);
    let sibling = "77".repeat(8);
    let binding = "88".repeat(8);
    // Two live inbound requests share both W3C IDs. Only one sends an
    // SDK-covered client request. Its sibling must remain visible.
    let inbound = format!("POST /get-quote HTTP/1.1\r\ntraceparent: 00-{tid}-{root}-01\r\n\r\n");
    dec.push_parsed_into(line('R', 0, base, "fd:82", inbound.clone().into_bytes(),
        Some((tid.clone(), sibling.clone(), 1))), &mut spans);
    for (ts, dir, fd, data, owner) in [
        (1, 'R', "fd:80", inbound, Some((tid.clone(), binding.clone(), 1))),
        (2, 'P', "fd:81", format!("POST /getquote HTTP/1.1\r\ntracepar{binding}"), Some((tid.clone(), server.clone(), 1))),
        (3, 'W', "fd:81", format!("ent: 00-{tid}-{client}-01\r\n\r\n"), None),
        (4, 'R', "fd:81", "HTTP/1.1 200 OK\r\n\r\n".into(), None),
        (5, 'W', "fd:80", "HTTP/1.1 500 Error\r\n\r\n".into(), None),
        (6, 'W', "fd:81", "POST /v1/logs HTTP/1.1\r\nContent-Type: application/x-protobuf\r\n\r\n".into(), None),
        (7, 'R', "fd:81", "HTTP/1.1 404 Not Found\r\n\r\n".into(), None),
    ] {
        dec.push_parsed_into(line(dir, ts, base, fd, data.into_bytes(), owner), &mut spans);
    }
    assert!(spans.is_empty());

    for (ts, parent, header) in [
        (
            10,
            sdk.clone(),
            format!("traceparent: 00-{tid}-{sdk}-01\r\n"),
        ),
        (30, reconcile.clone(), String::new()),
    ] {
        let request = format!(
            "PATCH /documents HTTP/1.1\r\n{header}Authorization: Bearer TEST_SECRET\r\n\r\n"
        );
        dec.push_parsed_into(
            line(
                'W',
                ts,
                base,
                "fd:5",
                request.into_bytes(),
                Some((tid.clone(), parent, 1)),
            ),
            &mut spans,
        );
        dec.push_parsed_into(
            line(
                'R',
                ts + 1,
                base,
                "fd:5",
                b"HTTP/1.1 403 Forbidden\r\n\r\n".to_vec(),
                None,
            ),
            &mut spans,
        );
    }
    let mut headers = vec![0x83];
    hpack_lit(
        &mut headers,
        ":path",
        "/opentelemetry.proto.collector.trace.v1.TraceService/Export",
    );
    hpack_lit(&mut headers, "content-type", "application/grpc");
    let mut req = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n".to_vec();
    req.extend(h2_frame(1, 5, 1, &headers));
    let mut resp = vec![0x88];
    hpack_lit(&mut resp, "grpc-status", "0");
    dec.push_parsed_into(line('W', 50, base, "fd:6", req, None), &mut spans);
    dec.push_parsed_into(
        line('R', 51, base, "fd:6", h2_frame(1, 5, 1, &resp), None),
        &mut spans,
    );
    dec.push_parsed_into(
        line('W', 15_000_052, base, "0x2", b"LOCK 15000000 0x9".to_vec(),
             Some((tid.clone(), reconcile.clone(), 1))),
        &mut spans,
    );
    // A real wait inside a nested SDK span must retain that exact owner.
    dec.push_parsed_into(
        line('W', 15_900_000, base, "0x3", b"LOCK 12000000 0xa".to_vec(),
             Some((tid.clone(), sdk.clone(), 1))),
        &mut spans,
    );
    // The pooled connection can carry another uninstrumented write after
    // returning from an SDK client span. It belongs to reconcile again.
    dec.push_parsed_into(
        line('W', 15_910_000, base, "fd:5",
             b"POST /events HTTP/1.1\r\nAuthorization: Bearer TEST_".to_vec(),
             Some((tid.clone(), reconcile.clone(), 1))),
        &mut spans,
    );
    dec.push_parsed_into(
        // A later poll can finish the frame without another TLS sample.
        line('W', 15_915_000, base, "fd:5",
             b"SECRET\r\nContent-Length: 0\r\n\r\n".to_vec(), None),
        &mut spans,
    );
    dec.push_parsed_into(
        line('R', 15_920_000, base, "fd:5",
             b"HTTP/1.1 201 Created\r\nContent-Length: 0\r\n\r\n".to_vec(), None),
        &mut spans,
    );
    // A later poll can reuse the same connection under a different native
    // owner. Neither TLS address nor connection identity is a span ID.
    let next = "44".repeat(8);
    dec.push_parsed_into(
        line('W', 15_930_000, base, "fd:5",
             b"PATCH /documents/next HTTP/1.1\r\nContent-Length: 0\r\n\r\n".to_vec(),
             Some((tid.clone(), next.clone(), 1))),
        &mut spans,
    );
    dec.push_parsed_into(
        line('R', 15_940_000, base, "fd:5", b"HTTP/1.1 409 Con".to_vec(), None),
        &mut spans,
    );
    dec.push_parsed_into(
        line('R', 15_945_000, base, "fd:5",
             b"flict\r\nContent-Length: 0\r\n\r\n".to_vec(), None),
        &mut spans,
    );
    dec.push_parsed_into(line('W', 15_950_000, base, "fd:82",
        b"HTTP/1.1 200 OK\r\n\r\n".to_vec(), None), &mut spans);
    spans.extend(dec.finish());
    assert_eq!(spans.len(), 6);
    assert_eq!(spans[5].span_id, sibling);
    assert_eq!(spans[5].parent_span_id.as_ref(), Some(&root));
    assert_eq!(spans[4].parent_span_id.as_ref(), Some(&next));
    assert_eq!(spans[3].parent_span_id.as_ref(), Some(&reconcile));
    assert_eq!(spans[2].parent_span_id.as_ref(), Some(&sdk));
    assert_eq!(spans[1].parent_span_id.as_ref(), Some(&reconcile));
    assert_eq!(spans[0].trace_id, tid);
    assert_eq!(spans[0].parent_span_id.as_ref(), Some(&reconcile));
    assert_eq!(spans[0].attributes["http.response.status_code"], 403);
    for (id, kind, name, parent) in [
        (root.clone(), "SERVER", "controller", None),
        (server.clone(), "SERVER", "native shipping", Some(root.clone())),
        (client, "CLIENT", "native quote", Some(server)),
        (next, "INTERNAL", "next reconcile", Some(root.clone())),
        (reconcile.clone(), "INTERNAL", "reconcile", Some(root)),
        (sdk, "CLIENT", "native PATCH", Some(reconcile)),
    ] {
        spans.push(SpanRecord {
            service_name: service.into(),
            trace_id: tid.clone(),
            span_id: id,
            parent_span_id: parent,
            trace_flags: 1,
            kind: kind.into(),
            name: name.into(),
            start_unix_ns: base as u64,
            duration_ns: 16_000_000,
            status: "UNSET".into(),
            outcome: None,
            attributes: Default::default(),
        });
    }
    SensorScenario {
        name: "native_otel",
        spans,
        allowed_roots: vec!["SERVER"],
        expected_trees: vec![node(
            "SERVER",
            "controller",
            vec![node("SERVER", "POST", vec![]),
                 node("SERVER", "native shipping", vec![node("CLIENT", "native quote", vec![])]),
                 node("INTERNAL", "next reconcile", vec![node("CLIENT", "PATCH", vec![])]), node(
                "INTERNAL",
                "reconcile",
                vec![
                    node("INTERNAL", "lock.contention", vec![]),
                    node("CLIENT", "native PATCH", vec![node("INTERNAL", "lock.contention", vec![])]),
                    node("CLIENT", "PATCH", vec![]),
                    node("CLIENT", "POST", vec![]),
                ],
            )],
        )],
    }
}

pub fn scenario_preload_otlp(base: u128, service: &str) -> SensorScenario {
    let mut scenario = scenario_databases_and_caches(base, service);
    scenario.name = "preload_otlp";
    scenario.spans = scenario.spans.iter().map(|record| {
        let span = SpanRecord::from_sensor(record).unwrap();
        assert_eq!(&span, record);
        span
    }).collect();
    scenario
}

pub fn scenario_env_sensors() -> SensorScenario {
    let mut config = agent_runner::config::AgentConfig::default();
    config.apply_env(|key| {
        (key == "RUST_AGENT_SENSORS").then(|| "enable:http,grpc;disable:mqtt,dns".into())
    }).unwrap();
    let sensors = config.sensors;
    let (mut scenario, inputs) = record_inputs(scenario_dns_ws_semantic);
    let mut decoder = LiveDecoder::new_auto("replay".into(), "preload_plain".into(), false)
        .with_sensors(sensors.http_server, sensors.http_client, sensors.traceparent_extract)
        .with_auxiliary(sensors.dns, sensors.memcached, sensors.rust_panic)
        .with_mqtt(sensors.mqtt);
    scenario.name = "env_sensors";
    scenario.expected_trees[0].children.retain(|child| !child.name.starts_with("DNS "));
    scenario.spans.clear();
    for input in inputs {
        decoder.push_parsed_into(input, &mut scenario.spans);
    }
    scenario.spans.extend(decoder.finish());
    scenario
}

pub fn scenario_mqtt_role(base: u128, producer: bool) -> SensorScenario {
    let mut cfg = agent_runner::config::AgentConfig::default();
    let setting = if producer { "disable:mqtt_consumer" } else { "disable:mqtt_producer" };
    cfg.apply_env(|key| (key == "RUST_AGENT_SENSORS").then(|| setting.into())).unwrap();
    let mut scenario = scenario_mqtt_tds(base, "role-filter");
    scenario.spans.retain(|span| cfg.sensors.allows_span(span));
    let message = if producer {
        node("PRODUCER", "orders publish", vec![])
    } else {
        node("CONSUMER", "orders receive", vec![])
    };
    scenario.expected_trees = vec![node("SERVER", "GET", vec![
        message, node("CLIENT", "SELECT", vec![]),
    ])];
    scenario
}

pub fn scenario_cli(base: u128, service: &str) -> SensorScenario {
    let root = agent_runner::stream::cli_root(service, base as u64);
    let mut dec = LiveDecoder::new_auto(service.into(), "preload_plain".into(), false)
        .with_cli_root(Some(&root));
    let mut spans = Vec::new();
    for (dir, ts, conn, bytes) in [
        ('W', 10_000, "0x3", "DNSR 1000 -3 api.example"),
        ('W', 20_000, "0x2", "LOCK 8000 0x7f002222"),
        ('W', 30_000, "fd:5", "POST /v1/responses HTTP/1.1\r\nAuthorization: TEST_SECRET\r\n"),
        ('W', 31_000, "fd:5", "\r\n"),
        ('R', 40_000, "fd:5", "HTTP/1.1 200 OK\r\n\r\n"),
    ] {
        spans.extend(dec.push_parsed_line(line(dir, ts, base, conn, bytes.as_bytes().to_vec(), None)));
    }
    spans.extend(dec.finish());
    spans.push(SpanRecord { duration_ns: 50_000, ..root });
    SensorScenario {
        name: "cli",
        allowed_roots: vec!["CLIENT"],
        expected_trees: vec![node("CLIENT", "cli.run", vec![
            node("CLIENT", "DNS api.example", vec![]),
            node("INTERNAL", "lock.contention", vec![]),
            node("CLIENT", "POST", vec![]),
        ])],
        spans,
    }
}

pub fn scenario_vaes_https(base: u128, service: &str) -> SensorScenario {
    let request = b"GET /secure HTTP/1.1\r\ntraceparent: 00-6ee3414110314519ac0b39b233e22974-7f618fd6cd9f4257-01\r\nAuthorization: TEST_SECRET\r\n\r\n";
    let response = b"HTTP/1.1 503 Service Unavailable\r\nContent-Length: 0\r\n\r\n";
    let mut spans = Vec::new();
    for (request_dir, response_dir) in [('W', 'R'), ('R', 'W')] {
        let mut decoder = LiveDecoder::new_auto(service.into(), "preload_rustls_trampoline".into(), true);
        // VAES observes the complete blocks. The record tail may finish in a separate AES call.
        for (dir, ts, key, payload) in [
            (request_dir, 1000, "0xa1", request.as_slice()),
            (response_dir, 2000, "0xa2", response.as_slice()),
        ] {
            let prefix = &payload[..payload.len() / 16 * 16];
            spans.extend(decoder.push_parsed_line(line(dir, ts, base, key, prefix.to_vec(), None)));
        }
        spans.extend(decoder.finish());
    }
    SensorScenario {
        name: "vaes_https",
        allowed_roots: vec!["CLIENT"],
        expected_trees: vec![node("CLIENT", "GET", vec![node("SERVER", "GET", vec![])])],
        spans,
    }
}

pub fn scenario_tls_records(base: u128, service: &str) -> SensorScenario {
    let root = agent_runner::stream::cli_root(service, base as u64);
    let mut dec = LiveDecoder::new_auto(service.into(), "static_memfd_cli".into(), false)
        .with_cli_root(Some(&root));
    let mut spans = Vec::new();
    let mut tick = 0;
    let mut record = |dir, tag: u8, socket, header: &[u8], size: u16| {
        let mut wire = vec![tag; 16];
        wire.extend_from_slice(&(size + 17).to_be_bytes());
        let mut block = vec![tag; 16];
        block.extend_from_slice(header);
        let mut parts = [(socket, wire), ("0x544c530000000000", block)];
        if dir == 'W' { parts.reverse(); }
        for (conn, payload) in parts {
            tick += 1000;
            spans.extend(dec.push_parsed_line(line(dir, tick, base, conn, payload, None)));
        }
    };
    let a = "0x544c570000000001";
    let b = "0x544c570000000002";
    record('W', 1, a, b"POST /api HTTP/1.1\r\nAuthorization: TEST_SECRET\r\n\r\n", 256);
    record('W', 2, b, b"GET /socket HTTP/1.1\r\nUpgrade: websocket\r\n\r\n", 256);
    record('R', 3, b, b"HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\n\r\n", 128);
    record('R', 4, a, b"HTTP/1.1 503 Service Unavailable\r\n\r\n", 64);
    record('W', 5, b, &[0x81, 0xfe, 0x80, 0, 1, 2, 3, 4], 16384);
    record('W', 6, b, b"TEST_SECRET", 16368);
    record('W', 7, b, b"TEST_SECRET", 24);
    record('R', 8, b, b"\x81\x20TEST_SECRET", 34);
    spans.extend(dec.finish());
    spans.push(SpanRecord { duration_ns: 20_000, ..root });
    SensorScenario {
        name: "tls_records",
        allowed_roots: vec!["CLIENT"],
        expected_trees: vec![node("CLIENT", "cli.run", vec![
            node("CLIENT", "POST", vec![]),
            node("CLIENT", "GET", vec![
                node("PRODUCER", "ws send /socket", vec![]),
                node("CONSUMER", "ws receive /socket", vec![]),
            ]),
        ])],
        spans,
    }
}

pub fn scenario_responses(base: u128, service: &str) -> SensorScenario {
    let root = agent_runner::stream::cli_root(service, base as u64);
    let mut dec = LiveDecoder::new_auto(service.into(), "test".into(), false)
        .with_cli_root(Some(&root));
    let mut spans = Vec::new();
    let mut send = |dir, ms, conn, bytes: &[u8]| {
        spans.extend(dec.push_parsed_line(line(dir, ms * 1_000_000u64, base, conn, bytes.to_vec(), None)));
    };
    send('W', 1, "0xa", b"POST /v1/responses HTTP/1.1\r\nAuthorization: TEST_SECRET\r\n\r\n{\"model\":\"gpt-test\",\"input\":\"TEST_SECRET\"}");
    send('R', 2, "0xa", b"HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\n\r\ndata: {\"type\":\"response.created\"}\n\n");
    send('W', 3, "0xb", b"GET /backend-api/codex/responses HTTP/1.1\r\nUpgrade: websocket\r\n\r\n");
    send('R', 4, "0xb", b"HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nSec-WebSocket-Extensions: permessage-deflate\r\n\r\n");
    let frame = |data: &str| {
        let mut codec = flate2::Compress::new(flate2::Compression::fast(), false);
        let mut buf = Vec::with_capacity(256);
        codec.compress_vec(data.as_bytes(), &mut buf, flate2::FlushCompress::Sync).unwrap();
        assert!(buf.ends_with(&[0, 0, 255, 255]));
        buf.truncate(buf.len() - 4);
        assert!(buf.len() < 126);
        [vec![0xc1, buf.len() as u8], buf].concat()
    };
    send('W', 5, "0xb", &frame(r#"{"type":"response.create","model":"test-ws","input":"TEST_SECRET"}"#));
    send('R', 6, "0xa", b"data: {\"type\":\"response.output_text.de");
    send('R', 7, "0xa", b"lta\",\"delta\":\"TEST_SECRET\"}\n\ndata: {\"type\":\"response.output_item.added\",\"item\":{\"type\":\"function_call\",\"name\":\"lookup\",\"call_id\":\"a\"}}\n\n");
    send('R', 8, "0xb", &frame(r#"{"type":"response.failed","response":{"error":{"message":"TEST_SECRET"}}}"#));
    send('R', 9, "0xa", br#"data: {"type":"response.completed","response":{"model":"gpt-test-1","usage":{"input_tokens":11,"output_tokens":4,"total_tokens":15},"output":[{"type":"function_call","name":"lookup","arguments":"TEST_SECRET","call_id":"a"}]}}

"#);
    // An SDK execution span is independent of the model asking for the tool.
    let native = serde_json::json!({
        "service.name": service, "trace_id": root.trace_id, "parent_span_id": root.span_id,
        "span_id": "0112233445566778", "name": "execute_tool lookup", "kind": "INTERNAL",
        "start_unix_ns": base as u64 + 9_000_000, "duration_ns": 10_000, "status": "UNSET",
        "attributes": {"genai.provider.name": "openai", "gen_ai.operation.name": "execute_tool",
            "gen_ai.tool.name": "lookup", "gen_ai.tool.call.arguments": "TEST_SECRET"}
    });
    spans.extend(dec.push_line(base, &format!("SPAN {native}")));
    spans.extend(dec.finish());
    spans.push(SpanRecord { duration_ns: 10_000_000, ..root });
    SensorScenario {
        name: "responses",
        allowed_roots: vec!["CLIENT"],
        expected_trees: vec![node("CLIENT", "cli.run", vec![
            node("INTERNAL", "execute_tool lookup", vec![]),
            node("CLIENT", "POST", vec![node("CLIENT", "responses gpt-test", vec![
                node("INTERNAL", "tool.call lookup", vec![]),
            ])]),
            node("CLIENT", "GET", vec![
                node("PRODUCER", "ws send /backend-api/codex/responses", vec![]),
                node("CONSUMER", "ws receive /backend-api/codex/responses", vec![]),
                node("CLIENT", "responses test-ws", vec![]),
            ]),
        ])],
        spans,
    }
}

pub fn scenario_commands(base: u128, service: &str) -> SensorScenario {
    let root = agent_runner::stream::cli_root(service, base as u64);
    let mut dec = LiveDecoder::new_auto(service.into(), "test".into(), false)
        .with_cli_root(Some(&root));
    let mut spans = Vec::new();
    for (dir, ts, bytes) in [
        ('W', 1, "POST /v1/responses HTTP/1.1\r\n\r\n{\"model\":\"test\"}"),
        ('R', 2, "HTTP/1.1 200 OK\r\n\r\ndata: {\"type\":\"response.created\"}\n\n"),
        ('R', 3, r#"data: {"type":"response.completed","response":{"output":[{"type":"function_call","name":"exec_command","call_id":"c1","arguments":"{\"cmd\":\"echo TEST_SECRET\"}"},{"type":"custom_tool_call","name":"exec","call_id":"c2","input":"text(await tools.exec_command({\"cmd\":\"exit 7\"}))"}]}}

"#),
    ] {
        spans.extend(dec.push_parsed_line(line(dir, ts, base, "a", bytes.as_bytes().to_vec(), None)));
    }
    let mut events = agent_runner::decoders::responses::commands::Commands::default();
    events.started(11, base as u64 + 4_000_000, "exit 7");
    events.started(12, base as u64 + 5_000_000, "echo TEST_SECRET");
    events.exited(12, base as u64 + 6_000_000, Some(0));
    events.exited(11, base as u64 + 8_000_000, Some(7 << 8));
    dec.set_commands(events, &root, base as u64 + 9_000_000);
    spans.extend(dec.finish());
    spans.push(SpanRecord { duration_ns: 10_000_000, ..root });
    SensorScenario {
        name: "commands",
        allowed_roots: vec!["CLIENT"],
        expected_trees: vec![node("CLIENT", "cli.run", vec![
            node("CLIENT", "POST", vec![node("CLIENT", "responses test", vec![
                node("INTERNAL", "tool.call exec_command", vec![node("INTERNAL", "command.exec", vec![])]),
                node("INTERNAL", "tool.call exec", vec![node("INTERNAL", "command.exec", vec![])]),
            ])]),
        ])],
        spans,
    }
}

pub fn scenario_chat(base: u128, service: &str) -> SensorScenario {
    let root = agent_runner::stream::cli_root(service, base as u64);
    let mut dec = LiveDecoder::new_auto(service.into(), "test".into(), true)
        .with_cli_root(Some(&root));
    let mut spans = Vec::new();
    for (dir, ms, conn, bytes) in [
        ('W', 1, "0x9", "SQLI 500 101 SELECT * FROM local_cache"),
        ('W', 1, "fd:6", "GET /v1/models HTTP/1.1\r\n\r\n"),
        ('W', 2, "fd:5", "POST /v1/chat/completions HTTP/1.1\r\nAuthorization: TEST_SECRET\r\n\r\n{\"model\":\"gpt-test\"}"),
        ('R', 3, "fd:5", "HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\n\r\ndata: {\"cho"),
        ('R', 4, "fd:5", r#"ices":[{"delta":{"content":"TEST_SECRET","tool_calls":[{"index":0,"function":{"name":"shell","arguments":"{\"command\":\"echo "}}]}}]}

"#),
        ('R', 5, "fd:5", r#"data: {"choices":[{"delta":{"tool_calls":[{"index":0,"function":{"arguments":"TEST_SECRET\"}"}}]},"finish_reason":"tool_calls"}]}

data: {"model":"gpt-reported","choices":[],"usage":{"prompt_tokens":14,"completion_tokens":5,"total_tokens":19}}

data: [DO"#),
        ('R', 6, "fd:5", "NE]\n\n"),
        ('R', 7, "fd:6", "HTTP/1.1 200 OK\r\n\r\n"),
    ] {
        spans.extend(dec.push_parsed_line(line(dir, ms * 1_000_000u64, base, conn, bytes.as_bytes().to_vec(), None)));
    }
    let mut events = agent_runner::decoders::responses::commands::Commands::default();
    events.started(123, base as u64 + 7_000_000, "echo TEST_SECRET");
    events.exited(123, base as u64 + 9_000_000, Some(7 << 8));
    dec.set_commands(events, &root, base as u64 + 10_000_000);
    spans.extend(dec.finish());
    spans.push(SpanRecord { duration_ns: 10_000_000, ..root });
    SensorScenario {
        name: "chat_completions",
        allowed_roots: vec!["CLIENT"],
        expected_trees: vec![node("CLIENT", "cli.run", vec![
            node("CLIENT", "SELECT local_cache", vec![]),
            node("CLIENT", "GET", vec![]),
            node("CLIENT", "POST", vec![node("CLIENT", "chat gpt-test", vec![
                node("INTERNAL", "tool.call shell", vec![node("INTERNAL", "command.exec", vec![])]),
            ])]),
        ])],
        spans,
    }
}

pub fn scenario_relay(base: u128, service: &str) -> SensorScenario {
    let mut dec = LiveDecoder::new_auto(service.into(), "test".into(), false);
    let mut spans = Vec::new();
    let request = "POST /v1/chat/completions HTTP/1.1\r\nContent-Type: application/json\r\n\r\n";
    let response = "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n\r\n";
    for (dir, ms, conn, bytes) in [
        ('R', 1, "fd:1", request),
        ('R', 2, "fd:1", r#"{"model":"proxy:lab","messages":[{"role":"user","content":"TEST_SECRET"}]}"#),
        ('W', 3, "fd:2", request),
        ('W', 4, "fd:2", r#"{"model":"lab","messages":[{"role":"user","#),
        ('W', 5, "fd:2", r#""content":"TEST_SECRET"}]}"#),
        ('R', 6, "fd:2", response),
        ('R', 7, "fd:2", r#"{"object":"chat.completion","model":"lab","choices":[{"message":{"tool_calls":[{"id":"c","type":"function","function":{"name":"shell","arguments":"{}"}}]},"finish_reason":"tool_calls"}]}"#),
        ('W', 8, "fd:1", response),
    ] {
        spans.extend(dec.push_parsed_line(line(
            dir, ms * 1_000_000u64, base, conn, bytes.as_bytes().to_vec(), None,
        )));
    }
    spans.extend(dec.finish());
    let tool = node("INTERNAL", "tool.call shell", vec![]);
    let chat = node("CLIENT", "chat lab", vec![tool]);
    let client = node("CLIENT", "POST", vec![chat]);
    SensorScenario {
        name: "chat_relay",
        allowed_roots: vec!["SERVER"],
        expected_trees: vec![node("SERVER", "POST", vec![client])],
        spans,
    }
}

pub fn scenario_codex(base: u128, service: &str) -> SensorScenario {
    let mut decoder = agent_runner::codex::Rollout::new(true).with_tools(true);
    let mut spans = Vec::new();
    for row in [
        serde_json::json!({"timestamp":"2026-12-18T19:26:16.900Z","type":"session_meta","payload":{"model_provider":"openai","creator_account_id":"TEST_SECRET"}}),
    ] {
        decoder.push(format!("{row}\n").as_bytes(), service, 0, |batch| spans.extend(batch));
    }
    for (ms, event, item) in [
        (0, "task_started", ""),
        (10, "item_completed", "UserMessage"),
        (20, "item_completed", "Extension"),
        (30, "item_completed", "AgentMessage"),
        (40, "task_complete", ""),
    ] {
        if event == "task_complete" {
            for (id, input) in [("turn", 5), ("turn", 13), ("wrong-turn", 999)] {
                let row = serde_json::json!({
                    "timestamp":"2026-12-18T19:26:17.035Z","type":"token_usage_record",
                    "payload":{"turn_id":id,"response_id":"resp_recorded","model":"test-model",
                        "turn_token_usage":{"input_tokens":input,"output_tokens":4,"cached_input_tokens":3,
                            "cache_write_input_tokens":2,"reasoning_output_tokens":1,"total_tokens":input+4},
                        "thread_token_usage":{"input_tokens":99999},"account_id":"TEST_SECRET"}
                });
                decoder.push(format!("{row}\n").as_bytes(), service, 0, |batch| spans.extend(batch));
            }
        }
        let row = serde_json::json!({
            "timestamp": format!("2026-12-18T19:26:17.{ms:03}Z"),
            "type": "event_msg",
            "payload": {"type": event, "turn_id": "turn", "thread_id": "thread", "time_to_first_token_ms": 24,
                "item": {"type": item, "kind": "web.search", "phase": "final_answer",
                    "action": {"type":"search","query":"weather London","token":"TEST_SECRET"},
                    "results": [{"snippet":"Cloudy"}],
                    "content": [{"type":"text", "text": match item {
                        "UserMessage" => "Weather?",
                        "AgentMessage" => "Cloudy",
                        _ => "TEST_SECRET",
                    }}]}}
        });
        decoder.push(format!("{row}\n").as_bytes(), service, 0, |batch| spans.extend(batch));
    }
    for span in &mut spans {
        span.start_unix_ns = base as u64 + (span.start_unix_ns - 1_797_621_977_000_000_000);
    }
    SensorScenario {
        name: "codex_turn",
        allowed_roots: vec!["CLIENT"],
        expected_trees: vec![node("CLIENT", "invoke_agent Codex", vec![
            node("INTERNAL", "chat.request", vec![]),
            node("INTERNAL", "execute_tool web.search", vec![]),
            node("INTERNAL", "chat.response", vec![]),
        ])],
        spans,
    }
}
