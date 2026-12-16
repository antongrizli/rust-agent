//! Streaming wire-protocol decoders for `LiveDecoder`.

pub mod amqp;
pub mod cql;
pub mod dns;
pub mod http1;
pub mod http2;
pub mod http3;
pub mod kafka;
pub mod kafka_codec;
pub mod memcached;
pub mod mongodb;
pub mod mqtt;
pub mod mysql;
pub mod nats;
pub mod postgres;
pub mod redis;
pub mod runtime;
pub mod semantic;
pub mod sqlite;
pub mod tds;
pub mod tokio_events;
pub mod websocket;

/// Each delivery gets a distinct ID. A preload binding is single-use even
/// when a single socket read contains several messages for the same trace.
fn consumer_context(
    wire: Option<(String, String, u8)>,
    local: Option<&(String, String, u8)>,
    bound: &mut bool,
    next_id: &mut dyn FnMut(usize) -> String,
) -> (String, String, Option<String>, u8) {
    if let Some((trace, producer, flags)) = wire {
        let id = match local {
            Some((t, id, _)) if *bound && *t == trace && *id != producer => {
                *bound = false;
                id.clone()
            }
            _ => next_id(8),
        };
        (trace, id, Some(producer), flags)
    } else if let Some((trace, parent, flags)) = local {
        (trace.clone(), next_id(8), Some(parent.clone()), *flags)
    } else {
        (next_id(16), next_id(8), None, 1)
    }
}

#[test]
fn delivery_without_wire_context_is_a_child_of_the_active_task() {
    let local = ("a".repeat(32), "b".repeat(16), 0);
    let mut next = |n: usize| "c".repeat(2 * n);
    let (trace, id, parent, flags) = consumer_context(None, Some(&local), &mut false, &mut next);
    assert_eq!(trace, local.0);
    assert_ne!(id, local.1);
    assert_eq!(parent, Some(local.1));
    assert_eq!(flags, 0);
}

fn operation_span(
    service: &str,
    l: &http1::Line,
    kind: &str,
    name: String,
    next: &mut dyn FnMut(usize) -> String,
) -> span_export::SpanRecord {
    let (trace_id, parent_span_id, trace_flags) = match &l.parent_ctx {
        Some((t, s, f)) => (t.clone(), Some(s.clone()), *f),
        None => (next(16), None, 1),
    };
    span_export::SpanRecord {
        service_name: service.into(),
        trace_id,
        span_id: next(8),
        parent_span_id,
        trace_flags,
        kind: kind.into(),
        name,
        start_unix_ns: l.wall_ns as u64,
        duration_ns: 0,
        status: "UNSET".into(),
        outcome: Some("ok".into()),
        attributes: Default::default(),
    }
}

fn crashed(
    mut span: span_export::SpanRecord,
    start: u64,
    end: u64,
    signal: &str,
) -> span_export::SpanRecord {
    span.duration_ns = end.saturating_sub(start);
    span.status = "ERROR".into();
    span.outcome = Some("crash".into());
    span.attributes
        .insert("error.type".into(), "process_crash".into());
    span.attributes
        .insert("process.exit.signal".into(), signal.into());
    span
}

#[cfg(test)]
mod data_tests {
    use super::{http1::Line, mqtt, tds};
    fn event(dir: char, p: &[u8]) -> Line {
        Line {
            dir,
            ts: if dir == 'W' { 1 } else { 3 },
            wall_ns: 1,
            conn: "a".into(),
            payload: p.to_vec(),
            parent_ctx: None,
        }
    }
    fn id(n: usize) -> String {
        "1".repeat(n * 2)
    }
    #[test]
    fn mqtt_split_dup_and_drain() {
        let mut p = b"2\x80\x01\0\x01a\0\x01SECRET".to_vec();
        p.resize(131, 42);
        for i in 0..=p.len() {
            let mut d = mqtt::Decoder::new("test".into());
            let mut out = vec![];
            for part in [&p[..i], &p[i..]] {
                d.process(&event('W', part), &mut out, &mut id);
            }
            let mut dup = p.clone();
            dup[0] |= 8;
            d.process(&event('W', &dup), &mut out, &mut id);
            d.process(&event('R', &p), &mut out, &mut id);
            assert!(out.is_empty());
            d.process(&event('R', b"@\x02\0\x01"), &mut out, &mut id);
            assert_eq!(out.len(), 1);
            assert_eq!(out[0].name, "a publish");
            d.crash(5, "SIGTERM", &mut out, &mut id);
            assert_eq!(out.len(), 2);
            assert_eq!(out[1].status, "ERROR");
            assert!(!serde_json::to_string(&out).unwrap().contains("SECRET"));
        }
        let mut out = vec![];
        let mut d = mqtt::Decoder::new("test".into());
        for p in [
            b"0\x80\x80\x80\x80".as_slice(),
            b"0\x03\0\x01#",
            b"2\x05\0\x01a\0\0",
            b"0\x03\0",
        ] {
            d.process(&event('W', p), &mut out, &mut id);
        }
        d.crash(5, "SIGTERM", &mut out, &mut id);
        assert!(out.is_empty());
    }
    #[test]
    fn tds_split_error_and_drain() {
        let rpc = b"\x03\x01\0\x0e\0\0\x01\0SECRET";
        let reply = [
            4, 1, 0, 28, 0, 0, 1, 0, 170, 4, 0, 198, 31, 0, 0, 253, 2, 0, 0, 0, 0, 0, 0, 0, 0, 0,
            0, 0,
        ];
        for i in 0..=reply.len() {
            let mut d = tds::Decoder::new("test".into());
            let mut out = vec![];
            for part in [
                b"\x10\x01\0\x0e\0\0\x01\0SECRET".as_slice(),
                &[1, 1, 0, 7, 0, 0, 0, 0],
                &rpc[..i.min(14)],
                &rpc[i.min(14)..],
            ] {
                d.process(&event('W', part), &mut out, &mut id);
            }
            for part in [&reply[..i], &reply[i..]] {
                d.process(&event('R', part), &mut out, &mut id);
            }
            assert_eq!(out.len(), 1);
            assert_eq!(out[0].name, "RPC");
            assert_eq!(out[0].status, "ERROR");
            assert_eq!(out[0].attributes["db.response.status_code"], "8134");
            d.process(&event('W', rpc), &mut out, &mut id);
            d.crash(5, "SIGTERM", &mut out, &mut id);
            assert_eq!(out.len(), 2);
            assert_eq!(out[1].status, "ERROR");
            assert!(!serde_json::to_string(&out).unwrap().contains("SECRET"));
        }
    }
    #[test]
    fn mqtt5_qos2_properties_and_rejection() {
        let mut publish = b"4\x1a\0\x01a\0\x07\x0e\x26\0\x01k\0\x08SECRET_X".to_vec();
        // User property with a one-byte key and eight-byte value.
        publish.extend(b"SECRET");
        assert_eq!(publish.len(), 28);
        for i in 0..=publish.len() {
            let mut d = mqtt::Decoder::new("test".into());
            let mut out = vec![];
            let mut send = |dir, p: &[u8]| {
                let mut line = event(dir, p);
                line.conn = "0x4d35000000000001".into();
                d.process(&line, &mut out, &mut id);
                out.len()
            };
            send('W', &publish[..i]);
            assert_eq!(send('W', &publish[i..]), 0);
            assert_eq!(send('R', b"p\x02\0\x07"), 0);
            assert_eq!(send('R', b"P\x02\0\x07P\x02\0\x07"), 0);
            assert_eq!(send('W', b"b\x02\0\x07"), 0);
            assert_eq!(send('R', b"p\x02\0\x07"), 1);
            send('W', &publish);
            assert_eq!(send('R', b"P\x04\0\x07\x87\0"), 2);
            assert_eq!(out[0].attributes["messaging.message.body.size"], 6);
            assert_eq!(out[1].status, "ERROR");
            assert_eq!(out[1].attributes["messaging.mqtt.reason_code"], 135);
            assert!(!serde_json::to_string(&out).unwrap().contains("SECRET"));
        }
    }
    #[test]
    fn smp_split_close_and_crash() {
        let mut frame = vec![83, 8, 7, 0, 30, 0, 0, 0, 1, 0, 0, 0, 4, 0, 0, 0];
        frame.extend(b"\x03\x01\0\x0e\0\0\x01\0SECRET");
        for i in 0..=frame.len() {
            let mut d = tds::Decoder::new("test".into());
            let mut out = vec![];
            for p in [&frame[..i], &frame[i..]] {
                d.process(&event('W', p), &mut out, &mut id);
            }
            d.process(
                &event('W', &[83, 4, 7, 0, 16, 0, 0, 0, 1, 0, 0, 0, 4, 0, 0, 0]),
                &mut out,
                &mut id,
            );
            assert_eq!(out.len(), 1);
            assert_eq!(out[0].outcome.as_deref(), Some("session_closed"));
            d.process(&event('W', &frame), &mut out, &mut id);
            d.process(
                &event('R', &[83, 8, 7, 0, 255, 255, 255, 255]),
                &mut out,
                &mut id,
            );
            d.crash(10, "SIGTERM", &mut out, &mut id);
            assert_eq!(out.len(), 2);
            assert_eq!(out[1].attributes["db.mssql.mars.session_id"], "7");
            assert!(!serde_json::to_string(&out).unwrap().contains("SECRET"));
        }
    }
}
