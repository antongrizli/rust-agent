use super::Decoder;
use crate::decoders::test_support::{event, id};

#[test]
fn mqtt_split_dup_and_drain() {
    let mut p = b"2\x80\x01\0\x01a\0\x01SECRET".to_vec();
    p.resize(131, 42);
    for i in 0..=p.len() {
        let mut d = Decoder::new("test".into());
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
    let mut d = Decoder::new("test".into());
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
fn mqtt5_qos2_properties_and_rejection() {
    let mut publish = b"4\x1a\0\x01a\0\x07\x0e\x26\0\x01k\0\x08SECRET_X".to_vec();
    // User property with a one-byte key and eight-byte value.
    publish.extend(b"SECRET");
    assert_eq!(publish.len(), 28);
    for i in 0..=publish.len() {
        let mut d = Decoder::new("test".into());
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
