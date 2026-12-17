use super::Decoder;
use crate::decoders::test_support::{event, id};

#[test]
fn tds_split_error_and_drain() {
    let rpc = b"\x03\x01\0\x0e\0\0\x01\0SECRET";
    let reply = [
        4, 1, 0, 28, 0, 0, 1, 0, 170, 4, 0, 198, 31, 0, 0, 253, 2, 0, 0, 0, 0, 0, 0, 0, 0, 0,
        0, 0,
    ];
    for i in 0..=reply.len() {
        let mut d = Decoder::new("test".into());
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
fn smp_split_close_and_crash() {
    let mut frame = vec![83, 8, 7, 0, 30, 0, 0, 0, 1, 0, 0, 0, 4, 0, 0, 0];
    frame.extend(b"\x03\x01\0\x0e\0\0\x01\0SECRET");
    for i in 0..=frame.len() {
        let mut d = Decoder::new("test".into());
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
