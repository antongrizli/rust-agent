//! Active loopback check for experiments/pair/secure. This client only reports
//! responses to its own GETs. No request or response from another client is used.
use crate::{
    http1::Line,
    http2::parse_traceparent,
    http3::{Http3Decoder, decode_qpack_block, read_quic_varint},
};
use serde_json::json;
use span_export::SpanRecord;

#[cfg(feature = "quinn-probe")]
mod client;
#[cfg(feature = "quinn-probe")]
pub use client::run;

pub struct ProbeRequest {
    wire: Vec<u8>,
    trace: String,
    span: String,
}

impl ProbeRequest {
    /// Require one complete GET with an explicit identity. No DATA or trailers.
    pub fn parse(wire: Vec<u8>) -> Result<Self, &'static str> {
        let mut i = 0;
        if wire.len() > 4096
            || read_quic_varint(&wire, &mut i) != Some(1)
            || read_quic_varint(&wire, &mut i) != Some((wire.len() - i) as u64)
        {
            return Err("expected one complete HTTP/3 HEADERS frame");
        }
        let fields = decode_qpack_block(&wire[i..]).ok_or("invalid QPACK request")?;
        let get = |name| fields.iter().find(|f| f.0 == name).map(|f| f.1.as_str());
        if fields.len() != 5
            || get(":method") != Some("GET")
            || get(":scheme") != Some("https")
            || get(":authority") != Some("localhost")
            || !get(":path").is_some_and(|s| s.starts_with('/'))
        {
            return Err("expected a local secure GET");
        }
        let (trace, span, _) = get("traceparent")
            .filter(|s| s.len() == 55)
            .and_then(parse_traceparent)
            .ok_or("invalid probe traceparent")?;
        Ok(Self { wire, trace, span })
    }

    /// Each exchange owns its connection and the first bidirectional stream.
    /// The caller has already reassembled the response through EOF.
    pub fn complete(
        self,
        service: &str,
        wall_ns: u128,
        elapsed_ns: u64,
        reply: Vec<u8>,
    ) -> Result<SpanRecord, &'static str> {
        if !matches!(reply.as_slice(), [1, 3, 0, 0, 0xc0..=0xfe]) {
            return Err("expected a five-byte static-QPACK response");
        }
        let mut dec = Http3Decoder::new(service.into(), "quinn_active_probe".into());
        let connection = dec.open_connection();
        let mut spans = Vec::new();
        for (dir, ts, payload) in [('W', 0, self.wire), ('R', elapsed_ns, reply)] {
            let line = Line {
                dir,
                ts,
                wall_ns: wall_ns + u128::from(ts),
                payload,
                conn: String::new(),
                parent_ctx: None,
            };
            // Only spans with the prevalidated W3C IDs are accepted.
            dec.process_stream_chunk(connection, 0, 0, &line, &mut spans, &mut |_| String::new());
        }
        let mut span = spans.pop().ok_or("missing final HTTP/3 status")?;
        if !spans.is_empty()
            || span.kind != "CLIENT"
            || span.trace_id != self.trace
            || span.span_id != self.span
            || span.parent_span_id.is_some()
            || !span.attributes.contains_key("http.response.status_code")
        {
            return Err("unexpected probe identity or response");
        }
        span.attributes
            .insert("user_agent.synthetic.type".into(), json!("test"));
        Ok(span)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    fn get() -> Vec<u8> {
        let mut wire =
            b"\x01\x40\0\0\0\xd1\xd7\x51\x02/a\x50\x09localhost\x27\x04traceparent\x37".to_vec();
        wire.extend(b"00-11111111111111111111111111111111-2222222222222222-01");
        wire[2] = (wire.len() - 3) as u8;
        wire
    }

    #[test]
    fn only_a_complete_local_get_with_valid_context() {
        let wire = get();
        for n in 0..wire.len() {
            assert!(ProbeRequest::parse(wire[..n].to_vec()).is_err());
        }
        for i in [0, 2, 5, 6, 8, 14, wire.len() - 1] {
            let mut bad = wire.clone();
            bad[i] = 0xff;
            assert!(ProbeRequest::parse(bad).is_err());
        }
        let mut extra = wire;
        extra.extend(b"TEST_SECRET");
        assert!(ProbeRequest::parse(extra).is_err());
    }

    #[test]
    fn only_final_headers_complete_an_exchange() {
        let complete = |b| {
            ProbeRequest::parse(get())
                .unwrap()
                .complete("probe", 10, 9, b)
        };
        let mut reply = vec![1, 3, 0, 0, 0xd9];
        for n in 0..reply.len() {
            assert!(complete(reply[..n].to_vec()).is_err());
        }
        for (idx, status) in [(0xd9, 200), (0xda, 304), (0xdb, 404), (0xdc, 503)] {
            reply[4] = idx;
            let span = complete(reply.clone()).unwrap();
            assert_eq!(span.attributes["http.response.status_code"], status);
            assert_eq!(span.duration_ns, 9);
        }
        for bad in [
            vec![1, 3, 0, 0, 0xd8],
            vec![1, 3, 0, 0, 0xd1],
            vec![0, 3, 0, 0, 0xd9],
            vec![1, 3, 0, 0, 0xd9, 0],
        ] {
            assert!(complete(bad).is_err());
        }
    }
}
