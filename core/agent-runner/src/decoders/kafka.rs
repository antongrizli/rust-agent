//! Kafka binary wire-protocol decoder (`Produce` -> `PRODUCER`, `Fetch` -> `CONSUMER`)
//! with W3C `traceparent` extraction from RecordBatch v2 headers and async `parent_ctx`.
//! Never logs record keys, values, or arbitrary headers.

use crate::http1::Line;
use crate::http2::parse_traceparent;
use serde_json::json;
use span_export::SpanRecord;
use std::collections::{BTreeMap, HashMap};

const MAX_PENDING: usize = 4096;

enum PendingKafka {
    Produce {
        api_ver: i16,
        topic: String,
        client_id: Option<String>,
        body_size: usize,
        wall_ns: u128,
        ts: u64,
        wire_ctx: Option<(String, String, u8)>,
        parent_ctx: Option<(String, String, u8)>,
    },
    Fetch {
        api_ver: i16,
        client_id: Option<String>,
        wall_ns: u128,
        ts: u64,
    },
}

pub struct KafkaDecoder {
    service: String,
    source: String,
    pending: HashMap<(String, i32), PendingKafka>,
}

impl KafkaDecoder {
    pub fn new(service: String, source: String) -> Self {
        Self {
            service,
            source,
            pending: HashMap::new(),
        }
    }

    pub fn process(
        &mut self,
        l: &Line,
        out: &mut Vec<SpanRecord>,
        next_id: &mut dyn FnMut(usize) -> String,
    ) {
        if l.dir == 'W' && l.payload.starts_with(b"KFKC ") {
            let text = String::from_utf8_lossy(&l.payload[5..]);
            let mut parts = text.splitn(6, ' ');
            let Some(op) = parts.next() else { return };
            let Some(rc) = parts.next().and_then(|s| s.parse::<i32>().ok()) else { return };
            let Some(partition) = parts.next().and_then(|s| s.parse::<i32>().ok()) else { return };
            let Some(offset) = parts.next().and_then(|s| s.parse::<i64>().ok()) else { return };
            let Some(body_size) = parts.next().and_then(|s| s.parse::<usize>().ok()) else { return };
            let topic = parts.next().unwrap_or("").trim();
            if topic.is_empty() {
                return;
            }
            let (trace_id, span_id, parent_span_id, trace_flags) = match &l.parent_ctx {
                Some((t, p, f)) => (t.clone(), next_id(8), Some(p.clone()), *f),
                None => (next_id(16), next_id(8), None, 1),
            };
            let is_pub = op == "publish";
            let mut attributes = BTreeMap::new();
            attributes.insert("messaging.system".into(), json!("kafka"));
            attributes.insert("messaging.destination.name".into(), json!(topic));
            attributes.insert("messaging.operation.type".into(), json!(if is_pub { "publish" } else { "receive" }));
            attributes.insert("messaging.client.id".into(), json!("rdkafka"));
            attributes.insert("messaging.message.body.size".into(), json!(body_size));
            if partition >= 0 {
                attributes.insert("messaging.kafka.destination.partition".into(), json!(partition));
            }
            if offset >= 0 {
                attributes.insert("messaging.kafka.message.offset".into(), json!(offset));
            }
            attributes.insert("agent.messaging.source".into(), json!(self.source));
            attributes.insert("agent.messaging.driver".into(), json!("librdkafka"));
            let (status, outcome) = if rc != 0 {
                attributes.insert("error.type".into(), json!(format!("RDKAFKA_ERR_{rc}")));
                ("ERROR".into(), Some("error".into()))
            } else {
                ("UNSET".into(), Some("ok".into()))
            };
            out.push(SpanRecord {
                service_name: self.service.clone(),
                trace_id,
                span_id,
                parent_span_id,
                trace_flags,
                kind: if is_pub { "PRODUCER" } else { "CONSUMER" }.into(),
                name: format!("{topic} {}", if is_pub { "publish" } else { "receive" }),
                start_unix_ns: l.wall_ns as u64,
                duration_ns: 0,
                status,
                outcome,
                attributes,
            });
            return;
        }
        let buf = &l.payload;
        let mut pos = 0;
        while pos + 8 <= buf.len() {
            let size = u32::from_be_bytes([buf[pos], buf[pos + 1], buf[pos + 2], buf[pos + 3]]) as usize;
            if size < 4 || size > 16 * 1024 * 1024 {
                break;
            }
            let frame_start = pos + 4;
            let frame_end = frame_start.saturating_add(size).min(buf.len());
            let frame = &buf[frame_start..frame_end];
            if l.dir == 'W' {
                self.handle_request(l, frame, out, next_id);
            } else if l.dir == 'R' {
                self.handle_response(l, frame, out, next_id);
            }
            if frame_start.saturating_add(size) > buf.len() {
                break;
            }
            pos = frame_start + size;
        }
    }

    fn handle_request(
        &mut self,
        l: &Line,
        frame: &[u8],
        out: &mut Vec<SpanRecord>,
        next_id: &mut dyn FnMut(usize) -> String,
    ) {
        if frame.len() < 10 {
            return;
        }
        let api_key = i16::from_be_bytes([frame[0], frame[1]]);
        let api_ver = i16::from_be_bytes([frame[2], frame[3]]);
        let corr_id = i32::from_be_bytes([frame[4], frame[5], frame[6], frame[7]]);
        if corr_id < 0 || !(0..=16).contains(&api_ver) {
            return;
        }
        let mut i = 8;
        let client_id = read_nullable_string(frame, &mut i);
        let flexible = (api_key == 0 && api_ver >= 9) || (api_key == 1 && api_ver >= 12);
        if flexible && !skip_tagged_fields(frame, &mut i) {
            return;
        }

        match api_key {
            // Produce (API key 0)
            0 => {
                if api_ver >= 3 {
                    let _tx_id = if flexible {
                        read_compact_nullable_string(frame, &mut i)
                    } else {
                        read_nullable_string(frame, &mut i)
                    };
                }
                if i + 6 > frame.len() {
                    return;
                }
                let acks = i16::from_be_bytes([frame[i], frame[i + 1]]);
                i += 6; // acks(2) + timeout_ms(4)
                let Some(topic_count) = read_array_len(frame, &mut i, flexible) else { return };
                if topic_count == 0 {
                    return;
                }
                let Some(topic) = read_string_flex(frame, &mut i, flexible) else { return };
                let (wire_ctx, body_size) = extract_produce_batch_info(frame, &mut i, flexible);

                if acks == 0 {
                    // Fire-and-forget Produce has no broker response.
                    out.push(self.build_producer_span(
                        &topic,
                        client_id.as_deref(),
                        body_size,
                        l.wall_ns,
                        0,
                        0,
                        wire_ctx,
                        l.parent_ctx.as_ref(),
                        next_id,
                    ));
                    return;
                }
                if self.pending.len() >= MAX_PENDING {
                    self.pending.clear();
                }
                self.pending.insert(
                    (l.conn.clone(), corr_id),
                    PendingKafka::Produce {
                        api_ver,
                        topic,
                        client_id,
                        body_size,
                        wall_ns: l.wall_ns,
                        ts: l.ts,
                        wire_ctx,
                        parent_ctx: l.parent_ctx.clone(),
                    },
                );
            }
            // Fetch (API key 1)
            1 => {
                if self.pending.len() >= MAX_PENDING {
                    self.pending.clear();
                }
                self.pending.insert(
                    (l.conn.clone(), corr_id),
                    PendingKafka::Fetch {
                        api_ver,
                        client_id,
                        wall_ns: l.wall_ns,
                        ts: l.ts,
                    },
                );
            }
            _ => {}
        }
    }

    fn handle_response(
        &mut self,
        l: &Line,
        frame: &[u8],
        out: &mut Vec<SpanRecord>,
        next_id: &mut dyn FnMut(usize) -> String,
    ) {
        if frame.len() < 4 {
            return;
        }
        let corr_id = i32::from_be_bytes([frame[0], frame[1], frame[2], frame[3]]);
        let Some(p) = self.pending.remove(&(l.conn.clone(), corr_id)) else {
            return;
        };
        let mut i = 4;
        match p {
            PendingKafka::Produce {
                api_ver,
                topic,
                client_id,
                body_size,
                wall_ns,
                ts,
                wire_ctx,
                parent_ctx,
            } => {
                let flexible = api_ver >= 9;
                if flexible {
                    let _ = skip_tagged_fields(frame, &mut i);
                }
                let error_code = parse_produce_response_error(frame, i, flexible).unwrap_or(0);
                out.push(self.build_producer_span(
                    &topic,
                    client_id.as_deref(),
                    body_size,
                    wall_ns,
                    l.ts.saturating_sub(ts),
                    error_code,
                    wire_ctx,
                    parent_ctx.as_ref(),
                    next_id,
                ));
            }
            PendingKafka::Fetch {
                api_ver,
                client_id,
                wall_ns,
                ts,
            } => {
                let flexible = api_ver >= 12;
                if flexible {
                    let _ = skip_tagged_fields(frame, &mut i);
                }
                // FetchResponse header fields before topics array:
                // v1+: throttle_time_ms(4); v7+: error_code(2) + session_id(4)
                if api_ver >= 1 {
                    i = i.saturating_add(4);
                }
                if api_ver >= 7 {
                    i = i.saturating_add(6);
                }
                if let Some((topic, wire_ctx, body_size)) = parse_fetch_response_first_batch(frame, i, api_ver, flexible) {
                    let (trace_id, span_id, parent_span_id, trace_flags) = match (wire_ctx, &l.parent_ctx) {
                        (Some((t, s, f)), Some((in_t, in_s, _))) if in_t == &t => (t, in_s.clone(), Some(s), f),
                        (Some((t, s, f)), _) => (t, next_id(8), Some(s), f),
                        (None, Some((in_t, in_s, in_f))) => (in_t.clone(), in_s.clone(), None, *in_f),
                        (None, None) => (next_id(16), next_id(8), None, 1),
                    };
                    let mut attributes = BTreeMap::new();
                    attributes.insert("messaging.system".into(), json!("kafka"));
                    attributes.insert("messaging.destination.name".into(), json!(topic));
                    attributes.insert("messaging.operation.type".into(), json!("receive"));
                    if let Some(cid) = client_id.filter(|s| !s.is_empty()) {
                        attributes.insert("messaging.client.id".into(), json!(cid));
                    }
                    attributes.insert("messaging.message.body.size".into(), json!(body_size));
                    attributes.insert("agent.messaging.source".into(), json!(self.source));
                    out.push(SpanRecord {
                        service_name: self.service.clone(),
                        trace_id,
                        span_id,
                        parent_span_id,
                        trace_flags,
                        kind: "CONSUMER".into(),
                        name: format!("{topic} receive"),
                        start_unix_ns: wall_ns as u64,
                        duration_ns: l.ts.saturating_sub(ts),
                        status: "UNSET".into(),
                        outcome: Some("ok".into()),
                        attributes,
                    });
                }
            }
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn build_producer_span(
        &self,
        topic: &str,
        client_id: Option<&str>,
        body_size: usize,
        wall_ns: u128,
        duration_ns: u64,
        error_code: i16,
        wire_ctx: Option<(String, String, u8)>,
        parent_ctx: Option<&(String, String, u8)>,
        next_id: &mut dyn FnMut(usize) -> String,
    ) -> SpanRecord {
        let (trace_id, span_id, parent_span_id, trace_flags) = match (wire_ctx, parent_ctx) {
            (Some((t, s, f)), Some((pt, ps, _))) if pt == &t => (t, s, Some(ps.clone()), f),
            (Some((t, s, f)), _) => (t, s, None, f),
            (None, Some((pt, ps, pf))) => (pt.clone(), next_id(8), Some(ps.clone()), *pf),
            (None, None) => (next_id(16), next_id(8), None, 1),
        };
        let mut attributes = BTreeMap::new();
        attributes.insert("messaging.system".into(), json!("kafka"));
        attributes.insert("messaging.destination.name".into(), json!(topic));
        attributes.insert("messaging.operation.type".into(), json!("publish"));
        if let Some(cid) = client_id.filter(|s| !s.is_empty()) {
            attributes.insert("messaging.client.id".into(), json!(cid));
        }
        attributes.insert("messaging.message.body.size".into(), json!(body_size));
        attributes.insert("agent.messaging.source".into(), json!(self.source));
        let (status, outcome) = if error_code != 0 {
            attributes.insert("error.type".into(), json!(format!("KAFKA_ERROR_{error_code}")));
            ("ERROR".into(), Some("error".into()))
        } else {
            ("UNSET".into(), Some("ok".into()))
        };
        SpanRecord {
            service_name: self.service.clone(),
            trace_id,
            span_id,
            parent_span_id,
            trace_flags,
            kind: "PRODUCER".into(),
            name: format!("{topic} publish"),
            start_unix_ns: wall_ns as u64,
            duration_ns,
            status,
            outcome,
            attributes,
        }
    }
}

fn read_uvarint(buf: &[u8], i: &mut usize) -> Option<u64> {
    let mut val = 0u64;
    let mut shift = 0u32;
    while *i < buf.len() && shift < 64 {
        let b = buf[*i];
        *i += 1;
        val |= u64::from(b & 0x7f) << shift;
        if b & 0x80 == 0 {
            return Some(val);
        }
        shift += 7;
    }
    None
}

fn read_varint(buf: &[u8], i: &mut usize) -> Option<i64> {
    let u = read_uvarint(buf, i)?;
    Some(((u >> 1) as i64) ^ -((u & 1) as i64))
}

fn skip_tagged_fields(buf: &[u8], i: &mut usize) -> bool {
    let Some(count) = read_uvarint(buf, i) else { return false };
    for _ in 0..count.min(32) {
        if read_uvarint(buf, i).is_none() {
            return false;
        }
        let Some(len) = read_uvarint(buf, i) else { return false };
        let Some(next) = i.checked_add(len as usize) else { return false };
        if next > buf.len() {
            return false;
        }
        *i = next;
    }
    true
}

fn read_nullable_string(buf: &[u8], i: &mut usize) -> Option<String> {
    if *i + 2 > buf.len() {
        return None;
    }
    let n = i16::from_be_bytes([buf[*i], buf[*i + 1]]);
    *i += 2;
    if n < 0 {
        return None;
    }
    let n = n as usize;
    if *i + n > buf.len() {
        return None;
    }
    let s = std::str::from_utf8(&buf[*i..*i + n]).ok()?.to_owned();
    *i += n;
    Some(s)
}

fn read_compact_nullable_string(buf: &[u8], i: &mut usize) -> Option<String> {
    let n = read_uvarint(buf, i)? as usize;
    if n == 0 {
        return None;
    }
    let len = n - 1;
    if *i + len > buf.len() {
        return None;
    }
    let s = std::str::from_utf8(&buf[*i..*i + len]).ok()?.to_owned();
    *i += len;
    Some(s)
}

fn read_string_flex(buf: &[u8], i: &mut usize, flexible: bool) -> Option<String> {
    if flexible {
        read_compact_nullable_string(buf, i)
    } else {
        read_nullable_string(buf, i)
    }
}

fn read_array_len(buf: &[u8], i: &mut usize, flexible: bool) -> Option<usize> {
    if flexible {
        let n = read_uvarint(buf, i)? as usize;
        Some(n.saturating_sub(1))
    } else {
        if *i + 4 > buf.len() {
            return None;
        }
        let n = i32::from_be_bytes([buf[*i], buf[*i + 1], buf[*i + 2], buf[*i + 3]]);
        *i += 4;
        if n < 0 { Some(0) } else { Some(n as usize) }
    }
}

fn extract_produce_batch_info(
    frame: &[u8],
    i: &mut usize,
    flexible: bool,
) -> (Option<(String, String, u8)>, usize) {
    let Some(pcount) = read_array_len(frame, i, flexible) else {
        return (None, 0);
    };
    if pcount == 0 || *i + 4 > frame.len() {
        return (None, 0);
    }
    *i += 4; // partition index
    let batch_len = if flexible {
        read_uvarint(frame, i).map(|n| n.saturating_sub(1) as usize)
    } else if *i + 4 <= frame.len() {
        let n = i32::from_be_bytes([frame[*i], frame[*i + 1], frame[*i + 2], frame[*i + 3]]);
        *i += 4;
        if n > 0 { Some(n as usize) } else { Some(0) }
    } else {
        None
    };
    let Some(blen) = batch_len else {
        return (None, 0);
    };
    let end = i.saturating_add(blen).min(frame.len());
    let ctx = extract_traceparent_from_record_batch(&frame[*i..end]);
    (ctx, blen)
}

/// Extract W3C `traceparent` from the first record in a Kafka RecordBatch v2.
/// Never reads or logs record key or value bytes.
fn extract_traceparent_from_record_batch(batch: &[u8]) -> Option<(String, String, u8)> {
    // RecordBatch v2 fixed header is 61 bytes; magic byte at offset 16 must be 2.
    if batch.len() < 62 || batch[16] != 2 {
        return None;
    }
    // Compression bits (bits 0..2 of attributes at offset 21..23):
    // 0 = uncompressed, 1 = GZIP, 2 = Snappy, 3 = LZ4, 4 = ZSTD.
    let attrs = i16::from_be_bytes([batch[21], batch[22]]);
    let codec = attrs & 0x07;
    let rec_count = i32::from_be_bytes([batch[57], batch[58], batch[59], batch[60]]);
    if rec_count <= 0 {
        return None;
    }
    let decompressed;
    let records: &[u8] = if codec == 0 {
        &batch[61..]
    } else {
        decompressed = crate::decoders::kafka_codec::decompress_kafka_records(codec, &batch[61..])?;
        &decompressed
    };
    let mut i = 0;
    // Record: length(varint), attributes(1), timestampDelta(varint), offsetDelta(varint),
    // keyLength(varint), key, valueLength(varint), value, headersCount(varint), headers...
    let _rec_len = read_varint(records, &mut i)?;
    if i >= records.len() {
        return None;
    }
    i += 1; // record attributes
    let _ts_delta = read_varint(records, &mut i)?;
    let _off_delta = read_varint(records, &mut i)?;
    let key_len = read_varint(records, &mut i)?;
    if key_len > 0 {
        i = i.checked_add(key_len as usize)?;
    }
    if i > records.len() {
        return None;
    }
    let val_len = read_varint(records, &mut i)?;
    if val_len > 0 {
        i = i.checked_add(val_len as usize)?;
    }
    if i > records.len() {
        return None;
    }
    let hdr_count = read_varint(records, &mut i)?;
    for _ in 0..hdr_count.clamp(0, 64) {
        let klen = read_varint(records, &mut i)?;
        if klen < 0 || i + (klen as usize) > records.len() {
            return None;
        }
        let k = std::str::from_utf8(&records[i..i + klen as usize]).ok()?;
        i += klen as usize;
        let vlen = read_varint(records, &mut i)?;
        if vlen < 0 {
            continue;
        }
        let vlen = vlen as usize;
        if i + vlen > records.len() {
            return None;
        }
        if k.eq_ignore_ascii_case("traceparent")
            && let Ok(v) = std::str::from_utf8(&records[i..i + vlen])
            && let Some(ctx) = parse_traceparent(v)
        {
            return Some(ctx);
        }
        i += vlen;
    }
    None
}

fn parse_produce_response_error(frame: &[u8], mut i: usize, flexible: bool) -> Option<i16> {
    let tcount = read_array_len(frame, &mut i, flexible)?;
    if tcount == 0 {
        return None;
    }
    let _topic = read_string_flex(frame, &mut i, flexible)?;
    let pcount = read_array_len(frame, &mut i, flexible)?;
    if pcount == 0 || i + 6 > frame.len() {
        return None;
    }
    // partition(4) + error_code(2)
    Some(i16::from_be_bytes([frame[i + 4], frame[i + 5]]))
}

fn parse_fetch_response_first_batch(
    frame: &[u8],
    mut i: usize,
    api_ver: i16,
    flexible: bool,
) -> Option<(String, Option<(String, String, u8)>, usize)> {
    let tcount = read_array_len(frame, &mut i, flexible)?;
    if tcount == 0 {
        return None;
    }
    let topic = read_string_flex(frame, &mut i, flexible)?;
    let pcount = read_array_len(frame, &mut i, flexible)?;
    if pcount == 0 {
        return None;
    }
    // Partition header before records:
    // partition(4) + error_code(2) + high_watermark(8) = 14
    // v4+: last_stable_offset(8); v5+: log_start_offset(8)
    // v4+: aborted_transactions array; v11+: preferred_read_replica(4)
    if i + 14 > frame.len() {
        return None;
    }
    i += 14;
    if api_ver >= 4 {
        i = i.checked_add(8)?;
    }
    if api_ver >= 5 {
        i = i.checked_add(8)?;
    }
    if api_ver >= 4 {
        let aborted = read_array_len(frame, &mut i, flexible)?;
        // Each aborted tx: producer_id(8) + first_offset(8) (+ tagged fields if flexible)
        for _ in 0..aborted.min(64) {
            i = i.checked_add(16)?;
            if flexible && !skip_tagged_fields(frame, &mut i) {
                return None;
            }
        }
    }
    if api_ver >= 11 {
        i = i.checked_add(4)?;
    }
    let blen = if flexible {
        read_uvarint(frame, &mut i)?.saturating_sub(1) as usize
    } else {
        if i + 4 > frame.len() {
            return None;
        }
        let n = i32::from_be_bytes([frame[i], frame[i + 1], frame[i + 2], frame[i + 3]]);
        i += 4;
        if n <= 0 {
            return None;
        }
        n as usize
    };
    if blen == 0 || i >= frame.len() {
        return None;
    }
    let end = i.saturating_add(blen).min(frame.len());
    let ctx = extract_traceparent_from_record_batch(&frame[i..end]);
    Some((topic, ctx, blen))
}

#[cfg(test)]
mod tests {
    use super::*;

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

    fn record_batch_v2(key: &[u8], val: &[u8], tp: &str) -> Vec<u8> {
        let mut rec = Vec::new();
        rec.push(0); // attributes
        put_varint(&mut rec, 0); // ts delta
        put_varint(&mut rec, 0); // offset delta
        put_varint(&mut rec, key.len() as i64);
        rec.extend_from_slice(key);
        put_varint(&mut rec, val.len() as i64);
        rec.extend_from_slice(val);
        put_varint(&mut rec, 1); // 1 header
        put_varint(&mut rec, "traceparent".len() as i64);
        rec.extend_from_slice(b"traceparent");
        put_varint(&mut rec, tp.len() as i64);
        rec.extend_from_slice(tp.as_bytes());

        let mut rec_framed = Vec::new();
        put_varint(&mut rec_framed, rec.len() as i64);
        rec_framed.extend_from_slice(&rec);

        let mut batch = vec![0u8; 61];
        batch[16] = 2; // magic = 2
        batch[57..61].copy_from_slice(&1i32.to_be_bytes()); // 1 record
        batch.extend_from_slice(&rec_framed);
        batch
    }

    fn frame_kafka(body: &[u8]) -> Vec<u8> {
        let mut out = (body.len() as u32).to_be_bytes().to_vec();
        out.extend_from_slice(body);
        out
    }

    #[test]
    fn correlates_kafka_produce_and_fetch_without_leaking_payload() {
        let mut dec = KafkaDecoder::new("orders-svc".into(), "preload_plain_kafka".into());
        let mut seq = 0u64;
        let mut next_id = |n: usize| { seq += 1; format!("{:0w$x}", seq, w = n * 2) };

        let tid = "4bf92f3577b34da6a3ce929d0e0e4736";
        let srv_sid = "1111111111111111";
        let pub_sid = "2222222222222222";
        let tp = format!("00-{tid}-{pub_sid}-01");
        let batch = record_batch_v2(b"SECRET_KEY", b"SECRET_KAFKA_VALUE", &tp);

        // Produce v7 request (corr_id = 42)
        let mut req = Vec::new();
        req.extend_from_slice(&0i16.to_be_bytes()); // api_key = Produce
        req.extend_from_slice(&7i16.to_be_bytes()); // api_ver = 7
        req.extend_from_slice(&42i32.to_be_bytes());
        req.extend_from_slice(&7i16.to_be_bytes());
        req.extend_from_slice(b"rdkafka");
        req.extend_from_slice(&(-1i16).to_be_bytes()); // null transactional_id
        req.extend_from_slice(&1i16.to_be_bytes()); // acks = 1
        req.extend_from_slice(&5000i32.to_be_bytes()); // timeout
        req.extend_from_slice(&1i32.to_be_bytes()); // 1 topic
        req.extend_from_slice(&14i16.to_be_bytes());
        req.extend_from_slice(b"orders.created");
        req.extend_from_slice(&1i32.to_be_bytes()); // 1 partition
        req.extend_from_slice(&0i32.to_be_bytes()); // partition 0
        req.extend_from_slice(&(batch.len() as i32).to_be_bytes());
        req.extend_from_slice(&batch);

        // ProduceResponse v7 (error_code = 0)
        let mut resp = Vec::new();
        resp.extend_from_slice(&42i32.to_be_bytes());
        resp.extend_from_slice(&1i32.to_be_bytes());
        resp.extend_from_slice(&14i16.to_be_bytes());
        resp.extend_from_slice(b"orders.created");
        resp.extend_from_slice(&1i32.to_be_bytes());
        resp.extend_from_slice(&0i32.to_be_bytes()); // partition 0
        resp.extend_from_slice(&0i16.to_be_bytes()); // error_code 0

        let mut spans = vec![];
        dec.process(
            &Line {
                dir: 'W', ts: 100, conn: "fd:7".into(), payload: frame_kafka(&req), wall_ns: 100,
                parent_ctx: Some((tid.into(), srv_sid.into(), 1)),
            },
            &mut spans,
            &mut next_id,
        );
        dec.process(
            &Line {
                dir: 'R', ts: 150, conn: "fd:7".into(), payload: frame_kafka(&resp), wall_ns: 150,
                parent_ctx: None,
            },
            &mut spans,
            &mut next_id,
        );

        // Fetch v7 request + response (corr_id = 43)
        let mut freq = Vec::new();
        freq.extend_from_slice(&1i16.to_be_bytes()); // api_key = Fetch
        freq.extend_from_slice(&7i16.to_be_bytes()); // api_ver = 7
        freq.extend_from_slice(&43i32.to_be_bytes());
        freq.extend_from_slice(&7i16.to_be_bytes());
        freq.extend_from_slice(b"rdkafka");

        let mut fresp = Vec::new();
        fresp.extend_from_slice(&43i32.to_be_bytes());
        fresp.extend_from_slice(&0i32.to_be_bytes()); // throttle_time_ms
        fresp.extend_from_slice(&0i16.to_be_bytes()); // error_code
        fresp.extend_from_slice(&0i32.to_be_bytes()); // session_id
        fresp.extend_from_slice(&1i32.to_be_bytes()); // 1 topic
        fresp.extend_from_slice(&14i16.to_be_bytes());
        fresp.extend_from_slice(b"orders.created");
        fresp.extend_from_slice(&1i32.to_be_bytes()); // 1 partition
        fresp.extend_from_slice(&0i32.to_be_bytes()); // partition 0
        fresp.extend_from_slice(&0i16.to_be_bytes()); // error_code
        fresp.extend_from_slice(&10i64.to_be_bytes()); // high_watermark
        fresp.extend_from_slice(&10i64.to_be_bytes()); // last_stable_offset
        fresp.extend_from_slice(&0i64.to_be_bytes()); // log_start_offset
        fresp.extend_from_slice(&0i32.to_be_bytes()); // 0 aborted tx
        fresp.extend_from_slice(&(batch.len() as i32).to_be_bytes());
        fresp.extend_from_slice(&batch);

        dec.process(
            &Line {
                dir: 'W', ts: 200, conn: "fd:8".into(), payload: frame_kafka(&freq), wall_ns: 200,
                parent_ctx: None,
            },
            &mut spans,
            &mut next_id,
        );
        dec.process(
            &Line {
                dir: 'R', ts: 260, conn: "fd:8".into(), payload: frame_kafka(&fresp), wall_ns: 260,
                parent_ctx: None,
            },
            &mut spans,
            &mut next_id,
        );

        assert_eq!(spans.len(), 2);
        let p = &spans[0];
        let c = &spans[1];
        assert_eq!(p.kind, "PRODUCER");
        assert_eq!(p.name, "orders.created publish");
        assert_eq!(p.trace_id, tid);
        assert_eq!(p.span_id, pub_sid);
        assert_eq!(p.parent_span_id.as_deref(), Some(srv_sid));
        assert_eq!(p.duration_ns, 50);
        assert_eq!(p.attributes["messaging.system"], "kafka");
        assert_eq!(p.attributes["messaging.client.id"], "rdkafka");

        assert_eq!(c.kind, "CONSUMER");
        assert_eq!(c.name, "orders.created receive");
        assert_eq!(c.trace_id, tid);
        assert_eq!(c.parent_span_id.as_deref(), Some(pub_sid));
        assert_eq!(c.duration_ns, 60);

        let serialized = serde_json::to_string(&spans).unwrap();
        assert!(!serialized.contains("SECRET_KEY"));
        assert!(!serialized.contains("SECRET_KAFKA_VALUE"));
    }

    #[test]
    fn decodes_rdkafka_ffi_produce_and_consume_with_tokio_parent_ctx() {
        let mut dec = KafkaDecoder::new("ingest-svc".into(), "preload_ffi".into());
        let mut seq = 0u64;
        let mut next_id = |n: usize| { seq += 1; format!("{:0w$x}", seq, w = n * 2) };
        let mut spans = vec![];
        let ctx = Some(("ffffffffffffffffffffffffffffffff".into(), "6666666666666666".into(), 1));

        dec.process(
            &Line {
                dir: 'W',
                ts: 100,
                conn: "0x1".into(),
                payload: b"KFKC publish 0 2 -1 128 payments.events".to_vec(),
                wall_ns: 100,
                parent_ctx: ctx,
            },
            &mut spans,
            &mut next_id,
        );
        dec.process(
            &Line {
                dir: 'W',
                ts: 200,
                conn: "0x2".into(),
                payload: b"KFKC receive 0 2 9042 64 payments.events".to_vec(),
                wall_ns: 200,
                parent_ctx: None,
            },
            &mut spans,
            &mut next_id,
        );

        assert_eq!(spans.len(), 2);
        assert_eq!(spans[0].kind, "PRODUCER");
        assert_eq!(spans[0].name, "payments.events publish");
        assert_eq!(spans[0].parent_span_id.as_deref(), Some("6666666666666666"));
        assert_eq!(spans[0].attributes["messaging.kafka.destination.partition"], 2);
        assert_eq!(spans[0].attributes["agent.messaging.driver"], "librdkafka");

        assert_eq!(spans[1].kind, "CONSUMER");
        assert_eq!(spans[1].name, "payments.events receive");
        assert_eq!(spans[1].attributes["messaging.kafka.message.offset"], 9042);
    }

    #[test]
    fn extracts_traceparent_from_gzip_and_lz4_compressed_record_batches() {
        let tid = "4bf92f3577b34da6a3ce929d0e0e4736";
        let sid = "2222222222222222";
        let tp = format!("00-{tid}-{sid}-01");
        let plain = record_batch_v2(b"k", b"v", &tp);
        let records = &plain[61..];

        // GZIP-compressed batch (codec = 1)
        let mut gz = vec![0x1f, 0x8b, 0x08, 0x00, 0, 0, 0, 0, 0, 0xff, 0x01];
        let rlen = records.len() as u16;
        gz.extend_from_slice(&rlen.to_le_bytes());
        gz.extend_from_slice(&(!rlen).to_le_bytes());
        gz.extend_from_slice(records);
        gz.extend_from_slice(&[0u8; 8]);
        let mut gz_batch = plain[..61].to_vec();
        gz_batch[21..23].copy_from_slice(&1i16.to_be_bytes());
        gz_batch.extend_from_slice(&gz);
        assert_eq!(
            extract_traceparent_from_record_batch(&gz_batch),
            Some((tid.into(), sid.into(), 1))
        );

        // LZ4-compressed batch (codec = 3)
        let mut lz4 = vec![0x04, 0x22, 0x4d, 0x18, 0x60, 0x40, 0x82];
        lz4.extend_from_slice(&((records.len() as u32) | 0x8000_0000).to_le_bytes());
        lz4.extend_from_slice(records);
        lz4.extend_from_slice(&0u32.to_le_bytes());
        let mut lz4_batch = plain[..61].to_vec();
        lz4_batch[21..23].copy_from_slice(&3i16.to_be_bytes());
        lz4_batch.extend_from_slice(&lz4);
        assert_eq!(
            extract_traceparent_from_record_batch(&lz4_batch),
            Some((tid.into(), sid.into(), 1))
        );
    }
}
