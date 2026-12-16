//! Kafka binary wire-protocol decoder (`Produce` -> `PRODUCER`, `Fetch` -> `CONSUMER`)
//! with W3C `traceparent` extraction from RecordBatch v2 headers and async `parent_ctx`.
//! Never logs record keys, values, or arbitrary headers.

use crate::http1::Line;
use crate::http2::parse_traceparent;
use serde_json::json;
use span_export::SpanRecord;
use std::collections::{BTreeMap, HashMap};

const MAX_PENDING: usize = 4096;

type Context = (String, String, u8);
type Record = (Option<Context>, usize);
struct Batch {
    records: Vec<Record>,
    codec: &'static str,
}
struct Publication {
    wire_ctx: Option<Context>,
    parent_ctx: Option<Context>,
    body_size: usize,
}

enum PendingKafka {
    Metadata,
    Produce {
        api_ver: i16,
        topic: String,
        client_id: Option<String>,
        records: Vec<Publication>,
        wall_ns: u128,
        ts: u64,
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
    requests: HashMap<String, Line>,
    responses: HashMap<String, (u64, Vec<u8>)>,
    owners: HashMap<(String, String), (u64, Context)>,
    topics: HashMap<[u8; 16], String>,
}

impl KafkaDecoder {
    pub fn new(service: String, source: String) -> Self {
        Self {
            service,
            source,
            pending: HashMap::new(),
            requests: HashMap::new(),
            responses: HashMap::new(),
            owners: HashMap::new(),
            topics: HashMap::new(),
        }
    }

    // One allocation owner per generated wire ID. Metadata is local only.
    pub(crate) fn bind_owner(&mut self, l: &Line) {
        if let Some(ctx) = &l.parent_ctx
            && l.payload.len() == 16
            && l.payload.iter().all(u8::is_ascii_hexdigit)
        {
            if self.owners.len() >= MAX_PENDING {
                self.owners
                    .retain(|_, (ts, _)| l.ts.saturating_sub(*ts) < 5_000_000_000);
            }
            if self.owners.len() < MAX_PENDING {
                self.owners.insert(
                    (
                        ctx.0.clone(),
                        String::from_utf8_lossy(&l.payload).into_owned(),
                    ),
                    (l.ts, ctx.clone()),
                );
            }
        }
    }

    pub fn process(
        &mut self,
        l: &Line,
        out: &mut Vec<SpanRecord>,
        next_id: &mut dyn FnMut(usize) -> String,
    ) {
        self.process_with_binding(l, out, next_id, &mut false);
    }

    pub(crate) fn process_with_binding(
        &mut self,
        l: &Line,
        out: &mut Vec<SpanRecord>,
        next_id: &mut dyn FnMut(usize) -> String,
        bound: &mut bool,
    ) {
        if l.dir == 'W' && l.payload.starts_with(b"KFKC ") {
            let text = String::from_utf8_lossy(&l.payload[5..]);
            let mut parts = text.splitn(6, ' ');
            let Some(op) = parts.next() else { return };
            let Some(rc) = parts.next().and_then(|s| s.parse::<i32>().ok()) else {
                return;
            };
            let Some(partition) = parts.next().and_then(|s| s.parse::<i32>().ok()) else {
                return;
            };
            let Some(offset) = parts.next().and_then(|s| s.parse::<i64>().ok()) else {
                return;
            };
            let Some(body_size) = parts.next().and_then(|s| s.parse::<usize>().ok()) else {
                return;
            };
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
            attributes.insert(
                "messaging.operation.type".into(),
                json!(if is_pub { "publish" } else { "receive" }),
            );
            attributes.insert("messaging.client.id".into(), json!("rdkafka"));
            attributes.insert("messaging.message.body.size".into(), json!(body_size));
            if partition >= 0 {
                attributes.insert(
                    "messaging.kafka.destination.partition".into(),
                    json!(partition),
                );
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
        // Retain the initial write's context when a Produce crosses capture
        // boundaries. Other protocols also pass through this classifier.
        let mut request;
        let l = if l.dir == 'W'
            && !self.requests.is_empty()
            && let Some(partial) = self.requests.remove(&l.conn)
            && l.ts.saturating_sub(partial.ts) < 5_000_000_000
            && partial.payload.len() + l.payload.len() <= 65536
        {
            request = partial;
            request.payload.extend_from_slice(&l.payload);
            &request
        } else {
            l
        };
        // librdkafka reads size + correlation id separately from the body.
        // Buffer only recognized responses, with a bounded lifetime and size.
        let mut joined;
        let mut buf = l.payload.as_slice();
        if l.dir == 'R'
            && !self.responses.is_empty()
            && let Some((ts, partial)) = self.responses.remove(&l.conn)
            && l.ts.saturating_sub(ts) < 5_000_000_000
            && partial.len() + buf.len() <= 65536
        {
            joined = partial;
            joined.extend_from_slice(buf);
            buf = &joined;
        }
        let mut pos = 0;
        while pos + 8 <= buf.len() {
            let size =
                u32::from_be_bytes([buf[pos], buf[pos + 1], buf[pos + 2], buf[pos + 3]]) as usize;
            if size < 4 || size > 16 * 1024 * 1024 {
                break;
            }
            let frame_start = pos + 4;
            let frame_end = frame_start.saturating_add(size).min(buf.len());
            let frame = &buf[frame_start..frame_end];
            if l.dir == 'W' {
                if frame.len() < size
                    && size <= 65532
                    && frame[..3] == [0, 0, 0]
                    && (3..=11).contains(&frame[3])
                    && self.requests.len() < 128
                {
                    let mut partial = l.clone();
                    partial.payload.drain(..pos);
                    self.requests.insert(l.conn.clone(), partial);
                    break;
                }
                self.handle_request(l, frame, out, next_id);
            } else if l.dir == 'R' {
                if frame.len() < size && size <= 65532 {
                    let corr = i32::from_be_bytes(frame[..4].try_into().unwrap());
                    if self.responses.len() < 128
                        && self.pending.contains_key(&(l.conn.clone(), corr))
                    {
                        self.responses
                            .insert(l.conn.clone(), (l.ts, buf[pos..].to_vec()));
                    }
                    break;
                }
                self.handle_response(l, frame, out, next_id, bound);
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
                let Some(topic_count) = read_array_len(frame, &mut i, flexible) else {
                    return;
                };
                if topic_count == 0 {
                    return;
                }
                let Some(topic) = read_string_flex(frame, &mut i, flexible) else {
                    return;
                };
                // HTTP/2 control frames can resemble a zero-acks Produce header.
                if topic.is_empty() {
                    return;
                }
                let records: Vec<_> = extract_produce_batch_info(frame, &mut i, flexible)
                    .into_iter()
                    .map(|(wire_ctx, body_size)| {
                        let parent_ctx = wire_ctx
                            .as_ref()
                            .and_then(|(t, s, _)| self.owners.remove(&(t.clone(), s.clone())))
                            .filter(|(ts, _)| l.ts.saturating_sub(*ts) < 5_000_000_000)
                            .map(|(_, ctx)| ctx)
                            .or_else(|| l.parent_ctx.clone());
                        Publication {
                            wire_ctx,
                            body_size,
                            parent_ctx,
                        }
                    })
                    .collect();
                if records.is_empty() {
                    return;
                }
                if acks == 0 {
                    for Publication {
                        wire_ctx,
                        body_size,
                        parent_ctx,
                    } in records
                    {
                        out.push(self.build_producer_span(
                            &topic,
                            client_id.as_deref(),
                            body_size,
                            l.wall_ns,
                            0,
                            0,
                            wire_ctx,
                            parent_ctx.as_ref(),
                            next_id,
                        ));
                    }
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
                        records,
                        wall_ns: l.wall_ns,
                        ts: l.ts,
                    },
                );
            }
            3 if (10..=12).contains(&api_ver) && self.pending.len() < MAX_PENDING => {
                self.pending
                    .insert((l.conn.clone(), corr_id), PendingKafka::Metadata);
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
        bound: &mut bool,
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
            PendingKafka::Metadata => {
                if let Some(topics) = metadata_topics(frame, i) {
                    for (id, name) in topics {
                        if self.topics.len() >= MAX_PENDING {
                            self.topics.clear();
                        }
                        self.topics.insert(id, name);
                    }
                }
            }
            PendingKafka::Produce {
                api_ver,
                topic,
                client_id,
                records,
                wall_ns,
                ts,
            } => {
                let flexible = api_ver >= 9;
                if flexible {
                    let _ = skip_tagged_fields(frame, &mut i);
                }
                let error_code = parse_produce_response_error(frame, i, flexible).unwrap_or(0);
                for Publication {
                    wire_ctx,
                    body_size,
                    parent_ctx,
                } in records
                {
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
                if let Some((topic, batches)) =
                    parse_fetch_response_first_batch(frame, i, api_ver, flexible, &self.topics)
                {
                    for Batch { records, codec } in batches {
                        let record_count = records.len();
                        for (wire_ctx, body_size) in records {
                            let (trace_id, span_id, parent_span_id, trace_flags) =
                                super::consumer_context(
                                    wire_ctx,
                                    l.parent_ctx.as_ref(),
                                    bound,
                                    next_id,
                                );
                            let mut attributes = BTreeMap::new();
                            attributes.insert("messaging.system".into(), json!("kafka"));
                            attributes
                                .insert("messaging.kafka.batch.compression".into(), json!(codec));
                            attributes.insert(
                                "messaging.kafka.batch.record_count".into(),
                                json!(record_count),
                            );
                            attributes.insert("messaging.destination.name".into(), json!(topic));
                            attributes.insert("messaging.operation.type".into(), json!("receive"));
                            if let Some(cid) = client_id.as_deref().filter(|s| !s.is_empty()) {
                                attributes.insert("messaging.client.id".into(), json!(cid));
                            }
                            attributes
                                .insert("messaging.message.body.size".into(), json!(body_size));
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
        }
    }

    pub fn drain_on_crash(
        &mut self,
        end: u64,
        signal: &str,
        out: &mut Vec<SpanRecord>,
        next_id: &mut dyn FnMut(usize) -> String,
    ) {
        self.requests.clear();
        self.responses.clear();
        self.owners.clear();
        // An outstanding Fetch is a poll, not proof of a delivered record.
        for pending in std::mem::take(&mut self.pending).into_values() {
            if let PendingKafka::Produce {
                topic,
                client_id,
                records,
                wall_ns,
                ts,
                ..
            } = pending
            {
                for Publication {
                    wire_ctx,
                    body_size,
                    parent_ctx,
                } in records
                {
                    let mut span = self.build_producer_span(
                        &topic,
                        client_id.as_deref(),
                        body_size,
                        wall_ns,
                        end.saturating_sub(ts),
                        0,
                        wire_ctx,
                        parent_ctx.as_ref(),
                        next_id,
                    );
                    span.status = "ERROR".into();
                    span.outcome = Some("crash".into());
                    span.attributes
                        .insert("error.type".into(), json!("process_crash"));
                    span.attributes
                        .insert("process.exit.signal".into(), json!(signal));
                    out.push(span);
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
        if let Some(cid) = client_id.as_deref().filter(|s| !s.is_empty()) {
            attributes.insert("messaging.client.id".into(), json!(cid));
        }
        attributes.insert("messaging.message.body.size".into(), json!(body_size));
        attributes.insert("agent.messaging.source".into(), json!(self.source));
        let (status, outcome) = if error_code != 0 {
            attributes.insert(
                "error.type".into(),
                json!(format!("KAFKA_ERROR_{error_code}")),
            );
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
        if shift == 63 && b > 1 {
            return None;
        }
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
    let Some(count) = read_uvarint(buf, i) else {
        return false;
    };
    if count > 32 {
        return false;
    }
    for _ in 0..count {
        if read_uvarint(buf, i).is_none() {
            return false;
        }
        let Some(len) = read_uvarint(buf, i) else {
            return false;
        };
        let Some(next) = i.checked_add(len as usize) else {
            return false;
        };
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
    if len > buf.len().saturating_sub(*i) {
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

fn extract_produce_batch_info(frame: &[u8], i: &mut usize, flexible: bool) -> Vec<Record> {
    let Some(pcount) = read_array_len(frame, i, flexible) else {
        return vec![];
    };
    if pcount == 0 || *i + 4 > frame.len() {
        return vec![];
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
        return vec![];
    };
    let Some(batch) = frame.get(*i..i.saturating_add(blen)) else {
        return vec![];
    };
    partition_batches(batch)
        .unwrap_or_default()
        .into_iter()
        .flat_map(|b| b.records)
        .collect()
}

// A partition record set may contain several independently compressed
// batches. The length excludes the base offset and length field itself.
fn partition_batches(mut bytes: &[u8]) -> Option<Vec<Batch>> {
    let mut result = Vec::new();
    let mut count = 0;
    while !bytes.is_empty() {
        let n = u32::from_be_bytes(bytes.get(8..12)?.try_into().ok()?) as usize;
        let end = n.checked_add(12)?;
        let batch = bytes.get(..end)?;
        let codec =
            *["none", "gzip", "snappy", "lz4", "zstd"].get(usize::from(batch.get(22)? & 7))?;
        let records = batch_records(batch)?;
        count += records.len();
        if result.len() >= 64 || count > 1024 {
            return None;
        }
        result.push(Batch { records, codec });
        bytes = &bytes[end..];
    }
    Some(result)
}

#[cfg(test)]
fn extract_traceparent_from_record_batch(batch: &[u8]) -> Option<Context> {
    batch_records(batch)?.into_iter().next()?.0
}

fn batch_records(batch: &[u8]) -> Option<Vec<Record>> {
    // RecordBatch v2 fixed header is 61 bytes; magic byte at offset 16 must be 2.
    if batch.len() < 62 || batch[16] != 2 {
        return None;
    }
    // Compression bits (bits 0..2 of attributes at offset 21..23):
    // 0 = uncompressed, 1 = GZIP, 2 = Snappy, 3 = LZ4, 4 = ZSTD.
    let attrs = i16::from_be_bytes([batch[21], batch[22]]);
    let codec = attrs & 0x07;
    let rec_count = i32::from_be_bytes([batch[57], batch[58], batch[59], batch[60]]);
    if !(1..=1024).contains(&rec_count) {
        return None;
    }
    let decompressed;
    let records: &[u8] = if codec == 0 {
        &batch[61..]
    } else {
        decompressed = crate::decoders::kafka_codec::decompress_kafka_records(codec, &batch[61..])?;
        &decompressed
    };
    let mut result = Vec::new();
    let mut pos = 0;
    for _ in 0..rec_count {
        let n = usize::try_from(read_varint(records, &mut pos)?).ok()?;
        let end = pos.checked_add(n)?;
        let record = records.get(pos..end)?;
        pos = end;
        let mut i = 1;
        read_varint(record, &mut i)?;
        read_varint(record, &mut i)?;
        field(record, &mut i, true)?;
        let size = field(record, &mut i, true)?.len();
        let count = read_varint(record, &mut i)?;
        if !(0..=128).contains(&count) {
            return None;
        }
        let mut ctx = None;
        for _ in 0..count {
            let k = field(record, &mut i, false)?;
            let v = field(record, &mut i, true)?;
            if k.eq_ignore_ascii_case(b"traceparent") {
                ctx = std::str::from_utf8(v).ok().and_then(parse_traceparent);
            }
        }
        if i != record.len() {
            return None;
        }
        result.push((ctx, size));
    }
    Some(result)
}

fn field<'a>(record: &'a [u8], i: &mut usize, nullable: bool) -> Option<&'a [u8]> {
    let n = read_varint(record, i)?;
    if nullable && n == -1 {
        return Some(&[]);
    }
    let end = i.checked_add(usize::try_from(n).ok()?)?;
    let data = record.get(*i..end)?;
    *i = end;
    Some(data)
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

// Metadata v10-12 associates topic names with the UUIDs used by Fetch v13+.
// Do not publish a partial map from a truncated response.
fn metadata_topics(frame: &[u8], mut i: usize) -> Option<Vec<([u8; 16], String)>> {
    fn skip_string(frame: &[u8], i: &mut usize) -> Option<()> {
        let n = read_uvarint(frame, i)?.saturating_sub(1) as usize;
        *i = i.checked_add(n)?;
        frame.get(*i..).map(|_| ())
    }
    skip_tagged_fields(frame, &mut i).then_some(())?;
    i += 4; // throttle
    let brokers = read_array_len(frame, &mut i, true)?;
    if brokers > 1024 {
        return None;
    }
    for _ in 0..brokers {
        i += 4;
        skip_string(frame, &mut i)?; // host
        i += 4;
        skip_string(frame, &mut i)?; // rack
        skip_tagged_fields(frame, &mut i).then_some(())?;
    }
    skip_string(frame, &mut i)?; // cluster id
    i += 4; // controller
    let count = read_array_len(frame, &mut i, true)?;
    if count > MAX_PENDING {
        return None;
    }
    let mut topics = Vec::new();
    for _ in 0..count {
        let ok = frame.get(i..i + 2)? == [0, 0];
        i += 2;
        let name = read_compact_nullable_string(frame, &mut i)?;
        let id: [u8; 16] = frame.get(i..i + 16)?.try_into().ok()?;
        i += 17; // UUID and is_internal
        let partitions = read_array_len(frame, &mut i, true)?;
        if partitions > MAX_PENDING {
            return None;
        }
        for _ in 0..partitions {
            i += 14; // error, partition, leader and epoch
            for _ in 0..3 {
                let nodes = read_array_len(frame, &mut i, true)?;
                if nodes > 4096 {
                    return None;
                }
                i += 4 * nodes;
            }
            skip_tagged_fields(frame, &mut i).then_some(())?;
        }
        i += 4; // topic authorized operations
        skip_tagged_fields(frame, &mut i).then_some(())?;
        if ok && id != [0; 16] && !name.is_empty() && name.len() <= 249 {
            topics.push((id, name));
        }
    }
    Some(topics)
}

fn parse_fetch_response_first_batch(
    frame: &[u8],
    mut i: usize,
    api_ver: i16,
    flexible: bool,
    topics: &HashMap<[u8; 16], String>,
) -> Option<(String, Vec<Batch>)> {
    let tcount = read_array_len(frame, &mut i, flexible)?;
    if tcount == 0 {
        return None;
    }
    let topic = if api_ver >= 13 {
        let id: [u8; 16] = frame.get(i..i + 16)?.try_into().ok()?;
        i += 16;
        topics
            .get(&id)
            .cloned()
            .unwrap_or_else(|| format!("topic-{:032x}", u128::from_be_bytes(id)))
    } else {
        read_string_flex(frame, &mut i, flexible)?
    };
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
    let end = i.checked_add(blen)?;
    Some((topic, partition_batches(frame.get(i..end)?)?))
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
        let len = (batch.len() - 12) as u32;
        batch[8..12].copy_from_slice(&len.to_be_bytes());
        batch
    }

    fn frame_kafka(body: &[u8]) -> Vec<u8> {
        let mut out = (body.len() as u32).to_be_bytes().to_vec();
        out.extend_from_slice(body);
        out
    }

    #[test]
    fn metadata_ignores_failed_topics_and_rejects_truncation() {
        let mut frame = vec![0; 5];
        frame.extend([1, 0, 0, 0, 0, 0, 3]); // brokers, cluster, controller, two topics
        for error in [0, 3] {
            frame.extend([0, error, 4]);
            frame.extend(b"log");
            frame.extend([error + 1; 16]);
            frame.extend([0, 2]); // one partition
            frame.extend([0; 14]);
            frame.extend([1, 1, 1, 0]);
            frame.extend([0; 5]);
        }
        assert_eq!(
            metadata_topics(&frame, 0).unwrap(),
            vec![([1; 16], "log".into())]
        );
        for split in 0..frame.len() {
            assert!(metadata_topics(&frame[..split], 0).is_none());
        }
    }

    #[test]
    fn rejects_empty_topic_in_fire_and_forget_produce() {
        let mut dec = KafkaDecoder::new("svc".into(), "plain".into());
        let mut body = vec![0; 22];
        body[19] = 1; // Produce v0, acks=0, one topic of length zero
        let mut spans = vec![];
        dec.process(
            &Line {
                dir: 'W',
                ts: 1,
                conn: "fd:1".into(),
                payload: frame_kafka(&body),
                wall_ns: 1,
                parent_ctx: None,
            },
            &mut spans,
            &mut |n| "1".repeat(2 * n),
        );
        assert!(spans.is_empty());
    }

    #[test]
    fn correlates_kafka_produce_and_fetch_without_leaking_payload() {
        let mut dec = KafkaDecoder::new("orders-svc".into(), "preload_plain_kafka".into());
        let mut seq = 0u64;
        let mut next_id = |n: usize| {
            seq += 1;
            format!("{:0w$x}", seq, w = n * 2)
        };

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
                dir: 'W',
                ts: 100,
                conn: "fd:7".into(),
                payload: frame_kafka(&req),
                wall_ns: 100,
                parent_ctx: Some((tid.into(), srv_sid.into(), 1)),
            },
            &mut spans,
            &mut next_id,
        );
        let wire = frame_kafka(&resp);
        for (i, chunk) in [&wire[..8], &wire[8..11], &wire[11..]]
            .into_iter()
            .enumerate()
        {
            assert!(spans.is_empty());
            dec.process(
                &Line {
                    dir: 'R',
                    ts: 148 + i as u64,
                    conn: "fd:7".into(),
                    payload: chunk.to_vec(),
                    wall_ns: 150,
                    parent_ctx: None,
                },
                &mut spans,
                &mut next_id,
            );
        }
        assert!(dec.responses.is_empty());

        // A broker rejection must survive the same header/body split.
        let mut rejected = KafkaDecoder::new("svc".into(), "plain".into());
        let mut errors = Vec::new();
        let mut failure = wire.clone();
        let end = failure.len();
        failure[end - 2..].copy_from_slice(&7i16.to_be_bytes());
        for (dir, payload) in [
            ('W', frame_kafka(&req)[..14].to_vec()),
            ('W', frame_kafka(&req)[14..].to_vec()),
            ('R', failure[..8].to_vec()),
            ('R', failure[8..].to_vec()),
        ] {
            rejected.process(
                &Line {
                    dir,
                    ts: 1,
                    conn: "fd:9".into(),
                    payload,
                    wall_ns: 1,
                    parent_ctx: Some((tid.into(), srv_sid.into(), 1)),
                },
                &mut errors,
                &mut next_id,
            );
        }
        assert_eq!(errors.len(), 1);
        assert_eq!(errors[0].attributes["error.type"], "KAFKA_ERROR_7");
        assert_eq!(errors[0].status, "ERROR");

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
                dir: 'W',
                ts: 200,
                conn: "fd:8".into(),
                payload: frame_kafka(&freq),
                wall_ns: 200,
                parent_ctx: None,
            },
            &mut spans,
            &mut next_id,
        );
        dec.process(
            &Line {
                dir: 'R',
                ts: 260,
                conn: "fd:8".into(),
                payload: frame_kafka(&fresp),
                wall_ns: 260,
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
        let mut next_id = |n: usize| {
            seq += 1;
            format!("{:0w$x}", seq, w = n * 2)
        };
        let mut spans = vec![];
        let ctx = Some((
            "ffffffffffffffffffffffffffffffff".into(),
            "6666666666666666".into(),
            1,
        ));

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
        assert_eq!(
            spans[0].attributes["messaging.kafka.destination.partition"],
            2
        );
        assert_eq!(spans[0].attributes["agent.messaging.driver"], "librdkafka");

        assert_eq!(spans[1].kind, "CONSUMER");
        assert_eq!(spans[1].name, "payments.events receive");
        assert_eq!(spans[1].attributes["messaging.kafka.message.offset"], 9042);
    }

    #[test]
    fn two_compressed_batches_in_one_partition() {
        let tp = "00-11111111111111111111111111111111-2222222222222222-01";
        let mut partition = Vec::new();
        for header in [tp.to_string(), tp.replace('2', "3")] {
            let mut batch = record_batch_v2(b"", b"SECRET", &header);
            let body = zstd::bulk::compress(&batch[61..], 1).unwrap();
            batch.truncate(61);
            batch[22] = 4;
            batch.extend(body);
            let len = (batch.len() - 12) as u32;
            batch[8..12].copy_from_slice(&len.to_be_bytes());
            partition.extend(batch);
        }
        let mut frame = vec![0, 0, 0, 1, 0, 0, 0, 0];
        frame.extend((partition.len() as i32).to_be_bytes());
        frame.extend(partition);
        let records = extract_produce_batch_info(&frame, &mut 0, false);
        assert_eq!(records.len(), 2);
        assert_ne!(records[0].0, records[1].0);
        frame.pop();
        assert!(extract_produce_batch_info(&frame, &mut 0, false).is_empty());
    }

    #[test]
    fn record_boundaries_and_partial_batch_crash() {
        let tp = "00-11111111111111111111111111111111-2222222222222222-01";
        let mut batch = record_batch_v2(b"secret", b"SECRET", tp);
        let mut other = record_batch_v2(b"", b"B", &tp.replace('2', "3"));
        other[65] = 2;
        batch.extend_from_slice(&other[61..]);
        batch[60] = 2;
        let records = batch_records(&batch).unwrap();
        assert_eq!(records.len(), 2);
        assert_ne!(records[0].0, records[1].0);
        assert_eq!((records[0].1, records[1].1), (6, 1));
        for n in 0..batch.len() {
            assert!(batch_records(&batch[..n]).is_none());
        }
        batch[61] = 2;
        assert!(batch_records(&batch).is_none());
        let mut d = KafkaDecoder::new("test".into(), "test".into());
        d.pending.insert(
            ("socket".into(), 1),
            PendingKafka::Produce {
                topic: "work".into(),
                api_ver: 7,
                client_id: None,
                wall_ns: 1,
                ts: 2,
                records: records
                    .into_iter()
                    .map(|(wire_ctx, body_size)| Publication {
                        wire_ctx,
                        body_size,
                        parent_ctx: Some(("1".repeat(32), "a".repeat(16), 1)),
                    })
                    .collect(),
            },
        );
        let mut out = vec![];
        d.drain_on_crash(10, "SIGTERM", &mut out, &mut |n| "f".repeat(2 * n));
        assert_eq!(out.len(), 2);
        assert!(
            out.iter()
                .all(|s| s.status == "ERROR" && s.parent_span_id.is_some())
        );
        assert!(!serde_json::to_string(&out).unwrap().contains("SECRET"));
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
