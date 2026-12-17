//! Zero-code HTTP/3 (RFC 9114) + QPACK static/literal (RFC 9204) + QUIC v1 `STREAM` (RFC 9000)
//! decoder for `quinn` / `h3` / `reqwest(http3)`.
//! Matches out-of-order HTTP/3 requests and responses by QUIC bidirectional `stream_id`,
//! propagates W3C `traceparent` and Tokio `parent_ctx`, and applies Wave 1 semantic enrichment.

use crate::http1::{self, HttpMeta, Line};
use crate::http2::parse_traceparent;
use crate::semantic;
use serde_json::json;
use span_export::SpanRecord;
use std::collections::{BTreeMap, BTreeSet, HashMap, VecDeque};

const MAX_PENDING: usize = 4096;
type PendingKey = (String, bool, u64);
pub(crate) const DEFAULT_FALLBACK_WAIT_MS: u64 = 30_000;

/// Subset of RFC 9204 Appendix A QPACK static table covering HTTP/3 pseudo-headers and common headers.
fn qpack_static(idx: usize) -> Option<(&'static str, &'static str)> {
    Some(match idx {
        0 => (":authority", ""),
        1 => (":path", "/"),
        15 => (":method", "CONNECT"),
        16 => (":method", "DELETE"),
        17 => (":method", "GET"),
        18 => (":method", "HEAD"),
        19 => (":method", "OPTIONS"),
        20 => (":method", "POST"),
        21 => (":method", "PUT"),
        22 => (":scheme", "http"),
        23 => (":scheme", "https"),
        24 => (":status", "103"),
        25 => (":status", "200"),
        26 => (":status", "304"),
        27 => (":status", "404"),
        28 => (":status", "503"),
        63 => (":status", "100"),
        64 => (":status", "204"),
        65 => (":status", "206"),
        66 => (":status", "302"),
        67 => (":status", "400"),
        68 => (":status", "403"),
        69 => (":status", "421"),
        70 => (":status", "425"),
        71 => (":status", "500"),
        84 => ("authorization", ""),
        95 => ("user-agent", ""),
        _ => return None,
    })
}

/// RFC 9000 §16 QUIC variable-length integer.
pub(crate) fn read_quic_varint(b: &[u8], i: &mut usize) -> Option<u64> {
    let first = *b.get(*i)?;
    let prefix = first >> 6;
    let len = 1usize << prefix;
    if *i + len > b.len() {
        return None;
    }
    let mut v = u64::from(first & 0x3f);
    for &byte in &b[*i + 1..*i + len] {
        v = (v << 8) | u64::from(byte);
    }
    *i += len;
    Some(v)
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum QpackErr {
    Truncated,
    Invalid,
}

/// RFC 7541 / RFC 9204 prefix integer, distinguishing EOF truncation from invalid encoding.
fn read_prefixed_int_checked(b: &[u8], i: &mut usize, prefix_bits: u8) -> Result<usize, QpackErr> {
    let first = *b.get(*i).ok_or(QpackErr::Truncated)?;
    *i += 1;
    let mask = ((1u16 << prefix_bits) - 1) as u8;
    let mut val = usize::from(first & mask);
    if val < usize::from(mask) {
        return Ok(val);
    }
    let mut shift = 0u32;
    loop {
        let byte = *b.get(*i).ok_or(QpackErr::Truncated)?;
        *i += 1;
        val = val
            .checked_add(usize::from(byte & 0x7f).checked_shl(shift).ok_or(QpackErr::Invalid)?)
            .ok_or(QpackErr::Invalid)?;
        if (byte & 0x80) == 0 {
            return Ok(val);
        }
        shift += 7;
        if shift > 28 {
            return Err(QpackErr::Invalid);
        }
    }
}

fn read_qpack_str_checked(b: &[u8], i: &mut usize, prefix_bits: u8) -> Result<String, QpackErr> {
    let first = *b.get(*i).ok_or(QpackErr::Truncated)?;
    let huff_bit = 1u8 << prefix_bits;
    let is_huff = (first & huff_bit) != 0;
    let len = read_prefixed_int_checked(b, i, prefix_bits)?;
    if len > b.len() - *i {
        return Err(QpackErr::Truncated);
    }
    let raw = &b[*i..*i + len];
    *i += len;
    if is_huff {
        let bytes = crate::http2::decode_huffman(raw).ok_or(QpackErr::Invalid)?;
        return Ok(String::from_utf8_lossy(&bytes).into_owned());
    }
    Ok(String::from_utf8_lossy(raw).into_owned())
}

fn decode_qpack(block: &[u8], allow_truncated: bool) -> Option<Vec<(String, String)>> {
    let mut i = 0usize;
    let req_insert_count = read_prefixed_int_checked(block, &mut i, 8).ok()?;
    let _delta_base = read_prefixed_int_checked(block, &mut i, 7).ok()?;
    // Static-only fast path (also handles literal headers when req_insert_count == 0).
    if req_insert_count != 0 {
        return None;
    }
    let mut out = vec![];
    while i < block.len() {
        let b = block[i];
        let step = if (b & 0x80) != 0 {
            // Indexed Field Line: 1 T Index(6+)
            let is_static = (b & 0x40) != 0;
            if allow_truncated && !is_static {
                return None;
            }
            read_prefixed_int_checked(block, &mut i, 6).map(|idx| {
                if is_static && let Some((k, v)) = qpack_static(idx) {
                    out.push((k.to_owned(), v.to_owned()));
                }
            })
        } else if (b & 0x40) != 0 {
            // Literal Field Line With Name Reference: 01 N T NameIdx(4+) H ValueLen(7+)
            let is_static = (b & 0x10) != 0;
            if allow_truncated && !is_static {
                return None;
            }
            read_prefixed_int_checked(block, &mut i, 4).and_then(|idx| {
                let val = read_qpack_str_checked(block, &mut i, 7)?;
                if is_static && let Some((k, _)) = qpack_static(idx) {
                    out.push((k.to_owned(), val));
                }
                Ok(())
            })
        } else if (b & 0x20) != 0 {
            // Literal Field Line With Literal Name: 001 N H NameLen(3+) H ValueLen(7+)
            read_qpack_str_checked(block, &mut i, 3).and_then(|name| {
                let name = name.to_ascii_lowercase();
                // A second identity field is ambiguous even if its value is cut.
                if allow_truncated && matches!(name.as_str(), "traceparent" | ":method" | ":path")
                    && out.iter().any(|(key, _)| key == &name)
                {
                    return Err(QpackErr::Invalid);
                }
                let val = read_qpack_str_checked(block, &mut i, 7)?;
                out.push((name, val));
                Ok(())
            })
        } else if allow_truncated {
            return None;
        } else {
            break;
        };
        match step {
            Ok(()) => {}
            Err(QpackErr::Truncated) if allow_truncated => break,
            Err(_) => return None,
        }
    }
    if out.is_empty() { None } else { Some(out) }
}

/// Decodes a QPACK field section (RFC 9204 §4.5) into `(name, value)` pairs.
pub(crate) fn decode_qpack_block(block: &[u8]) -> Option<Vec<(String, String)>> {
    let fields = decode_qpack(block, false)?;
    // RFC 9114 §4.3.2: exactly one :status per response field section.
    // Validate before classifying a section as informational or final.
    let mut statuses = fields.iter().filter(|(name, _)| name == ":status");
    if let Some((_, value)) = statuses.next()
        && (statuses.next().is_some()
            || !matches!(value.as_bytes(), [b'1'..=b'5', b'0'..=b'9', b'0'..=b'9']))
    {
        return None;
    }
    Some(fields)
}

/// Decodes only complete field lines from a truncated static-QPACK request prefix.
/// Malformed encodings (e.g., invalid Huffman padding) still reject the entire block.
fn decode_qpack_prefix(block: &[u8]) -> Option<Vec<(String, String)>> {
    let fields = decode_qpack(block, true)?;
    let (mut method, mut path, mut context) = (false, false, false);
    for (name, value) in &fields {
        match name.as_str() {
            ":method" if !method && !value.is_empty() => method = true,
            ":path" if !path && !value.is_empty() => path = true,
            "traceparent" if !context && value.len() == 55 && parse_traceparent(value).is_some() => {
                context = true;
            }
            ":method" | ":path" | ":status" | "traceparent" => return None,
            _ => {}
        }
    }
    (method && path && context).then_some(fields)
}

type StreamKey = (u64, char, u64);
const PREFIX_LIMIT: usize = 8192;
const PARTIAL_LIMIT: usize = 128;

#[derive(Default)]
struct Prefix {
    bytes: Vec<u8>,
    present: Vec<bool>,
    contiguous: usize,
    first: Option<Line>,
    created: u64,
}

#[derive(Default)]
struct HeaderPrefixes {
    partial: HashMap<StreamKey, Prefix>,
    done: std::collections::HashSet<StreamKey>,
    order: VecDeque<StreamKey>,
}

// A response can contain several informational field sections before
// the final HEADERS. Keep their byte offsets until the final section is complete.
fn initial_headers_end(data: &[u8]) -> Option<usize> {
    let mut pos = 0;
    loop {
        let kind = read_quic_varint(data, &mut pos)?;
        let len = usize::try_from(read_quic_varint(data, &mut pos)?).ok()?;
        let end = pos.checked_add(len)?;
        let block = data.get(pos..end)?;
        match kind {
            1 if !informational(block) => return Some(end),
            // DATA before HEADERS, control-only and HTTP/2 reserved types
            // terminate the prefix. Skip extensions, including HTTP/3 GREASE.
            0 | 2..=4 | 6..=9 | 0x0d => return Some(end),
            _ => pos = end,
        }
    }
}

fn informational(block: &[u8]) -> bool {
    // Avoid allocating a second set of fields for common indexed methods/statuses.
    match block {
        [0, 0, 0xd8] | [0, 0, 0xff, 0] => true,
        [0, 0, 0xcf..=0xd5 | 0xd9..=0xdc, ..] => false,
        _ => decode_qpack_block(block).is_some_and(|headers| {
            headers.iter().any(|(name, value)| {
                name == ":status" && matches!(value.parse::<u16>(), Ok(100..=199))
            })
        }),
    }
}

impl HeaderPrefixes {
    fn finish(&mut self, key: StreamKey) {
        self.partial.remove(&key);
        if self.done.insert(key) {
            self.order.push_back(key);
            if self.order.len() > MAX_PENDING * 2 {
                self.done.remove(&self.order.pop_front().unwrap());
            }
        }
    }

    // Only buffer the beginning of a routed stream. Never parse an arbitrary
    // nonzero offset as a fresh HEADERS frame. Common complete frames borrow data.
    fn push<'a>(&mut self, key: StreamKey, offset: u64, data: &'a [u8]) -> Option<std::borrow::Cow<'a, [u8]>> {
        if self.done.contains(&key) || offset >= PREFIX_LIMIT as u64 || data.is_empty() {
            return None;
        }
        if offset == 0 && !self.partial.contains_key(&key)
            && let Some(end) = initial_headers_end(data)
        {
            self.finish(key);
            return Some(std::borrow::Cow::Borrowed(&data[..end]));
        }
        if self.partial.len() >= PARTIAL_LIMIT && !self.partial.contains_key(&key) {
            // Evict the oldest incomplete stream so lost fragments cannot
            // permanently exhaust the reassembly budget.
            if let Some((&oldest, _)) = self.partial.iter().min_by_key(|(_, p)| p.created) {
                self.finish(oldest);
            }
        }
        let start = offset as usize;
        let data = &data[..data.len().min(PREFIX_LIMIT - start)];
        let prefix = self.partial.entry(key).or_default();
        let end = start + data.len();
        if end > prefix.bytes.len() {
            prefix.bytes.resize(end, 0);
            prefix.present.resize(end, false);
        }
        for (index, &byte) in (start..end).zip(data) {
            if prefix.present[index] && prefix.bytes[index] != byte {
                self.finish(key);
                return None;
            }
            prefix.bytes[index] = byte;
            prefix.present[index] = true;
        }
        while prefix.present.get(prefix.contiguous) == Some(&true) {
            prefix.contiguous += 1;
        }
        let bytes = &prefix.bytes[..prefix.contiguous];
        let Some(end) = initial_headers_end(bytes) else {
            if bytes.len() == PREFIX_LIMIT {
                self.finish(key);
            }
            return None;
        };
        let mut complete = self.partial.remove(&key)?.bytes;
        complete.truncate(end);
        self.finish(key);
        Some(std::borrow::Cow::Owned(complete))
    }
}

// Extract the truncated static-QPACK request prefix when the declared HEADERS
// length exceeds the available bytes. Callers only accept it if :method, :path
// and a complete W3C traceparent are all present before the truncation point.
fn truncated_request_block(data: &[u8]) -> Option<&[u8]> {
    let mut pos = 0;
    if read_quic_varint(data, &mut pos) != Some(1) {
        return None;
    }
    let len = read_quic_varint(data, &mut pos)?;
    let rest = &data[pos..];
    (len > rest.len() as u64 && matches!(rest, [0, 0, 0xcf..=0xd5, ..])).then_some(rest)
}

fn quic_streams<'a>(
    b: &'a [u8], mut issued: impl FnMut(&'a [u8]), mut truncated: impl FnMut(u64, &'a [u8]),
) -> Vec<(u64, u64, &'a [u8])> {
    let mut out = vec![];
    let mut i = 0usize;
    while i < b.len() {
        let ftype = b[i];
        // PADDING, PING, HANDSHAKE_DONE and Quinn IMMEDIATE_ACK have no body.
        if matches!(ftype, 0x00 | 0x01 | 0x1e | 0x1f) {
            i += 1;
            continue;
        }
        // Quinn encodes ACK_FREQUENCY (0xaf) as a two-byte frame
        // type followed by four variable-length integers.
        if b[i..].starts_with(&[0x40, 0xaf]) {
            i += 2;
            if (0..4).any(|_| read_quic_varint(b, &mut i).is_none()) { break; }
            continue;
        }
        // Connection management can share a packet with the first request.
        if ftype == 0x18 || ftype == 0x19 {
            i += 1;
            let Some(sequence) = read_quic_varint(b, &mut i) else { break };
            if ftype == 0x18 {
                let Some(retire) = read_quic_varint(b, &mut i) else { break };
                let Some(&size) = b.get(i) else { break };
                if retire > sequence || !(1..=20).contains(&size) { break; }
                let end = i + 1 + usize::from(size);
                if end + 16 > b.len() { break; }
                issued(&b[i + 1..end]);
                i = end + 16; // stateless reset token
            }
            continue;
        }
        // Quinn coalesces ACK or ACK_ECN with response HEADERS. Every
        // range needs at least two bytes, even with one-byte varints.
        if matches!(ftype, 0x02 | 0x03) {
            i += 1;
            let mut field = || read_quic_varint(b, &mut i);
            if field().is_none() || field().is_none() { break; }
            let Some(ranges) = field() else { break };
            if ranges > b.len() as u64 / 2 { break; }
            let fields = 1 + 2 * ranges + if ftype == 3 { 3 } else { 0 };
            if (0..fields).any(|_| field().is_none()) { break; }
            continue;
        }
        // RFC 9000 §§19.4–19.7. A cancellation on another stream or an
        // opaque transport field must not hide a later HEADERS frame.
        if matches!(ftype, 0x04 | 0x05) {
            i += 1;
            let fields = if ftype == 0x04 { 3 } else { 2 };
            if (0..fields).any(|_| read_quic_varint(b, &mut i).is_none()) { break; }
            continue;
        }
        // DATAGRAM without LEN owns the rest of the packet. With LEN,
        // skip its opaque payload just like CRYPTO and NEW_TOKEN.
        if ftype == 0x30 { break; }
        if matches!(ftype, 0x06 | 0x07 | 0x31) {
            i += 1;
            if ftype == 0x06 && read_quic_varint(b, &mut i).is_none() { break; }
            let Some(len) = read_quic_varint(b, &mut i) else { break };
            if (ftype == 0x07 && len == 0) || len > (b.len() - i) as u64 { break; }
            i += len as usize;
            continue;
        }
        // RFC 9000 sections 19.9–19.14. A flow-control update can
        // precede STREAM in the same packet. Consume only defined fields.
        if (0x10..=0x17).contains(&ftype) {
            i += 1;
            if matches!(ftype, 0x11 | 0x15) && read_quic_varint(b, &mut i).is_none() {
                break;
            }
            if read_quic_varint(b, &mut i).is_none() {
                break;
            }
            continue;
        }
        // PATH_CHALLENGE / PATH_RESPONSE each carry exactly eight bytes.
        if matches!(ftype, 0x1a | 0x1b) {
            if b.len() - i < 9 {
                break;
            }
            i += 9;
            continue;
        }
        // STREAM frame: 0x08..=0x0f
        if (ftype & 0xf8) != 0x08 {
            break;
        }
        i += 1;
        let Some(stream_id) = read_quic_varint(b, &mut i) else { break };
        let offset = if (ftype & 0x04) != 0 {
            let Some(value) = read_quic_varint(b, &mut i) else { break };
            value
        } else { 0 };
        let stream_data = if (ftype & 0x02) != 0 {
            let Some(slen) = read_quic_varint(b, &mut i) else { break };
            let slen = slen as usize;
            if slen > b.len() - i {
                if stream_id % 4 == 0 && offset == 0
                    && let Some(block) = truncated_request_block(&b[i..])
                {
                    truncated(stream_id, block);
                }
                break;
            }
            let slice = &b[i..i + slen];
            i += slen;
            slice
        } else {
            let slice = &b[i..];
            i = b.len();
            slice
        };
        // Only client-initiated bidirectional streams (stream_id % 4 == 0) carry HTTP/3 requests/responses.
        if stream_id % 4 != 0 {
            continue;
        }
        if offset == 0
            && let Some(block) = truncated_request_block(stream_data)
        {
            truncated(stream_id, block);
        }
        out.push((stream_id, offset, stream_data));
    }
    out
}

fn h3_headers(stream_data: &[u8]) -> Vec<&[u8]> {
    let mut out = vec![];
    let mut j = 0usize;
    while j < stream_data.len() {
        let Some(h3_type) = read_quic_varint(stream_data, &mut j) else { break };
        let Some(h3_len) = read_quic_varint(stream_data, &mut j) else { break };
        let h3_len = h3_len as usize;
        if j + h3_len > stream_data.len() {
            break;
        }
        if h3_type == 0x01 && h3_len >= 2 {
            out.push(&stream_data[j..j + h3_len]);
        }
        j += h3_len;
    }
    out
}

struct PendingH3 {
    partial_headers: bool,
    is_server: bool,
    wall_ns: u128,
    ts: u64,
    method: String,
    path: String,
    ctx: Option<(String, String, u8)>,
    parent_ctx: Option<(String, String, u8)>,
    meta: HttpMeta,
}

impl PendingH3 {
    // The connection task can see an outgoing traceparent without the
    // originating task's parent. Never borrow a parent from a different URL.
    fn retain_parent_from(&mut self, other: Self) {
        if self.parent_ctx.is_none() && self.ctx == other.ctx
            && self.method == other.method && self.path == other.path
            && self.meta.host == other.meta.host && self.meta.query == other.meta.query
        {
            self.parent_ctx = other.parent_ctx;
        }
    }
}

// IDs are scoped by direction: a CID issued by this peer appears as
// the destination of incoming packets, and vice versa.
type Cid = (char, [u8; 21]);

fn cid(dir: char, bytes: &[u8]) -> Cid {
    let mut id = [0; 21];
    id[0] = bytes.len() as u8;
    id[1..=bytes.len()].copy_from_slice(bytes);
    (dir, id)
}

/// Decoder-local generation for one live connection. Never use a stream
/// index, task ID, socket descriptor or a peer's connection ID as this key.
#[derive(Clone, Copy)]
pub struct StreamConnection(u64);

#[derive(Default)]
struct Connections {
    ids: HashMap<Cid, u64>,
    order: VecDeque<Cid>,
    sequence: u64,
}

impl Connections {
    fn open(&mut self) -> StreamConnection {
        self.sequence += 1;
        StreamConnection(self.sequence)
    }

    fn remember(&mut self, key: Cid, connection: u64) {
        if let Some(old) = self.ids.get_mut(&key) {
            if *old != connection {
                *old = 0; // Ambiguous. Never bind a response to the wrong connection.
            }
            return;
        }
        if self.order.len() >= MAX_PENDING * 4 {
            if let Some(expired) = self.order.pop_front() {
                self.ids.remove(&expired);
            }
        }
        self.order.push_back(key);
        self.ids.insert(key, connection);
    }

    fn handshake(&mut self, dst: Cid, src: Cid) {
        let connection = match (self.ids.get(&dst), self.ids.get(&src)) {
            (Some(a), Some(b)) if a != b => return,
            (Some(id), _) | (_, Some(id)) => *id,
            _ => self.open().0,
        };
        self.remember(dst, connection);
        self.remember(src, connection);
    }
}

// These counters describe observations, not the negotiated cipher or the
// number of network packets. A single packet can contain multiple streams.
#[derive(Default)]
struct Http3Stats {
    envelopes: u64,
    handshakes: u64,
    routed: u64,
    unknown_cid: u64,
    ambiguous_cid: u64,
    routed_stream_frames: u64,
    routed_header_blocks: u64,
    routed_qpack_failed: u64,
    requests: u64,
    responses: u64,
    quinn_statuses: u64,
    ambiguous_responses: u64,
    guarded_responses: u64,
    unmatched_responses: u64,
    completed: u64,
    incomplete: u64,
    expired: u64,
    duplicate_observations: u64,
    unconfirmed_candidates: u64,
    fallback_partial_headers: u64,
}

pub struct Http3Decoder {
    stats: Http3Stats,
    // None marks a W3C identity observed on more than one route.
    routed_contexts: HashMap<PendingKey, Option<PendingKey>>,
    context_order: VecDeque<(String, bool, u64)>,
    connections: Connections,
    prefixes: HeaderPrefixes,
    service: String,
    source: String,
    pending: HashMap<PendingKey, PendingH3>,
    fallback_age: BTreeSet<(u64, PendingKey)>,
    fallback_wait_ns: u64,
    late_until: HashMap<(bool, u64), u64>,
    late_overflow_until: u64,
}

impl Http3Decoder {
    pub fn new(service: String, source: String) -> Self {
        Self {
            service,
            source,
            pending: HashMap::new(),
            fallback_age: BTreeSet::new(),
            fallback_wait_ns: DEFAULT_FALLBACK_WAIT_MS * 1_000_000,
            late_until: HashMap::new(),
            late_overflow_until: 0,
            stats: Http3Stats::default(),
            routed_contexts: Default::default(),
            context_order: Default::default(),
            connections: Connections::default(),
            prefixes: HeaderPrefixes::default(),
        }
    }

    pub(crate) fn stats(&self) -> serde_json::Value {
        let s = &self.stats;
        json!({
            "envelopes": s.envelopes,
            "handshakes": s.handshakes,
            "routed": s.routed,
            "unknown_cid": s.unknown_cid,
            "ambiguous_cid": s.ambiguous_cid,
            "invalid_envelopes": s.envelopes - s.handshakes - s.routed - s.unknown_cid - s.ambiguous_cid,
            "routed_stream_frames": s.routed_stream_frames,
            "routed_header_blocks": s.routed_header_blocks,
            "routed_qpack_failed": s.routed_qpack_failed,
            "incomplete_prefixes": self.prefixes.partial.len(),
            "requests": s.requests,
            "responses": s.responses,
            "quinn_statuses": s.quinn_statuses,
            "ambiguous_responses": s.ambiguous_responses,
            "guarded_responses": s.guarded_responses,
            "unmatched_responses": s.unmatched_responses,
            "completed": s.completed,
            "incomplete": s.incomplete,
            "expired": s.expired,
            "duplicate_observations": s.duplicate_observations,
            "unconfirmed_candidates": s.unconfirmed_candidates,
            "fallback_partial_headers": s.fallback_partial_headers,
            "pending": self.pending.len(),
        })
    }

    pub(crate) fn set_fallback_wait_ms(&mut self, ms: u64) {
        self.fallback_wait_ns = ms.saturating_mul(1_000_000);
    }

    fn remove_pending(&mut self, key: &PendingKey) -> Option<PendingH3> {
        let p = self.pending.remove(key)?;
        if !self.fallback_age.is_empty() && key.0.starts_with("0x") {
            self.fallback_age.remove(&(p.ts, key.clone()));
        }
        Some(p)
    }

    // Only the unrouteable fallback uses a capture-time deadline. A routed
    // stream can legitimately remain open for much longer than this window.
    fn expire_fallback(
        &mut self, now: u64, out: &mut Vec<SpanRecord>, next_id: &mut dyn FnMut(usize) -> String,
    ) {
        while let Some((ts, _)) = self.fallback_age.first() {
            if self.fallback_wait_ns == 0 || now.saturating_sub(*ts) < self.fallback_wait_ns {
                break;
            }
            let (_, key) = self.fallback_age.pop_first().unwrap();
            let Some(p) = self.pending.remove(&key) else { continue };
            self.stats.expired += 1;
            // A late unrouteable reply must not immediately be assigned to
            // another connection that happens to use the same stream number.
            let until = now.saturating_add(self.fallback_wait_ns);
            if self.late_until.len() >= MAX_PENDING {
                // Bound memory and avoid rescanning the entire map per expiry.
                // Preserve the longest outstanding guard if keys must be discarded.
                self.late_overflow_until = self.late_until.values().copied()
                    .max().unwrap_or(0).max(self.late_overflow_until);
                self.late_until.clear();
            }
            self.late_until.insert((key.1, key.2), until);
            self.emit_unfinished(&key.0, p, None, now, out, next_id);
        }
    }

    // QHS1 carries only the stream, final status and request traceparent.
    // Never use the single-outstanding-stream heuristic for this source.
    fn quinn_status(&mut self, l: &Line, out: &mut Vec<SpanRecord>, next_id: &mut dyn FnMut(usize) -> String) {
        let b = &l.payload;
        if !self.source.ends_with("rustls_trampoline") || !matches!(l.dir, 'W' | 'R')
            || b.len() != 69 || !b.starts_with(b"QHS1")
        {
            return;
        }
        let stream = u64::from_be_bytes(b[4..12].try_into().unwrap());
        let code = u16::from_be_bytes([b[12], b[13]]);
        if stream >= 1 << 62 || stream % 4 != 0 || !(200..=599).contains(&code) {
            return;
        }
        let Some((trace, span, _)) = std::str::from_utf8(&b[14..]).ok().and_then(parse_traceparent) else {
            return;
        };
        let fallback = (format!("0x-w3c-{trace}-{span}"), l.dir == 'W', stream);
        self.stats.responses += 1;
        // A routed observation moves the request out of the fallback map key.
        // The bounded alias cache may outlive that request, so verify its owner.
        let key = match self.routed_contexts.get(&fallback) {
            Some(Some(route)) => route.clone(),
            Some(None) => {
                self.stats.ambiguous_responses += 1;
                return;
            }
            None => fallback,
        };
        if !self.pending.get(&key).is_some_and(|p| {
            p.ts <= l.ts && p.ctx.as_ref().is_some_and(|(t, s, _)| t == &trace && s == &span)
        }) {
            self.stats.unmatched_responses += 1;
            return;
        }
        let pending = self.remove_pending(&key).unwrap();
        self.stats.quinn_statuses += 1;
        self.emit(pending, Some(code), None, l.ts, out, next_id);
    }

    pub fn process(
        &mut self,
        l: &Line,
        out: &mut Vec<SpanRecord>,
        next_id: &mut dyn FnMut(usize) -> String,
    ) {
        if !self.fallback_age.is_empty() {
            self.expire_fallback(l.ts, out, next_id);
        }
        if l.conn == "0x8" {
            return self.quinn_status(l, out, next_id);
        }
        let reverse = if l.dir == 'R' { 'W' } else { 'R' };
        let mut connection = None;
        let mut payload = l.payload.as_slice();
        if l.conn == "0x7" {
            self.stats.envelopes += 1;
            let [d, s, rest @ ..] = payload else { return };
            let (d, s) = (usize::from(*d), usize::from(*s));
            if !(1..=20).contains(&d) || s > 20 || rest.len() < d + s { return; }
            let dst = cid(l.dir, &rest[..d]);
            if s != 0 {
                self.stats.handshakes += 1;
                self.connections.handshake(dst, cid(reverse, &rest[d..d+s]));
                return;
            }
            let Some(&id) = self.connections.ids.get(&dst) else {
                self.stats.unknown_cid += 1;
                return;
            };
            if id == 0 {
                self.stats.ambiguous_cid += 1;
                return;
            }
            self.stats.routed += 1;
            connection = Some(id);
            payload = &rest[d..];
        }
        let mut partial_requests = Vec::new();
        let blocks = quic_streams(payload, |issued| {
            if let Some(id) = connection {
                self.connections.remember(cid(reverse, issued), id);
            }
        }, |stream_id, block| {
            if connection.is_none() {
                self.stats.fallback_partial_headers += 1;
                if l.conn.starts_with("0x") && self.source.ends_with("rustls_trampoline") {
                    partial_requests.push((stream_id, block));
                }
            }
        });
        for (stream_id, block) in partial_requests {
            self.process_headers(l, l, None, stream_id, block, true, out, next_id);
        }
        for (stream_id, offset, data) in blocks {
            if let Some(id) = connection {
                self.routed_chunk((id, l.dir, stream_id), offset, data, l, out, next_id);
            } else if offset == 0 && let Some(end) = initial_headers_end(data) {
                for block in h3_headers(&data[..end]) {
                    self.process_headers(l, l, None, stream_id, block, false, out, next_id);
                }
            }
        }
    }

    /// Allocate once per connection lifetime, including after reuse of a local handle.
    pub fn open_connection(&mut self) -> StreamConnection {
        self.connections.open()
    }

    /// Decode an already observed HTTP/3 stream fragment, without QUIC packet
    /// framing. The caller supplies the full stream ID and absolute offset.
    /// The line's connection string is ignored. Pending polls and EOF carry no data.
    pub fn process_stream_chunk(
        &mut self, connection: StreamConnection, stream_id: u64, offset: u64, line: &Line,
        out: &mut Vec<SpanRecord>, next_id: &mut dyn FnMut(usize) -> String,
    ) {
        if stream_id % 4 != 0 || stream_id >= 1 << 62 || !matches!(line.dir, 'W' | 'R')
            || line.payload.is_empty()
        {
            return;
        }
        if !self.fallback_age.is_empty() {
            self.expire_fallback(line.ts, out, next_id);
        }
        self.routed_chunk((connection.0, line.dir, stream_id), offset, &line.payload, line, out, next_id);
    }

    fn routed_chunk(
        &mut self, key: StreamKey, offset: u64, data: &[u8], l: &Line,
        out: &mut Vec<SpanRecord>, next_id: &mut dyn FnMut(usize) -> String,
    ) {
        self.stats.routed_stream_frames += 1;
        let first = self.prefixes.partial.get_mut(&key).and_then(|p| p.first.take());
        let Some(bytes) = self.prefixes.push(key, offset, data) else {
            if let Some(prefix) = self.prefixes.partial.get_mut(&key) {
                if prefix.created == 0 {
                    prefix.created = l.ts;
                }
                prefix.first = first.or_else(|| (offset == 0).then(|| Line {
                    dir: l.dir, ts: l.ts, wall_ns: l.wall_ns,
                    parent_ctx: l.parent_ctx.clone(),
                    conn: String::new(), payload: Vec::new(),
                }));
            }
            return;
        };
        for block in h3_headers(&bytes) {
            self.process_headers(l, first.as_ref().unwrap_or(l), Some(key.0), key.2, block, false, out, next_id);
        }
    }

    fn process_headers(
        &mut self, l: &Line, start: &Line, connection: Option<u64>, stream_id: u64, block: &[u8],
        truncated: bool, out: &mut Vec<SpanRecord>, next_id: &mut dyn FnMut(usize) -> String,
    ) {
        let routed = connection.is_some();
        let route = connection.map(|id| format!("cid:{id}"));
        let conn = route.as_deref().unwrap_or(&l.conn);
        if !truncated {
            self.stats.routed_header_blocks += u64::from(routed);
        }
        let Some(hdrs) = (if truncated {
            decode_qpack_prefix(block)
        } else {
            decode_qpack_block(block)
        }) else {
            if !truncated {
                self.stats.routed_qpack_failed += u64::from(routed);
            }
            return;
        };
        let (mut method, mut path, mut status_code, mut ctx) = (None, None, None, None);
        let mut meta = HttpMeta::default();
        for (k, v) in hdrs {
            match k.as_str() {
                ":method" => method = Some(v),
                ":path" => {
                    if let Some((_, q)) = v.split_once('?') {
                        let q = q.split('#').next().unwrap_or("");
                        if !q.is_empty() {
                            meta.query = Some(q.chars().take(512).collect());
                        }
                    }
                    path = Some(v.split(['?', '#']).next().unwrap_or("/").to_owned());
                }
                ":authority" | "host" => meta.host = Some(v.chars().take(256).collect()),
                "user-agent" => meta.user_agent = Some(v.chars().take(256).collect()),
                "x-amz-target" => meta.amz_target = Some(v.chars().take(256).collect()),
                "authorization" => {
                    if let Some(sig) = http1::parse_aws_sigv4(&v) {
                        meta.aws_sigv4 = Some(sig);
                    }
                }
                "x-clickhouse-database" => {
                    meta.clickhouse_db = Some(v.chars().take(128).collect());
                    meta.has_clickhouse_hdr = true;
                }
                "x-clickhouse-format" => {
                    meta.clickhouse_format = Some(v.chars().take(64).collect());
                    meta.has_clickhouse_hdr = true;
                }
                ":status" => status_code = v.parse::<u16>().ok(),
                "traceparent" => ctx = parse_traceparent(&v),
                _ => {}
            }
        }
        if let (Some(method), Some(path)) = (method, path) {
            let is_server = l.dir == 'R';
            let mut key = (conn.to_owned(), is_server, stream_id);
            let parent_ctx = start.parent_ctx.as_ref().filter(|(pt, ps, _)| {
                !is_server && ctx.as_ref().is_none_or(|(t, s, _)| pt == t && ps != s)
            }).cloned();
            let mut request = PendingH3 {
                partial_headers: truncated, is_server, wall_ns: start.wall_ns, ts: start.ts,
                method, path, ctx, parent_ctx, meta,
            };
            // Either observation can arrive first. Only the routed copy
            // supplies the connection, request timing and response identity.
            let mut promoted = false;
            if let Some((trace, span, _)) = &request.ctx
                && self.source.ends_with("rustls_trampoline")
            {
                let fallback = (format!("0x-w3c-{trace}-{span}"), is_server, stream_id);
                if routed {
                    if let Some(earlier) = self.remove_pending(&fallback) {
                        request.retain_parent_from(earlier);
                        self.stats.duplicate_observations += 1;
                        promoted = true;
                    }
                    if let Some(previous) = self.routed_contexts.get_mut(&fallback) {
                        if previous.as_ref() != Some(&key) {
                            *previous = None;
                        }
                    } else {
                        self.routed_contexts.insert(fallback.clone(), Some(key.clone()));
                        self.context_order.push_back(fallback);
                        if self.context_order.len() > MAX_PENDING {
                            self.routed_contexts.remove(&self.context_order.pop_front().unwrap());
                        }
                    }
                } else if conn.starts_with("0x") {
                    if let Some(route) = self.routed_contexts.get(&fallback) {
                        if let Some(existing) = route.as_ref().and_then(|k| self.pending.get_mut(k)) {
                            existing.retain_parent_from(request);
                        }
                        self.stats.duplicate_observations += 1;
                        return;
                    }
                    if let Some(existing) = self.pending.get_mut(&fallback) {
                        existing.retain_parent_from(request);
                        self.stats.duplicate_observations += 1;
                        return;
                    }
                    key = fallback;
                }
            }
            self.stats.requests += u64::from(!promoted);
            if self.pending.len() >= MAX_PENDING && !self.pending.contains_key(&key) {
                let victim = self.fallback_age.first().map(|(_, key)| key.clone())
                    .or_else(|| self.pending.iter().min_by_key(|(_, p)| p.ts).map(|(k, _)| k.clone()));
                if let Some(oldest) = victim
                    && let Some(old) = self.remove_pending(&oldest)
                {
                    self.emit_unfinished(&oldest.0, old, None, l.ts, out, next_id);
                }
            }
            if !routed && conn.starts_with("0x") && self.source.ends_with("rustls_trampoline") {
                self.remove_pending(&key);
                self.fallback_age.insert((start.ts, key.clone()));
            }
            self.pending.insert(key, request);
        } else if !truncated && let Some(code @ 200..=599) = status_code {
            self.stats.responses += 1;
            let is_server = l.dir == 'W';
            let mut key = (conn.to_owned(), is_server, stream_id);
            // Ring's encrypt/decrypt hooks report different scratch addresses.
            // Match only a unique outstanding stream for this direction.
            if self.source.ends_with("rustls_trampoline") && conn.starts_with("0x") {
                if self.late_overflow_until > l.ts
                    || self.late_until.get(&(is_server, stream_id)).is_some_and(|&until| until > l.ts)
                {
                    self.stats.guarded_responses += 1;
                    return;
                }
                // A CID-scoped request may also produce an anonymous copy of
                // its reply. It competes for the stream but needs an exact ID.
                let mut matches = self.pending.keys().filter(|(conn, server, stream)| {
                    *server == is_server && *stream == stream_id
                        && (conn.starts_with("0x") || conn.starts_with("cid:"))
                });
                let Some(candidate) = matches.next() else {
                    self.stats.unmatched_responses += 1;
                    return;
                };
                if matches.next().is_some() {
                    self.stats.ambiguous_responses += 1;
                    return;
                }
                if !candidate.0.starts_with("0x") || self.pending[candidate].ts > l.ts {
                    self.stats.unmatched_responses += 1;
                    return;
                }
                key = candidate.clone();
            }
            let Some(p) = self.remove_pending(&key) else {
                self.stats.unmatched_responses += 1;
                return;
            };
            self.emit(p, Some(code), None, l.ts, out, next_id);
        }
    }

    pub(crate) fn drain(
        &mut self, signal: Option<&str>, end: u64, out: &mut Vec<SpanRecord>,
        next_id: &mut dyn FnMut(usize) -> String,
    ) {
        self.fallback_age.clear();
        self.late_until.clear();
        self.late_overflow_until = 0;
        for ((conn, _, _), pending) in std::mem::take(&mut self.pending) {
            self.emit_unfinished(&conn, pending, signal, end, out, next_id);
        }
    }

    fn emit_unfinished(
        &mut self, conn: &str, p: PendingH3, signal: Option<&str>, end: u64,
        out: &mut Vec<SpanRecord>, next_id: &mut dyn FnMut(usize) -> String,
    ) {
        // Legacy scratch buffers are also tested against other protocols and
        // can contain partial duplicates. With neither a response, a routed
        // connection nor valid context, a buffer alone cannot establish HTTP/3.
        if conn.starts_with("0x") && self.source.ends_with("rustls_trampoline")
            && p.ctx.is_none() && p.parent_ctx.is_none()
        {
            self.stats.unconfirmed_candidates += 1;
            return;
        }
        self.emit(p, None, signal, end, out, next_id);
    }

    fn emit(
        &mut self, p: PendingH3, code: Option<u16>, signal: Option<&str>, end: u64,
        out: &mut Vec<SpanRecord>, next_id: &mut dyn FnMut(usize) -> String,
    ) {
        let (trace_id, span_id, parent_span_id, trace_flags) = match (&p.ctx, &p.parent_ctx, p.is_server) {
            (Some((t, s, f)), _, true) => (t.clone(), next_id(8), Some(s.clone()), *f),
            (Some((t, s, f)), Some((pt, ps, _)), false) if pt == t => (t.clone(), s.clone(), Some(ps.clone()), *f),
            (Some((t, s, f)), _, false) => (t.clone(), s.clone(), None, *f),
            (None, Some((pt, ps, pf)), false) => (pt.clone(), next_id(8), Some(ps.clone()), *pf),
            (None, _, _) => (next_id(16), next_id(8), None, 1),
        };
        let mut attributes = BTreeMap::new();
        if p.partial_headers {
            attributes.insert("agent.http3.partial_headers".into(), json!(true));
        }
        attributes.insert("agent.https.source".into(), json!(self.source));
        attributes.insert("network.protocol.version".into(), json!("3"));
        attributes.insert("network.transport".into(), json!("udp"));
        attributes.insert("http.request.method".into(), json!(p.method));
        let (status, outcome) = if let Some(code) = code {
            self.stats.completed += 1;
            attributes.insert("http.response.status_code".into(), json!(code));
            (if code >= 500 { "ERROR" } else { "UNSET" }, "response")
        } else {
            self.stats.incomplete += 1;
            attributes.insert("agent.response_observed".into(), json!(false));
            if let Some(signal) = signal {
                attributes.insert("error.type".into(), json!("process_crash"));
                attributes.insert("process.exit.signal".into(), json!(signal));
                ("ERROR", "crash")
            } else {
                ("UNSET", "response_unobserved")
            }
        };
        attributes.insert("url.path".into(), json!(p.path));
        attributes.insert("url.scheme".into(), json!("https"));

        let mut kind = if p.is_server { "SERVER" } else { "CLIENT" };
        let name = if !p.is_server
            && let Some(enr) = semantic::enrich_http_client(&p.method, &p.path, &p.meta)
        {
            for (k, v) in enr.attrs {
                attributes.insert(k.into(), v);
            }
            if let Some(ko) = enr.kind_override {
                kind = ko;
            }
            enr.span_name.unwrap_or(p.method)
        } else {
            p.method
        };

        out.push(SpanRecord {
            service_name: self.service.clone(),
            trace_id,
            span_id,
            parent_span_id,
            trace_flags,
            kind: kind.into(),
            name,
            start_unix_ns: p.wall_ns as u64,
            duration_ns: if code.is_none() && signal.is_none() { 0 } else { end.saturating_sub(p.ts) },
            status: status.into(),
            outcome: Some(outcome.into()),
            attributes,
        });
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn qpack_huffman_names_values_and_bad_padding() {
        let path = [0, 0, 0x51, 0x85, 0x62, 0x81, 0xd4, 0x56, 0x03];
        assert_eq!(decode_qpack_block(&path).unwrap(), [(":path".into(), "/lane/1".into())]);
        let name = [
            0, 0, 0x2f, 1, 0x4d, 0x83, 0x21, 0x6b, 0x1d, 0x85, 0xa9, 0x3f, 1, b'x',
        ];
        assert_eq!(decode_qpack_block(&name).unwrap(), [("traceparent".into(), "x".into())]);
        for n in 0..name.len() {
            assert!(decode_qpack_block(&name[..n]).is_none());
        }
        // A bad literal must invalidate even an otherwise valid GET.
        for bad in [&[0x81, 0xff][..], &[0x81, 0x00], &[0x82, 0xd9]] {
            let mut block = vec![0, 0, 0xd1, 0x51];
            block.extend_from_slice(bad);
            assert!(decode_qpack_block(&block).is_none());
        }
    }

    #[test]
    fn informational_sections_wait_for_complete_final_headers() {
        let mut bytes = vec![1, 4, 0, 0, 0xff, 0, 1, 3, 0, 0, 0xd8];
        assert_eq!(initial_headers_end(&bytes), None);
        bytes.extend([1, 3, 0, 0, 0xdc]);
        for at in 1..bytes.len() {
            let mut state = HeaderPrefixes::default();
            let key = (1, 'R', 0);
            assert!(state.push(key, 0, &bytes[..at]).is_none());
            let complete = state.push(key, at as u64, &bytes[at..]).unwrap();
            assert_eq!(complete.as_ref(), bytes);
            assert!(state.partial.is_empty());
        }
    }

    #[test]
    fn header_prefix_handles_all_splits_retransmission_and_collisions() {
        let reply = [1, 3, 0, 0, 0xd9];
        let key = (1, 'R', 0);
        for at in 1..reply.len() {
            let mut state = HeaderPrefixes::default();
            let (head, tail) = reply.split_at(at);
            assert!(state.push(key, at as u64, tail).is_none());
            assert!(state.push(key, at as u64, tail).is_none());
            assert!(state.push((2, 'R', 0), 0, head).is_none());
            assert!(state.push((1, 'W', 0), 0, head).is_none());
            assert_eq!(state.push(key, 0, head).unwrap().as_ref(), reply);
            assert!(state.push(key, 0, &reply).is_none());
            assert_eq!(state.partial.len(), 2);
        }
        let mut state = HeaderPrefixes::default();
        assert!(state.push(key, 0, &[1, 3]).is_none());
        assert!(state.push(key, 1, &[4, 0, 0, 0xd9]).is_none());
        assert!(state.partial.is_empty());
        for id in 2..200 {
            assert!(state.push((id, 'R', 0), 1, &[3]).is_none());
        }
        assert_eq!(state.partial.len(), PARTIAL_LIMIT);
        assert!(state.push((999, 'R', 0), u64::MAX, &reply).is_none());
    }

    fn put_varint(out: &mut Vec<u8>, v: u64) {
        if v < 64 {
            out.push(v as u8);
        } else if v < 16384 {
            out.extend_from_slice(&((v as u16) | 0x4000).to_be_bytes());
        } else {
            out.extend_from_slice(&((v as u32) | 0x8000_0000).to_be_bytes());
        }
    }

    fn qpack_lit_name_ref(out: &mut Vec<u8>, static_idx: u8, val: &str) {
        // 01 N=0 T=1 idx(4+)
        assert!(static_idx < 15);
        out.push(0x50 | static_idx);
        assert!(val.len() < 127);
        out.push(val.len() as u8); // H=0
        out.extend_from_slice(val.as_bytes());
    }

    fn qpack_lit(out: &mut Vec<u8>, name: &str, val: &str) {
        // 001 N=0 H=0 name_len(3+)
        if name.len() < 7 {
            out.push(0x20 | (name.len() as u8));
        } else {
            out.push(0x27);
            out.push((name.len() - 7) as u8);
        }
        out.extend_from_slice(name.as_bytes());
        assert!(val.len() < 127);
        out.push(val.len() as u8);
        out.extend_from_slice(val.as_bytes());
    }

    fn quic_stream_h3_headers(stream_id: u64, qpack_payload: &[u8]) -> Vec<u8> {
        let mut h3 = vec![0x01]; // HEADERS
        put_varint(&mut h3, qpack_payload.len() as u64);
        h3.extend_from_slice(qpack_payload);

        let mut pkt = vec![0x0a]; // STREAM frame with LEN bit (0x08 | 0x02)
        put_varint(&mut pkt, stream_id);
        put_varint(&mut pkt, h3.len() as u64);
        pkt.extend_from_slice(&h3);
        pkt
    }

    #[test]
    fn unknown_frame_before_status_is_opaque_even_across_chunks() {
        // The extension payload resembles a 503. Only the subsequent 200 counts.
        let data = [0x21, 5, 1, 3, 0, 0, 0xdc, 1, 3, 0, 0, 0xd9];
        for split in 0..data.len() {
            let mut prefixes = HeaderPrefixes::default();
            let key = (1, 'R', 0);
            assert!(prefixes.push(key, 0, &data[..split]).is_none());
            let complete = prefixes.push(key, split as u64, &data[split..]).unwrap();
            assert_eq!(h3_headers(&complete), [&[0, 0, 0xd9][..]]);
        }
        // DATA before HEADERS is invalid and must not be skipped like an extension.
        let mut invalid = data;
        invalid[0] = 0;
        let mut state = HeaderPrefixes::default();
        let head = state.push((1, 'R', 0), 0, &invalid).unwrap();
        assert!(h3_headers(&head).is_empty());
    }

    #[test]
    fn literal_status_must_be_unique_and_three_digits() {
        for value in ["+20", "+200", "0200", "099", "600", "200", "503"] {
            let mut fields = vec![0, 0];
            qpack_lit(&mut fields, ":status", value);
            assert_eq!(decode_qpack_block(&fields).is_some(), matches!(value, "200" | "503"));
            fields.push(0xd9);
            assert!(decode_qpack_block(&fields).is_none());
        }
    }

    #[test]
    fn short_response_requires_one_valid_status_per_field_section() {
        for (frame, expected) in [
            (vec![1, 4, 0, 0, 0xd9, 0xdc], None), // two statuses in one section
            (vec![1, 4, 0, 0, 0xd8, 0xdc, 1, 3, 0, 0, 0xd9], None),
            (vec![1, 4, 0, 0, 0xd9], None), // FIN before a complete section
            (vec![1, 3, 0, 0, 0xd8], None), // only 103
            (vec![1, 3, 0, 0, 0xd8, 1, 3, 0, 0, 0xdc], Some(503)),
            (vec![1, 3, 0, 0, 0xd9], Some(200)),
        ] {
            for at in 1..frame.len() {
                let mut dec = Http3Decoder::new("client".into(), "reference".into());
                let connection = dec.open_connection();
                let mut spans = Vec::new();
                let mut ids = |n| "1".repeat(2*n);
                let mut line = Line {
                    dir: 'W', conn: String::new(), ts: 1, wall_ns: 1,
                    payload: vec![1, 5, 0, 0, 0xd1, 0xd7, 0xc1], parent_ctx: None,
                };
                dec.process_stream_chunk(connection, 0, 0, &line, &mut spans, &mut ids);
                line.dir = 'R';
                line.ts = 2;
                line.payload = frame[..at].to_vec();
                dec.process_stream_chunk(connection, 0, 0, &line, &mut spans, &mut ids);
                assert!(spans.is_empty(), "premature response at {at} for {frame:?}");
                line.ts = 3;
                line.payload = frame[at..].to_vec();
                dec.process_stream_chunk(connection, 0, at as u64, &line, &mut spans, &mut ids);
                assert_eq!(spans.len(), usize::from(expected.is_some()), "{frame:?}");
                dec.drain(None, 4, &mut spans, &mut ids);
                assert_eq!(spans.len(), 1);
                assert_eq!(spans[0].attributes.get("http.response.status_code").cloned(),
                    expected.map(|code| json!(code)));
            }
        }
    }

    #[test]
    fn stream_chunk_stops_after_the_first_final_headers() {
        let mut dec = Http3Decoder::new("client".into(), "reference".into());
        let connection = dec.open_connection();
        let mut spans = Vec::new();
        let mut ids = |n| "1".repeat(2*n);
        let request = Line {
            dir: 'W', conn: String::new(), ts: 1, wall_ns: 1,
            payload: vec![1, 5, 0, 0, 0xd1, 0xd7, 0xc1], parent_ctx: None,
        };
        dec.process_stream_chunk(connection, 0, 0, &request, &mut spans, &mut ids);
        // A bad trailer containing :status must not become a second response.
        let response = Line {
            dir: 'R', ts: 2, wall_ns: 2,
            payload: vec![1, 3, 0, 0, 0xd9, 0, 1, 42, 1, 3, 0, 0, 0xdc], ..request
        };
        dec.process_stream_chunk(connection, 0, 0, &response, &mut spans, &mut ids);
        assert_eq!(spans.len(), 1);
        assert_eq!(spans[0].attributes["http.response.status_code"], 200);
        assert_eq!(dec.stats.responses, 1);
        assert_eq!(dec.stats.unmatched_responses, 0);
    }

    #[test]
    fn quinn_chunks_keep_stream_kind_connection_and_offsets() {
        let mut dec = Http3Decoder::new("client".into(), "reference".into());
        let connections = [dec.open_connection(), dec.open_connection()];
        let mut out = vec![];
        let mut push = |lane: usize, stream, dir, ts, offset, data: &[u8]| {
            let line = Line {
                ts, wall_ns: ts.into(), dir, conn: String::new(),
                payload: data.to_vec(), parent_ctx: None,
            };
            dec.process_stream_chunk(connections[lane], stream, offset, &line,
                                     &mut out, &mut |_| unreachable!());
        };
        for lane in 0..2 {
            let mut fields = vec![0, 0, 0xd1, 0xd7];
            qpack_lit_name_ref(&mut fields, 1, &format!("/lane/{lane}?token=SECRET"));
            qpack_lit(&mut fields, "traceparent", &format!("00-{:032x}-{:016x}-01", lane+1, lane+3));
            let mut head = vec![1];
            put_varint(&mut head, fields.len() as u64);
            push(lane, 2, 'W', 1, 0, &[0, 4, 0]); // SETTINGS, also index 0
            push(lane, 0, 'W', 2, 0, &head);
            push(lane, 0, 'W', 4, head.len() as u64, &fields);
            push(lane, 3, 'R', 5, 0, &[1, 3, 0, 0, 0xdb]); // wrong stream type
        }
        push(0, 0, 'R', 6, 4, &[0xdc]);
        push(1, 0, 'R', 7, 0, &[1, 3]);
        push(0, 0, 'R', 8, 0, &[1, 3]);
        push(1, 0, 'R', 9, 2, &[0, 0, 0xd9]);
        push(1, 0, 'R', 10, 0, &[1, 3, 0, 0, 0xd9]); // replay
        push(0, 0, 'R', 11, 2, &[0, 0]);
        assert_eq!(out.len(), 2);
        for (span, (path, status, duration)) in out.iter().zip([
            ("/lane/1", 200, 7), ("/lane/0", 503, 9)
        ]) {
            assert_eq!(span.attributes["url.path"], path);
            assert_eq!(span.attributes["http.response.status_code"], status);
            assert_eq!(span.duration_ns, duration);
            assert!(!serde_json::to_string(span).unwrap().contains("SECRET"));
        }
        assert_eq!(dec.stats.unmatched_responses, 0);
        assert!(dec.pending.is_empty() && dec.prefixes.partial.is_empty());
    }

    #[test]
    fn outbound_context_is_never_its_own_parent() {
        let mut dec = Http3Decoder::new("test".into(), "preload_rustls_trampoline".into());
        let mut headers = vec![0, 0, 0xd1, 0xd7, 0xc1];
        let (trace, span) = ("11111111111111111111111111111111", "2222222222222222");
        qpack_lit(&mut headers, "traceparent", &format!("00-{trace}-{span}-01"));
        let req = Line {
            dir: 'W', conn: "0x123".into(), ts: 1, wall_ns: 1,
            payload: quic_stream_h3_headers(0, &headers),
            parent_ctx: Some((trace.into(), span.into(), 1)),
        };
        let mut out = vec![];
        dec.process(&req, &mut out, &mut |_| unreachable!());
        dec.drain(Some("SIGABRT"), 8, &mut out, &mut |_| unreachable!());
        assert_eq!(out.len(), 1);
        assert_eq!(out[0].span_id, span);
        assert_eq!(out[0].parent_span_id, None);
        assert_eq!(out[0].outcome.as_deref(), Some("crash"));
    }

    #[test]
    fn fallback_expiry_does_not_assign_a_late_reply_to_the_next_request() {
        let mut dec = Http3Decoder::new("test".into(), "preload_rustls_trampoline".into());
        dec.set_fallback_wait_ms(1);
        let mut out = vec![];
        let mut ids = |n| "2".repeat(2*n);
        let request = |ts, id| {
            let mut headers = vec![0, 0, 0xd1, 0xd7, 0xc1];
            qpack_lit(&mut headers, "traceparent",
                &format!("00-11111111111111111111111111111111-{id:016x}-01"));
            Line { dir: 'W', conn: "0x100".into(), payload: quic_stream_h3_headers(0, &headers),
                wall_ns: ts as u128, ts, parent_ctx: None }
        };
        dec.process(&request(1, 1), &mut out, &mut ids);
        dec.process(&request(999_999, 2), &mut out, &mut ids);
        assert!(out.is_empty());
        let reply = Line { dir: 'R', conn: "0x200".into(), ts: 1_000_001, wall_ns: 1_000_001,
            payload: quic_stream_h3_headers(0, &[0, 0, 0xdc]), parent_ctx: None };
        dec.process(&reply, &mut out, &mut ids);
        assert_eq!(out.len(), 1);
        assert_eq!(out[0].span_id, "0000000000000001");
        assert_eq!(out[0].outcome.as_deref(), Some("response_unobserved"));
        assert_eq!(dec.pending.len(), 1);
        dec.drain(Some("SIGABRT"), 1_000_002, &mut out, &mut ids);
        assert_eq!(out[1].outcome.as_deref(), Some("crash"));
        assert!(dec.fallback_age.is_empty());

        dec.set_fallback_wait_ms(0);
        dec.process(&request(1, 3), &mut out, &mut ids);
        dec.process(&reply, &mut out, &mut ids);
        assert_eq!(out[2].attributes["http.response.status_code"], 503);
        assert!(dec.fallback_age.is_empty());
        assert_eq!(dec.stats.expired, 1);
        assert_eq!(dec.stats.guarded_responses, 1);
        dec.process(&reply, &mut out, &mut ids);
        assert_eq!(dec.stats.unmatched_responses, 1);
        assert_eq!(out.len(), 3);
    }

    #[test]
    fn quinn_status_requires_exact_identity_and_an_active_request() {
        let tp = "00-11111111111111111111111111111111-aaaaaaaaaaaaaaaa-01";
        let mut dec = Http3Decoder::new("test".into(), "preload_rustls_trampoline".into());
        let mut out = vec![];
        let mut ids = |n| "2".repeat(2*n);
        let mut headers = vec![0, 0, 0xd1, 0xd7];
        qpack_lit_name_ref(&mut headers, 1, "/one?token=TEST_SECRET");
        qpack_lit(&mut headers, "traceparent", tp);
        let req = Line { dir: 'R', conn: "0x100".into(), payload: quic_stream_h3_headers(0, &headers),
            wall_ns: 10, ts: 5, parent_ctx: None };
        dec.process(&req, &mut out, &mut ids);
        let mut event = Line { dir: 'W', conn: "0x8".into(), payload: b"QHS1".to_vec(),
            wall_ns: 20, ts: 15, parent_ctx: None };
        event.payload.extend(0u64.to_be_bytes());
        event.payload.extend(503u16.to_be_bytes());
        event.payload.extend(tp.bytes());
        for len in 0..event.payload.len() {
            let mut bad = event.clone();
            bad.payload.truncate(len);
            dec.process(&bad, &mut out, &mut ids);
        }
        for (i, b) in [(0, 0), (11, 4), (11, 2), (12, 3), (17, b'2'), (50, b'b')] {
            let mut bad = event.clone();
            bad.payload[i] = b;
            dec.process(&bad, &mut out, &mut ids);
        }
        for bad in [Line { dir: 'R', ..event.clone() }, Line { ts: 4, ..event.clone() }] {
            dec.process(&bad, &mut out, &mut ids);
        }
        assert!(out.is_empty());
        dec.process(&event, &mut out, &mut ids);
        dec.process(&event, &mut out, &mut ids);
        dec.drain(Some("SIGABRT"), 20, &mut out, &mut ids);
        assert_eq!(out.len(), 1);
        assert_eq!(out[0].attributes["http.response.status_code"], 503);
        assert!(!serde_json::to_string(&out).unwrap().contains("TEST_SECRET"));
    }

    #[test]
    fn short_response_rejects_mixed_routes_and_non_unique_traceparents() {
        let tp = "00-11111111111111111111111111111111-aaaaaaaaaaaaaaaa-01";
        let mut dec = Http3Decoder::new("test".into(), "preload_rustls_trampoline".into());
        let mut out = vec![];
        let mut ids = |n| "2".repeat(2*n);
        let request = |tp: &str| {
            let mut headers = vec![0, 0, 0xd1, 0xd7, 0xc1];
            qpack_lit(&mut headers, "traceparent", tp);
            Line { dir: 'W', conn: "0x100".into(), payload: quic_stream_h3_headers(0, &headers),
                wall_ns: 10, ts: 10, parent_ctx: None }
        };
        let routed = |cid| {
            let mut packet = vec![1, 0, cid];
            packet.extend(request(tp).payload);
            [Line { conn: "0x7".into(), payload: vec![1, 1, cid, cid + 10], ..request(tp) },
             Line { conn: "0x7".into(), payload: packet, ..request(tp) }]
        };
        let other = "00-11111111111111111111111111111111-bbbbbbbbbbbbbbbb-01";
        dec.process(&request(other), &mut out, &mut ids);
        let mut reply = Line { dir: 'R', conn: "0x200".into(), ts: 9, wall_ns: 9,
            payload: quic_stream_h3_headers(0, &[0, 0, 0xdc]), parent_ctx: None };
        dec.process(&reply, &mut out, &mut ids);
        assert!(out.is_empty(), "a delayed observation predates the request");
        assert_eq!(dec.stats.unmatched_responses, 1);
        for line in routed(1) {
            dec.process(&line, &mut out, &mut ids);
        }
        reply.ts = 12;
        reply.wall_ns = 12;
        dec.process(&reply, &mut out, &mut ids);
        assert!(out.is_empty(), "a routed request may own the anonymous response");
        for line in routed(2) {
            dec.process(&line, &mut out, &mut ids);
        }
        reply.conn = "0x8".into();
        reply.payload = b"QHS1".to_vec();
        reply.payload.extend(0u64.to_be_bytes());
        reply.payload.extend(503u16.to_be_bytes());
        reply.payload.extend(tp.bytes());
        dec.process(&reply, &mut out, &mut ids);
        assert!(out.is_empty());
        assert_eq!(dec.stats.ambiguous_responses, 2);
        assert_eq!(dec.pending.len(), 3);
    }

    #[test]
    fn unfinished_requests_are_distinct_from_crashes_and_completed_responses() {
        for signal in [None, Some("SIGABRT")] {
            let mut dec = Http3Decoder::new("test".into(), "preload_rustls_trampoline".into());
            let mut out = vec![];
            let mut headers = vec![0, 0, 0xd1, 0xd7];
            qpack_lit_name_ref(&mut headers, 1, "/one?token=TEST_SECRET");
            qpack_lit(&mut headers, "traceparent", "00-11111111111111111111111111111111-aaaaaaaaaaaaaaaa-01");
            let line = Line { dir: 'R', conn: "0x100".into(), payload: quic_stream_h3_headers(0, &headers),
                wall_ns: 10, ts: 1, parent_ctx: None };
            let mut ids = |n| "2".repeat(2*n);
            dec.process(&line, &mut out, &mut ids);
            dec.process(&line, &mut out, &mut ids);
            assert!(out.is_empty());
            dec.drain(signal, 10, &mut out, &mut ids);
            dec.drain(signal, 11, &mut out, &mut ids);
            assert_eq!(out.len(), 1);
            let span = &out[0];
            assert_eq!(span.parent_span_id.as_deref(), Some("aaaaaaaaaaaaaaaa"));
            assert_eq!(span.attributes["url.path"], "/one");
            assert!(!span.attributes.contains_key("http.response.status_code"));
            assert!(!serde_json::to_string(span).unwrap().contains("TEST_SECRET"));
            assert_eq!(span.attributes["agent.response_observed"], false);
            if let Some(sig) = signal {
                assert_eq!(span.status, "ERROR");
                assert_eq!(span.attributes["process.exit.signal"], sig);
                assert_eq!(span.outcome.as_deref(), Some("crash"));
                assert_eq!(span.duration_ns, 9);
            } else {
                assert_eq!(span.status, "UNSET");
                assert_eq!(span.outcome.as_deref(), Some("response_unobserved"));
                assert_eq!(span.duration_ns, 0);
            }
        }
    }

    #[test]
    fn routing_is_bounded_and_rejects_conflicting_cids() {
        let mut routes = Connections::default();
        let dst = cid('W', &[1]);
        let src = cid('R', &[1]);
        routes.handshake(dst, src);
        routes.handshake(src, dst);
        assert_eq!(routes.ids[&dst], routes.ids[&src]);
        routes.remember(src, 2);
        assert_eq!(routes.ids[&src], 0);
        assert_eq!(routes.ids[&dst], 1);
        for id in 0..=MAX_PENDING * 4 {
            routes.remember(cid('R', &id.to_be_bytes()), 3);
        }
        assert_eq!(routes.ids.len(), MAX_PENDING * 4);
        assert!(!routes.ids.contains_key(&src));
        assert!(!routes.ids.contains_key(&dst));
    }

    #[test]
    fn malformed_or_unknown_routing_envelopes_do_not_consume_requests() {
        let mut dec = Http3Decoder::new("pair".into(), "preload_rustls_trampoline".into());
        let mut spans = Vec::new();
        for payload in [vec![], vec![1], vec![21, 0], vec![1, 21], vec![1, 1, 9], vec![1, 0, 9]] {
            let line = Line { dir: 'R', conn: "0x7".into(), payload, wall_ns: 1, ts: 1, parent_ctx: None };
            dec.process(&line, &mut spans, &mut |_| unreachable!());
        }
        assert!(spans.is_empty() && dec.pending.is_empty() && dec.connections.ids.is_empty());
        let stats = dec.stats();
        assert_eq!(stats["envelopes"], 6);
        assert_eq!(stats["invalid_envelopes"], 5);
        assert_eq!(stats["unknown_cid"], 1);
        assert_eq!(stats["completed"], 0);
    }

    // Synthetic input only. No assumptions about the order of the four
    // responses, the negotiated cipher or the sender's task/thread.
    #[test]
    fn stream_zero_all_response_orders_need_a_shared_connection_identity() {
        let mut orders = 0;
        for a in 0..4 {
            for b in 0..4 {
                for c in 0..4 {
                    if a == b || a == c || b == c {
                        continue;
                    }
                    let order = [a, b, c, 6 - a - b - c];
                    orders += 1;
                    for server in [false, true] {
                        for stable in [false, true] {
                            exercise_order(order, server, stable);
                        }
                    }
                }
            }
        }
        assert_eq!(orders, 24);
    }

    fn exercise_order(order: [usize; 4], server: bool, stable: bool) {
        let mut dec = Http3Decoder::new("probe".into(), "preload_rustls_trampoline".into());
        let mut out = vec![];
        let mut seq = 0usize;
        let mut ids = |n: usize| {
            seq += 1;
            format!("{seq:0width$x}", width = n * 2)
        };
        let request_dir = if server { 'R' } else { 'W' };
        let reply_dir = if server { 'W' } else { 'R' };
        let keys = [71, 13, 58, 42];
        let event = |lane: usize, dir: char, ts: u64, payload: Vec<u8>| Line {
            dir,
            conn: if stable {
                format!("session:{}", keys[lane])
            } else if dir == request_dir {
                format!("0x{:x}", keys[lane])
            } else {
                "0x999".into()
            },
            ts,
            wall_ns: u128::from(ts),
            payload,
            parent_ctx: None,
        };
        for lane in 0..4 {
            let mut headers = vec![0, 0, 0xd1, 0xd7];
            qpack_lit_name_ref(&mut headers, 1, &format!("/lane/{lane}"));
            qpack_lit(&mut headers, "traceparent", &format!(
                "00-{:032x}-{:016x}-01", 100 + lane, 200 + lane
            ));
            let frame = quic_stream_h3_headers(0, &headers);
            dec.process(&event(lane, request_dir, 10 + lane as u64, frame), &mut out, &mut ids);
        }
        assert_eq!(dec.pending.len(), 4);
        for (index, lane) in order.into_iter().enumerate() {
            let code = [0xd9, 0xdb, 0xdc, 0xda][lane];
            let frame = quic_stream_h3_headers(0, &[0, 0, code]);
            let ts = 20 + index as u64;
            dec.process(&event(lane, reply_dir, ts, frame), &mut out, &mut ids);
            if stable {
                assert_eq!(out.len(), index + 1);
                let span = &out[index];
                assert_eq!(span.kind, if server { "SERVER" } else { "CLIENT" });
                assert_eq!(span.trace_id, format!("{:032x}", 100 + lane));
                assert_eq!(span.attributes["url.path"], format!("/lane/{lane}"));
                assert_eq!(span.attributes["http.response.status_code"], [200, 404, 503, 304][lane]);
                assert_eq!(span.duration_ns, ts - (10 + lane as u64));
                let id = format!("{:016x}", 200 + lane);
                if server {
                    assert_eq!(span.parent_span_id.as_ref(), Some(&id));
                } else {
                    assert_eq!(span.span_id, id);
                }
            } else {
                assert!(out.is_empty(), "ambiguous response matched by order");
            }
        }
        assert_eq!(dec.stats.responses, 4);
        assert_eq!(dec.stats.ambiguous_responses, if stable { 0 } else { 4 });
        assert_eq!(dec.stats.completed, if stable { 4 } else { 0 });
        dec.drain(None, 30, &mut out, &mut ids);
        assert_eq!(out.len(), 4);
        if !stable {
            assert!(out.iter().all(|span| span.outcome.as_deref() == Some("response_unobserved")));
        }
    }

    #[test]
    fn incomplete_field_sections_are_counted_without_inventing_context() {
        let mut dec = Http3Decoder::new("test".into(), "preload_rustls_trampoline".into());
        let mut spans = Vec::new();
        for payload in [
            vec![0x0a, 0, 9, 1, 7, 0, 0, 0xd1],
            vec![0x09, 0, 1, 7, 0, 0, 0xd1],
            vec![0x09, 0, 1, 7, 0, 0, 0xd9], // status, not a request
            vec![0x09, 2, 1, 7, 0, 0, 0xd1], // control stream
            vec![0x09, 0, 1, 7, 0, 0],       // no method
        ] {
            let line = Line { dir: 'W', conn: "0x100".into(), payload, wall_ns: 1, ts: 1, parent_ctx: None };
            dec.process(&line, &mut spans, &mut |_| unreachable!());
        }
        assert!(spans.is_empty() && dec.pending.is_empty());
        assert_eq!(dec.stats.fallback_partial_headers, 2);
    }

    #[test]
    fn truncated_request_preserves_complete_traceparent_when_later_field_is_cut() {
        let trace = "11111111111111111111111111111111";
        let span_id = "aaaaaaaaaaaaaaaa";
        let tp = format!("00-{trace}-{span_id}-01");

        let mut trace_last = vec![0, 0, 0xd1, 0xd7];
        qpack_lit_name_ref(&mut trace_last, 1, "/lane/0?token=TEST_SECRET");
        qpack_lit_name_ref(&mut trace_last, 0, "localhost");
        qpack_lit(&mut trace_last, "traceparent", &tp);

        let mut trace_before_authority = vec![0, 0, 0xd1, 0xd7];
        qpack_lit_name_ref(&mut trace_before_authority, 1, "/lane/0?token=TEST_SECRET");
        qpack_lit(&mut trace_before_authority, "traceparent", &tp);
        qpack_lit_name_ref(&mut trace_before_authority, 0, "localhost");

        assert_eq!(trace_last.len(), trace_before_authority.len());

        let wrap = |with_len: bool, qpack: &[u8]| -> Vec<u8> {
            if with_len {
                quic_stream_h3_headers(0, qpack)
            } else {
                let mut pkt = vec![0x09, 0x00, 0x01];
                put_varint(&mut pkt, qpack.len() as u64);
                pkt.extend_from_slice(qpack);
                pkt
            }
        };

        for with_len in [true, false] {
            for cut in [1usize, 4, 10, 11] {
                for dir in ['W', 'R'] {
                    let pkt_last = wrap(with_len, &trace_last);
                    let pkt_early = wrap(with_len, &trace_before_authority);
                    assert_eq!(pkt_last.len(), pkt_early.len());

                    let mut dec = Http3Decoder::new("test".into(), "preload_rustls_trampoline".into());
                    let mut spans = Vec::new();
                    let mut ids = |n| "2".repeat(2 * n);

                    // Same-length request with traceparent last: cut inside traceparent -> dropped.
                    let line_last = Line {
                        dir,
                        conn: "0x100".into(),
                        payload: pkt_last[..pkt_last.len() - cut].to_vec(),
                        wall_ns: 10,
                        ts: 1,
                        parent_ctx: None,
                    };
                    dec.process(&line_last, &mut spans, &mut ids);
                    assert!(dec.pending.is_empty(), "cut={cut} with_len={with_len}");
                    assert_eq!(dec.stats.fallback_partial_headers, 1);

                    // Same-length request with traceparent before authority: cut inside authority -> preserved.
                    let line_early = Line {
                        dir,
                        conn: "0x200".into(),
                        payload: pkt_early[..pkt_early.len() - cut].to_vec(),
                        wall_ns: 20,
                        ts: 2,
                        parent_ctx: None,
                    };
                    dec.process(&line_early, &mut spans, &mut ids);
                    // Duplicate observation of the same truncated request must not create a second pending entry.
                    dec.process(&line_early, &mut spans, &mut ids);
                    assert_eq!(dec.pending.len(), 1, "cut={cut} with_len={with_len} dir={dir}");
                    assert_eq!(dec.stats.duplicate_observations, 1);
                    assert_eq!(dec.stats.fallback_partial_headers, 3);

                    dec.drain(None, 30, &mut spans, &mut ids);
                    assert_eq!(spans.len(), 1);
                    let s = &spans[0];
                    assert_eq!(s.trace_id, trace);
                    if dir == 'W' {
                        assert_eq!(s.kind, "CLIENT");
                        assert_eq!(s.span_id, span_id);
                        assert_eq!(s.parent_span_id, None);
                    } else {
                        assert_eq!(s.kind, "SERVER");
                        assert_eq!(s.parent_span_id.as_deref(), Some(span_id));
                    }
                    assert_eq!(s.attributes["url.path"], "/lane/0");
                    assert_eq!(s.attributes["agent.response_observed"], false);
                    assert_eq!(s.outcome.as_deref(), Some("response_unobserved"));
                    assert_eq!(s.duration_ns, 0);
                    assert!(!serde_json::to_string(s).unwrap().contains("TEST_SECRET"));
                }
            }
        }
    }

    #[test]
    fn partial_headers_reject_ambiguous_request_identity() {
        let tp = "00-11111111111111111111111111111111-aaaaaaaaaaaaaaaa-01";
        let base = [0, 0, 0xd1, 0xd7, 0xc1];
        for extra in [":method", ":path", ":status", "traceparent"] {
            let mut fields = base.to_vec();
            qpack_lit(&mut fields, "traceparent", tp);
            qpack_lit(&mut fields, extra, tp);
            assert!(decode_qpack_prefix(&fields).is_none(), "{extra}");
            if extra == "traceparent" {
                fields.pop();
                assert!(decode_qpack_prefix(&fields).is_none());
            }
        }
        let mut fields = base.to_vec();
        qpack_lit(&mut fields, "traceparent", &format!("{tp}ff"));
        assert!(decode_qpack_prefix(&fields).is_none());
        let mut fields = base.to_vec();
        qpack_lit(&mut fields, "traceparent", tp);
        for n in 0..fields.len() {
            assert!(decode_qpack_prefix(&fields[..n]).is_none());
        }
        assert!(decode_qpack_prefix(&fields).is_some());
        for dynamic in [0x80, 0x40, 0x10, 0x00] {
            fields.push(dynamic);
            assert!(decode_qpack_prefix(&fields).is_none());
            fields.pop();
        }
    }

    #[test]
    fn truncated_request_rejects_missing_traceparent_and_corrupt_huffman() {
        let mut no_tp = vec![0, 0, 0xd1, 0xd7];
        qpack_lit_name_ref(&mut no_tp, 1, "/lane/0");
        qpack_lit_name_ref(&mut no_tp, 0, "localhost");
        let pkt_no_tp = quic_stream_h3_headers(0, &no_tp);

        let mut bad_huff = vec![0, 0, 0xd1, 0xd7];
        qpack_lit_name_ref(&mut bad_huff, 1, "/lane/0");
        qpack_lit(&mut bad_huff, "traceparent", "00-11111111111111111111111111111111-aaaaaaaaaaaaaaaa-01");
        bad_huff.extend_from_slice(&[0x50, 0x81, 0x00]); // complete :authority with bad Huffman padding
        qpack_lit_name_ref(&mut bad_huff, 0, "localhost");
        let pkt_bad_huff = quic_stream_h3_headers(0, &bad_huff);

        let mut dec = Http3Decoder::new("test".into(), "preload_rustls_trampoline".into());
        let mut spans = Vec::new();
        let mut ids = |n| "2".repeat(2 * n);

        // Even with parent_ctx, truncated fallback without complete traceparent must be rejected.
        let parent = Some(("22222222222222222222222222222222".into(), "bbbbbbbbbbbbbbbb".into(), 1));
        dec.process(
            &Line {
                dir: 'W',
                conn: "0x100".into(),
                payload: pkt_no_tp[..pkt_no_tp.len() - 4].to_vec(),
                wall_ns: 1,
                ts: 1,
                parent_ctx: parent,
            },
            &mut spans,
            &mut ids,
        );
        // Corrupt Huffman in a complete field before the cut must invalidate the block.
        dec.process(
            &Line {
                dir: 'W',
                conn: "0x101".into(),
                payload: pkt_bad_huff[..pkt_bad_huff.len() - 4].to_vec(),
                wall_ns: 2,
                ts: 2,
                parent_ctx: None,
            },
            &mut spans,
            &mut ids,
        );
        dec.drain(None, 10, &mut spans, &mut ids);
        assert!(spans.is_empty() && dec.pending.is_empty());
        assert_eq!(dec.stats.fallback_partial_headers, 2);
    }

    #[test]
    fn short_response_after_reset_stop_crypto_and_token() {
        let reply = quic_stream_h3_headers(0, &[0, 0, 0xdc]);
        let opaque = quic_stream_h3_headers(4, &[0, 0, 0xd9]);
        for mut packet in [
            vec![4, 4, 0x41, 0x0c, 0x40, 0x80],
            vec![5, 4, 0x41, 0x0c],
            vec![6, 0x40, 0x80, 0x40, opaque.len() as u8],
            vec![7, 0x40, opaque.len() as u8],
        ] {
            if packet[0] >= 6 {
                packet.extend_from_slice(&opaque);
            }
            packet.extend_from_slice(&reply);
            for end in 0..packet.len() {
                assert!(quic_streams(&packet[..end], |_| {}, |_, _| {}).is_empty());
            }
            assert_eq!(quic_streams(&packet, |_| {}, |_, _| {}), [(0, 0, &reply[3..])]);
        }
        for mut malformed in [vec![7, 0], vec![6, 0, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff]] {
            malformed.extend_from_slice(&reply);
            assert!(quic_streams(&malformed, |_| {}, |_, _| {}).is_empty());
        }
    }

    #[test]
    fn immediate_ack_before_stream_preserves_final_headers() {
        let reply = [0x1f, 0x0b, 0, 5, 1, 3, 0, 0, 0xdc];
        for end in 0..reply.len() {
            assert!(quic_streams(&reply[..end], |_| {}, |_, _| {}).is_empty());
        }
        assert_eq!(quic_streams(&reply, |_| {}, |_, _| {}), [(0, 0, &reply[4..])]);
        let mut unknown = reply;
        unknown[0] = 0x20;
        let mut truncated = reply;
        truncated[3] = 6;
        let mut dec = Http3Decoder::new("client".into(), "reference".into());
        let mut spans = Vec::new();
        let mut ids = |n| "1".repeat(2*n);
        let mut line = Line {
            dir: 'W', conn: "session:1".into(), ts: 1, wall_ns: 1,
            payload: quic_stream_h3_headers(0, &[0, 0, 0xd1, 0xd7, 0xc1]), parent_ctx: None,
        };
        dec.process(&line, &mut spans, &mut ids);
        line.dir = 'R';
        for data in [&reply[..1], &unknown, &truncated] {
            line.payload = data.to_vec();
            dec.process(&line, &mut spans, &mut ids);
            assert!(spans.is_empty());
            assert_eq!(dec.pending.len(), 1);
        }
        line.payload = reply.to_vec();
        dec.process(&line, &mut spans, &mut ids);
        assert_eq!(spans.len(), 1);
        assert_eq!(spans[0].attributes["http.response.status_code"], 503);
        assert_eq!(dec.stats.completed, 1);
    }

    #[test]
    fn quinn_datagram_before_short_response_is_opaque() {
        let fake = quic_stream_h3_headers(0, &[0, 0, 0xd9]);
        let reply = quic_stream_h3_headers(0, &[0, 0, 0xdc]);
        let mut opaque = vec![0x31, 0x40, 0x40]; // two-byte length, 64 octets
        opaque.extend(&fake);
        opaque.resize(67, 0);
        let frequency = vec![0x40, 0xaf, 0, 2, 0x80, 0, 0x61, 0xa8, 1];
        for mut packet in [opaque, vec![0x31, 0], frequency] {
            for n in 0..=packet.len() {
                assert!(quic_streams(&packet[..n], |_| {}, |_, _| {}).is_empty());
            }
            packet.extend(&reply);
            assert_eq!(quic_streams(&packet, |_| {}, |_, _| {}), [(0, 0, &reply[3..])]);
        }
        // No length means the remainder belongs to the datagram. An
        // unsupported frame or an oversized length must also stop parsing.
        for mut packet in [vec![0x30], vec![0x40, 0xae], vec![0x31, 63]] {
            packet.extend(&fake);
            packet.extend(&reply);
            assert!(quic_streams(&packet, |_| {}, |_, _| {}).is_empty());
        }
    }

    #[test]
    fn control_frames_before_headers_preserve_boundaries() {
        let reply = quic_stream_h3_headers(0, &[0, 0, 0xd9]);
        for kind in (0x10..=0x17).chain([0x1a, 0x1b]) {
            let mut packet = vec![kind];
            if kind >= 0x1a {
                // Opaque path data may look exactly like a short HTTP/3 reply.
                assert_eq!(reply.len(), 8);
                packet.extend_from_slice(&reply);
            } else {
                if matches!(kind, 0x11 | 0x15) {
                    packet.extend([0x40, 0x80]);
                }
                packet.extend([0x80, 0x10, 0x00, 0x00]);
            }
            for n in 0..=packet.len() {
                assert!(quic_streams(&packet[..n], |_| {}, |_, _| {}).is_empty());
            }
            packet.extend_from_slice(&reply);
            let frames = quic_streams(&packet, |_| {}, |_, _| {});
            assert_eq!(frames, [(0, 0, &reply[3..])]);
        }
        let mut unknown = vec![0x20];
        unknown.extend(reply);
        assert!(quic_streams(&unknown, |_| {}, |_, _| {}).is_empty());
    }

    #[test]
    fn quinn_ack_ecn_before_headers_and_split_direction_keys() {
        let reply = quic_stream_h3_headers(0, &[0, 0, 0xd9]);
        let ack = [3, 9, 10, 0, 3, 10, 0, 0];
        for n in 0..ack.len() {
            assert!(quic_streams(&ack[..n], |_| {}, |_, _| {}).is_empty());
        }
        let mut bytes = vec![0x18, 1, 0, 8];
        bytes.extend([0; 24]);
        bytes.extend([0x19, 0]);
        for n in 0..bytes.len() {
            assert!(quic_streams(&bytes[..n], |_| {}, |_, _| {}).is_empty());
        }
        bytes.extend(ack);
        bytes.extend(reply);
        let mut dec = Http3Decoder::new("pair".into(), "preload_rustls_trampoline".into());
        let mut spans = Vec::new();
        let mut push = |dir, conn: &str, payload| {
            let line = Line { dir, conn: conn.into(), payload, wall_ns: 1, ts: 1, parent_ctx: None };
            dec.process(&line, &mut spans, &mut |n| "1".repeat(2*n));
        };
        let request = quic_stream_h3_headers(0, &[0, 0, 0xd1, 0xd7, 0xc1]);
        push('W', "0x100", request.clone());
        push('R', "0x200", bytes.clone());
        push('W', "0x300", request.clone());
        push('W', "0x400", request);
        push('R', "0x500", bytes);
        assert_eq!(spans.len(), 1);
        assert_eq!(spans[0].attributes["http.response.status_code"], 200);
        assert_eq!(dec.pending.len(), 2);
    }

    #[test]
    fn decodes_http3_qpack_out_of_order_streams_and_semantic_enrichment() {
        let mut dec = Http3Decoder::new("edge-svc".into(), "preload_rustls_quic".into());
        let mut seq = 0u64;
        let mut next_id = |n: usize| { seq += 1; format!("{:0w$x}", seq, w = n * 2) };
        let mut out = vec![];

        // Stream 0: GET /v1/items?secret=XYZ with W3C traceparent
        let mut q0 = vec![0x00, 0x00]; // QPACK prefix: RIC=0, DeltaBase=0
        q0.push(0xc0 | 17); // :method GET (static 17)
        qpack_lit_name_ref(&mut q0, 1, "/v1/items?secret=XYZ");
        qpack_lit(&mut q0, "traceparent", "00-11111111111111111111111111111111-aaaaaaaaaaaaaaaa-01");
        let w0 = quic_stream_h3_headers(0, &q0);

        // Stream 4: POST / to AWS DynamoDB over HTTP/3
        let mut q4 = vec![0x00, 0x00];
        q4.push(0xc0 | 20); // :method POST (static 20)
        q4.push(0xc0 | 1);  // :path / (static 1)
        qpack_lit_name_ref(&mut q4, 0, "dynamodb.us-east-1.amazonaws.com");
        qpack_lit(&mut q4, "x-amz-target", "DynamoDB_20120810.GetItem");
        let w4 = quic_stream_h3_headers(4, &q4);

        // Replies out of order: stream 4 (200) first, then stream 0 (503)
        let r4 = quic_stream_h3_headers(4, &[0x00, 0x00, 0xc0 | 25]); // :status 200
        let r0 = quic_stream_h3_headers(0, &[0x00, 0x00, 0xc0 | 28]); // :status 503

        dec.process(&Line { dir: 'W', ts: 100, conn: "quic:1".into(), payload: w0, wall_ns: 100, parent_ctx: None }, &mut out, &mut next_id);
        dec.process(&Line { dir: 'W', ts: 120, conn: "quic:1".into(), payload: w4, wall_ns: 120, parent_ctx: None }, &mut out, &mut next_id);
        dec.process(&Line { dir: 'R', ts: 200, conn: "quic:1".into(), payload: r4, wall_ns: 200, parent_ctx: None }, &mut out, &mut next_id);
        dec.process(&Line { dir: 'R', ts: 300, conn: "quic:1".into(), payload: r0, wall_ns: 300, parent_ctx: None }, &mut out, &mut next_id);

        assert_eq!(out.len(), 2);
        // Stream 4 enriched as AWS DynamoDB over HTTP/3
        assert_eq!(out[0].name, "DynamoDB.GetItem");
        assert_eq!(out[0].attributes["network.protocol.version"], "3");
        assert_eq!(out[0].attributes["network.transport"], "udp");
        assert_eq!(out[0].attributes["cloud.provider"], "aws");
        assert_eq!(out[0].attributes["http.response.status_code"], 200);
        assert_eq!(out[0].duration_ns, 80);

        // Stream 0: 503 error, W3C trace_id, no query secret leak
        assert_eq!(out[1].name, "GET");
        assert_eq!(out[1].status, "ERROR");
        assert_eq!(out[1].trace_id, "11111111111111111111111111111111");
        assert_eq!(out[1].span_id, "aaaaaaaaaaaaaaaa");
        assert_eq!(out[1].attributes["url.path"], "/v1/items");
        assert_eq!(out[1].attributes["http.response.status_code"], 503);
        assert!(!serde_json::to_string(&out).unwrap().contains("XYZ"));
    }
}
