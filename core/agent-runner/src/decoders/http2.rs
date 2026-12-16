//! HTTP/2 frame and RFC 7541 HPACK decoder for TLS plaintext captured by uprobes.
//! Pairs concurrent out-of-order requests and responses by HTTP/2 stream_id.
use crate::http1::Line;
use serde_json::{Value, json};
use std::collections::{HashMap, VecDeque};

const PREFACE: &[u8] = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n";

/// RFC 7541 Appendix A static table (1-indexed).
const STATIC_TABLE: [(&str, &str); 61] = [
    (":authority", ""), (":method", "GET"), (":method", "POST"), (":path", "/"),
    (":path", "/index.html"), (":scheme", "http"), (":scheme", "https"), (":status", "200"),
    (":status", "204"), (":status", "206"), (":status", "304"), (":status", "400"),
    (":status", "404"), (":status", "500"), ("accept-charset", ""), ("accept-encoding", "gzip, deflate"),
    ("accept-language", ""), ("accept-ranges", ""), ("accept", ""), ("access-control-allow-origin", ""),
    ("age", ""), ("allow", ""), ("authorization", ""), ("cache-control", ""),
    ("content-disposition", ""), ("content-encoding", ""), ("content-language", ""), ("content-length", ""),
    ("content-location", ""), ("content-range", ""), ("content-type", ""), ("cookie", ""),
    ("date", ""), ("etag", ""), ("expect", ""), ("expires", ""),
    ("from", ""), ("host", ""), ("if-match", ""), ("if-modified-since", ""),
    ("if-none-match", ""), ("if-range", ""), ("if-unmodified-since", ""), ("last-modified", ""),
    ("link", ""), ("location", ""), ("max-forwards", ""), ("proxy-authenticate", ""),
    ("proxy-authorization", ""), ("range", ""), ("referer", ""), ("refresh", ""),
    ("retry-after", ""), ("server", ""), ("set-cookie", ""), ("strict-transport-security", ""),
    ("transfer-encoding", ""), ("user-agent", ""), ("vary", ""), ("via", ""),
    ("www-authenticate", ""),
];

/// RFC 7541 Appendix B Huffman codes: (code, bit_len) for symbols 0..256.
const HUFFMAN: [(u32, u8); 256] = [
    (0x1ff8, 13), (0x7fffd8, 23), (0xfffffe2, 28), (0xfffffe3, 28),
    (0xfffffe4, 28), (0xfffffe5, 28), (0xfffffe6, 28), (0xfffffe7, 28),
    (0xfffffe8, 28), (0xffffea, 24), (0x3ffffffc, 30), (0xfffffe9, 28),
    (0xfffffea, 28), (0x3ffffffd, 30), (0xfffffeb, 28), (0xfffffec, 28),
    (0xfffffed, 28), (0xfffffee, 28), (0xfffffef, 28), (0xffffff0, 28),
    (0xffffff1, 28), (0xffffff2, 28), (0x3ffffffe, 30), (0xffffff3, 28),
    (0xffffff4, 28), (0xffffff5, 28), (0xffffff6, 28), (0xffffff7, 28),
    (0xffffff8, 28), (0xffffff9, 28), (0xffffffa, 28), (0xffffffb, 28),
    (0x14, 6), (0x3f8, 10), (0x3f9, 10), (0xffa, 12),
    (0x1ff9, 13), (0x15, 6), (0xf8, 8), (0x7fa, 11),
    (0x3fa, 10), (0x3fb, 10), (0xf9, 8), (0x7fb, 11),
    (0xfa, 8), (0x16, 6), (0x17, 6), (0x18, 6),
    (0x0, 5), (0x1, 5), (0x2, 5), (0x19, 6),
    (0x1a, 6), (0x1b, 6), (0x1c, 6), (0x1d, 6),
    (0x1e, 6), (0x1f, 6), (0x5c, 7), (0xfb, 8),
    (0x7ffc, 15), (0x20, 6), (0xffb, 12), (0x3fc, 10),
    (0x1ffa, 13), (0x21, 6), (0x5d, 7), (0x5e, 7),
    (0x5f, 7), (0x60, 7), (0x61, 7), (0x62, 7),
    (0x63, 7), (0x64, 7), (0x65, 7), (0x66, 7),
    (0x67, 7), (0x68, 7), (0x69, 7), (0x6a, 7),
    (0x6b, 7), (0x6c, 7), (0x6d, 7), (0x6e, 7),
    (0x6f, 7), (0x70, 7), (0x71, 7), (0x72, 7),
    (0xfc, 8), (0x73, 7), (0xfd, 8), (0x1ffb, 13),
    (0x7fff0, 19), (0x1ffc, 13), (0x3ffc, 14), (0x22, 6),
    (0x7ffd, 15), (0x3, 5), (0x23, 6), (0x4, 5),
    (0x24, 6), (0x5, 5), (0x25, 6), (0x26, 6),
    (0x27, 6), (0x6, 5), (0x74, 7), (0x75, 7),
    (0x28, 6), (0x29, 6), (0x2a, 6), (0x7, 5),
    (0x2b, 6), (0x76, 7), (0x2c, 6), (0x8, 5),
    (0x9, 5), (0x2d, 6), (0x77, 7), (0x78, 7),
    (0x79, 7), (0x7a, 7), (0x7b, 7), (0x7ffe, 15),
    (0x7fc, 11), (0x3ffd, 14), (0x1ffd, 13), (0xffffffc, 28),
    (0xfffe6, 20), (0x3fffd2, 22), (0xfffe7, 20), (0xfffe8, 20),
    (0x3fffd3, 22), (0x3fffd4, 22), (0x3fffd5, 22), (0x7fffd9, 23),
    (0x3fffd6, 22), (0x7fffda, 23), (0x7fffdb, 23), (0x7fffdc, 23),
    (0x7fffdd, 23), (0x7fffde, 23), (0xffffeb, 24), (0x7fffdf, 23),
    (0xffffec, 24), (0xffffed, 24), (0x3fffd7, 22), (0x7fffe0, 23),
    (0xffffee, 24), (0x7fffe1, 23), (0x7fffe2, 23), (0x7fffe3, 23),
    (0x7fffe4, 23), (0x1fffdc, 21), (0x3fffd8, 22), (0x7fffe5, 23),
    (0x3fffd9, 22), (0x7fffe6, 23), (0x7fffe7, 23), (0xffffef, 24),
    (0x3fffda, 22), (0x1fffdd, 21), (0xfffe9, 20), (0x3fffdb, 22),
    (0x3fffdc, 22), (0x7fffe8, 23), (0x7fffe9, 23), (0x1fffde, 21),
    (0x7fffea, 23), (0x3fffdd, 22), (0x3fffde, 22), (0xfffff0, 24),
    (0x1fffdf, 21), (0x3fffdf, 22), (0x7fffeb, 23), (0x7fffec, 23),
    (0x1fffe0, 21), (0x1fffe1, 21), (0x3fffe0, 22), (0x1fffe2, 21),
    (0x7fffed, 23), (0x3fffe1, 22), (0x7fffee, 23), (0x7fffef, 23),
    (0xfffea, 20), (0x3fffe2, 22), (0x3fffe3, 22), (0x3fffe4, 22),
    (0x7ffff0, 23), (0x3fffe5, 22), (0x3fffe6, 22), (0x7ffff1, 23),
    (0x3ffffe0, 26), (0x3ffffe1, 26), (0xfffeb, 20), (0x7fff1, 19),
    (0x3fffe7, 22), (0x7ffff2, 23), (0x3fffe8, 22), (0x1ffffec, 25),
    (0x3ffffe2, 26), (0x3ffffe3, 26), (0x3ffffe4, 26), (0x7ffffde, 27),
    (0x7ffffdf, 27), (0x3ffffe5, 26), (0xfffff1, 24), (0x1ffffed, 25),
    (0x7fff2, 19), (0x1fffe3, 21), (0x3ffffe6, 26), (0x7ffffe0, 27),
    (0x7ffffe1, 27), (0x3ffffe7, 26), (0x7ffffe2, 27), (0xfffff2, 24),
    (0x1fffe4, 21), (0x1fffe5, 21), (0x3ffffe8, 26), (0x3ffffe9, 26),
    (0xffffffd, 28), (0x7ffffe3, 27), (0x7ffffe4, 27), (0x7ffffe5, 27),
    (0xfffec, 20), (0xfffff3, 24), (0xfffed, 20), (0x1fffe6, 21),
    (0x3fffe9, 22), (0x1fffe7, 21), (0x1fffe8, 21), (0x7ffff3, 23),
    (0x3fffea, 22), (0x3fffeb, 22), (0x1ffffee, 25), (0x1ffffef, 25),
    (0xfffff4, 24), (0xfffff5, 24), (0x3ffffea, 26), (0x7ffff4, 23),
    (0x3ffffeb, 26), (0x7ffffe6, 27), (0x3ffffec, 26), (0x3ffffed, 26),
    (0x7ffffe7, 27), (0x7ffffe8, 27), (0x7ffffe9, 27), (0x7ffffea, 27),
    (0x7ffffeb, 27), (0xffffffe, 28), (0x7ffffec, 27), (0x7ffffed, 27),
    (0x7ffffee, 27), (0x7ffffef, 27), (0x7fffff0, 27), (0x3ffffee, 26),
];

struct HuffNode {
    child: [u16; 2],
    sym: i16,
}

fn build_huff_tree() -> Vec<HuffNode> {
    let mut nodes = vec![HuffNode { child: [0, 0], sym: -1 }];
    for (sym, &(code, len)) in HUFFMAN.iter().enumerate() {
        let mut cur = 0usize;
        for shift in (0..len).rev() {
            let bit = ((code >> shift) & 1) as usize;
            if nodes[cur].child[bit] == 0 {
                let next = nodes.len() as u16;
                nodes[cur].child[bit] = next;
                nodes.push(HuffNode { child: [0, 0], sym: -1 });
            }
            cur = nodes[cur].child[bit] as usize;
        }
        nodes[cur].sym = sym as i16;
    }
    nodes
}

// HPACK and QPACK use the same immutable RFC 7541 Appendix B codebook.
pub(crate) fn decode_huffman(data: &[u8]) -> Option<Vec<u8>> {
    static TREE: std::sync::OnceLock<Vec<HuffNode>> = std::sync::OnceLock::new();
    let tree = TREE.get_or_init(build_huff_tree);
    let mut out = Vec::with_capacity(data.len() * 2);
    let mut cur = 0usize;
    let mut bits_since_sym = 0u8;
    let mut pad_ones = true;
    for &byte in data {
        for shift in (0..8).rev() {
            let bit = ((byte >> shift) & 1) as usize;
            let next = tree[cur].child[bit] as usize;
            if next == 0 {
                return None;
            }
            cur = next;
            bits_since_sym += 1;
            if bit == 0 {
                pad_ones = false;
            }
            if tree[cur].sym >= 0 {
                out.push(tree[cur].sym as u8);
                cur = 0;
                bits_since_sym = 0;
                pad_ones = true;
            }
        }
    }
    if cur != 0 && (bits_since_sym > 7 || !pad_ones) {
        return None;
    }
    Some(out)
}

pub(crate) struct Hpack {
    dyn_table: VecDeque<(String, String)>,
    dyn_size: usize,
    max_size: usize,
}

impl Hpack {
    pub(crate) fn new() -> Self {
        Self { dyn_table: VecDeque::new(), dyn_size: 0, max_size: 4096 }
    }

    fn get(&self, idx: usize) -> Option<(&str, &str)> {
        if idx == 0 {
            return None;
        }
        if idx <= STATIC_TABLE.len() {
            return Some(STATIC_TABLE[idx - 1]);
        }
        let d = idx - STATIC_TABLE.len() - 1;
        self.dyn_table.get(d).map(|(k, v)| (k.as_str(), v.as_str()))
    }

    fn evict(&mut self) {
        while self.dyn_size > self.max_size {
            let Some((k, v)) = self.dyn_table.pop_back() else { break };
            self.dyn_size = self.dyn_size.saturating_sub(k.len() + v.len() + 32);
        }
    }

    fn insert(&mut self, k: String, v: String) {
        let entry_sz = k.len() + v.len() + 32;
        if entry_sz > self.max_size {
            self.dyn_table.clear();
            self.dyn_size = 0;
            return;
        }
        self.dyn_size += entry_sz;
        self.dyn_table.push_front((k, v));
        self.evict();
    }

    fn read_int(buf: &[u8], pos: &mut usize, prefix_bits: u8) -> Option<usize> {
        let first = *buf.get(*pos)?;
        *pos += 1;
        let mask = ((1u16 << prefix_bits) - 1) as u8;
        let mut val = (first & mask) as usize;
        if val < mask as usize {
            return Some(val);
        }
        let mut m = 0u32;
        loop {
            let b = *buf.get(*pos)?;
            *pos += 1;
            val = val.checked_add(((b & 0x7f) as usize).checked_shl(m)?)?;
            if (b & 0x80) == 0 {
                return Some(val);
            }
            m += 7;
            if m > 28 {
                return None;
            }
        }
    }

    fn read_str(&self, buf: &[u8], pos: &mut usize) -> Option<String> {
        let huff = (*buf.get(*pos)? & 0x80) != 0;
        let len = Self::read_int(buf, pos, 7)?;
        let raw = buf.get(*pos..pos.checked_add(len)?)?;
        *pos += len;
        let bytes = if huff { decode_huffman(raw)? } else { raw.to_vec() };
        Some(String::from_utf8_lossy(&bytes).into_owned())
    }

    pub(crate) fn decode_block(&mut self, buf: &[u8]) -> Option<Vec<(String, String)>> {
        let mut pos = 0;
        let mut out = vec![];
        while pos < buf.len() {
            let b = buf[pos];
            if (b & 0x80) != 0 {
                let idx = Self::read_int(buf, &mut pos, 7)?;
                let (k, v) = self.get(idx)?;
                out.push((k.to_owned(), v.to_owned()));
            } else if (b & 0x40) != 0 {
                let idx = Self::read_int(buf, &mut pos, 6)?;
                let k = if idx == 0 { self.read_str(buf, &mut pos)? } else { self.get(idx)?.0.to_owned() };
                let v = self.read_str(buf, &mut pos)?;
                self.insert(k.clone(), v.clone());
                out.push((k, v));
            } else if (b & 0x20) != 0 {
                self.max_size = Self::read_int(buf, &mut pos, 5)?;
                self.evict();
            } else {
                let idx = Self::read_int(buf, &mut pos, 4)?;
                let k = if idx == 0 { self.read_str(buf, &mut pos)? } else { self.get(idx)?.0.to_owned() };
                let v = self.read_str(buf, &mut pos)?;
                out.push((k, v));
            }
        }
        Some(out)
    }
}

pub(crate) fn parse_traceparent(v: &str) -> Option<(String, String, u8)> {
    let v = v.trim().to_ascii_lowercase();
    let v = v.get(..55)?;
    let f: Vec<&str> = v.split('-').collect();
    let hex = |s: &str, n: usize| s.len() == n && s.bytes().all(|b| b.is_ascii_hexdigit());
    if f.len() != 4 || f[0] != "00" || !hex(f[1], 32) || !hex(f[2], 16) || !hex(f[3], 2) {
        return None;
    }
    if f[1].bytes().all(|b| b == b'0') || f[2].bytes().all(|b| b == b'0') {
        return None;
    }
    Some((f[1].into(), f[2].into(), u8::from_str_radix(f[3], 16).ok()?))
}

/// Remove the pre-tail-XOR duplicate emitted by ring_gmult when a record has a partial trailing block.
#[allow(dead_code)]
pub fn dedup_ring_reads(lines: &[Line]) -> Vec<&Line> {
    let mut out: Vec<Option<&Line>> = Vec::with_capacity(lines.len());
    let mut last_read: HashMap<&str, usize> = HashMap::new();
    for l in lines {
        if l.dir == 'R' {
            let body = l.payload.len().saturating_sub(15);
            if let Some(&idx) = last_read.get(l.conn.as_str())
                && let Some(prev) = out[idx]
                && prev.payload.len() == l.payload.len()
                && l.ts.saturating_sub(prev.ts) < 500_000
                && body >= 16
                && prev.payload[..body] == l.payload[..body]
            {
                out[idx] = None;
            }
            last_read.insert(l.conn.as_str(), out.len());
        }
        out.push(Some(l));
    }
    out.into_iter().flatten().collect()
}

#[allow(dead_code)]
struct Pending {
    wall_ns: u128,
    ts: u64,
    method: String,
    path: String,
    ctx: Option<(String, String, u8)>,
}

pub(crate) fn looks_like_h2_record(mut b: &[u8]) -> bool {
    if b.starts_with(PREFACE) {
        return true;
    }
    if b.len() < 9 {
        return false;
    }
    // Check that the leading frame header is a plausible HTTP/2 frame fitting in this record.
    let len = ((b[0] as usize) << 16) | ((b[1] as usize) << 8) | (b[2] as usize);
    let kind = b[3];
    let flags = b[4];
    let stream = u32::from_be_bytes([b[5] & 0x7f, b[6], b[7], b[8]]);
    if kind > 9 || 9 + len > b.len() {
        return false;
    }
    match kind {
        4 => stream == 0 && (len % 6 == 0) && (flags & !0x01) == 0, // SETTINGS
        1 => stream > 0 && len > 0,                                  // HEADERS
        8 => len == 4,                                               // WINDOW_UPDATE
        6 => stream == 0 && len == 8,                                // PING
        7 => stream == 0 && len >= 8,                                // GOAWAY
        _ => {
            b = &b[9 + len..];
            !b.is_empty() && b[0] == 0x17
        }
    }
}

pub(crate) struct RawH2Frame<'a> {
    pub stream: u32,
    pub kind: u8,
    pub end_headers: bool,
    pub end_stream: bool,
    pub block: &'a [u8],
}

pub(crate) fn extract_header_fragments(mut b: &[u8]) -> Vec<RawH2Frame<'_>> {
    if b.starts_with(PREFACE) {
        b = &b[PREFACE.len()..];
    }
    let mut frames = vec![];
    while b.len() >= 9 {
        let len = ((b[0] as usize) << 16) | ((b[1] as usize) << 8) | (b[2] as usize);
        let kind = b[3];
        let flags = b[4];
        let stream = u32::from_be_bytes([b[5] & 0x7f, b[6], b[7], b[8]]);
        if kind > 9 || 9 + len > b.len() {
            break;
        }
        let payload = &b[9..9 + len];
        let end_headers = (flags & 0x04) != 0;
        let end_stream = (flags & 0x01) != 0;
        if kind == 1 && stream > 0 {
            let mut block = payload;
            let pad = if (flags & 0x08) != 0 {
                let p = *block.first().unwrap_or(&0) as usize;
                block = block.get(1..).unwrap_or(&[]);
                p
            } else {
                0
            };
            if (flags & 0x20) != 0 {
                block = block.get(5..).unwrap_or(&[]);
            }
            if pad <= block.len() {
                frames.push(RawH2Frame { stream, kind, end_headers, end_stream, block: &block[..block.len() - pad] });
            }
        } else if kind == 9 && stream > 0 {
            frames.push(RawH2Frame { stream, kind, end_headers, end_stream: false, block: payload });
        }
        b = &b[9 + len..];
    }
    frames
}

pub(crate) struct H2DataFrame {
    pub stream: u32,
    #[allow(dead_code)]
    pub end_stream: bool,
}

pub(crate) fn extract_data_frames(mut b: &[u8]) -> Vec<H2DataFrame> {
    if b.starts_with(PREFACE) {
        b = &b[PREFACE.len()..];
    }
    let mut frames = vec![];
    while b.len() >= 9 {
        let len = ((b[0] as usize) << 16) | ((b[1] as usize) << 8) | (b[2] as usize);
        let kind = b[3];
        let flags = b[4];
        let stream = u32::from_be_bytes([b[5] & 0x7f, b[6], b[7], b[8]]);
        if kind > 9 || 9 + len > b.len() {
            break;
        }
        // Tonic may terminate a unary request with an empty END_STREAM frame.
        if kind == 0 && stream > 0 && len > 0 {
            frames.push(H2DataFrame { stream, end_stream: (flags & 0x01) != 0 });
        }
        b = &b[9 + len..];
    }
    frames
}

pub(crate) fn extract_headers_frames(b: &[u8]) -> Vec<(u32, &[u8])> {
    extract_header_fragments(b)
        .into_iter()
        .filter(|f| f.kind == 1)
        .map(|f| (f.stream, f.block))
        .collect()
}

#[allow(dead_code)]
pub fn spans(
    lines: &[Line],
    server: bool,
    service: &str,
    source: &str,
    rnd: &mut dyn FnMut(usize) -> String,
) -> Vec<Value> {
    let deduped = dedup_ring_reads(lines);
    let (req_dir, res_dir) = if server { ('R', 'W') } else { ('W', 'R') };
    let mut h2_conns: HashMap<&str, bool> = HashMap::new();
    let mut decoders: HashMap<(&str, char), Hpack> = HashMap::new();
    let mut pending: HashMap<u32, Pending> = HashMap::new();
    let mut out = vec![];

    for l in deduped {
        let is_h2 = h2_conns.entry(l.conn.as_str()).or_insert(false);
        if !*is_h2 {
            if looks_like_h2_record(&l.payload) {
                *is_h2 = true;
            } else {
                continue;
            }
        }
        let frames = extract_headers_frames(&l.payload);
        if frames.is_empty() {
            continue;
        }
        let dec = decoders.entry((l.conn.as_str(), l.dir)).or_insert_with(Hpack::new);
        for (stream_id, block) in frames {
            let Some(hdrs) = dec.decode_block(block) else { continue };
            if l.dir == req_dir {
                let mut method = None;
                let mut path = None;
                let mut ctx = None;
                for (k, v) in hdrs {
                    match k.as_str() {
                        ":method" => method = Some(v),
                        ":path" => path = Some(v.split(['?', '#']).next().unwrap_or("/").to_owned()),
                        "traceparent" => ctx = parse_traceparent(&v),
                        _ => {}
                    }
                }
                if let (Some(method), Some(path)) = (method, path) {
                    pending.insert(stream_id, Pending { wall_ns: l.wall_ns, ts: l.ts, method, path, ctx });
                }
            } else if l.dir == res_dir {
                let code = hdrs
                    .iter()
                    .find(|(k, _)| k == ":status")
                    .and_then(|(_, v)| v.parse::<u16>().ok());
                let (Some(code), Some(p)) = (code, pending.remove(&stream_id)) else { continue };
                let (trace, span, parent, flags) = match (&p.ctx, server) {
                    (Some((t, s, f)), true) => (t.clone(), rnd(8), Some(s.clone()), *f),
                    (Some((t, s, f)), false) => (t.clone(), s.clone(), None, *f),
                    (None, _) => (rnd(16), rnd(8), None, 1),
                };
                let mut v = json!({
                    "service.name": service, "trace_id": trace, "span_id": span, "trace_flags": flags,
                    "kind": if server { "SERVER" } else { "CLIENT" }, "name": p.method,
                    "start_unix_ns": p.wall_ns as u64, "duration_ns": l.ts.saturating_sub(p.ts),
                    "status": if code >= 500 { "ERROR" } else { "UNSET" }, "outcome": "response",
                    "attributes": {
                        "agent.https.source": source,
                        "agent.http.duration_boundary": "response_headers",
                        "http.request.method": p.method, "http.response.status_code": code,
                        "network.protocol.version": "2", "url.path": p.path, "url.scheme": "https"
                    }
                });
                if let Some(parent) = parent {
                    v["parent_span_id"] = json!(parent);
                }
                out.push(v);
            }
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn h2_frame(kind: u8, flags: u8, stream: u32, payload: &[u8]) -> Vec<u8> {
        let len = payload.len();
        let mut f = vec![
            ((len >> 16) & 0xff) as u8, ((len >> 8) & 0xff) as u8, (len & 0xff) as u8,
            kind, flags,
            ((stream >> 24) & 0x7f) as u8, ((stream >> 16) & 0xff) as u8,
            ((stream >> 8) & 0xff) as u8, (stream & 0xff) as u8,
        ];
        f.extend_from_slice(payload);
        f
    }

    #[test]
    fn huffman_decodes_rfc7541_vector() {
        // RFC 7541 C.4.1: "www.example.com"
        let raw = [0xf1, 0xe3, 0xc2, 0xe5, 0xf2, 0x3a, 0x6b, 0xa0, 0xab, 0x90, 0xf4, 0xff];
        assert_eq!(decode_huffman(&raw).unwrap(), b"www.example.com");
    }

    #[test]
    fn out_of_order_streams_and_w3c_without_secret_leak() {
        // Stream 1: GET /orders/1?token=SECRET (trace 1) -> 200 (replied SECOND)
        // Stream 3: GET /orders/3?token=SECRET (trace 3) -> 503 (replied FIRST)
        let mut req1 = vec![0x82, 0x87, 0x04];
        let p1 = b"/orders/1?token=SECRET";
        req1.push(p1.len() as u8);
        req1.extend_from_slice(p1);
        req1.push(0x40); // literal incremental indexing: traceparent
        req1.push(11);
        req1.extend_from_slice(b"traceparent");
        let tp1 = b"00-00000000000000000000000000000001-0000000000000001-01";
        req1.push(tp1.len() as u8);
        req1.extend_from_slice(tp1);

        let mut req3 = vec![0x82, 0x87, 0x04];
        let p3 = b"/orders/3?token=SECRET";
        req3.push(p3.len() as u8);
        req3.extend_from_slice(p3);
        req3.push(0x00); // literal without indexing: traceparent
        req3.push(11);
        req3.extend_from_slice(b"traceparent");
        let tp3 = b"00-00000000000000000000000000000003-0000000000000003-01";
        req3.push(tp3.len() as u8);
        req3.extend_from_slice(tp3);

        let mut r_buf = PREFACE.to_vec();
        r_buf.extend(h2_frame(1, 5, 1, &req1));
        r_buf.extend(h2_frame(1, 5, 3, &req3));
        r_buf.push(0x17); // TLS 1.3 content-type tail

        // Stream 3 replies 503 first, then stream 1 replies 200.
        let mut w_buf = h2_frame(1, 5, 3, &[0x08, 0x03, b'5', b'0', b'3']);
        w_buf.extend(h2_frame(1, 5, 1, &[0x88]));
        w_buf.push(0x17);

        let lines = [
            Line { dir: 'R', ts: 100, conn: "0xdec".into(), payload: r_buf, wall_ns: 100, parent_ctx: None },
            Line { dir: 'W', ts: 250, conn: "0xenc".into(), payload: w_buf, wall_ns: 250, parent_ctx: None },
        ];
        let mut n = 0;
        let mut rnd = |b: usize| { n += 1; format!("{:0w$x}", n, w = b * 2) };
        let sp = spans(&lines, true, "orders", "ebpf_rustls_ring_uprobe", &mut rnd);
        assert_eq!(sp.len(), 2);
        assert_eq!(sp[0]["attributes"]["url.path"], "/orders/3");
        assert_eq!(sp[0]["attributes"]["http.response.status_code"], 503);
        assert_eq!(sp[0]["status"], "ERROR");
        assert_eq!(sp[0]["parent_span_id"], "0000000000000003");
        assert_eq!(sp[1]["attributes"]["url.path"], "/orders/1");
        assert_eq!(sp[1]["attributes"]["http.response.status_code"], 200);
        assert_eq!(sp[1]["status"], "UNSET");
        assert_eq!(sp[1]["parent_span_id"], "0000000000000001");
        assert_eq!(sp[1]["attributes"]["network.protocol.version"], "2");
        assert!(!serde_json::to_string(&sp).unwrap().contains("SECRET"));
    }

    #[test]
    fn dedups_ring_gmult_double_read() {
        let mut a = b"PRI * HTTP/2.0\r\n".to_vec();
        a.extend_from_slice(&[0xaa; 15]);
        let mut b = PREFACE.to_vec();
        b.extend_from_slice(&[0x17; 7]);
        let lines = [
            Line { dir: 'R', ts: 1000, conn: "0x1".into(), payload: a, wall_ns: 1000, parent_ctx: None },
            Line { dir: 'R', ts: 1050, conn: "0x1".into(), payload: b.clone(), wall_ns: 1050, parent_ctx: None },
        ];
        let d = dedup_ring_reads(&lines);
        assert_eq!(d.len(), 1);
        assert_eq!(d[0].payload, b);
    }

    #[test]
    fn extract_data_frames_counts_stream_data_frames() {
        let mut buf = PREFACE.to_vec();
        buf.extend(h2_frame(0, 0, 1, b"\x00\x00\x00\x00\x02hi"));
        buf.extend(h2_frame(0, 1, 1, b"\x00\x00\x00\x00\x03bye"));
        buf.extend(h2_frame(0, 0, 3, b"other"));
        buf.extend(h2_frame(0, 1, 3, b""));
        let frames = extract_data_frames(&buf);
        assert_eq!(frames.len(), 3);
        assert_eq!(frames[0].stream, 1);
        assert!(!frames[0].end_stream);
        assert_eq!(frames[1].stream, 1);
        assert!(frames[1].end_stream);
        assert_eq!(frames[2].stream, 3);
    }
}
