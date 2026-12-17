//! Incremental WebSockets (RFC 6455) decoder for `LiveDecoder`.
//! Tracks `HTTP/1.1 101 Switching Protocols` upgrades, parses masked and unmasked
//! RFC 6455 frames across fragmented TCP reads, emits `messaging.system=websocket`
//! spans with opcode and payload size (never leaking message payload), and cleans
//! up sessions on `CLOSE` (0x8).

use crate::http1::{self, Line};
use serde_json::json;
use span_export::SpanRecord;
use std::collections::{BTreeMap, HashMap};

const MAX_CONNS: usize = 1024;
const MAX_BUF: usize = 65536;

struct WsPendingUpgrade {
    path: String,
    parent_ctx: Option<(String, String, u8)>,
}

struct WsSession {
    records: [Option<(WsFrameMeta, usize)>; 2],
    path: String,
    parent_ctx: Option<(String, String, u8)>,
}

pub struct WebSocketDecoder {
    service: String,
    source: String,
    upgrades: HashMap<String, WsPendingUpgrade>,
    sessions: HashMap<String, WsSession>,
    bufs: HashMap<(String, char), Vec<u8>>,
}

fn has_ws_upgrade_header(payload: &[u8]) -> bool {
    let head_len = payload
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .unwrap_or(payload.len())
        .min(2048);
    let lower = String::from_utf8_lossy(&payload[..head_len]).to_ascii_lowercase();
    lower.contains("upgrade:") && lower.contains("websocket")
}

pub(crate) struct WsFrameMeta {
    rsv1: bool,
    pub(crate) opcode: u8,
    pub(crate) payload_len: usize,
    close_code: Option<u16>,
    pub(crate) total_len: usize,
}

fn parse_ws_frame(buf: &[u8]) -> Option<WsFrameMeta> {
    let frame = parse_ws_header(buf)?;
    (frame.total_len <= buf.len()).then_some(frame)
}

pub(crate) fn parse_ws_header(buf: &[u8]) -> Option<WsFrameMeta> {
    if buf.len() < 2 {
        return None;
    }
    let opcode = buf[0] & 0x0f;
    let masked = (buf[1] & 0x80) != 0;
    let len7 = (buf[1] & 0x7f) as usize;
    let (payload_len, mut off) = match len7 {
        0..=125 => (len7, 2usize),
        126 => {
            if buf.len() < 4 {
                return None;
            }
            (u16::from_be_bytes([buf[2], buf[3]]) as usize, 4usize)
        }
        127 => {
            if buf.len() < 10 {
                return None;
            }
            let n = u64::from_be_bytes(buf[2..10].try_into().ok()?) as usize;
            (n, 10usize)
        }
        _ => return None,
    };
    let mask_key = if masked {
        if buf.len() < off + 4 {
            return None;
        }
        let k = [buf[off], buf[off + 1], buf[off + 2], buf[off + 3]];
        off += 4;
        Some(k)
    } else {
        None
    };
    let total_len = off.checked_add(payload_len)?;

    let close_code = if opcode == 0x8 && payload_len >= 2 && buf.len() >= off + 2 {
        let mut c0 = buf[off];
        let mut c1 = buf[off + 1];
        if let Some(k) = mask_key {
            c0 ^= k[0];
            c1 ^= k[1];
        }
        Some(u16::from_be_bytes([c0, c1]))
    } else {
        None
    };
    Some(WsFrameMeta { rsv1: buf[0] & 64 != 0, opcode, payload_len, close_code, total_len })
}

impl WebSocketDecoder {
    pub fn new(service: String, source: String) -> Self {
        Self {
            service,
            source,
            upgrades: HashMap::new(),
            sessions: HashMap::new(),
            bufs: HashMap::new(),
        }
    }

    fn emit_frame_span(
        &self,
        sess: &WsSession,
        l: &Line,
        meta: &WsFrameMeta,
        next_id: &mut dyn FnMut(usize) -> String,
    ) -> Option<SpanRecord> {
        let is_send = l.dir == 'W';
        let (op_name, kind, status, outcome, opcode_name) = match meta.opcode {
            0x1 => (
                if is_send { "send" } else { "receive" },
                if is_send { "PRODUCER" } else { "CONSUMER" },
                "UNSET",
                "ok",
                "text",
            ),
            0x2 => (
                if is_send { "send" } else { "receive" },
                if is_send { "PRODUCER" } else { "CONSUMER" },
                "UNSET",
                "ok",
                "binary",
            ),
            0x8 => {
                // Only emit an error span on abnormal close codes (>= 1002)
                let code = meta.close_code.unwrap_or(1000);
                if code < 1002 {
                    return None;
                }
                ("close", if is_send { "CLIENT" } else { "SERVER" }, "ERROR", "ws_close_error", "close")
            }
            _ => return None,
        };

        let ctx = l.parent_ctx.as_ref().or(sess.parent_ctx.as_ref());
        let (trace_id, span_id, parent_span_id, trace_flags) = match ctx {
            Some((t, parent, f)) => (t.clone(), next_id(8), Some(parent.clone()), *f),
            None => (next_id(16), next_id(8), None, 1),
        };

        let mut attributes = BTreeMap::new();
        attributes.insert("messaging.system".into(), json!("websocket"));
        attributes.insert("messaging.operation.name".into(), json!(op_name));
        attributes.insert("messaging.destination.name".into(), json!(sess.path));
        attributes.insert("messaging.message.body.size".into(), json!(meta.payload_len));
        if meta.rsv1 { attributes.insert("ws.frame.rsv1".into(), json!(true)); }
        attributes.insert("ws.frame.opcode".into(), json!(opcode_name));
        attributes.insert("agent.ws.source".into(), json!(self.source));
        if let Some(code) = meta.close_code {
            attributes.insert("ws.close.code".into(), json!(code));
            if code >= 1002 {
                attributes.insert("error.type".into(), json!(format!("ws_close_{code}")));
            }
        }

        Some(SpanRecord {
            service_name: self.service.clone(),
            trace_id,
            span_id,
            parent_span_id,
            trace_flags,
            kind: kind.into(),
            name: format!("ws {op_name} {}", sess.path),
            start_unix_ns: l.wall_ns as u64,
            duration_ns: 0,
            status: status.into(),
            outcome: Some(outcome.into()),
            attributes,
        })
    }

    /// Frames without their own task context belong to this side of the handshake.
    pub(crate) fn bind_upgrade(&mut self, conn: &str, span: &SpanRecord) {
        if let Some(session) = self.sessions.get_mut(conn) {
            session.parent_ctx = Some((span.trace_id.clone(), span.span_id.clone(), span.trace_flags));
        }
    }

    /// The static sensor supplies only a prefix and the record's byte count.
    /// Track payload remaining in each direction without retaining frame data.
    pub(crate) fn tls_record(
        &mut self, l: &Line, size: usize, out: &mut Vec<SpanRecord>,
        next_id: &mut dyn FnMut(usize) -> String,
    ) -> bool {
        let mut offset = 0;
        while offset < size {
            let Some(sess) = self.sessions.get_mut(&l.conn) else { return false };
            let pending = &mut sess.records[usize::from(l.dir == 'W')];
            let (meta, remaining) = match pending.take() {
                Some(partial) => partial,
                None => {
                    // A second frame is observable only if its header fits
                    // in the captured prefix. Never invent missing bytes.
                    let Some(meta) = l.payload.get(offset..).and_then(parse_ws_header) else {
                        break;
                    };
                    let n = meta.total_len;
                    (meta, n)
                }
            };
            let available = size - offset;
            if available < remaining {
                *pending = Some((meta, remaining - available));
                break;
            }
            offset += remaining;
            let sess = &self.sessions[&l.conn];
            if let Some(span) = self.emit_frame_span(sess, l, &meta, next_id) {
                out.push(span);
            }
            if meta.opcode == 8 {
                self.sessions.remove(&l.conn);
                break;
            }
        }
        true
    }

    pub fn process(
        &mut self,
        l: &Line,
        out: &mut Vec<SpanRecord>,
        next_id: &mut dyn FnMut(usize) -> String,
    ) {
        // 1. If not yet upgraded, watch for HTTP/1.1 WebSocket Upgrade handshake.
        if !self.sessions.contains_key(&l.conn) {
            if let Some((_, path)) = http1::request(&l.payload)
                && has_ws_upgrade_header(&l.payload)
            {
                if self.upgrades.len() >= MAX_CONNS {
                    self.upgrades.clear();
                }
                self.upgrades.insert(
                    l.conn.clone(),
                    WsPendingUpgrade {
                        path,
                        parent_ctx: l.parent_ctx.clone(),
                    },
                );
            } else if http1::status(&l.payload) == Some(101)
                && (self.upgrades.contains_key(&l.conn) || has_ws_upgrade_header(&l.payload))
            {
                let up = self.upgrades.remove(&l.conn).unwrap_or(WsPendingUpgrade {
                    path: "/".into(),
                    parent_ctx: l.parent_ctx.clone(),
                });
                if self.sessions.len() >= MAX_CONNS {
                    self.sessions.clear();
                }
                self.sessions.insert(
                    l.conn.clone(),
                    WsSession {
                        records: [None, None],
                        path: up.path,
                        parent_ctx: up.parent_ctx,
                    },
                );
            }
            return;
        }

        // 2. Active WebSocket session: reassemble and parse RFC 6455 frames.
        let key = (l.conn.clone(), l.dir);
        if self.bufs.len() >= MAX_CONNS && !self.bufs.contains_key(&key) {
            self.bufs.clear();
        }
        let buf = self.bufs.entry(key.clone()).or_default();
        if buf.len() + l.payload.len() > MAX_BUF {
            buf.clear();
            self.bufs.remove(&key);
            return;
        }
        buf.extend_from_slice(&l.payload);

        let mut frames = vec![];
        while let Some(meta) = parse_ws_frame(buf) {
            buf.drain(..meta.total_len);
            frames.push(meta);
        }
        if buf.is_empty() {
            self.bufs.remove(&key);
        }

        let mut closed = false;
        if let Some(sess) = self.sessions.get(&l.conn) {
            for meta in &frames {
                if let Some(sp) = self.emit_frame_span(sess, l, meta, next_id) {
                    out.push(sp);
                }
                if meta.opcode == 0x8 {
                    closed = true;
                }
            }
        }
        if closed {
            self.sessions.remove(&l.conn);
            self.bufs.remove(&(l.conn.clone(), 'R'));
            self.bufs.remove(&(l.conn.clone(), 'W'));
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ws_frame(opcode: u8, mask: Option<[u8; 4]>, payload: &[u8]) -> Vec<u8> {
        let mut f = vec![0x80 | (opcode & 0x0f)];
        let mbit = if mask.is_some() { 0x80 } else { 0x00 };
        if payload.len() < 126 {
            f.push(mbit | (payload.len() as u8));
        } else {
            f.push(mbit | 126);
            f.extend_from_slice(&(payload.len() as u16).to_be_bytes());
        }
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

    #[test]
    fn tls_record_counts_coalesced_frames_and_waits_for_payload_completion() {
        let mut dec = WebSocketDecoder::new("svc".into(), "tls".into());
        dec.sessions.insert("ws".into(), WsSession {
            path: "/events".into(), parent_ctx: None, records: [None, None],
        });
        let mut out = vec![];
        let mut line = Line {
            dir: 'R', ts: 1, conn: "ws".into(), wall_ns: 1, parent_ctx: None,
            payload: vec![0x81, 2, 1, 2, 0x82, 3, 3, 4, 5, 0x81, 20],
        };
        dec.tls_record(&line, 16, &mut out, &mut |n| "1".repeat(n*2));
        assert_eq!(out.len(), 2);
        line.payload = vec![0; 15];
        dec.tls_record(&line, 15, &mut out, &mut |n| "2".repeat(n*2));
        assert_eq!(out.len(), 3);
        assert_eq!(out[2].attributes["messaging.message.body.size"], 20);
    }

    #[test]
    fn decodes_http101_upgrade_masked_frames_abnormal_close_without_leaking_payload() {
        let mut dec = WebSocketDecoder::new("chat-svc".into(), "preload_plain".into());
        let mut seq = 0u64;
        let mut next_id = |bytes: usize| {
            seq += 1;
            format!("{:0w$x}", seq, w = bytes * 2)
        };
        let mut out = vec![];
        let ctx = Some(("cccccccccccccccccccccccccccccccc".into(), "3333333333333333".into(), 1));

        let req = b"GET /ws/chat HTTP/1.1\r\nHost: localhost\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\r\n".to_vec();
        let res = b"HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\r\n".to_vec();
        let f_send = ws_frame(0x1, Some([0x12, 0x34, 0x56, 0x78]), b"TOP_SECRET_CHAT_MSG");
        let f_recv = ws_frame(0x2, None, &[0xde, 0xad, 0xbe, 0xef, 0x01]);
        let f_close = ws_frame(0x8, Some([0xaa, 0xbb, 0xcc, 0xdd]), &1008u16.to_be_bytes());

        // Split f_send across two TCP writes to verify reassembly
        let (f_send_a, f_send_b) = f_send.split_at(5);

        for (dir, ts, payload, pctx) in [
            ('W', 100, req, ctx.clone()),
            ('R', 110, res, None),
            ('W', 200, f_send_a.to_vec(), ctx.clone()),
            ('W', 205, f_send_b.to_vec(), ctx),
            ('R', 300, f_recv, None),
            ('W', 400, f_close, None),
        ] {
            dec.process(
                &Line { dir, ts, conn: "fd:12".into(), payload, wall_ns: ts as u128, parent_ctx: pctx },
                &mut out,
                &mut next_id,
            );
        }

        assert_eq!(out.len(), 3);
        assert_eq!(out[0].kind, "PRODUCER");
        assert_eq!(out[0].name, "ws send /ws/chat");
        assert_eq!(out[0].attributes["messaging.system"], "websocket");
        assert_eq!(out[0].attributes["ws.frame.opcode"], "text");
        assert_eq!(out[0].attributes["messaging.message.body.size"], 19);
        assert_eq!(out[0].parent_span_id.as_deref(), Some("3333333333333333"));

        assert_eq!(out[1].kind, "CONSUMER");
        assert_eq!(out[1].name, "ws receive /ws/chat");
        assert_eq!(out[1].attributes["ws.frame.opcode"], "binary");
        assert_eq!(out[1].attributes["messaging.message.body.size"], 5);

        assert_eq!(out[2].status, "ERROR");
        assert_eq!(out[2].attributes["ws.close.code"], 1008);
        assert!(!serde_json::to_string(&out).unwrap().contains("TOP_SECRET_CHAT_MSG"));
        assert!(!dec.sessions.contains_key("fd:12"));
    }
}
