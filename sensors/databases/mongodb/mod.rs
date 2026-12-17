//! Incremental MongoDB Wire Protocol (`OP_MSG`, opcode 2013) + shallow BSON decoder
//! for `LiveDecoder`. Matches out-of-order replies by `responseTo == requestID`,
//! extracts command name, collection, `$db`, and error codes (`ok: 0` / `code` / `codeName`)
//! without ever leaking document field values or credentials.

use crate::http1::Line;
use serde_json::json;
use span_export::SpanRecord;
use std::collections::{BTreeMap, HashMap};

const OP_MSG: i32 = 2013;
const MAX_CONNS: usize = 1024;
const MAX_PENDING: usize = 4096;
const MAX_BUF: usize = 65536;

struct PendingMongo {
    wall_ns: u128,
    ts: u64,
    command: String,
    collection: Option<String>,
    database: Option<String>,
    parent_ctx: Option<(String, String, u8)>,
}

pub struct MongoDecoder {
    service: String,
    source: String,
    bufs: HashMap<(String, char), Vec<u8>>,
    pending: HashMap<(String, i32), PendingMongo>,
}

#[derive(Default)]
struct BsonSummary {
    first_key: Option<String>,
    first_str_val: Option<String>,
    db: Option<String>,
    ok_zero: bool,
    err_code: Option<i64>,
    err_name: Option<String>,
}

fn read_i32_le(b: &[u8], off: usize) -> Option<i32> {
    let s: [u8; 4] = b.get(off..off + 4)?.try_into().ok()?;
    Some(i32::from_le_bytes(s))
}

fn read_i64_le(b: &[u8], off: usize) -> Option<i64> {
    let s: [u8; 8] = b.get(off..off + 8)?.try_into().ok()?;
    Some(i64::from_le_bytes(s))
}

fn read_f64_le(b: &[u8], off: usize) -> Option<f64> {
    let s: [u8; 8] = b.get(off..off + 8)?.try_into().ok()?;
    Some(f64::from_le_bytes(s))
}

fn read_cstr(b: &[u8], off: usize) -> Option<(&str, usize)> {
    let rel = b.get(off..)?.iter().position(|&x| x == 0)?;
    let s = std::str::from_utf8(b.get(off..off + rel)?).ok()?;
    Some((s, off + rel + 1))
}

/// Shallow BSON document scanner (top-level fields only).
/// Never retains arbitrary values — only first command key/collection, `$db`, and reply error metadata.
fn parse_bson_top(doc: &[u8]) -> Option<BsonSummary> {
    let doc_len = read_i32_le(doc, 0)? as usize;
    if doc_len < 5 || doc_len > doc.len() {
        return None;
    }
    let mut sum = BsonSummary::default();
    let mut i = 4usize;
    let end = doc_len - 1; // trailing 0x00
    let mut is_first = true;
    while i < end {
        let etype = doc[i];
        i += 1;
        if etype == 0 {
            break;
        }
        let (key, next_i) = read_cstr(doc, i)?;
        i = next_i;
        let val_start = i;
        // Advance `i` past the BSON value according to BSON spec v1.1.
        let str_val: Option<&str> = match etype {
            0x01 => {
                // double
                let v = read_f64_le(doc, i)?;
                if key == "ok" && v == 0.0 {
                    sum.ok_zero = true;
                }
                i += 8;
                None
            }
            0x02 | 0x0d | 0x0e => {
                // UTF-8 string / JS code / symbol
                let slen = read_i32_le(doc, i)? as usize;
                if slen < 1 || i + 4 + slen > doc_len {
                    return None;
                }
                let s = std::str::from_utf8(&doc[i + 4..i + 4 + slen - 1]).ok();
                i += 4 + slen;
                s
            }
            0x03 | 0x04 => {
                // embedded document / array
                let sub_len = read_i32_le(doc, i)? as usize;
                if sub_len < 5 || i + sub_len > doc_len {
                    return None;
                }
                i += sub_len;
                None
            }
            0x05 => {
                // binary
                let blen = read_i32_le(doc, i)? as usize;
                if i + 5 + blen > doc_len {
                    return None;
                }
                i += 5 + blen;
                None
            }
            0x06 | 0x0a | 0x7f | 0xff => None, // undefined / null / minKey / maxKey
            0x07 => {
                // ObjectId (12 bytes)
                if i + 12 > doc_len {
                    return None;
                }
                i += 12;
                None
            }
            0x08 => {
                // boolean
                if i + 1 > doc_len {
                    return None;
                }
                i += 1;
                None
            }
            0x09 | 0x11 => {
                // UTC datetime / timestamp (8 bytes)
                if i + 8 > doc_len {
                    return None;
                }
                i += 8;
                None
            }
            0x0b => {
                // regex: two cstrings
                let (_, n1) = read_cstr(doc, i)?;
                let (_, n2) = read_cstr(doc, n1)?;
                i = n2;
                None
            }
            0x0c => {
                // DBPointer (deprecated): string + 12 bytes
                let slen = read_i32_le(doc, i)? as usize;
                if slen < 1 || i + 4 + slen + 12 > doc_len {
                    return None;
                }
                i += 4 + slen + 12;
                None
            }
            0x0f => {
                // code_w_s: int32 total length
                let clen = read_i32_le(doc, i)? as usize;
                if clen < 5 || i + clen > doc_len {
                    return None;
                }
                i += clen;
                None
            }
            0x10 => {
                // int32
                let v = read_i32_le(doc, i)?;
                if key == "ok" && v == 0 {
                    sum.ok_zero = true;
                } else if key == "code" {
                    sum.err_code = Some(v as i64);
                }
                i += 4;
                None
            }
            0x12 => {
                // int64
                let v = read_i64_le(doc, i)?;
                if key == "ok" && v == 0 {
                    sum.ok_zero = true;
                } else if key == "code" {
                    sum.err_code = Some(v);
                }
                i += 8;
                None
            }
            0x13 => {
                // decimal128
                if i + 16 > doc_len {
                    return None;
                }
                i += 16;
                None
            }
            _ => return None,
        };
        let _ = val_start;
        if is_first {
            sum.first_key = Some(key.chars().take(64).collect());
            if let Some(sv) = str_val
                && !sv.is_empty()
            {
                sum.first_str_val = Some(sv.chars().take(128).collect());
            }
            is_first = false;
        }
        if key == "$db"
            && let Some(sv) = str_val
            && !sv.is_empty()
        {
            sum.db = Some(sv.chars().take(128).collect());
        } else if key == "codeName"
            && let Some(sv) = str_val
            && !sv.is_empty()
        {
            sum.err_name = Some(sv.chars().take(64).collect());
        }
    }
    Some(sum)
}

fn is_internal_cmd(cmd: &str) -> bool {
    matches!(
        cmd,
        "hello"
            | "isMaster"
            | "ismaster"
            | "ping"
            | "saslStart"
            | "saslContinue"
            | "buildInfo"
            | "buildinfo"
            | "endSessions"
            | "whatsmyuri"
            | "getLog"
    )
}

impl MongoDecoder {
    pub fn new(service: String, source: String) -> Self {
        Self {
            service,
            source,
            bufs: HashMap::new(),
            pending: HashMap::new(),
        }
    }

    fn build_span(
        &self,
        p: PendingMongo,
        end_ts: u64,
        err_code: Option<i64>,
        err_name: Option<&str>,
        crash_sig: Option<&str>,
        next_id: &mut dyn FnMut(usize) -> String,
    ) -> SpanRecord {
        let (trace_id, span_id, parent_span_id, trace_flags) = match p.parent_ctx {
            Some((t, parent, f)) => (t, next_id(8), Some(parent), f),
            None => (next_id(16), next_id(8), None, 1),
        };
        let name = match (&p.collection, &p.database) {
            (Some(c), _) => format!("{} {c}", p.command),
            (None, Some(d)) => format!("{} {d}", p.command),
            (None, None) => p.command.clone(),
        };
        let mut attributes = BTreeMap::new();
        attributes.insert("db.system".into(), json!("mongodb"));
        attributes.insert("db.operation.name".into(), json!(p.command));
        if let Some(c) = p.collection {
            attributes.insert("db.collection.name".into(), json!(c));
        }
        if let Some(d) = p.database {
            attributes.insert("db.namespace".into(), json!(d));
        }
        attributes.insert("agent.db.source".into(), json!(self.source));

        let (status, outcome) = if let Some(sig) = crash_sig {
            attributes.insert("error.type".into(), json!("process_crash"));
            attributes.insert("process.exit.signal".into(), json!(sig));
            ("ERROR".into(), Some("crash".into()))
        } else if err_code.is_some() || err_name.is_some() {
            if let Some(code) = err_code {
                attributes.insert("db.response.status_code".into(), json!(code.to_string()));
            }
            if let Some(en) = err_name {
                attributes.insert("error.type".into(), json!(en));
            } else {
                attributes.insert("error.type".into(), json!("MongoCommandError"));
            }
            ("ERROR".into(), Some("db_error".into()))
        } else {
            ("UNSET".into(), Some("ok".into()))
        };

        SpanRecord {
            service_name: self.service.clone(),
            trace_id,
            span_id,
            parent_span_id,
            trace_flags,
            kind: "CLIENT".into(),
            name,
            start_unix_ns: p.wall_ns as u64,
            duration_ns: end_ts.saturating_sub(p.ts),
            status,
            outcome,
            attributes,
        }
    }

    fn handle_op_msg(
        &mut self,
        l: &Line,
        msg: &[u8],
        out: &mut Vec<SpanRecord>,
        next_id: &mut dyn FnMut(usize) -> String,
    ) {
        if msg.len() < 26 {
            return;
        }
        let req_id = read_i32_le(msg, 4).unwrap_or(0);
        let resp_to = read_i32_le(msg, 8).unwrap_or(0);
        // Header (16B) + flagBits (4B) + section kind (1B)
        let kind = msg[20];
        if kind != 0 {
            return;
        }
        let Some(sum) = parse_bson_top(&msg[21..]) else { return };

        if l.dir == 'W' {
            let Some(cmd) = sum.first_key else { return };
            if is_internal_cmd(&cmd) {
                return;
            }
            if self.pending.len() >= MAX_PENDING {
                self.pending.clear();
            }
            self.pending.insert(
                (l.conn.clone(), req_id),
                PendingMongo {
                    wall_ns: l.wall_ns,
                    ts: l.ts,
                    command: cmd,
                    collection: sum.first_str_val,
                    database: sum.db,
                    parent_ctx: l.parent_ctx.clone(),
                },
            );
        } else if l.dir == 'R'
            && let Some(p) = self.pending.remove(&(l.conn.clone(), resp_to))
        {
            let (ec, en) = if sum.ok_zero || sum.err_code.is_some() {
                (sum.err_code.or(Some(0)), sum.err_name.as_deref())
            } else {
                (None, None)
            };
            out.push(self.build_span(p, l.ts, ec, en, None, next_id));
        }
    }

    pub fn process(
        &mut self,
        l: &Line,
        out: &mut Vec<SpanRecord>,
        next_id: &mut dyn FnMut(usize) -> String,
    ) {
        let key = (l.conn.clone(), l.dir);
        // Fast reject non-Mongo traffic when no buffered partial frame exists.
        if !self.bufs.contains_key(&key) {
            if l.payload.len() < 16 {
                return;
            }
            let msg_len = read_i32_le(&l.payload, 0).unwrap_or(0);
            let op_code = read_i32_le(&l.payload, 12).unwrap_or(0);
            if op_code != OP_MSG || !(26..=16 * 1024 * 1024).contains(&msg_len) {
                return;
            }
        }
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

        let mut complete: Vec<Vec<u8>> = vec![];
        while buf.len() >= 16 {
            let msg_len = read_i32_le(buf, 0).unwrap_or(0);
            let op_code = read_i32_le(buf, 12).unwrap_or(0);
            if op_code != OP_MSG || !(26..=16 * 1024 * 1024).contains(&msg_len) {
                buf.clear();
                break;
            }
            let mlen = msg_len as usize;
            if buf.len() < mlen {
                break;
            }
            complete.push(buf.drain(..mlen).collect());
        }
        if buf.is_empty() {
            self.bufs.remove(&key);
        }
        for msg in complete {
            self.handle_op_msg(l, &msg, out, next_id);
        }
    }

    pub fn finish_crash(
        &mut self,
        last_ts: u64,
        sig: &str,
        out: &mut Vec<SpanRecord>,
        next_id: &mut dyn FnMut(usize) -> String,
    ) {
        let items: Vec<_> = self.pending.drain().map(|(_, p)| p).collect();
        for p in items {
            out.push(self.build_span(p, last_ts, None, None, Some(sig), next_id));
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn bson_str(key: &str, val: &str) -> Vec<u8> {
        let mut out = vec![0x02];
        out.extend_from_slice(key.as_bytes());
        out.push(0);
        out.extend_from_slice(&((val.len() + 1) as i32).to_le_bytes());
        out.extend_from_slice(val.as_bytes());
        out.push(0);
        out
    }

    fn bson_i32(key: &str, val: i32) -> Vec<u8> {
        let mut out = vec![0x10];
        out.extend_from_slice(key.as_bytes());
        out.push(0);
        out.extend_from_slice(&val.to_le_bytes());
        out
    }

    fn bson_doc(fields: &[Vec<u8>]) -> Vec<u8> {
        let mut body = vec![];
        for f in fields {
            body.extend_from_slice(f);
        }
        body.push(0);
        let len = (4 + body.len()) as i32;
        let mut doc = len.to_le_bytes().to_vec();
        doc.extend_from_slice(&body);
        doc
    }

    fn op_msg(req_id: i32, resp_to: i32, doc: &[u8]) -> Vec<u8> {
        let total = (16 + 4 + 1 + doc.len()) as i32;
        let mut pkt = vec![];
        pkt.extend_from_slice(&total.to_le_bytes());
        pkt.extend_from_slice(&req_id.to_le_bytes());
        pkt.extend_from_slice(&resp_to.to_le_bytes());
        pkt.extend_from_slice(&OP_MSG.to_le_bytes());
        pkt.extend_from_slice(&0u32.to_le_bytes()); // flagBits
        pkt.push(0x00); // section kind 0
        pkt.extend_from_slice(doc);
        pkt
    }

    #[test]
    fn decodes_out_of_order_op_msg_commands_errors_and_no_secret_leak() {
        let mut dec = MongoDecoder::new("orders-svc".into(), "preload_plain".into());
        let mut seq = 0u64;
        let mut next_id = |bytes: usize| {
            seq += 1;
            format!("{:0w$x}", seq, w = bytes * 2)
        };
        let mut out = vec![];

        let req1 = op_msg(
            10,
            0,
            &bson_doc(&[
                bson_str("find", "users"),
                bson_str("secret_filter", "SUPER_SECRET_PII"),
                bson_str("$db", "shop"),
            ]),
        );
        let req2 = op_msg(
            11,
            0,
            &bson_doc(&[
                bson_str("insert", "orders"),
                bson_str("$db", "shop"),
            ]),
        );
        let hello = op_msg(12, 0, &bson_doc(&[bson_i32("hello", 1), bson_str("$db", "admin")]));

        // Out-of-order replies: req 11 fails first (ok=0, code=11000 DuplicateKey), then req 10 succeeds.
        let rep2 = op_msg(
            200,
            11,
            &bson_doc(&[
                bson_i32("ok", 0),
                bson_i32("code", 11000),
                bson_str("codeName", "DuplicateKey"),
            ]),
        );
        let rep1 = op_msg(201, 10, &bson_doc(&[bson_i32("ok", 1)]));

        let ctx = Some(("aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa".into(), "1111111111111111".into(), 1));
        dec.process(
            &Line { dir: 'W', ts: 100, conn: "fd:7".into(), payload: req1, wall_ns: 100, parent_ctx: ctx.clone() },
            &mut out,
            &mut next_id,
        );
        dec.process(
            &Line { dir: 'W', ts: 120, conn: "fd:7".into(), payload: req2, wall_ns: 120, parent_ctx: ctx },
            &mut out,
            &mut next_id,
        );
        dec.process(
            &Line { dir: 'W', ts: 130, conn: "fd:7".into(), payload: hello, wall_ns: 130, parent_ctx: None },
            &mut out,
            &mut next_id,
        );
        dec.process(
            &Line { dir: 'R', ts: 180, conn: "fd:7".into(), payload: rep2, wall_ns: 180, parent_ctx: None },
            &mut out,
            &mut next_id,
        );
        dec.process(
            &Line { dir: 'R', ts: 250, conn: "fd:7".into(), payload: rep1, wall_ns: 250, parent_ctx: None },
            &mut out,
            &mut next_id,
        );

        assert_eq!(out.len(), 2);
        assert_eq!(out[0].name, "insert orders");
        assert_eq!(out[0].status, "ERROR");
        assert_eq!(out[0].attributes["db.system"], "mongodb");
        assert_eq!(out[0].attributes["db.namespace"], "shop");
        assert_eq!(out[0].attributes["db.response.status_code"], "11000");
        assert_eq!(out[0].attributes["error.type"], "DuplicateKey");
        assert_eq!(out[0].parent_span_id.as_deref(), Some("1111111111111111"));

        assert_eq!(out[1].name, "find users");
        assert_eq!(out[1].status, "UNSET");
        assert_eq!(out[1].duration_ns, 150);
        assert!(!serde_json::to_string(&out).unwrap().contains("SUPER_SECRET_PII"));
    }
}
