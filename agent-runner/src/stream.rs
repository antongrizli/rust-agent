//! Real-time streaming HTTP/1.1 + HTTP/2 span decoder for live uprobe lines.
//! Emits each completed SpanRecord immediately (for continuous batched export).
use crate::{http1, http2};
use span_export::SpanRecord;
use std::collections::HashMap;

pub struct LiveDecoder {
    server: bool,
    service: String,
    source: String,
    fifo_h1: bool,
    pending_r: HashMap<String, http1::Line>,
    h1_buf: Vec<http1::Line>,
    h2_buf: Vec<http1::Line>,
    emitted_h1: usize,
    emitted_h2: usize,
    rnd_seq: u64,
}

impl LiveDecoder {
    pub fn new(server: bool, service: String, source: String, fifo_h1: bool) -> Self {
        Self {
            server,
            service,
            source,
            fifo_h1,
            pending_r: HashMap::new(),
            h1_buf: Vec::new(),
            h2_buf: Vec::new(),
            emitted_h1: 0,
            emitted_h2: 0,
            rnd_seq: 0,
        }
    }

    fn next_id(&mut self, bytes: usize) -> String {
        self.rnd_seq = self.rnd_seq.wrapping_add(1);
        let mut b = vec![0u8; bytes];
        if std::fs::File::open("/dev/urandom")
            .and_then(|mut f| std::io::Read::read_exact(&mut f, &mut b))
            .is_ok()
            && b.iter().any(|x| *x != 0)
        {
            return b.iter().map(|x| format!("{x:02x}")).collect();
        }
        format!("{:0w$x}", self.rnd_seq | 1, w = bytes * 2)
    }

    fn dispatch(&mut self, line: http1::Line, out: &mut Vec<SpanRecord>) {
        let is_res = (self.server && line.dir == 'W') || (!self.server && line.dir == 'R');
        self.h1_buf.push(http1::Line {
            dir: line.dir,
            ts: line.ts,
            conn: line.conn.clone(),
            payload: line.payload.clone(),
            wall_ns: line.wall_ns,
        });
        self.h2_buf.push(line);
        if !is_res {
            return;
        }
        let mut seq = self.rnd_seq;
        let mut rnd = |n: usize| {
            seq = seq.wrapping_add(1);
            let mut b = vec![0u8; n];
            if std::fs::File::open("/dev/urandom")
                .and_then(|mut f| std::io::Read::read_exact(&mut f, &mut b))
                .is_ok()
                && b.iter().any(|x| *x != 0)
            {
                return b.iter().map(|x| format!("{x:02x}")).collect();
            }
            format!("{:0w$x}", seq | 1, w = n * 2)
        };
        let all_h1 = http1::spans_with_source(
            &self.h1_buf,
            self.server,
            &self.service,
            &self.source,
            self.fifo_h1,
            &mut rnd,
        );
        if all_h1.len() > self.emitted_h1 {
            for v in &all_h1[self.emitted_h1..] {
                if let Ok(rec) = serde_json::from_value::<SpanRecord>(v.clone()) {
                    out.push(rec);
                }
            }
            self.emitted_h1 = all_h1.len();
        }
        let all_h2 = http2::spans(&self.h2_buf, self.server, &self.service, &self.source, &mut rnd);
        if all_h2.len() > self.emitted_h2 {
            for v in &all_h2[self.emitted_h2..] {
                if let Ok(rec) = serde_json::from_value::<SpanRecord>(v.clone()) {
                    out.push(rec);
                }
            }
            self.emitted_h2 = all_h2.len();
        }
        self.rnd_seq = seq;
    }

    /// Feed a single raw uprobe line; returns any newly completed spans immediately.
    pub fn push_line(&mut self, wall_ns: u128, raw: &str) -> Vec<SpanRecord> {
        let mut out = vec![];
        let Some(line) = http1::parse_line(raw, wall_ns) else { return out };
        if line.dir == 'R' {
            let body = line.payload.len().saturating_sub(15);
            if let Some(prev) = self.pending_r.remove(&line.conn) {
                let is_dup = prev.payload.len() == line.payload.len()
                    && line.ts.saturating_sub(prev.ts) < 500_000
                    && body >= 16
                    && prev.payload[..body] == line.payload[..body];
                if is_dup {
                    // Replace pre-tail-XOR read with the tail-decrypted read and dispatch immediately.
                    self.dispatch(line, &mut out);
                } else {
                    self.dispatch(prev, &mut out);
                    self.pending_r.insert(line.conn.clone(), line);
                }
            } else {
                self.pending_r.insert(line.conn.clone(), line);
            }
        } else {
            // Flush any pending reads before processing a write so request precedes response.
            let pending: Vec<_> = self.pending_r.drain().map(|(_, v)| v).collect();
            for p in pending {
                self.dispatch(p, &mut out);
            }
            self.dispatch(line, &mut out);
        }
        out
    }

    pub fn finish(&mut self) -> Vec<SpanRecord> {
        let mut out = vec![];
        let pending: Vec<_> = self.pending_r.drain().map(|(_, v)| v).collect();
        for p in pending {
            self.dispatch(p, &mut out);
        }
        let _ = self.next_id(1);
        out
    }
}
