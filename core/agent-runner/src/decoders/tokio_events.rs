//! Binary `TKE1` event decoder and bounded-memory async task correlator.
//!
//! Bridges out-of-band Tokio Waker correlation events (`TKE1` frames from
//! `TOKIO_LAB_FD`) with `LiveDecoder` HTTP spans so outgoing `CLIENT` requests
//! inherit the `(trace_id, span_id, trace_flags)` of their parent `SERVER` span
//! even across `tokio::spawn` and shared Hyper connection pools.
use std::collections::{HashMap, VecDeque};
use std::io::{self, Read};

pub type TraceCtx = (String, String, u8);

const MAX_CORR: usize = 4096;
const MAX_PENDING_PER_KEY: usize = 64;

#[allow(dead_code)]
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Tke1Event {
    pub incoming: bool,
    pub root: u64,
    pub parent: u64,
    pub task: u64,
    pub fd: i32,
    pub calls: u32,
    pub path: String,
    pub reason: String,
}

/// Read a single `TKE1` binary record. Returns `Ok(None)` on clean EOF at a
/// record boundary, or `Err(InvalidData)` on truncation or malformed fields.
#[allow(dead_code)]
pub fn read_event(input: &mut impl Read) -> io::Result<Option<Tke1Event>> {
    let bad = || io::Error::new(io::ErrorKind::InvalidData, "invalid TKE1 event");
    let mut h = [0u8; 40];
    loop {
        match input.read(&mut h[..1]) {
            Ok(0) => return Ok(None),
            Ok(_) => break,
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(e),
        }
    }
    input.read_exact(&mut h[1..]).map_err(|e| {
        if e.kind() == io::ErrorKind::UnexpectedEof {
            bad()
        } else {
            e
        }
    })?;
    if &h[..4] != b"TKE1"
        || h[4] > 1
        || !(1..=95).contains(&h[5])
        || !(1..=31).contains(&h[6])
        || h[7] != 0
    {
        return Err(bad());
    }
    let path_len = usize::from(h[5]);
    let reason_len = usize::from(h[6]);
    let mut data = [0u8; 126];
    let bytes = &mut data[..path_len + reason_len];
    input.read_exact(bytes).map_err(|e| {
        if e.kind() == io::ErrorKind::UnexpectedEof {
            bad()
        } else {
            e
        }
    })?;
    if !bytes.iter().all(u8::is_ascii_graphic) {
        return Err(bad());
    }
    let (path, reason) = bytes.split_at(path_len);
    let path = std::str::from_utf8(path).map_err(|_| bad())?.to_owned();
    let reason = std::str::from_utf8(reason).map_err(|_| bad())?.to_owned();
    Ok(Some(Tke1Event {
        incoming: h[4] == 1,
        root: u64::from_le_bytes(h[8..16].try_into().unwrap()),
        parent: u64::from_le_bytes(h[16..24].try_into().unwrap()),
        task: u64::from_le_bytes(h[24..32].try_into().unwrap()),
        fd: i32::from_le_bytes(h[32..36].try_into().unwrap()),
        calls: u32::from_le_bytes(h[36..40].try_into().unwrap()),
        path,
        reason,
    }))
}

/// Extract a numeric file descriptor from `http1::Line.conn` (e.g. `"fd:12"` or `"12"`).
pub fn parse_conn_fd(conn: &str) -> Option<i32> {
    let raw = conn.strip_prefix("fd:").unwrap_or(conn);
    raw.parse::<i32>().ok().filter(|&fd| fd >= 0)
}

/// Bounded-memory correlator linking `TKE1` async events with `LiveDecoder` spans.
/// Handles out-of-order arrival between the HTTP/TLS FIFO and the `TKE1` binary pipe.
#[derive(Default)]
pub struct TokioCorrelator {
    root_ctx: HashMap<u64, TraceCtx>,
    root_order: VecDeque<u64>,
    pending_in_tke: HashMap<(i32, String), VecDeque<u64>>,
    pending_in_http: HashMap<(i32, String), VecDeque<TraceCtx>>,
    pending_out_tke: HashMap<(i32, String), VecDeque<u64>>,
}

#[allow(dead_code)]
impl TokioCorrelator {
    pub fn new() -> Self {
        Self::default()
    }

    fn bind_root(&mut self, root: u64, ctx: TraceCtx) {
        if root == 0 {
            return;
        }
        if !self.root_ctx.contains_key(&root) {
            if self.root_order.len() >= MAX_CORR {
                if let Some(old) = self.root_order.pop_front() {
                    self.root_ctx.remove(&old);
                }
            }
            self.root_order.push_back(root);
        }
        self.root_ctx.insert(root, ctx);
    }

    fn push_bounded<T>(map: &mut HashMap<(i32, String), VecDeque<T>>, key: (i32, String), val: T) {
        if map.len() >= MAX_CORR && !map.contains_key(&key) {
            map.clear();
        }
        let q = map.entry(key).or_default();
        if q.len() >= MAX_PENDING_PER_KEY {
            q.pop_front();
        }
        q.push_back(val);
    }

    fn pop_key<T>(map: &mut HashMap<(i32, String), VecDeque<T>>, key: &(i32, String)) -> Option<T> {
        let q = map.get_mut(key)?;
        let val = q.pop_front();
        if q.is_empty() {
            map.remove(key);
        }
        val
    }

    /// Ingest a decoded `TKE1` event from the binary pipe.
    pub fn push_event(&mut self, ev: &Tke1Event) {
        let key = (ev.fd, ev.path.clone());
        if ev.incoming {
            if ev.root == 0 {
                return;
            }
            if let Some(ctx) = Self::pop_key(&mut self.pending_in_http, &key) {
                self.bind_root(ev.root, ctx);
            } else {
                Self::push_bounded(&mut self.pending_in_tke, key, ev.root);
            }
        } else {
            // Record even parent == 0 so a direct/unlinked outgoing request
            // consumes its own slot and does not steal an adjacent request's parent.
            Self::push_bounded(&mut self.pending_out_tke, key, ev.parent);
        }
    }

    /// Register an incoming `SERVER` HTTP request with its assigned trace context.
    pub fn register_server(&mut self, fd: i32, path: &str, ctx: TraceCtx) {
        let key = (fd, path.to_owned());
        if let Some(root) = Self::pop_key(&mut self.pending_in_tke, &key) {
            self.bind_root(root, ctx);
        } else {
            Self::push_bounded(&mut self.pending_in_http, key, ctx);
        }
    }

    /// Resolve the parent `SERVER` trace context for an outgoing `CLIENT` request.
    pub fn resolve_client(&mut self, fd: i32, path: &str) -> Option<TraceCtx> {
        let key = (fd, path.to_owned());
        let parent = Self::pop_key(&mut self.pending_out_tke, &key)?;
        if parent == 0 {
            return None;
        }
        self.root_ctx.get(&parent).cloned()
    }

    #[cfg(test)]
    pub fn tracked_roots(&self) -> usize {
        self.root_ctx.len()
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use std::io::BufReader;

    pub(crate) fn encode_tke1(
        incoming: bool,
        root: u64,
        parent: u64,
        task: u64,
        fd: i32,
        calls: u32,
        path: &str,
        reason: &str,
    ) -> Vec<u8> {
        let mut h = vec![0u8; 40];
        h[..4].copy_from_slice(b"TKE1");
        h[4] = u8::from(incoming);
        h[5] = path.len() as u8;
        h[6] = reason.len() as u8;
        h[8..16].copy_from_slice(&root.to_le_bytes());
        h[16..24].copy_from_slice(&parent.to_le_bytes());
        h[24..32].copy_from_slice(&task.to_le_bytes());
        h[32..36].copy_from_slice(&fd.to_le_bytes());
        h[36..40].copy_from_slice(&calls.to_le_bytes());
        h.extend_from_slice(path.as_bytes());
        h.extend_from_slice(reason.as_bytes());
        h
    }

    #[test]
    fn decodes_fragmented_and_rejects_invalid_frames() {
        let raw = [
            encode_tke1(true, 10, 0, 0xaa, 7, 0, "/a/1", "server"),
            encode_tke1(false, 0, 10, 0xbb, 9, 0, "/b/1", "wake"),
        ]
        .concat();
        let mut r = BufReader::with_capacity(1, raw.as_slice());
        let e1 = read_event(&mut r).unwrap().unwrap();
        assert!(e1.incoming && e1.root == 10 && e1.fd == 7 && e1.path == "/a/1");
        let e2 = read_event(&mut r).unwrap().unwrap();
        assert!(!e2.incoming && e2.parent == 10 && e2.fd == 9 && e2.path == "/b/1");
        assert!(read_event(&mut r).unwrap().is_none());

        let one = encode_tke1(false, 0, 10, 0xbb, 9, 0, "/b/1", "ok");
        for cut in 1..one.len() {
            assert!(read_event(&mut &one[..cut]).is_err());
        }
        for (idx, val) in [(0, 0), (4, 2), (5, 0), (6, 32), (7, 1), (40, b'\n')] {
            let mut bad = one.clone();
            bad[idx] = val;
            assert!(read_event(&mut bad.as_slice()).is_err());
        }
    }

    #[test]
    fn correlates_in_order_and_out_of_order_without_false_links() {
        let mut corr = TokioCorrelator::new();
        let ctx_a = ("a".repeat(32), "1".repeat(16), 1u8);
        let ctx_b = ("b".repeat(32), "2".repeat(16), 1u8);

        // In-order: TKE1 in arrives before HTTP server request.
        corr.push_event(&Tke1Event {
            incoming: true, root: 101, parent: 0, task: 1, fd: 7, calls: 0,
            path: "/a/1".into(), reason: "server".into(),
        });
        corr.register_server(7, "/a/1", ctx_a.clone());
        corr.push_event(&Tke1Event {
            incoming: false, root: 0, parent: 101, task: 2, fd: 9, calls: 0,
            path: "/b/1".into(), reason: "wake".into(),
        });
        assert_eq!(corr.resolve_client(9, "/b/1"), Some(ctx_a));

        // Out-of-order: HTTP server request arrives before TKE1 in.
        corr.register_server(8, "/a/2", ctx_b.clone());
        corr.push_event(&Tke1Event {
            incoming: true, root: 202, parent: 0, task: 3, fd: 8, calls: 0,
            path: "/a/2".into(), reason: "server".into(),
        });
        corr.push_event(&Tke1Event {
            incoming: false, root: 0, parent: 202, task: 4, fd: 10, calls: 0,
            path: "/b/2".into(), reason: "wake".into(),
        });
        assert_eq!(corr.resolve_client(10, "/b/2"), Some(ctx_b));

        // Unlinked background request (parent == 0) must return None.
        corr.push_event(&Tke1Event {
            incoming: false, root: 0, parent: 0, task: 5, fd: 11, calls: 0,
            path: "/b/bg".into(), reason: "none".into(),
        });
        assert_eq!(corr.resolve_client(11, "/b/bg"), None);
    }

    #[test]
    fn bounds_memory_over_many_roots() {
        let mut corr = TokioCorrelator::new();
        for i in 1..=(MAX_CORR as u64 * 2) {
            let ctx = (format!("{i:032x}"), format!("{i:016x}"), 1u8);
            corr.register_server(7, "/a", ctx);
            corr.push_event(&Tke1Event {
                incoming: true, root: i, parent: 0, task: i, fd: 7, calls: 0,
                path: "/a".into(), reason: "server".into(),
            });
        }
        assert!(corr.tracked_roots() <= MAX_CORR);
    }
}
