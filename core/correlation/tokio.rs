use crate::decoders::tokio_events::{Tke1Event, TraceCtx};
use std::collections::{HashMap, VecDeque};

pub(crate) const MAX_CORR: usize = 4096;
const MAX_PENDING_PER_KEY: usize = 64;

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
