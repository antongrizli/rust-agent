//! Parent selection and native span matching for the streaming decoder.
use super::{LiveDecoder, Pending};

pub(crate) mod tokio;

impl LiveDecoder {
    // Consume the response normally so a suppressed request never shifts a
    // pooled connection's response queue. Never deduplicate by name or time.
    pub(super) fn covered_by_native(&self, p: &Pending) -> bool {
        if !self.native_otel {
            return false;
        }
        if p.native_covered {
            return true;
        }
        if p.is_server {
            return false;
        }
        if p.is_grpc
            && matches!(
                p.path.as_str(),
                "/opentelemetry.proto.collector.trace.v1.TraceService/Export"
                    | "/opentelemetry.proto.collector.metrics.v1.MetricsService/Export"
                    | "/opentelemetry.proto.collector.logs.v1.LogsService/Export"
            )
        {
            return true;
        }
        let Some((trace, parent, flags)) = &p.parent_ctx else {
            return false;
        };
        if flags & 1 == 0 {
            return true;
        }
        p.ctx
            .as_ref()
            .is_some_and(|(t, id, _)| t == trace && id == parent)
    }

    // Prefer the exact per-request binding restored by Tokio. The SDK
    // creates its own trace for a root, so its trace ID can differ from
    // the agent's provisional ID. Never fall back on a stale binding.
    pub(super) fn native_http_pair(
        &mut self,
        parent: &Option<(String, String, u8)>,
        wire: &Option<(String, String, u8)>,
        request_owner: Option<[u8; 16]>,
    ) -> bool {
        let (Some((trace, server, flags)), Some((t, client, wf))) = (parent, wire) else {
            return false;
        };
        if trace != t || server == client || flags & 1 != wf & 1 {
            return false;
        }
        let mut candidates = self
            .h1_by_conn
            .values_mut()
            .chain(self.h1_fifo_srv.iter_mut())
            .chain(self.h2_pending.values_mut())
            .filter(|p| {
                p.is_server
                    && match request_owner {
                        Some(id) => p
                            .assigned_server_ctx
                            .as_ref()
                            .is_some_and(|a| a.1.as_bytes() == id),
                        None => p.ctx.as_ref().is_some_and(|c| &c.0 == trace),
                    }
            });
        let Some(p) = candidates.next() else {
            return false;
        };
        if candidates.next().is_some() || p.is_grpc {
            return false;
        }
        if let Some((incoming, remote, _)) = &p.ctx
            && (incoming != trace || remote == server || remote == client)
        {
            return false;
        }
        if p.assigned_server_ctx
            .as_ref()
            .is_some_and(|a| &a.1 == server || &a.1 == client)
        {
            return false;
        }
        p.native_covered = true;
        true
    }

    pub(super) fn http_context(&mut self, p: &mut Pending) -> (String, String, Option<String>, u8) {
        let ctx = if self.traceparent_extract {
            &p.ctx
        } else {
            &None
        };
        let resolved_parent = if p.is_server || p.parent_ctx.is_some() {
            p.parent_ctx.clone()
        } else if let (Some(corr), Some(fd)) = (&self.tokio_corr, p.conn_fd) {
            corr.lock()
                .ok()
                .and_then(|mut c| c.resolve_client(fd, &p.path))
        } else {
            None
        };
        let resolved_parent = resolved_parent.or_else(|| self.cli_parent.clone());
        if let Some(pre) = p.assigned_server_ctx.take() {
            pre
        } else {
            match (ctx, &resolved_parent, p.is_server) {
                (Some((t, s, f)), _, true) => (t.clone(), self.next_id(8), Some(s.clone()), *f),
                (Some((t, s, f)), Some((pt, ps, _)), false) if pt == t => {
                    (t.clone(), s.clone(), Some(ps.clone()), *f)
                }
                (Some((t, s, f)), _, false) => (t.clone(), s.clone(), None, *f),
                (None, Some((pt, ps, pf)), false) => {
                    (pt.clone(), self.next_id(8), Some(ps.clone()), *pf)
                }
                (None, _, _) => (self.next_id(16), self.next_id(8), None, 1),
            }
        }
    }
}

/// Each delivery gets a distinct ID. A preload binding is single-use even
/// when a single socket read contains several messages for the same trace.
pub(crate) fn consumer_context(
    wire: Option<(String, String, u8)>,
    local: Option<&(String, String, u8)>,
    bound: &mut bool,
    next_id: &mut dyn FnMut(usize) -> String,
) -> (String, String, Option<String>, u8) {
    if let Some((trace, producer, flags)) = wire {
        let id = match local {
            Some((t, id, _)) if *bound && *t == trace && *id != producer => {
                *bound = false;
                id.clone()
            }
            _ => next_id(8),
        };
        (trace, id, Some(producer), flags)
    } else if let Some((trace, parent, flags)) = local {
        (trace.clone(), next_id(8), Some(parent.clone()), *flags)
    } else {
        (next_id(16), next_id(8), None, 1)
    }
}

#[test]
fn delivery_without_wire_context_is_a_child_of_the_active_task() {
    let local = ("a".repeat(32), "b".repeat(16), 0);
    let mut next = |n: usize| "c".repeat(2 * n);
    let (trace, id, parent, flags) = consumer_context(None, Some(&local), &mut false, &mut next);
    assert_eq!(trace, local.0);
    assert_ne!(id, local.1);
    assert_eq!(parent, Some(local.1));
    assert_eq!(flags, 0);
}
