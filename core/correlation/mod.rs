//! Parent selection and native span matching for the streaming decoder.
use super::{LiveDecoder, Pending};

pub(crate) mod tokio;

impl LiveDecoder {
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
