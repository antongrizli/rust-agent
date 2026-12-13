//! Identity shared by the standalone observer and the explicit async control.
pub mod traceparent;
use traceparent::Parent;

#[derive(Clone, Copy, Debug)]
pub struct Context {
    pub current: Parent,
    pub parent_span_id: Option<u64>,
}

impl Context {
    pub fn start(parent: Option<Parent>) -> Option<Self> {
        let mut bytes = [0u8; 24];
        // Never block a monitored request on entropy.
        let n =
            unsafe { libc::getrandom(bytes.as_mut_ptr().cast(), bytes.len(), libc::GRND_NONBLOCK) };
        if n != bytes.len() as isize {
            return None;
        }
        let trace = u128::from_be_bytes(bytes[..16].try_into().ok()?);
        let span = u64::from_be_bytes(bytes[16..].try_into().ok()?);
        if trace == 0 || span == 0 {
            return None;
        }
        let mut context = Self {
            current: Parent {
                trace,
                span,
                flags: 1,
            },
            parent_span_id: None,
        };
        if let Some(remote) = parent {
            context.inherit(remote);
        }
        Some(context)
    }

    // The W3C field may arrive after the first fragment of the request.
    pub fn inherit(&mut self, parent: Parent) {
        self.current.trace = parent.trace;
        self.current.flags = parent.flags & 1;
        self.parent_span_id = Some(parent.span);
    }

    pub fn child(&self) -> Option<Self> {
        Self::start(Some(self.current))
    }

    pub fn traceparent(&self) -> String {
        let Parent { trace, span, flags } = self.current;
        format!("00-{trace:032x}-{span:016x}-{flags:02x}")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn late_remote_header_preserves_the_server_id() {
        let mut server = Context::start(None).unwrap();
        let initial_id = server.current.span;
        server.inherit(Parent {
            trace: 12,
            span: 8,
            flags: 0,
        });
        let client = server.child().unwrap();
        assert_eq!(server.current.span, initial_id);
        assert_eq!(server.parent_span_id, Some(8));
        assert_eq!(client.parent_span_id, Some(initial_id));
        assert_ne!(client.current.span, initial_id);
        assert_eq!(client.current.trace, 12);
        assert_eq!(client.current.flags, 0);
    }
}
