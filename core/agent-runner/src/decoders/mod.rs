//! Streaming wire-protocol decoders for `LiveDecoder`.

pub mod amqp;
pub mod cql;
pub mod dns;
pub mod http1;
pub mod http2;
pub mod http3;
pub mod kafka;
pub mod kafka_codec;
pub mod memcached;
pub mod mongodb;
pub mod mysql;
pub mod nats;
pub mod postgres;
pub mod redis;
pub mod runtime;
pub mod semantic;
pub mod sqlite;
pub mod tokio_events;
pub mod websocket;

/// Each delivery gets a distinct ID. A preload binding is single-use even
/// when a single socket read contains several messages for the same trace.
fn consumer_context(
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
