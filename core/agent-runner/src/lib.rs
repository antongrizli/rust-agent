//! Reusable library surface for `agent-runner` integration tests and matrix runners.

pub mod config;
pub mod decoders;
#[allow(dead_code)]
pub mod memfd_inject;
pub mod quinn_probe;
pub mod sampler;
pub mod strategy;
pub mod stream;

pub(crate) use decoders::{
    amqp, cql, dns, http1, http2, http3, kafka, memcached, mongodb, mysql, nats, postgres, redis,
    runtime, semantic, sqlite, websocket,
};
