//! Core tracing primitives: W3C context, async scope, spans, attributes, and LD_PRELOAD C ABI bridge.

pub mod attributes;
pub mod bridge;
pub mod context;
pub mod scope;
pub mod span;
