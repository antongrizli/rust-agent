//! `rust-agent`: core tracing primitives (`core`) used by internal sensors.

pub mod core;

// Top-level re-exports for internal components (e.g. `tower-events`).
pub use crate::core::{attributes, bridge, context, scope, span};
