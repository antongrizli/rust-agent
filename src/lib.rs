//! `rust-agent`: core tracing primitives (`core`) and framework/DB/RPC/messaging integrations (`helpers`).

pub mod core;
pub mod helpers;

// Top-level re-exports for ergonomic imports and backward compatibility.
pub use crate::core::{attributes, bridge, context, scope, span};
#[cfg(feature = "actix-web")]
pub use crate::helpers::actix;
#[cfg(feature = "axum")]
pub use crate::helpers::axum;
#[cfg(feature = "reqwest")]
pub use crate::helpers::reqwest;
#[cfg(feature = "tracing")]
pub use crate::helpers::tracing_bridge;
pub use crate::helpers::{grpc, messaging, postgres};
