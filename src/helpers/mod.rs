//! Integration helpers grouped by the kind of operation being traced.

pub mod database;
pub mod http_clients;
pub mod messaging;
pub mod rpc;
pub mod tracing;
pub mod webservers;

// Keep existing helpers::* imports working.
pub use database::postgres;
#[cfg(feature = "reqwest")]
pub use http_clients::reqwest;
pub use rpc::grpc;
#[cfg(feature = "tracing")]
pub use tracing::tracing_bridge;
#[cfg(feature = "actix-web")]
pub use webservers::actix;
#[cfg(feature = "axum")]
pub use webservers::axum;
