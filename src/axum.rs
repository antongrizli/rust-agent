//! Axum server middleware for W3C traceparent extraction and async context propagation.

use std::net::SocketAddr;

use axum::Router;
use axum::extract::{ConnectInfo, MatchedPath, OriginalUri, Request};
use axum::middleware::{self, Next};
use axum::response::Response;

use crate::attributes::{self, Policy};
use crate::context;
use crate::scope;
use crate::span::{Kind, Outcome, Recorder};

/// Wraps an Axum `Router` so every incoming request extracts W3C `traceparent`,
/// starts a `SERVER` span, and runs the handler inside `scope::within` (propagating
/// context to Tokio tasks and `libtls_preload.so`).
pub fn observe(router: Router, recorder: Recorder, policy: Policy) -> Router {
    router.layer(middleware::from_fn(move |req: Request, next: Next| {
        let recorder = recorder.clone();
        let policy = policy.clone();
        async move {
            let remote = context::extract(req.headers());
            let mut span = recorder.start(Kind::Server, remote.as_ref());

            let uri = req
                .extensions()
                .get::<OriginalUri>()
                .map(|u| &u.0)
                .unwrap_or_else(|| req.uri());
            let route = req
                .extensions()
                .get::<MatchedPath>()
                .map(MatchedPath::as_str);
            let (name, mut attrs) = attributes::server(
                req.method(),
                uri,
                route,
                req.version(),
                req.headers(),
                &policy,
            );
            if let Some(ConnectInfo(peer)) = req.extensions().get::<ConnectInfo<SocketAddr>>() {
                attributes::add_peer(&mut attrs, *peer);
            }
            span.set_request(name, attrs);

            let ctx = span.context().clone();
            let response: Response = scope::within(ctx, next.run(req)).await;
            let resp_attrs =
                attributes::response(Some(response.version()), response.headers(), &policy);
            span.finish(Outcome::Response(response.status().as_u16()), resp_attrs);
            response
        }
    }))
}
