//! Lightweight gRPC (`SERVER` / `CLIENT`) instrumentation helpers compatible with `tonic`
//! and any `http::HeaderMap`-based gRPC transport (zero protobuf/tonic dependency overhead).

use http::HeaderMap;
use serde_json::json;

use crate::context;
use crate::scope;
use crate::span::{ActiveSpan, Attributes, Kind, Outcome, Recorder};

/// Canonical gRPC status code names (RFC / google.rpc.Code 0..=16).
pub fn status_name(code: u16) -> &'static str {
    match code {
        0 => "OK",
        1 => "CANCELLED",
        2 => "UNKNOWN",
        3 => "INVALID_ARGUMENT",
        4 => "DEADLINE_EXCEEDED",
        5 => "NOT_FOUND",
        6 => "ALREADY_EXISTS",
        7 => "PERMISSION_DENIED",
        8 => "RESOURCE_EXHAUSTED",
        9 => "FAILED_PRECONDITION",
        10 => "ABORTED",
        11 => "OUT_OF_RANGE",
        12 => "UNIMPLEMENTED",
        13 => "INTERNAL",
        14 => "UNAVAILABLE",
        15 => "DATA_LOSS",
        16 => "UNAUTHENTICATED",
        _ => "UNKNOWN",
    }
}

/// Parses a gRPC HTTP/2 `:path` (`/package.Service/Method`) into `(service, method)`.
pub fn parse_path(path: &str) -> Option<(&str, &str)> {
    let trimmed = path.strip_prefix('/')?;
    let (svc, meth) = trimmed.split_once('/')?;
    if svc.is_empty() || meth.is_empty() {
        return None;
    }
    Some((svc, meth))
}

fn base_attrs(path: &str) -> (String, Attributes) {
    let mut attrs = Attributes::new();
    attrs.insert("rpc.system".into(), json!("grpc"));
    if let Some((svc, meth)) = parse_path(path) {
        attrs.insert("rpc.service".into(), json!(svc));
        attrs.insert("rpc.method".into(), json!(meth));
        (format!("{svc}/{meth}"), attrs)
    } else {
        (path.to_owned(), attrs)
    }
}

/// Starts a gRPC `SERVER` span extracting W3C `traceparent` from incoming metadata/headers.
/// Run the RPC handler inside `scope::within(span.context().clone(), handler)`.
pub fn start_server(recorder: &Recorder, path: &str, headers: &HeaderMap) -> ActiveSpan {
    let remote = context::extract(headers);
    let mut span = recorder.start(Kind::Server, remote.as_ref());
    let (name, attrs) = base_attrs(path);
    span.set_request(name, attrs);
    span
}

/// Starts a gRPC `CLIENT` span as a child of `scope::current()` and injects W3C `traceparent`
/// into outgoing metadata/headers.
pub fn start_client(recorder: &Recorder, path: &str, out_headers: &mut HeaderMap) -> ActiveSpan {
    let parent = scope::current();
    let mut span = recorder.start(Kind::Client, parent.as_ref());
    let (name, attrs) = base_attrs(path);
    span.set_request(name, attrs);
    context::inject(span.context(), out_headers);
    span
}

/// Completes a gRPC `SERVER` or `CLIENT` span using standard OpenTelemetry RPC error rules.
pub fn finish(span: ActiveSpan, grpc_code: u16, is_server: bool) {
    let mut attrs = Attributes::new();
    attrs.insert("rpc.grpc.status_code".into(), json!(grpc_code));
    let is_err = if is_server {
        matches!(grpc_code, 2 | 4 | 12 | 13 | 14 | 15)
    } else {
        grpc_code != 0
    };
    if is_err {
        attrs.insert("error.type".into(), json!(status_name(grpc_code)));
        span.finish(Outcome::Failure("grpc_error"), attrs);
    } else {
        span.finish(Outcome::Ok, attrs);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn grpc_client_to_server_correlates_and_maps_status_codes() {
        let rec_cli = Recorder::new("gateway");
        let rec_srv = Recorder::new("payments");

        let root = context::Context::child(None);
        let mut meta = HeaderMap::new();

        scope::within(root.clone(), async {
            let cspan = start_client(&rec_cli, "/shop.PaymentService/Charge", &mut meta);
            let sspan = start_server(&rec_srv, "/shop.PaymentService/Charge", &meta);
            let sctx = sspan.context().clone();
            let inside = scope::within(sctx.clone(), async { scope::current() }).await;
            assert_eq!(inside, Some(sctx));
            finish(sspan, 14, true); // UNAVAILABLE -> ERROR on both server & client
            finish(cspan, 14, false);
        })
        .await;

        let c = &rec_cli.records()[0];
        let s = &rec_srv.records()[0];
        assert_eq!(c.kind, Kind::Client);
        assert_eq!(c.name, "shop.PaymentService/Charge");
        assert_eq!(c.trace_id, root.trace_id_hex());
        assert_eq!(c.parent_span_id.as_deref(), Some(root.span_id_hex().as_str()));
        assert_eq!(c.status, "ERROR");
        assert_eq!(c.attributes["error.type"], "UNAVAILABLE");
        assert_eq!(c.attributes["rpc.grpc.status_code"], 14);

        assert_eq!(s.kind, Kind::Server);
        assert_eq!(s.trace_id, c.trace_id);
        assert_eq!(s.parent_span_id.as_deref(), Some(c.span_id.as_str()));
        assert_eq!(s.status, "ERROR");
        assert_eq!(s.attributes["rpc.service"], "shop.PaymentService");
        assert_eq!(s.attributes["rpc.method"], "Charge");
    }
}
