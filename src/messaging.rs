//! Broker-agnostic messaging (`PRODUCER` / `CONSUMER`) instrumentation and W3C header
//! propagation for Kafka (`rdkafka`), RabbitMQ (`lapin`), NATS (`async-nats`), etc.

use std::collections::BTreeMap;

use http::HeaderMap;
use http::header::{HeaderName, HeaderValue};
use serde_json::json;

use crate::context::{self, Context};
use crate::scope;
use crate::span::{ActiveSpan, Attributes, Kind, Recorder};

/// Injects W3C `traceparent` (and `tracestate` if present) into a plain string map
/// suitable for Kafka, RabbitMQ, NATS, or SQS message headers.
pub fn inject_headers(ctx: &Context, headers: &mut BTreeMap<String, String>) {
    let mut hm = HeaderMap::new();
    context::inject(ctx, &mut hm);
    for (k, v) in &hm {
        if let Ok(s) = v.to_str() {
            headers.insert(k.as_str().to_owned(), s.to_owned());
        }
    }
}

/// Extracts a remote W3C `Context` from a plain string header map (case-insensitive keys).
pub fn extract_headers<'a, I>(headers: I) -> Option<Context>
where
    I: IntoIterator<Item = (&'a str, &'a str)>,
{
    let mut hm = HeaderMap::new();
    for (k, v) in headers {
        if let (Ok(name), Ok(val)) = (
            HeaderName::from_bytes(k.to_ascii_lowercase().as_bytes()),
            HeaderValue::from_str(v),
        ) {
            hm.append(name, val);
        }
    }
    context::extract(&hm)
}

/// Starts a `PRODUCER` span as a child of `scope::current()` and injects W3C `traceparent`
/// into `out_headers` so downstream consumers link into the same distributed trace.
pub fn start_producer(
    recorder: &Recorder,
    system: &str,
    destination: &str,
    out_headers: &mut BTreeMap<String, String>,
) -> ActiveSpan {
    let parent = scope::current();
    let mut span = recorder.start(Kind::Producer, parent.as_ref());
    let mut attrs = Attributes::new();
    attrs.insert("messaging.system".into(), json!(system));
    attrs.insert("messaging.destination.name".into(), json!(destination));
    attrs.insert("messaging.operation.type".into(), json!("publish"));
    span.set_request(format!("{destination} publish"), attrs);
    inject_headers(span.context(), out_headers);
    span
}

/// Starts a `CONSUMER` span linked to the remote W3C `traceparent` in `in_headers`.
/// Run the message handler inside `scope::within(span.context().clone(), handler)` so
/// downstream DB/HTTP calls become children of this consumer span.
pub fn start_consumer<'a, I>(
    recorder: &Recorder,
    system: &str,
    destination: &str,
    in_headers: I,
) -> ActiveSpan
where
    I: IntoIterator<Item = (&'a str, &'a str)>,
{
    let remote = extract_headers(in_headers);
    let mut span = recorder.start(Kind::Consumer, remote.as_ref());
    let mut attrs = Attributes::new();
    attrs.insert("messaging.system".into(), json!(system));
    attrs.insert("messaging.destination.name".into(), json!(destination));
    attrs.insert("messaging.operation.type".into(), json!("receive"));
    span.set_request(format!("{destination} receive"), attrs);
    span
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::span::Outcome;

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn producer_to_consumer_correlates_across_broker_headers() {
        let rec_pub = Recorder::new("orders-api");
        let rec_sub = Recorder::new("billing-worker");

        let root = Context::child(None);
        let mut msg_headers = BTreeMap::new();

        scope::within(root.clone(), async {
            let pspan = start_producer(&rec_pub, "kafka", "orders.created", &mut msg_headers);
            pspan.finish(Outcome::Ok, Attributes::new());
        })
        .await;

        assert!(msg_headers.contains_key("traceparent"));

        let cspan = start_consumer(
            &rec_sub,
            "kafka",
            "orders.created",
            msg_headers.iter().map(|(k, v)| (k.as_str(), v.as_str())),
        );
        let cctx = cspan.context().clone();
        let seen = scope::within(cctx.clone(), async { scope::current() }).await;
        cspan.finish(Outcome::Ok, Attributes::new());

        assert_eq!(seen, Some(cctx));
        let pubs = rec_pub.records();
        let subs = rec_sub.records();
        assert_eq!(pubs.len(), 1);
        assert_eq!(subs.len(), 1);
        assert_eq!(pubs[0].kind, Kind::Producer);
        assert_eq!(pubs[0].trace_id, root.trace_id_hex());
        assert_eq!(pubs[0].parent_span_id.as_deref(), Some(root.span_id_hex().as_str()));
        assert_eq!(subs[0].kind, Kind::Consumer);
        assert_eq!(subs[0].trace_id, pubs[0].trace_id);
        assert_eq!(subs[0].parent_span_id.as_deref(), Some(pubs[0].span_id.as_str()));
        assert_eq!(subs[0].attributes["messaging.system"], "kafka");
        assert_eq!(subs[0].attributes["messaging.destination.name"], "orders.created");
    }
}
