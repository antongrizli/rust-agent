//! `tracing_subscriber::Layer` that bridges standard `tracing::Span` (`#[tracing::instrument]`,
//! `tracing::Instrument::in_current_span`) into `rust_agent::scope` and `libtls_preload.so`.
//!
//! When configured with a `Recorder`, each `tracing::Span` created inside an active trace
//! context is also exported as an `INTERNAL` span in the same distributed trace tree.

use std::cell::RefCell;

use serde_json::json;
use tracing::Subscriber;
use tracing::span::{Attributes as TracingAttrs, Id};
use tracing_subscriber::Layer;
use tracing_subscriber::layer::Context as LayerContext;
use tracing_subscriber::registry::LookupSpan;

use crate::context::Context;
use crate::scope::{self, EnterGuard};
use crate::span::{ActiveSpan, Attributes, Kind, Outcome, Recorder};

struct SpanData {
    ctx: Context,
    active: Option<ActiveSpan>,
}

thread_local! {
    static ENTER_GUARDS: RefCell<Vec<Option<EnterGuard>>> = const { RefCell::new(Vec::new()) };
}

/// Bridges `tracing` spans to `rust_agent::scope` and `libtls_preload.so`.
#[derive(Clone, Default)]
pub struct AgentContextLayer {
    recorder: Option<Recorder>,
}

impl AgentContextLayer {
    /// Propagates the active trace context across `tracing::Instrument` polls without
    /// emitting additional `INTERNAL` spans.
    pub fn context_only() -> Self {
        Self { recorder: None }
    }

    /// Propagates trace context AND exports each `tracing::Span` (created within an
    /// active trace context) as a child `INTERNAL` span via `recorder`.
    pub fn with_recorder(recorder: Recorder) -> Self {
        Self {
            recorder: Some(recorder),
        }
    }
}

impl<S> Layer<S> for AgentContextLayer
where
    S: Subscriber + for<'a> LookupSpan<'a>,
{
    fn on_new_span(&self, _attrs: &TracingAttrs<'_>, id: &Id, ctx: LayerContext<'_, S>) {
        let Some(span) = ctx.span(id) else { return };
        // Inherit context from parent tracing::Span if present, else from scope::current().
        let parent_ctx = span
            .parent()
            .and_then(|p| p.extensions().get::<SpanData>().map(|d| d.ctx.clone()))
            .or_else(scope::current);
        let Some(parent) = parent_ctx else { return };

        let data = if let Some(recorder) = &self.recorder {
            let mut active = recorder.start(Kind::Internal, Some(&parent));
            let meta = span.metadata();
            let mut attrs = Attributes::new();
            attrs.insert("code.namespace".into(), json!(meta.target()));
            attrs.insert("code.function".into(), json!(meta.name()));
            active.set_request(meta.name().to_owned(), attrs);
            let child_ctx = active.context().clone();
            SpanData {
                ctx: child_ctx,
                active: Some(active),
            }
        } else {
            SpanData {
                ctx: parent,
                active: None,
            }
        };
        span.extensions_mut().insert(data);
    }

    fn on_enter(&self, id: &Id, ctx: LayerContext<'_, S>) {
        let guard = ctx.span(id).and_then(|s| {
            s.extensions()
                .get::<SpanData>()
                .map(|d| EnterGuard::enter(d.ctx.clone()))
        });
        ENTER_GUARDS.with(|stack| stack.borrow_mut().push(guard));
    }

    fn on_exit(&self, _id: &Id, _ctx: LayerContext<'_, S>) {
        ENTER_GUARDS.with(|stack| {
            let _ = stack.borrow_mut().pop();
        });
    }

    fn on_close(&self, id: Id, ctx: LayerContext<'_, S>) {
        if let Some(span) = ctx.span(&id)
            && let Some(mut data) = span.extensions_mut().remove::<SpanData>()
            && let Some(active) = data.active.take()
        {
            active.finish(Outcome::Ok, Attributes::new());
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tracing::Instrument;
    use tracing_subscriber::layer::SubscriberExt;

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn tracing_instrument_propagates_context_and_emits_internal_span() {
        let rec = Recorder::new("orders-api");
        let subscriber = tracing_subscriber::registry().with(AgentContextLayer::with_recorder(rec.clone()));
        let _guard = tracing::subscriber::set_default(subscriber);

        let root = Context::child(None);
        let inner_ctx = scope::within(root.clone(), async {
            let work_span = tracing::info_span!("process_order");
            async {
                let seen_here = scope::current().expect("active internal span context");
                let spawned = tokio::spawn(
                    async {
                        tokio::task::yield_now().await;
                        scope::current()
                    }
                    .in_current_span(),
                )
                .await
                .unwrap();
                assert_eq!(spawned, Some(seen_here.clone()));
                seen_here
            }
            .instrument(work_span)
            .await
        })
        .await;

        assert_eq!(scope::current(), None);
        assert_eq!(inner_ctx.trace_id, root.trace_id);
        assert_ne!(inner_ctx.span_id, root.span_id);

        let records = rec.records();
        assert_eq!(records.len(), 1);
        assert_eq!(records[0].kind, Kind::Internal);
        assert_eq!(records[0].name, "process_order");
        assert_eq!(records[0].trace_id, root.trace_id_hex());
        assert_eq!(records[0].span_id, inner_ctx.span_id_hex());
        assert_eq!(records[0].parent_span_id.as_deref(), Some(root.span_id_hex().as_str()));
        assert_eq!(records[0].status, "UNSET");
    }
}
