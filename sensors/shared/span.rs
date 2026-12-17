use super::http1;

pub(super) fn operation_span(
    service: &str,
    l: &http1::Line,
    kind: &str,
    name: String,
    next: &mut dyn FnMut(usize) -> String,
) -> span_export::SpanRecord {
    let (trace_id, parent_span_id, trace_flags) = match &l.parent_ctx {
        Some((t, s, f)) => (t.clone(), Some(s.clone()), *f),
        None => (next(16), None, 1),
    };
    span_export::SpanRecord {
        service_name: service.into(),
        trace_id,
        span_id: next(8),
        parent_span_id,
        trace_flags,
        kind: kind.into(),
        name,
        start_unix_ns: l.wall_ns as u64,
        duration_ns: 0,
        status: "UNSET".into(),
        outcome: Some("ok".into()),
        attributes: Default::default(),
    }
}

pub(super) fn crashed(
    mut span: span_export::SpanRecord,
    start: u64,
    end: u64,
    signal: &str,
) -> span_export::SpanRecord {
    span.duration_ns = end.saturating_sub(start);
    span.status = "ERROR".into();
    span.outcome = Some("crash".into());
    span.attributes
        .insert("error.type".into(), "process_crash".into());
    span.attributes
        .insert("process.exit.signal".into(), signal.into());
    span
}
