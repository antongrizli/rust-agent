//! One complete preload record per synchronous LMDB metadata write.
//! Only the reserved event channel can originate a commit, never socket text.
use crate::http1::Line;
use serde_json::json;
use span_export::SpanRecord;
use std::collections::BTreeMap;

pub const CHANNEL: &str = "0x4c4d444200000001";

pub fn process(
    l: &Line,
    service: &str,
    out: &mut Vec<SpanRecord>,
    next: &mut dyn FnMut(usize) -> String,
) {
    if l.conn != CHANNEL || l.dir != 'W' {
        return;
    }
    let Some(body) = l.payload.strip_prefix(b"LMDB ") else {
        return;
    };
    let Ok(body) = std::str::from_utf8(body) else {
        return;
    };
    let Some((duration, result)) = body.split_once(' ') else {
        return;
    };
    let Ok(duration_ns) = duration.parse::<u64>() else {
        return;
    };
    let mut attributes = BTreeMap::from([
        ("db.system".into(), json!("lmdb")),
        ("db.operation.name".into(), json!("COMMIT")),
        ("agent.db.source".into(), json!("lmdb_meta_pwrite")),
    ]);
    let (status, outcome) = match result {
        "ok" => ("UNSET", "ok"),
        "error" => {
            attributes.insert("error.type".into(), json!("lmdb.meta_write"));
            ("ERROR", "db_error")
        }
        _ => return,
    };
    let (trace_id, parent_span_id, trace_flags) = match &l.parent_ctx {
        Some((trace, parent, flags)) => (trace.clone(), Some(parent.clone()), *flags),
        None => (next(16), None, 1),
    };
    out.push(SpanRecord {
        service_name: service.into(),
        trace_id,
        span_id: next(8),
        parent_span_id,
        trace_flags,
        kind: "CLIENT".into(),
        name: "LMDB COMMIT".into(),
        start_unix_ns: (l.wall_ns as u64).saturating_sub(duration_ns),
        duration_ns,
        status: status.into(),
        outcome: Some(outcome.into()),
        attributes,
    });
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn only_complete_metadata_records_are_accepted() {
        let mut line = Line {
            dir: 'W',
            ts: 0,
            wall_ns: 100,
            conn: CHANNEL.into(),
            payload: vec![],
            parent_ctx: None,
        };
        let mut out = vec![];
        for text in [
            "LMDB 20",
            " ok",
            "LMDB 20 o",
            "LMDB 20 ok SECRET_VALUE",
            "LMDB -1 ok",
        ] {
            line.payload = text.into();
            process(&line, "test", &mut out, &mut |_| "a".into());
        }
        line.conn = "fd:5".into();
        line.payload = b"LMDB 20 ok".to_vec();
        process(&line, "test", &mut out, &mut |_| "a".into());
        assert!(out.is_empty());
        line.conn = CHANNEL.into();
        line.payload = b"LMDB 20 error".to_vec();
        process(&line, "test", &mut out, &mut |n| "ab".repeat(n));
        assert_eq!(out.len(), 1);
        assert_eq!(out[0].status, "ERROR");
        assert_eq!(out[0].start_unix_ns, 80);
        assert_eq!(out[0].parent_span_id, None);
    }
}
