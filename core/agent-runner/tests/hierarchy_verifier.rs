mod common;

use common::hierarchy::{HierarchyError, node, verify_hierarchy};
use span_export::SpanRecord;
use std::collections::BTreeMap;

fn mk_span(
    trace_id: &str,
    span_id: &str,
    parent_span_id: Option<&str>,
    kind: &str,
    name: &str,
) -> SpanRecord {
    SpanRecord {
        service_name: "test-svc".into(),
        trace_id: trace_id.into(),
        span_id: span_id.into(),
        parent_span_id: parent_span_id.map(str::to_owned),
        trace_flags: 1,
        kind: kind.into(),
        name: name.into(),
        start_unix_ns: 1_000_000,
        duration_ns: 100,
        status: "UNSET".into(),
        outcome: Some("ok".into()),
        attributes: BTreeMap::new(),
    }
}

#[test]
fn valid_server_with_nested_children_passes() {
    let spans = vec![
        mk_span("t1", "s1", None, "SERVER", "POST /orders"),
        mk_span("t1", "s2", Some("s1"), "CLIENT", "INSERT orders"),
        mk_span("t1", "s3", Some("s1"), "PRODUCER", "orders publish"),
        mk_span("t1", "s4", Some("s3"), "CONSUMER", "orders receive"),
    ];
    let expected = vec![node(
        "SERVER",
        "POST /orders",
        vec![
            node("CLIENT", "INSERT orders", vec![]),
            node(
                "PRODUCER",
                "orders publish",
                vec![node("CONSUMER", "orders receive", vec![])],
            ),
        ],
    )];
    assert!(verify_hierarchy(&spans, &expected, &["SERVER"]).is_ok());
}

#[test]
fn orphan_internal_singleton_is_rejected() {
    let spans = vec![
        mk_span("t1", "s1", None, "SERVER", "GET /ok"),
        mk_span("t2", "s2", None, "INTERNAL", "tokio.blocking_fsync"),
    ];
    let expected = vec![node("SERVER", "GET /ok", vec![])];
    let errs = verify_hierarchy(&spans, &expected, &["SERVER", "CLIENT"]).unwrap_err();
    assert!(
        errs.iter().any(|e| matches!(
            e,
            HierarchyError::OrphanRoot { kind, name, .. }
                if kind == "INTERNAL" && name == "tokio.blocking_fsync"
        )),
        "expected OrphanRoot for INTERNAL singleton, got: {errs:?}"
    );
}

#[test]
fn orphan_db_client_when_only_server_root_allowed_is_rejected() {
    let spans = vec![
        mk_span("t1", "s1", None, "SERVER", "GET /items"),
        mk_span("t2", "s2", None, "CLIENT", "SELECT items"),
    ];
    let expected = vec![node("SERVER", "GET /items", vec![])];
    let errs = verify_hierarchy(&spans, &expected, &["SERVER"]).unwrap_err();
    assert!(
        errs.iter().any(|e| matches!(
            e,
            HierarchyError::OrphanRoot { kind, name, .. }
                if kind == "CLIENT" && name == "SELECT items"
        )),
        "expected OrphanRoot for DB CLIENT singleton, got: {errs:?}"
    );
}

#[test]
fn dangling_parent_span_id_is_rejected() {
    let spans = vec![
        mk_span("t1", "s1", None, "SERVER", "GET /items"),
        mk_span("t1", "s2", Some("missing_parent"), "CLIENT", "GET"),
    ];
    let expected = vec![node("SERVER", "GET /items", vec![])];
    let errs = verify_hierarchy(&spans, &expected, &["SERVER"]).unwrap_err();
    assert!(
        errs.iter().any(|e| matches!(
            e,
            HierarchyError::DanglingParent { missing_parent, name, .. }
                if missing_parent == "missing_parent" && name == "GET"
        )),
        "expected DanglingParent, got: {errs:?}"
    );
}

#[test]
fn tree_mismatch_reports_expected_vs_actual_json() {
    let spans = vec![
        mk_span("t1", "s1", None, "SERVER", "GET /items"),
        mk_span("t1", "s2", Some("s1"), "CLIENT", "SELECT wrong_table"),
    ];
    let expected = vec![node(
        "SERVER",
        "GET /items",
        vec![node("CLIENT", "SELECT items", vec![])],
    )];
    let errs = verify_hierarchy(&spans, &expected, &["SERVER"]).unwrap_err();
    assert!(
        errs.iter()
            .any(|e| matches!(e, HierarchyError::TreeMismatch { .. })),
        "expected TreeMismatch, got: {errs:?}"
    );
}

#[test]
fn sibling_order_is_normalized_deterministically() {
    let spans = vec![
        mk_span("t1", "s1", None, "SERVER", "GET /dashboard"),
        mk_span("t1", "s3", Some("s1"), "CLIENT", "SELECT users"),
        mk_span("t1", "s2", Some("s1"), "CLIENT", "GET"),
    ];
    let expected = vec![node(
        "SERVER",
        "GET /dashboard",
        vec![
            node("CLIENT", "GET", vec![]),
            node("CLIENT", "SELECT users", vec![]),
        ],
    )];
    assert!(verify_hierarchy(&spans, &expected, &["SERVER"]).is_ok());
}

#[test]
fn client_entrypoint_permission_excludes_database_and_dns() {
    for key in ["db.system", "dns.question.name"] {
        let mut sp = mk_span("t", "s", None, "CLIENT", "GET");
        sp.attributes.insert(key.into(), serde_json::json!("value"));
        let errors = verify_hierarchy(
            &[sp],
            &[node("CLIENT", "GET", vec![])],
            &["SERVER", "CLIENT"],
        )
        .unwrap_err();
        assert!(matches!(
            errors.as_slice(),
            [HierarchyError::OrphanRoot { .. }]
        ));
    }
}

#[test]
fn rejects_duplicate_ids_multiple_roots_and_disconnected_cycles() {
    let root = mk_span("t", "s", None, "SERVER", "GET");
    for extra in [
        vec![root.clone()],
        vec![mk_span("t", "other", None, "SERVER", "GET")],
        vec![
            mk_span("t", "a", Some("b"), "CLIENT", "GET"),
            mk_span("t", "b", Some("a"), "CLIENT", "GET"),
        ],
    ] {
        let mut spans = vec![root.clone()];
        spans.extend(extra);
        assert!(common::hierarchy::build_trees(&spans, &["SERVER", "CLIENT"]).is_err());
    }
}
