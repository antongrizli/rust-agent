#[path = "../tests/common/mod.rs"]
mod common;

use common::fixtures::run_all_sensor_scenarios;
use common::hierarchy::{TreeNode, build_trees, tree_to_json, verify_hierarchy};
use span_export::{BatchConfig, BatchProcessor, OtlpHttpExporter, SpanRecord};
use std::env;
use std::fs;
use std::time::{SystemTime, UNIX_EPOCH};

/// Mirrors `span_export::otlp::span_display_name` for HTTP spans that carry `url.path`.
fn otlp_display_name(s: &SpanRecord) -> String {
    if let Some(path) = s.attributes.get("url.path").and_then(|v| v.as_str()) {
        if !s.name.contains(' ') {
            return format!("{} {}", s.name, path);
        }
    }
    s.name.clone()
}

fn main() {
    let mut otlp_endpoint = "http://127.0.0.1:4318/v1/traces".to_owned();
    let mut service = "sensor-matrix-verify".to_owned();
    let mut expected_out = "/tmp/expected_trees.json".to_owned();

    let args: Vec<String> = env::args().collect();
    let mut i = 1;
    while i < args.len() {
        match args[i].as_str() {
            "--otlp-endpoint" if i + 1 < args.len() => {
                otlp_endpoint = args[i + 1].clone();
                i += 2;
            }
            "--service" if i + 1 < args.len() => {
                service = args[i + 1].clone();
                i += 2;
            }
            "--expected-out" if i + 1 < args.len() => {
                expected_out = args[i + 1].clone();
                i += 2;
            }
            other => panic!("unknown arg: {other}"),
        }
    }

    let now_ns = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("system clock")
        .as_nanos()
        .saturating_sub(1_000_000_000); // 1s in the past so end_ns <= now

    let scenarios = run_all_sensor_scenarios(now_ns, &service);
    let mut all_spans: Vec<SpanRecord> = Vec::new();
    let mut all_expected: Vec<TreeNode> = Vec::new();

    for sc in scenarios {
        verify_hierarchy(&sc.spans, &sc.expected_trees, &sc.allowed_roots)
            .unwrap_or_else(|e| panic!("local hierarchy check failed for {}: {e:#?}", sc.name));
        let otlp_named: Vec<SpanRecord> = sc
            .spans
            .iter()
            .cloned()
            .map(|mut sp| {
                sp.name = otlp_display_name(&sp);
                sp
            })
            .collect();
        let otlp_trees = build_trees(&otlp_named, &sc.allowed_roots)
            .unwrap_or_else(|e| panic!("otlp tree build failed for {}: {e:#?}", sc.name));
        all_spans.extend(sc.spans);
        all_expected.extend(otlp_trees);
    }

    let expected_json = tree_to_json(&all_expected);
    fs::write(
        &expected_out,
        serde_json::to_string_pretty(&expected_json).expect("serialize expected trees"),
    )
    .unwrap_or_else(|e| panic!("failed to write {expected_out}: {e}"));

    let exporter = OtlpHttpExporter::from_endpoint(&otlp_endpoint, vec![])
        .unwrap_or_else(|e| panic!("invalid otlp endpoint {otlp_endpoint}: {e}"));
    // Split parent/child pairs across requests and drain a partial final batch.
    let count = all_spans.len();
    let processor = BatchProcessor::start_otlp(
        exporter,
        BatchConfig { max_batch_size: 7, ..BatchConfig::default() },
        agent_runner::config::AgentConfig::default().otlp_buffer_bytes,
    );
    for span in all_spans {
        assert!(processor.enqueue(span), "matrix input queue overflow");
    }
    let stats = processor.shutdown();
    assert_eq!(stats.errors, 0, "OTLP export to {otlp_endpoint} failed");
    assert_eq!(stats.exported, count as u64);
    assert!(stats.batches > 1);

    println!(
        "EXPORTED {} spans ({} expected root trees) to {} for service={}",
        count,
        all_expected.len(),
        otlp_endpoint,
        service
    );
}
