mod common;

use common::fixtures;
use common::hierarchy::verify_hierarchy;
use std::collections::BTreeSet;
use std::fs;
use std::path::Path;

const BASE_WALL_NS: u128 = 1_750_000_000_000_000_000;

/// Every `pub mod <name>;` in `core/agent-runner/src/decoders/mod.rs` MUST be listed here
/// and exercised by a trace-hierarchy test in this file.
const COVERED_DECODERS: &[&str] = &[
    "amqp",
    "cql",
    "dns",
    "http1",
    "responses",
    "http2",
    "http3",
    "kafka",
    "kafka_codec",
    "memcached",
    "mongodb",
    "mqtt",
    "mysql",
    "tds",
    "nats",
    "postgres",
    "redis",
    "runtime",
    "semantic",
    "lmdb",
    "sqlite",
    "tokio_events",
    "websocket",
];

fn assert_scenario(sc: fixtures::SensorScenario) {
    assert!(
        !format!("{:?}", sc.spans).contains("TEST_SECRET"),
        "secret leaked in {}",
        sc.name
    );
    if let Err(errs) = verify_hierarchy(&sc.spans, &sc.expected_trees, &sc.allowed_roots) {
        panic!(
            "scenario `{}` failed hierarchy verification:\n{errs:#?}\nemitted spans: {:#?}",
            sc.name, sc.spans
        );
    }
}

#[test]
fn http1_server_and_client_w3c_hierarchy() {
    let sc = fixtures::scenario_http1(BASE_WALL_NS, "http1-svc");
    let client = sc
        .spans
        .iter()
        .find(|s| s.kind == "CLIENT" && s.parent_span_id.is_some())
        .unwrap();
    assert_eq!(client.attributes["server.address"], "10.0.0.8");
    assert_eq!(client.attributes["server.port"], 8080);
    for span in &sc.spans {
        for (id, width) in [(&span.trace_id, 32), (&span.span_id, 16)] {
            assert_eq!(id.len(), width);
            assert!(
                id.bytes()
                    .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
            );
            assert!(id.bytes().any(|b| b != b'0'));
        }
    }
    assert_scenario(sc);
}

#[test]
fn http1_keep_alive_switches_parent_on_the_same_fd() {
    let sc = fixtures::scenario_http1_pool(BASE_WALL_NS, "http1-pool");
    assert_eq!(sc.spans.len(), 2 * fixtures::POOL_REQUESTS as usize);
    for i in 1..=fixtures::POOL_REQUESTS {
        let span = |path: String| {
            sc.spans
                .iter()
                .find(|s| s.attributes["url.path"] == path)
                .unwrap()
        };
        let server = span(format!("/a/{i}"));
        let client = span(format!("/b/{i}"));
        for sp in [server, client] {
            assert_eq!(sp.attributes["http.response.status_code"], if i == 1 { 503 } else { 200 });
        }
        assert_eq!(client.trace_id, server.trace_id);
        assert_eq!(client.parent_span_id.as_ref(), Some(&server.span_id));
    }
    assert_scenario(sc);
}

#[test]
fn tonic_loopback_connections_do_not_share_stream_context() {
    let sc = fixtures::scenario_tonic_loopback(BASE_WALL_NS, "tonic-loopback");
    assert_eq!(sc.spans.len(), 4);
    for pair in sc.spans.chunks_exact(2) {
        assert_eq!(pair[0].parent_span_id.as_ref(), Some(&pair[1].span_id));
        assert_eq!(pair[0].trace_id, pair[1].trace_id);
    }
    assert_scenario(sc);
}

#[test]
fn http2_and_grpc_tonic_hierarchy() {
    let sc = fixtures::scenario_http2_grpc(BASE_WALL_NS, "grpc-svc");
    for span in &sc.spans {
        assert_eq!(span.attributes.contains_key("rpc.grpc.streaming"), span.kind == "SERVER");
    }
    assert!(
        sc.spans
            .iter()
            .any(|s| s.attributes.get("rpc.system") == Some(&serde_json::json!("grpc")))
    );
    assert!(
        sc.spans
            .iter()
            .any(|sp| sp.kind == "CLIENT" && sp.status == "ERROR")
    );
    assert_scenario(sc);
}

#[test]
fn http3_quic_hierarchy() {
    let sc = fixtures::scenario_http3(BASE_WALL_NS, "http3-svc");
    assert!(
        sc.spans
            .iter()
            .any(|s| s.attributes.get("network.protocol.version") == Some(&serde_json::json!("3")))
    );
    assert_scenario(sc);
}

#[test]
fn kafka_producer_consumer_and_codecs_hierarchy() {
    let sc = fixtures::scenario_kafka(BASE_WALL_NS, "kafka-svc");
    assert!(
        sc.spans
            .iter()
            .any(|s| s.kind == "PRODUCER" && s.name == "orders.events publish")
    );
    // Plain, gzip, Snappy and LZ4 fetches all inherit the same HTTP task.
    let deliveries: BTreeSet<_> = sc.spans.iter()
        .filter(|s| s.kind == "CONSUMER" && s.name == "orders.events receive")
        .map(|s| &s.span_id)
        .collect();
    assert_eq!(deliveries.len(), 4);
    let server = sc.spans.iter().find(|s| s.kind == "SERVER").unwrap();
    assert!(!deliveries.contains(&server.span_id));
    assert_scenario(sc);
}

#[test]
fn nats_and_amqp_messaging_hierarchy() {
    let sc = fixtures::scenario_nats_amqp(BASE_WALL_NS, "mq-svc");
    let flags: Vec<_> = sc.spans.iter()
        .filter_map(|s| s.attributes.get("messaging.rabbitmq.message.redelivered")?.as_bool())
        .collect();
    assert_eq!(flags, [false, true]);
    assert_scenario(sc);
}

#[test]
fn shared_cql_out_of_order_hierarchy() {
    assert_scenario(fixtures::scenario_shared_cql(BASE_WALL_NS, "shared-cql"));
}

#[test]
fn libpq_startup_has_a_real_connection_parent() {
    let sc = fixtures::scenario_libpq_startup(BASE_WALL_NS, "startup");
    let root = sc.spans.iter().find(|s| s.parent_span_id.is_none()).unwrap();
    assert_eq!(root.name, "postgresql.connect");
    assert_eq!(root.duration_ns, 900);
    let launch = sc.spans.iter().find(|s| s.name == "process.startup").unwrap();
    assert_eq!(launch.duration_ns, 100_000_000);
    assert_scenario(sc);
}

#[test]
fn background_tasks_keep_redis_workers_separate() {
    let sc = fixtures::scenario_background_tasks(BASE_WALL_NS, "jobs");
    let worker = sc.spans.iter().find(|s| s.span_id == "aaaaaaaaaaaaaaaa").unwrap();
    assert_eq!(worker.duration_ns, 70);
    assert_scenario(sc);
}

#[test]
fn databases_and_caches_hierarchy() {
    let sc = fixtures::scenario_databases_and_caches(BASE_WALL_NS, "db-svc");
    let ch = sc.spans.iter().find(|s| s.name == "SELECT default").unwrap();
    assert_eq!(ch.status, "ERROR");
    assert_eq!(ch.attributes["error.type"], "400");
    assert!(!ch.attributes["db.query.text"].as_str().unwrap().contains("SECRET_CH"));
    let commit = sc.spans.iter().find(|s| s.name == "LMDB COMMIT").unwrap();
    assert_eq!(commit.attributes["db.system"], "lmdb");
    assert_eq!(commit.attributes["db.operation.name"], "COMMIT");
    assert_eq!(commit.duration_ns, 750);
    assert!(!commit.attributes.contains_key("db.query.text"));
    let busy = sc.spans.iter().find(|s| s.name == "SELECT busy_cache").unwrap();
    assert_eq!(busy.status, "ERROR");
    assert_eq!(busy.attributes["error.type"], "SQLITE_BUSY");
    assert!(!busy.attributes["db.query.text"].as_str().unwrap().contains("SECRET_busy"));
    assert_scenario(sc);
}

#[test]
fn dns_websocket_and_semantic_enrichment_hierarchy() {
    let sc = fixtures::scenario_dns_ws_semantic(BASE_WALL_NS, "ai-svc");
    let upgrade = sc.spans.iter().find(|s| s.attributes.get("http.response.status_code") == Some(&serde_json::json!(101))).unwrap();
    for frame in sc.spans.iter().filter(|s| s.name.starts_with("ws ")) {
        assert_eq!(frame.parent_span_id.as_ref(), Some(&upgrade.span_id));
    }
    assert!(
        sc.spans
            .iter()
            .any(|sp| sp.name == "DNS missing.invalid" && sp.status == "ERROR")
    );
    assert!(
        sc.spans
            .iter()
            .any(|s| s.attributes.get("gen_ai.system") == Some(&serde_json::json!("openai")))
    );
    assert_scenario(sc);
}

#[test]
fn runtime_anomalies_hierarchy() {
    let sc = fixtures::scenario_runtime_anomalies(BASE_WALL_NS, "rt-svc");
    let poll = sc.spans.iter().find(|s| s.name == "tokio.long_poll").unwrap();
    assert_eq!(poll.status, "UNSET");
    assert!(!poll.attributes.contains_key("error.type"));
    for name in ["GET", "lock.contention", "tokio.long_poll"] {
        let span = sc.spans.iter().find(|s| s.name == name).unwrap();
        assert_eq!(span.parent_span_id.as_deref(), Some("7777777777770001"));
        assert_eq!(span.trace_id, "77777777777777777777777777777707");
    }
    for name in [
        "tokio.long_poll",
        "lock.contention",
        "tokio.blocking_fsync",
        "memory.large_alloc",
        "rust.panic",
    ] {
        assert!(
            sc.spans.iter().any(|s| s.name == name),
            "missing runtime anomaly span {name}"
        );
    }
    assert_scenario(sc);
}

#[test]
fn crash_draining_preserves_hierarchy() {
    let sc = fixtures::scenario_crash_draining(BASE_WALL_NS, "crash-svc");
    assert!(sc.spans.iter().all(|s| s.status == "ERROR"));
    let publish = sc.spans.iter().find(|s| s.kind == "PRODUCER").unwrap();
    assert_eq!(publish.attributes["process.exit.signal"], "SIGSEGV");
    assert_scenario(sc);
}

#[test]
fn all_decoder_modules_are_covered_in_sensor_matrix() {
    let mod_rs_path = Path::new(env!("CARGO_MANIFEST_DIR")).join("src/decoders/mod.rs");
    let content = fs::read_to_string(&mod_rs_path)
        .unwrap_or_else(|e| panic!("failed to read {}: {e}", mod_rs_path.display()));

    let mut actual_mods = BTreeSet::new();
    for line in content.lines() {
        let trimmed = line.split("//").next().unwrap().trim();
        if let Some(rest) = trimmed.strip_prefix("pub mod ") {
            if let Some(name) = rest.strip_suffix(';') {
                actual_mods.insert(name.trim().to_owned());
            }
        }
    }

    let covered: BTreeSet<String> = COVERED_DECODERS.iter().map(|s| (*s).to_owned()).collect();
    let missing: Vec<_> = actual_mods.difference(&covered).cloned().collect();
    let stale: Vec<_> = covered.difference(&actual_mods).cloned().collect();

    assert!(
        missing.is_empty() && stale.is_empty(),
        "Decoder coverage registry mismatch!\n  Missing from sensor_hierarchy.rs: {missing:?}\n  Stale entries in COVERED_DECODERS: {stale:?}\nEvery new decoder in src/decoders/mod.rs MUST be covered by a trace hierarchy test."
    );
}

#[test]
fn http2_parallel_connections_reuse_stream_ids() {
    let sc = fixtures::scenario_http2_mux(BASE_WALL_NS, "mux");
    for span in sc.spans.iter().filter(|s| s.attributes["url.path"] != "/mux") {
        let path = span.attributes["url.path"].as_str().unwrap();
        let status = if path.ends_with("/3") { 404 } else { 200 };
        assert_eq!(span.attributes["http.response.status_code"], status);
        if span.kind == "SERVER" {
            let parent = sc.spans.iter().find(|p| Some(&p.span_id) == span.parent_span_id.as_ref()).unwrap();
            assert_eq!(parent.attributes["url.path"], path);
        }
    }
    assert_scenario(sc);
}

#[test]
fn http3_parallel_rotated_ids_reordered_headers_and_immediate_ack() {
    let (sc, stats) = fixtures::scenario_http3_parallel(BASE_WALL_NS, "parallel-h3");
    assert_eq!(stats["fallback_partial_headers"], 1);
    assert_eq!(stats["handshakes"], 8);
    assert_eq!(stats["routed_stream_frames"], 14, "opaque DATAGRAM body counted as STREAM");
    assert_eq!(stats["routed_header_blocks"], 9);
    assert_eq!(stats["duplicate_observations"], 2);
    for counter in ["ambiguous_responses", "guarded_responses", "unmatched_responses"] {
        assert_eq!(stats[counter], 0, "{counter}");
    }
    assert_eq!(stats["routed_qpack_failed"], 0);
    assert_eq!(stats["incomplete_prefixes"], 0);
    assert_eq!(stats["pending"], 0);
    for counter in ["requests", "responses", "completed"] {
        assert_eq!(stats[counter], 4, "{counter}");
    }
    for (id, status) in [(1, 200), (2, 404), (3, 503), (4, 304)] {
        let span = sc.spans.iter().find(|s| s.span_id == format!("{id:016x}")).unwrap();
        assert_eq!(span.trace_id, "77777777777777777777777777777777");
        assert_eq!(span.parent_span_id.as_deref(), Some("1111111111111111"), "lane {id}");
        assert_eq!(span.duration_ns, 8);
        assert_eq!(span.outcome.as_deref(), Some("response"));
        assert_eq!(span.attributes["url.path"], format!("/lane/{id}"));
        assert_eq!(span.attributes["http.response.status_code"], status);
    }
    assert_scenario(sc);
}

#[test]
fn http3_unobserved_responses_preserve_parent_and_do_not_invent_status() {
    let sc = fixtures::scenario_http3_request_only(BASE_WALL_NS, "request-only");
    assert_eq!(sc.spans.iter().filter(|s| s.kind == "CLIENT").count(), 4);
    for id in 1..=4 {
        let span = sc.spans.iter().find(|s| s.span_id == format!("{id:016x}")).unwrap();
        assert_eq!(span.parent_span_id.as_deref(), Some("1111111111111111"));
        assert_eq!(span.attributes["agent.response_observed"], false);
        assert_eq!(span.attributes["url.path"], format!("/lane/{id}"));
        assert_eq!(span.attributes.get("agent.http3.partial_headers").and_then(|v| v.as_bool()),
            (id == 4).then_some(true));
        assert_eq!(span.outcome.as_deref(), Some("response_unobserved"));
        assert_eq!(span.duration_ns, 0);
        assert!(!span.attributes.contains_key("http.response.status_code"));
    }
    assert_scenario(sc);
}

#[test]
fn quinn_active_probe_is_the_client_only() {
    let sc = fixtures::scenario_quinn_probe(BASE_WALL_NS, "probe");
    let client = &sc.spans[0];
    assert_eq!(client.kind, "CLIENT");
    assert_eq!(client.duration_ns, 30_000_000);
    assert_eq!(client.attributes["agent.https.source"], "quinn_active_probe");
    assert_eq!(client.attributes["user_agent.synthetic.type"], "test");
    assert_eq!(client.attributes["url.path"], "/health");
    assert_eq!(client.attributes["http.response.status_code"], 503);
    assert_eq!(client.status, "ERROR");
    assert!(!sc.spans[1].attributes.contains_key("user_agent.synthetic.type"));
    assert_scenario(sc);
}

#[test]
fn http3_quinn_final_status_follows_w3c_after_connection_resolution() {
    let sc = fixtures::scenario_quinn_status(BASE_WALL_NS, "quinn-status");
    assert!(!serde_json::to_string(&sc.spans).unwrap().contains("TEST_SECRET"));
    for (id, status) in [(1, 200), (2, 404), (3, 503), (4, 304)] {
        let path = format!("/async/{id}");
        let pair: Vec<_> = sc.spans.iter()
            .filter(|s| s.attributes["url.path"] == path).collect();
        assert_eq!(pair.len(), 2);
        let client = pair.iter().find(|s| s.kind == "CLIENT").unwrap();
        let server = pair.iter().find(|s| s.kind == "SERVER").unwrap();
        assert_eq!(server.parent_span_id.as_ref(), Some(&client.span_id));
        for s in pair {
            assert_eq!(s.attributes["http.response.status_code"], status);
            assert!(s.duration_ns > 0);
        }
    }
    assert_scenario(sc);
}

#[test]
fn jaeger_matrix_has_unique_trace_roots_across_scenarios() {
    let mut ids = BTreeSet::new();
    for sc in fixtures::run_all_sensor_scenarios(BASE_WALL_NS, "combined") {
        for root in sc.spans.iter().filter(|s| s.parent_span_id.is_none()) {
            assert!(ids.insert(root.trace_id.clone()), "duplicate root {} in {}", root.trace_id, sc.name);
        }
    }
}

#[test]
fn shared_producers_preserve_each_keep_alive_request() {
    let sc = fixtures::scenario_shared_producers(BASE_WALL_NS, "broker-reuse");
    assert_eq!(sc.spans.len(), 16);
    assert_eq!(sc.spans.iter().filter(|s| s.status == "ERROR").count(), 2);
    assert_scenario(sc);
}

#[test]
fn mqtt_tds_hierarchy() {
    assert_scenario(fixtures::scenario_mqtt_tds(BASE_WALL_NS, "mqtt-tds"));
}

#[test]
fn shared_kafka_reverse_order() {
    assert_scenario(fixtures::scenario_concurrent_kafka(BASE_WALL_NS, "shared-kafka"));
}

#[test]
fn shared_batch_rustls_mqtt5_and_mars() {
    assert_scenario(fixtures::scenario_multiplexed(BASE_WALL_NS, "multiplexed"));
}

#[test]
fn compressed_batch_and_tls_mars_preserve_owners() {
    let sc = fixtures::scenario_compressed_tls(BASE_WALL_NS, "compressed-tls");
    for (topic, id) in [("alpha", 1), ("beta", 2)] {
        let span = sc.spans.iter().find(|s| s.name == format!("{topic} receive")).unwrap();
        assert_eq!(span.trace_id, format!("ddef{id:028x}"));
        assert_eq!(span.attributes["messaging.message.body.size"], 3);
        assert_eq!(span.parent_span_id, Some(format!("c003{id:012x}")));
    }
    let received: Vec<_> = sc.spans.iter().filter(|s| s.name == "jobs receive").collect();
    assert_eq!(received.len(), 2);
    for id in 1..=2 {
        let span = received.iter().find(|s| s.trace_id == format!("ddef{id:028x}")).unwrap();
        assert_eq!(span.parent_span_id, Some(format!("c002{id:012x}")));
        assert_eq!(span.attributes["messaging.message.body.size"], 10 + id);
    }
    assert!(received.iter().all(|s| s.attributes["messaging.kafka.batch.compression"] == "zstd"));
    let sessions: Vec<_> = sc.spans.iter().filter(|s| s.attributes.contains_key("db.mssql.mars.session_id")).collect();
    assert_eq!(sessions.len(), 2);
    assert!(sessions.iter().all(|s| s.attributes["tls.established"] == true));
    assert_scenario(sc);
}

#[test]
fn native_context_preserves_uncovered_requests_and_suppresses_exact_duplicates() {
    let sc = fixtures::scenario_native_otel(BASE_WALL_NS, "controller-agent");
    let shipping = sc.spans.iter().find(|s| s.name == "native shipping").unwrap();
    let quote = sc.spans.iter().find(|s| s.name == "native quote").unwrap();
    assert_eq!(quote.parent_span_id.as_ref(), Some(&shipping.span_id));
    assert_eq!(sc.spans.iter().filter(|s| s.kind == "SERVER").count(), 3);
    let sibling = sc.spans.iter().find(|s| s.kind == "SERVER" && s.attributes["url.path"] == "/get-quote").unwrap();
    assert_eq!(sibling.parent_span_id, shipping.parent_span_id);
    assert_ne!(sibling.span_id, shipping.span_id);
    let locks: Vec<_> = sc.spans.iter().filter(|s| s.name == "lock.contention").collect();
    assert_eq!(locks.len(), 2);
    assert_ne!(locks[0].parent_span_id, locks[1].parent_span_id);
    let writes: Vec<_> = sc.spans.iter().filter(|s| s.kind == "CLIENT" && matches!(s.name.as_str(), "POST" | "PATCH")).collect();
    assert_eq!(writes.len(), 3);
    assert_eq!(writes[0].parent_span_id, writes[1].parent_span_id);
    assert_ne!(writes[1].parent_span_id, writes[2].parent_span_id);
    assert!(writes.iter().all(|s| !format!("{:?}", s.attributes).contains("TEST_SECRET")));
    assert_eq!(writes[1].attributes["http.response.status_code"], 201);
    assert_eq!(writes[2].attributes["http.response.status_code"], 409);
    assert_scenario(sc);
}

#[test]
fn preload_otlp_keeps_database_and_cache_spans_under_http() {
    let sc = fixtures::scenario_preload_otlp(BASE_WALL_NS, "orders");
    let server = sc.spans.iter().find(|s| s.kind == "SERVER").unwrap();
    let redis = sc.spans.iter().find(|s| s.attributes.get("db.system").is_some_and(|v| v == "redis")).unwrap();
    assert_eq!(redis.parent_span_id.as_ref(), Some(&server.span_id));
    let payload = span_export::encode_otlp_json(&sc.spans);
    let spans = payload["resourceSpans"][0]["scopeSpans"][0]["spans"].as_array().unwrap();
    assert_eq!(spans.len(), sc.spans.len());
    for record in &sc.spans {
        let wire = spans.iter().find(|s| s["spanId"] == record.span_id).unwrap();
        assert_eq!(wire["traceId"], record.trace_id);
        assert_eq!(wire["parentSpanId"].as_str(), record.parent_span_id.as_deref());
    }
    assert_scenario(sc);
}

#[test]
fn env_sensors_preserve_http_hierarchy_without_dns() {
    assert_scenario(fixtures::scenario_env_sensors());
}

#[test]
fn mqtt_directions_preserve_http_and_tds_hierarchy() {
    assert_scenario(fixtures::scenario_mqtt_role(BASE_WALL_NS, true));
    assert_scenario(fixtures::scenario_mqtt_role(BASE_WALL_NS, false));
}

#[test]
fn grpc_directions_work_independently_of_http() {
    use agent_runner::{config::AgentConfig, stream::LiveDecoder};
    let (_, inputs) = fixtures::record_inputs(fixtures::scenario_http2_grpc);
    for (role, expected) in [("grpc_server", "SERVER"), ("grpc_client", "CLIENT")] {
        let mut cfg = AgentConfig::default();
        cfg.apply_env(|key| {
            (key == "RUST_AGENT_SENSORS").then(|| format!("disable:http,grpc;enable:{role}"))
        }).unwrap();
        let sensors = cfg.sensors;
        let mut decoder = LiveDecoder::new_auto("test".into(), "preload_plain".into(), false)
            .with_sensors(sensors.http_server, sensors.http_client, true)
            .with_grpc(sensors.roles.enabled("grpc_server"), sensors.roles.enabled("grpc_client"));
        let mut spans = Vec::new();
        for input in inputs.clone() {
            decoder.push_parsed_into(input, &mut spans);
        }
        spans.extend(decoder.finish());
        assert_eq!(spans.len(), 1);
        assert_eq!(spans[0].kind, expected);
        assert!(sensors.allows_span(&spans[0]));
    }
}

#[test]
fn technology_switches_match_classified_spans() {
    use agent_runner::config::AgentConfig;
    let mut cfg = AgentConfig::default();
    cfg.apply_env(|key| (key == "RUST_AGENT_SENSORS").then(||
        "disable:openai,aws,gcp_pubsub_producer,websocket_receive,kafka_producer,http1_client;enable:http_client".into()
    )).unwrap();
    let web = fixtures::scenario_dns_ws_semantic(BASE_WALL_NS, "roles");
    let retained = |name: &str| {
        let span = web.spans.iter().find(|span| span.name == name).unwrap();
        cfg.sensors.allows_span(span)
    };
    let posts: Vec<_> = web.spans.iter().filter(|s| s.name == "POST").collect();
    assert_eq!(posts.len(), 2);
    for post in posts {
        assert_eq!(cfg.sensors.allows_span(post), post.kind == "SERVER");
    }
    assert!(!retained("graphql mutation CreateOrder"));
    assert!(retained("ws send /ws/stream"));
    assert!(!retained("ws receive /ws/stream"));
    cfg.apply_env(|key| (key == "RUST_AGENT_SENSORS").then(|| "enable:http1_client".into())).unwrap();
    for span in &web.spans {
        assert_eq!(cfg.sensors.allows_span(span),
            !matches!(span.name.as_str(), "chat gpt-4o" | "S3.PutObject" | "PubSub.publish" | "ws receive /ws/stream"));
    }
    let crash = fixtures::scenario_crash_draining(BASE_WALL_NS, "roles");
    let publish = crash.spans.iter().find(|span| span.kind == "PRODUCER").unwrap();
    assert!(!cfg.sensors.allows_span(publish));
}

#[test]
fn cli_dns_lock_and_outbound_request_share_a_command() {
    assert_scenario(fixtures::scenario_cli(BASE_WALL_NS, "codex"));
}

#[test]
fn vaes_https_prefixes_link_client_and_server() {
    let scenario = fixtures::scenario_vaes_https(BASE_WALL_NS, "vaes-https");
    assert_eq!(scenario.spans.len(), 2);
    for span in &scenario.spans {
        assert_eq!(span.attributes["url.path"], "/secure");
        assert_eq!(span.attributes["http.response.status_code"], 503);
        assert_eq!(span.status, "ERROR");
    }
    assert_scenario(scenario);
}

#[test]
fn tls_records_pair_reverse_order_responses_and_wss_frames() {
    let scenario = fixtures::scenario_tls_records(BASE_WALL_NS, "tls");
    let post = scenario.spans.iter().find(|s| s.name == "POST").unwrap();
    assert_eq!(post.status, "ERROR");
    assert_eq!(post.attributes["http.response.status_code"], 503);
    let send = scenario.spans.iter().find(|s| s.kind == "PRODUCER").unwrap();
    assert_eq!(send.attributes["messaging.message.body.size"], 32768);
    assert_scenario(scenario);
}

#[test]
fn responses_sse_and_websocket_preserve_transport_and_tool_parents() {
    let sc = fixtures::scenario_responses(BASE_WALL_NS, "responses");
    let find = |name| sc.spans.iter().find(|s| s.name == name).unwrap();
    let a = &find("responses gpt-test").attributes;
    assert_eq!(a["gen_ai.response.model"], "gpt-test-1");
    assert_eq!(a["gen_ai.usage.input_tokens"], 11);
    assert_eq!(a["gen_ai.usage.output_tokens"], 4);
    assert_eq!(a["agent.gen_ai.ttft_ms"], 6.0);
    assert_eq!(a["agent.gen_ai.tool_calls"], 1);
    let native = find("execute_tool lookup");
    assert_eq!(native.attributes["gen_ai.provider.name"], "openai");
    assert_eq!(native.attributes["gen_ai.tool.name"], "lookup");
    assert_eq!(find("ws receive /backend-api/codex/responses").attributes["ws.frame.rsv1"], true);
    let failed = find("responses test-ws");
    assert_eq!(failed.status, "ERROR");
    assert!(!failed.attributes.contains_key("agent.gen_ai.ttft_ms"));
    assert_scenario(sc);
}

#[test]
fn command_execution_matches_parallel_calls_even_in_reverse_order() {
    let sc = fixtures::scenario_commands(BASE_WALL_NS, "commands");
    for (name, code, ms, status) in [("tool.call exec", 7, 4, "ERROR"), ("tool.call exec_command", 0, 1, "UNSET")] {
        let tool = sc.spans.iter().find(|s| s.name == name).unwrap();
        let run = sc.spans.iter().find(|s| s.parent_span_id.as_ref() == Some(&tool.span_id)).unwrap();
        assert_eq!(run.attributes["agent.command.timing"], "proc_start_to_pidfd_exit");
        assert_eq!(run.attributes["process.pid"], if code == 0 { 12 } else { 11 });
        assert_eq!(run.attributes["process.exit.code"], code);
        assert_eq!(run.duration_ns, ms * 1_000_000);
        assert_eq!(run.status, status);
    }
    assert_scenario(sc);
}

#[test]
fn chat_sse_joins_split_shell_arguments_and_cli_sqlite() {
    let sc = fixtures::scenario_chat(BASE_WALL_NS, "chat");
    let chat = sc.spans.iter().find(|s| s.name == "chat gpt-test").unwrap();
    assert_eq!(chat.attributes["agent.gen_ai.ttft_ms"], 2.0);
    assert_eq!(chat.attributes["gen_ai.response.model"], "gpt-reported");
    assert_eq!(chat.attributes["gen_ai.usage.input_tokens"], 14);
    assert_eq!(chat.attributes["gen_ai.usage.output_tokens"], 5);
    assert_eq!(chat.attributes["gen_ai.usage.total_tokens"], 19);
    assert_eq!(chat.attributes["agent.gen_ai.tool_calls"], 1);
    let run = sc.spans.iter().find(|s| s.name == "command.exec").unwrap();
    assert_eq!(run.attributes["process.exit.code"], 7);
    assert_eq!(run.status, "ERROR");
    assert_scenario(sc);
}

#[test]
fn chat_relay_links_forwarded_request_without_fabricating_execution() {
    let sc = fixtures::scenario_relay(BASE_WALL_NS, "relay");
    assert!(sc.spans.iter().any(|s| s.attributes.get("agent.correlation.source")
        .is_some_and(|v| v == "chat_messages")));
    assert!(!serde_json::to_string(&sc.spans).unwrap().contains("TEST_SECRET"));
    assert_scenario(sc);
}

#[test]
fn codex_turn_links_request_tool_and_response() {
    let sc = fixtures::scenario_codex(BASE_WALL_NS, "codex");
    let root = &sc.spans[0].attributes;
    for (field, count) in [
        ("input_tokens",13),("output_tokens",4),("cache_read.input_tokens",3),
        ("cache_creation.input_tokens",2),("reasoning.output_tokens",1),("total_tokens",17),
    ] {
        assert_eq!(root[&format!("gen_ai.usage.{field}")], count);
    }
    assert_eq!(root["gen_ai.provider.name"], "openai");
    assert_eq!(root["gen_ai.response.id"], "resp_recorded");
    assert_eq!(root["gen_ai.response.model"], "test-model");
    assert_eq!(root["agent.gen_ai.ttft_ms"], 24.0);
    for (key, content) in [("gen_ai.input.messages", "Weather?"), ("gen_ai.output.messages", "Cloudy")] {
        assert!(sc.spans[0].attributes[key].as_str().unwrap().contains(content));
    }
    assert_eq!(sc.spans[0].attributes["gen_ai.conversation.id"], "thread");
    let tool = &sc.spans[2].attributes;
    assert_eq!(tool["gen_ai.tool.name"], "web.search");
    assert!(tool["gen_ai.tool.call.arguments"].as_str().unwrap().contains("weather London"));
    assert!(tool["gen_ai.tool.call.result"].as_str().unwrap().contains("Cloudy"));
    assert_scenario(sc);
}
