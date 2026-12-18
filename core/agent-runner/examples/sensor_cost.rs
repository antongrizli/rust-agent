//! Replay deterministic wire events. Fixture generation and tree checks are untimed.
#[path = "../tests/common/mod.rs"]
mod common;
use agent_runner::{decoders::http1::Line, stream::LiveDecoder};
use common::{
    fixtures::*,
    hierarchy::{TreeNode, verify_hierarchy},
};
use span_export::SpanRecord;
use std::{
    env,
    hint::black_box,
    time::{Duration, Instant},
};

struct Case {
    name: &'static str,
    lines: Vec<Line>,
    trees: Vec<TreeNode>,
    corr: bool,
    crash: bool,
}

impl Case {
    fn new(name: &'static str, make: fn(u128, &str) -> SensorScenario) -> Self {
        let (sc, lines) = record_inputs(make);
        verify_hierarchy(&sc.spans, &sc.expected_trees, &sc.allowed_roots).unwrap();
        Self {
            name,
            lines,
            trees: sc.expected_trees,
            corr: name == "tokio_events",
            crash: name == "crash",
        }
    }

    // Keep the HTTP parent and only the selected protocol's input and expected children.
    fn subset(&self, name: &'static str, children: &[&str], keep: impl Fn(&Line) -> bool) -> Self {
        let mut trees = self.trees.clone();
        let root = &mut trees[0];
        root.children = children
            .iter()
            .map(|&n| root.children.iter().find(|t| t.name == n).unwrap().clone())
            .collect();
        Self {
            name,
            lines: self
                .lines
                .iter()
                .filter(|l| l.conn == self.lines[0].conn || keep(l))
                .cloned()
                .collect(),
            trees,
            corr: false,
            crash: false,
        }
    }

    fn replay(&self) -> Vec<SpanRecord> {
        let mut decoder = LiveDecoder::new_auto("replay".into(), "preload_plain".into(), false);
        if self.corr {
            decoder = decoder.with_tokio_correlator(grpc_correlator());
        }
        let mut out = Vec::new();
        for l in &self.lines {
            decoder.push_parsed_into(l.clone(), &mut out);
        }
        if self.crash {
            out.extend(decoder.drain_in_flight_on_crash("SIGSEGV"));
        }
        out.extend(decoder.finish());
        out
    }

    fn check(&self) -> usize {
        let spans = self.replay();
        verify_hierarchy(&spans, &self.trees, &["SERVER", "CLIENT"])
            .unwrap_or_else(|e| panic!("{} {e:?}", self.name));
        assert!(!format!("{spans:?}").contains("TEST_SECRET"));
        spans.len()
    }
}

fn cases() -> Vec<Case> {
    let mut full = vec![
        Case::new("http1", scenario_http1),
        Case::new("pool", scenario_http1_pool),
        Case::new("tokio_events", scenario_http2_grpc),
        Case::new("http3", scenario_http3),
        Case::new("kafka", scenario_kafka),
        Case::new("messages", scenario_nats_amqp),
        Case::new("db", scenario_databases_and_caches),
        Case::new("semantic", scenario_dns_ws_semantic),
        Case::new("runtime", scenario_runtime_anomalies),
        Case::new("crash", scenario_crash_draining),
    ];
    // Pool and SDK fixtures use the same descriptors in separate tests.
    for l in &mut full[1].lines {
        l.conn = match l.conn.as_str() {
            "fd:70" => "fd:170",
            "fd:71" => "fd:171",
            _ => unreachable!(),
        }
        .into();
    }
    let mut all = Case {
        name: "all",
        lines: vec![],
        trees: vec![],
        corr: true,
        crash: true,
    };
    for c in &full {
        all.lines.extend(c.lines.clone());
        all.trees.extend(c.trees.clone());
    }
    let mut cases = Vec::new();
    let mut h2 = Case::new("http2", scenario_http2_grpc);
    // Separate plain HTTP/2 and gRPC server work from the correlated pair.
    h2.lines.retain(|l| l.conn == "fd:20");
    h2.trees[0].children.clear();
    cases.push(full[2].subset("grpc", &[], |_| false));
    for l in &mut h2.lines {
        if let Some(i) = l.payload.windows(16).position(|w| w == b"application/grpc") {
            l.payload[i..i + 16].copy_from_slice(b"application/json");
        }
    }
    h2.trees[0].name = "POST".into();
    for l in &mut h2.lines {
        l.conn = "fd:120".into();
    }
    all.lines.splice(0..0, h2.lines.clone());
    all.trees.extend(h2.trees.clone());
    cases.push(h2);
    let kafka = &full[4];
    for (name, start) in [
        ("kafka", 30000),
        ("gzip", 35500),
        ("snappy", 36000),
        ("lz4", 36500),
    ] {
        let mut one = kafka.subset(name, &["orders.events publish"], |l| {
            l.conn == "fd:41"
                || (l.conn == "fd:42"
                    && (l.ts == start || l.ts == start + if start == 30000 { 5000 } else { 250 }))
        });
        one.trees[0].children[0].children.truncate(1);
        cases.push(one);
    }
    cases.push(kafka.subset("librdkafka", &["orders.audit publish"], |l| l.conn == "0x6"));
    cases.push(full[5].subset("nats", &["alerts.new publish"], |l| {
        matches!(l.conn.as_str(), "fd:51" | "fd:52")
    }));
    cases.push(full[5].subset("amqp", &["jobs.ex publish"], |l| {
        matches!(l.conn.as_str(), "fd:53" | "fd:54")
    }));
    for (name, fd, children) in [
        (
            "postgres",
            "fd:61",
            &["SELECT products", "SELECT orders"][..],
        ),
        ("clickhouse", "fd:69", &["SELECT default"]),
        ("redis", "fd:62", &["SET", "GET"]),
        ("mysql", "fd:63", &["SELECT accounts"]),
        ("mongodb", "fd:64", &["find reviews"]),
        ("cql", "fd:65", &["SELECT metrics", "SELECT system.local"]),
        ("memcached", "fd:66", &["MEMCACHED GET"]),
        ("sqlite", "0x4", &["SELECT local_cache", "SELECT busy_cache"]),
    ] {
        cases.push(full[6].subset(name, children, |l| l.conn == fd));
    }
    for (name, fd, children) in [
        (
            "dns",
            "0x3",
            &["DNS api.openai.com", "DNS missing.invalid"][..],
        ),
        ("genai", "fd:71", &["chat gpt-4o"]),
        // The upgrade subtree includes both message spans.
        ("websocket", "fd:72", &["GET"]),
        ("s3", "fd:73", &["S3.PutObject"]),
        ("pubsub", "fd:74", &["PubSub.publish"]),
        ("azure", "fd:75", &["AzureBlob.PUT"]),
        ("graphql", "fd:76", &["graphql mutation CreateOrder"]),
    ] {
        cases.push(full[7].subset(name, children, |l| l.conn == fd));
    }
    for (tag, span) in [
        ("TPOL", "tokio.long_poll"),
        ("LOCK", "lock.contention"),
        ("FSYN", "tokio.blocking_fsync"),
        ("ALOC", "memory.large_alloc"),
        ("PANC", "rust.panic"),
    ] {
        cases.push(full[8].subset(tag, &[span], |l| l.payload.starts_with(tag.as_bytes())));
    }
    for (i, c) in full.into_iter().enumerate() {
        if matches!(i, 0..=3 | 9) {
            cases.push(c);
        }
    }
    cases.push(all);
    cases
}

// Single-threaded Linux benchmark. Read kernel counters outside each timed loop.
fn cpu_ns() -> u64 {
    std::fs::read_to_string("/proc/self/schedstat")
        .unwrap()
        .split_whitespace()
        .next()
        .unwrap()
        .parse()
        .unwrap()
}

fn rss_kib() -> u64 {
    std::fs::read_to_string("/proc/self/smaps_rollup")
        .unwrap()
        .lines()
        .find(|line| line.starts_with("Rss:"))
        .unwrap()
        .split_whitespace()
        .nth(1)
        .unwrap()
        .parse()
        .unwrap()
}

fn main() {
    let target = env::args().nth(1).unwrap_or_default();
    if target == "--packets" {
        let all = cases().pop().unwrap();
        all.check();
        for l in all.lines {
            let Some(fd) = l.conn.strip_prefix("fd:") else {
                continue;
            };
            let fd = fd.parse::<u8>().unwrap();
            if matches!(fd,21|41..=42|51..=54|61..=66|71..=76) {
                println!("{}", serde_json::json!([fd, l.dir, l.payload]));
            }
        }
        return;
    }
    for case in cases() {
        if !target.is_empty() && case.name != target {
            continue;
        }
        let count = case.check();
        if target.is_empty() {
            println!("{} {} {}", case.name, case.lines.len(), count);
            continue;
        }
        let rss = rss_kib();
        let cpu = cpu_ns();
        let start = Instant::now();
        let mut n = 0u64;
        while start.elapsed() < Duration::from_millis(350) {
            for _ in 0..100 {
                assert_eq!(black_box(case.replay()).len(), count);
            }
            n += 100;
        }
        let wall = start.elapsed().as_nanos();
        let used = cpu_ns() - cpu;
        assert!(used > 0);
        println!("{n} {wall} {used} {rss} {}", rss_kib());
        return;
    }
    assert!(target.is_empty(), "unknown case");
}

#[test]
fn isolated_and_combined() {
    let matrix = cases();
    let mut names = std::collections::BTreeSet::new();
    for c in matrix {
        assert!(names.insert(c.name));
        let n = c.check();
        assert!(n > 0);
        if c.name == "all" {
            assert_eq!(n, 66);
        }
    }
}
