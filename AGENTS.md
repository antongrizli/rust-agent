# Engineering & Testing Policy (`rust-agent`)

Every contributor and AI agent working in this repository MUST follow these rules before considering any change complete.

## 1. Mandatory Test Coverage for Every New Feature or Sensor

Whenever you add a new feature, protocol decoder, semantic enrichment rule, C sensor hook, or runtime anomaly detector:

1. **Unit tests are mandatory:** add deterministic, offline unit tests covering normal flows, split/truncated reads, error responses, secret redaction, and crash draining (where applicable).
2. **Trace hierarchy test is mandatory:** add or extend a scenario in `core/agent-runner/tests/common/fixtures.rs` and `core/agent-runner/tests/sensor_hierarchy.rs` asserting exact `expected` vs `actual` span trees via `verify_hierarchy`.
3. **Decoder registry guard:** if you add a new `pub mod <name>;` to `core/agent-runner/src/decoders/mod.rs`, you MUST register `<name>` in `COVERED_DECODERS` in `core/agent-runner/tests/sensor_hierarchy.rs` and cover it with a hierarchy scenario. CI fails automatically if any decoder module is missing.
4. **Jaeger v2 matrix parity:** new protocols or OTLP exporter changes are automatically exported by `core/agent-runner/examples/jaeger_sensor_matrix.rs` (which reuses `run_all_sensor_scenarios`). Verify real Jaeger v2 round-trip with `sh scripts/test-jaeger-hierarchy.sh`.

## 2. Trace Hierarchy Invariant (Zero Orphans in Tests)

- **Entrypoints start new traces:** `SERVER` (HTTP/1/2/3, gRPC) and top-level `CLIENT` (standalone outbound requests) are valid trace roots (`parent_span_id == None`).
- **Child & internal spans must link to their parent:** DB queries, caches, DNS lookups, message producers/consumers, nested outbound HTTP/gRPC calls, and `INTERNAL` runtime anomalies (`tokio.long_poll`, `lock.contention`, `tokio.blocking_fsync`, `memory.large_alloc`, `rust.panic`) MUST carry a valid `parent_span_id` inside the active trace.
- **No silent orphan dropping in production:** production `LiveDecoder` must NOT silently drop uncorrelated spans; instead, test suites (`verify_hierarchy` and `scripts/e2e/verify_jaeger_v2.py --forbid-orphans`) fail loudly on any orphan/singleton trace or dangling `parent_span_id` so context-propagation bugs are surfaced and fixed.

## 3. Required Verification Commands

Before committing or claiming a task is complete:

```sh
# Fast offline Tier 1 regression suite (C tests + Rust unit & 18-sensor hierarchy tests + Python verifier tests)
sh scripts/test-fast.sh

# Real Jaeger v2 OTLP -> JSON hierarchy verification (required for decoder, correlation, or OTLP exporter changes)
sh scripts/test-jaeger-hierarchy.sh
```
