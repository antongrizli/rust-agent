# Organizing the agent by sensor family

A contributor should be able to find a sensor, follow its events into a trace and see how to test changes. The user chose family directories and asked to preserve unfinished experiments. The specific boundaries below are proposed implementation decisions.

## Approaches

A responsibility-based tree groups all capture, decoding and runtime code by processing stage. It reduces migration work but leaves a contributor searching across stages for related protocol code. The selected family layout groups protocol-specific logic and tests together. Shared capture backends still have a single owner, at the cost of following a link from each family to its capture source.

## Ownership

Paths below are relative to sensors/. Each protocol gets a directory with mod.rs and its unit tests. Keep existing decoder names in the public API.

| Directory | Contents |
| --- | --- |
| http/ | http1, http2, http3, websocket, gRPC helpers, tower-events and rustls-quic |
| databases/ | postgres, mysql, sqlite, mongodb, cql and tds |
| messaging/ | amqp, kafka (including kafka_codec), mqtt and nats |
| cache/ | redis and memcached |
| network/ | dns |
| runtime/ | runtime anomaly decoding and tokio_events |
| capture/ | preload, tls-preload, static-sensor and tokio-corr as intact build units |
| shared/ | semantic enrichment, common input record, span construction and crash helpers |

Keep backend-specific C headers and ABI tests with their build units, even where they mention one protocol. Link them from the sensor index. Move protocol-only stream helpers and tests to the owning family, including MQTT and TDS tests currently in the registry. Place the feature-gated Quinn loopback probe alongside HTTP/3, retaining its feature gate and public import.

Keep the root tracing primitives, tools and span-export where they are. The runner owns launch, configuration, sampling, transport reads and LiveDecoder dispatch. Put cross-sensor parent selection and context bookkeeping in core/correlation/ as an internal runner module. Keep Tokio event parsing in runtime. Preserve state lifetimes, limits, processing order and crash draining. No new crates, protocol changes, span filtering or wire format changes.

## Integration

Keep core/agent-runner/src/decoders/mod.rs as the single flat registry. Use Rust path attributes on separate lines above unchanged public module declarations so the existing hierarchy guard still checks every decoder. Re-export moved symbols at existing import paths including http1::Line. Use explicit module paths from the runner for correlation and the Quinn probe. Keep cross-sensor scenarios in the existing fixtures and hierarchy suite.

Update Cargo workspace members, relative dependencies, source includes, Docker build contexts, scripts, CI, packaging and active documentation together. Preserve binary names, release contents, CLI and configuration. Update experiment references where needed to keep them runnable. Leave historical design documents intact. Add a sensors/README.md index mapping sensors to capture, decoder and tests, a worked example following one request through export, and a checklist for adding a sensor. Link it from the root README and architecture guide.

## Cleanup and verification

Preserve existing local edits and untracked work. Inventory each removal with evidence from code, manifests, scripts, tests and docs. Check feature gates, platform builds, exported symbols and dynamic loading before deleting anything. Remove only demonstrably obsolete private code or redundant files. Retain uncertain candidates, public interfaces, fixtures and experiments. Document known experiment status and mark unknown status explicitly.

Record baseline failures before moving files. Verify affected Cargo workspaces including quinn-probe, moved sensor builds and release packaging. Search for stale paths in active files. Run both sh scripts/test-fast.sh and sh scripts/test-jaeger-hierarchy.sh before committing. Require unchanged hierarchy coverage, exact parent trees and no orphan suppression. Report any unavailable checks and distinguish baseline failures from regressions.

The implementer chooses file names below each family, helper visibility and migration order within these boundaries.
