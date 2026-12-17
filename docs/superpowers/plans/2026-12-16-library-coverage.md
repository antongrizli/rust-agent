# Rust backend library coverage Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox syntax for tracking.

**Goal:** Reproducible verification of 30 libraries on Linux without agent SDK.

**Architecture:** Isolated applications in `experiments/runtime-matrix/<app>`, each with its own Cargo.toml, Cargo.lock, and src/main.rs. Launched via rust-agent-run with JSONL, metadata and span tree validation performed in Python. Synthetic decoder validation remains at a separate level.

**Tech Stack:** Rust, Docker, Python unittest, Jaeger v2.

**Spec:** AGENTS.md and list of 30 libraries from the December 16, 2026 evaluation.

## Global Constraints

For each line, first reproduce the failure of a check on missing or invalid child span, then add a call to the real library and rerun. Check release + strip, SHA256 integrity, exit code, absence of SECRET_, correct trace_id and parent_span_id, absence of extra spans. Lock Cargo.lock and rerun with OFFLINE=1. Separately record versions, architecture, TLS, and linking method. The load ratio does not measure users.

## Review Focus

- Reconnection and two requests should not mix traces.
- On server failure, return an error status without response body.
- During fragmentation and read breaks, false successful spans should not occur.
- Static SQLite should be tested separately from dynamic symbol interception.
- In parallel tasks and pools, avoid binding to a foreign parent.

## Stages

Paths are relative to experiments/runtime-matrix. For individual stands, the verification command is sh <app>/run.sh; for the full matrix, it is sh run.sh.

- [ ] 1. In run.sh and verify.py, repeat tokio-modern, tokio-legacy, and actix-app (axum, reqwest, actix-web). For hyper, repeat ../context-lab/run.sh; for tokio-postgres, use the test setup ../real-db-e2e. Verify CLIENT → SERVER → SELECT for PostgreSQL.
- [x] 2. ureq-app via run.sh and verify.py. Two GET requests with status codes 200 and 503, exactly two independent pairs CLIENT → SERVER. Add negative cases to test_verify.py.
- [ ] 3. ws-app with tokio-tungstenite. Verify upgrade, message exchange, connection closure, and absence of payload in frames. tonic-app with tonic. Verify unary Health, RPC path, gRPC status, and SERVER-to-CLIENT binding. Then add connection drop and streaming.
- [ ] 4. sqlite-app with rusqlite and sqlx. Execute SELECT inside the handler, verify parent SQLite and absence of literals. Repeat with static compilation and explicitly specify limits.
- [x] 5. redis-app with redis. Verify GET, miss, and error on local Redis. In pg-app with sqlx, diesel, and sea-orm, repeat parameterized SELECT and transaction rollback on PostgreSQL, check pool concurrent usage.
- [x] 6. mysql-app for mysql and mysql_async, mongo-app for mongodb, scylla-app for scylla, clickhouse-app for clickhouse. Launch one local service at a time, verify SELECT or find, error, and parent SERVER. For ClickHouse, distinguish HTTP and database semantics.
- [x] 7. broker-app with rdkafka, lapin, and async-nats. On local brokers, verify SERVER → PRODUCER → CONSUMER, retry delivery, and absence of payload.
- [x] 8. web-app with warp, rocket, salvo, poem, tide and clients isahc, surf. Repeat the contract of step 2 separately for each, then keep-alive and TLS.
- [x] 9. mqtt-app with rumqttc and a local MQTT broker. Implement parsing of PUBLISH, QoS 0/1, PUBACK and length limitation in core/agent-runner/src/decoders/mqtt.rs. Do not export CONNECT credentials and payload.
- [x] 10. tds-app with tiberius and SQL Server. Start in core/agent-runner/src/decoders/tds.rs with SQL Batch, RPC, DONE and ERROR, exclude LOGIN7 and parameters. Check separately encrypted transport.

## Acceptance

- [ ] For each new protocol, add recognition in the sensor and LiveDecoder, module in decoders/mod.rs, offline unit-tests split/truncated/error/redaction/drain, scenario in core/agent-runner/tests/common/fixtures.rs and COVERED_DECODERS with verify_hierarchy in core/agent-runner/tests/sensor_hierarchy.rs.
- [ ] Run sh scripts/test-fast.sh and sh scripts/test-jaeger-hierarchy.sh. Check the matrix on arm64 and amd64, publish only passed configurations.


## Result of the first stage on Linux ARM64

- [x] Nine applications in the overall matrix passed offline, including five new libraries. Repeat with UREQ_SPLIT_STATUS=1 to verify status string recovery.
- [x] WebSocket links messages to HTTP 101 in the absence of a task context. Unary Health/Check without an explicit traceparent is not classified as streaming when END_STREAM is empty. An empty Kafka topic is discarded during Produce parsing.
- [x] rusqlite and sqlx have been verified with the system SQLite in the Tokio task. Limitations and reproduction commands are provided in experiments/runtime-matrix/README.md.
- [x] Connect both sides of tonic without an explicit traceparent within the same process over an h2c loopback. Fix SQLite correlation in the blocking handler. Retest with TONIC_AUTO_CONTEXT=1 and SQLITE_BLOCKING=1.

## Result of stage 5 on Linux ARM64

- [x] Redis 7 passed GET, miss, and WRONGTYPE in Tokio and with blocking HTTP.
- [x] PostgreSQL 16 passed two parallel transactions for SQLx, SeaORM, and Diesel. For Diesel, pool creation is performed in a separate warming request; four SET checks are verified in the tree of this request.
- [x] OFFLINE=1 sh experiments/runtime-matrix/run-coverage.sh, sh scripts/test-fast.sh, and sh scripts/test-jaeger-hierarchy.sh passed. In the Jaeger matrix, 20 traces and 84 spans without orphans.

## Result of stage 6 on Linux ARM64

- [x] Inter-process tonic Health/Check over h2c with automatic and explicit context, sequential requests on the same connection with SQLx SQLite, startup SETs in diesel-eager.
- [x] Tested individually MySQL 8.4 with mysql and mysql_async, MongoDB 7.0, ScyllaDB 6.2 with separate session per query and ClickHouse 25.8 over HTTP. Overall command `sh experiments/runtime-matrix/run-databases.sh`.
- [x] test-fast.sh and test-jaeger-hierarchy.sh passed. In Jaeger 21 traces and 89 spans without orphans.
- [x] SCYLLA_SHARED=1 with RUST_AGENT_CQL_COPY=1. Two parallel tasks and overall writer tested, 18 spans. Without shared session, 20 spans tested.
- [ ] Check command queue with SQLite without re-parking thread.
- [ ] Check AMD64, static SQLite, and repeated gRPC calls on the same inter-process connection.

## Result of stage 7 on Linux ARM64 with glibc

- [x] rdkafka 0.38 on Apache Kafka 3.9.1 and Redpanda 23.3.10. Two reads from the same offset. Metadata v12, Fetch v16, and partial responses. Failure before full publication acknowledgment retains the span with an error.
- [x] lapin 2.5.5 on RabbitMQ 4. Redeliver after nack with requeue, redelivered flag check.
- [x] async-nats 0.42 on NATS 2 JetStream. Two deliveries after expiration of the first acknowledgment timeout.
- [x] Passed run-coverage.sh, both scylla-app and broker-app modes, test-fast.sh and test-jaeger-hierarchy.sh. In Jaeger 23, traces and 96 spans with no orphans.
- [x] General producer and automatic transmission without application headers. Two consecutive identical message publications tested on each broker, two independent trees with five spans.
- [x] Test two parallel HTTP handlers with shared connection and identical messages. Test TLS via OpenSSL, full publication split into a single record, and retry after partial send.
- [x] async-nats 0.42.0 with rustls without X-Agent-Pad. Agent adds context before encryption in rustls 0.23.49 without application recompilation. Standard publish and publish_with_headers tested, custom header preservation and independent parents verified.
- [x] Two records from a single Kafka RecordBatch v2 in the same partition over TCP and TLS. The test verifies each record size, both reads, and the exact links to HTTP requests.
- [x] Compressed RecordBatch v2 via FutureProducer::send in a prebuilt binary with rdkafka 0.38.0 and librdkafka 2.16.0. Gzip, Snappy, LZ4, and Zstandard are tested; multiple packages in one partition are decoded in the decoder.
- [x] Linux ARM64 and x86_64 with glibc. Prebuilt binaries without symbols are tested, three bytes in NATS with rustls, traceparent rollback after partition selection failure in Kafka, and four codecs via TLS. In the test, the x86_64 client is launched under emulation, while the broker runs on ARM64.
- [x] Symbol search by ELF symbols without signatures. Tested ARM64 binaries with Rust 1.99.0 / rustls 0.23.43 / librdkafka 2.12.1 and Rust 1.100.1 / rustls 0.23.49 / librdkafka 2.16.0. The second set was also tested under x86_64 emulation. For symbol-based search on stripped binaries, a file of the same build is required.
- [x] Run the same three stripped binaries with RUST_AGENT_BROKER_PORTABLE=1 without symbol files and instruction scanning. Passed 15 checks of NATS and Kafka over TLS; SHA-256 client fingerprints are preserved. Limitations are described in experiments/runtime-matrix/broker-app/README.md.
- [ ] Test alternative allocators and several partitions.

## Result of stage 8 on Linux ARM64 with glibc

- [x] In one web-app application, five servers and two clients were launched pairwise. For each pair, HTTP/1.1 and HTTPS were tested to a local proxy, keep-alive, 200 and 503 responses, absence of secrets, and independent traces.
- [x] OFFLINE=1 sh experiments/runtime-matrix/run-web-brokers.sh passed 26 checks. Additionally, Redpanda, SCYLLA_SHARED=1, and run-coverage.sh were executed.
- [x] test-fast.sh and test-jaeger-hierarchy.sh passed. In the Jaeger matrix, 25 traces and 112 spans without orphans.
- [ ] Individually verify TLS termination within the frameworks and execution on AMD64.

## Results of stages 9 and 10 on Linux ARM64 with glibc

- [x] Mosquitto 2 and rumqttc 0.25.1 over TCP and via native-tls. In each tree, two HTTP spans and twelve MQTT spans. For QoS 1, identifiers are separated by connection and direction.
- [x] Tiberius 0.12.3 over TCP with a test TDS server and mandatory TLS to SQL Server 2022 Developer in a linux/amd64 container. SQL Batch, RPC, and error 8134 after metadata of result.
- [x] Check individual trees of concurrent publications with acknowledgments from Kafka in reverse order. After adding a combined scenario of Kafka, NATS, MQTT 5, and MARS in Jaeger v2, 32 traces and 150 spans were verified without orphans.
- [x] MQTT 5 and 3.1.1, QoS 0/1/2, separate acknowledgments, negative PUBREC, retry, and emergency termination.
- [x] SQL Server 2022 with MARS via test adapter on top of input Tiberius. Two SMP threads per socket. Separate verification of FIN, fragmentation, and reverse response order.
- [x] MARS with full TLS on SQL Server Developer. Two SQL Batches on one TLS connection after encrypted input and TLS established indicator in both spans.
- [ ] Verify additional TDS and MQTT 5 Topic Alias metadata types without topic name.
