# Measuring overhead and exporting OTLP traces and metrics (520 HTTPS requests over HTTP/2)

```sh
# Prepare stripped application in Docker volume if it's not there yet
sh experiments/rust-runtime-probe/run.sh
sh build-release.sh
sh experiments/overhead-bench/run.sh > experiments/overhead-bench/results.jsonl
```

100% non-privileged Docker Linux ARM64 (`--network none --read-only --tmpfs /tmp:exec`). Test setup: quiet `stripped` Axum/Hyper/h2/rustls (`/target/rrp/stripped`), 1 warm-up round + 40 measurement rounds with 13 parallel HTTPS HTTP/2 requests (520 measurement / 533 total). Script loads runner and sensors from `target/dist/rust-agent-linux-$arch`. Exactly 533 spans SERVER delivery is verified. The `otlp.spans` counter includes runtime anomalies and must match `export_stats.exported`.

## Diagnostics of losses

When launched via `rust-agent-run --meta-out meta.json`, the final record includes:

- `capture_stats.events_read` — number of events received from the sensor read stream.
- `capture_stats.spans_decoded` — number of spans decoded by this decoder before sampling, including span completion.
- `capture_stats.ring_dropped` — last recorded number of events dropped by C-sensor ring buffers. Changes at process failure may not be propagated. For static path, value is `null`.
- `export_stats.dropped` — number of spans dropped by the exporter queue for all sources.

A single request can have multiple events. The number of dropped events and spans cannot be summed. If the reading stream was not started or its statistics are unavailable, `capture_stats` is `null`.

## Historical results

Original measurement — [results.jsonl](results.jsonl).

| Metric | Baseline (without agent) | `rust-agent-run` (OTLP traces + metrics) | Difference |
|---|---:|---:|---|
| `round_p50_ms` (round from 13 requests) | 98.08 ms | 98.29 ms | **+0.21 ms (+0.2%)** |
| `round_p95_ms` | 102.32 ms | 103.30 ms | **+0.98 ms (+0.96%)** |
| `round_p99_ms` | 102.77 ms | 103.34 ms | **+0.57 ms (+0.55%)** |
| Throughput | 135.7 req/s | 140.2 req/s | within noise |
| RSS of the server | 5.2 MB | 8.8 MB | +3.6 MB (`.so` in memory) |
| RSS of the `rust-agent-run` process | — | **4.0 MB** (`3988 KB`) | — |
| OTLP `/v1/traces` | — | **533 / 533 span** (19 batches) | 0 drops, 0 errors |
| OTLP `/v1/metrics` | — | **4 snapshots (148 metrics)** | 0 drops, 0 errors |

## Example checkout and verification of all decoders

Docker, local release build (`sh build-release.sh`), and Cargo cache for `experiments/tokio-preload` and `core/agent-runner` are required. Run one command from the repository root.

```sh
sh experiments/overhead-bench/all-sensors.sh
```

The command works without external network, is limited to five minutes, and prints the results directory. It includes two independent checks.

1. `replay.txt` contains name, number of events, and spans. 34 scenarios are verified individually, then 114 events in a single LiveDecoder. For 68 spans, the trees are compared. HTTP/3, librdkafka, five runtime anomalies, and request reset on failure are included.
2. [Axum-application](../tokio-preload/examples/all_sensors.rs) is launched under a release agent without SDK. A single GET /checkout request performs DNS lookup, SQLite in-memory query, memory allocation, and TCP exchange with local service imitators. HTTP/1, HTTP/2 with gRPC, Kafka (including gzip, Snappy, and LZ4), NATS, AMQP, PostgreSQL, Redis, MySQL, MongoDB, CQL, Memcached, WebSocket, GenAI, S3, Pub/Sub, Azure, and GraphQL are used. Imitators compare request bytes and return pre-defined responses. W3C injection is disabled for precise comparison. The incoming traceparent sets the external parent. By default, the publisher and consumer operate in the same Tokio task. To verify a separate thread, execute `CHECKOUT_INLINE=0 sh experiments/overhead-bench/all-sensors.sh`. 34 spans are checked, uniqueness of IDs, parent relationships, and absence of test secret. Output files are `spans.jsonl`,
   `runner.log` and `meta.json`.

All decoders are tested using test events. Live requests do not cause panics, and real QUIC, librdkafka, TLS, or external cloud APIs are not invoked. For long blocks and panics, use replay results.

### CPU and RSS of individual scenarios

```sh
sh experiments/overhead-bench/sensor-cost.sh > target/sensor-cost.csv
```

Three rounds, one separate Linux process per scenario, the last line of each round is the combination. Divide cpu_ns by iterations to get CPU time per scenario. Measurements include decoder creation, input copying, processing, and completion. Packet generation, tree pre-check, interception, and export are excluded. RSS is measured for the entire process before and after the loop. The overall HTTP parent is preserved for nested operations. Results from individual lines cannot be summed to evaluate application overhead.

## Stability with OTLP disabled

For HTTP/1 on loopback, a release bundle and a pre-filled Cargo cache for `experiments/tokio-preload` are required. Example builds are performed offline. For a different bundle, specify an absolute path in `RUST_AGENT_TEST_BUNDLE`.

```sh
for mode in clean delayed offline smoke soak; do
    sh experiments/overhead-bench/stability.sh "$mode" || exit 1
done
```

By default, 16 clients target 30,000 requests/second (`RATE`), with the buffer holding up to 10 MiB of payload data (`RUST_AGENT_OTLP_BUFFER_BYTES`). RSS process memory includes other allocations. The generator verifies the response against the request ID. During overload, the actual rate may drop.

| Mode | Load | Scenario |
|---|---:|---|
| clean | 5 s | Normal termination immediately after load |
| delayed | 5 s | Receiver delays the response by 500 ms at the end of the test |
| offline | 5 s | Receiver disabled for the last 2 s and upon exit |
| smoke | 12 s | Disabled for 2 s and then restored |
| baseline | 5 min | Without agent |
| instrumented | 5 min | With agent, no disconnections |
| soak | 5 min | Disconnected at 5, 15, and 60 s on the 45th, 105th, and 180th seconds. One second after load, the application receives SIGTERM |

Each run prints a path to a separate directory in `target`.

- `monitor.csv` contains second-level samples, RSS, flows, descriptors, and accumulated CPU seconds. Divide CPU increase by interval duration to obtain the average number of occupied cores.
- `load.csv` without header contains client ID, start time of window in seconds, number of requests, errors, p50 and p99 in microseconds. Percentiles relate to one client per 10-second window. Request send delay is not considered.
- `events.jsonl` records receiver state transitions and the first packet after recovery. A single successful request or probe generates three HTTP spans. The receiver identifies SERVER and CLIENT spans from the compact OTLP JSON of this agent without deduplication. The first packet does not imply that the queue has emptied.
- `meta.json` contains agent counters. Queue overflow and receiver unavailability allow telemetry loss. The test verifies application responses, export recovery, and process termination.

### Results for Linux ARM64, 2026-12-15

Agent from f44f8b1, 10 MiB buffer, Docker on Apple Silicon, HTTP/1, Tokio. The long run was performed using the original test setup (soak.py, steady and paced in the archive) with a local receiver. Short scenarios were executed via stability.sh. Recovery time was measured from port opening to the first received packet by the test setup clock.

Over 1800 seconds, 53,999,974 requests and 1801 probes were processed with zero errors. The p99 latency of second-level probes was 2 ms. After pauses of 5, 15, and 60 seconds, the first packets arrived after 43.8, 47.2, and 7.0 ms respectively. Out of 162,005,325 expected HTTP spans, the receiver counted 154,840,071. The total difference over the entire run was 4.42%.

In the ring buffer, no event drops occurred. Out of 162,007,532 decoded spans of all types, 7,033,235 were dropped prior to enqueueing, and an additional 132,096 were not exported after enqueueing (516 errors, 256 spans per error).

| Process | Average load, cores | Throughput | FD | RSS, median of first / last 5 min, KiB | Peak RSS, KiB |
|---|---:|---:|---:|---:|---:|
| Application with agent | 2.29 | 7 | 57–60 | 21,680 / 23,884 | 23,976 |
| Runner | 0,97 | 5 | 6–7 | 3 606 / 3 680 | 16 444 |

At normal stop and with 500 ms response delay, all expected HTTP spans were received. From stop command to runner exit, it took 32 and 483 ms respectively. With an unresponsive receiver, the output took 2.02 s, and 179,559 HTTP spans were missed throughout the scenario, including the last 2 s of load.

In this run, there is no agent-free control. To evaluate overhead and reasons for application RSS growth, a paired comparison is required.
