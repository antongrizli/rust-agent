# Stage 2. Independent HTTP spans via LD_PRELOAD

December 13, 2026. Reproduction from the project root via `sh sensors/capture/preload/run.sh`. Loading parameters and constraints are described in [README](../sensors/capture/preload/README.md). Docker linux/amd64 on ARM64, rustc 1.100.1, glibc, release agent profile. SHA-256 checksum of the verified library: 2af463836909c6f4a7aae9a6240edd81c35141384ac94583ee19901543b6c2d5. Axum 0.8.9, Reqwest 0.13.5. External network is disabled during test stand execution.

## Comparison with reference.

The Stage 1 reference uses explicit context propagation and records from A and B. This test uses the unchanged service-a from the experiments. Dependency paths include the order ID so calls can be counted independently. B returns 200 for stock and 503 for price and checks for traceparent. The client checks A's response (status 200, body 200,503). In scenario 100, all requests start simultaneously. The first two share a trace ID and have distinct parent IDs. Each mode includes a control and a run with LD_PRELOAD set. The test verifies loading separately via /proc/PID/maps. The control always yields 0 records.

| Variant A | Loaded | SERVER + CLIENT in A, 1 input | SERVER + CLIENT in A, 100 inputs | Parent input, 100 | traceparent from B, 100 |
|---|---|---:|---:|---:|---:|
| Benchmark Stage 1 | explicit context | 1 + 2 | 100 + 200 | 100 | 200 |
| debug with DWARF | yes | 1 + 2 | 100 + 200 | 100 | 0 |
| release | yes | 1 + 2 | 100 + 200 | 100 | 0 |
| release prefer-dynamic | yes | 1 + 2 | 100 + 200 | 100 | 0 |
| release fat LTO, 1 codegen unit | yes | 1 + 2 | 100 + 200 | 100 | 0 |
| release strip | yes | 1 + 2 | 100 + 200 | 100 | 0 |
| static PIE | no | 0 | 0 | — |  0 |

For each dynamic build, all expected paths and statuses matched, span IDs are unique, the control marker SECRET did not appear in JSON from query, Cookie, Authorization, or Set-Cookie. The incoming traceparent is read via context::extract. The CLIENT has no parent. No linkage to future is observed at the libc level, and there is no reliable point for outgoing injection of the parent context. Application buffers do not change. The Axum route is unknown. An additional 200 SERVER span B benchmarks are not collected; B here is an external observer.

Additionally conducted 27 Rust tests, 9 record checks during restart and recovery, file opening checks with 1100 pre-opened files, and 1100 responses during stderr reading while stopped. In the latter case, expected loss of records was observed. TLS and HTTP/2 were tested only through negative tests on protocol prefixes. Full runs of HTTPS and HTTP/2 remain open.

## Overhead costs

Six pairs of runs with ordinary order alternating, each run involving a new process A with two Tokio worker threads, 20 warming-up requests, 3000 measured requests executed in parallel across 10 pairs. Each input opens a TCP connection; process A reuses a Reqwest pool. The client measures the time from connection establishment to reading seven bytes of response. For each run, order statistics ceil(p × N) are taken, then the median of six runs is computed. CPU is the sum of user and system time for process A from /proc/PID/stat during the measured period with a 10 ms step, including wait time for export. Memory is VmHWM for the entire lifetime of the process at the time of measurement. The external client and B operate in the same asyncio cycle with stderr reading. Their CPU is not included in the table; the load from this cycle affects latency. Emulation and loopback limit portability.

| Metric | Control | Agent | Difference |
|---|---:|---:|---:|
| p50, ms | 0.952 | 1.101 | +15.6% |
| p95, ms | 1.345 | 1.479 | +10.0% |
| p99, ms | 1.716 | 1.846 | +7.6% |
| CPU, ms per 3000 | 350 | 545 | +55.7% |
| Peak RSS, KiB | 11090 | 12938 | +1848 KiB |

Before integration, repeat on physical amd64 with real routes and profile CPU. These results do not confirm readiness for production.

## Source data

After trial, pair numbers, agent presence, p50/p95/p99 in ms, CPU in ms, and RSS in KiB are specified.

```text
8c986f2cf6dfd5c5af4e296b8351265dd72258330166d8cfdcb2adc78f275888  /target/ordinary
f14b8338c070f9da8fba90e1260ce9e9f85da9bff26b28f3b5cfcbb60142ce2c  /target/debug-bin
d33631e44f75612a692bde6c678edde2ed73a00b6ff66be17600cb6780badb46  /target/lto
30996f1b99f0d9ee360de127a354497050a15b6bb7a9d9c42d37afc20f923209  /target/stripped
e5f7a6b99759ab5f73a9729f1f7836e5294cecab6e2b98f68fb4aadccd20e05c  /target/dynamic
3bba9b2e5bce7b998567f284e8b3abc0bb3816a5604668012da7dd2f2c26103a  /target/static
trial 0 False [1.075333, 1.597042, 1.890708, 420.0, 11164]
trial 0 True [1.109, 1.507708, 1.841583, 560.0, 12916]
trial 1 True [1.14175, 1.639541, 1.9405, 590.0, 13028]
trial 1 False [0.937291, 1.383667, 1.722542, 350.0, 11080]
trial 2 False [0.947917, 1.306417, 1.708458, 350.0, 11100]
trial 2 True [1.076708, 1.5285, 1.915917, 550.0, 12988]
trial 3 True [1.092417, 1.446125, 1.850709, 540.0, 12848]
trial 3 False [0.956292, 1.265708, 1.483333, 340.0, 11032]
trial 4 False [0.858083, 1.15825, 1.654416, 300.0, 11036]
trial 4 True [1.086292, 1.3515, 1.479625, 530.0, 12868]
trial 5 True [1.117458, 1.451291, 1.7505, 540.0, 12960]
trial 5 False [0.998916, 1.530542, 1.967042, 370.0, 11104]
median False [0.9521045, 1.3450419999999998, 1.7155, 350.0, 11090.0]
median True [1.1007085, 1.4794995000000002, 1.846146, 545.0, 12938.0]
```
