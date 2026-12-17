# Two services under the agent

Two processes A and B are launched under separate instances of `rust-agent-run`. Each scenario uses new processes, files, and local ports. Docker operates with `--network none`. The test takes up to five minutes and does not require external services.

## Launch

In the root of the repository, prepare the latest agent build and dependency cache. For Linux x86_64, before preparation set `export RUST_AGENT_ARCH=amd64`.

```sh
sh build-release.sh
. ./docker-platform.sh
docker run --rm --platform "$platform" -v "$PWD:/src:ro" \
  -v rust-agent-registry:/usr/local/cargo/registry "$image" \
  cargo fetch --locked --target "$triple" --manifest-path /src/experiments/pair/Cargo.toml
```

Re-runs work offline.

```sh
sh scripts/test-pair.sh
```

The script prints the path to `target/pair.XXXXXX`. It saves JSONL spans, JSON metadata, and a log for each phase and service. Compare the files for A and B within the same phase. Protocol scenarios use predefined W3C IDs that may recur across independent runs.

## What are we verifying

- **async** launches 32 parallel clients, each making 8 keep-alive requests. Both services simultaneously receive and send requests. Each handler spawns two tasks via JoinSet; one of them creates a nested task. Calls use a shared TCP connection pool. The agent itself adds a traceparent. The second branch responds faster and returns 503 on every seventh ID. Status, body, and all four parent links are verified for each of the 256 traces, including successful requests after errors on the same connections.
- **forward and reverse** swap the initiator and receiver. The DNS request for peer.test goes through the local UDP server of the second process. Two HTTP/2 connections use identical eight-stream numbers. Responses 200 and 404 are returned in reverse order. In each direction, 69 spans are verified. Automatic header insertion is disabled during this phase for byte-level message comparison against the specified W3C context.
- **h3 and https** verify TLS 1.3 on both sides over TCP and QUIC using a temporary localhost certificate. HTTP/3 uses Quinn, ALPN h3, static QPACK, and four concurrent connections with the same stream ID 0. The server accepts all four requests before sending the first response. The correspondence between the path and status (200, 404, 503, or 304), transmitted traceparent, and CLIENT → SERVER linkage for each call in both directions are verified.

In the protocol matrix, test frames from [fixtures.rs](../../core/agent-runner/tests/common/fixtures.rs) and local emulators on actual TCP connections are used. This is not a compatibility check with industrial database servers and brokers.

| Exchange | Verification |
|---|---|
| HTTP/1.1, HTTP/2, gRPC, HTTP/3, HTTPS | Client ID, parent remote server, status for HTTP |
| WebSocket | Upgrade, message transmission, and connection context for each side |
| Kafka, NATS, AMQP | Publication and reception with the same parent, Kafka without compression and with gzip, Snappy, LZ4 |
| PostgreSQL, Redis, MySQL, MongoDB, CQL, Memcached | Client at the initiator and exact request-response verification on sockets |
| GenAI, S3, Pub/Sub, Azure Blob, GraphQL | Semantic name of outgoing operation and parent of incoming HTTP request |

SQLite and runtime events are checked separately in [example checkout](../overhead-bench/README.md).

## QUIC correlation

For QUIC v1 with ChaCha20-Poly1305 via rustls/ring, the sensor transmits a pair of connection identifiers (CID) from the Handshake. The decoder distinguishes directions, takes into account NEW_CONNECTION_ID, and associates requests with responses based on connection, role, and stream number. The test hierarchy separately verifies CID changes before responses in reverse order. Up to 16,384 CIDs are stored in the index with eviction of older entries.

For this mode, observable Handshake and non-empty CIDs are required. If the mapping is lost or ambiguous, a span may not be formed. For AES-GCM without accessible QUIC headers, the previous limitation on parallel connections with the same stream number remains.

## Timeouts and retry requests

The `retry` phase enters normal execution. 32 clients perform two requests in each direction in total. For each of the 64 root requests, the test verifies seven spans and their parent relationships.

1. The first attempt waits for a response. After 5 ms, Tokio cancels the read task. The socket remains open to verify a late response.
2. On a different connection, the client receives 503, then retries the request and receives 200.
3. The client reads past 504 on the first socket. The check verifies the completion order of client spans, statuses, and correspondence between each SERVER and its CLIENT.

Application and HTTP 504 timeout are different. Response 504 forms the test server. This scenario does not verify forced connection closure.

## HTTP/3 with AES-128-GCM

Regular run checks ChaCha20-Poly1305 and AES-128-GCM in both directions. To run only the AES variant, use `PAIR_AES_GCM=1 sh scripts/test-pair.sh`.

On Linux, an example connects the [rustls adapter](../../sensors/http/rustls-quic/observer.rs) via `observer::observe_aes128(&mut provider)` before creating the QUIC configuration. The application with rustls 0.23 and ring must be rebuilt with the adapter. When using only `LD_PRELOAD` on Linux ARM64, the agent may miss short AES-GCM responses or fail to associate them with requests. [Passive mode limitation](../../docs/http3-zero-code.md#passive-monitoring-limitations). Without the symbol `rust_agent_quic_v1` in the process, the adapter leaves the provider unchanged. For HTTPS and ChaCha20-Poly1305, previous sensors are used.

## HTTP/3 verification via Jaeger v2

`PAIR_JAEGER=1 sh scripts/test-pair.sh` after regular checks repeats HTTP/3 with direct OTLP export from both agents. The container image `jaegertracing/jaeger:latest` is required for startup. Containers use a shared isolated network without port publishing to the host.

For each direction and cipher, four unique traces are generated. A search by A and by B should return the same 16 traces, each containing exactly one CLIENT and a corresponding SERVER from another service. API responses are saved in `jaeger-A.ndjson` and `jaeger-B.ndjson` in the results directory. With additional `PAIR_AES_GCM=1`, eight traces are expected.

## Control without rustls adapter

`PAIR_PRELOAD_ONLY=1 sh scripts/test-pair.sh` collects `secure` without `quic-observer`, removes symbols, and saves the binary to the Results directory. To retest the same application with a different agent version, set `PAIR_SECURE_BIN` to the absolute path of this file and run `sh scripts/test-pair.sh`. The script outputs the SHA-256 and skips `secure` compilation. Other auxiliary programs are built as usual.

On Linux ARM64, HTTP/3 AES-128-GCM requests are fully captured (see below). Responses shorter than a block remain invisible without the rustls observer. Span checks remain mandatory even upon successful transmission of requests and responses.

## Only HTTP/3 AES-128-GCM requests without adapter

After capturing the exact remainder (see docs/http3-zero-code.md), this check passes on the control secure in original form: eight associated pairs CLIENT → SERVER, `fallback_partial_headers` = 0. Test requirements remained unchanged.

For comparison, a variant with `traceparent` before `:authority` is available:

```sh
PAIR_REQUEST_ONLY=1 PAIR_JAEGER=1 PAIR_H3_HEADER_ORDER=traceparent_first sh scripts/test-pair.sh
```

```sh
PAIR_REQUEST_ONLY=1 PAIR_JAEGER=1 sh scripts/test-pair.sh
```

This dedicated mode includes PAIR_PRELOAD_ONLY and PAIR_AES_GCM. Communication occurs directly between two secure entities. No additional participant is launched. PAIR_SECURE_BIN can additionally be passed with a path to a previously saved secure. The test requires eight associated pairs CLIENT → SERVER, a correct URL, and absence of fabricated HTTP status. In JSONL, additional checks are performed for outcome=response_unobserved, status UNSET, and zero duration. In Jaeger, both spans must have the attribute agent.response_observed=false. Standard response status validation still requires the actual status of each response.

If the agent receives a request through the backup rustls sensor without a QUIC route, it defaults to waiting for a response for 30 seconds event time. Upon receiving the next event after the window expires, the agent emits an incomplete span. In the absence of new events, the span remains until traffic resumes or capture ends. Table filling may cause earlier eviction. Such spans cannot be used for calculating latency or error rates. The capture_stats.http3 fields completed and incomplete distinguish these cases. The counter unconfirmed_candidates accounts for fragments without confirmed connection, context, or response, which cannot be distinguished from random data.

## Matching response status to requests

For a saved `secure` without adapter, all 24 permutations of four requests in AES-128-GCM mode can be verified. Specify the path to an existing file.

```sh
PAIR_SECURE_BIN="$PWD/target/pair.Cvtcwj/secure" PAIR_H3_PERMUTATIONS=1 sh scripts/test-pair.sh
```

This mode initiates only direct A → B exchange with JSONL export. Application builds are skipped. Do not set `PAIR_REQUEST_ONLY`, `PAIR_PEER_CHECK`, and `PAIR_JAEGER`. For each URL, request bytes, trace ID, and span ID remain unchanged. The request file number is updated, by which `secure` selects the response and delay. For each URL, all four status codes are verified six times. Success condition is 96 completed CLIENT → SERVER pairs with expected status codes and durations.

On the control binary, the test currently ends with error in all 24 cases. Successful client-side response validation does not guarantee that the agent observed the status.

## Active secure probe from the agent

To verify five-byte responses, run in the root of the repository

```sh
PAIR_SECURE_BIN="$PWD/target/pair.Cvtcwj/secure" PAIR_JAEGER=1 sh scripts/test-secure-h3-probe.sh
```

Specify the path to an existing Linux binary `secure` without the adapter using rustls. Docker and a local Cargo cache for `core/agent-runner` are required. The script builds only the agent with the `--features quinn-probe` option. The server is launched directly with `PAIR_AES_GCM=1`. The binary is mounted read-only, and SHA-256 is verified before and after. The SDK, qlog, proxy, and library loading into the server are not required for this test.

The client is `rust-agent-run`. In its directory, the public `cert.der` and four requests `request-0.h3` … `request-3.h3` remain unchanged. The test only changes the file order on the server. For each URL, status codes 200, 304, 404, and 503 are verified six times. In the `Results` directory, the agent and 24 JSONL metadata sets are saved. With `PAIR_JAEGER=1`, an additional quartet of requests with OTLP export and `probe-jaeger.ndjson` validation is performed. For the second field order, set `PAIR_H3_HEADER_ORDER=traceparent_first`.

For one exchange with an already running test server on Linux, the command takes the form

```sh
./rust-agent-run --probe-secure-h3 ./probe-input --service secure-probe \
  --exporter jsonl --spans-out ./client.jsonl
```

The mode is designed for this fixture and its barrier consisting of four connections. The agent sends four GET requests to `127.0.0.1:21443`, verifies the certificate for `localhost` and ALPN `h3`, and allows only TLS 1.3 AES-128-GCM. Each task uses a single bidirectional stream 0 for both request and response. Duration is measured from the start of recording to EOF. Incoming requests must contain different pairs of trace ID and span ID. For re-exporting to a single Jaeger instance, use new identifiers on both sides.

Only client spans with `user_agent.synthetic.type=test` and `agent.https.source=quinn_active_probe` are exported. The results are not carried over to a subsequent request to the same URL. Passive observation of two `secure` instances is checked separately via `PAIR_H3_PERMUTATIONS=1`.

## Response time verification

In full mode, the test compares the duration of CLIENT and SERVER in JSONL and Jaeger with branch delays (20, 15, 10, and 5 ms) for each branch. The lower bound tolerance is 1 ms due to timer accuracy. Status is checked separately. For branches without observed responses, JSONL contains 0 ns, while the OTLP exporter sets a minimum of 1 ns for Jaeger. This is a technical value. When calculating latency, exclude spans with `agent.response_observed=false`.

## Verification with test participant Quinn

Only when explicitly selected with `PAIR_PEER_CHECK=1` after A ↔ B exchange, two separate loopback runs with AES-128-GCM are performed. Under each agent, only `secure` runs. On the opposite side, `examples/quinn_peer.rs` is launched without the agent and rustls adapter. It supports only this fixture format.

| File in the Results directory | Role of secure | What the test participant measured |
| --- | --- | --- |
| peer-server-comparison.json | server | time from start of request send to response receive and received status |
| peer-client-comparison.json | client | time from stream acceptance to response recording completion and sent status |

Trace ID and client span ID from W3C traceparent are used for correlation. Original JSONL agent data is preserved separately. The value `peer_duration_ns` applies only to the test participant. These two runs do not contribute data to Jaeger. For two arbitrary applications without external telemetry, this approach does not recover missing statuses.

## HTTP/3 via NGINX

Command `sh scripts/test-h3-edge.sh` verifies a standalone scheme with HTTP/3 termination on NGINX. Docker, OpenSSL, Python 3, and the compiled agent package are required. An isolated network is used with the nginx:stable-alpine container and no port publication. A temporary server-side key is available only on the NGINX side.

The client opens one QUIC connection with AES-128-GCM and sends 16 requests across four traces. NGINX forwards a W3C traceparent to the Rust service over HTTP/1.1. The agent operates via LD_PRELOAD. In the Results directory, edge.jsonl, span records (backend.jsonl) and matched.json (with trace ID and client span ID matching) are saved. HTTP responses with status codes 200 and 503 are verified. The gateway duration includes exchange with the application and has millisecond precision. The application span duration is stored separately. The gateway log does not contain request bodies or URLs.

This is a test for a scheme with a trusted HTTP/3 proxy. Direct exchange between Quinn ↔ Quinn produces no such log. Retries of requests with the same parent are indistinguishable in this test, so ambiguous entries are discarded.
