# HTTP/3 without an SDK on Linux ARM64

## Passive monitoring limitations

**Partial support. Investigation suspended.** On Linux ARM64 when using Quinn with AES-128-GCM via `LD_PRELOAD` without an adapter, the agent may miss a short response or fail to associate it with a connection. The span linkage via `traceparent` may still be preserved.

If the agent does not observe a response, it retains the span with `agent.response_observed=false` and `outcome=response_unobserved` without the `http.response.status_code` field. A zero duration in such a record indicates the absence of measurement. When calculating latencies, Apdex, and HTTP error rates, exclude these records and separately report the proportion of requests without observed responses. Metrics derived from the remaining responses may be biased.

## Findings

In the [passive test with two secure instances](#passive-test-with-two-secure-instances) after [support for IMMEDIATE_ACK](#results-after-adding-immediate_ack-support), the agent connected all 864 pairs of CLIENT → SERVER via W3C in four series. The final five-byte response statuses for AES-128-GCM remained unknown in all 864 cases. Increasing the request size to 4096 bytes did not help.

In [active probing](../experiments/pair/README.md#active-secure-probe-from-the-agent) `rust-agent-run` establishes four connections to the unchanged server `secure`. On Linux ARM64, all 96 AES-128-GCM status codes for 24 permutations were obtained. When `traceparent` is moved before `:authority`, an additional 96 out of 96 were obtained. In a separate run, four client spans with their statuses and durations were verified via the Jaeger v2 API. These measurements pertain exclusively to GET requests from the agent itself and can be filtered by `agent.https.source=quinn_active_probe`.

When passively monitoring traffic between two `secure` instances without an adapter, the agent correlates CLIENT and SERVER for both ciphers. In 80 exchanges with five-byte AES-128-GCM responses, it captured no final status codes. The strict test still fails. The ChaCha20-Poly1305 control confirmed all 80 status codes. See [test conditions and limitations](#testing-the-impact-of-scheduling-on-arm64).

The [Quinn data correlation test](#testing-quinn-fragments-in-the-agent-decoder) verifies correlation at the stream level. It passes fragments directly to the decoder. The control build of `secure` still has no built-in way to supply these events to an external agent.

## How Quinn delivers a short response

The breakdown applies to versions from [Cargo.lock](../experiments/pair/Cargo.lock) for Linux ARM64. In Quinn 0.11.12, reception and transmission are asymmetric. [EndpointDriver](https://github.com/quinn-rs/quinn/blob/eaec0db4bcb698f76df736d89938743c88a2ad5f/quinn/src/endpoint.rs#L772-L850) splits UDP packet reading into datagrams and routes them to connections. Regular data in the reverse direction is sent by the [ConnectionDriver](https://github.com/quinn-rs/quinn/blob/eaec0db4bcb698f76df736d89938743c88a2ad5f/quinn/src/connection.rs#L1016-L1081) through a shared socket. A single driver wake-up can serve multiple threads.

Within the data path and notification flow, the paths diverge.

1. In [quinn-proto 0.11.19](https://github.com/quinn-rs/quinn/blob/8192ed399a26a6e8f0aba43d10ec8badaa5b905e/quinn-proto/src/connection/mod.rs#L2765-L2813), a STREAM frame is transmitted along with data into the stream state. For the TRACE frame of this frame, only the stream ID, offset, length, and FIN are included.
2. [Stream state](https://github.com/quinn-rs/quinn/blob/8192ed399a26a6e8f0aba43d10ec8badaa5b905e/quinn-proto/src/connection/streams/state.rs#L676-L695) marks the opening of remote streams with a common flag for direction. For a locally opened bidirectional stream, `Readable { id }` is enqueued. The driver [handles the event](https://github.com/quinn-rs/quinn/blob/eaec0db4bcb698f76df736d89938743c88a2ad5f/quinn/src/connection.rs#L1124-L1175) and wakes up the waiting reader if one is registered.
3. [RecvStream](https://github.com/quinn-rs/quinn/blob/eaec0db4bcb698f76df736d89938743c88a2ad5f/quinn/src/recv_stream.rs#L348-L398) first checks the buffer and registers a `Waker`, only when reading is blocked. The client-[called](../experiments/pair/src/bin/secure.rs#L146) method [read_to_end](https://github.com/quinn-rs/quinn/blob/eaec0db4bcb698f76df736d89938743c88a2ad5f/quinn/src/recv_stream.rs#L436-L486) allows receiving fragments out of order and assembles them by offset. The final read result is a byte array. At this point, Quinn does not validate HTTP/3.

### Testing reader wake-ups

`sh scripts/test-quinn-replay.sh` runs an [isolated test](../experiments/pair/tests/quinn_readiness.rs) on two local Quinn nodes using AES-128-GCM. The `secure` binary is not built. The test counts only `wake` calls for a single `read_to_end`. Before the final `poll`, the sender waits for confirmation of all data and FIN via `stopped()`. No intermediate reads, except those specified in the table, occur.

| Event order | wake calls | read_to_end result |
| --- | ---: | --- |
| First poll after confirmation | 0 | 5 bytes |
| First poll before transmission, then full response | 1 | 5 bytes |
| First poll before sending, repeated after first four bytes, then last byte | 2 | 5 bytes |

Ten repetitions of 15 exchanges produced the same pattern for responses with status codes 200, 304, 404, 503, and the control corrupted response. In the last HEADERS frame, four bytes of payload were declared, and three arrived before FIN. Transport successfully delivered all sent bytes in this case. In separate transmission, the first awakening occurred before sending a byte with the code.

These values depend on the specified order `poll`. They explain why, via Tokio notifications, the exact timestamp of final status cannot be established. For HTTP/3, the `:status` field must be present in a properly formed HEADERS block, as specified in [field :status](https://www.rfc-editor.org/rfc/rfc9114.html#section-4.3.2). In the test, four values occupy one byte each due to the [static QPACK table](https://www.rfc-editor.org/rfc/rfc9204.html#appendix-A). The experiment verifies transport behavior and does not measure agent coverage.

### Delivery confirmation on the sender side

In [the test with four streams](../experiments/pair/tests/quinn_readiness.rs) one Quinn connection uses AES-128-GCM. Each stream has its own scenario.

| Sent HEADERS | Result of `SendStream::stopped()` |
| --- | --- |
| Separate blocks 103 and 503 | Waiting even after client reads both blocks. After FIN and confirmation, receives `Ok(None)` |
| Only 103 and FIN | `Ok(None)` before client's first read |
| Blocks 200 and 503 within one block and FIN | `Ok(None)` before client's first read |
| Client cancellation before response | `Ok(Some(0x10c))`, error code [H3_REQUEST_CANCELLED](https://www.rfc-editor.org/rfc/rfc9114.html#section-8.1) |

In [quinn-proto](https://github.com/quinn-rs/quinn/blob/8192ed399a26a6e8f0aba43d10ec8badaa5b905e/quinn-proto/src/connection/streams/state.rs#L697-L732), acknowledgment of sent data and FIN triggers the `Finished` event. Successful completion of [stopped()](https://github.com/quinn-rs/quinn/blob/eaec0db4bcb698f76df736d89938743c88a2ad5f/quinn/src/send_stream.rs#L233-L269) with `None` does not guarantee that the client received the correct final HTTP/3 status.

When HEADERS data is available, the agent decoder verifies uniqueness of `:status` within each block and allows only three digits in the range [100–599](https://www.rfc-editor.org/rfc/rfc9110.html#section-15). After a separate 103 block, it waits for a final response. If two statuses appear within a single request block, the request remains without a confirmed status. The span hierarchy test verifies that when the timeout expires, the span retains its parent and receives the result `response_unobserved`.

## Testing correlation using only response metadata

The second path in `sh scripts/test-quinn-replay.sh` checks whether an already observed request can be terminated without passing the decoder the response body content. The test collects its own fragments by offset, merging them by side, `Connection::stable_id()`, and full StreamId. From the resulting five-byte HEADERS it extracts the code and passes event `0x8` to LiveDecoder. The format is fixed — `QHS1`, stream number (8 bytes), status (2 bytes), W3C traceparent request (55 ASCII bytes). Numbers are transmitted in network byte order. Direction is taken from the event. Output span identifiers must be unique. The decoder checks for an awaiting request on the same side, same stream number, trace ID, and span ID. A duplicate after completion does not create a second span. The counter of successful matches is `quinn_statuses`.

When a repeated observation refines the connection, the decoder looks up the request using the preserved W3C connection context. It revalidates the trace ID, span ID, and start time. If one context is detected across multiple connections, the status remains ambiguous. When processing a response without an identifier, active requests with a known connection on the same thread and same role are also considered.

On Linux ARM64, the AES-GCM test confirmed four pairs of CLIENT → SERVER with status codes 200, 304, 404, and 503. Input is generated exclusively through the public Quinn API. No event source agent is provided in the distributed agent. Results of strict verification of the saved `secure` remain valid.

## Distinguishing status codes in the unmodified application

The `PAIR_H3_PERMUTATIONS=1` check is described in [the two-service example](../experiments/pair/README.md#matching-response-status-to-requests). In the `secure` client, it compares five bytes of the response with the reference and then closes the connection with the same code 0 and reason `done`. A successful exit confirms that all client checks have been passed. The exit code does not indicate which specific task received the response.

On Linux ARM64, for each of four fixed requests, six responses (200, 404, 503, and 304) were tested. In each of 24 client runs, all four responses were correctly verified. In all 48 process reports, `requests=4`, `responses=0`, `envelopes=0`. There are no losses in the queue or exporter. After excluding start time and span ID for each URL, exactly one combination of fields CLIENT and SERVER remains for all four status codes. Therefore, a function depending only on these fields will produce one response for each of the four different cases. Time and order do not serve as evidence of status. In this fixture, latency is also determined by the file number.

In the [HTTP/3 qlog specification project](https://www.ietf.org/archive/id/draft-ietf-quic-qlog-h3-events-14.html#section-4.2.2) an application data source is described. Events `http3:frame_created` and `http3:frame_parsed` may contain decoded HEADERS fields. If the application already publishes such events, for local correlation connection, full stream ID, direction, and final `:status` are required. In `secure` headers are manually constructed. In the fixed version of `quinn-proto`, the transport qlog describes packets and metrics, while the qlog in the build itself is disabled. The HTTP/3 qlog source is absent in it.

## Verified facts

- Test secure without quic-observer has SHA-256 `9fec6f5c0ab68d98592d44f5b6a048ffc940db4f0974262ffd9fe3cbd6935a44`. A copy of an existing release artifact after strip produced the same SHA-256. The artifact with symbols enables investigation of this specific build without modifying the application. The stripped copy lacks .symtab, DWARF, and USDT notes.
- Quinn 0.11.12, quinn-proto 0.11.19, and rustls are compiled inside the application. The dependency tree has qlog disabled. Setting the environment variable does not add compiled code. The example generates HEADERS itself, without an external h3 library. Thus, integration with h3 is bypassed.
- Operation symbols for read and write stream operations remain in release builds even after stripping. This does not prove availability of parameters, connection identity, or completeness of optimized path coverage. [Rust ABI is unstable](https://doc.rust-lang.org/reference/items/external-blocks.html).
- In a regular test container, perf_event_paranoid is set to 2, and the file /sys/kernel/tracing/uprobe_events is not visible. Attempting to open a disabled uprobe on its own test process via perf_event_open returned EPERM. The same result was obtained for the process's own time counter. This is a restriction of the tested container. On a separate VM, counter calls for Quinn were successfully verified.

## Original test plan

1. On the test Linux host, verify [uprobes](https://docs.kernel.org/trace/uprobetracer.html) for a known build. First, capture only operation completions, without content. Check whether both halves of a thread stream can be linked to a single logical connection. If the agent is required to operate only via LD_PRELOAD, this constitutes a separate constraint. Uprobes require host-side support.
2. Verify identity of the connection across four concurrent stream 0. The model matches [Connection::stable_id](https://docs.rs/quinn/latest/quinn/struct.Connection.html#method.stable_id). This is a local identifier valid for the duration of the connection. The method itself may not be called at all. Between processes, the connection is identified by traceparent.
3. For each direction, account for offsets and the actual received volume. [read_to_end](https://docs.rs/quinn/latest/quinn/struct.RecvStream.html#method.read_to_end) allows arbitrary chunk ordering. Check Pending, cancellation, partial records, repeated poll, FIN, RESET, and state cleanup due to timeout.
4. Provide a separate stream of event input for verified builds in [Http3Decoder](../sensors/http/http3/mod.rs). The existing 0x7 expects connection headers and QUIC frames; at the stream level, HTTP/3 frames are already being transmitted. Reuse the processing of HEADERS and span creation. Limit memory usage for pending headers. Exclude DATA, cookie, authorization, and request parameters from export. Do not include two span sources for a single connection.
5. Check [QPACK](https://www.rfc-editor.org/rfc/rfc9114.html#section-4.2.1). The example uses a static table and literals. The decoder supports Huffman for names and values. In A ↔ B request /lane/1, the compressed path and traceparent name are verified. Dynamic tables are not yet supported. When the context is missing, report incomplete decoding; do not guess the parent.

## Acceptance criteria

Use PAIR_SECURE_BIN with preserved secure and PAIR_JAEGER=1. Compare hashes before and after. For two ciphers, two directions, and four connections, expect 16 traces and 32 spans. Verify the path, status, parent SERVER, absence of duplicates, losses, and secret leakage. Separately compare CPU and p99 with the same binary without observation. If connection and offset identity cannot be confirmed, limit support to transport-level metrics and explicitly state the reason.

## Test on Debian ARM64, December 16, 2026

To verify the environment on Linux without agent build, run from the project root

```sh
mkdir -p target
cc -O2 -Wall -Wextra -Werror scripts/check-linux-perf.c -o target/check-linux-perf
target/check-linux-perf
```

The program counts only calls to its own test function. Return code 0 means 32 out of 32 calls, 2 indicates unavailability of uprobe, 1 indicates measurement error. Task-clock availability is reported separately. On Docker Desktop, EPERM is received; on Debian 13 ARM64 in Lima with perf_event_paranoid=3, regular users are denied access. In an isolated VM with elevated privileges, 32/32 calls were recorded. Kernel settings remained unchanged.

On Linux 6.12.118 with perf 6.12.121, four concurrent example secure connections without adapter were tested. SHA-256 stripped ELF before and after matched the one mentioned above. Function identification used a local artifact with symbols; a copy after strip byte-by-byte matched the reference file. Applications ran under a regular user. Only function entries were counted.

| Role | poll_read_chunk | write_all (async closure) |
| --- | ---: | ---: |
| Client | 12 | 8 |
| Server | 8 | 8 |

The result is the same across two runs for each cipher. Additionally, three common measurements yielded 20 and 16, respectively. This observation holds for this build and is not invariant. There is a helper thread SETTINGS, and one Future may be polled multiple times. It is not feasible to create a span for each call. The next check should distinguish between completed operations and repeated polls, as well as four distinct connections to stream 0. Header parsing and request correlation using these counters have not been verified.

## Reference behavior for operation completion and fragmentation

In scripts/test-pair.sh the quinn_lifecycle test is run without an adapter when building the example. After exchange, the test calls the decoder library. On each of the four connections, the client cancels pending reads until the server responds. Reading is resumed in the same mode (ordered or unordered). In Quinn, transitioning from unordered to ordered may return IllegalOrderedRead even after canceling pending reads. The test collects five bytes of response by offset, verifies the status, and checks uniqueness of stable_id among simultaneously active connections on one side. The number of polls depends on the scheduler. This is the reference behavior of Quinn, not a measurement of zero-code agent capabilities. The PAIR_SECURE_BIN test is skipped to allow verifying the saved binary without rebuilding the secure example.

Added initial HEADERS assembly by offset in QUIC STREAM within the event agent with known connection. The key includes the local connection identifier, direction, and stream number. Retries, gaps with subsequent filling, and out-of-order fragments are supported. Overlapping bytes are excluded from assembly. For fragmented headers, the limit is 8192 bytes per direction and 128 unfinished records. On filling, the oldest record is evicted. The retry suppression window stores the last 8192 completed keys. Dynamic QPACK table, trailers, and parsing of subsequent fragmented HEADERS are not implemented here.

## Testing Quinn fragments in the agent decoder

Run `sh scripts/test-quinn-replay.sh` from the project root with a filled Docker cache. The test, manifests, and decoder code are mounted into the container. The `pair` and `secure` application sources are absent from the build. The dependency on `agent-runner` in the example project is required only for tests.

In [quinn_lifecycle](../experiments/pair/tests/quinn_lifecycle.rs) four connections simultaneously use the first bidirectional stream. The test retains its own synthetic fragments in memory and passes them to [Http3Decoder::process_stream_chunk](../sensors/http/http3/mod.rs). Each fragment contains direction, offset, and full stream ID. Path, response order, and status check values are not separately transmitted to the decoder. Application latency is not measured in this test since time is determined by event order.

- For each active connection on each side, the test assigns a separate generation through `open_connection()`. The value [Connection::stable_id](https://docs.rs/quinn/latest/quinn/struct.Connection.html#method.stable_id) remains stable within the lifetime of the connection. Upon reuse of a local identifier, the source must assign a new generation.
- [StreamId::index](https://docs.rs/quinn/latest/quinn/struct.StreamId.html#method.index) matches between SETTINGS and the first request. For a request, the full number 0 is appropriate. One-way streams 2 and 3 are ignored by the decoder.
- On the client, the test transmits displacements obtained from Quinn, while on the server, displacements of completed record segments are transmitted. Cancellation of pending reads, retry, and EOF do not generate a status; the value is taken from the [final field :status](https://www.rfc-editor.org/rfc/rfc9114.html#section-4.3.2). Spans are linked across sides via W3C `traceparent`.
- If a request is visible both in the backup channel and on a known connection, the decoder retains the parent upon context and request parameter match, regardless of the order of arrival of the response. The originating span ID is excluded from consideration as a parent.

Results from one run of Linux ARM64 on control status codes 200, 404, 503, and 304

| Source | AES-128-GCM | ChaCha20-Poly1305 |
| --- | ---: | ---: |
| Fragments provided by test Quinn | 4/4 pairs with status | 4/4 pairs with status |
| Saved `secure`, only agent, A ↔ B | 0/8 pairs with status | 8/8 pairs with status |

In strict verification with `PAIR_SECURE_BIN`, the agent saw all eight AES-GCM requests but did not receive final headers. The `responses` and `envelopes` counters are zero on both sides. The `secure` hash remained unchanged. The test decoder input is not connected to the fragments source in this binary.

In the fixed sources of Quinn 0.11.12, the `read_to_end` method collects fragmented pieces up to EOF (`src/recv_stream.rs`). In quinn-proto 0.11.19, events `Readable` and `Finished` describe readiness, confirmation, or stream termination (`src/connection/streams/mod.rs`), while the `tracing` event for STREAM includes stream ID, offset, length, and FIN (`src/connection/streams/state.rs`). None of these events contain an HTTP status. In this application, all four responses have the same length.

## Testing a request with an unobserved response before the boundary fix

In the AES-128-GCM test build on Linux ARM64, both processes decode four requests in each direction through an existing sensor, yet report zero routed events and zero statuses. Upon capture completion, client → server pairs are restored via the transmitted W3C traceparent. Actual start time is used. The absence of observable response does not prove timeout, application error, or successful HTTP status.

If a second source with a connection identifier is present, the agent grants it priority for the same trace ID, span ID, direction, and flow. The duplicate detection window contains up to 4096 keys. Unfinished spans are marked with a crash signal upon process termination. Request validation and strict testing of full response are described in [the example instructions](../experiments/pair/README.md).

## Response timeout without a connection identifier

In the agent configuration, the timeout window for the backup Rustls path in preload mode can be modified.

```json
{"sensors":{"http3_fallback_wait_ms":30000}}
```

The default is 30 seconds. A value of 0 disables age checking. Age checking is triggered upon processing each incoming event by the decoder. A separate timer is not used. When the window expires, capture_stats.http3.expired is incremented. A confirmed request without a response receives response_unobserved and zero duration. This limitation is due to agent observation constraints, not an application timeout.

During another such window, the agent does not associate routeless responses with other requests having the same direction and flow ID. This may exclude a correct response from another connection. If the protection table is filled (4096 keys), until the active protection limits expire, routeless responses are protected for all connections. QUIC connection ID requests do not use this mechanism.

## Is it sufficient to receive only a short response?

No. In the test stream_zero_all_response_orders_need_a_shared_connection_identity, four requests have different traceparent values but the same stream ID of 0. All responses contain a real fixture HEADERS block with a status. For each of the 24 permutations, the test is executed from both client and server perspectives. Without a shared connection identity, the decoder sees 192 responses but cannot uniquely match any of them. With a synthetic local connection identity, 192 out of 192 correct associations, statuses, and durations are obtained. This is a decoder validation test with given inputs, not a sensor coverage measurement.

In a separate test, the quinn_lifecycle client sends reads, while the server performs writes to another Tokio task. Eight concurrent local writes (four per side) are matched by side, Connection::stable_id(), and StreamId. After completion, the table is empty. Both encryption suites have been tested. The identifier is used locally only during the lifetime of the connection. For inter-process communication, a W3C context is still required.

Potential telemetry source contract for the next check

- Registration of a pair of directions with a single local operation number.
- Event of final response with operation number, status, and monotonic time. If only completion time is present, the status remains unknown.
- Cancellation of waiting does not terminate the operation. RESET and connection closure release the record. A reused number receives a new generation.

Events can be verified independently of the cipher. The current stripped secure does not provide such a contract to an external observer. Neither the actual response order nor the example status table can serve as a source of status.

## Passive test with two secure instances

Start at the project root on Linux ARM64 or in Docker Desktop with a pre-packaged agent and saved `secure` without adapter

```sh
PAIR_SECURE_BIN="$PWD/target/pair.Cvtcwj/secure" \
RUST_AGENT_TEST_BUNDLE="$PWD/target/linux-arm64" \
PAIR_H3_PASSIVE_STATS=1 sh scripts/test-pair.sh
```

This is a strict test. If the status is missed, after report generation it returns a non-zero exit code. In the `Results` directory, JSONL spans, metadata of both processes, and `passive.json` remain. In passive.json, `linked_requests` counts unique matches of trace ID, client span ID with parent SERVER, and paths. The `strict_error` field stores the validation error. For a short request from the original fixture, the `request_bytes` field is null.

In `passive.json` each run contains separate status counters. `client_correct` and `server_correct` count matches of role, service, identifier, path, and status code against the reference. `both_correct` counts exchanges where both sides match. `missing` accounts for missing span or code, `wrong` for erroneous data, `duplicates` for multiple spans from one side on an expected trace ID. A single duplicate excludes that side from successful exchanges. Results from two series are output in the `HTTP3_COVERAGE` lines. Strict validation still requires correct durations and statuses on both sides.

Two processes are launched from the same ELF copy with SHA-256 `9fec6f5c…6935a44`. The container runs without external network, with `--cap-drop=ALL`. Only the client `secure` sends requests. The server generates responses, and the client verifies their bytes within the application. The experiment's inputs change the test wrapper before process launch. The agent does not generate traffic.

| Series | Launches | Associated requests | Statuses on both ends |
|---|---:|---:|---:|
| Permutations of original GET | 24 | 96/96 | 0/96 |
| Original GET and sizes 256, 512, 1024, 1152, 1280, 1450, 2048, 3072, 4096 bytes, three times each | 30 | 120/120 | 0/120 |

In the second series, the full HEADERS size changes due to the `x-test` field. The path and W3C context are preserved. All 54 exchanges over four connections completed on the application side. In 108 process reports, there were zero queue and exporter drops, zero `responses` events. In all 432 spans, the `http.response.status_code` is missing.

### Results after adding IMMEDIATE_ACK support

In revision `b2fc42c`, the decoder skips a one-byte frame [IMMEDIATE_ACK in Quinn](https://github.com/quinn-rs/quinn/blob/8192ed399a26a6e8f0aba43d10ec8badaa5b905e/quinn-proto/src/frame.rs#L697) and continues parsing from the next frame. Unknown frame types still halt parsing. In `sh scripts/test-quinn-replay.sh`, the test receives responses from its local nodes and adds synthetic QUIC framing. It confirms parsing of 103 → 503 and absence of false termination upon FIN after a single 103 or HEADERS loss.

On four regular series on Linux ARM64, a recompiled `rust-agent-run` without additional features and preserved agent libraries was used. The SHA-256 of the original `secure` and copies across all runs matched.

| Artifact | SHA-256 |
| --- | --- |
| secure | `9fec6f5c0ab68d98592d44f5b6a048ffc940db4f0974262ffd9fe3cbd6935a44` |
| rust-agent-run | `5b3c25ad235e92d323bbc87cf2f7ede19f780bd4f30487f7d8e76ff89c3dab7c` |
| libtls_preload.so | `719acd1264726a130b039e336a691c9cc8e247b6b74b738fe0091d9d016ca0b0` |

| Four series | Linked | CLIENT Code | SERVER Code | Both Codes |
| --- | ---: | ---: | ---: | ---: |
| Permutations | 384/384 | 0/384 | 0/384 | 0/384 |
| Size change | 480/480 | 0/480 | 0/480 | 0/480 |

Client verified the responses. For each of the four requests in each series of permutations, the reference code took each of the four values six times. On both sides, `responses=0`, there are no losses in the queue or exporter. Strict verification failed in all 54 runs of each series.

In a separate temporary build `rust-agent-run` with SHA-256 `83cdf9a2e362185f3515b44ebffd7866c287bb41d6e61f0b5e819d3bf4ffc15a`, the aggregates at the input of `LiveDecoder` and after the queue reading were identical. The input events matched in count with `capture_stats.events_read`. There were 1715 events on client reading and server writing, including two recognized final blocks, with no unsupported or truncated frames in either direction. These occurred during requests of sizes 512 and 1152 bytes. These are isolated observations; a dependency on size has not been established. The build counters are not included in the release.

At each end, both observations ended up in `ambiguous_responses`. For four concurrent requests, the same StreamId 0 was used, with no common connection label. In all series, `envelopes=0` and `quinn_statuses=0`. The event source with final code and request identity is unverified. The agent retains `response_unobserved` without a code. The reason for the absence of other responses at the parser input remains unresolved.

With `PAIR_AES_GCM=1 PAIR_JAEGER=1`, HTTP/3 validation in both directions failed before export to Jaeger. A separate matrix `sh scripts/test-jaeger-hierarchy.sh` confirmed 18 trees and 79 spans without orphans on test data.

### What the sizes reveal

The test queries [interface lo statistics](https://docs.kernel.org/networking/statistics.html) from `/proc/net/dev`. The `deltas` contain timestamps in nanoseconds since the start of measurement, along with increments in packet count and byte count. The `tail` captures groups after an increment of 1200 bytes or more, separated by pauses of 1 ms. If fewer than four groups are detected or multiple packets pass through a single measurement within a group, `tail` is null. This is a heuristic for series comparison. The counters are shared between both directions. They do not show packet content, flow ID, or HTTP response boundaries. The polling affects flow scheduling, so the data is unsuitable for agent overhead evaluation.

In the test series of 90 out of 96 groups, the sequence 62, 69, 66 bytes was observed. In 19 runs, this sequence repeated across all four groups. Among these 19 permutations, each URL attained all four status codes. Even exact matches of sequence sizes could not distinguish between 200, 304, 404, and 503.

For IPv4/UDP with a standard short header, QUIC in this build and 8-byte CID results in minimum overhead of 54 bytes. This comprises 20 bytes of IPv4, 8 bytes of UDP, one byte of flags, 8 bytes of CID, at least one byte of packet number, and 16 bytes of tag. Therefore, for sizes of 62, 69, and 66, respectively, a maximum of 8, 15, and 12 bytes remain for all frames within a single packet. In all three cases, this is less than one full AES block. The calculation aligns with the boundary throughput for full block processing. It is not possible to determine which specific packet contained HEADERS based on counters. See [format 1-RTT](https://www.rfc-editor.org/rfc/rfc9000.html#section-17.3.1) and [tag size](https://www.rfc-editor.org/rfc/rfc9001.html#section-5.3).

### Why some groups started at 71 bytes

After two ambiguous responses, four series were repeated in the order "normal, diagnostic, diagnostic, normal" with the same hashes as mentioned above. Two unchanged `secure` parties performed another 864 exchanges. All 864 span pairs were connected, but in these four series, both sides recorded zero `responses`, `envelopes`, and `quinn_statuses`. The queue and exporter did not report any losses. Each series returned code 1.

Together with the five previous series, this results in 486 runs, each with four connections. Each run is counted once in the table. A run is included in the first row if at least one of the four `tail` groups starts with 71.

| Observation in `passive.json` | Runs | Runs with recognized response |
| --- | ---: | ---: |
| 71 bytes at the start of a group | 2 | 2 |
| 71 bytes only in subsequent positions | 65 | 0 |
| No 71 bytes in groups | 407 | 0 |
| Groups could not be separated | 12 | 0 |

Both positive observations relate to the same previous diagnostic series. In each case, there was one `ambiguous_responses` on both the client and server. Aggregated loopback data cannot confirm that a specific datagram contained a response or establish the connection.

**Memory control for Quinn.** [Test for ACK delivery](../experiments/pair/tests/quinn_readiness/ack_delivery.rs) uses the public API `quinn-proto 0.11.19` and virtual time. It checks one bidirectional stream with a five-byte response and separate control streams. At the moment of response transmission, the test verifies that Quinn forms one datagram with one STREAM, compares ACK counters before and after transmission, and validates the bytes received by the client. In each of the two ECN-tagging transmission modes, the test iterates over delays from 1 to 64 ms for HTTP status codes 200, 304, 404, and 503.

| What Quinn sent | Byte in UDP payload | With IPv4 and UDP without options |
| --- | ---: | ---: |
| STREAM without ACK | 34 | 62 |
| STREAM with ACK without ECN counters | 40 | 68 |
| STREAM with ACK and ECN counters | 43 | 71 |

Replay — `sh scripts/test-quinn-replay.sh`, lines `QUINN_ACK`. In four runs (2048 exchanges), each code in each mode produced 26 transmissions without ACK and 38 with ACK per run. The test verifies the presence of both cases; exact frequencies depend on the transport implementation. [Quinn can append ACK to already-formed frames](https://github.com/quinn-rs/quinn/blob/8192ed399a26a6e8f0aba43d10ec8badaa5b905e/quinn-proto/src/connection/mod.rs#L3406-L3433). This frame merging explains the nine-byte difference in the model. For real `secure` this remains a hypothesis. All four codes produced identical sizes. The agent does not use size or delay to determine status.

The same test polls `quinn_proto::Connection::poll()` after sending a response and before the server confirms delivery. Connection establishment and request sending are separated from the response. In 512 exchanges per mode (without ACK, with ACK, with ACK and ECN), the same sequence was found for all four codes. The client received `Readable` for stream 0, the server received `Finished` for stream 0. The `QUINN_EVENTS` lines show matches. The test separately verifies the bytes received by the client. Even knowing the connection, these two notifications and the packet size do not allow distinguishing between 200, 304, 404, and 503.

## Where do short AES-GCM responses disappear?

To verify, run `sh scripts/test-quinn-response-size.sh` with the built agent bundle in `RUST_AGENT_TEST_BUNDLE`. The script collects only the [Quinn control example](../experiments/pair/examples/quinn_response_size.rs). Two processes exchange messages via loopback. Each exchange involves one connection and one request. This eliminates contention for stream 0. The verification saves `coverage.json` in the Results directory and fails if any status is skipped. Time and size are not used for code computation.

On Linux ARM64, 60 exchanges with status codes 200, 304, 404, and 503 were tested. The length of HEADERS was varied by adding a field `x`, and the response delay was independently adjusted (5, 10, 15, 20, and 55 ms). The client verified the response bytes, while the server transmitted the difference of counters `Connection::stats()` before and after transmission. In all 60 measurements, one datagram and one STREAM were sent during the interval. The measured data are grouped in the table. The measurement groups may vary upon repetition due to ACK scheduling.

| HEADERS, bytes | Payload UDP, bytes | ACK in datagram | Correct status on both CLIENT and SERVER |
| ---: | ---: | ---: | ---: |
| 5 | 34 | 0 | 0/16 |
| 12 | 41 | 0 | 0/16 |
| 13 | 42 | 0 | 15/15 |
| 5 | 43 | 1 | 4/4 |
| 12 | 50 | 1 | 4/4 |
| 13 | 51 | 1 | 5/5 |

Without ACK, transition from 12 to 13 bytes of HEADERS upon three bytes of STREAM headers increases data size from 15 to 16 bytes. The result aligns with [the boundary of full block sensor length](#arm64-sensor-input-length-check). A five-byte response is also observed if an ACK with ECN counters is received in the same datagram. This explains why a short response may be lost even with a single request. The numbers refer to this version of Quinn and this example. They do not specify the composition of each `secure` packet.

Individually verified two unchanged `secure` cases with status binding correction after connection confirmation. 216 out of 216 request pairs linked, with 0 out of 216 statuses at each end. In 108 `responses` reports, `envelopes`, `quinn_statuses`, and buffer/exporter losses are zero. All 54 strict checks ended in error. Even with receiving a short response for four parallel connections, a unique binding to the request remains necessary.

### Short response after a DATAGRAM frame

In `quinn-proto 0.11.19`, when packing, a DATAGRAM frame may appear before a STREAM frame. Previously, the decoder would stop parsing at this point. Now it passes through the DATAGRAM with specified length and continues parsing from the next frame. Without a length, the DATAGRAM occupies the remaining packet payload. Also supported is `ACK_FREQUENCY` with four integer length fields. Truncated and unknown frames still cause parsing to stop.

A separate test mode [test size](../scripts/test-quinn-response-size.sh) checks this case on a local Quinn example with AES-128-GCM.

```sh
PAIR_QUINN_DATAGRAM=1 sh scripts/test-quinn-response-size.sh
```

The example uses a single-threaded executor to place a DATAGRAM and a five-byte response in the queue prior to the next connection probe. The DATAGRAM content simulates a STREAM with status code 200. The client separately verifies both deliveries. Quinn counters should confirm one UDP datagram, one DATAGRAM, and one STREAM. The verification code compares actual CLIENT and SERVER statuses against expected values of 200, 304, 404, and 503.

| Linux ARM64 | Ackless exchanges, 44 bytes UDP | Acknowledged exchanges, 53 bytes UDP |
| --- | ---: | ---: |
| Agent `2ec32f0` | 0/16 | 0/4 |
| With fixed decoder | 16/16 | 4/4 |

DATAGRAM frame adds ten bytes and modifies the packet size. This test isolates the error in parsing an already observed packet. The normal test mode preserved all 60 checks without an additional frame. In the retry without ACK, all 15 five-byte responses were lost, while with ACK all 5 were received. On the pair of original `secure` there were 216/216 requests, 0/216 final statuses received on each side. The application `secure` does not send DATAGRAM. Its binary and exchange order remained unchanged.

## Checking decoder input during a direct exchange

In the control run on Linux ARM64, both processes used the same stripped secure with SHA-256, as mentioned above. Temporal diagnosis before the read queue counted events containing entirely one of four pre-defined five-byte response sequences from secure.rs. The event contents were not recorded. In the release build, this diagnosis is not included.

| Mode | Events from two processes in both directions | Events with full fixture response |
| --- | ---: | ---: |
| AES-128-GCM | 405 | 0 |
| ChaCha20-Poly1305 | 464 | 16 |

In the second case, eight responses are visible on both send and receive. The search for a complete sequence does not exclude splitting between events. There were no routed events QUIC on AES-128-GCM. Based on packet size, flow ID, or completion order, the status cannot be reliably determined.

Separately fixed the parsing of STREAM after flow control frames and path validation according to [RFC 9000](https://www.rfc-editor.org/rfc/rfc9000.html#section-19). Path_CHALLENGE validation with truncated frames and opaque data excludes interpreting the content of a control frame as a response.

## ARM64 sensor input length check

Control secure with the above SHA-256, ring 0.17.14. Two processes, four connections in each direction. Without adapter, gateway, and test participant. The time-based sensor assembly counted calls with zero and non-zero lengths. This diagnostic is not included in the release build.

In the ring function in_out_whole_block_bits in src/aead/gcm.rs, an incomplete block is truncated. Both branches in src/aead/aes_gcm/aarch64.rs require a non-zero length of complete blocks. In src/aead/aes_gcm.rs, the remainder is processed separately. In the test run, 276 calls with non-zero length were recorded and zero calls with zero length were observed across four processes in total. These are operation counters, not the number of HTTP requests. A separate operation shorter than a block does not generate an event at this boundary. The length of HTTP/3 HEADERS cannot be considered the full packet length, as other frames may be present.

In sensors/capture/tls-preload/src/tls_preload.c on ARM64, three calls to emit_event add 15 bytes to the declared length. Experimental builds only reduced the length; the control binary and request format remained unchanged.

| Variant | Recognized on client | Recognized on server | Responses received |
| --- | ---: | ---: | ---: |
| Before fix | 8 | 8 | 0 |
| Reading limited | 8 | 0 | 0 |
| Writing limited | 0 | 8 | 0 |
| Both directions limited | 0 | 0 | 0 |

Therefore, the 8/8 result for requests from this fixture depends on access beyond the length of full blocks. The size of the allocated buffer is not established by this test. There is no evidence that additional bytes are always accessible and belong to the current operation. This poses a risk of reading foreign data and process crash. Increasing the queue buffer will not resolve the issue.

## After fixing the boundaries

Both ARM64 sensors limit read length to the declared size and do not store a buffer pointer beyond the next operation. In the standalone test, the page following the buffer is inaccessible. Before the fix, the test terminated with SIGSEGV; after the fix, both boundary checks for sizes 0, 16, 32, 48, and 64 bytes pass successfully.

Before support for exact remainder, secure ↔ secure AES-128-GCM exchange produced four partial header observations per end in each direction. For this binary, the PAIR_REQUEST_ONLY test failed. Previous 8/8 associated traces are not a supported outcome.

The capture_stats.http3.fallback_partial_headers field counts observations of HEADERS without a route when an initial static QPACK method record is available and the declared length exceeds the available space. This counter may include fragments and duplicates. It does not measure unique requests, statuses, or duration.

## Retaining a truncated request with a complete traceparent

In the fallback path `rustls_trampoline` without a QUIC route, the decoder now parses completed QPACK fields from truncated STREAM/HEADERS and retains the request only if the `:method`, `:path`, and valid W3C `traceparent` are fully present up to the point of termination. Incomplete `traceparent`, absence of `traceparent`, or corrupted Huffman encoding are still rejected.

The `agent.http3.partial_headers=true` attribute distinguishes spans reconstructed from an incomplete block. For such spans, the decoder requires a single complete `traceparent` version 00 of 55 characters, including method and path. Dynamic QPACK references, repeated context fields, and `:status` exclude such reconstruction. The separate attribute `agent.response_observed=false` indicates that the agent did not observe a response.

Comparison prior to support for exact remainder on the same stripped binary `secure` (`SHA-256 9fec6f5c0ab68d98592d44f5b6a048ffc940db4f0974262ffd9fe3cbd6935a44`) for requests of identical length with different field orders (secure ARM64-sensor boundaries preserved):

| Field order in fixture | Request length | `fallback_partial_headers` | Associated traces (`PAIR_REQUEST_ONLY`) | Jaeger (`PAIR_JAEGER=1`) |
| --- | --- | ---: | ---: | --- |
| Original (`:authority` → `traceparent`) | unchanged | 4 + 4 per direction | 0/8 | fails |
| `PAIR_H3_HEADER_ORDER=traceparent_first` (`traceparent` → `:authority`) | same | 4 + 4 per direction | 8/8 (`incomplete=4`, `response_unobserved`) | `JAEGER_H3_REQUEST_ONLY_OK` (8 + 8) |

Original test `PAIR_REQUEST_ONLY=1` without partial support failed on ARM64 when `traceparent` is at the end of the packet and gets truncated at the 16-byte block boundary. Results after the fix are provided below.

## ARM64 AES-GCM — Computing the exact remainder using ctr32 and gmult

In `ring 0.17.14`, the shorter-than-block remainder is processed in `seal_finish` and `open_finish`: `aes_hw_ctr32_encrypt_blocks` with one block and `gcm_gmult_clmul`. ARM64 sensors (`tls-preload`, `static-sensor`) now set traps for these two functions. Full blocks are copied into a bounded stream buffer at kernel invocation time. The remainder block is taken from `in` during encryption and from `out` during decryption. Exact length is computed in the final `gcm_gmult_clmul` (`pre_finish`) as `be64(xi[8..16] ^ xi_prev[8..16]) >> 3`. Data after the true length (zeros or keystream) is not transmitted.

`ring` passes `gcm::Context`, and with it `Xi`, to `*_finish` by value. The address of `Xi` changes between calls, so the mapping is done via `htable` and the content of `Xi`, not by pointer. This was found in the first run on the control secure: before the fix, the counter `fallback_partial_headers` did not change.

Limitations. Kernel operations shorter than 16 bytes do not trigger, and the remainder for them is not captured. If hooks ctr32 or gmult are not found, or the length exceeds `CAP - 16`, the sensor falls back to full blocks. Mapping responses to the connection without an observer in rustls is still not resolved.

Result on control stripped secure (SHA-256 9fec6f5c0ab68d98592d44f5b6a048ffc940db4f0974262ffd9fe3cbd6935a44), original field order, test not weakened:

| Check | Result |
| --- | --- |
| `PAIR_REQUEST_ONLY=1`, AES-128-GCM, both directions | 4/4 + 4/4, `fallback_partial_headers` = 0 |
| `PAIR_REQUEST_ONLY=1 PAIR_JAEGER=1` | A: 8 traces, B: 8 traces |
| `scripts/test-pair.sh` fully (ChaCha20 and AES-GCM) | passed |
| `scripts/test-fast.sh` | passed |
| `scripts/test-jaeger-hierarchy.sh` | 14 traces, 58 spans, 0 orphans |
| `PAIR_SECURE_BIN=<secure> PAIR_AES_GCM=1`, strict validation without SDK | 8/8 requests, 0/8 completed exchanges, test fails |

### Thread contention in ARM64 sensors

Both sensors use the same code from `sensors/capture/static-sensor/src/arm64_gcm.h`. On 16 buffers, multiple threads may contend. A thread that acquires an occupied buffer skips the remainder processing and passes only its complete blocks. It does not wait for buffer release.

During recording, reading, and event delivery, the buffer belongs to a single thread. Between calls, an incomplete operation acquires a generation number. If more than 1024 capture or suspension attempts have occurred across all buffers since then, another thread may take such a buffer. Old data is discarded. This operation limit may result in event loss even for an active thread under high load. A buffer left occupied during an emergency exit within a critical section is not reused until the process completes.

In `scripts/test-fast.sh`, the test forces threads to share a single buffer. It checks each event's contents, reuse of a stale buffer, and exclusive access during a delayed write. This suite only checks that the static sensor compiles. The test with two `secure` processes covers the `LD_PRELOAD` variant.

### Diagnosing short responses

The decoder continues parsing the packet after RESET_STREAM, STOP_SENDING, CRYPTO, and NEW_TOKEN according to [RFC 9000, sections 19.4–19.7](https://www.rfc-editor.org/rfc/rfc9000.html#section-19.4). It skips the content of CRYPTO and NEW_TOKEN based on the declared length. Parsing stops upon loss of such a field.

In `capture_stats.http3`, the `responses` counter accounts for recognized final status codes, including duplicates. Each entry is grouped under one category.

| Counter | Value |
| --- | --- |
| `completed` | Response is tied to a request |
| `ambiguous_responses` | Multiple requests match in direction and stream ID |
| `guarded_responses` | Guard against late response after timeout expiration |
| `unmatched_responses` | Matching request is absent |

If `responses` is zero, no matched final status reached before the matching stage. This alone does not prove that the application did not receive a response. In the test `secure`, the client itself is responsible for verification.

## Testing the impact of scheduling on ARM64

The agent `ab42fc3` was tested on Linux ARM64. In each of ten runs, the SHA-256 hash of the `secure` copy from the results directory was verified. In all cases, it matched the reference hash at the beginning of the document. The binary operated with two Tokio threads. The order of request fields and response content remained unchanged.

To reproduce, specify the absolute path to the reference file and run five executions for each mode. In the second mode, add `--cpuset-cpus=0` to the `docker run` command for the test application using the local script copy. Save the script alongside the original source to ensure relative paths remain valid.

```sh
PAIR_SECURE_BIN="$PWD/target/pair.Cvtcwj/secure" PAIR_AES_GCM=0 \
  PAIR_REQUEST_ONLY=0 PAIR_PEER_CHECK=0 PAIR_JAEGER=0 sh scripts/test-pair.sh
```

Here `PAIR_AES_GCM=0` enables both ciphers. Each run ended in error only for `aes-h3-forward` and `aes-h3-reverse`. The client verified the received bytes in all cases. In the table, exchange is counted once per associated pair CLIENT → SERVER, with four connections in each direction.

| Available CPU | Cipher | Associated requests | Correct status on both ends |
| --- | --- | ---: | ---: |
| 10 | AES-128-GCM | 40/40 | 0/40 |
| 1 | AES-128-GCM | 40/40 | 0/40 |
| 10 | ChaCha20-Poly1305 | 40/40 | 40/40 |
| 1 | ChaCha20-Poly1305 | 40/40 | 40/40 |

In all 80 metadata files, there are no losses in the ring buffer and exporter. For AES-GCM, the `responses`, `envelopes`, and all three counters of non-matching responses are zero. For all such spans, `response_unobserved` is zero duration and has no status. Changing the number of available CPUs did not resolve the loss. These measurements do not establish the size of each QUIC packet and do not rule out the impact of other load modes.

The Linux ARM64 dependency tree for `--no-default-features` confirms the absence of `qlog` in quinn-proto 0.11.19. In this version, even the `PacketSent` event in `src/connection/qlog.rs` contains packet metadata without an HTTP status. In the test, all four status codes occupy the same number of bytes. For a complete result, the agent requires two observable facts: the final status and the assignment of the response to a specific connection and stream. In this build, no standard source provides both facts for AES-GCM.
