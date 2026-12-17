# HTTP/1.1 tracing for a prebuilt application

Linux adapter with glibc. Loaded at process startup. To reproduce from the project root with Docker, execute `sh sensors/capture/preload/run.sh`. The script builds six binary test applications without agent dependencies, launches kernel and adapter tests, checks for crashes, and compares runs with and without the agent. Network checks occur within the container using `--network none` via loopback.

By default, all stands run in Docker for Linux ARM64. When running on an AMD64 virtual machine, set `export RUST_AGENT_ARCH=amd64` before the entire sequence. Build volumes, perf image tags, and session directories are separated by architecture. All commands below are executed from the project root.

```sh
sh experiments/run.sh
sh sensors/capture/preload/run.sh
sh experiments/tls/run.sh
sh sensors/capture/preload/perf.sh
```

Example build and run inside Linux with glibc

```sh
cargo build --locked --release -p rust-agent-preload
LD_PRELOAD="$PWD/target/release/librust_agent_preload.so" \
RUST_AGENT_CONFIG="$PWD/sensors/capture/preload/agent.json" ./my-service
```

## Configuration

The example JSON [agent.json](agent.json) includes both sensors and full sampling for the test setup. `RUST_AGENT_CONFIG` specifies the file, defaulting to `/etc/rust-agent.json`. The agent loads the configuration once before registering the first connection. Reading is synchronous. Use a regular local file up to 64 KiB. Missing file, parsing error, or unknown field disables data collection. To change settings, restart the application.

| Field | Behavior |
|---|---|
| enabled | Required boolean. false disables both sensors and background threads |
| sensors.http_server, sensors.http_client | Boolean or object for each role. Omitted role is disabled |
| service_name | Defaults to unknown_service. RUST_AGENT_SERVICE_NAME takes precedence |
| sample_rate | Probability from 0 to 1. Defaults to 1. At 0 and with disabled metrics, streams are not started |
| logging.components | Array of http_server, http_client, exporter. Defaults to empty |
| logging.output | file by default, also stdout or stderr |
| logging.path | Base file rust-agent.log. Use an absolute path in the service directory |
| logging.max_files | 4 including the first file. At 1, output stops after filling |
| logging.max_bytes | 10485760 per file. Too long a string is truncated |

Sampling is performed separately for each operation prior to event formation. The agent still tracks exchange boundaries for keep-alive. Synchronization between SERVER and CLIENT is not established. The sampled flag from the incoming context is preserved in the exported record and does not control local sampling.

### Timings, metrics, and limits

[metrics.json](metrics.json) includes both sensors, 10% sampling rate, and cumulative snapshots every 10 seconds. In [agent.json](agent.json) and [http.json](http.json), snapshots are disabled for compatibility with consumers that read only span. For some metrics, set sample_rate to 0 and a non-zero interval. Enable the agent only for the selected process. From the project root on Linux amd64 after build

```sh
LD_PRELOAD="$PWD/target/release/librust_agent_preload.so" \
RUST_AGENT_CONFIG="$PWD/sensors/capture/preload/metrics.json" ./my-service
```

| Parameter runtime | Default | Behavior |
|---|---:|---|
| metrics_interval_ms | 0 | Set to 0 to disable snapshots. Valid intervals range from 100 to 86400000 ms. |
| max_connections | 4096 | From 1 to 1000000 tracked sockets. On exceeding, new connections are not observed |
| max_field_bytes | 16777216 | Maximum buffer capacity for collected fields for waiting and exported spans. If exceeded, the record is dropped and HTTP parsing continues |
| queue_capacity | 2048 | Range from 1 to 65536 events. New records are dropped when the queue is full |
| shutdown_ms | 100 | Range from 0 to 5000 ms of waiting time during normal exit via atexit |

Additional agent attributes are measured by monotonic clocks. Events are observed after return from system functions. Multiple message parts can reside in one buffer, so byte order is known more precisely than timestamp.

| Attribute | Measurement |
|---|---|
| agent.http.request_headers_ns | From the first request fragment to parsing of request headers |
| agent.http.request_complete_ns | From the start of the request to the end of its body, if the end was observed |
| agent.http.ttfb_ns | From the start of the request to the first response fragment, including intermediate 1xx responses |
| agent.http.response_headers_ns | From the start of the request to the final response headers |
| agent.http.response_body_ns | From the final response headers to the completion of the exchange |
| agent.http.connection_reused | The request was already recognized on the socket, including those excluded from export |
| agent.tcp.connect_ns | Duration of successful synchronous connect |
| agent.tcp.connect_observed_ns | Time from start of asynchronous connect to successful SO_ERROR check by application upon presence of connected peer |
| agent.tcp.connect_to_first_io_ns | Time from start of asynchronous connect to first successful data transmission |

TCP attributes are recorded only for the first request. For non-blocking connections, upper bounds including scheduling delays are available. The agent does not perform its own SO_ERROR reading, which would clear the status. A failed connection before the first HTTP request is counted in connect.errors. An HTTP operation is not created in this case. For exchange errors, the following are considered: connection_reset, connection_refused, connection_aborted, broken_pipe, network_unreachable, host_unreachable, read_timeout, and write_timeout. Here, timeout means ETIMEDOUT on the corresponding operation. EAGAIN and EINTR do not terminate the request. The timer resolution within Tokio can be visible only as a closure. Upon parser stop, uncompleted operations receive protocol_error. This category also includes unsupported HTTP variants.

### Snapshot reading

Each stderr entry with `"type":"metrics"` and `unix_ms` reports cumulative values since process startup. The agent counts HTTP metrics before sampling and does not use URLs as keys. Excluded paths and unrecognized messages do not contribute to the request count. Histograms contain count, sum, and counts. The bounds_ns and bounds_bytes arrays specify inclusive upper bounds. The last bucket has no upper bound. Bucket counts are independent. A snapshot of multiple atomic counters can include operations that finish while the agent reads the counters.

- http.server and http.client contain active_requests, open_connections, errors, dropped, and histograms of duration, first-byte time, request and response body sizes, and connection observation time. In errors, SERVER includes 5xx errors, CLIENT includes 4xx and 5xx errors. Explicit communication failures are counted as errors for both roles. dropped is counted separately. Open connections are considered from TCP registration until observation ends. This is not the size of the Reqwest request pool.
- agent contains the current volume and peak fields in bytes, number of limit trigger events, tracked, parse_stops, sampled_out, created, queue_size, queue_capacity, queue_lost, exported, export_failed, and write_errors. export_cpu_ns shows the accumulated CPU time of the export thread, excluding application threads. To estimate the kernel share, divide the difference between two values by the interval in nanoseconds.

On export error, the pending batch is skipped and a 10 ms pause is introduced before the next attempt. Stalled stderr and metrics are held. Normal output provides limited time for already completed spans and final snapshot with final=true when metrics are enabled. Logging queue operates independently. There is no guaranteed reset on signal, _exit, crash, or timeout. Field limits do not include queued structures, parser local buffers, stack, regex, or process memory. There is no hard limit on CPU or RSS.

### HTTP sensor configuration

[Extended example](http.json) shows configurations for both roles. The path to it is specified via `RUST_AGENT_CONFIG`. The value `true` retains previous settings. The object must include `"enabled": true`. Constraints are validated upon loading. An error in one sensor disables data collection for the entire process.

| Sensor field | Data collected |
|---|---|
| request_headers and response_headers | Up to 16 header names in each direction, case-insensitive. An empty list disables collection of headers in that direction |
| mask_headers | Up to 16 header names from allowed lists. Values are replaced with [REDACTED] before being sent to the queue |
| max_values and max_value_bytes | Up to 4 values per name and 256 bytes per value. Values exceeding the limit are dropped |
| query_keys | Up to 16 names of length 1–64 ASCII letters, digits, hyphens, or underscores. Exact match without URL decoding. Only names appear in url.query with [REDACTED] |
| exclude_paths | Up to 128 exact paths after normalization, without query. Excluded operations occupy a slot in the HTTP response queue |
| url_normalization | Disabled by default. When enabled, rules and segment replacements are applied |

Host is used for address. Traceparent and tracestate are needed for parsing incoming context SERVER. These fields are not exported as original headers. Cookie, Set-Cookie, Authorization, Proxy-Authorization, API-Key, X-API-Key, X-Auth-Token, X-Access-Token, and Baggage are excluded regardless of the list. User-Agent provides user_agent.original only with explicit permission. For all other headers, assess the risk of data exposure before inclusion.

Rules are checked in the specified order. The first match of pattern against the original path replaces the entire path with the literal replacement, without group substitution. Use anchors ^ and $. Up to 32 rules per sensor, replacement starts with /, maximum 256 bytes. In case of no match, UUIDs, 10- or 13-digit numbers, other numbers, and hexadecimal strings of 32 characters are substituted. These heuristics are applied separately and may incorrectly classify IDs. Normalization is applied before export of url.path and url.full. In url.full, curly braces may be URL-encoded. Original query and body data are not preserved in the queue.

For SERVER, the span name includes the normalized path. Only the matching rule provides the http.route from the configuration. This is not Axum routing. The max_routes limit (256 by default, up to 4096) applies to different paths in SERVER names during exporter lifetime. Further new paths and paths longer than 256 bytes receive a name in the form GET {other}. This limit does not apply to the actual URLs.

### Logs

`RUST_AGENT_LOGGING=http_server,http_client,exporter` overrides components; an empty string disables diagnostics. `RUST_AGENT_LOG_OUTPUT=stderr` overrides the output field. These variables apply only to diagnostics. JSON with span still goes to stderr when sensors are enabled. When stderr is selected for logs, the consumer must distinguish diagnostic strings from JSON.

The format contains Unix time in microseconds, component, event, value, and duration_us. For registered, request, excluded, sampled_out, and unsupported events, the value is the file descriptor number; for response, it is the HTTP status code; for dropped and unexpected_eof, it is 0. For the exporter, the queue_lost event shows the accumulated number of queue drops on powers of two. Headers, paths, and bodies are not displayed in diagnostics.

Upon startup, one stream reads 1024 lines from the queue. When the queue overflows, new diagnostics are skipped. The first file is opened for appending, and subsequent files use suffixes .1, .2, .3 in a cyclic manner under the default limit. After a restart, the cycle restarts from .1. Suffixes are reserved for rotation; the content of previous files is deleted upon transition to a new file. Reducing the limit does not remove files from previous configurations. On error during opening, locking, or writing, the diagnostic stream is stopped. Use a separate path for each process.

## Observation area

After activation, the agent examines all available TCP connections of the process, including external addresses. Before activation, verify application paths for the presence of personal data and tokens. By default, path segments are preserved. Query and body values are not exported. The default policy allows Content-Type and Content-Length. Values of allowed headers and Host may come from untrusted clients.

## What happens in the process

- accept4 and connect register TCP sockets. 256 sections of the table distribute descriptors across locks. For fd up to 255, a direct slot is allocated in each section. SO_COOKIE verifies that the fd still refers to this connection. There is no fixed limit on the fd number.
- recv, send, and writev account for successfully transmitted bytes. For each exchange, the timestamp of the first fragment is recorded. Headers are collected until CRLF CRLF, then parsed by httparse and the core checks context and forms attributes. The temporary header buffer may contain secrets until parsing is complete.
- Measurement ends after the last body fragment or EOF for responses without explicit length. For HEAD, 204, and 304 responses, headers are sufficient. For CLIENT, premature EOF results in unexpected_eof. Closing with an uncompleted operation results in dropped. For SERVER, successful closure after body transmission to EOF completes the response. This is socket observation time, including body transmission.
- http.request.size and http.response.size count HTTP bytes including headers, chunked trailer bytes, and intermediate responses. Body.size attributes count only useful bytes, excluding chunked delimiters, before Content-Encoding decompression. Partial data may occur on failure.
- On the first exchange, the agent records the addresses and ports of both TCP endpoints. On the server, client.address identifies the nearest peer. The agent ignores Forwarded and X-Forwarded-For.
- To the queue (by default 2048 slots), the path without query, method, timestamp, result, and selected header fields are transmitted. When the queue is full, new entries are lost. Context, attributes, ID, and JSON form the agent-export stream. It combines up to four available entries into one entry in stderr. The timestamp in the queue is excluded from the span. Upon process termination, remaining entries in the queue may be lost.

## Profiling

After `sh sensors/capture/preload/run.sh` execute `sh sensors/capture/preload/perf.sh`. Docker is required. The script grants CAP_PERFMON only to the profiling container. The privilege applies to processes running inside it. Host settings and the default seccomp profile are preserved. When emulating amd64 on ARM64, JIT and [unknown] addresses may dominate in report.txt. Verify function names before analyzing Rust stack traces.

In `target/sessions` a separate directory will be created for six runs, each consisting of 6000 requests. Only the test process A is profiled. In each directory, sched.json contains deltas for CPU time, scheduler wait time, and execution interval counts for threads observed at the end of the measurement. Page faults of the process are also considered. Linux perf attempts to record cpu-clock:u at 99 GHz and DWARF stacks. When available events are present, perf.data and report.txt are generated. If the kernel fails, the cause is logged in perf.log. An empty perf.data contains no profile. Stack data may include values from application memory. Do not publish them together with the report. Measurements taken with the profiler are separated from benchmarking.

## Operating boundaries

HTTP/1.1 with origin-form and one Host. Up to 16 KiB and 96 header fields per block. Supports Content-Length, chunked, response body until connection closure, Expect with 100 Continue, intermediate 1xx responses, keep-alive, and up to 32 pipelined requests per connection. Upon receiving 101, the response is registered and parsing is terminated. When a premature final response is received before the end of the load, the agent stops monitoring after that response. No CONNECT, tunnels, other Transfer-Encoding, HTTP/2, or TLS. Ambiguous lengths and exceeding limits cause monitoring to stop. On parsing error, the agent stops monitoring the socket. System calls bypassing intercepted functions, dup, and simultaneous access to the same socket from different threads may result in missed events. Duration and URL at the network level differ from values in the application middleware. url.full is constructed from Host and path.

The output is separated from request processing. Parsing, memory allocation, and section lock waiting remain in the application flow. Handlers are not async-signal-safe. Fork after startup of threads, library unload, prolonged memory consumption, and recovery after stderr write errors have not been verified. Real load testing is required before deployment to verify these limitations.

Detailed results in [Stage 2 Report](../../../docs/http-stage2.md).

[Re-run benchmark and thread analysis](results/README.md)

## Verification of stages 2.5–2.7

[Results from the test setup](results/http27.txt) were obtained through `sh sensors/capture/preload/run.sh`. 36 Rust tests were verified. Separately, [wire.py](wire.py) loads the same agent into a process with two TCP sockets and configurations from [http.json](http.json). Transmission of request bodies in chunks, chunked transfer, exclusion of the middle request in a chain of three, rules for both roles, sizes, addresses, and masking are tested.

The benchmark uses [agent.json](agent.json) with full sampling, normalization disabled, and diagnostic logging off. It runs Linux amd64 on ARM64 via Docker. Each of six paired runs uses 3000 requests, 20 warm-up requests, and a concurrency level of 10. The external client's median percentiles include reading the response body. The internal duration_ns metric now includes the response body, which changes how to interpret it.

| Metric | Control | Full sampling |
|---|---:|---:|
| p50, ms | 0.942 | 1.011 |
| p95, ms | 1.213 | 1.296 |
| p99, ms | 1.467 | 1.516 |
| CPU process, ms | 335 | 450 |
| Peak RSS, KiB | 11054 | 13842 |

CPU usage increased by 34.3%, p95 by 6.8%, peak RSS is higher by 2788 KiB. Targets of 5% and 3% remain open. In [a separate run](results/http27.json) through `sh sensors/capture/preload/perf.sh` with 6000 inputs and 20 warm-up registrations, 18060 records were recorded with full sampling and 1767 with 10% sampling. schedstat exporter took 157.0 and 28.4 ms respectively. Total stream CPU time increased by approximately 201 ms compared to control with full sampling, about 78% of the increase attributable to the exporter. This is a single run. The kernel failed to open perf_event_open, stack traces are missing. On native amd64, measurements need to be repeated and the cost of user-space rules needs to be separately evaluated. SHA-256 of the verified library: `89664d4fc97920a69dfd3bfc2a058fd0316408ba32bb41da9ace39d1e87ebe24`.

## Check of stages 2.8–2.10

December 13, 2026. Linux amd64 under emulation on ARM64. The [log](results/runtime.txt) comes from `sh sensors/capture/preload/run.sh`. All 39 Rust tests and checks for six application variants passed. A separate [runtime_test.py](runtime_test.py) checks metrics at 0% and 100% sampling, preservation of the application's SO_ERROR, connection limits, a one-byte field capacity limit, periodic snapshots, and normal exit when stderr is blocked. With span export disabled, the agent counted all 100 SERVER and 200 CLIENT spans for 100 incoming requests.

Six pairs of release runs, 20 heating inputs and 3000 measurements in batches of 10. Medians of percentiles from external client. Full sampling with agent.json configurations; periodic snapshots disabled.

| Metric | Control | Full sampling |
|---|---:|---:|
| p50, ms | 0.893 | 0.976 |
| p95, ms | 1.104 | 1.205 |
| p99, ms | 1.381 | 1.356 |
| CPU process, ms | 320 | 450 |
| Peak RSS, KiB | 11044 | 14262 |

The p95 improvement amounted to 9.2%, with CPU usage at 40.6% and RSS at 3218 KiB. Targets of 3% and 5% have not yet been reached. P99 fluctuations do not indicate acceleration. The CPU difference is approximately 43 µs per incoming request with two outgoing requests.

In [separate sessions](results/runtime.json), after 20 warm-up requests, 6000 requests were sent. Counters and span counts include the warm-up phase; CPU measurements were taken after that phase. Sampling intervals in the last two modes are 250 ms.

| Mode | Span | CPU process, ms | CPU exporter by schedstat, ms |
|---|---:|---:|---:|
| Control | 0 | 640 | — |
| Full sampling | 18060 | 880 | 182 |
| Sample 10% | 1747 | 690 | 29 |
| Only metrics | 0 | 650 | less than 1 |
| Metrics and sample 10% | 1820 | 720 | 35 |

In both modes with metrics, 6020 SERVER and 12040 CLIENT are accounted for, 6020 client-side errors and 20 observed asynchronous connections. Queue drops were not recorded. In full mode, the exporter explains approximately three-fourths of the CPU difference across threads. These are single runs; the CPU impact in the metrics-only mode is comparable to a 10 ms counter step. The kernel rejected perf_event_open, so attribution of costs to individual functions remains open. Native amd64 and long-term stress testing are needed.

SHA-256 hash of the library `11bb81e586ecc87f8a4fc891c8ff2413c61c348251c5f01d83fcb47abd629874`.

## Step 3.1. TLS and export costs

[HTTPS Matrix and measurement boundaries](../../../experiments/tls/README.md) and [example configuration](tls.json). TLS is disabled by default.

The application flow uses try_send. If all 2048 queue slots are occupied under standard settings, the agent increments queue_lost and discards the entry. The agent-export thread retrieves up to four ready events, constructs records, serializes them into a shared buffer, and calls write_all to stderr. A slow consumer may halt this flow. The queue protects the application from waiting for free space, but socket handling and connection table locking remain within the application thread. The exporter competes with it for CPU.

For diagnostics, set `runtime.profile_export=true` and give `runtime.metrics_interval_ms` a positive value. Detailed profiling is off by default. In each snapshot, `agent.export_cpu_ns` measures thread CPU time and `agent.export_profile` contains cumulative values. To calculate the share for an interval, divide the change in each CPU counter by the change in export_cpu_ns.

| Field | What is included |
| --- | --- |
| build_cpu_ns | Time for receiving the next package event, creating the record, and its attributes |
| json_cpu_ns | Buffer serialization |
| drop_cpu_ns | Record deallocation |
| write_cpu_ns | CPU for package output and associated accounting |
| writes, write_wall_ns | Number of write_all calls for packets and their total time including wait time |

Measurements include the cost of reading hours. The sum of phases does not cover the entire flow cycle. A write_all call may involve multiple system calls. See [measurement breakdown](results/stage3.md).

## Stage 3.2. Direct serialization of HTTP fields

The exporter writes timing, sizes, and addresses directly into a shared JSON buffer. The key order has changed. Core attributes remain in BTreeMap. Header tables are reused separately for each role. [Comparison results with 97e45ef](results/export32.md).

## Long-term CPU profile

After `sh sensors/capture/preload/run.sh` execute `sh sensors/capture/preload/perf.sh --long` in the project root. Each of the six modes involves 60,000 requests and 20 warm-up iterations. The perf frequency is 499 kHz. Open flame.html in the session's printed directory. The chart runs locally. Switch modes, select a stream or function by clicking, and search for a substring in the name. Narrow blocks may become visible after expanding the parent. Orange indicates the agent library, green — the test binary. In each mode directory, hotspots.json contains the top positions from self and including samples. See [ARM64 analysis](results/arm64-long.md).

[Header parsing comparison: block vs byte-by-byte](results/arm64-headers.md)

## Connection table diagnosis

After `sh sensors/capture/preload/run.sh` execute `sh sensors/capture/preload/io-profile.sh`. Inside Docker a separate library with Cargo feature `io-profile` is built in /target/io-profile. The test setup runs three series of 6000 requests with 100%, 10%, and 0% sampling. Snapshots include warm-up and use cumulative counters from agent.io_profile.

* cookie measures SO_COOKIE reads, address measures getsockname and getpeername.
* lock measures acquisition of lock without holding time. In the diagnostic setup, try_lock is performed first. The contended counter accounts for WouldBlock.
* calls shows the number of operations, wall_ns — total time measured by monotonic clocks across all threads. Includes overhead from measurement and thread preemption.

For CPU comparison, use regular builds without io-profile. Diagnostics and atomic counters are absent in them. See details in [ARM64 results](results/arm64-io.md).

## Diagnosing allocations

After `sh sensors/capture/preload/run.sh` execute `sh sensors/capture/preload/alloc-profile.sh`. The Docker script builds a separate library with Cargo feature `alloc-profile` into /target/alloc-profile. A regular build does not include allocators' counters.

Three series of 6000 requests with 20 preheating sensors show accumulative counters at 100%, 10%, and 0% sampling rates. In the agent.alloc_profile array, the calls and bytes arrays contain the number of successful operations and requested byte volume in order of phases—miscellaneous, socket handlers, record assembly, JSON. A successful realloc is counted as one request for a full new size. The live field shows the total size of Rust allocations not yet freed across all threads. Snapshots of counters under active load are not atomic as a group. Allocations of the application itself, internal libc buffers, and system allocator overhead are not included here.

Then one process handles 600,000 requests with full sampling. Every 10,000 requests, the test setup waits for export and records live VmRSS of the process, the number of tracked sockets, and sent spans. Data and comparisons with the previous version are provided in [report](results/arm64-memory.md).

## HTTPS via local TLS proxy

The [sample configuration](https-proxy.json) is for applications that already receive HTTP/1.1 after a proxy terminates TLS or send HTTP/1.1 to a proxy for outbound TLS. The agent neither starts a proxy nor changes routing. Each sensor's `https_proxy_endpoints` list is empty by default. It accepts up to 32 exact loopback addresses with nonzero ports. A malformed address invalidates the configuration.

| Sensor | Address to specify | Example |
|---|---|---|
| http_server | Local application address to which the proxy forwards requests | 127.0.0.1:8080 |
| http_client | Proxy address to which the application sends requests | 127.0.0.1:9080 |

Use designated ports exclusively for HTTPS traffic. The agent verifies address matching and loopback address of the neighbor. The HTTPS property is set by the operator. The agent does not verify the presence of TLS on the proxy side. A request from another local process on the same port will also receive this label. The Forwarded and X-Forwarded-Proto headers themselves do not alter the scheme.

When a match is established, `url.scheme=https` and `agent.https.source=configured_loopback_proxy` are set. For CLIENT, the url.full field is constructed from Host and path. The proxy must preserve the original Host, path, and incoming traceparent for correct attribution. Socket addresses, sizes, timings, and HTTP version relate to the observed HTTP/1.1 segment. For direct TLS within the application, see the [verification matrix](../../../experiments/tls/README.md).

## Direct HTTPS and ALPN

When `sensors.tls=true` and positive `runtime.metrics_interval_ms` observe `tls.client.server_hello_alpn` and `tls.server.server_hello_alpn` (in JSON role keys, contain a dot). For TLS 1.3 in a special build with dynamic libssl, observe `openssl_alpn` within the corresponding role. These data describe the connection protocol. [TLS direct checks and precision boundaries](../../../experiments/tls/README.md).

## Tower events for direct HTTPS

If the application already emits Tower TraceLayer JSON events, a separate [tower-events adapter](../../http/tower-events/README.md) transforms these events into HTTP/1.1 and HTTP/2 spans. [Test setup](../../../experiments/http-events/README.md) verifies event and no-event modes. The LD_PRELOAD itself does not inject TraceLayer into the final application.
