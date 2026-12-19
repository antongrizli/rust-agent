# rust-agent-run • standalone execution

[Sensor map and decoder addition order](../../sensors/README.md)

Starts the application under observation without modifying its binary. Docker build: `sh core/agent-runner/build.sh` → `target/linux-arm64/rust-agent-run`.

```sh
rust-agent-run [--config FILE] [--role server|client] [--service NAME] [--spans-out FILE] \
    [--meta-out FILE] [--mode auto|preload|tower|ebpf] \
    [--exporter jsonl|otlp|oneagent] [--otlp-endpoint URL] \
    [--batch-size N] [--flush-ms MS] [--inject-w3c] -- <binary> [args...]
```

Injection occurs upon application restart via `LD_PRELOAD` (without kernel privileges and without live attach by PID). Spans are continuously exported in batches through [span-export](../span-export/README.md) (`jsonl`, `otlp` HTTP `/v1/traces`, `oneagent` SDK adapter). The `--inject-w3c` flag enables active injection of outgoing W3C `traceparent` on `SSL_write`/`SSL_write_ex`. Fixed architecture: [docs/architecture.md](../../ARCHITECTURE.md).

By default, the runner sends up to 256 spans per OTLP request and up to 32 spans per batch for JSONL and OneAgent. The flush interval is 200 ms. An explicit `--batch-size` value takes precedence over `OTEL_BSP_MAX_EXPORT_BATCH_SIZE` and `exporter.batch.max_batch_size` in JSON. If the collector limits request size, set a smaller batch.

For OTLP traces, the runner buffers up to 10 MiB of serialized packages in memory. The value is set in bytes via `exporter.batch.otlp_buffer_bytes` in JSON or `RUST_AGENT_OTLP_BUFFER_BYTES` in the environment. The environment variable takes precedence. A value of `0` disables the additional buffer. The input queue still holds up to 2,048 spans by default. During prolonged collector overload, it may overflow. Monitor `export_stats.dropped` and `export_stats.errors` in `--meta-out`.

The following files should be placed nearby: `sensor-probe`, `tower-events`, `librust_agent_preload.so`, `libagent_openssl.so`, and for `rustls`: `ring-uprobe` and `ring_uprobe.bpf.o` (from the directory specified by `RUST_AGENT_BIN_DIR`; libraries can be set via `RUST_AGENT_PRELOAD_LIB` and `RUST_AGENT_OPENSSL_LIB`). For eBPF, `bpftrace` or `ring-uprobe`, tracefs, and root privileges are required (in Docker: `--privileged --pid=host`).

Auto rules: dynamic binary with libc I/O → `ld_preload`; marker `tower_http::trace::on_response` → `tower_events` (stderr parsing, spans are preserved); dynamic `libssl` + eBPF → `ebpf_openssl` (uprobes, spans for HTTP/1.1 and HTTP/2); signatures `ring` AES-GCM + `ring-uprobe` → `ebpf_rustls_ring` (uprobes by offset, HTTP/1.1 and HTTP/2 with HPACK, works on stripped and static-crt binaries); static without signatures + eBPF → `ebpf_tcp` (connection counters). For eBPF, the process starts paused, probes are attached, then SIGCONT is sent. Result (strategies, limitations, counters) — one JSON string in `--meta-out` or stderr. Spans are written to `--spans-out` (default: rust-agent-spans.jsonl). Captured open text remains in memory; only method, path without query, status, duration, and trace ID are exported.

### Parent check during HTTP/1 keep-alive

In supported builds of Hyper, the connection task may outlive the original request. For each new request, the sensor retrieves the parent from a Tokio queue notification. If notifications are insufficient, the sensor checks which task is awaiting a response via a one-shot channel. For this check, it uses `process_vm_readv` only within the instrumented process. On read failure or ambiguous result, the client may remain without a parent. The sensor does not carry the creator context of the recognized connection across the entire pool.

The choice of this logic depends on markers and structure placement in the binary. Supported profiles include Tokio 1.54.2 with Hyper 1.13.1 and Tokio 1.54.1 with Hyper 1.12.0. For other profiles, standard task correlation is retained, and link accuracy through the pool is not guaranteed. HTTP/2 is not included in this check.

After building the release bundle, run `sh scripts/test-http1-pool.sh`. The test uses Docker without network and a local dependency cache `experiments/tokio-preload`. It sends 2,000 requests through a shared Reqwest client and verifies for each CLIENT the trace and parent identifiers, as well as the start time of the request. For another build, specify the absolute path in `RUST_AGENT_TEST_BUNDLE`.

## Sensor settings

Use `RUST_AGENT_SENSORS='enable:http_server,grpc_client,kafka_producer;disable:http_client,grpc_server,kafka_consumer,mqtt,dns'` without a config file. The `http` alias controls both client and server. Later clauses override earlier ones, and individual environment variables override the list. See the [sensor reference](../../docs/site/sensors.md).

For optional JSON configuration, use the `sensors` section of `rust-agent.json`. Copy the [complete template](../../deploy/rust-agent.example.json) and set values for your application. For backward compatibility, the runner uses default values for omitted fields. Command-line arguments take precedence over environment variables, and environment variables override the file.

For each logical switch in JSON use `true` or `false` without quotes. The short name `native_otel` and full name `RUST_AGENT_NATIVE_OTEL` are equivalent. Specify one of them. The full name is formed from the prefix `RUST_AGENT_` and the field name in uppercase. This rule also applies to environment variables, for example `RUST_AGENT_NATIVE_OTEL=true` and `RUST_AGENT_NATIVE_OTEL=false`. For the environment, both `1` and `0` are supported.

| Group | Fields in `sensors` |
|---|---|
| Context | `native_otel`, `traceparent_extract`, `traceparent_inject`, `tokio_corr` |
| HTTP and encryption | `http_server`, `http_client`, `http_plain`, `tls_rustls`, `tls_openssl`, `quic`, `grpc`, `websocket`, `dns` |
| Databases and caching | `postgres`, `mysql`, `mongodb`, `cql`, `tds`, `sqlite`, `lmdb`, `redis`, `memcached` |
| Messaging | `nats`, `kafka`, `rabbitmq`, `mqtt` |
| Anomalies | `lock_contention`, `long_poll`, `blocking_fsync`, `large_alloc`, `rust_panic` |
| Collection and export | `static_memfd`, `tower_events`, `metrics`, `crash_flush` |

The `tokio_corr` field also accepts `"auto"`, `"on"`, and `"off"`. The `mode`, `http3_fallback_wait_ms`, and `signatures_file` fields define the startup mode, fallback wait time, and path to signature file. The switch enables tracing when a suitable sensor is present in the selected mode.

### Native OpenTelemetry context (experimental mode)

By default, `native_otel` is disabled. For `kube-rs/controller-rs` 0.16.1 with the `telemetry` feature, modify the following fields inside the `sensors` full template.

```json
{
  "native_otel": true,
  "tokio_corr": "auto",
  "lock_contention": true,
  "traceparent_inject": false
}
```

Set the `exporter.otlp.traces_endpoint` to the address `http://jaeger:4318/v1/traces`. The controller exporter address is set separately.

```sh
OPENTELEMETRY_ENDPOINT_URL=http://jaeger:4317 \
  rust-agent-run --config ./rust-agent.json -- /controller
```

With `lock_contention` enabled, the runner can load the runtime sensor even
without Tokio. The sensor saves the active context when a mutex wait begins.
The `lock.contention` span inherits its trace ID, parent span ID and sampling
flag. Unowned waits remain visible. Futex operation, state and available stack
markers help distinguish mutex contention from scheduler parking.

For blocking HTTP/1, enable `http_plain` and `http_server` and leave
`tokio_corr` in `auto` to correlate a single parked worker. The metadata
fields `runtime_preload` and `worker_dispatch` report these selections
independently of Tokio task hooks. See the [worker measurements](../../compatibility/MATRIX.md#worker-and-storage-checks)
and [handoff limits](../../compatibility/README.md#additional-platform-and-worker-measurements).

Use jointly updated `sensor-probe`, `libtokio_corr.so`, and `rust-agent-run`. Tested on Linux with glibc, Rust 1.100.1, and OpenTelemetry 0.33.1. Tested on ARM64 with both debug and release builds, on x86_64 with release build after strip without symbol file. HTTP/1 transmission via pool was verified with Tokio 1.54.2 and Hyper 1.13.1. Rust does not guarantee build stability. Retesting is required for a different compiler, feature set, request body type, or optimization mode.

The sensor reads span identifiers and sampling flags from the SDK's context. Upon sending through the pool, it retains the response channel owner and locates the same channel in the Hyper task. In the absence of a clear owner, the agent sends the request without native binding. SDK export and its timestamp for matching are not used. SDK batch sending parameters do not need to be changed.

In this mode, the SDK manages W3C headers, agent injection is disabled. The agent skips OTLP/gRPC export calls and does not create a client-side span when both the incoming `traceparent` trace ID and parent span ID match the active context or when the parent's sampled flag is unset. For Actix Web and awc, a client span may be passed in the header while a server-side span is active. In this case, the preload sensor passes along with the SDK context a temporary request ID restored from the Tokio task. The agent uses this ID to select the corresponding request, even if multiple requests share the same trace ID and parent, or if the SDK created a new trace without an incoming `traceparent`. To suppress both copies, the outgoing `traceparent` must point to a different span within the same trace as the active SDK span. If the request ID has expired, the agent retains the spans. If the sensor did not pass the request ID at all, matching is possible only for a single open request.
With a suitable incoming `traceparent`. Update `libtls_preload.so`, `libtokio_corr.so`, and `rust-agent-run` together.

In native OTel mode, the OTLP/HTTP filter excludes outgoing POST requests to `/v1/traces`, `/v1/metrics`, and `/v1/logs` with Content-Type `application/x-protobuf` or `application/json` for HTTP/1 and HTTP/2. The filter does not inspect the body content. When using the same endpoints and data types for regular API calls, their outgoing POST requests will also be excluded. Incoming requests to these endpoints are not affected by the exporter filter.

If the SDK created a client span without a header, it is impossible to definitively determine a duplicate using this method. Matching by name or URL does not apply.

## Native OTel after stripping

### Prebuilt binary without symbols

For supported release builds, simply enable `sensors.native_otel` and leave `sensors.tokio_corr` in `"auto"` mode. Use the full JSON configuration from the example above. No recompilation of the application is required. If no symbol table and build ID file are available, the agent automatically checks the machine code. The GNU build ID is not required for this check. Exact version numbers are not required when locating source paths for OpenTelemetry, Tokio, and parking_lot. Instruction checks, TLS boundaries, and context structure are preserved. The mere presence of a path does not confirm compatibility with another ABI.

In Shipping from OpenTelemetry Demo (commit `0c682831`, Linux ARM64, Tokio 1.54.1, OpenTelemetry 0.33.1) regular and fully stripped release builds were verified. In each run, 20 requests with a local stub Quote were made, including 500 responses. Eight requests lacked `traceparent`. In two groups of six concurrent requests, the first group had matching trace IDs, and the second group had matching parent IDs. In both builds, Jaeger showed 20 native server spans and one child client span per request.

Trace detection without application execution can be verified using the command

```sh
RUST_AGENT_NATIVE_OTEL=true sensor-probe /controller | jq '.elf.hook_sources'
```

The value `aarch64_release` or `x86_64_release` in the `otel_tls` field means that at least two calls to the SDK's thread context point to the same region within PT_TLS and one initialization function. When discrepancies are detected, the agent disables native binding. Separate checks for Tokio's poll function and the futex call site for waiting on Condvar are performed. Enabling these checks does not require sending the application or symbols to external services.

On x86_64, the agent checks the signed offset relative to FS and the PT_TLS block boundary, taking into account alignment. To exclude thread parking, exact return locations from futex in parking_lot and std::thread are verified. If a mismatch occurs, the filter for this location is disabled.

### Verified builds of controller-rs

Jaeger v2 for Linux glibc coverage includes 12 builds [kube-rs/controller-rs](https://github.com/kube-rs/controller-rs/tree/f15e4bdeef3c067314323fdf00dfab1dc916aebe) 0.16.1 with the `telemetry` feature, OpenTelemetry 0.33.1, Tokio 1.54.2, Hyper 1.13.1, and parking_lot 0.12.5. In each case, `strip --strip-all` was used without an external symbol file. x86_64 builds were run via Rosetta on ARM64.

| Rust | Linux ARM64 | Linux x86_64 |
|---|---|---|
| 1.99.1 | release, ThinLTO, fat LTO | release, ThinLTO, fat LTO |
| 1.100.1 | release, ThinLTO, fat LTO | release, ThinLTO, fat LTO |

In the `release` column, it means default Cargo settings. To reverify, execute the commands in the controller-rs directory for each compiler and each target architecture. Example for ThinLTO with native toolchain.

```sh
CARGO_PROFILE_RELEASE_LTO=thin CARGO_PROFILE_RELEASE_STRIP=none \
  cargo +1.99.1 build --locked --release --features telemetry --bin controller
strip --strip-all -o controller.stripped target/release/controller
RUST_AGENT_NATIVE_OTEL=true sensor-probe ./controller.stripped \
  | jq '.elf | {has_symtab, has_debug_info, source: .hook_sources.otel_tls, slot: .hook_vaddrs.otel_tls}'
```

For fat LTO set `CARGO_PROFILE_RELEASE_LTO=fat`, for regular builds unset the variable. Verify the offset against the TLS symbol `CURRENT_CONTEXT` specifically for this build. After startup, verify the trace ID and immediate parent span ID of each PATCH and POST request against the native `reconcile` of the relevant object. Successful detection of TLS by itself does not verify context propagation through connection pools.

Changes to dependency versions, compiler flags, and removal of source paths may affect recognition. With a source artifact available, you can preserve a compact symbol file prior to strip.

### Linux musl and native OTel

We tested four builds of controller-rs 0.16.1 with Rust 1.100.1, `--release --features telemetry`, and the default LTO settings. After running `strip --strip-all`, we left the symbol files out of both the container and the VM. For each build, we checked a single run and concurrent processing of six objects in Jaeger. In all four cases, 42 of 42 records mapped to the expected 35 native `reconcile` operations.

| Target platform | Dynamic musl | Static musl |
|---|---|---|
| `aarch64-unknown-linux-musl` | Linux ARM64 | Linux ARM64 |
| `x86_64-unknown-linux-musl` | Rosetta | Linux x86_64 in QEMU |

Use consistent versions of `sensor-probe`, `rust-agent-run`, and sensors. In full JSON, set `sensors.native_otel: true`, `tokio_corr: "auto"`, and `tls_rustls: true`. For dynamic musl, libraries from the `musl/` directory are required. For static musl, additionally require `static_memfd: true`, `static-sensor.bin`, and support for Linux memfd, execveat, and seccomp. In the Rosetta local environment, launching a static x86_64 via memfd resulted in error EINVAL. A full VM was used for verification.

For static linking, the agent additionally checks transitions to the Rust system allocator. In the probe output, expect `otel_alloc_shim`, `otel_alloc`, `otel_dealloc`, and `otel_tp` together with `otel_tls`. The sensor works with a copy of the ELF in memory. Upon transmission via Hyper, it verifies the response channel and request owner. For reading context, a privileged `process_vm_readv` is required for the own process. Other allocators, versions, and LTO for musl were not tested.

### Symbol file preparation in CI

For Linux with glibc, prepare the release prior to symbol table removal. In the example for x86_64, replace `linux-arm64` with `linux-amd64`. The script runs on Linux with GNU binutils and coreutils. In the `AGENT_REPO` variable, specify the absolute path to the agent repository. Example for controller-rs from the root of its project (the `image-root` directory must be new).

```sh
CARGO_PROFILE_RELEASE_STRIP=none cargo build --locked --release --features telemetry --bin controller
SENSOR_PROBE="$AGENT_REPO/target/linux-arm64/sensor-probe" \
  sh "$AGENT_REPO/scripts/package-native-otel.sh" target/release/controller image-root
```

Copy the contents of `image-root/` to the root of the image. The script creates `/usr/bin/controller` and `/usr/lib/debug/.build-id/xx/<rest-of-ID>.debug`. Enable `sensors.native_otel` and `sensors.lock_contention` in the full JSON file. When running `rust-agent-run --config /agent/rust-agent.json -- /usr/bin/controller`, the agent automatically locates the file by GNU build ID. The binutils are not needed inside the container.

If strip is already performing CI, add before it `sensor-probe target/release/controller --emit-companion staging/usr/lib/debug`. For another directory set `RUST_AGENT_DEBUG_ROOT` at the level above `.build-id`. Use the trusted directory only for reading. Build ID verification confirms build correspondence but not file integrity. An explicit path `RUST_AGENT_BROKER_SYMBOLS` takes priority for native OTel.

The generator preserves OTel context symbols, Tokio poll function symbols, and recognized Condvar wait expectations. It revalidates addresses prior to publication. If OTel or poll symbols are unavailable, the package build fails. In the absence of Condvar symbols, false wait events may occur. A symbol table prior to strip is required for generating the symbol file itself.

## OpenAI Responses and existing GenAI traces

For HTTP/1 POST requests to `/chat/completions`, the agent emits a
`chat <model>` child of the HTTP span. It handles JSON and streaming SSE,
joins tool argument fragments by choice and tool index, and reads usage
through `[DONE]`, including a separate usage chunk after the finish reason.
TTFT measures the first nonempty text delta and is absent on tool-only turns.
The Linux ARM64 integration test `sh experiments/goose/run.sh` uses the
release Goose CLI, a local HTTP model fixture and an isolated Jaeger.
It checks the actual shell exit code independently of the CLI exit code.

The launcher recognizes positional prompts in Tokio/reqwest binaries with
`/chat/completions`, `tool_calls` and `no-stream` markers. Server flags such
as `--serve` exclude this heuristic. Static CLI mode uses supported musl
socket wrappers and skips the agent's seccomp trap so children can run.

For HTTP/1 gateways without task or wire context, the runner can link a
forwarded Chat Completions POST to a unique pending server request. It
compares process-local keyed hashes of ordered user and tool text and tool
call IDs, allowing model renaming and extra system messages. It buffers up
to 16 KiB per JSON body. Ambiguous matches, incomplete JSON and multimodal
content do not supply a parent. The client span records
`agent.correlation.source=chat_messages`. Neither hash nor text is exported.

The HTTP/1 client decoder also tracks POST requests to paths ending in
`/responses` and GET upgrades to WebSocket on the same paths. This also covers
OpenAI-compatible gateways. The provider label describes the protocol.
With the HTTP client, WebSocket and OpenAI sensors enabled, each observed
generation gets a CLIENT span under its HTTP request or upgrade. Several
sequential generations may share one WebSocket. The regular frame spans stay
under the handshake. A recognized `generate: false` warmup is skipped.

| Attribute | Meaning |
| --- | --- |
| `gen_ai.request.model`, `gen_ai.response.model` | Requested and reported model names, independently observed |
| `gen_ai.usage.input_tokens`, `gen_ai.usage.output_tokens`, `gen_ai.usage.total_tokens` | Usage from the response. When total is absent, the runner adds input and output if both are known |
| `gen_ai.usage.cache_read.input_tokens`, `gen_ai.usage.reasoning.output_tokens` | Breakdown when available. These are already included in usage |
| `gen_ai.response.time_to_first_token`, `agent.gen_ai.ttft_ms` | Seconds and milliseconds to the first observed nonempty output text delta from the POST or response.create. Absent without an observed start and text delta |
| `agent.gen_ai.tool_calls`, `gen_ai.tool.name` | Count of distinct observed calls and the name on each INTERNAL tool.call span. The interval covers model output events. See command execution below for CLI telemetry |
| `agent.gen_ai.capture_partial` | True when a known gap affected a captured event or create frame. Fields may be absent |

The decoder discards prompts, output text, arguments, tool results and error
messages when creating spans. The local sensor pipe carries bounded plaintext
for parsing. Protect it like application memory. The static CLI path uses
the socket cookie and the ciphertext prefix to limit response capture to
recognized requests. Disable it with `RUST_AGENT_SENSORS=disable:openai`.
Each decoder tracks up to 64 sessions and 128 calls per generation with a
256 KiB event buffer limit. HTTP/2 DATA, HTTP content compression and
overlapping generations on a single socket are outside this decoder's coverage.

On Linux the launcher leaves CLI stdout inherited. Both plain `codex exec`
and JSON mode use the same path. A decoded `shell`, `exec` or `exec_command` tool call
wakes a watcher for direct children of the supervised CLI. The watcher
reads bounded argv from procfs and joins observations to decoded calls by
a process-local keyed hash of the literal shell command.
It also recognizes external tools named `shell` or `exec_command` receiving
a JSON argument, including scripts launched via a shebang. The duration
and exit code belong to the observed child. A gateway returning a tool
request to an external client cannot observe that client's execution.
It recognizes `shell.command` and `exec_command.cmd` JSON arguments and simple Code Mode calls such as
`text(await tools.exec_command({cmd: "pwd"}))`. It never evaluates scripts.
A unique match produces an INTERNAL `command.exec` under `tool.call` with
`gen_ai.operation.name=execute_tool`. Repeated identical commands, dynamic
scripts and missing request data can leave executions under `cli.run` with
`agent.command.correlation=ambiguous` or `unmatched`. A tool request alone
produces no execution. A structured WebSocket result reporting a missing
Code Mode helper sets `agent.command.host_missing` on the root.

The execution duration runs from the kernel start tick to observed pidfd
readiness (`agent.command.timing=proc_start_to_pidfd_exit`). Tick resolution
and polling introduce a few milliseconds of uncertainty. The runner requests
the raw status through Linux `PIDFD_GET_INFO` with `PIDFD_INFO_EXIT`. The CLI
retains sole responsibility for reaping its children. Nonzero exit codes
and signal termination mark the execution as ERROR. An unavailable status
or interrupted execution has no invented exit code.

Discovery stops when the requested shells are seen or two seconds after
the last tool notification. Very short, delayed or indirect shell launches
can be missed. The watcher needs readable procfs and `pidfd_open`. Older
kernels may allow timing without exit status. Missing observations, unavailable
status and the 256-command limit can set `agent.command.capture_partial`.

The WebSocket decoder recognizes negotiated `permessage-deflate` (RFC 7692).
It unmasks each fragment and inflates the reassembled message with separate
inbound and outbound histories. It honors both no-context-takeover parameters.
`ws.frame.rsv1` identifies frames with the extension bit set. Frame sizes
still describe compressed bytes. A capture gap invalidates the affected
compression history. With context takeover the decoder waits for a new
session instead of guessing subsequent messages.

For supported static ARM64 CLI binaries using unpadded TLS 1.3 AES-GCM,
the runner verifies a unique pair of complete update functions by checking
the calling convention and direct calls to the detected block kernels.
This captures the final partial block, including short records, within
the application's buffer bounds. Other builds retain the prefix fallback.
Missing deltas can delay measured first-text latency. Token counts are
never estimated from payload sizes.

Existing SDK SpanRecords pass through the same metadata allowlist for
`gen_ai.*` and legacy `genai.*` attributes. Application-provided span names
and unrelated attributes remain the application's responsibility. Extract
these fields from existing trace files without starting an application or
sending data to a collector with either command below.

```sh
rust-agent-run --genai-from-traces jaeger.json
rust-agent-run --genai-from-traces - < spans.jsonl
```

The reader accepts SpanRecord JSONL, OTLP JSON, Jaeger v3 result envelopes,
lists of spans and the grouped JSON saved by the Codex fixture. It emits
one JSON line per matching span with IDs and selected metadata. Empty output
means no supported fields were present. It does not infer previous prompts,
token counts or model names from transport spans.

### Codex turn capture on Linux

The `codex` sensor is enabled by default for `codex` and `codex-native`. Start the CLI through the standard launcher with session recording enabled.

```sh
OTEL_SERVICE_NAME=codex-genai OTEL_EXPORTER_OTLP_ENDPOINT=http://jaeger:4318 \
  rust-agent-run -- codex
```

The runner reads new rollout events under `$CODEX_HOME/sessions` (default `~/.codex/sessions`) and emits one trace per recorded turn. It follows the native CLI directly or through the npm shim. Ephemeral runs and files open for less than 100 ms can escape capture.

Use `RUST_AGENT_SENSORS='disable:codex'` or `RUST_AGENT_CODEX=false` to disable the sensor. The separate `codex_capture_messages` and `codex_capture_tools` switches default to off. Enable them through JSON, the sensor list or `RUST_AGENT_CODEX_CAPTURE_MESSAGES=true` and `RUST_AGENT_CODEX_CAPTURE_TOOLS=true`. Captured content may expose sensitive data to trace readers.
