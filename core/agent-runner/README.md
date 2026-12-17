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
