# Local Jaeger deployment for viewing OpenTelemetry traces

[Docker and Kubernetes injection, sensor settings and OTLP export](injection.md)

Start Jaeger container (OTLP/HTTP `:4318`, Web UI `:16686`):

```sh
sh deploy/up.sh
```

Sending real HTTPS HTTP/2 and crash traces from quiet `stripped` binaries (without privileges, via `LD_PRELOAD` + `span-export` OTLP):

```sh
sh deploy/demo.sh
```

After startup, open **http://localhost:16686** and select the services:
- `orders-api` and `inventory-client` — 13 distributed HTTPS HTTP/2 traces (`CLIENT → SERVER`, 200 and 503 errors, no secrets).
- `payments-crash-demo` — 2 traces, including a crash during the request (`SIGABRT`, `error.type=process_crash`).

Stop and remove the container:

```sh
sh deploy/down.sh
```

## Buffer size during collector delays

In the [configuration example](rust-agent.example.json) and by default, the runner uses 10 MiB for serialized OTLP trace packages. If the collector's latency spikes and `export_stats.dropped` increases, consider using 16 MiB under the load of your service. From the repository root, with `rust-agent-run` available in PATH and a local collector running, execute

```sh
RUST_AGENT_OTLP_BUFFER_BYTES=16777216 rust-agent-run \
  --config deploy/rust-agent.example.json \
  --meta-out /tmp/rust-agent-meta.json -- ./my-app
```

The variable sets the size in bytes for this run and takes precedence over `exporter.batch.otlp_buffer_bytes` in JSON. To revert to 10 MiB, remove the variable. A value of `0` disables additional buffering.

After completion of the process, check the metadata file `capture_stats.ring_dropped` (event losses in the sensor), `export_stats.dropped` (input queue overflow), and `export_stats.errors` (transmission errors). Also compare the peak RSS of the runner with the memory limit of the container. The buffer size limits only the queue of serialized packages. If the collector consistently lags, check its throughput and sampling settings.
