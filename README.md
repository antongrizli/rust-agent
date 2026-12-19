# rust-agent

[Documentation](https://antongrizli.github.io/rust-agent/) ·
[Docker and Kubernetes injection, sensor settings and OTLP export](deploy/injection.md)

[Release 0.1.6](https://github.com/antongrizli/rust-agent/releases/tag/v0.1.6) · `ghcr.io/antongrizli/rust-agent:0.1.6` · Linux AMD64 and ARM64

rust-agent traces Rust applications without source changes, elevated privileges, or eBPF. It runs on Linux with glibc, Alpine with musl, and `FROM scratch` or `distroless` images. For standalone use, start with [agent-runner](core/agent-runner/README.md). Optionally configure the agent with a JSON file (`--config`, `RUST_AGENT_CONFIG`, or `./rust-agent.json`) and environment variables (`OTEL_*`, `RUST_AGENT_*`). The agent injects W3C trace context by default.

[![CI](https://github.com/antongrizli/rust-agent/actions/workflows/ci.yml/badge.svg)](https://github.com/antongrizli/rust-agent/actions/workflows/ci.yml)
[![License](https://img.shields.io/badge/license-Apache--2.0-blue)](LICENSE)

**Early stage (0.1.x).** APIs and configuration may change. Async parent selection uses heuristics and can misattribute concurrent work.

## Five-minute quickstart

Use Git, Docker with Compose v2 or newer, and curl 7.71 or newer. Allow time for the first image downloads.
The example compiles a small Rust HTTP server inside Alpine and sends traces through an OpenTelemetry Collector to Jaeger v2. Both host ports bind to loopback.

```sh
git clone --depth 1 https://github.com/antongrizli/rust-agent.git
cd rust-agent/deploy/quickstart
docker pull ghcr.io/antongrizli/rust-agent:0.1.6
docker compose up -d
curl -fsS --retry 15 --retry-all-errors --retry-delay 1 http://127.0.0.1:18080/orders
```

After `ok`, open [Jaeger](http://127.0.0.1:16687/search?service=orders), select **orders** and click **Find Traces**. Open **GET /orders** to inspect the server span. Allow a few seconds for export. To check from the terminal, run the following command.

```sh
curl -fsS 'http://127.0.0.1:16687/api/v3/operations?service=orders'
# {"operations":[{"name":"GET /orders","spanKind":"server"}]}
```

If the list is empty, check `docker compose logs orders collector` and repeat the request.
Run `docker compose down -v` in the same directory to remove the demo and its local data.

## Instrument your application

For dynamic glibc or musl applications, [set LD_PRELOAD to /opt/rust-agent/libagent_auto.so](docs/site/docker.md#keep-the-existing-entrypoint) to select sensors and send OTLP traces without a config file or entrypoint change. This starts the same supervisor and sensor pipeline as the explicit launcher.

[Native OTel for stripped binaries, with or without a compact symbol file keyed by build ID](core/agent-runner/README.md#native-otel-after-stripping).

**HTTP/3 support with AES-128-GCM on Linux ARM64 is partial.** When monitoring traffic passively through `LD_PRELOAD`, the agent can correlate CLIENT and SERVER requests via `traceparent` yet miss a short response. In that case, the HTTP status and duration are unknown. See [HTTP/3 troubleshooting](docs/site/troubleshooting.md#http3-status-or-duration-is-missing).

Set `RUST_AGENT_SENSORS='enable:http_server,grpc_client,kafka_producer;disable:http_client,grpc_server,kafka_consumer,mqtt,dns'` for [file-free Docker and Kubernetes deployments](deploy/injection.md#run-without-a-configuration-file). The [complete configuration example](deploy/rust-agent.example.json) and [sensor settings](core/agent-runner/README.md#sensor-settings) cover native OpenTelemetry context and anomaly detectors.

## Library compatibility

Use the [version matrix](https://antongrizli.github.io/rust-agent/compatibility/) to check which operations
were verified for each locked crate version. The [platform checks](compatibility/MATRIX.md#platform-checks)
separate glibc, dynamic musl and static musl. The [worker checks](compatibility/MATRIX.md#worker-and-storage-checks)
show whether Redis and lock spans retain their HTTP parent on ARM64 and AMD64.
See [how to reproduce the measurements](compatibility/README.md).

In 0.1.6, [slow Tokio polls](docs/site/sensors.md#slow-tokio-polls) keep their duration and request parent with unset span status. Run `sh scripts/test-pingora.sh` after `sh build-release.sh` to check debug and release Pingora proxies.

Two coverage details for 0.1.6 matter when choosing a deployment.

- Static AMD64 tracing needs an x86-64 Linux kernel. On ARM64, Rosetta runs the application with a warning and no static capture. The [full-system QEMU check](compatibility/README.md#static-amd64-on-arm64) verifies both HTTP and Kafka trees with the same binary.
- On both glibc targets, heed 0.22.1 produced a linked `LMDB COMMIT` span for the synchronous metadata write. Memory-mapped reads and individual keys remain outside capture.

## HTTP overhead

Median of three runs on Apple M2 Pro, Linux ARM64 Docker, musl, agent 0.1.4.
Each run measured 10,000 sequential loopback HTTP/1.1 requests with a fresh connection per request. The agent wrote local JSONL. TLS and OTLP delivery were excluded.

| Linkage | Sensor | Requests/s | p50 (µs) | p99 (µs) |
|---|---|---:|---:|---:|
| Dynamic | Off | 23,107 | 42.00 | 63.46 |
| Dynamic | LD_PRELOAD | 18,652 | 51.50 | 83.92 |
| Static | Off | 21,281 | 45.04 | 83.75 |
| Static | static_memfd | 16,419 | 56.96 | 102.79 |

Throughput fell 19% for dynamic and 23% for static in this microbenchmark.
[Method, raw samples and reproduction](benchmarks/README.md).

## Choosing an instrumentation approach

| Question | rust-agent | [Beyla](https://grafana.com/docs/beyla/latest/beyla-and-obi/compare/) / [OBI](https://opentelemetry.io/docs/zero-code/obi/) |
|---|---|---|
| Deployment | Launch each process or set LD_PRELOAD. No elevated privileges for these paths. | Linux eBPF probes require kernel support and permissions for the selected features. |
| Static binaries | Launcher uses memfd and seccomp. Check the platform matrix. | No dynamic loader dependency for kernel probes. User-space visibility depends on the binary and runtime. |
| Protocol detail | Rust fixtures check operations and parent links for specific crate versions. | Cross-language HTTP, gRPC, messaging and database instrumentation. Check protocol-specific attributes. |
| Maturity | Early 0.1.x series | OBI has a stable 1.0 release. Beyla is Grafana’s distribution of OBI. |

## Where to find the code

| Directory | Purpose |
|---|---|
| [src/core](src/core/) | Basic tracing primitives — spans, attributes, W3C context (used by internal sensors, e.g. `tower-events`) |
| [core/agent-runner](core/agent-runner/) | Process launch, automatic sensor selection (`LD_PRELOAD` / `static_memfd`), config from file and env, sampling |
| [sensors](sensors/README.md) | Decoders for HTTP/1, HTTP/2, HTTP/3 (QPACK/QUIC), gRPC (`tonic`), AWS/GCP/Azure SDK, GenAI/LLM (`OpenAI`/`Anthropic`/`Gemini`/`Ollama`), GraphQL, ClickHouse, ES/OpenSearch, Qdrant, PostgreSQL (`sqlx`/`diesel`), Redis, MySQL, MongoDB, Scylla/CQL, Memcached, WebSockets, SQLite, DNS (`getaddrinfo`), NATS, Kafka (`rdkafka` + `GZIP`/`Snappy`/`LZ4`), RabbitMQ/AMQP, `TKE1` and runtime anomalies (`tokio.long_poll`, `lock.contention`, `tokio.blocking_fsync`, `memory.large_alloc`, `rust.panic`) |
| [core/span-export](core/span-export/README.md) | Span queueing and batched export to OTLP, OneAgent, and JSONL |
| [sensors/capture/preload](sensors/capture/preload/README.md) | Rust sensor for sockets, HTTP, and TLS metadata (glibc) |
| [sensors/capture/tls-preload](sensors/capture/tls-preload/README.md) | C sensor for TLS, database/broker protocols, and W3C context (glibc + musl) |
| [sensors/capture/tokio-corr](sensors/capture/tokio-corr/) | C sensor for asynchronous correlation with Tokio/Actix/threads and runtime anomaly detection (glibc + musl) |
| [sensors/capture/static-sensor](sensors/capture/static-sensor/) | Standalone PIC sensor for static ELF (`+crt-static`, `FROM scratch`) without `PT_INTERP` and without eBPF (`memfd_create` + `SECCOMP_RET_TRAP` + deferred Tokio vtable) |
| [sensors/http/tower-events](sensors/http/tower-events/README.md) | Reading Tower events from application logs |
| [tools/sensor-probe](tools/sensor-probe/README.md) | Analyzes ELF and environment to select sensors |
| [tools/scripts](tools/scripts/) | Extracts signatures from ELF |
| [tests](tests/) | Integration tests for the tracing core |
| [Library compatibility](compatibility/MATRIX.md) | Tested crate versions, fixture results, sensor inventory and coverage gaps |
| [experiments](experiments/) | Experimental sensors, test setups, and compatibility checks |
| [deploy](deploy/README.md) | Configuration and launch scripts for the demo environment |

[Architecture and sensor selection](ARCHITECTURE.md) explains how data travels from the application to the exporter.

## Testing and building

Run these commands from the repository root. The root Cargo workspace includes the library and `sensors/capture/preload`. Other Rust components have their own manifests and lockfiles.

```sh
cargo test -p rust-agent
cargo test --locked --manifest-path core/agent-runner/Cargo.toml
sh build-release.sh
```

The last command starts Docker, tests the components on glibc and musl, and builds a single dual-ABI archive at `target/dist/rust-agent-linux-arm64.tar.gz`. It contains static musl CLI binaries (`rust-agent-run`, `sensor-probe`, and `tower-events`), glibc sensors at the archive root, `musl/*.so` for Alpine Linux, and `static-sensor.bin` for fully static binaries in `FROM scratch` or `distroless` images. `rust-agent-run` automatically selects the strategy and ABI based on the target application's `PT_INTERP`. For x86-64, run `RUST_AGENT_ARCH=amd64 sh build-release.sh`.

For maintainers, the **Publish agent image** workflow builds both platforms,
verifies the bundle and tests `libagent_auto.so` against glibc and musl.
It publishes the runner crate version and `latest` from main. Bump the
crate version before publishing a new release.
