# rust-agent

[Documentation](https://antongrizli.github.io/rust-agent/) ·
[Docker and Kubernetes injection, sensor settings and OTLP export](deploy/injection.md)

[Release 0.1.4](https://antongrizli.github.io/rust-agent/#whats-new-in-014) · `ghcr.io/antongrizli/rust-agent:0.1.4` · Linux AMD64 and ARM64

rust-agent traces Rust applications without source changes, elevated privileges, or eBPF. It runs on Linux with glibc, Alpine with musl, and `FROM scratch` or `distroless` images. For standalone use, start with [agent-runner](core/agent-runner/README.md). Optionally configure the agent with a JSON file (`--config`, `RUST_AGENT_CONFIG`, or `./rust-agent.json`) and environment variables (`OTEL_*`, `RUST_AGENT_*`). The agent injects W3C trace context by default.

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
