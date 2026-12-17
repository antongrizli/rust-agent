# rust-agent Beta 1 — Quick start (5 minutes, no code modifications)

This package enables **zero-code tracing** of any dynamic Rust service (Linux glibc, ARM64 or x86_64, including `release` / `LTO` / `stripped`) with OTLP export to Jaeger, Grafana Tempo, Datadog, or Dynatrace.

## Works out of the box without SDKs
- **Network protocols**: HTTP/1.1, HTTP/2, gRPC (`h2c` + Trailers), TLS (`OpenSSL`/`native-tls`, `rustls`+`ring`/`aws-lc-rs`), PostgreSQL v3, MySQL v10, Redis RESP2/3, NATS, Kafka, RabbitMQ (AMQP 0-9-1)
- **In-process correlation Tokio (`libtokio_corr.so`)**: automatically correlates incoming HTTP `SERVER` requests with outgoing DB, broker, and HTTP calls within the same task, child `tokio::spawn` tasks, and Hyper pool (tested on Tokio `1.43.0` and `1.54.x`).
- **Fail-safe**: if the binary does not use Tokio (`smol`, `std::thread`) or the Tokio/rustc profile fails strict validation — the correlator safely disables itself before `mprotect`, and network capture continues to operate without failures.

## 1. Launch local Jaeger (OTLP)

```sh
docker compose -f deploy/beta-quickstart/docker-compose.yml up -d
```

UI will be available at `http://localhost:16686`.

## 2. Extract the agent release

```sh
tar -xzf target/dist/rust-agent-linux-arm64.tar.gz -C /opt/rust-agent
# For x86_64:
# tar -xzf target/dist/rust-agent-linux-amd64.tar.gz -C /opt/rust-agent
```

## 3. Run your Rust service under the agent

```sh
RUST_AGENT_BIN_DIR=/opt/rust-agent/rust-agent-linux-arm64 \
/opt/rust-agent/rust-agent-linux-arm64/rust-agent-run \
  --service my-rust-api \
  --exporter otlp \
  --otlp-endpoint http://127.0.0.1:4318/v1/traces \
  --inject-w3c \
  --meta-out /tmp/rust-agent-meta.json \
  -- /path/to/your-rust-binary [args...]
```

### Useful flags for beta testers
- `--tokio-corr auto|on|off` — controls intra-process Tokio correlation (default: `auto`: enabled only for Tokio binaries).
- `--exporter jsonl --spans-out /tmp/spans.jsonl` — local debugging without a collector.
- `--meta-out /tmp/meta.json` writes diagnostic JSON with the selected strategies, `tokio_corr` status, and export statistics.

## 4. Measured overhead of `libtokio_corr.so` (ARM64, 3 series, medians)

| Number of parallel requests | Without agent, RPS | With `libtokio_corr.so`, RPS | Request loss, RPS | CPU per request, μs | p99, μs |
|---:|---:|---:|---:|---:|---:|
| 1 | 14 304 | 13 952 | 2,46% | 37,40 → 39,01 (+1,61) | 117 → 115 |
| 16 | 76 403 | 75 250 | 1,51% | 43,22 → 44,10 (+0,88) | 366 → 369 |
| 64 | 84 674 | 83 319 | 1,60% | 40,54 → 41,50 (+0,96) | 1178 → 1180 |

## 5. Known boundaries Beta 1
- Context inheritance through `tokio::spawn` requires the glibc standard system allocator (works under `jemalloc`/`mimalloc` with correlation within a single task without crashes).
- When multiplexing >1 concurrent HTTP/2 streams on a single connection, the task context is cleared to guarantee `0` false correlations.
- Compressed Kafka `RecordBatch` (`gzip`/`lz4`/`zstd`/`snappy`) and active W3C injection inside `rustls` are planned for Beta 2.
