# Standalone `rust-agent` architecture

[Sensor guide and instructions for adding a decoder](sensors/README.md)

Target model: **unprivileged zero-code injection at application startup without eBPF** (`LD_PRELOAD` for dynamic glibc/musl binaries and `memfd_create` + `static-sensor.bin` for fully static binaries in `FROM scratch` / `distroless`, without live attach by PID, without recompilation of the application, without `CAP_*`). Configuration is specified via a JSON file and environment variables (`OTEL_*`, `RUST_AGENT_*`); W3C injection is enabled by default.

## 1. Overview

```mermaid
flowchart LR
    Bin["Prebuilt Rust binary\n(release / LTO / stripped)"] --> Probe["sensor-probe\n(ELF + .rodata + signatures)"]
    Probe --> Runner["rust-agent-run\n(automatic sensor selection)"]

    Runner -->|"LD_PRELOAD (glibc / musl, unprivileged)"| Preload["librust_agent_preload.so\n+ libtls_preload.so\n+ libtokio_corr.so"]
    Runner -->|"stderr tee (if Tower is available)"| Tower["tower-events"]
    Runner -->|"memfd_create + execveat\n(static-crt / FROM scratch,\nno privileges or eBPF required)"| Static["static-sensor.bin\n(rustls + SECCOMP_RET_TRAP\n+ lazy Tokio Vtable)"]

    Preload -->|"HTTP/1.1, HTTP/2 + HPACK,\nTLS (OpenSSL / ring / aws-lc-rs)"| Live["LiveDecoder\n(stream decoding)"]
    Static --> Live
    Live --> Batch["span-export\nBatchProcessor\n(queue + size-based or timed batches)"]
    Tower --> Batch

    Batch --> Trait["trait SpanExporter"]
    Trait --> OTLP["OtlpHttpExporter\n(OpenTelemetry /v1/traces)"]
    Trait --> OA["OneAgentExporter\n(Dynatrace OneAgent SDK)"]
    Trait --> JSONL["JsonlExporter / MultiExporter"]
    Trait --> Custom["Any new SDK\n(1 export_batch method)"]
```

## 2. Repository components

| Component | Purpose | Key files |
|---|---|---|
| **Core (`rust-agent`)** | Base span model (`SERVER`/`CLIENT`/`INTERNAL`/`PRODUCER`/`CONSUMER`), W3C context and attributes for internal sensors | [src/core/span.rs](src/core/span.rs), [src/core/scope.rs](src/core/scope.rs), [src/core/bridge.rs](src/core/bridge.rs) |
| **`sensor-probe`** | Read-only inspector of ELF64 (`PT_INTERP`, `DT_NEEDED`, `.rodata` markers, 64/48-byte signatures for AArch64 and `x86_64` for `ring`/`aws-lc-rs` AES-GCM and ChaCha20-Poly1305) | [tools/sensor-probe/src/elf.rs](tools/sensor-probe/src/elf.rs), [tools/sensor-probe/src/matrix.rs](tools/sensor-probe/src/matrix.rs) |
| **`preload` (`librust_agent_preload.so`)** | `LD_PRELOAD` interception of `libc` sockets: TCP metrics, open HTTP/1.1, TLS ClientHello/ALPN, proxy segment of HTTPS | [sensors/capture/preload/README.md](sensors/capture/preload/README.md) |
| **`libtls_preload.so`** | Unprivileged launch-time interception of TLS (`OpenSSL`/`BoringSSL`/`rustls`), HTTP/1.1, HTTP/2 (`h2c`/gRPC), HTTP/3/QUIC, PostgreSQL v3, Redis RESP2/RESP3, MySQL v10, MongoDB `OP_MSG`, Scylla/CQL v4/v5, Memcached, WebSockets RFC 6455, NATS, Kafka, RabbitMQ (AMQP 0-9-1), C ABI interception of `SQLite` (dynamic + `bundled` AArch64 trampolines), `libpq` (`diesel`), `librdkafka` (`rdkafka`), DNS (`getaddrinfo`), Rust panic (`_Unwind_RaiseException`), `getpeername` (`server.address`/`port`), `CONSUMER → downstream` correlation, active W3C injection (`--inject-w3c`, including in-place `rustls` ARM64/x86_64), SPSC rings for `TLS1` and `CRASH <sig>` | [sensors/capture/tls-preload/README.md](sensors/capture/tls-preload/README.md), [sensors/capture/tls-preload/src/tls_preload.c](sensors/capture/tls-preload/src/tls_preload.c) |
| **`libtokio_corr.so`** | Zero-code asynchronous and multithreaded correlation (`Tokio` Vtable + `RawWakerVTable` + `spawn_blocking` + `pthread_create` + `rayon` + `mpsc`/`oneshot` channels), detectors for `tokio.long_poll` (`RUST_AGENT_LONG_POLL_MS`), `lock.contention` (`pthread_mutex_lock` + `SYS_futex` for `std::sync::Mutex`/`parking_lot`, `RUST_AGENT_LOCK_WAIT_MS`), `tokio.blocking_fsync` (`RUST_AGENT_FSYNC_MS`), `memory.large_alloc` (`RUST_AGENT_LARGE_ALLOC_MB`) and export of runtime metrics for Tokio/threads/mutexes to OTLP Metrics | [sensors/capture/tokio-corr/src/tokio_corr.c](sensors/capture/tokio-corr/src/tokio_corr.c), [sensors/capture/tokio-corr/src/waker.h](sensors/capture/tokio-corr/src/waker.h) |
| **`tower-events`** | Adapter for NDJSON events `tower_http::trace::on_response` (if the application already publishes Tower events) | [sensors/http/tower-events/README.md](sensors/http/tower-events/README.md) |
| **`span-export`** | Universal library for continuous batch export and SDK connection (`BatchProcessor`, `SpanExporter`, `OtlpHttpExporter`, `OneAgentExporter`, `JsonlExporter`, `MultiExporter`) | [core/span-export/README.md](core/span-export/README.md) |
| **`rust-agent-run` (`agent-runner`)** | Single entry point: invokes `sensor-probe`, automatically enables required sensors, parses HTTP/1.1, HTTP/2 (HPACK), HTTP/3 (QPACK/QUIC), gRPC (`tonic` streaming + encoding/message), AWS/GCP/Azure SDK semantics, GenAI/LLM (`OpenAI`/`Anthropic`/`Gemini`/`Ollama`), GraphQL, ClickHouse, ES/OpenSearch, Qdrant, PostgreSQL (`sqlx`/`diesel`), Redis, MySQL, MongoDB `OP_MSG`, Scylla/CQL, Memcached, WebSockets, SQLite, DNS, NATS, Kafka (`rdkafka` + `GZIP`/`Snappy`/`LZ4`), RabbitMQ/AMQP, `server.address`/`port` (`PEER`) and runtime anomalies (`tokio.long_poll`, `lock.contention`, `tokio.blocking_fsync`, `memory.large_alloc`, `rust.panic`), applies OTel sampling and exports batches via `span-export` | [core/agent-runner/README.md](core/agent-runner/README.md), [core/agent-runner/src/decoders/mod.rs](core/agent-runner/src/decoders/mod.rs), [core/agent-runner/src/sampler.rs](core/agent-runner/src/sampler.rs) |
| **`static-sensor.bin`** | Freestanding PIC-sensor (~9 KB, without libc and without relocations) for fully static ELF (`+crt-static`, without `PT_INTERP`, `FROM scratch --cap-drop=ALL --read-only`): injected into RAM via `memfd_create` + `execveat`, sets up traps for `rustls` (`ring`/`aws-lc-rs`), intercepts network syscalls via `SECCOMP_RET_TRAP` (`SIGSYS` with IP filtering), passes through `PEER`, injects W3C, and deferentially patches Tokio `Vtable` + `RawWakerVTable` after `_dlstart_c` | [sensors/capture/static-sensor/src/static_sensor.c](sensors/capture/static-sensor/src/static_sensor.c), [core/agent-runner/src/memfd_inject.rs](core/agent-runner/src/memfd_inject.rs) |

## 3. Sensor auto-selection logic on restart (`--mode auto`)

1. **`sensor-probe`** reads the ELF of the launched binary before process start.
2. If the binary is dynamic (`PT_INTERP` is present — glibc Linux or dynamic musl / Alpine Linux):
   - **`rust-agent-run`** checks `elf.interp`: if `ld-musl` is present, automatically selects `musl/libtls_preload.so` and `musl/libtokio_corr.so` (without dependency on `libgcc_s.so.1`, works in bare Alpine), otherwise — glibc sensors from the root archive (`facts.libc`: `"musl"` / `"glibc"` / `"static"`).
   - **`ld_preload`** (`librust_agent_preload.so`, glibc) — TCP metrics, open HTTP/1.1, TLS metadata.
   - **`ld_preload_tls`** (`libtls_preload.so`, without privileges) — direct HTTPS HTTP/1.1 and HTTP/2 for `OpenSSL`/`native-tls`, `rustls+ring` and `rustls+aws-lc-rs`, open HTTP/1.1 (automatically when `librust_agent_preload.so` is not present), database/broker and DNS protocols, including `stripped` and `LTO`.
   - **`tower_events`** — attaches in parallel to a copy of `stderr`, if the marker `tower_http::trace::on_response` is found in `.rodata`.
3. If the binary is static (`+crt-static`, without `PT_INTERP` — `FROM scratch` / `distroless`):
   - **`static_memfd`** (`memfd_create` + `static-sensor.bin`, **without privileges and without eBPF**): copies ELF into RAM, adds `PT_LOAD` with PIC-sensor, launches via `execveat(..., AT_EMPTY_PATH)` — captures HTTPS (`rustls`), open protocols (HTTP, databases, brokers) and Tokio correlation (disabled via `sensors.static_memfd=false` or `RUST_AGENT_NO_STATIC_MEMFD=1`).
   - Upon presence of Tower events and disabled `static_memfd` — **`tower_events`**.

## 4. Verified capabilities matrix (Docker Linux ARM64, without code modifications)

All scenarios verified in Docker with integrity check of SHA-256 binary hashes:

| Application profile | Privileges | Open HTTP/1.1 | Direct HTTPS HTTP/1.1 | Direct HTTPS HTTP/2 | W3C `CLIENT → SERVER` | Continuous batch export |
|---|---|---|---|---|---|---|
| Dynamic Rust + `OpenSSL` / `native-tls` (`stripped`, `silent`) | **not needed** | ✅ | ✅ | ✅ | ✅ (+ active injection) | ✅ OTLP / OneAgent / JSONL |
| Dynamic Rust + `rustls` (`ring`, `stripped`, `silent`) | **not needed** | ✅ | ✅ (13/13) | ✅ (13/13 out-of-order) | ✅ (13/13) | ✅ OTLP / OneAgent / JSONL |
| Dynamic Rust + `rustls` (`aws-lc-rs`, LTO+`stripped`, `silent`) | **not needed** | ✅ | ✅ | ✅ | ✅ | ✅ OTLP / OneAgent / JSONL |
| Dynamic musl / Alpine Linux (`rustls+ring`, `OpenSSL 3`, `Tokio`/`Actix`/`smol`/`std`, `stripped`, `silent`) | **not needed** | ✅ | ✅ (13/13) | ✅ (13/13 out-of-order) | ✅ (13/13 + `SERVER → DB/NATS`) | ✅ OTLP / OneAgent / JSONL |
| Any Rust with `Tower TraceLayer` events (`stripped`, `static-crt`) | **not needed** | ✅ | ✅ (13/13) | ✅ (13/13) | ✅ (with W3C fields) | ✅ OTLP / OneAgent / JSONL |
| Fully static `static-crt` + `rustls` / Postgres / Redis (`FROM scratch --cap-drop=ALL --read-only`, `silent`) | **not needed** | ✅ | ✅ (13/13) | ✅ (13/13) | ✅ (13/13 + `SERVER → DB`) | ✅ OTLP / OneAgent / JSONL |

## 5. Documented constraints and limitations

* **In-process correlation `SERVER → DB/CLIENT` in concurrent Tokio:**
  - In **zero-code mode** (without code modifications), OS-level heuristics (`tid`, timestamp) yield 83–92% false correlations ([async-correlation](experiments/async-correlation/README.md)), so the agent sets `parent_span_id = null` on outgoing `CLIENT` (0% false correlations), but accurately correlates `CLIENT → remote SERVER` via W3C.
  - In **hybrid mode**, the [stream.rs](core/agent-runner/src/stream.rs) test `correlates_hybrid_async_postgres_and_outgoing_http_to_server_parent` verifies that PostgreSQL queries and outbound HTTP calls share the correct HTTP SERVER parent.
* **`rustls` trampolines in `libtls_preload.so`** work on **AArch64** (`ring` and `aws-lc-rs` AES-GCM + `ChaCha20-Poly1305`) and **`x86_64`** (`aesni_gcm_encrypt`/`decrypt` + `ChaCha20-Poly1305` SSE4.1/AVX2). Both implementations have been tested and require `mprotect(..., RWX)` during `.init_array`. OpenSSL interception via `dlsym` does not require `mprotect`.
* **HTTP/1.1 under high concurrency in `rustls`:** `enc` and `dec` keys are different, pairs are matched on FIFO; for **HTTP/2** this limitation does not exist (exact matching by `stream_id`).
* **Buffer capture limit:** 4096 bytes per TLS record; `CONTINUATION` frames are collected by `LiveDecoder` up to 64 KiB per stream.
