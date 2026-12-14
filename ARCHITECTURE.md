# Архитектура автономного агента `rust-agent`

Зафиксированная целевая модель: **внедрение через `LD_PRELOAD` при перезапуске
приложения** (без live attach по PID, без пересборки приложения, без
привилегий ядра в штатном режиме).

## 1. Общая схема

```mermaid
flowchart LR
    Bin["Готовый бинарник Rust\n(release / LTO / stripped)"] --> Probe["sensor-probe\n(ELF + .rodata + сигнатуры)"]
    Probe --> Runner["rust-agent-run\n(автовыбор сенсоров)"]

    Runner -->|"LD_PRELOAD (без привилегий)"| Preload["librust_agent_preload.so\n+ libtls_preload.so"]
    Runner -->|"stderr tee (если есть Tower)"| Tower["tower-events"]
    Runner -.->|"fallback для static-crt\n(при наличии CAP_BPF)"| Ebpf["ring-uprobe (libbpf)"]

    Preload -->|"HTTP/1.1, HTTP/2 + HPACK,\nTLS (OpenSSL / ring / aws-lc-rs)"| Live["LiveDecoder\n(потоковый разбор)"]
    Ebpf --> Live
    Live --> Batch["span-export\nBatchProcessor\n(очередь + батчи по размеру/таймеру)"]
    Tower --> Batch

    Batch --> Trait["trait SpanExporter"]
    Trait --> OTLP["OtlpHttpExporter\n(OpenTelemetry /v1/traces)"]
    Trait --> OA["OneAgentExporter\n(Dynatrace OneAgent SDK)"]
    Trait --> JSONL["JsonlExporter / MultiExporter"]
    Trait --> Custom["Любой новый SDK\n(1 метод export_batch)"]
```

## 2. Компоненты репозитория

| Компонент | Назначение | Ключевые файлы |
|---|---|---|
| **Ядро (`rust-agent`)** | Модель span (`SERVER`/`CLIENT`/`INTERNAL`/`PRODUCER`/`CONSUMER`), W3C-контекст, асинхронный контекст (`scope::within`/`spawn`/`FutureExt`), C ABI мост в `LD_PRELOAD` (`bridge`), `tokio-postgres` (`postgres`), `axum`, `actix-web`, `reqwest`, `tracing` (`AgentContextLayer`), gRPC (`grpc`), брокеры (`messaging`) | [src/core/span.rs](src/core/span.rs), [src/core/scope.rs](src/core/scope.rs), [src/core/bridge.rs](src/core/bridge.rs), [src/helpers/database/postgres.rs](src/helpers/database/postgres.rs), [src/helpers/webservers/axum.rs](src/helpers/webservers/axum.rs), [src/helpers/webservers/actix.rs](src/helpers/webservers/actix.rs), [src/helpers/http_clients/reqwest.rs](src/helpers/http_clients/reqwest.rs), [src/helpers/tracing/tracing_bridge.rs](src/helpers/tracing/tracing_bridge.rs), [src/helpers/rpc/grpc.rs](src/helpers/rpc/grpc.rs), [src/helpers/messaging/mod.rs](src/helpers/messaging/mod.rs) |
| **`sensor-probe`** | Read-only инспектор ELF64 (`PT_INTERP`, `DT_NEEDED`, `.rodata`-маркеры, 64/48-байтовые сигнатуры AArch64 и `x86_64` для `ring`/`aws-lc-rs` AES-GCM и ChaCha20-Poly1305) | [tools/sensor-probe/src/elf.rs](tools/sensor-probe/src/elf.rs), [tools/sensor-probe/src/matrix.rs](tools/sensor-probe/src/matrix.rs) |
| **`preload` (`librust_agent_preload.so`)** | `LD_PRELOAD`-перехват `libc`-сокетов: метрики TCP, открытый HTTP/1.1, TLS ClientHello/ALPN, прокси-участок HTTPS | [sensors/preload/README.md](sensors/preload/README.md) |
| **`libtls_preload.so`** | Непривилегированный launch-time перехват TLS, HTTP/2 (`h2c`/gRPC), PostgreSQL v3, Redis RESP2/RESP3, MySQL v10, NATS, Kafka и RabbitMQ (AMQP 0-9-1) в `.init_array` до `main()`: `dlsym(RTLD_NEXT)` для OpenSSL + активная инъекция W3C `--inject-w3c` (HTTP/1.1, HTTP/2, `h2c` gRPC), AArch64/`x86_64`-трамплины для статического `rustls` (`ring`/`aws-lc-rs`), C ABI `thread_local` мост контекста (`rust_agent_set_context`/`rust_agent_emit_span`/`rust_agent_set_sdk_mode`), FIFO-канал и `CRASH <sig>` | [sensors/tls-preload/README.md](sensors/tls-preload/README.md), [sensors/tls-preload/src/tls_preload.c](sensors/tls-preload/src/tls_preload.c) |
| **`tower-events`** | Адаптер NDJSON-событий `tower_http::trace::on_response` (если приложение уже публикует события Tower) | [sensors/tower-events/README.md](sensors/tower-events/README.md) |
| **`span-export`** | Универсальная библиотека непрерывной батчевой выгрузки и подключения SDK (`BatchProcessor`, `SpanExporter`, `OtlpHttpExporter`, `OneAgentExporter`, `JsonlExporter`, `MultiExporter`) | [core/span-export/README.md](core/span-export/README.md) |
| **`rust-agent-run` (`agent-runner`)** | Единая точка запуска: вызывает `sensor-probe`, автоматически включает нужные сенсоры, потоково разбирает HTTP/1.1, HTTP/2 (HPACK RFC 7541), gRPC (Trailers + `grpc-status`), PostgreSQL v3, Redis RESP2/RESP3, MySQL v10, NATS, Kafka, RabbitMQ/AMQP 0-9-1 и гибридные `SPAN`-записи, применяет детерминированный OTel-сэмплинг (`OTEL_TRACES_SAMPLER`) и выгружает батчи через `span-export` | [core/agent-runner/README.md](core/agent-runner/README.md), [core/agent-runner/src/decoders/postgres.rs](core/agent-runner/src/decoders/postgres.rs), [core/agent-runner/src/decoders/redis.rs](core/agent-runner/src/decoders/redis.rs), [core/agent-runner/src/decoders/mysql.rs](core/agent-runner/src/decoders/mysql.rs), [core/agent-runner/src/decoders/nats.rs](core/agent-runner/src/decoders/nats.rs), [core/agent-runner/src/decoders/kafka.rs](core/agent-runner/src/decoders/kafka.rs), [core/agent-runner/src/decoders/amqp.rs](core/agent-runner/src/decoders/amqp.rs), [core/agent-runner/src/sampler.rs](core/agent-runner/src/sampler.rs) |
| **`ring-uprobe` (fallback)** | Нативный `libbpf`-помощник для полностью статических бинарников (`static-crt`, без `PT_INTERP`), где `LD_PRELOAD` не загружается | [experiments/rustls-uprobe/README.md](experiments/rustls-uprobe/README.md) |

## 3. Логика автовыбора сенсоров при перезапуске (`--mode auto`)

1. **`sensor-probe`** читает ELF запускаемого бинарника до старта процесса.
2. Если бинарник динамический (`PT_INTERP` присутствует — стандартный случай для Linux glibc):
   - **`ld_preload`** (`librust_agent_preload.so`) — TCP-метрики, открытый HTTP/1.1, TLS-метаданные.
   - **`ld_preload_tls`** (`libtls_preload.so`, без привилегий) — прямой HTTPS HTTP/1.1 и HTTP/2 для `OpenSSL`/`native-tls`, `rustls+ring` и `rustls+aws-lc-rs`, включая `stripped` и `LTO`.
   - **`tower_events`** — подключается параллельно на копию `stderr`, если в `.rodata` найден маркер `tower_http::trace::on_response`.
3. Если бинарник статический (`+crt-static`, без `PT_INTERP`):
   - При наличии `CAP_BPF` и `tracefs` используется fallback **`ebpf_rustls_ring`** (`ring-uprobe`) или **`ebpf_tcp`** (`kprobes`).
   - При наличии событий Tower — **`tower_events`**.

## 4. Подтверждённая матрица возможностей (Docker Linux ARM64, без правок кода)

Все сценарии подтверждены в Docker с проверкой неизменности SHA-256 бинарников:

| Профиль приложения | Привилегии | Открытый HTTP/1.1 | Прямой HTTPS HTTP/1.1 | Прямой HTTPS HTTP/2 | W3C `CLIENT → SERVER` | Непрерывный батчевый экспорт |
|---|---|---|---|---|---|---|
| Динамический Rust + `OpenSSL` / `native-tls` (`stripped`, `silent`) | **не нужны** | ✅ | ✅ | ✅ | ✅ (+ активная инъекция) | ✅ OTLP / OneAgent / JSONL |
| Динамический Rust + `rustls` (`ring`, `stripped`, `silent`) | **не нужны** | ✅ | ✅ (13/13) | ✅ (13/13 out-of-order) | ✅ (13/13) | ✅ OTLP / OneAgent / JSONL |
| Динамический Rust + `rustls` (`aws-lc-rs`, LTO+`stripped`, `silent`) | **не нужны** | ✅ | ✅ | ✅ | ✅ | ✅ OTLP / OneAgent / JSONL |
| Любой Rust с событиями `Tower TraceLayer` (`stripped`, `static-crt`) | **не нужны** | ✅ | ✅ (13/13) | ✅ (13/13) | ✅ (при полях W3C) | ✅ OTLP / OneAgent / JSONL |
| Полностью статический `static-crt` + `rustls` (`silent`) | `CAP_BPF` (fallback) | — | ✅ (13/13) | ✅ (13/13) | ✅ (13/13) | ✅ OTLP / OneAgent / JSONL |

## 5. Зафиксированные границы и ограничения

* **Внутрипроцессная связь `SERVER → DB/CLIENT` в конкурентном Tokio:**
  - В **zero-code режиме** (без правок кода) эвристики уровня ОС (`tid`, время) дают 83–92% ложных связей ([async-correlation](experiments/async-correlation/README.md)), поэтому агент оставляет `parent_span_id = null` на исходящем `CLIENT` (0% ложных связей), но точно коррелирует `CLIENT → удалённый SERVER` по W3C.
  - В **гибридном режиме** (`rust_agent::scope::within`/`spawn` + `bridge` + `postgres::TracedClient` поверх `libtls_preload.so`) контекст переносится на каждом `Future::poll()`, обеспечивая **100% точную сквозную корреляцию** `HTTP SERVER → параллельные PostgreSQL CLIENT → HTTP CLIENT → удалённый HTTP SERVER` (подтверждено в [tests/async_postgres_http.rs](tests/async_postgres_http.rs) и Jaeger v2.23.0).
* **Трамплины `rustls` в `libtls_preload.so`:** реализованы и проверены для
  **AArch64** (`ring` и `aws-lc-rs` AES-GCM + `ChaCha20-Poly1305`) и **`x86_64`**
  (`aesni_gcm_encrypt`/`decrypt` + `ChaCha20-Poly1305` SSE4.1/AVX2); требуют
  `mprotect(..., RWX)` на этапе `.init_array` (для OpenSSL `dlsym` `mprotect`
  не нужен).
* **HTTP/1.1 под высокой конкуренцией в `rustls`:** ключи `enc` и `dec` разные,
  пары сопоставляются по FIFO; для **HTTP/2** этого ограничения нет (точное
  сопоставление по `stream_id`).
* **Лимит буфера захвата:** 4096 байт на TLS-запись; кадры `CONTINUATION`
  собираются в `LiveDecoder` до 64 КиБ на поток.
