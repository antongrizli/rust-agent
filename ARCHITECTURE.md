# Архитектура автономного агента `rust-agent`

Зафиксированная целевая модель: **непривилегированное zero-code внедрение при запуске приложения без eBPF** (`LD_PRELOAD` для динамических glibc/musl бинарников и `memfd_create` + `static-sensor.bin` для полностью статических бинарников в `FROM scratch` / `distroless`, без live attach по PID, без пересборки приложения, без `CAP_*`). Конфигурация задаётся через JSON-файл и переменные среды (`OTEL_*`, `RUST_AGENT_*`); активная W3C-инъекция включена по умолчанию.

## 1. Общая схема

```mermaid
flowchart LR
    Bin["Готовый бинарник Rust\n(release / LTO / stripped)"] --> Probe["sensor-probe\n(ELF + .rodata + сигнатуры)"]
    Probe --> Runner["rust-agent-run\n(автовыбор сенсоров)"]

    Runner -->|"LD_PRELOAD (glibc / musl, без привилегий)"| Preload["librust_agent_preload.so\n+ libtls_preload.so\n+ libtokio_corr.so"]
    Runner -->|"stderr tee (если есть Tower)"| Tower["tower-events"]
    Runner -->|"memfd_create + execveat\n(static-crt / FROM scratch,\nбез привилегий и без eBPF)"| Static["static-sensor.bin\n(rustls + SECCOMP_RET_TRAP\n+ lazy Tokio Vtable)"]

    Preload -->|"HTTP/1.1, HTTP/2 + HPACK,\nTLS (OpenSSL / ring / aws-lc-rs)"| Live["LiveDecoder\n(потоковый разбор)"]
    Static --> Live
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
| **Ядро (`rust-agent`)** | Базовая модель span (`SERVER`/`CLIENT`/`INTERNAL`/`PRODUCER`/`CONSUMER`), W3C-контекст и атрибуты для внутренних сенсоров | [src/core/span.rs](src/core/span.rs), [src/core/scope.rs](src/core/scope.rs), [src/core/bridge.rs](src/core/bridge.rs) |
| **`sensor-probe`** | Read-only инспектор ELF64 (`PT_INTERP`, `DT_NEEDED`, `.rodata`-маркеры, 64/48-байтовые сигнатуры AArch64 и `x86_64` для `ring`/`aws-lc-rs` AES-GCM и ChaCha20-Poly1305) | [tools/sensor-probe/src/elf.rs](tools/sensor-probe/src/elf.rs), [tools/sensor-probe/src/matrix.rs](tools/sensor-probe/src/matrix.rs) |
| **`preload` (`librust_agent_preload.so`)** | `LD_PRELOAD`-перехват `libc`-сокетов: метрики TCP, открытый HTTP/1.1, TLS ClientHello/ALPN, прокси-участок HTTPS | [sensors/preload/README.md](sensors/preload/README.md) |
| **`libtls_preload.so`** | Непривилегированный launch-time перехват TLS (`OpenSSL`/`BoringSSL`/`rustls`), HTTP/1.1, HTTP/2 (`h2c`/gRPC), HTTP/3/QUIC, PostgreSQL v3, Redis RESP2/RESP3, MySQL v10, MongoDB `OP_MSG`, Scylla/CQL v4/v5, Memcached, WebSockets RFC 6455, NATS, Kafka, RabbitMQ (AMQP 0-9-1), C ABI перехват `SQLite` (dynamic + `bundled` AArch64 трамплины), `libpq` (`diesel`), `librdkafka` (`rdkafka`), DNS (`getaddrinfo`), Rust-паник (`_Unwind_RaiseException`), `getpeername` (`server.address`/`port`), `CONSUMER → downstream` корреляция, активная W3C-инъекция (`--inject-w3c`, включая in-place `rustls` ARM64/x86_64), SPSC-кольца `TLS1` и `CRASH <sig>` | [sensors/tls-preload/README.md](sensors/tls-preload/README.md), [sensors/tls-preload/src/tls_preload.c](sensors/tls-preload/src/tls_preload.c) |
| **`libtokio_corr.so`** | Zero-code асинхронная и многопоточная корреляция (`Tokio` Vtable + `RawWakerVTable` + `spawn_blocking` + `pthread_create` + `rayon` + каналы `mpsc`/`oneshot`), детекторы `tokio.long_poll` (`RUST_AGENT_LONG_POLL_MS`), `lock.contention` (`pthread_mutex_lock` + `SYS_futex` для `std::sync::Mutex`/`parking_lot`, `RUST_AGENT_LOCK_WAIT_MS`), `tokio.blocking_fsync` (`RUST_AGENT_FSYNC_MS`), `memory.large_alloc` (`RUST_AGENT_LARGE_ALLOC_MB`) и экспорт runtime-метрик Tokio/потоков/мьютексов в OTLP Metrics | [sensors/tokio-corr/src/tokio_corr.c](sensors/tokio-corr/src/tokio_corr.c), [sensors/tokio-corr/src/waker.h](sensors/tokio-corr/src/waker.h) |
| **`tower-events`** | Адаптер NDJSON-событий `tower_http::trace::on_response` (если приложение уже публикует события Tower) | [sensors/tower-events/README.md](sensors/tower-events/README.md) |
| **`span-export`** | Универсальная библиотека непрерывной батчевой выгрузки и подключения SDK (`BatchProcessor`, `SpanExporter`, `OtlpHttpExporter`, `OneAgentExporter`, `JsonlExporter`, `MultiExporter`) | [core/span-export/README.md](core/span-export/README.md) |
| **`rust-agent-run` (`agent-runner`)** | Единая точка запуска: вызывает `sensor-probe`, автоматически включает нужные сенсоры, потоково разбирает HTTP/1.1, HTTP/2 (HPACK), HTTP/3 (QPACK/QUIC), gRPC (`tonic` streaming + encoding/message), семантику AWS/GCP/Azure SDK, GenAI/LLM (`OpenAI`/`Anthropic`/`Gemini`/`Ollama`), GraphQL, ClickHouse, ES/OpenSearch, Qdrant, PostgreSQL (`sqlx`/`diesel`), Redis, MySQL, MongoDB `OP_MSG`, Scylla/CQL, Memcached, WebSockets, SQLite, DNS, NATS, Kafka (`rdkafka` + `GZIP`/`Snappy`/`LZ4`), RabbitMQ/AMQP, `server.address`/`port` (`PEER`) и аномалии рантайма (`tokio.long_poll`, `lock.contention`, `tokio.blocking_fsync`, `memory.large_alloc`, `rust.panic`), применяет OTel-сэмплинг и выгружает батчи через `span-export` | [core/agent-runner/README.md](core/agent-runner/README.md), [core/agent-runner/src/decoders/mod.rs](core/agent-runner/src/decoders/mod.rs), [core/agent-runner/src/sampler.rs](core/agent-runner/src/sampler.rs) |
| **`static-sensor.bin`** | Freestanding PIC-сенсор (~9 КБ, без libc и без релокаций) для полностью статических ELF (`+crt-static`, без `PT_INTERP`, `FROM scratch --cap-drop=ALL --read-only`): инжектируется в RAM через `memfd_create` + `execveat`, ставит трамплины `rustls` (`ring`/`aws-lc-rs`), перехватывает сетевые syscall через `SECCOMP_RET_TRAP` (`SIGSYS` с фильтром по IP), передаёт `PEER`, инжектирует W3C и отложенно патчит Tokio `Vtable` + `RawWakerVTable` после `_dlstart_c` | [sensors/static-sensor/src/static_sensor.c](sensors/static-sensor/src/static_sensor.c), [core/agent-runner/src/memfd_inject.rs](core/agent-runner/src/memfd_inject.rs) |

## 3. Логика автовыбора сенсоров при перезапуске (`--mode auto`)

1. **`sensor-probe`** читает ELF запускаемого бинарника до старта процесса.
2. Если бинарник динамический (`PT_INTERP` присутствует — glibc Linux или динамический musl / Alpine Linux):
   - **`rust-agent-run`** проверяет `elf.interp`: при наличии `ld-musl` автоматически выбирает `musl/libtls_preload.so` и `musl/libtokio_corr.so` (без зависимости от `libgcc_s.so.1`, работают в голом Alpine), иначе — glibc-сенсоры из корня архива (`facts.libc`: `"musl"` / `"glibc"` / `"static"`).
   - **`ld_preload`** (`librust_agent_preload.so`, glibc) — TCP-метрики, открытый HTTP/1.1, TLS-метаданные.
   - **`ld_preload_tls`** (`libtls_preload.so`, без привилегий) — прямой HTTPS HTTP/1.1 и HTTP/2 для `OpenSSL`/`native-tls`, `rustls+ring` и `rustls+aws-lc-rs`, открытый HTTP/1.1 (автоматически при отсутствии `librust_agent_preload.so`), протоколы БД/брокеров и DNS, включая `stripped` и `LTO`.
   - **`tower_events`** — подключается параллельно на копию `stderr`, если в `.rodata` найден маркер `tower_http::trace::on_response`.
3. Если бинарник статический (`+crt-static`, без `PT_INTERP` — `FROM scratch` / `distroless`):
   - **`static_memfd`** (`memfd_create` + `static-sensor.bin`, **без привилегий и без eBPF**): копирует ELF в RAM, добавляет `PT_LOAD` с PIC-сенсором, запускает через `execveat(..., AT_EMPTY_PATH)` — перехватывает HTTPS (`rustls`), открытые протоколы (HTTP, БД, брокеры) и Tokio-корреляцию (отключается через `sensors.static_memfd=false` или `RUST_AGENT_NO_STATIC_MEMFD=1`).
   - При наличии событий Tower и отключённом `static_memfd` — **`tower_events`**.

## 4. Подтверждённая матрица возможностей (Docker Linux ARM64, без правок кода)

Все сценарии подтверждены в Docker с проверкой неизменности SHA-256 бинарников:

| Профиль приложения | Привилегии | Открытый HTTP/1.1 | Прямой HTTPS HTTP/1.1 | Прямой HTTPS HTTP/2 | W3C `CLIENT → SERVER` | Непрерывный батчевый экспорт |
|---|---|---|---|---|---|---|
| Динамический Rust + `OpenSSL` / `native-tls` (`stripped`, `silent`) | **не нужны** | ✅ | ✅ | ✅ | ✅ (+ активная инъекция) | ✅ OTLP / OneAgent / JSONL |
| Динамический Rust + `rustls` (`ring`, `stripped`, `silent`) | **не нужны** | ✅ | ✅ (13/13) | ✅ (13/13 out-of-order) | ✅ (13/13) | ✅ OTLP / OneAgent / JSONL |
| Динамический Rust + `rustls` (`aws-lc-rs`, LTO+`stripped`, `silent`) | **не нужны** | ✅ | ✅ | ✅ | ✅ | ✅ OTLP / OneAgent / JSONL |
| Динамический musl / Alpine Linux (`rustls+ring`, `OpenSSL 3`, `Tokio`/`Actix`/`smol`/`std`, `stripped`, `silent`) | **не нужны** | ✅ | ✅ (13/13) | ✅ (13/13 out-of-order) | ✅ (13/13 + `SERVER → DB/NATS`) | ✅ OTLP / OneAgent / JSONL |
| Любой Rust с событиями `Tower TraceLayer` (`stripped`, `static-crt`) | **не нужны** | ✅ | ✅ (13/13) | ✅ (13/13) | ✅ (при полях W3C) | ✅ OTLP / OneAgent / JSONL |
| Полностью статический `static-crt` + `rustls` / Postgres / Redis (`FROM scratch --cap-drop=ALL --read-only`, `silent`) | **не нужны** | ✅ | ✅ (13/13) | ✅ (13/13) | ✅ (13/13 + `SERVER → DB`) | ✅ OTLP / OneAgent / JSONL |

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
