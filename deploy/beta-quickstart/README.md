# rust-agent Beta 1 — Быстрый старт (5 минут, без правок кода)

Этот пакет позволяет запустить **zero-code трассировку** любого динамического Rust-сервиса (Linux glibc, ARM64 или x86_64, включая `release` / `LTO` / `stripped`) с отправкой трасс по OTLP в Jaeger, Grafana Tempo, Datadog или Dynatrace.

## Что работает из коробки без SDK
- **Сетевые протоколы**: HTTP/1.1, HTTP/2, gRPC (`h2c` + Trailers), TLS (`OpenSSL`/`native-tls`, `rustls`+`ring`/`aws-lc-rs`), PostgreSQL v3, MySQL v10, Redis RESP2/3, NATS, Kafka, RabbitMQ (AMQP 0-9-1).
- **Внутрипроцессная корреляция Tokio (`libtokio_corr.so`)**: автоматически связывает входящий HTTP `SERVER`-запрос с исходящими вызовами БД, брокеров и HTTP внутри той же задачи, дочерних `tokio::spawn` и пула Hyper (проверено на Tokio `1.43.0` и `1.54.x`).
- **Fail-safe**: если бинарник не использует Tokio (`smol`, `std::thread`) или профиль Tokio/rustc не прошёл строгую валидацию — коррелятор безопасно отключается до `mprotect`, а сетевой захват продолжает работать без сбоев.

## 1. Поднять локальный Jaeger (OTLP)

```sh
docker compose -f deploy/beta-quickstart/docker-compose.yml up -d
```

UI откроется на `http://localhost:16686`.

## 2. Распаковать релиз агента

```sh
tar -xzf target/dist/rust-agent-linux-arm64.tar.gz -C /opt/rust-agent
# Для x86_64:
# tar -xzf target/dist/rust-agent-linux-amd64.tar.gz -C /opt/rust-agent
```

## 3. Запустить ваш Rust-сервис под агентом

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

### Полезные флаги для бета-тестировщиков
- `--tokio-corr auto|on|off` — управление внутрипроцессной корреляцией Tokio (по умолчанию `auto`: включается только для Tokio-бинарников).
- `--exporter jsonl --spans-out /tmp/spans.jsonl` — локальная отладка без коллектора.
- `--meta-out /tmp/meta.json` — диагностический JSON: выбранные стратегии, статус `tokio_corr`, статистика экспорта.

## 4. Измеренные накладные расходы `libtokio_corr.so` (ARM64, 3 серии, медианы)

| Параллельных запросов | Без агента, RPS | С `libtokio_corr.so`, RPS | Потери RPS | CPU на запрос, мкс | p99, мкс |
|---:|---:|---:|---:|---:|---:|
| 1 | 14 304 | 13 952 | 2,46% | 37,40 → 39,01 (+1,61) | 117 → 115 |
| 16 | 76 403 | 75 250 | 1,51% | 43,22 → 44,10 (+0,88) | 366 → 369 |
| 64 | 84 674 | 83 319 | 1,60% | 40,54 → 41,50 (+0,96) | 1178 → 1180 |

## 5. Известные границы Beta 1
- Наследование контекста через `tokio::spawn` требует стандартного системного аллокатора glibc (под `jemalloc`/`mimalloc` работает корреляция внутри одной задачи без падений).
- При мультиплексировании >1 одновременного HTTP/2-потока на одном соединении контекст задачи очищается для гарантии `0` ложных связей.
- Сжатые Kafka `RecordBatch` (`gzip`/`lz4`/`zstd`/`snappy`) и активная W3C-инъекция внутри `rustls` запланированы на Beta 2.
