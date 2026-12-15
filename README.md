# rust-agent

Zero-code агент для сбора трассировок Rust-приложений без изменений в исходном коде. Для автономного запуска начните с
[agent-runner](core/agent-runner/README.md).

## Где искать код

| Каталог | Назначение |
|---|---|
| [src/core](src/core/) | Базовые примитивы трассировки — спаны, атрибуты, W3C-контекст (используются внутренними сенсорами, например `tower-events`) |
| [core/agent-runner](core/agent-runner/) | Запуск процесса, выбор сенсоров, сэмплирование и [скрипты BPF](core/agent-runner/bpf/) |
| [core/agent-runner/src/decoders](core/agent-runner/src/decoders/) | Разбор HTTP/1, HTTP/2, HTTP/3 (QPACK/QUIC), gRPC (`tonic`), AWS/GCP/Azure SDK, GenAI/LLM (`OpenAI`/`Anthropic`/`Gemini`/`Ollama`), GraphQL, ClickHouse, ES/OpenSearch, Qdrant, PostgreSQL (`sqlx`/`diesel`), Redis, MySQL, MongoDB, Scylla/CQL, Memcached, WebSockets, SQLite, DNS (`getaddrinfo`), NATS, Kafka (`rdkafka` + `GZIP`/`Snappy`/`LZ4`), RabbitMQ/AMQP, `TKE1` и аномалий рантайма (`tokio.long_poll`, `lock.contention`, `tokio.blocking_fsync`, `memory.large_alloc`, `rust.panic`) |
| [core/span-export](core/span-export/README.md) | Очередь и пакетная отправка спанов в OTLP, OneAgent и JSONL |
| [sensors/preload](sensors/preload/README.md) | Rust-сенсор сокетов, HTTP и метаданных TLS |
| [sensors/tls-preload](sensors/tls-preload/README.md) | C-сенсор TLS и передачи контекста |
| [sensors/tower-events](sensors/tower-events/README.md) | Чтение событий Tower из журналов приложения |
| [tools/sensor-probe](tools/sensor-probe/README.md) | Анализ ELF и окружения для выбора сенсоров |
| [tools/scripts](tools/scripts/) | Извлечение сигнатур из ELF |
| [tests](tests/) | Интеграционные тесты ядра |
| [experiments](experiments/) | Экспериментальные сенсоры, стенды и проверки совместимости |
| [deploy](deploy/README.md) | Конфигурация и запуск демонстрационного окружения |

[Архитектура и выбор сенсоров](ARCHITECTURE.md) описывают путь данных от приложения до экспортёра.

## Проверка и сборка

Выполняйте команды из корня репозитория. Корневой Cargo workspace включает библиотеку и
`sensors/preload`. Остальные Rust-компоненты имеют собственные манифесты и lock-файлы.

```sh
cargo test -p rust-agent
cargo test --locked --manifest-path core/agent-runner/Cargo.toml
sh build-release.sh
```

Последняя команда запускает Docker, проверяет компоненты под glibc и musl и создаёт
единый dual-ABI архив `target/dist/rust-agent-linux-arm64.tar.gz` (статические musl CLI-бинарники
`rust-agent-run`/`sensor-probe`/`tower-events`, glibc-сенсоры в корне и `musl/*.so` для Alpine Linux;
`rust-agent-run` автоматически выбирает нужный ABI по `PT_INTERP` целевого приложения). Для x86-64
используйте `RUST_AGENT_ARCH=amd64 sh build-release.sh`.
