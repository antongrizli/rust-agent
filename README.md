# rust-agent

Агент собирает трассировки Rust-приложений. Для автономного запуска начните с
[agent-runner](core/agent-runner/README.md). Для интеграции в код приложения
используйте библиотеку [rust-agent](src/lib.rs).

## Где искать код

| Каталог | Назначение |
|---|---|
| [src/core](src/core/) | Ядро библиотеки — спаны, атрибуты, W3C-контекст, асинхронные задачи и мост C ABI |
| [src/helpers/webservers](src/helpers/webservers/) | Серверные middleware для Actix Web и Axum |
| [src/helpers/http_clients](src/helpers/http_clients/) | Исходящие HTTP-запросы через reqwest |
| [src/helpers/messaging](src/helpers/messaging/) | Передача контекста через брокеры сообщений |
| [src/helpers/database](src/helpers/database/) | PostgreSQL и обработка SQL |
| [src/helpers/rpc](src/helpers/rpc/) | Клиентские и серверные вызовы gRPC |
| [src/helpers/tracing](src/helpers/tracing/) | Связь tracing с контекстом агента |
| [core/agent-runner](core/agent-runner/) | Запуск процесса, выбор сенсоров, сэмплирование и [скрипты BPF](core/agent-runner/bpf/) |
| [core/agent-runner/src/decoders](core/agent-runner/src/decoders/) | Разбор HTTP/1, HTTP/2, PostgreSQL, Redis, MySQL, NATS, Kafka, RabbitMQ/AMQP и `TKE1` |
| [core/span-export](core/span-export/README.md) | Очередь и пакетная отправка спанов в OTLP, OneAgent и JSONL |
| [sensors/preload](sensors/preload/README.md) | Rust-сенсор сокетов, HTTP и метаданных TLS |
| [sensors/tls-preload](sensors/tls-preload/README.md) | C-сенсор TLS и передачи контекста |
| [sensors/tower-events](sensors/tower-events/README.md) | Чтение событий Tower из журналов приложения |
| [tools/sensor-probe](tools/sensor-probe/README.md) | Анализ ELF и окружения для выбора сенсоров |
| [tools/scripts](tools/scripts/) | Извлечение сигнатур из ELF |
| [examples](examples/) и [tests](tests/) | Примеры использования библиотеки и интеграционные тесты |
| [experiments](experiments/) | Экспериментальные сенсоры, стенды и проверки совместимости |
| [deploy](deploy/README.md) | Конфигурация и запуск демонстрационного окружения |

[Архитектура и выбор сенсоров](ARCHITECTURE.md) описывают путь данных от приложения до экспортёра.

## Проверка и сборка

Выполняйте команды из корня репозитория. Корневой Cargo workspace включает библиотеку и
`sensors/preload`. Остальные Rust-компоненты имеют собственные манифесты и lock-файлы.

```sh
cargo test --locked --all-features -p rust-agent
cargo test --locked --manifest-path core/agent-runner/Cargo.toml
sh build-release.sh
```

Последняя команда запускает Docker, проверяет компоненты и создаёт
`target/dist/rust-agent-linux-arm64.tar.gz`. Для x86-64 используйте
`RUST_AGENT_ARCH=amd64 sh build-release.sh`.
