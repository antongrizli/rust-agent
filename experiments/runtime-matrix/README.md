# Матрица тестовых приложений (рантаймы и версии библиотек)

Пять независимых zero-code приложений (без зависимости от `rust-agent`),
собираемых в `--release` + `strip` и проверяемых через реальный `rust-agent-run`
с контролем неизменности SHA-256 бинарников и отсутствия утечки секретов в спанах.

## Состав матрицы

| Приложение | Rust runtime | Веб-фреймворк / клиент | Протоколы в тесте |
|---|---|---|---|
| [tokio-modern](tokio-modern/Cargo.toml) | Tokio `1.54.2` (`multi_thread`) | Axum `0.8.9`, Reqwest `0.13.5` (`rustls`) | HTTP/1.1 (`SERVER` + `CLIENT`), Redis (`GET`), NATS (`HPUB` → `HMSG`) |
| [tokio-legacy](tokio-legacy/Cargo.toml) | Tokio `1.43.0` (`current_thread`) | Axum `0.7`, Reqwest `0.12` (`rustls-tls`) | HTTP/1.1 (`SERVER` + `CLIENT`), PostgreSQL v3 (`SELECT`, санитизация) |
| [actix-app](actix-app/Cargo.toml) | `actix-rt` `2.16` (`LocalSet`, `!Send`) | Actix-web `4.23` | HTTP/1.1 (`SERVER` + `CLIENT`), RabbitMQ AMQP 0-9-1 (`Basic.Publish` → `Basic.Deliver`) |
| [smol-app](smol-app/Cargo.toml) | `smol` `2.0` (`async-io`/`async-executor`, без Tokio) | `smol::net` | HTTP/1.1 (`SERVER` + `CLIENT`), MySQL v10 (`COM_QUERY`, санитизация) |
| [std-blocking](std-blocking/Cargo.toml) | `std::thread` / `std::net` (без async-рантайма) | `std::net` | HTTP/1.1 (`SERVER` + `CLIENT`), Kafka (`Produce` → `Fetch`) |

## Запуск

Перед первым запуском соберите бинарники агента (`sh build-release.sh`):

```sh
sh experiments/runtime-matrix/run.sh
# Повторный полностью офлайн-прогон после прогрева rust-agent-registry:
OFFLINE=1 sh experiments/runtime-matrix/run.sh
# Проверка под x86_64:
RUST_AGENT_ARCH=amd64 OFFLINE=1 sh experiments/runtime-matrix/run.sh
```

[verify.py](verify.py) проверяет для каждого приложения:
- код возврата `0` и автовыбор `ld_preload_tls`;
- неизменность SHA-256 `strip`-бинарника;
- наличие ожидаемых спанов (`SERVER`, `CLIENT`, `PRODUCER`, `CONSUMER`) и W3C-корреляции `trace_id`/`parent_span_id`;
- отсутствие строк `SECRET_*` (payload сообщений и SQL-литералов) в итоговом JSONL.
