# Матрица тестовых приложений (рантаймы и версии библиотек)

Девять независимых zero-code приложений (без зависимости от `rust-agent`),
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
| [ureq-app](ureq-app/Cargo.toml) | std::thread | ureq 3.6 | HTTP/1.1 без TLS, два GET с явным traceparent, 200 и 503, проверка Authorization на утечку |
| [ws-app](ws-app/Cargo.toml) | Tokio | tokio-tungstenite | HTTP 101, текстовый и бинарный кадры, CLOSE, привязка сообщений к соответствующей стороне upgrade |
| [tonic-app](tonic-app/Cargo.toml) | Tokio | tonic, tonic-health | gRPC Health/Check по h2c с автоматической корреляцией или явным traceparent, один unary RPC, без лишних спанов |
| [sqlite-app](sqlite-app/Cargo.toml) | Tokio | rusqlite, sqlx | Динамическая libsqlite3, два SELECT внутри HTTP-обработчика, проверка родителей и санитизации |

## Запуск

Перед первым запуском соберите бинарники агента (`sh build-release.sh`):

```sh
sh experiments/runtime-matrix/run.sh
# Подмножество по имени каталога
sh experiments/runtime-matrix/run.sh ws-app tonic-app sqlite-app ureq-app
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

### Диагностика фрагментации HTTP/1.1

`OFFLINE=1 UREQ_SPLIT_STATUS=1 sh experiments/runtime-matrix/run.sh` разделяет
строку статуса сразу после пробела в `HTTP/1.1 `. Ожидания остаются строгими,
по два спана на запрос. Сенсор собирает первые 12 байт статуса отдельно для чтения и записи.
В обычном режиме стенд отправляет весь ответ одним вызовом write_all.


### Расширенный прогон с Redis и PostgreSQL

```sh
sh experiments/runtime-matrix/run-coverage.sh
# После загрузки образов и зависимостей
OFFLINE=1 sh experiments/runtime-matrix/run-coverage.sh
```

Скрипт проверяет девять основных приложений, дополнительные режимы tonic, SQLite и ureq,
затем [Redis](redis-app/README.md) и [PostgreSQL](pg-app/README.md). Для БД создаются
изолированные контейнеры без публикации портов. Существующие экземпляры не используются.

- Для tonic по умолчанию клиент не задаёт traceparent. В пределах одного процесса агент сопоставляет активный h2c-поток с обратной парой loopback-адресов и портов, тем же номером потока, методом и путём. При включённой инъекции W3C агент может дополнить первый полный HEADERS в writev заголовком traceparent. Вариант `TONIC_AUTO_CONTEXT=0` проверяет явный W3C-контекст.
- `SQLITE_BLOCKING=1` запускает два обработчика на разных потоках с барьером. Строка запроса и заголовки читаются раздельно. Каждый поток выполняет запросы обоих драйверов.
- `REDIS_BLOCKING=1 sh experiments/runtime-matrix/redis-app/run.sh` проверяет блокирующие чтения HTTP и повторное использование одного подключения к Redis.

Межпроцессный тест `sh experiments/runtime-matrix/tonic-app/run-pair.sh` запускает два агента.
Автоматическая вставка проверена для первого unary POST по h2c в одном элементе writev.
В режиме `TONIC_AUTO_CONTEXT=0` проверяются исходные идентификаторы W3C.
Режим `SQLITE_REUSE=1` проверяет три последовательных запроса на одном соединении SQLx.
Оба теста входят в run-coverage.sh. Проверено на Linux ARM64 с glibc без TLS.

## Отдельная матрица баз данных

`sh experiments/runtime-matrix/run-databases.sh` последовательно запускает
[MySQL](mysql-app/README.md), [MongoDB](mongo-app/README.md),
[ScyllaDB](scylla-app/README.md) и [ClickHouse](clickhouse-app/README.md).
Для первого запуска нужны место для четырёх образов и доступ к сети.
Для запуска одного сервиса используйте run.sh соответствующего каталога.
Для ScyllaDB выполняются оба варианта, с отдельными сессиями и с одной общей.
Режим SCYLLA_SHARED=1 включает дополнительный перехват копирования буферов CQL.

## Брокеры сообщений

`sh experiments/runtime-matrix/broker-app/run.sh` проверяет Apache Kafka, RabbitMQ и
NATS JetStream. В режиме `BROKER_AUTO=1` два HTTP-запроса используют общий
producer без явного traceparent в приложении. [Команды запуска и ограничения](broker-app/README.md).

## HTTP-фреймворки и клиенты

[web-app](web-app/README.md) проверяет warp, Rocket, Salvo, Poem и Tide с isahc и Surf.
Клиент выполняет два запроса по одному соединению. В режиме WEB_TLS=1 локальный
прокси завершает TLS и передаёт HTTP/1.1 приложению.

`sh experiments/runtime-matrix/run-web-brokers.sh` выполняет обе матрицы в двух
режимах. Для полностью автономного повтора после загрузки образов и зависимостей
задайте `OFFLINE=1`.

## Конкурентные публикации, MQTT и SQL Server

После сборки агента и сенсоров выполните из корня проекта

```sh
sh experiments/runtime-matrix/run-broker-data.sh
DATA_TLS=1 sh experiments/runtime-matrix/run-data.sh mqtt-app
sh experiments/runtime-matrix/run-data.sh tds-app
```

Первый скрипт запускает [конкурентные сценарии брокеров](broker-app/README.md),
Mosquitto по TCP и через локальный TLS-прокси, затем тестовый сервер TDS.
При принятой лицензии SQL Server Developer переменная `ACCEPT_EULA=Y`
добавляет реальный SQL Server 2022 в общую матрицу или выбирает его при
отдельном запуске tds-app. Контейнер linux/amd64 запускается без сети
хоста со случайным паролем. Только для этого стенда клиент доверяет
самоподписанному сертификату SQL Server. Оба сценария требуют TLS после
PRELOGIN. При `MARS=1` тестовый адаптер использует кодек входа tiberius 0.12.3
в памяти, проверяет поддержку MARS и шифрования сервером, затем передаёт
LOGIN7 и оба SMP-потока по одному соединению native-tls. Публичный API
tiberius 0.12.3 не предоставляет MARS. Проверка требует `tls.established=true`
на обоих SQL-спанах, разных номеров сессий и ожидаемых статусов.

Для async-nats с rustls и сжатых Kafka RecordBatch агент добавляет контекст
при запуске готового приложения на Linux ARM64 и x86_64 с glibc.
Для полностью stripped-клиентов доступен [режим без символов и машинных сигнатур](broker-app/README.md#stripped-clients-without-symbol-files).
Он требует таблицы раскрутки стека ELF, а для NATS также метаданные tokio-rustls.
По умолчанию агент может использовать символы ELF из приложения или файла с тем же GNU Build ID.
[Матрица версий](broker-app/README.md#reproduce-the-symbol-only-matrix)
проверяет запуск с отключёнными сигнатурами.
`BROKER_BINARY=/абсолютный/путь/broker-app` пропускает сборку тестового клиента.
Для отдельной проверки gzip, Snappy, LZ4 и Zstandard запустите
`sh experiments/runtime-matrix/run-compressed.sh`. Укажите `OFFLINE=1`
после загрузки зависимостей.

Сенсоры `mqtt` и `tds` включены по умолчанию. Для распознавания нужен
начальный пакет соединения. Для MQTT 3.1.1 и 5 проверены PUBLISH с QoS 0, 1 и 2,
PUBACK, повторы DUP, PUBREC, PUBREL и PUBCOMP. В MQTT 5 длина свойств
исключается из размера сообщения, код отказа экспортируется числом.
Поддерживаются публикации с явным именем темы. Лимит пакета 64 КиБ. В тесте rumqttc опрашивает
event loop в задаче HTTP-обработчика. Обе стороны MQTT наследуют локальный
контекст. Агент не меняет тело сообщения для передачи контекста между
процессами. Декодер TDS отслеживает один запрос на соединение или на каждую
логическую сессию MARS. FIN закрывает незавершённый запрос с ошибкой.
В спаны попадают разрешённая операция и, когда распознан ERROR, номер ошибки.
Проверки отклоняют спаны с тестовыми паролями, параметрами или телом сообщения.
