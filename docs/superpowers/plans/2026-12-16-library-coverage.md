# Rust backend library coverage Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox syntax for tracking.

**Goal:** Воспроизводимая проверка 30 библиотек в Linux без SDK агента.

**Architecture:** Изолированные приложения в `experiments/runtime-matrix/<app>`, каждое со своим Cargo.toml, Cargo.lock и src/main.rs. Запуск через rust-agent-run с JSONL, проверка метаданных и дерева в Python. Синтетические проверки декодера остаются отдельным уровнем.

**Tech Stack:** Rust, Docker, Python unittest, Jaeger v2.

**Spec:** AGENTS.md и список 30 библиотек из оценки 16 декабря 2026.

## Global Constraints

Для каждой строки сначала воспроизвести провал проверки на отсутствующем или неверном дочернем спане, затем добавить вызов реальной библиотеки и повторить запуск. Проверять release + strip, неизменность SHA256, код выхода, отсутствие SECRET_, корректные trace_id и parent_span_id, отсутствие лишних спанов. Закрепить Cargo.lock и повторить с OFFLINE=1. Отдельно фиксировать версии, архитектуру, TLS и способ линковки. Доля загрузок не измеряет пользователей.

## Review Focus

- Повторное соединение и два запроса не должны смешивать трассы.
- При отказе сервера нужен статус ошибки без содержимого ответа.
- При дроблении чтения и обрыве не должно возникать ложных успешных спанов.
- Статический SQLite проверить отдельно от перехвата динамических символов.
- При параллельных задачах и пулах исключить привязку к чужому родителю.

## Этапы

Пути ниже относительно experiments/runtime-matrix. Для отдельных стендов команда проверки — sh <app>/run.sh, для общей матрицы — sh run.sh.

- [ ] 1. В run.sh и verify.py повторить tokio-modern, tokio-legacy и actix-app (axum, reqwest, actix-web). Для hyper повторить ../context-lab/run.sh и для tokio-postgres — стенд ../real-db-e2e. Проверять CLIENT → SERVER → SELECT для PostgreSQL.
- [x] 2. ureq-app через run.sh и verify.py. Два GET со статусами 200 и 503, ровно две независимые пары CLIENT → SERVER. Добавить отрицательные примеры в test_verify.py.
- [ ] 3. ws-app с tokio-tungstenite. Проверить upgrade, обмен сообщениями, закрытие и отсутствие содержимого кадров. tonic-app с tonic. Проверить unary Health, путь RPC, статус gRPC и привязку SERVER к CLIENT. Затем добавить обрыв и streaming.
- [ ] 4. sqlite-app с rusqlite и sqlx. Выполнить SELECT внутри обработчика, проверить родителя SQLite и отсутствие литералов. Повторить со статической сборкой и явно указать ограничения.
- [x] 5. redis-app с redis. Проверить GET, промах и ошибку на локальном Redis. В pg-app с sqlx, diesel и sea-orm повторить параметризованный SELECT и отказ транзакции на PostgreSQL, проверить конкурентное использование пула.
- [x] 6. mysql-app для mysql и mysql_async, mongo-app для mongodb, scylla-app для scylla, clickhouse-app для clickhouse. Запускать по одному локальному сервису, проверять SELECT или find, ошибку и родителя SERVER. Для ClickHouse различать HTTP и семантику БД.
- [x] 7. broker-app с rdkafka, lapin и async-nats. На локальных брокерах проверить SERVER → PRODUCER → CONSUMER, повторную доставку и отсутствие payload.
- [x] 8. web-app с warp, rocket, salvo, poem, tide и клиентами isahc, surf. Для каждого отдельно повторить контракт шага 2, затем keep-alive и TLS.
- [x] 9. mqtt-app с rumqttc и локальным MQTT-брокером. Реализовать в core/agent-runner/src/decoders/mqtt.rs разбор PUBLISH, QoS 0/1, PUBACK и ограничение длины. Не экспортировать CONNECT credentials и payload.
- [x] 10. tds-app с tiberius и SQL Server. В core/agent-runner/src/decoders/tds.rs начать с SQL Batch, RPC, DONE и ERROR, исключить LOGIN7 и параметры. Отдельно проверить шифрованный транспорт.

## Приёмка

- [ ] Для каждого нового протокола добавить распознавание в сенсоре и LiveDecoder, модуль в decoders/mod.rs, offline unit-тесты split/truncated/error/redaction/drain, сценарий в core/agent-runner/tests/common/fixtures.rs и COVERED_DECODERS с verify_hierarchy в core/agent-runner/tests/sensor_hierarchy.rs.
- [ ] Запустить sh scripts/test-fast.sh и sh scripts/test-jaeger-hierarchy.sh. Проверить матрицу на arm64 и amd64, публиковать только прошедшие конфигурации.


## Результат первого этапа на Linux ARM64

- [x] Девять приложений общей матрицы прошли офлайн, включая пять новых библиотек. Повтор с UREQ_SPLIT_STATUS=1 проверяет восстановление строки статуса.
- [x] WebSocket связывает сообщения с HTTP 101 при отсутствии контекста задачи. Unary Health/Check с явным traceparent не классифицируется как streaming при пустом END_STREAM. Пустая тема Kafka отбрасывается при разборе Produce.
- [x] rusqlite и sqlx проверены с системной SQLite в задаче Tokio. Ограничения и команды воспроизведения приведены в experiments/runtime-matrix/README.md.
- [x] Связать обе стороны tonic без явного traceparent в одном процессе по h2c loopback. Исправить корреляцию SQLite в блокирующем обработчике. Повторить тесты с TONIC_AUTO_CONTEXT=1 и SQLITE_BLOCKING=1.

## Результат этапа 5 на Linux ARM64

- [x] Redis 7 прошёл GET, промах и WRONGTYPE в Tokio и с блокирующим HTTP.
- [x] PostgreSQL 16 прошёл две параллельные транзакции для SQLx, SeaORM и Diesel. У Diesel создание пула выполняется в отдельном запросе прогрева, четыре SET проверяются в дереве этого запроса.
- [x] OFFLINE=1 sh experiments/runtime-matrix/run-coverage.sh, sh scripts/test-fast.sh и sh scripts/test-jaeger-hierarchy.sh прошли. В матрице Jaeger 20 трасс и 84 спана без сирот.

## Результат этапа 6 на Linux ARM64

- [x] Межпроцессный tonic Health/Check по h2c с автоматическим и явным контекстом, последовательные запросы на одном соединении SQLx SQLite, стартовые SET в diesel-eager.
- [x] Проверены по отдельности MySQL 8.4 с mysql и mysql_async, MongoDB 7.0, ScyllaDB 6.2 с отдельной сессией на запрос и ClickHouse 25.8 по HTTP. Общая команда `sh experiments/runtime-matrix/run-databases.sh`.
- [x] test-fast.sh и test-jaeger-hierarchy.sh прошли. В матрице Jaeger 21 трасса и 89 спанов без сирот.
- [x] SCYLLA_SHARED=1 с RUST_AGENT_CQL_COPY=1. Проверены две параллельные задачи и общий писатель, 18 спанов. Без общей сессии проверено 20 спанов.
- [ ] Проверить очередь команд SQLite без повторной парковки потока.
- [ ] Проверить AMD64, статическую SQLite и повторные gRPC-вызовы на одном межпроцессном соединении.

## Результат этапа 7 на Linux ARM64 с glibc

- [x] rdkafka 0.38 на Apache Kafka 3.9.1 и Redpanda 23.3.10. Два чтения одного offset. Metadata v12, Fetch v16 и ответ по частям. Сбой до полного подтверждения публикации сохраняет спан с ошибкой.
- [x] lapin 2.5.5 на RabbitMQ 4. Повторная доставка после nack с requeue, проверка флага redelivered.
- [x] async-nats 0.42 на NATS 2 JetStream. Две доставки после истечения срока подтверждения первой.
- [x] Пройдены run-coverage.sh, оба режима scylla-app, broker-app, test-fast.sh и test-jaeger-hierarchy.sh. В Jaeger 23 трассы и 96 спанов без сирот.
- [x] Общий producer и автоматическая передача без заголовков приложения. Проверены две последовательные публикации одинаковых сообщений на каждом брокере, два независимых дерева по пять спанов.
- [x] Проверить два параллельных HTTP-обработчика с общим соединением и одинаковыми сообщениями. Проверить TLS через OpenSSL, разделение полных публикаций в одной записи и повтор после частичной отправки.
- [x] async-nats 0.42.0 с rustls без X-Agent-Pad. Агент добавляет контекст перед шифрованием в rustls 0.23.49 без пересборки приложения. Проверены обычный publish и publish_with_headers, сохранение пользовательского заголовка и независимые родители.
- [x] Две записи одного Kafka RecordBatch v2 в одной партиции через TCP и TLS. Проверяются размер каждой записи, два чтения и точные связи с HTTP-запросами.
- [x] Сжатые RecordBatch v2 через FutureProducer::send в готовом бинарнике с rdkafka 0.38.0 и librdkafka 2.16.0. Проверены gzip, Snappy, LZ4 и Zstandard, несколько пакетов одной партиции в декодере.
- [x] Linux ARM64 и x86_64 с glibc. Проверены готовые бинарники без символов, три байта в NATS с rustls, откат traceparent после отказа при выборе партиции Kafka и четыре кодека через TLS. В тесте x86_64 клиент запускается под эмуляцией, брокер на ARM64.
- [x] Поиск функций по ELF-символам без сигнатур. На готовых ARM64-бинарниках проверены наборы Rust 1.99.0 / rustls 0.23.43 / librdkafka 2.12.1 и Rust 1.100.1 / rustls 0.23.49 / librdkafka 2.16.0. Второй набор также проверен на x86_64 под эмуляцией. В режиме поиска по символам для stripped нужен файл той же сборки.
- [x] Запустить те же три stripped-бинарника с RUST_AGENT_BROKER_PORTABLE=1 без файлов символов и сканирования инструкций. Пройдено 15 проверок NATS и Kafka по TLS, SHA-256 клиентов сохранены. Ограничения описаны в experiments/runtime-matrix/broker-app/README.md.
- [ ] Проверить альтернативные аллокаторы и несколько партиций.

## Результат этапа 8 на Linux ARM64 с glibc

- [x] В одном приложении web-app попарно запущены пять серверов и два клиента. По каждой паре проверены HTTP/1.1 и HTTPS до локального прокси, keep-alive, ответы 200 и 503, отсутствие секретов и независимые трассы.
- [x] OFFLINE=1 sh experiments/runtime-matrix/run-web-brokers.sh прошёл 26 проверок. Дополнительно прошли Redpanda, SCYLLA_SHARED=1 и run-coverage.sh.
- [x] test-fast.sh и test-jaeger-hierarchy.sh прошли. В матрице Jaeger 25 трасс и 112 спанов без сирот.
- [ ] Отдельно проверить завершение TLS в самих фреймворках и запуск на AMD64.

## Результат этапов 9 и 10 на Linux ARM64 с glibc

- [x] Mosquitto 2 и rumqttc 0.25.1 по TCP и через native-tls. В каждом дереве два HTTP-спана и двенадцать спанов MQTT. Для QoS 1 идентификаторы разделены по соединению и направлению.
- [x] Tiberius 0.12.3 по TCP с тестовым сервером TDS и с обязательным TLS на SQL Server 2022 Developer в контейнере linux/amd64. SQL Batch, RPC и ошибка 8134 после метаданных результата.
- [x] Проверить отдельные деревья одновременных публикаций с подтверждениями Kafka в обратном порядке. После добавления общего сценария Kafka, NATS, MQTT 5 и MARS в Jaeger v2 проверено 32 трассы и 150 спанов без сирот.
- [x] MQTT 5 и 3.1.1, QoS 0/1/2, раздельные подтверждения, отрицательный PUBREC, повтор и аварийное завершение.
- [x] SQL Server 2022 с MARS через тестовый адаптер поверх входа tiberius. Два SMP-потока по одному сокету. Отдельно проверены FIN, фрагментация и обратный порядок ответов.
- [x] MARS с полным TLS на SQL Server Developer. Проверены два SQL Batch на одном TLS-соединении после зашифрованного входа и признак tls.established в обоих спанах.
- [ ] Проверить дополнительные типы метаданных TDS и MQTT 5 Topic Alias без имени темы.
