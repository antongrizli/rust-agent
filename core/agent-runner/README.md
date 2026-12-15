# rust-agent-run • автономный запуск

Запускает приложение под наблюдением, не меняя его бинарник. Сборка в Docker:
`sh core/agent-runner/build.sh` → `target/linux-arm64/rust-agent-run`.

```sh
rust-agent-run [--role server|client] [--service NAME] [--spans-out FILE] \
    [--meta-out FILE] [--mode auto|preload|tower|ebpf] \
    [--exporter jsonl|otlp|oneagent] [--otlp-endpoint URL] \
    [--batch-size N] [--flush-ms MS] [--inject-w3c] -- <binary> [args...]
```

Внедрение выполняется при перезапуске приложения через `LD_PRELOAD` (без
привилегий ядра и без live attach по PID). Выгрузка спанов идёт непрерывно
порциями через [span-export](../span-export/README.md) (`jsonl`, `otlp` HTTP
`/v1/traces`, `oneagent` SDK адаптер). Флаг `--inject-w3c` включает активную
инъекцию исходящего W3C `traceparent` на `SSL_write`/`SSL_write_ex`.
Зафиксированная архитектура: [docs/architecture.md](../../ARCHITECTURE.md).

По умолчанию runner отправляет до 256 спанов за один запрос OTLP и до 32
за раз для JSONL и OneAgent. Интервал сброса составляет 200 мс.
Явное значение `--batch-size` имеет приоритет над
`OTEL_BSP_MAX_EXPORT_BATCH_SIZE` и `exporter.batch.max_batch_size` в JSON.
Если коллектор ограничивает размер запроса, задайте меньший пакет.

Для трейсов OTLP runner буферизует до 10 МиБ сериализованных пакетов
в памяти. Значение задаётся в байтах через `exporter.batch.otlp_buffer_bytes`
в JSON или `RUST_AGENT_OTLP_BUFFER_BYTES` в окружении. Переменная окружения
имеет приоритет. Значение `0` отключает дополнительный буфер.
Входная очередь по-прежнему вмещает до 2 048 спанов по умолчанию.
При длительной перегрузке коллектора она может переполниться.
Следите за `export_stats.dropped` и `export_stats.errors` в `--meta-out`.

Рядом должны лежать `sensor-probe`, `tower-events`, `librust_agent_preload.so`,
`libagent_openssl.so`, а для `rustls` — `ring-uprobe` и `ring_uprobe.bpf.o`
(каталог из `RUST_AGENT_BIN_DIR`; библиотеки можно задать
`RUST_AGENT_PRELOAD_LIB` и `RUST_AGENT_OPENSSL_LIB`). Для eBPF нужны `bpftrace`
или `ring-uprobe`, tracefs и привилегии (в Docker: `--privileged --pid=host`).

Правила auto: динамический бинарник с libc I/O → `ld_preload`; маркер
`tower_http::trace::on_response` → `tower_events` (разбор stderr, пересылка
сохраняется); динамический `libssl` + eBPF → `ebpf_openssl` (uprobes, span
HTTP/1.1 и HTTP/2); сигнатуры `ring` AES-GCM + `ring-uprobe` → `ebpf_rustls_ring`
(uprobes по смещению, HTTP/1.1 и HTTP/2 с HPACK, работает на stripped и
static-crt); статический без сигнатур + eBPF → `ebpf_tcp` (счётчики соединений). Для eBPF
процесс стартует остановленным, зонды подключаются, затем SIGCONT.
Итог (стратегии, ограничения, счётчики) — одной JSON-строкой в `--meta-out`
или stderr. Span пишутся в `--spans-out` (по умолчанию rust-agent-spans.jsonl).
Захваченный открытый текст остаётся в памяти; экспортируются только метод,
путь без query, статус, длительность, ID трассы. Метод и методика:
[ebpf-probe](../../experiments/ebpf-probe/README.md).

### Проверка родителя при HTTP/1 keep-alive

В поддерживаемых сборках Hyper задача соединения может пережить исходный
запрос. Для каждого нового запроса сенсор берёт родителя из уведомления
очереди Tokio. Если уведомления недостаточно, сенсор проверяет, какая задача
ожидает ответ через канал oneshot. Для этой проверки он использует
`process_vm_readv` только внутри инструментированного процесса. При отказе
чтения или неоднозначном результате CLIENT может остаться без родителя.
Сенсор не переносит контекст создателя распознанного соединения на весь пул.

Выбор этой логики зависит от маркеров и расположения структур в бинарнике.
Поддержаны профили Tokio 1.54.2 с Hyper 1.13.1 и Tokio 1.54.1 с Hyper 1.12.0.
Для других профилей сохраняется обычная корреляция задач, точность связи
через пул не гарантирована. HTTP/2 в эту проверку не входит.

После сборки релизного комплекта запустите `sh scripts/test-http1-pool.sh`.
Тест использует Docker без сети и локальный кеш зависимостей
`experiments/tokio-preload`. Он отправляет 2 000 запросов через общий
клиент Reqwest и сверяет для каждого CLIENT идентификаторы трейса и
родителя, а также время начала запроса. Для другой сборки укажите
абсолютный путь в `RUST_AGENT_TEST_BUNDLE`.
