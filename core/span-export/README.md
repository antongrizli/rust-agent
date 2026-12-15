# span-export • универсальная библиотека непрерывной батчевой выгрузки span

Общий слой экспорта для `rust-agent` без тяжёлых внешних SDK-зависимостей
(только `serde`, `serde_json` и `std`). Отделяет сбор телеметрии (`LD_PRELOAD`,
`tower-events`, `ring-uprobe`, `ebpf_openssl`) от конкретного бэкенда/SDK.

## Архитектура

```text
[Сенсоры: eBPF / LD_PRELOAD / Tower]
        │  SpanRecord (non-blocking enqueue)
        ▼
[BatchProcessor]  ──► ограниченная очередь (drop при переполнении)
        │             сброс порциями по max_batch_size ИЛИ flush_interval
        ▼
  trait SpanExporter
   ├── JsonlExporter          (NDJSON файл / поток)
   ├── OtlpHttpExporter       (OpenTelemetry OTLP/HTTP JSON /v1/traces + retry/backoff)
   ├── OtlpMetricsExporter    (OpenTelemetry OTLP/HTTP JSON /v1/metrics для TCP/TLS-метрик)
   ├── OneAgentExporter<S>    (адаптер Dynatrace OneAgent SDK: incoming/outgoing web request)
   ├── MultiExporter          (параллельная отправка сразу в несколько SDK)
   └── <любой новый SDK>      (реализует 1 метод: export_batch(&mut self, &[SpanRecord]))
```

## Подключение нового SDK

Чтобы подключить любой сторонний SDK (OpenTelemetry, Dynatrace OneAgent C-API,
Datadog, Jaeger, внутренний коллектор), достаточно реализовать один трейт:

```rust
use span_export::{SpanExporter, SpanRecord};

struct MySdkExporter { /* клиент / handle SDK */ }

impl SpanExporter for MySdkExporter {
    fn name(&self) -> &'static str { "my_sdk" }
    fn export_batch(&mut self, batch: &[SpanRecord]) -> Result<(), String> {
        // передать порцию спанов в SDK
        Ok(())
    }
}
```

Для **Dynatrace OneAgent SDK** достаточно реализовать `OneAgentSink`
(`trace_incoming_web_request`, `trace_outgoing_web_request`) — маппинг
`SERVER`/`CLIENT`, URL, статуса, длительности и W3C `traceparent` уже вынесен
в `OneAgentExporter`.

## Использование из `rust-agent-run`

```sh
# Непрерывная батчевая отправка в OpenTelemetry OTLP/HTTP коллектор
rust-agent-run --role server --service orders \
    --exporter otlp --otlp-endpoint http://127.0.0.1:4318/v1/traces \
    --batch-size 32 --flush-ms 200 -- ./my-app

# Подключение к УЖЕ ЗАПУЩЕННОМУ процессу без перезапуска (OneAgent SDK адаптер)
rust-agent-run --role server --service orders \
    --exporter oneagent --spans-out oneagent.jsonl \
    --batch-size 16 --flush-ms 200 --attach-pid <PID>
```

### Буфер отправки OTLP

`BatchProcessor::start_otlp` с ненулевым лимитом разделяет сериализацию
и отправку по двум потокам. Порядок пакетов сохраняется. Лимит учитывает
выделенную ёмкость JSON-буферов, включая отправляемый пакет до завершения
повторных попыток. Память выделяется по мере необходимости. После отправки
сериализатор может повторно использовать её для следующего пакета.

Лимит не ограничивает RSS процесса. Дополнительно расходуется память
на входную очередь записей, формируемый пакет, HTTP-запрос и TLS.
Пакет больше лимита отправляется отдельно после завершения предыдущих.
Пока он отправляется, сериализация следующих пакетов приостановлена.
При исчерпании бюджета ждёт поток сериализации. Вызов `enqueue` остаётся
неблокирующим. Входная очередь может отбрасывать спаны при заполнении.
Завершение по таймауту не гарантирует доставку оставшихся данных.
