# Бенчмарк overhead и OTLP traces + metrics (520 HTTPS HTTP/2 запросов)

```sh
# Подготовить stripped-приложение в Docker volume, если его там ещё нет
sh experiments/rust-runtime-probe/run.sh
sh build-release.sh
sh experiments/overhead-bench/run.sh > experiments/overhead-bench/results.jsonl
```

100% непривилегированный Docker Linux ARM64 (`--network none --read-only --tmpfs /tmp:exec`).
Стенд: тихий `stripped` Axum/Hyper/h2/rustls (`/target/rrp/stripped`), 1 прогревочный
раунд + 40 измерительных раундов по 13 параллельных HTTPS HTTP/2 запросов (520
измерительных / 533 всего). Скрипт загружает runner и сенсоры из `target/dist/rust-agent-linux-$arch`.
Проверяется доставка ровно 533 спанов SERVER. Счётчик `otlp.spans` включает также
аномалии рантайма и должен совпасть с `export_stats.exported`.

## Диагностика потерь

При запуске через `rust-agent-run --meta-out meta.json` в итоговой записи доступны:

- `capture_stats.events_read` — сколько событий получил поток чтения сенсора.
- `capture_stats.spans_decoded` — сколько спанов сформировал этот декодер до сэмплирования, включая завершение процесса.
- `capture_stats.ring_dropped` — последнее полученное число событий, отброшенных кольцевыми буферами C-сенсора. При аварийном завершении последние изменения могут не дойти. Для статического пути значение равно `null`.
- `export_stats.dropped` — сколько спанов отклонила очередь экспортёра для всех источников.

У одного запроса может быть несколько событий. Числа отброшенных событий и спанов нельзя складывать. Если поток чтения не запускался или его статистика недоступна, `capture_stats` равен `null`.

## Исторические результаты

Исходный замер — [results.jsonl](results.jsonl).

| Метрика | Baseline (без агента) | `rust-agent-run` (OTLP traces + metrics) | Разница |
|---|---:|---:|---|
| `round_p50_ms` (раунд из 13 запросов) | 98.08 мс | 98.29 мс | **+0.21 мс (+0.2%)** |
| `round_p95_ms` | 102.32 мс | 103.30 мс | **+0.98 мс (+0.96%)** |
| `round_p99_ms` | 102.77 мс | 103.34 мс | **+0.57 мс (+0.55%)** |
| Throughput | 135.7 req/s | 140.2 req/s | в пределах шума |
| RSS сервера | 5.2 МБ | 8.8 МБ | +3.6 МБ (`.so` в памяти) |
| RSS процесса `rust-agent-run` | — | **4.0 МБ** (`3988 КБ`) | — |
| OTLP `/v1/traces` | — | **533 / 533 span** (19 батчей) | 0 потерь, 0 ошибок |
| OTLP `/v1/metrics` | — | **4 снимка (148 метрик)** | 0 потерь, 0 ошибок |
