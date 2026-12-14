# Бенчмарк overhead и OTLP traces + metrics (520 HTTPS HTTP/2 запросов)

```sh
sh build-release.sh
sh experiments/overhead-bench/run.sh > experiments/overhead-bench/results.jsonl
```

100% непривилегированный Docker Linux ARM64 (`--network none --read-only --tmpfs /tmp:exec`).
Стенд: тихий `stripped` Axum/Hyper/h2/rustls (`/target/rrp/stripped`), 1 прогревочный
раунд + 40 измерительных раундов по 13 параллельных HTTPS HTTP/2 запросов (520
измерительных / 533 всего). Результаты — [results.jsonl](results.jsonl).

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
