# Надёжность: краш приложения, таймаут выхода, FIFO и дедупликация

```sh
sh experiments/reliability-probe/run.sh > experiments/reliability-probe/results.jsonl
```

100% непривилегированный Docker Linux ARM64 (`--network none --read-only --tmpfs /tmp:exec`).
Результаты — [results.jsonl](results.jsonl).

| Проверка | Сценарий | Результат |
|---|---|---|
| Краш посреди запроса (`SIGABRT`) | OpenSSL stripped сервер: `/ok` → 200, на `/boom?token=SECRET` вызывает `abort()` | Код выхода `134` (`128+6`); 2/2 span: `/ok` (`200`) и `/boom` (`ERROR`, `outcome="crash"`, `error.type="process_crash"`, `process.exit.signal="SIGABRT"`, 0 секретов) |
| Зависший OTLP-коллектор | `--exporter otlp --shutdown-ms 250` к «чёрной дыре» TCP | Выход за **281 мс** (не зависает) |
| Дедупликация + FIFO без роста диска | 5×13 = 65 HTTPS HTTP/2 запросов на `stripped` Axum с включённым `Tower` | **65 / 65 span** (5 батчей, 0 потерь, 0 дублей: `tower_events` автоматически отключён при активном `ld_preload_tls`) |
