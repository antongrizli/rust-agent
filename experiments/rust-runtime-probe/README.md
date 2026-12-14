# Матрица сенсоров для готового Rust-бинарника

Воспроизведение из корня проекта (Docker Linux ARM64):

```sh
sh tools/sensor-probe/build.sh
sh experiments/rust-runtime-probe/run.sh > experiments/rust-runtime-probe/results.jsonl
```

[results.jsonl](results.jsonl): 6 строк `static` (свойства ELF и план сенсоров),
30 запусков пары клиент/сервер, строка `sha256_unchanged`. Стенд тот же, что в
[http-events](../http-events/README.md): прямой HTTPS, Axum 0.8.9, Hyper 1.13.1,
Reqwest 0.13.5, Tokio 1.54.2, h2 0.4.21, rustls 0.23.49, tower-http 0.6.11.
Сеть отключена, SHA-256 всех шести бинарников до и после совпал.

## Сборки и что в них сохранилось

| Сборка | Размер, МБ | .symtab | Символов tokio | PT_INTERP | Server/Client span (tower) |
|---|---:|---|---:|---|---|
| release | 8.0 | да | 1490 | да | 13 / 13 |
| lto-fat (fat, cgu=1) | 5.6 | да | 597 | да | 13 / 13 |
| stripped | 4.3 | нет | 0 | да | 13 / 13 |
| max-level-info (`tracing/release_max_level_info`) | 5.4 | да | 598 | да | **0 / 0** |
| static-crt (`+crt-static`) | 9.0 | да | 1490 | **нет** | 13 / 13 |
| runtime-trace (tokio_unstable, hyper_unstable_tracing) | 8.5 | да | 1667 | да | 13 / 13 |

* LTO и strip не удаляют события Tower: callsite-строки остаются в `.rodata`,
  `sensor-probe` находит их без символов (маркеры: 7 из 12 во всех, кроме runtime-trace — 9).
* Компиляционное ограничение уровня (`max-level-info`) удаляет DEBUG-события
  `on_response`, `h2` и остальные. Остаются только 5 событий `on_failure` (ERROR).
  Это единственная проверенная production-настройка, которая убила сенсор Tower.
  Статически её видно по отсутствию уровня в бинарнике только косвенно, поэтому
  надёжный критерий — выборка живого журнала (`--log-sample`).
* static-crt: Tower работает, но `LD_PRELOAD` не загружается (agent_loaded=false
  в 1 из 1 запуска), а сенсоры libc недоступны.

## Диагностика библиотек

| Источник | Событий на 13 запросов | Есть method+uri+status+latency |
|---|---|---|
| Hyper/Tokio/runtime (только runtime-trace, h1) | 250 / 132 / 65 | нет |
| h2 (HTTP/2, subscriber) | ≈700 | нет, 0 событий с `:path`/`:status` |
| h2 при включённом TraceLayer | ≈720–750 | 26 событий несут URI только из внешнего span Tower |
| tower-http (`on_response`) | 13 + on_request + on_failure | да |

Без Tower h2-кадры не содержат поля HTTP. Конфигурации без `tokio_unstable` и
`hyper_unstable_tracing` дают 0 событий Hyper и Tokio (release, h1, subscriber).

## Корреляция

* `tokio::task::Id`: HTTP/2 сервер — 13 запросов на 13 задач, HTTP/1.1 — 13 на
  11–12 задач (keep-alive, соединения повторно используют задачу). ID задачи
  не идентифицирует запрос в общем случае и не связывает SERVER с CLIENT.
* `h2` StreamId: 14 различных значений на соединение (13 запросов + служебный).
  Это номер внутри соединения, не связан между процессами и не связывает
  входящий и исходящий вызовы.
* W3C: работает только если приложение само публикует traceparent
  (см. [tower-events](../../sensors/tower-events/README.md)).

## Linux-механизмы (только чтение, без повышения привилегий)

`sensor-probe` читает `/proc/<pid>/{maps,environ(только имена),task/*/comm}`,
`perf_event_paranoid`, доступность `/sys/fs/bpf` и tracefs. В живых запусках
найдено по 2 рабочих потока Tokio (`tokio-rt-worker`) в 30 из 30 серверов.
В контейнере без привилегий eBPF, uprobes и perf помечаются
`requires_privileges`; их эффективность на стенде **не измерялась**.
Вывод о независимости eBPF от сборки следует из ядерной природы механизма, а не из
эксперимента.

## Автовыбор: `sensor-probe`

[sensor-probe](../../tools/sensor-probe/README.md) читает ELF, процесс и пример журнала
и выдаёт статус каждого сенсора (`ready`, `candidate`, `conditional`,
`requires_privileges`, `unavailable`) и упорядоченный список рекомендаций.

| Профиль | Рекомендация | Остаётся недоступным |
|---|---|---|
| Динамический + живой Tower-журнал | tower_events (+w3c при полях), ld_preload_*, ebpf | SERVER→CLIENT внутри процесса |
| Динамический без Tower или Tower убран max-level | ld_preload_tcp_tls_meta, ld_preload_http1_plaintext (только открытый HTTP/1.1), ebpf | HTTPS span |
| Динамический, stripped | то же; uprobes недоступны (0 символов) | — |
| Статический (`crt-static`) | tower_events при наличии журнала, ebpf | все LD_PRELOAD сенсоры |

Открыто: HTTPS-границы запросов без событий приложения, связь SERVER→CLIENT
внутри сервиса, измерение eBPF/uprobes с привилегиями.
