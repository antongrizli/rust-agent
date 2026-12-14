# eBPF и uprobes на готовых бинарниках (только Docker)

```sh
sh experiments/rust-runtime-probe/run.sh > experiments/rust-runtime-probe/results.jsonl   # собирает /target/rrp
sh experiments/ebpf-probe/run.sh > experiments/ebpf-probe/results.jsonl
```

Docker Linux ARM64 (ядро LinuxKit 7.0.14, bpftrace 0.17). Контейнер запускается
с `--privileged --pid=host --network none --tmpfs /tmp:exec`. Нужен
`--pid=host`: BPF видит PID в корневом пространстве имён, иначе фильтр по PID
не срабатывает (первый запуск дал 0 событий). Нужно смонтировать tracefs.
Ожидание после «Attaching» обязательно: зонды становятся активны позже.
SHA-256 шести бинарников до и после совпал. Результаты — [results.jsonl](results.jsonl).

## 1. Kernel kprobes, зависимость от сборки

`tcp_v4_connect`, `inet_csk_accept`, `tcp_close` для PID сервера, 13 запросов.

| Сборка | HTTP/1.1 accept / close | HTTP/2 accept / close |
|---|---|---|
| release, lto-fat, stripped | 12 / 12 | 1 / 1 |
| static-crt (LD_PRELOAD не грузится) | 12 / 12 | 1 / 1 |

Результат одинаков для всех сборок, включая статическую.

## 2. HTTPS без Tower, tracing и LD_PRELOAD

Тихий stripped OpenSSL-фикстюр (`SSL_read_ex`/`SSL_write_ex`), uprobes на
`libssl.so.3`, 2 запроса на соединение (200 и 503). `rust-agent-run` собрал
по 2 span в каждом из 4 запусков (SERVER и CLIENT, режимы auto и ebpf):
метод, путь без query, статус, длительность, trace_id и parent из `traceparent`.
Секреты (query, Authorization) в span отсутствуют (проверено).
Ограничения: захват первых 200 байт буфера (traceparent за пределами не виден),
один запрос на вызов записи/чтения, только HTTP/1.1, только динамический
libssl. Времена измеряются на границе libssl (не сокета). Для rustls этот
способ недоступен — шифрование внутри бинарника.

## 3. uprobes на символы Rust (PID сервера, 13 запросов)

| Сборка | process_new_packets: зондов / срабатываний | hyper write_head: зондов / срабатываний |
|---|---|---|
| release | 2 / 40 | 6 / 13 |
| lto-fat | 1 / **0** (серверный вариант встроен) | 5 / 13 |
| stripped | 0 (нет символов) | 0 |
| static-crt | 2 / 41 | 6 / 13 |

`write_head` срабатывает ровно один раз на ответ, но без статуса и пути
(аргументы — Rust-структуры без стабильного ABI). Это сигнал числа ответов,
не span. На stripped uprobes по символам невозможны.

## 4. Автономный запуск `rust-agent-run`

[agent-runner](../../core/agent-runner/README.md) сам читает бинарник и выбирает сенсоры.

| Приложение | Выбрано | Результат |
|---|---|---|
| stripped, Tower | ld_preload + tower_events | 13 SERVER span |
| stripped, тихое | ld_preload + tower_events | 0 span (событий нет) |
| static-crt, Tower | tower_events + ebpf_tcp | 13 span, TCP accept 1 |
| static-crt, тихое | tower_events + ebpf_tcp | 0 span, TCP accept 1 (только метрика соединений) |
| OpenSSL stripped, тихий | ebpf_openssl (+ld_preload) | 2 span |

Первая версия эвристики требовала маркера `tracing_subscriber::fmt` и не
находила Tower в stripped (маркер отсутствует в `.rodata`). Исправлено:
достаточно `tower_http::trace::on_response`; наличие слоя в бинарнике не значит,
что он включён, поэтому «тихое» приложение получает 0 span.

## Матрица, что уже работает без изменений приложения

| Профиль | HTTP span | Только счётчики |
|---|---|---|
| Любой Rust + Tower-события | да (Tower) | |
| Динамический libssl (OpenSSL, native-tls) | да, HTTP/1.1 (uprobes) | |
| Открытый HTTP/1.1, динамический | да (LD_PRELOAD) | |
| rustls, тихое приложение | нет | TCP (kprobes), число ответов hyper (если есть символы) |
| Статический rustls, stripped | нет | TCP (kprobes) |

## Открыто

* HTTPS span у rustls без событий приложения: нужны uprobes на `rustls`
  (`Writer::write`/`Reader::read`), но без символов на stripped их нет;
  приемлемый путь — поиск по сигнатурам кода или DWARF, не проверялся.
* HTTP/2 по TLS и многозапросные буферы в uprobes-разборе.
* Связь SERVER → CLIENT внутри процесса.
* Работа вне Docker/на хосте не проверялась по условию задачи.
