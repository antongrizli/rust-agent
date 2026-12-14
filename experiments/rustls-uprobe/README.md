# uprobes по сигнатурам кода для статического rustls (только Docker)

```sh
sh experiments/rust-runtime-probe/run.sh > experiments/rust-runtime-probe/results.jsonl
sh experiments/rustls-uprobe/run.sh > experiments/rustls-uprobe/results.jsonl
```

Docker Linux ARM64 (LinuxKit 7.0.14, `--privileged --pid=host --network none --tmpfs /tmp:exec`).
SHA-256 всех шести бинарников до и после совпал. Результаты — [results.jsonl](results.jsonl).

## Почему сработало без символов

В `rustls 0.23` с бэкендом `ring 0.17.14` шифрование и расшифровка TLS 1.2/1.3
AES-GCM выполняются в рукописных ассемблерных функциях AArch64:
`ring_core_0_17_14__aes_gcm_enc_kernel` и `ring_core_0_17_14__aes_gcm_dec_kernel`.
LLVM LTO их не встраивает, а `strip` не меняет машинный код. Их первые 64 байта
совпадают побайтно во всех проверенных сборках и имеют ровно одно вхождение
(0 ложных срабатываний на OpenSSL).

`bpftrace 0.17` отказывается вешать uprobe по сырому смещению без `.symtab`.
Поэтому собран отдельный `libbpf`-помощник [ring_uprobe.bpf.c](ebpf/ring_uprobe.bpf.c) +
[ring_uprobe.c](ebpf/ring_uprobe.c): он крепит `uprobe`/`uretprobe` напрямую через
`bpf_program__attach_uprobe` по файловому смещению из `sensor-probe` и передаёт
до 256 байт открытого текста через `BPF_MAP_TYPE_RINGBUF`.

## 1. Поиск смещений по сигнатурам (`sensor-probe`)

| Бинарник | `.symtab` | `PT_INTERP` | `aes_gcm_enc_kernel` | `aes_gcm_dec_kernel` | Статус |
|---|---|---|---|---|---|
| `release` | да | да | `0x278e10` | `0x2799a0` | `ready` |
| `lto-fat` | да | да | `0x2facd0` | `0x2fb860` | `ready` |
| `stripped` | **нет** | да | `0x2facd0` | `0x2fb860` | `ready` |
| `static-crt` | да | **нет** | `0x280510` | `0x2810a0` | `ready` |
| `https-rustls-stripped` | **нет** | да | `0xe8d90` | `0xe9920` | `ready` |
| `https-openssl-stripped` | **нет** | да | — | — | `unavailable` |

## 2. Прямой HTTPS без Tower, tracing и `LD_PRELOAD` (`rust-agent-run --mode auto`)

| Приложение | Профиль / режим | TLS / HTTP | Выбранные стратегии | Span | Проверка |
|---|---|---|---|---:|---|
| `https-rustls-stripped` (SERVER) | stripped, silent | TLS 1.3 / H1 | `ld_preload`, `ebpf_rustls_ring` | 2 / 2 | 200, 503, W3C `parent_span_id`, 0 секретов |
| `https-rustls-stripped` (CLIENT) | stripped, silent | TLS 1.3 / H1 | `ld_preload`, `ebpf_rustls_ring` | 2 / 2 | 200, 503, W3C `span_id`, 0 секретов |
| `https-rustls-stripped` (SERVER) | stripped, silent | TLS 1.2 / H1 | `ld_preload`, `ebpf_rustls_ring` | 2 / 2 | 200, 503, W3C `parent_span_id`, 0 секретов |
| `https-rustls-stripped` (CLIENT) | stripped, silent | TLS 1.2 / H1 | `ld_preload`, `ebpf_rustls_ring` | 2 / 2 | 200, 503, W3C `span_id`, 0 секретов |
| Axum/Hyper/rustls (`stripped`) | stripped, silent | TLS 1.3 / H1 | `ld_preload`, `tower_events`, `ebpf_rustls_ring` | **13 / 13** | 8×200, 5×503, 13 путей, 0 секретов |
| Axum/Hyper/rustls (`static-crt`) | static, silent | TLS 1.3 / H1 | `tower_events`, `ebpf_rustls_ring` | **13 / 13** | 8×200, 5×503, 13 путей, 0 секретов |

## 3. Видимость HTTP/2 на границе AEAD

На тихом `stripped` Axum/Hyper/h2/rustls по HTTP/2 `ring-uprobe` зафиксировал
префикс `PRI * HTTP/2.0` (`h2_preface_seen = 1`), 6 событий расшифровки и 7
событий шифрования. Открытые бинарные кадры HTTP/2 доступны на границе AEAD,
но разбор HPACK и мультиплексированных `stream_id` в `agent-runner` пока не
реализован.

## Обновлённая матрица возможностей (без правок и пересборки приложения)

| Профиль приложения | HTTP/1.1 открытый | HTTPS HTTP/1.1 | HTTPS HTTP/2 | Счётчики TCP |
|---|---|---|---|---|
| Любой Rust + события Tower | да (`LD_PRELOAD` / Tower) | да (`tower-events`) | да (`tower-events`) | да |
| Динамический `libssl` (OpenSSL / native-tls), stripped, silent | да (`LD_PRELOAD`) | да (`ebpf_openssl`) | нет (нужен HPACK) | да |
| Статический `rustls` + `ring` (AArch64), stripped, silent | да (`LD_PRELOAD`) | **да (`ebpf_rustls_ring`)** | кадры видны, нет HPACK | да |
| Статический `rustls` + `ring`, **`static-crt`**, silent | — | **да (`ebpf_rustls_ring`)** | кадры видны, нет HPACK | да (`ebpf_tcp`) |

## Ограничения

* Сигнатуры привязаны к AArch64 и `ring 0.17.14` (AES-GCM); `aws-lc-rs`,
  ChaCha20-Poly1305 и x86_64 требуют отдельных сигнатур.
* В `rustls` ключи шифрования и расшифровки разные (`AES_KEY*` не совпадают),
  поэтому пары запрос/ответ сопоставляются по FIFO внутри процесса: при
  высокой конкуренции с разным временем ответа сопоставление `R ↔ W` может
  перепутать длительности и статусы между одновременными запросами.
* Захватываются первые 256 байт буфера; `traceparent` дальше 256 байт не виден.
* HTTP/2 HPACK-декодер и связь `SERVER → CLIENT` внутри процесса остаются
  открытыми задачами.
* Нужны привилегии eBPF/uprobes (в Docker: `--privileged --pid=host`).
