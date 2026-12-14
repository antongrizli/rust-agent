# uprobes по сигнатурам кода для статического rustls (HTTP/1.1 и HTTP/2, только Docker)

```sh
sh experiments/rust-runtime-probe/run.sh > experiments/rust-runtime-probe/results.jsonl
sh experiments/rustls-uprobe/run.sh > experiments/rustls-uprobe/results.jsonl
```

Docker Linux ARM64 (LinuxKit 7.0.14, `--privileged --pid=host --network none --tmpfs /tmp:exec`).
SHA-256 всех шести бинарников до и после совпал. Результаты — [results.jsonl](results.jsonl).

## Почему сработало без символов (включая хвостовые байты и HTTP/2)

В `rustls 0.23` + `ring 0.17.14` шифрование и расшифровка TLS 1.2/1.3 AES-GCM
выполняются в рукописных ассемблерных функциях AArch64:
`ring_core_0_17_14__aes_gcm_enc_kernel`, `ring_core_0_17_14__aes_gcm_dec_kernel`
и `ring_core_0_17_14__gcm_gmult_clmul`. LLVM LTO их не встраивает, `strip` не
меняет машинный код. Их 64/48-байтовые сигнатуры совпадают побайтно во всех
проверенных сборках и имеют ровно одно вхождение (0 ложных срабатываний на
OpenSSL).

Нативный `libbpf`-помощник [ring_uprobe.bpf.c](ebpf/ring_uprobe.bpf.c) +
[ring_uprobe.c](ebpf/ring_uprobe.c) крепит `uprobe`/`uretprobe` напрямую по
файловому смещению через `bpf_program__attach_uprobe` и передаёт до 4096 байт
открытого текста через `BPF_MAP_TYPE_RINGBUF`.

* **Хвостовой неполный блок (`< 16` байт):** `aes_gcm_*_kernel` обрабатывает
  число байт, кратное 16; оставшиеся `1..15` байт `ring` дообрабатывает в том же
  буфере. Для `enc` захватывается `len + 15` байт на входе; для `dec` чтение
  выполняется на `gcm_gmult_clmul` после возврата `aes_gcm_dec_kernel` (с
  дедупликацией промежуточного события по всем полным блокам), что даёт 100%
  расшифрованных байт записи, включая хвосты HTTP/2-кадров.
* **HTTP/2 + HPACK (RFC 7541):** [http2.rs](../../core/agent-runner/src/decoders/http2.rs)
  реализует разбор кадров `HEADERS`, статическую и динамическую таблицы HPACK и
  декодер Хаффмана (RFC 7541 Appendix B). Пары запрос/ответ сопоставляются по
  `stream_id` — это даёт точное сопоставление даже при 12 параллельных
  запросах с перемешанным порядком ответов (14 мс и 2 мс) через одно
  TLS-соединение.

## 1. Поиск смещений по сигнатурам (`sensor-probe`)

| Бинарник | `.symtab` | `PT_INTERP` | `enc` | `dec` | `gmult` | Статус |
|---|---|---|---|---|---|---|
| `release` | да | да | `0x278e10` | `0x2799a0` | `0x27a980` | `ready` |
| `lto-fat` | да | да | `0x2facd0` | `0x2fb860` | `0x2fc840` | `ready` |
| `stripped` | **нет** | да | `0x2facd0` | `0x2fb860` | `0x2fc840` | `ready` |
| `static-crt` | да | **нет** | `0x280510` | `0x2810a0` | `0x282080` | `ready` |
| `https-rustls-stripped` | **нет** | да | `0xe8d90` | `0xe9920` | `0xea900` | `ready` |
| `https-openssl-stripped` | **нет** | да | — | — | — | `unavailable` |

## 2. Прямой HTTPS (HTTP/1.1 и HTTP/2) без Tower, tracing и `LD_PRELOAD`

Все запуски выполнены через `rust-agent-run --mode auto` в режиме `silent`:

| Приложение | Профиль | Протокол | SERVER span | CLIENT span | Связанные пары W3C | Проверка |
|---|---|---|---:|---:|---:|---|
| `https-rustls-stripped` | stripped, silent | TLS 1.3 / H1 | 2 / 2 | 2 / 2 | — | 200, 503, W3C, 0 секретов |
| `https-rustls-stripped` | stripped, silent | TLS 1.2 / H1 | 2 / 2 | 2 / 2 | — | 200, 503, W3C, 0 секретов |
| Axum/Hyper/rustls (`stripped`) | stripped, silent | TLS 1.3 / H1 | **13 / 13** | — | — | 8×200, 5×503, 13 путей, 0 секретов |
| Axum/Hyper/rustls (`static-crt`) | static, silent | TLS 1.3 / H1 | **13 / 13** | — | — | 8×200, 5×503, 13 путей, 0 секретов |
| Axum/Hyper/h2/rustls (`stripped`) | stripped, silent | TLS 1.3 / **H2** | **13 / 13** | **13 / 13** | **13 / 13** | точные статусы при out-of-order ответах, 0 секретов |
| Axum/Hyper/h2/rustls (`static-crt`) | static, silent | TLS 1.3 / **H2** | **13 / 13** | **13 / 13** | **13 / 13** | точные статусы при out-of-order ответах, 0 секретов |

## Обновлённая матрица возможностей (без правок и пересборки приложения)

| Профиль приложения | HTTP/1.1 открытый | HTTPS HTTP/1.1 | HTTPS HTTP/2 | Счётчики TCP |
|---|---|---|---|---|
| Любой Rust + события Tower | да (`LD_PRELOAD` / Tower) | да (`tower-events`) | да (`tower-events`) | да |
| Динамический `libssl` (OpenSSL / native-tls), stripped, silent | да (`LD_PRELOAD`) | да (`ebpf_openssl`) | да (HPACK поверх `ebpf_openssl`, до 200 Б) | да |
| Статический `rustls` + `ring` (AArch64), stripped, silent | да (`LD_PRELOAD`) | **да (`ebpf_rustls_ring`)** | **да (`ebpf_rustls_ring`, 13/13)** | да |
| Статический `rustls` + `ring`, **`static-crt`**, silent | — | **да (`ebpf_rustls_ring`)** | **да (`ebpf_rustls_ring`, 13/13)** | да (`ebpf_tcp`) |

## Ограничения

* Сигнатуры привязаны к AArch64 и `ring 0.17.14` (AES-GCM); `aws-lc-rs`,
  ChaCha20-Poly1305 и x86_64 требуют отдельных сигнатур.
* Для **HTTP/1.1** в `rustls` ключи шифрования и расшифровки разные, поэтому
  пары запрос/ответ сопоставляются по FIFO внутри процесса (при высокой
  конкуренции HTTP/1.1 возможен перекос пар). Для **HTTP/2** этого ограничения
  нет — сопоставление идёт точно по `stream_id`.
* Размер захвата `ring-uprobe` — 4096 байт на TLS-запись; кадры `CONTINUATION`
  и заголовки крупнее 4096 байт не собираются.
* Автоматическая связь `SERVER → CLIENT` внутри асинхронного сервиса Tokio
  (без переноса контекста в приложении) остаётся открытой задачей.
* Нужны привилегии eBPF/uprobes (в Docker: `--privileged --pid=host`).
