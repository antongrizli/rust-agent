# Мульти-бэкенд TLS через нативный libbpf (aws-lc-rs, ring, OpenSSL)

```sh
sh experiments/crypto-backends/run.sh > experiments/crypto-backends/results.jsonl
```

Docker Linux ARM64 (LinuxKit 7.0.14, `--privileged --pid=host --network none --tmpfs /tmp:exec`).
Все три тестовых бинарника — `stripped` (`symtab = false`), без `Tower`,
без `tracing`, без зависимостей от агента. SHA-256 до и после совпал.
Результаты — [results.jsonl](results.jsonl).

## Что сделано

1. **`aws-lc-rs` (крипто-бэкенд `rustls 0.23+` по умолчанию):** в `aws-lc-sys 0.48.0`
   ядра `aes_gcm_enc_kernel` и `aes_gcm_dec_kernel` имеют побайтно ту же
   64-байтовую сигнатуру AArch64, что и в `ring 0.17.14` (общее наследие
   BoringSSL `aesv8-gcm-armv8.S`). В [tools/sensor-probe/src/elf.rs](../../tools/sensor-probe/src/elf.rs)
   добавлена 48-байтовая сигнатура `aws_lc_0_48_0_gcm_gmult_v8` для захвата
   хвостового блока `< 16` байт.
2. **OpenSSL (`libssl.so.3`) переведён с `bpftrace` на нативный `libbpf`:**
   в [ring_uprobe.bpf.c](../rustls-uprobe/ebpf/ring_uprobe.bpf.c) и
   [ring_uprobe.c](../rustls-uprobe/ebpf/ring_uprobe.c) добавлен режим
   `--openssl` (`SSL_write`, `SSL_write_ex`, `SSL_read`, `SSL_read_ex`,
   буфер 4096 байт). Это убрало зависимость от `bpftrace` для TLS, ускорило
   подключение до ~10 мс и открыло **HTTPS HTTP/2 + HPACK** на тихих stripped
   OpenSSL-приложениях.

## Результаты (`rust-agent-run --mode auto`, все бинарники stripped и silent)

| Бэкенд | Протокол | SERVER span | CLIENT span | Проверка |
|---|---|---:|---:|---|
| `aws-lc-rs` (LTO fat, stripped) | TLS 1.3 / HTTP/1.1 | 2 / 2 | 2 / 2 | 200, 503, W3C, 0 секретов |
| `aws-lc-rs` (LTO fat, stripped) | TLS 1.2 / HTTP/1.1 | 2 / 2 | 2 / 2 | 200, 503, W3C, 0 секретов |
| `ring` (stripped) | TLS 1.3 / HTTP/1.1 | 2 / 2 | 2 / 2 | 200, 503, W3C, 0 секретов |
| `OpenSSL` (`libssl.so.3`, stripped) | TLS 1.3 / HTTP/1.1 | 2 / 2 | 2 / 2 | 200, 503, W3C, 0 секретов |
| `OpenSSL` (`libssl.so.3`, stripped) | TLS 1.3 / **HTTP/2** | **2 / 2** | **2 / 2** | out-of-order `[503, 200]` по `stream_id` |

## Ограничения

* Сигнатуры `ring`/`aws-lc-rs` привязаны к AArch64 AES-GCM; для `x86_64` и
  `ChaCha20-Poly1305` нужны отдельные сигнатуры.
* Для `OpenSSL` режим `--openssl` работает с динамическим `libssl.so.3`
  (включая приложения на других языках: C/C++, Python, Node.js).
* Автоматическая связь `SERVER → CLIENT` внутри асинхронного процесса Tokio
  остаётся открытой задачей.
