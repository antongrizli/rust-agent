# Инструментация при перезапуске приложения (без привилегий, только Docker)

```sh
sh experiments/launch-preload/run.sh > experiments/launch-preload/results.jsonl
```

Контейнер запускается **полностью без привилегий**:
`docker run --rm --platform linux/arm64 --network none --read-only --tmpfs /tmp:exec`
(без `--privileged`, без `--pid=host`, без `CAP_BPF`, без `tracefs`, без
`bpftrace`/`libbpf`). SHA-256 всех 4 бинарников до и после совпал.
Результаты — [results.jsonl](results.jsonl).

## Что открывает внедрение только при перезапуске

Когда агент запускает/перезапускает процесс (модель `LD_PRELOAD` / OneAgent /
`-javaagent`), конструктор `.init_array` выполняется **до `main()` в одном
потоке** внутри адресного пространства приложения. Это даёт 4 преимущества:

1. **Ноль привилегий ядра (работает в обычном Kubernetes-поде):**
   - Для **OpenSSL / `native-tls`** (`libssl.so.3`) — штатный `dlsym(RTLD_NEXT)`
     на `SSL_write`, `SSL_write_ex`, `SSL_read`, `SSL_read_ex` (HTTP/1.1 и HTTP/2).
   - Для **статического `rustls` (`ring` и `aws-lc-rs`)** — однопоточная
     установка 16-байтового AArch64-трамплина до `main()` на `aes_gcm_enc_kernel`
     и `aes_gcm_dec_kernel`, найденные по 64-байтовым сигнатурам в `PT_LOAD`
     ([src/tls_preload.c](src/tls_preload.c)). Работает на `stripped` и `LTO` без
     символов и без `CAP_BPF`.
2. **Нет потерь на старте и низкий overhead:** нет гонки подключения по PID и
   переключений контекста в ядро (вызов трамплина в userspace ~50 нс против
   ~5 мкс у uprobe).
3. **Возможность активного воздействия (в будущем):** внутри процесса (в отличие
   от read-only eBPF uprobe) доступна инъекция исходящего `traceparent` в
   открытый буфер до шифрования (для `SSL_write` и открытого HTTP/1.1).
4. **Автоматический fallback на eBPF только там, где он реально нужен:**
   `rust-agent-run --mode auto` выбирает `ld_preload_tls` в непривилегированной
   среде для динамических бинарников, а при наличии `CAP_BPF` — `ring-uprobe`
   (который дополнительно покрывает `static-crt` без `PT_INTERP` и захват
   хвостовых байт HTTP/2 `rustls`).

## Результаты (непривилегированный `--read-only` Docker, все бинарники stripped и silent)

| Приложение | Протокол | Стратегии `auto` | Span | Непрерывная выгрузка |
|---|---|---|---:|---|
| `https-openssl-stripped` | HTTPS / HTTP/1.1 | `ld_preload`, `ld_preload_tls` | 2 / 2 | JSONL, 0 потерь |
| `https-openssl-stripped` | HTTPS / **HTTP/2** | `ld_preload`, `ld_preload_tls` | **2 / 2** | out-of-order `[503, 200]` |
| `https-rustls-stripped` (`ring`) | HTTPS / HTTP/1.1 | `ld_preload`, `ld_preload_tls` | 2 / 2 | JSONL, 0 потерь |
| `aws-lc-fixture-stripped` (`aws-lc-rs`, LTO) | HTTPS / HTTP/1.1 | `ld_preload`, `ld_preload_tls` | 2 / 2 | JSONL, 0 потерь |
| Axum/Hyper/rustls (`stripped`, 13 запросов) | HTTPS / HTTP/1.1 | `ld_preload`, `ld_preload_tls`, `tower_events` | **13 / 13** | **OTLP `/v1/traces`: 4 батча ДО остановки сервера** |
| Axum/Hyper/h2/rustls (`stripped`, 13 запросов) | HTTPS / **HTTP/2** | `ld_preload`, `ld_preload_tls`, `tower_events` | **13S / 13C** | **13/13 W3C-связей при out-of-order ответах** |
| `https-openssl-stripped` (`RUST_AGENT_INJECT_W3C=1`) | HTTPS / HTTP/1.1 | `ld_preload_tls` | активная инъекция | сервер получил инжектированный `traceparent` (68 Б) |

## Ограничения

* Для `static-crt` (нет `PT_INTERP`) `LD_PRELOAD` не загружается — здесь
  по-прежнему нужен `ring-uprobe` (eBPF).
* На системах со строгим SELinux `execmod` / W^X `mprotect(..., RWX)` для
  трамплинов `rustls` может быть запрещён (для OpenSSL `dlsym` `mprotect` не нужен).
* Связь `SERVER → CLIENT` внутри async Tokio по-прежнему не решается на уровне
  перехвата транспорта без переноса контекста в приложении.
* Полная зафиксированная архитектура: [docs/architecture.md](../../docs/architecture.md).
