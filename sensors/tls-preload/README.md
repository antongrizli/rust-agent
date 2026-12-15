# tls-preload • непривилегированный LD_PRELOAD перехват TLS

Сборка в Docker:
- ARM64: `sh sensors/tls-preload/build.sh` → `target/linux-arm64/libtls_preload.so`
- `x86_64`: `RUST_AGENT_ARCH=amd64 sh sensors/tls-preload/build.sh` → `target/linux-amd64/libtls_preload.so`

* **OpenSSL / `native-tls` (`libssl.so.3`):** `dlsym(RTLD_NEXT)` на `SSL_write`,
  `SSL_write_ex`, `SSL_read`, `SSL_read_ex` + опциональная активная инъекция
  W3C `traceparent` (`RUST_AGENT_INJECT_W3C=1`).
* **Статический `rustls` (`ring` и `aws-lc-rs`, ARM64 и `x86_64`):**
  - **AArch64:** 16-байтовые трамплины на `aes_gcm_enc_kernel`, `aes_gcm_dec_kernel`,
    `gcm_gmult_clmul`/`gcm_gmult_v8` (хвост HTTP/2) и `chacha20_poly1305_seal`/`open`.
  - **`x86_64`:** 14-байтовые трамплины на `aesni_gcm_encrypt`/`decrypt` и
    `chacha20_poly1305_seal`/`open` (SSE4.1 и AVX2).
* **Транспорт и краш-устойчивость:** неблокирующая запись (`O_NONBLOCK`) в
  именованный канал (`RUST_AGENT_TLS_EVENTS`), async-signal-safe маркер `CRASH <sig>`
  на `SIGSEGV`/`SIGABRT`/`SIGBUS`/`SIGFPE` (`SA_RESETHAND`, сохраняет core dump и код выхода).

### Буфер событий

В бинарном режиме каждый из 32 потоковых буферов выделяется при первом
использовании и занимает около 1 МиБ. Событие занимает 32 байта заголовка,
48 байт при наличии контекста и до 4096 байт полезной нагрузки. В одном
буфере помещается 256 максимальных событий или 8352 события по 128 байт.
Поток записи объединяет события по времени и отправляет их пакетами.
Когда свободного места не хватает, сенсор пропускает новое событие и
увеличивает счётчик `capture_stats.ring_dropped`. Он учитывает и случаи,
когда потоку приложения не удалось получить буфер.
