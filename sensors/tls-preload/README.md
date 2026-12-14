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
