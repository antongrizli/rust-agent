# tls-preload • непривилегированный LD_PRELOAD перехват TLS

Сборка в Docker Linux ARM64: `sh tls-preload/build.sh` → `target/linux-arm64/libtls_preload.so`.

* **OpenSSL / `native-tls` (`libssl.so.3`):** `dlsym(RTLD_NEXT)` на `SSL_write`,
  `SSL_write_ex`, `SSL_read`, `SSL_read_ex` + опциональная активная инъекция
  W3C `traceparent` (`RUST_AGENT_INJECT_W3C=1`).
* **Статический `rustls` (`ring` и `aws-lc-rs`, AArch64):** 16-байтовые
  позиционно-независимые трамплины в `.init_array` до `main()` на
  `aes_gcm_enc_kernel`, `aes_gcm_dec_kernel` и `gcm_gmult_clmul`/`gcm_gmult_v8`
  (thread-local `__thread` состояние, захват хвостового блока `< 16` Б для HTTP/2).
* **Транспорт и краш-устойчивость:** неблокирующая запись (`O_NONBLOCK`) в
  именованный канал (`RUST_AGENT_TLS_EVENTS`), async-signal-safe маркер `CRASH <sig>`
  на `SIGSEGV`/`SIGABRT`/`SIGBUS`/`SIGFPE` (`SA_RESETHAND`, сохраняет core dump и код выхода).
