# tls-preload • Unprivileged TLS interception with LD_PRELOAD

Build in Docker:
- ARM64: `sh sensors/capture/tls-preload/build.sh` → `target/linux-arm64/libtls_preload.so`
- `x86_64`: `RUST_AGENT_ARCH=amd64 sh sensors/capture/tls-preload/build.sh` → `target/linux-amd64/libtls_preload.so`

* **OpenSSL / `native-tls` (`libssl.so.3`):** `dlsym(RTLD_NEXT)` on `SSL_write`, `SSL_write_ex`, `SSL_read`, `SSL_read_ex` + optional active injection of W3C `traceparent` (`RUST_AGENT_INJECT_W3C=1`).
* **Static `rustls` (`ring` and `aws-lc-rs`, ARM64 and `x86_64`):**
  - **AArch64:** 16-byte trampolines on `aes_gcm_enc_kernel`, `aes_gcm_dec_kernel`, `gcm_gmult_clmul`/`gcm_gmult_v8` (HTTP/2 tail) and `chacha20_poly1305_seal`/`open`.
  - **`x86_64`:** 14-byte trampolines on `aesni_gcm_encrypt`/`decrypt` and `chacha20_poly1305_seal`/`open` (SSE4.1 and AVX2).
* **Transport and crash resistance:** non-blocking recording (`O_NONBLOCK`) in a named channel (`RUST_AGENT_TLS_EVENTS`), async-signal-safe marker `CRASH <sig>` on `SIGSEGV`/`SIGABRT`/`SIGBUS`/`SIGFPE` (`SA_RESETHAND`), preserves core dump and exit code.

### Event buffer

In binary mode, each of the 32 flow buffers is allocated upon first use and occupies approximately 1 MiB. An event consists of a 32-byte header, 48 bytes with context present, and up to 4096 bytes of payload. Up to 256 maximum events or 8352 events of 128 bytes each can fit in one buffer. The recording flow groups events by time and sends them in packages. When there is no free space, the sensor drops the new event and increments the `capture_stats.ring_dropped` counter. It accounts for both cases when the application flow fails to obtain a buffer.
