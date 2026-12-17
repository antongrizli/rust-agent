# Multi-backend TLS via native libbpf (aws-lc-rs, ring, OpenSSL)

```sh
sh experiments/crypto-backends/run.sh > experiments/crypto-backends/results.jsonl
```

Docker Linux ARM64 (LinuxKit 7.0.14, `--privileged --pid=host --network none --tmpfs /tmp:exec`). All three test binaries — `stripped` (`symtab = false`), without `Tower`, without `tracing`, without agent dependencies. SHA-256 before and after matched. Results — [results.jsonl](results.jsonl).

## What was done

1. **`aws-lc-rs` (crypto backend `rustls 0.23+` by default):** in `aws-lc-sys 0.48.0` the functions `aes_gcm_enc_kernel` and `aes_gcm_dec_kernel` have byte-by-byte identical 64-byte signatures on AArch64, matching those in `ring 0.17.14` (shared heritage from BoringSSL `aesv8-gcm-armv8.S`). In [tools/sensor-probe/src/elf.rs](../../tools/sensor-probe/src/elf.rs) a 48-byte signature `aws_lc_0_48_0_gcm_gmult_v8` has been added to capture the tail block `< 16` bytes.
2. **OpenSSL (`libssl.so.3`) ported from `bpftrace` to native `libbpf`**: in [ring_uprobe.bpf.c](../rustls-uprobe/ebpf/ring_uprobe.bpf.c) and [ring_uprobe.c](../rustls-uprobe/ebpf/ring_uprobe.c) added `--openssl` mode (`SSL_write`, `SSL_write_ex`, `SSL_read`, `SSL_read_ex`, 4096-byte buffer). This removed dependency on `bpftrace` for TLS, reduced connection latency to ~10 ms, and enabled **HTTPS HTTP/2 + HPACK** on lightweight stripped OpenSSL applications.

## Results (`rust-agent-run --mode auto`, all binaries stripped and silent)

| Backend | Protocol | SERVER span | CLIENT span | Verification |
|---|---|---:|---:|---|
| `aws-lc-rs` (LTO fat, stripped) | TLS 1.3 / HTTP/1.1 | 2 / 2 | 2 / 2 | 200, 503, W3C, 0 secrets |
| `aws-lc-rs` (LTO fat, stripped) | TLS 1.2 / HTTP/1.1 | 2 / 2 | 2 / 2 | 200, 503, W3C, 0 secrets |
| `ring` (stripped) | TLS 1.3 / HTTP/1.1 | 2 / 2 | 2 / 2 | 200, 503, W3C, 0 secrets |
| `OpenSSL` (`libssl.so.3`, stripped) | TLS 1.3 / HTTP/1.1 | 2 / 2 | 2 / 2 | 200, 503, W3C, 0 secrets |
| `OpenSSL` (`libssl.so.3`, stripped) | TLS 1.3 / **HTTP/2** | **2 / 2** | **2 / 2** | out-of-order `[503, 200]` by `stream_id` |

## Limitations

* `ring`/`aws-lc-rs` bindings are tied to AArch64 AES-GCM; separate bindings are needed for `x86_64` and `ChaCha20-Poly1305`.
* For `OpenSSL`, the `--openssl` mode works with dynamic `libssl.so.3` (including applications in other languages: C/C++, Python, Node.js).
* Automatic connection `SERVER → CLIENT` within an asynchronous Tokio process remains an open issue.
