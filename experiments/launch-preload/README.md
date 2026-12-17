# Instrumentation during application restart (without privileges, only Docker)

```sh
sh experiments/launch-preload/run.sh > experiments/launch-preload/results.jsonl
```

Container is launched **completely without privileges**: `docker run --rm --platform linux/arm64 --network none --read-only --tmpfs /tmp:exec` (without `--privileged`, without `--pid=host`, without `CAP_BPF`, without `tracefs`, without `bpftrace`/`libbpf`). SHA-256 hashes of all 4 binaries before and after match. Results are available at [results.jsonl](results.jsonl).

## What opens up only upon restart

When the agent starts or restarts a process (the `LD_PRELOAD` / OneAgent / `-javaagent` model), the `.init_array` constructor runs **before `main()` on a single thread** in the application's address space. This has 4 advantages.

1. **No kernel privileges required (runs in a standard Kubernetes pod)**
   - For **OpenSSL / `native-tls`** (`libssl.so.3`) — standard `dlsym(RTLD_NEXT)` on `SSL_write`, `SSL_write_ex`, `SSL_read`, `SSL_read_ex` (HTTP/1.1 and HTTP/2).
   - For **static `rustls` (`ring` and `aws-lc-rs`)** — single-threaded preload of a 16-byte AArch64 trampoline to `main()` on `aes_gcm_enc_kernel` and `aes_gcm_dec_kernel`, located by 64-byte signatures in `PT_LOAD` ([src/tls_preload.c](src/tls_preload.c)). Works on `stripped` and `LTO` without symbols and without `CAP_BPF`.
2. **No missed startup events and low overhead.** There is no race to attach by PID and no context switch into the kernel. A userspace trampoline call takes about 50 ns, compared with about 5 µs for a uprobe.
3. **Potential for active intervention (in the future):** within the process (as opposed to read-only eBPF uprobe) injection of outgoing `traceparent` into an open buffer before encryption (for `SSL_write` and open HTTP/1.1).
4. **Automatic fallback to eBPF only where actually needed:** `rust-agent-run --mode auto` selects `ld_preload_tls` in unprivileged environments for dynamic binaries, and when `CAP_BPF` is present, it uses `ring-uprobe` (which additionally covers `static-crt` without `PT_INTERP` and captures trailing HTTP/2 bytes from `rustls`).

## Results (unprivileged `--read-only` Docker, all binaries stripped and silent)

| Application | Protocol | Strategies `auto` | Span | Continuous export |
|---|---|---|---:|---|
| `https-openssl-stripped` | HTTPS / HTTP/1.1 | `ld_preload`, `ld_preload_tls` | 2 / 2 | JSONL, 0 losses |
| `https-openssl-stripped` | HTTPS / **HTTP/2** | `ld_preload`, `ld_preload_tls` | **2 / 2** | out-of-order `[503, 200]` |
| `https-rustls-stripped` (`ring`) | HTTPS / HTTP/1.1 | `ld_preload`, `ld_preload_tls` | 2 / 2 | JSONL, 0 losses |
| `aws-lc-fixture-stripped` (`aws-lc-rs`, LTO) | HTTPS / HTTP/1.1 | `ld_preload`, `ld_preload_tls` | 2 / 2 | JSONL, 0 losses |
| Axum/Hyper/rustls (`stripped`, 13 requests) | HTTPS / HTTP/1.1 | `ld_preload`, `ld_preload_tls`, `tower_events` | **13 / 13** | **OTLP `/v1/traces`: 4 batches before server stop** |
| Axum/Hyper/h2/rustls (`stripped`, 13 requests) | HTTPS / **HTTP/2** | `ld_preload`, `ld_preload_tls`, `tower_events` | **13S / 13C** | **13/13 W3C associations with out-of-order responses** |
| `https-openssl-stripped` (`RUST_AGENT_INJECT_W3C=1`) | HTTPS / HTTP/1.1 | `ld_preload_tls` | active injection | server received injected `traceparent` (68 bytes) |

## Limitations

* For `static-crt` (no `PT_INTERP`) `LD_PRELOAD` does not load — here `ring-uprobe` (eBPF) is still required.
* On systems with strict SELinux `execmod` / W^X `mprotect(..., RWX)` for `rustls` trampolines may be disabled (for OpenSSL `dlsym` `mprotect` is not needed).
* Transport interception alone still cannot correlate `SERVER → CLIENT` in asynchronous Tokio code unless the application propagates context.
* Complete fixed architecture: [docs/architecture.md](../../ARCHITECTURE.md).
