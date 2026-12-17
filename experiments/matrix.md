# Limits of independent instrumentation and APM data availability

Full check is performed as part of `sh experiments/run.sh` (script [observer/matrix.py](observer/matrix.py)) inside the `linux/amd64` container with `rustc 1.100.1`, external network disabled and filesystem restricted to read-only. All six binaries are built from a single source [fixture-a](fixture-a/src/main.rs) and a common `Cargo.lock` without modifying the application code; integrity of each artifact's SHA-256 is verified before and after execution.

## 1. ELF properties and symbol tables by compilation variants

| Variant | Build profile / flags | Size, bytes | SHA-256 (prefix) | `PT_INTERP` (`ld.so`) | Additional `DT_NEEDED` to `libc` | Sections `.symtab` / `.debug_info` / `.eh_frame` | Undefined imports `libc` I/O (direct / with `libstd.so`) | Dynamic symbols Rust HTTP/Tokio (`.dynsym`) | Local symbols `.symtab` (`axum` / `reqwest` / `hyper` / `tokio` / `tracing_core`+`log`) |
|---|---|---:|---|---|---|---|---|---:|---|
| `debug-bin` | `dev` (no optimizations, DWARF) | 42 344 488 | `f14b8338c070` | yes | no | yes / yes / yes | 8 / 8 | 0 | 1273 / 2288 / 1789 / 4049 / 301 |
| `ordinary` | `release` (standard) | 3 279 384 | `8c986f2cf6df` | yes | no | yes / no / yes | 8 / 8 | 0 | 299 / 643 / 661 / 972 / 77 |
| `lto` | `release`, `lto=fat`, `codegen-units=1` | 2 035 456 | `d33631e44f75` | yes | no | yes / no / yes | 8 / 8 | 0 | 148 / 304 / 278 / 392 / 0 |
| `stripped` | `strip` after `ordinary` | 2 256 560 | `30996f1b99f0` | yes | no | no / no / yes | 8 / 8 | 0 | 0 / 0 / 0 / 0 / 0 |
| `dynamic` | `release`, `-C prefer-dynamic -C rpath` | 2 743 936 | `e5f7a6b99759` | yes | `libstd-*.so` | yes / no / yes | 5 / 8 | 0 | 299 / 643 / 661 / 972 / 77 |
| `static` | `release`, `+crt-static` (`static-pie`) | 4 423 424 | `3bba9b2e5bce` | no | no (`DT_NEEDED` empty) | yes / no / yes | 0 / 0 | 0 | 299 / 643 / 661 / 972 / 77 |

Verified set of 8 C imports for I/O and event loop: `accept4`, `close`, `connect`, `epoll_wait`, `eventfd`, `recv`, `send`, `writev`. `BIND_NOW` is set in all cases.

### Key observations during compilation

1. **The absence of Rust crates in `.dynsym` is independent of the profile.** Even in `debug-bin` and `dynamic` (`-C prefer-dynamic`), the number of dynamic symbols for `axum::`, `reqwest::`, `hyper::`, `hyper_util::`, `tokio::`, `tracing_core::`, and `log::` is zero. Cargo monomorphizes `rlib` dependencies statically into the binary; `-C prefer-dynamic` only places system `libstd-*.so` into `DT_NEEDED`.
2. **C ABI invariance with `LTO` and `strip`.** Aggressive `lto=fat` reduces the number of local symbols in `.symtab` by more than half and completely removes unused `tracing_core` and `log` functions (`0`), while `strip` entirely removes the `.symtab`. All 8 dynamic `libc` imports are preserved. In `dynamic` functions, `recv`, `send`, and `writev` are called from `libstd-*.so`, but the loader `ld.so` redirects their PLT calls to the library from `LD_PRELOAD` just as before.
3. **Scope of binary hooks (`.symtab` / DWARF / `uprobes`).** Mechanisms relying on address lookup of Rust functions via `.symtab` or DWARF work on `debug-bin`, partially degrade under inlining in `ordinary` and `lto`, and completely lose grounding on `stripped` (`0` symbols), where only `.eh_frame` remains. Intercepting `libc` via `LD_PRELOAD` works consistently across all five dynamically loaded variants.
4. **Fully static `static-pie` (`+crt-static`).** The ELF file lacks the `PT_INTERP` segment and `DT_NEEDED` entries. The Linux kernel directly transfers control to the binary's startup code, bypassing `ld-linux-x86-64.so.2`: constructors from `.init_array` and `LD_PRELOAD` intercepts are not executed (`probe_loaded = 0`, `0` agent events), while the environment variable `HTTP_PROXY` is still processed by `reqwest` in user space (`2/2` outgoing requests).

## 2. Boundaries of checked mechanisms within the process

| Mechanism | Tested in test setup | Result on final binary | Reason for limitation |
|---|---|---|---|
| Hooks socket ABI `libc` (`accept4`, `connect`, `recv`, `send`, `writev`, `close`) via `LD_PRELOAD` | [connections](connections/README.md), [matrix.py](observer/matrix.py) | Works on 5 out of 6 builds (`debug-bin`, `ordinary`, `lto`, `stripped`, `dynamic`) | Not available on `static` (no `ld.so`); sees bytes at OS boundary without task context from Tokio and after TLS encryption with static `rustls` |
| Function replacement of `axum` / `reqwest` / `hyper` / `tokio` via `LD_PRELOAD` | [dispatch.py](context-lab/dispatch.py), [matrix.py](observer/matrix.py) | Not available (`0/6`) | Function calls are allowed at static linking and inlining stage and do not go through PLT/GOT |
| Subscription to `tracing` / `log` of the application from `cdylib` | [events](events/README.md) | Not available (`0/6`) | `cdylib` and binary have separate static copies of global registries `tracing-core` and `log`; symbols of registries are removed when `lto=fat` |
| Correlation using `tokio::task::Id` or intercepting the Hyper queue's `Waker` | [context-lab](context-lab/README.md), [wake_probe.rs](context-lab/wake_probe.rs) | Cannot solve the problem automatically | No dynamic `tokio::`/`hyper::` symbols. The task `Id` cannot distinguish concurrent `join!` branches or repeated calls. The first `GET` precedes `Waker` registration (`0/30` matches because of `taker.want()`). |
| External local proxy via `HTTP_PROXY` | [relay_test.py](observer/relay_test.py), [matrix.py](observer/matrix.py) | Works on 6 out of 6 builds (including `static`) for outgoing HTTP | Sees only client-outgoing requests, creates independent root `CLIENT` spans and does not know about incoming `SERVER` context; for HTTPS sees `CONNECT` |

## 3. Matrix of function and data availability APM via `LD_PRELOAD`

For each of the 6 variants, [matrix.py](observer/matrix.py) checks the `probe.so` load marker, forwarding via `HTTP_PROXY`, two overlapping `GET /orders/0` requests with the same `trace_id` and different `parent_id` values synchronized at a barrier for 4 calls to `B`, a `GET /missing` request (`404`), and a client disconnect before the response (`dropped`).

| APM feature / OTel HTTP data | `debug-bin` | `ordinary` | `lto` | `stripped` | `dynamic` | `static` (`+crt-static`) | `LD_PRELOAD` status and conditions |
|---|---|---|---|---|---|---|---|
| Loading agent without binary patching (`.init_array`) | ✅ (1) | ✅ (1) | ✅ (1) | ✅ (1) | ✅ (1) | ❌ (0) | **Guaranteed** with `PT_INTERP` present |
| TCP connection and pool metrics (`accept4`, `connect`, `close`, reuse) | ✅ | ✅ | ✅ | ✅ | ✅ | ❌ | **Guaranteed** for all dynamic builds (including TLS and HTTP/2 at TCP level) |
| Addresses and ports (`server.address`, `server.port`, `network.peer.*`) | ✅ | ✅ | ✅ | ✅ | ✅ | ❌ | **Guaranteed** from `getsockname`/`getpeername` (for virtual hosts supplemented by `Host` header) |
| Autonomous `SERVER` and `CLIENT` span for HTTP/1.1 (`method`, `url.path`, `status_code`, `duration_ns`) | ✅ (3S / 4C) | ✅ (3S / 4C) | ✅ (3S / 4C) | ✅ (3S / 4C) | ✅ (3S / 4C) | ❌ (0) | **Guaranteed** for open HTTP/1.1 without pipelining |
| Span status (`UNSET`/`ERROR`, `error.type`) and detection of drops (`unexpected_eof`, `dropped`) | ✅ (3 drop) | ✅ (3 drop) | ✅ (3 drop) | ✅ (3 drop) | ✅ (3 drop) | ❌ (0) | **Guaranteed** by response code, `recv == 0` before status and `close` of active descriptor |
| HTTP header filtering by allowlist without query/body leakage | ✅ | ✅ | ✅ | ✅ | ✅ | ❌ | **Guaranteed** when parsing HTTP/1.1 buffer up to `libc` |
| Extract and validate **incoming** W3C `traceparent` on `SERVER` | ✅ (2/2) | ✅ (2/2) | ✅ (2/2) | ✅ (2/2) | ✅ (2/2) | ❌ (0) | **Guaranteed** for plaintext HTTP/1.1 with cleanup between `keep-alive` requests |
| Route template of framework `http.route` (`/orders/{id}`) | ❌ (0) | ❌ (0) | ❌ (0) | ❌ (0) | ❌ (0) | ❌ (0) | **Not available from application** (`MatchedPath` remains inside Axum); accessible only via external URL normalization rules in agent config |
| Injection of outgoing `traceparent` for a **detached** `CLIENT` span | ⚠️ | ⚠️ | ⚠️ | ⚠️ | ⚠️ | ⚠️ (only for `HTTP_PROXY`) | **Conditional**: modification of the `send`/`writev` buffer or `HTTP_PROXY` is possible only for open HTTP/1.1 and starts a new trace without connection to `SERVER` |
| Reading HTTP over TLS (`https://`) | ⚠️ | ⚠️ | ⚠️ | ⚠️ | ⚠️ | ❌ | **Conditional**: via `LD_PRELOAD` available only with dynamic linking of `libssl.so` (`OpenSSL`); with static `rustls` only ciphertext is visible in `send`/`recv` |
| Automatic `SERVER → CLIENT` connection and cross-process W3C tracing in competition with Tokio | ❌ (0 connections, 0 errors) | ❌ (0 connections, 0 errors) | ❌ (0 connections, 0 errors) | ❌ (0 connections, 0 errors) | ❌ (0 connections, 0 errors) | ❌ (0) | **Not available via pure `LD_PRELOAD`**: without future context, the agent leaves `parent_span_id = null`, avoiding false correlation |

## 4. Practical implications for agent architecture

1. **What can be guaranteed via `LD_PRELOAD` on any standard dynamic Linux Rust binary (`debug`, `release`, `lto`, `stripped`, `prefer-dynamic`):**
   - Inventory and metrics for inbound and outbound network connections, `keep-alive` pools, connection failures, and disconnects
   - Individual HTTP/1.1 `SERVER` and `CLIENT` spans with the method, sanitized path, response codes, duration, errors, and cancellations (`dropped`) on plaintext connections, such as those behind a TLS terminator or reverse proxy or inside a service mesh
   - Continuation of incoming W3C context (`trace_id`, `parent_span_id`, `trace_flags`) to `SERVER` spans and absence of false parent links under parallel load (`wrong_parents = 0`).
2. **Where the fundamental ceiling of independent `LD_PRELOAD` occurs:**
   - End-to-end correlation `SERVER → CLIENT` and passing child `traceparent` from concurrent async handler Tokio/Axum to connection pool Reqwest/Hyper require context propagation at the level of `Future::poll` (via explicit layer/SDK at compile time or external technology relative to `LD_PRELOAD` relying on unstripped metadata, which still does not cover `stripped`);
   - Fully static builds (`+crt-static`, `musl` without `PT_INTERP`) require external process-level observation (eBPF at kernel level or network proxy/sidecar);
