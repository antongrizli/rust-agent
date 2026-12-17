# Sensor matrix for a prebuilt Rust binary

Reproduction from the project root (Docker Linux ARM64):

```sh
sh tools/sensor-probe/build.sh
sh experiments/rust-runtime-probe/run.sh > experiments/rust-runtime-probe/results.jsonl
```

[results.jsonl](results.jsonl): 6 lines `static` (ELF properties and sensor plans), 30 client/server pair runs, one line `sha256_unchanged`. Test setup identical to [http-events](../http-events/README.md): direct HTTPS, Axum 0.8.9, Hyper 1.13.1, Reqwest 0.13.5, Tokio 1.54.2, h2 0.4.21, rustls 0.23.49, tower-http 0.6.11. Network disabled, SHA-256 of all six binaries before and after matches.

## Builds and what they contain

| Build | Size, MB | .symtab | Tokio symbols | PT_INTERP | Server/Client span (tower) |
|---|---:|---|---:|---|---|
| release | 8.0 | yes | 1490 | yes | 13 / 13 |
| lto-fat (fat, cgu=1) | 5.6 | yes | 597 | yes | 13 / 13 |
| stripped | 4.3 | no | 0 | yes | 13 / 13 |
| max-level-info (`tracing/release_max_level_info`) | 5.4 | yes | 598 | yes | **0 / 0** |
| static-crt (`+crt-static`) | 9.0 | yes | 1490 | **no** | 13 / 13 |
| runtime-trace (tokio_unstable, hyper_unstable_tracing) | 8.5 | yes | 1667 | yes | 13 / 13 |

* LTO and stripping preserve Tower events. Callsite strings remain in `.rodata`, so `sensor-probe` finds them without symbols. It found 7 of 12 markers in every build except runtime-trace, where it found 9.
* Compilation-level limit (`max-level-info`) removes DEBUG events `on_response`, `h2` and others. Only 5 `on_failure` (ERROR) events remain. This is the only verified production configuration that disabled the Tower sensor. Its static presence in the binary is visible only indirectly, so a reliable criterion is journal sampling (`--log-sample`).
* static-crt: Tower works, but `LD_PRELOAD` does not load (agent_loaded=false in 1 out of 1 run), and libc sensors are unavailable.

## Library diagnosis

| Source | Events per 13 requests | Has method+uri+status+latency |
|---|---|---|
| Hyper/Tokio/runtime (only runtime-trace, h1) | 250 / 132 / 65 | no |
| h2 (HTTP/2, subscriber) | ≈700 | no, 0 events with `:path`/`:status` |
| h2 with TraceLayer enabled | ≈720–750 | 26 events carry URI only from external span Tower |
| tower-http (`on_response`) | 13 + on_request + on_failure | yes |

H2 traces without Tower contain no HTTP fields. Configurations without `tokio_unstable` and `hyper_unstable_tracing` yield 0 Hyper and Tokio events (release, h1, subscriber).

## Correlation

* `tokio::task::Id`: HTTP/2 server — 13 requests on 13 tasks, HTTP/1.1 — 13 on 11–12 tasks (keep-alive, connections reuse the same task). The task ID does not identify a request in general and does not link SERVER to CLIENT.
* `h2` StreamId: 14 different values per connection (13 requests + one control). This is an identifier within the connection, not cross-process, and does not link incoming and outgoing calls.
* W3C: works only if the application itself publishes traceparent (see [tower-events](../../sensors/http/tower-events/README.md)).

## Linux mechanisms (read-only, without privilege elevation)

`sensor-probe` reads `/proc/<pid>/{maps,environ(names only),task/*/comm}` and `perf_event_paranoid` and checks access to `/sys/fs/bpf` and tracefs. Live runs found 2 Tokio worker threads (`tokio-rt-worker`) on 30 of 30 servers. In an unprivileged container, eBPF, uprobes, and perf are marked `requires_privileges`. Their effectiveness **was not measured** in this setup. The conclusion that eBPF is independent of the application build follows from how it operates in the kernel.

## Auto-selection: `sensor-probe`

[sensor-probe](../../tools/sensor-probe/README.md) reads ELF, process, and log sample and outputs the status of each sensor (`ready`, `candidate`, `conditional`, `requires_privileges`, `unavailable`) and an ordered list of recommendations.

| Profile | Recommendation | Remains unavailable |
|---|---|---|
| Dynamic + live Tower log | tower_events (+w3c on fields), ld_preload_*, ebpf | SERVER→CLIENT within process |
| Dynamic without Tower or Tower removed max-level | ld_preload_tcp_tls_meta, ld_preload_http1_plaintext (only open HTTP/1.1), ebpf | HTTPS span |
| Dynamic, stripped | same; uprobes unavailable (0 symbols) | — |
| Static (`crt-static`) | tower_events with log, ebpf | all LD_PRELOAD sensors |

Open: HTTPS request boundaries without application events, SERVER→CLIENT communication within service, eBPF/uprobes measurement with privileges.
