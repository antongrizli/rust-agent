# sensor-probe • selection of available sensors

Read-only. Linux, ELF64 little-endian. Build: `sh tools/sensor-probe/build.sh`.

```sh
target/linux-arm64/sensor-probe <binary> [--pid N] [--log-sample FILE] [--http-proxy] [--format json|text]
```

* Binary inspection covers PT_INTERP, DT_NEEDED, sections, libc imports, Rust symbols, callsite strings in `.rodata`, and 64-byte AArch64 `ring` AES-GCM signatures (`rustls_ring_offsets` works with stripped and static-crt binaries).
* `--pid`: libraries from maps, variable names (not values) from proxy/LD_PRELOAD, number of Tokio threads.
* `--log-sample`: up to 1000 NDJSON lines, lines over 64 KiB are dropped.
* Host: `perf_event_paranoid`, `/sys/fs/bpf`, tracefs. Privileges are not elevated.

Result: sensor statuses, `recommended_sensors`, `limitations`. Methodology and matrix: [rust-runtime-probe](../../experiments/rust-runtime-probe/README.md).
