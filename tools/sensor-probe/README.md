# sensor-probe • выбор доступных сенсоров

Только чтение. Linux, ELF64 little-endian. Сборка: `sh tools/sensor-probe/build.sh`.

```sh
target/linux-arm64/sensor-probe <binary> [--pid N] [--log-sample FILE] [--http-proxy] [--format json|text]
```

* Бинарник: PT_INTERP, DT_NEEDED, секции, импорты libc, символы Rust,
  строки callsite в `.rodata`, а также 64-байтовые сигнатуры AArch64
  `ring` AES-GCM (`rustls_ring_offsets`, работают на stripped и static-crt).
* `--pid`: библиотеки из maps, имена (не значения) переменных прокси/LD_PRELOAD,
  число потоков Tokio.
* `--log-sample`: до 1000 строк NDJSON, строки свыше 64 КиБ пропускаются.
* Хост: `perf_event_paranoid`, `/sys/fs/bpf`, tracefs. Привилегии не повышаются.

Результат: статусы сенсоров, `recommended_sensors`, `limitations`.
Методика и матрица: [rust-runtime-probe](../../experiments/rust-runtime-probe/README.md).
