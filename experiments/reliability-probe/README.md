# Reliability: application crash, exit timeout, FIFO and deduplication

```sh
sh experiments/reliability-probe/run.sh > experiments/reliability-probe/results.jsonl
```

100% non-privileged Docker Linux ARM64 (`--network none --read-only --tmpfs /tmp:exec`). Results — [results.jsonl](results.jsonl).

| Check | Scenario | Result |
|---|---|---|
| Crash mid-request (`SIGABRT`) | OpenSSL stripped server: `/ok` → 200, `/boom?token=SECRET` triggers `abort()` | Exit code `134` (`128+6`); 2/2 span: `/ok` (`200`) and `/boom` (`ERROR`, `outcome="crash"`, `error.type="process_crash"`, `process.exit.signal="SIGABRT"`, 0 secrets) |
| Stalled OTLP exporter | `--exporter otlp --shutdown-ms 250` hangs in TCP "black hole" | Timeout exceeds **281 ms** (does not hang) |
| Deduplication + FIFO without disk growth | 5×13 = 65 HTTPS HTTP/2 requests on `stripped` Axum with enabled `Tower` | **65 / 65 span** (5 batches, 0 losses, 0 duplicates: `tower_events` automatically disabled when active `ld_preload_tls` is present) |
