# Correlation SERVER → CLIENT in async Tokio and continuous export

```sh
sh experiments/async-correlation/run.sh > experiments/async-correlation/results.jsonl
```

Docker Linux ARM64 (`--privileged --pid=host --network none`). Results — [results.jsonl](results.jsonl).

## 1. Empirical evaluation of `SERVER → CLIENT` correlation heuristics

Test setup ([src/main.rs](src/main.rs)): Service A (Axum + Reqwest + Tokio, 2 worker threads) receives 12 concurrent overlapping requests to `/orders/{id}` (delays: 16 ms for even IDs and 3 ms for odd IDs); even-numbered requests spawn Service B via `tokio::spawn`, while odd-numbered requests are made directly through the shared Reqwest pool.

| Correlation method | Correct matches | False links | Not found | Conclusion |
|---|---:|---:|---:|---|
| OS Thread ID (`tid`) | 1 / 12 | **11 / 12 (91.7%)** | 0 | Inadequate: work-stealing and connection pooling |
| Nearest active `SERVER` by time | 2 / 12 | **10 / 12 (83.3%)** | 0 | Inadequate under contention |
| `tokio::task::Id` | 6 / 12 | 0 | **6 / 12 (50%)** | Loses `tokio::spawn`, does not share `join!` |
| Explicit W3C forwarding (`Future::poll` / `traceparent`) | **12 / 12** | **0** | **0** | Only precise mechanism |

## 2. Architecture matrix of solution variants `SERVER → CLIENT`

| Approach | No code changes | Works on `stripped` | Accuracy under concurrency | Comment |
|---|---|---|---|---|
| OS heuristics (`tid`, `fd`, time) | yes | yes | **low (83–92% errors)** | Risky: creates false call graphs |
| `uprobes` on `Future::poll` / `tokio::task` | yes | **no** | low/fragile | Monomorphization and inlining of anonymous state machines, no stable ABI |
| `tokio_unstable` (`taskdump`/tracing) | **no** | no | partial | Requires recompilation with `--cfg tokio_unstable` |
| Compiler extension / middleware (`tower`/`tracing` + `Instrument`) | no (1 layer) | yes | **100%** | Reliable approach for full in-process communication |
| Standalone agent (`rust-agent-run`) without false links | **yes** | **yes** | **0% false links** | Correlates `CLIENT → remote SERVER` by W3C (13/13), leaves `parent_span_id = null` on outgoing `CLIENT` if the application does not propagate context |

## 3. Continuous batched export and `--attach-pid` (Docker)

On a quiet `stripped` binary of Axum/Hyper/h2/rustls (13 parallel HTTPS HTTP/2 requests):

| Scenario | Exporter | Exported before server shutdown | Batches | Losses / Errors |
|---|---|---|---|---|
| Launch under `rust-agent-run` (`--batch-size 4 --flush-ms 100`) | `otlp` (HTTP `/v1/traces`) | **13 / 13 spans** | 4 | 0 / 0 |
| `--attach-pid` to an already running process (`--batch-size 5 --flush-ms 100`) | `oneagent` (SDK adapter) | **13 / 13 records** | 3 | 0 / 0 |
