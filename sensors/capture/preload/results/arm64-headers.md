# HTTP/1.1 • block header boundary search

Linux ARM64 in Docker. Base b1e2254. [Original measurements](arm64-headers.json). Each series includes six permutations of three modes, each with 3000 requests after 20 warm-up periods. Medians are shown in the table. In the measures arrays, RSS in KiB is listed last.

| Series | Variant | CPU process, ms | p50, ms | p95, ms | p99, ms |
|---|---|---:|---:|---:|---:|
| 100% | Control | 180 | 0.538 | 0.667 | 0.761 |
| 100% | Before | 320 | 0.699 | 0.871 | 0.965 |
| 100% | After | 305 | 0.675 | 0.850 | 1.013 |
| 10% | Control | 190 | 0.550 | 0.693 | 0.786 |
| 10% | Before | 245 | 0.638 | 0.832 | 0.964 |
| 10% | After | 215 | 0.545 | 0.685 | 0.915 |

CPU decreased in five out of six pairs during full collection, remained unchanged in one pair. A 10% drop is observed in all pairs during sampling. Sampling is random. p99 increased by 5% during full collection. CPU measurements are rounded to 10 ms.

To repeat inside the test container from /src after sh sensors/capture/preload/run.sh

```sh
old=/src/target/linux-arm64/b1e2254/librust_agent_preload.so
python3 sensors/capture/preload/wire.py --compare "$old"
python3 sensors/capture/preload/bench.py --compare "$old"
python3 sensors/capture/preload/bench.py --compare-sample10 "$old"
```

Individual run of sh sensors/capture/preload/perf.sh --long yielded 7454 samples without loss. For 60,000 requests, control thread consumed 3900 ms CPU, full capture consumed 5970 ms (+53.1%), 10% sampling consumed 4610 ms (+18.2%). In full mode, Tokio work streams consumed 4383 ms, exporter consumed 877 ms. Exchange::feed is marked as an inlined function in 114 out of 1151 samples from Tokio. Previously it was 226 out of 1265. Inlining impact is compiler-dependent. For gain evaluation, use paired measurements.
