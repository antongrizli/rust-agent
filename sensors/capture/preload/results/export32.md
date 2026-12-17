# Step 3.2. Comparison with export from 97e45ef

Linux amd64 in Docker under ARM64 emulation. [Data](export32.json). Arrays measures and medians contain p50, p95, p99 in ms, CPU process usage in ms, and peak RSS in KiB. Six series of 3000 requests after 20 warm-up requests. Each permutation of three modes executed once. Median values are shown in the table.

| Mode | p50 | p95 | p99 | CPU | RSS |
|---|---:|---:|---:|---:|---:|
| Control | 0,907 | 1,136 | 1,340 | 315 | 11042 |
| 97e45ef | 0,980 | 1,227 | 1,373 | 460 | 14356 |
| Stage 3.2 | 0.991 | 1.246 | 1.402 | 440 | 14392 |

CPU decreased in all six pairs. The control addition dropped from 145 to 125 ms. Latencies and RSS slightly increased; no request acceleration was observed. Conclusions are limited by the test setup.

In some runs, sensors/capture/preload/perf.sh with 18 060 span and CPU profiling showed a decrease in exporter duration from 228.6 to 170.7 ms. Preparation took 163.2 and 99.0 ms, release took 20.4 and 13.3 ms, JSON export took 22.7 and 27.1 ms. Part of the work was moved to serialization. These series include warm-up and phase measurement. They cannot be directly compared to CPU process times from the table. The kernel rejected perf_event_open; stack traces are not available. Allocation counts were not measured.

With a reader delay of 10 ms, every 32 records, the total write_all time increased from 1.5 to 696.6 ms. The peak field capacity increased from 6677 to 291765 bytes. All 1860 records were delivered, and the series size is less than the queue capacity of 2048. During complete reader stoppage, a separate test on 1100 requests confirmed queue overflow. The second stream could have continued serialization until filling another buffer. During prolonged reader lag, losses will persist. Currently, only one stream with a limited queue is retained.

To repeat after running sh sensors/capture/preload/run.sh, execute the following commands inside its test container from /src using the previously saved library.

```sh
old=/src/target/linux-amd64/97e45ef/librust_agent_preload.so
python3 sensors/capture/preload/wire.py --compare "$old"
python3 sensors/capture/preload/bench.py --transport
python3 sensors/capture/preload/bench.py --compare "$old"
```

The JSON comparison checks four entries for two roles and two statuses. For mutable identifiers, ports, and timestamps, type comparisons are performed. Duplicate keys are disallowed. The test verifies header cleanup between requests.
