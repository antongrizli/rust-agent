# HTTP sensor optimization, December 13, 2026

## Conclusion

Additional CPU time during full collection decreased from 220 to 115 ms on 3000 inputs (a 47.7% reduction). This is the median difference, representing a 19.4% overall process improvement. Relative to baseline, full recording still consumes 35.9% CPU and 6.6% p95. Initial goals of 5% CPU and 3% p95 have not been achieved. No guarantee can be provided that the application is unaffected.

## Version comparison

Docker Linux amd64 on ARM64 with emulation, glibc, rustc 1.100.1, release. In each run, a new process A, two working threads from Tokio, 20 inputs for warm-up and 3000 measured requests in batches of 10. Each input creates a connection and two GETs via a Reqwest pool. The client measures until reading the response. B and the JSON reader operate in the same external asyncio loop; their CPU does not enter CPU A, but they affect response time. Diagnostic logs are disabled. Eight rounds, four modes per round, with a shift in order by one position. Values are medians over eight runs per mode. Percentiles within a run are computed by the nearest rank with ceiling rounding. CPU process includes export, counter step 10 ms. Peak RSS includes warm-up.

| Mode | p50 ms | p95 ms | p99 ms | CPU ms | Peak RSS KiB |
|---|---:|---:|---:|---:|---:|
| off, control | 0.927 | 1.160 | 1.357 | 320 | 11064 |
| old, 4d4a95c | 1,099 | 1,363 | 1,560 | 540 | 12858 |
| new, full GC | 0.994 | 1.237 | 1.409 | 435 | 12842 |
| 10pct, sample_rate 0.1 | 0,935 | 1,182 | 1,332 | 370 | 12670 |

[All measurements](comparison.txt) include the zero-based round number, mode, p50, p95, p99, CPU, and RSS in the units shown in the table. In round 7, the control recorded 32.03 ms p99 and 1270 ms CPU time. The cause is unknown. Excluding that entire round from all variants gives median CPU times of 320, 540, 430, and 370 ms and p95 values of 1.152, 1.359, 1.226, and 1.183 ms. The conclusions about the targets hold. A lower p99 with sampling does not prove that the application ran faster.

Separate official test `sh sensors/capture/preload/run.sh` (six pairs) gave 315 vs. 440 ms CPU and 1.145 vs. 1.258 ms p95. Do not mix it with eight rounds. 30 Rust tests verified: 1 and 100 requests across six application variants, role selection, disable, sampling, log output, rotation after restart, crashes, high fd, and 1100 responses with suspended stderr reading. Static build expectably does not load the agent. Full build checks every span. On sampling, a subset is verified and duplicates are absent. Diagnostic sampling does not guarantee integrity of distributed trace.

## Profiling

In [session](session.json) with 6000 inputs per mode after 20 input warm-up. The command `sh sensors/capture/preload/perf.sh` launched perf 6.1.194. The kernel denied perf_event_open for cpu-clock:u in all modes. No stack, IPC, cache miss, or function rating data is available. Below are the deltas from /proc/PID/task/TID/schedstat. Measurements per thread are more accurate than discrete /proc/PID/stat counters, and their boundaries are captured sequentially. Only one session per mode, for version comparison, the table above is used.

| Mode | Main thread ms | Two Tokio threads ms | Export thread ms | Total CPU wait ms | Records with warm-up |
|---|---:|---:|---:|---:|---:|
| Control | 77.39 | 573.46 | — | 0.94 | 0 |
| Full | 82.43 | 623.31 | 106.83 | 0.93 | 18060 |
| 10% | 93,50 | 674,70 | 31,57 | 11,23 | 1885 |

In full mode, export accounts for about 66% of the increase in total thread CPU time. The worker thread still checks sockets, reads HTTP headers, samples requests, copies selected fields, and queues records. Exporting 10% of records reduced export costs, but CPU wait time increased in this session. Scheduling variability makes a single session insufficient to assess sampling. All three modes recorded 0 major page faults. Peak RSS cannot reveal long-term memory leaks.

Priorities for the next native Linux check — gather stacks from available perf, measure the cost of attribute and JSON construction separately, then evaluate long-term load with a slow consumer. In this run, allocation counts were not measured. From the code, HashSet for header names, copy of the JSON array of values, and a new JSON buffer per span were removed. When registering TCP, two getsockopt checks are performed instead of three, and when closing with no active write, the additional SO_COOKIE check is omitted. Identity checks during parsing are retained.

## Artifact identification

- SHA-256 of old library `2af463836909c6f4a7aae9a6240edd81c35141384ac94583ee19901543b6c2d5`
- SHA-256 of new library `68fa8f5135c75d1cf846c2502b02825635ca34d66759c55e6be214bb5fb2d8e0`
- SHA-256 service-a `8c986f2cf6dfd5c5af4e296b8351265dd72258330166d8cfdcb2adc78f275888`
