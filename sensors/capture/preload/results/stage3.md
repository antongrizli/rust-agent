# Stage 3.1. Cost of HTTP export

Docker Linux amd64 on ARM64 with emulation. [Test logs](stage3.txt) and [sessions](stage3.json). Runs were executed sequentially via `sh experiments/tls/run.sh`, `sh sensors/capture/preload/run.sh`, and `sh sensors/capture/preload/perf.sh`. The HTTPS matrix checks compatibility. The load measurements below refer to open HTTP with TLS sensor disabled.

Median of six pairs of 3000 requests with alternating execution order

| Mode | p50 ms | p95 ms | p99 ms | CPU process ms | Peak RSS KiB |
| --- | ---: | ---: | ---: | ---: | ---: |
| Control | 0.901 | 1.134 | 1.340 | 310 | 11048 |
| Full sampling | 0.977 | 1.222 | 1.362 | 455 | 14304 |

CPU increased by approximately 47%, p50 by 8.4%, peak memory by 3256 KiB. The difference in p99 is small relative to the variation across individual runs. When stderr was blocked, the application returned 1100 responses, and the agent reported queue overflow. Continuity of export upon reader shutdown is not guaranteed.

In a separate series of 6000 requests, the CPU time of the process was 630 ms without the agent, 890 ms with full export, 750 ms with 10% sampling, and 650 ms with metrics only. According to schedstat, the agent-export thread used 180.6 ms during full collection and 31.4 ms during 10% sampling. These are single measurements. The kernel rejected perf_event_open with EPERM. No perf stacks are available.

In export_profile mode, the exporter sent 18 060 spans in 4902 write_all calls over the thread's lifetime, including warm-up, without losing any spans. Of the exporter's 220.9 ms of CPU time, preparing records took 157.6 ms (71.3%), JSON encoding took 21.8 ms (9.8%), freeing records took 20.0 ms (9.1%), and output took 8.7 ms (3.9%). The remainder includes work outside the measured phases. The schedstat window excludes warm-up, so its values are not directly comparable with lifetime thread counters.

The next experiment — reduce intermediate structures during attribute assembly and compare JSON identity, CPU usage, and queue loss. A separate write stream should be evaluated on a slow receiver for latency and loss. It will not eliminate the cost of preparing each record.
