# Linux ARM64 · Docker · December 14, 2026

Session arm64-20261214T055058Z-54636 consisted of six consecutive runs of 60 000 requests to A. Span counts include 20 warm-up requests. Process CPU time from /proc includes user and system time. perf measured only cpu-clock:u at 499 Hz with 4096 bytes of DWARF stack data. All six reports showed zero lost samples.

| Mode | CPU process, ms | CPU agent-export, ms | Samples | Span |
|---|---:|---:|---:|---:|
| control | 4050 | — | 924 | 0 |
| full | 6300 | 882 | 1723 | 180060 |
| sample10 | 4870 | 172 | 1175 | 18131 |
| metrics_only | 5000 | 1 | 1269 | 0 |
| metrics10 | 4760 | 176 | 1199 | 17825 |
| export_profile | 6400 | 1035 | 1775 | 180060 |

In full process CPU usage increased by 2250 ms (+55.6%); schedstat showed 882 ms spent on exporter. Two Tokio worker threads increased from 3411 to 4705 ms, main thread from 646 to 718 ms. Summations differ from /proc due to rounding and measurement boundaries. In sample10, control overhead increased to 820 ms (+20.2%). From a single profiling series, stability of latencies or ranking of similar modes cannot be assessed.

## Where is the time being spent?

* In full mode, 133 of 1265 Tokio samples ended in Exchange::feed (10.5%) and 226 included it in the stack (17.9%). In metrics_only mode, the corresponding counts were 135 and 181 of 1164. Do not add self and inclusive percentages. Another 214 Tokio samples in full mode ended in unresolved libc symbols.
* Out of 346 agent-export samples in full, Record serialization appears in 73 stacks, attributes::collect_headers in 36, span::build in 31. Separate profiling of export_profile measured 482 ms for building, 180 ms for JSON, 93 ms for deallocation, and 137 ms for packet output over the lifetime of the stream.
* The next experiment — replace the Stream::header loop, which adds one byte at a time and checks for end of headers, with a boundary search within a block of up to three bytes between reads. Check all CRLFCRLF splits, limit 16 KiB, body and request pipeline. The profile shows the cost of the entire Exchange::feed, including built-in functions. The individual cost of the loop is not measured.

The perf.data files contain memory fragments. They remain only in the local session directory together with the graphs and detailed reports.
