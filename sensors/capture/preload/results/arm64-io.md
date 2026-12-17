# Linux ARM64 • connection table and HTTP sampling

[Measurements](arm64-io.json) obtained in Docker. Base: a2ce0e2. In io-profile mode, metrics are enabled, 6000 requests, 20 warm-up requests.

| Sample | Address reads before → after | SO_COOKIE after | Lock captures after | WouldBlock |
|---|---:|---:|---:|---:|
| 100% | 12080 → 12080 | 42180 | 48200 | 0 |
| 10% | 12080 → 1274 | 42182 | 48203 | 0 |
| 0% | 12080 → 40 | 42180 | 48200 | 0 |

At 10% load, total address read time decreased to 0.33 ms instead of 2.99 ms. SO_COOKIE took 10.39 ms, lock captures took 2.13 ms. This time is measured on monotonic clock including diagnostic overhead. Zero conflicts on test setup do not exclude contention under other loads. SO_COOKIE checks are preserved. On successful SO_ERROR, the client still verifies the presence of a connected node and retains addresses. This explains the remaining calls during zero sampling.

## Comparison of regular builds

Six permutations of three variants, each with 3000 requests, medians. In the arrays measures, p50, p95, p99 in ms, CPU process in ms, and peak RSS in KiB are listed.

| Sample | CPU control | CPU before → after | p50 before → after | p99 before → after |
|---|---:|---:|---:|---:|
| 100% | 180 | 305 → 305 | 0,686 → 0,687 | 1,075 → 1,021 |
| 10% | 185 | 240 → 215 | 0,634 → 0,549 | 1,042 → 0,802 |

In five out of six pairs, 10% CPU decreased. The difference between builds includes moving the sampling decision to the start of the request and skipping part of the hourly reads. In the previous series a2ce0e2 also showed 215 ms. Variability between series and 10 ms CPU measurement step limit the accuracy of the estimate. No median CPU change is observed during full collection. In a separate short perf series, control took 400 ms, full collection 610 ms, 10% sampling 470 ms.

For repetition, use sh sensors/capture/preload/io-profile.sh and commands from [previous measurement](arm64-headers.md), replacing b1e2254 with a2ce0e2. The fd_reuse.py test in sensors/capture/preload/run.sh checks descriptor replacement via dup2 between request and response in four threads. The race condition during the system call itself is not covered by this test.
