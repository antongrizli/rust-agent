# Linux ARM64 • agent allocations

[Measurement data](arm64-memory.json). Docker, base 9bd52bf. Counters have been added to both diagnostic builds. The phases in the calls and bytes arrays occur in the order: other, socket handlers, record compilation, and JSON. Additional details in [the instructions](../README.md#diagnosing-allocations).

## Requested memory volume

Full sampling, 6020 incoming requests with warming-up, 18,060 span. Values are cumulative and include initialization. The system allocator may repeatedly return the same pages.

| Phase | Operations before | Operations after | Bytes before | Bytes after |
|---|---:|---:|---:|---:|
| Handlers | 42,207 | 42,208 | 16,523,152 | 7,679,616 |
| Record assembly | 722,409 | 638,129 | 39,647,828 | 22,414,788 |
| JSON | 1 | 1 | 8192 | 8192 |

On average, each incoming request with two outgoing requests involves 7 operations in handlers and 106 operations in record assembly for three records. The total volume of these two phases decreased from 9331 to 4999 bytes per incoming request. With zero sampling, handlers requested 4.01 MB instead of 12.85 MB previously.

The Pending queue assigns the first slot upon the first request and reuses memory for keep-alive. For the pipeline, it is expanded. The pool of Event objects between connections was not added. The Event is passed to another thread and retains selected fields until export. A global pool would have extended buffer retention and required synchronization. Instead, the exporter adds response fields to an already-created table, borrows a safe URL, and reduces the initial capacity of the header arrays. Repeated values may require array expansion.

## Memory retention

One process, 600,000 requests after 20 warm-up phases. At each of 60 points, after exporting a batch of 10,000 requests, there were 20 tracked spans, 811,422 bytes of live Rust allocations for the agent, and zero remainder in the queue and field buffers. 1,800,060 spans were exported without loss. The application's VmRSS increased from 7424 to 7652 KiB and remained unchanged in the last ten points. No accumulation of live objects was observed under this load. The test does not rule out leaks on other execution paths and does not measure peaks between snapshots.

## Comparison of regular builds

Six permutations of three variants, each with 3000 requests. Medians by mode. In the measures arrays, p50, p95, p99 in ms, CPU process in ms, and peak RSS in KiB are provided.

| Sample | CPU control | CPU before → after | p95 before → after | RSS before → after |
|---|---:|---:|---:|---:|
| 100% | 185 | 300 → 300 | 0,851 → 0,841 | 7342 → 7298 |
| 10% | 190 | 235 → 215 | 0,836 → 0,717 | 7256 → 7268 |

At 10% CPU, it decreased in four pairs, remained unchanged in one, and increased in one. The previous version showed 215 ms in another series. A conclusion of stable acceleration requires additional repetitions. Full request collection with reduced allocations to the allocator showed no significant change in CPU or RSS.
