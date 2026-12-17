# Tokio and the Hyper connection pool without an SDK

Isolated experiment for Linux/glibc ARM64 and x86_64. Run from project root with a Docker volume containing the rust-agent-registry (Cargo.lock dependencies for both, including compat/Cargo.lock). Network is disabled during build and verification.

```sh
sh experiments/tokio-preload/run.sh
RUST_AGENT_ARCH=amd64 sh experiments/tokio-preload/run.sh
```

Script builds a regular application without agent dependency, strips symbols, runs control without sensor, then runs the same binary with LD_PRELOAD ten times and compares SHA-256. The fat profile serves as an additional optimization test. The application does not transmit traceparent and does not read task ID.

## What was verified

In one process, two Axum servers, a Reqwest client with a shared pool, and two Tokio worker threads are running. In each of ten rounds, 12 requests go from A to B, half of them spawned; an additional request goes directly to B. Only check.py uses routes and numbers for validation. The sensor assigns sequential local numbers to incoming GET requests and prints the path for verification.

The primary dependency pair is Tokio 1.54.2 and Hyper 1.13.1. The second pair in [compat](compat/Cargo.toml) is Tokio 1.54.1 and Hyper 1.12.0. Both use the same original application codebase. All builds have been stripped. The matrix is launched for the regular sensor, the indexed variant, and the Waker variant.

| Architecture | Tokio / Hyper | Build | Correct | Missed | Errors |
|---|---|---|---:|---:|---:|
| ARM64 | 1.54.2 / 1.13.1 | release | 1200 | 0 | 0 |
| ARM64 | 1.54.2 / 1.13.1 | fat | 1200 | 0 | 0 |
| ARM64 | 1.54.1 / 1.12.0 | release | 1200 | 0 | 0 |
| ARM64 | 1.54.1 / 1.12.0 | fat | 1200 | 0 | 0 |
| x86_64 | 1.54.2 / 1.13.1 | release | 1200 | 0 | 0 |
| x86_64 | 1.54.2 / 1.13.1 | fat | 1200 | 0 | 0 |
| x86_64 | 1.54.1 / 1.12.0 | release | 1200 | 0 | 0 |
| x86_64 | 1.54.1 / 1.12.0 | fat | 1200 | 0 | 0 |

For each variant, all 800 background requests remained without parents. In 16 negative runs, event substitution produced no events. Control sums of eight files matched. x86_64 runs were executed via Docker with ARM64 emulation. In the previous series, 11 out of 9600 links were dropped without diagnosis. On re-run on x86_64 fat, 17 out of 3600 drops were linked to multiple coincidences. An additional run revealed a duplicate address in two fields. It is impossible to determine the cause of each of the previous 11 drops retrospectively.

The check fails on any erroneous connection, event drop, or coverage below 95% during a run. Connection drops and erroneous connections are considered separately.

## Cancellation and retry

[Additional test setup](examples/cancel.rs) waits for a request to server B, cancels the pending Future response, and retries the request through the same client. This is an explicit retry at the application level. Notify is used solely for load synchronization. The sensor does not receive signals from the test code. On each architecture, in release + strip mode with the main version pair, 1200 canceled attempts and 1200 retries were verified. All had the correct parent. The sensor extracts context before sending, as the receiver may close the channel after the record is written. The event is recorded only after successful write. Laboratory wrappers assume valid input buffers for send and writev.

## Context propagation through Tokio Waker

```sh
SENSORS=wake sh experiments/tokio-preload/run.sh
RUST_AGENT_ARCH=amd64 SENSORS=wake sh experiments/tokio-preload/run.sh
```

[Wake variant](waker.h) is built with the -DWAKE_PROBE flag only for the sensor. It does not intercept malloc. The loader searches for one RawWakerVTable. It is verified that clone increments the reference counter by 64 and returns exactly the pointer to the found table. If the table is ambiguous or absent, the sensor skips the substitution. The wake_by_val wrapper calls the original function exactly once. All other Waker operations remain unchanged.

Wake-ups from processing the previous response's body conflicted with the sending of the next request. For selection, the call site signature is used, with Tokio mpsc for release and fat LTO. A notification may arrive even when the driver is already queued in Tokio (NOTIFIED). If it hasn't entered poll yet, the ID of the incoming request is preserved. For the current poll, a separate tag under the basket lock is used. It covers the period until RUNNING is set inside Tokio. Upon exit, only its own tag is removed, without dereferencing the pointer to a potentially freed task. During RUNNING, COMPLETE, CANCELLED, or active tagging, the sensor does not accept notifications. The hint acts only for the first GET in the nearest poll. Repeated notifications, repeated task allocation, and exit from poll without recording do not allow reuse of the previous ID. If no hint is present, the oneshot channel is checked. The fast field counts requests without process_vm_readv.

The mpsc signature does not guarantee that a specific HTTP request is present in the queue. On the fast path, there is no independent verification against oneshot. Other queues in the same task, unfamiliar compiler versions, or changes in wake-up order could lead to errors. The check.py and steady.py checks use request numbers for independent verification after startup. The agent does not use these numbers when selecting a parent. The mechanism remains in lab build.

## Working server under load

```sh
ROUNDS=3 SECONDS_PER_MODE=4 sh experiments/tokio-preload/steady.sh
```

The [test setup](examples/steady.rs) runs two processes from the same stripped release binary. Only the server gets LD_PRELOAD. It runs two Axum services and a shared Reqwest pool on four Tokio threads. A separate client continuously issues CONCURRENCY parallel requests (default 16). Half the handlers call B via spawn. After a one-second warm-up, the client restarts and runs for SECONDS_PER_MODE seconds (default 10). Response time includes both HTTP calls. CPU usage comes from the server's /proc entry. The test writes a temporary log and checks it against request IDs after shutdown. Allow space for three lines per request. These measurements apply to local Docker on ARM64.

The script compares the performance without the agent, standard queue, and wake mode. ROUNDS specifies the number of rounds (default is one). In each subsequent round, the first mode is moved to the end. After three rounds, each mode appears in each position exactly once. For throughput, latency, and CPU usage, the median of three values is used; for connection count and drops, the sum is used. The number of process_vm_readv calls is divided by the total number of outgoing requests.

### Separate stream buffers and binary TKE1 format

```sh
SENSORS="rings binary" sh experiments/tokio-preload/run.sh
RUST_AGENT_ARCH=amd64 SENSORS="rings binary" sh experiments/tokio-preload/run.sh
CONCURRENCY="1 16 64" MODES="baseline wake rings binary" SECONDS_PER_MODE=2 ROUNDS=3 sh experiments/tokio-preload/steady.sh
```

Enable [per-thread ring buffers](rings.h) with `-DTHREAD_RINGS` alongside Waker correlation (`-DWAKE_PROBE`). Each worker thread claims its own 1024-entry SPSC buffer once, without a shared queue lock. The writer thread reads buffers in batches and flushes blocks of up to 32 KiB. Adding `-DBINARY_EVENTS` encodes records in the binary `TKE1` format (a 40-byte little-endian header + `path` + `reason`, without `snprintf`). Records go to the separate `TOKIO_LAB_FD` file descriptor, keeping them separate from the application log and TLS channel. The dedicated experimental decoder [tokio-events.rs](../../core/agent-runner/examples/tokio-events.rs) reads and checks this stream.

Medians of three series on ARM64 (same correlation of Waker, only the queue and output subsystems change). Losses are calculated relative to the run without agent.

| Number of parallel requests | Without agent | wake (shared queue) | rings (stream buffers, text) | binary (stream buffers, TKE1) | Losses wake / rings / binary |
|---:|---:|---:|---:|---:|---:|
| 1 | 11 354 | 11 041 | 11 133 | 10 867 | 2,8% / 1,9% / 4,3% |
| 16 | 64 800 | 61 145 | 63 033 | 62 519 | 5,6% / 2,7% / 3,5% |
| 64 | 73 236 | 66 875 | 69 637 | 70 333 | 8,7% / 4,9% / 4,0% |

| Number of parallel requests | CPU without agent / wake / rings / binary, µs per request | p99 without agent / wake / rings / binary, µs |
|---:|---:|---:|
| 1 | 49,31 / 53,88 / 53,43 / 54,29 | 149 / 167 / 169 / 170 |
| 16 | 51,90 / 56,80 / 55,73 / 55,23 | 409 / 430 / 416 / 429 |
| 64 | 48,19 / 53,87 / 52,52 / 51,29 | 1339 / 1460 / 1409 / 1382 |

With 64 parallel requests, switching to separate SPSC buffers (`rings`) reduced throughput loss from 8.7% to 4.9% (additional CPU decreased from +5.68 to +4.33 μs per request), while replacing `snprintf` with binary format `TKE1` (`binary`) brought losses down to 4.0% (additional CPU +3.10 μs per request, −45% of `wake` overhead). The target 5% loss threshold was achieved at 1, 16, and 64 parallel requests.

Event correctness and loss verification:
- Under load in `rings` mode, 856,293 requests were verified (2 drops due to `pending`, 0 false links, 0 dropped events).
- Under load in `binary` mode, 862,364 requests processed (1 drop due to `pending`, 0 false links, 0 dropped events; for 64 requests — 0 out of 422,852).
- Regression matrix `run.sh` (ARM64 and emulated x86_64, all builds and `cancel`): all 14,400 link checks for `rings` and 14,400 for `binary` passed (0 drops, 0 errors), as well as unit tests for decoder `TKE1`.

### Live pipe in decoder and channel fault tolerance

```sh
CONCURRENCY="1 16 64" MODES="baseline binary pipe" SECONDS_PER_MODE=2 ROUNDS=3 sh experiments/tokio-preload/steady.sh
```

In `pipe` mode, the `binary.so` sensor transmits `TKE1` not to a temporary file, but into a live OS pipe, which simultaneously reads and decodes the process [tokio-events.rs](../../core/agent-runner/examples/tokio-events.rs). Median values for three series on ARM64:

| Parallel requests | Without agent, RPS | `binary` (file), RPS | `pipe` (live decoder), RPS | Losses `binary` / `pipe` | CPU server (without / `binary` / `pipe`), µs | CPU decoder, µs/request |
|---:|---:|---:|---:|---:|---:|---:|
| 1 | 11 415 | 10 966 | 10 802 | 3,9% / 5,4% | 49,05 / 53,83 / 56,00 | ~1,85 |
| 16 | 64 379 | 62 816 | 62 346 | 2,4% / 3,2% | 52,32 / 54,81 / 55,22 | ~1,04 |
| 64 | 71 626 | 70 189 | 68 294 | 2,0% / 4,7% | 49,18 / 51,46 / 52,31 | ~1,24 |

At every concurrency level, `pipe` mode recorded 0 dropped events and 0 false correlations. With 64 concurrent requests, there were 0 misses out of 384 734. The `TKE1` decoder process itself uses about 1.0–1.2 µs of CPU time per request at roughly 200 thousand events per second.

To protect the instrumented application from consumer failures, the descriptor `TOKIO_LAB_FD` is set to `O_NONBLOCK`, and packet writing uses `poll` with short intervals and completion flag checking. Failure scenarios are verified in [resilience.py](resilience.py):
- **Decoder death (`SIGKILL`) under load**: the application does not receive fatal `SIGPIPE`, continues serving HTTP without errors (~63.7k RPS), and cleanly disables write stream (`event writer failed`).
- **Decoder stop (`SIGSTOP`) before pipe and ring overflow**: Tokio worker threads are not blocked (~62.8k RPS), excess records are dropped and counted in `dropped`, and after resumption (`SIGCONT`) the framing `TKE1` remains fully intact.
- **Normal exit (`atexit`) upon fully filled pipe**: process terminates with exit code 0 in ~0.22 s without hanging in `pthread_join`.

### Check of already queued tasks

```sh
CONCURRENCY="1 16 64" MODES="baseline idle wake" SECONDS_PER_MODE=2 sh experiments/tokio-preload/steady.sh
CONCURRENCY="1 16 64" MODES="baseline quiet wake" SECONDS_PER_MODE=2 ROUNDS=3 sh experiments/tokio-preload/steady.sh
```

In idle mode, notifications from NOTIFIED tasks are ignored. In a single test run, with 16 parallel threads, this explained 32,329 out of 33,616 calls to oneshot. With 64 parallel threads, the fraction reached 51,530 out of 52,390. In wake mode, for the same scenarios, oneshot was invoked for 1,347 out of 122,189 and 966 out of 133,483 requests, respectively. A single call may include multiple memory reads.

The quiet mode retains interception and correlation but does not start the recording stream nor queues events. Search results are stored in volatile to prevent the compiler from eliminating the computations. Link correctness in this mode is not verified. The difference between quiet and wake evaluates the combined overhead of queuing, formatting, and recording, including the impact of the scheduler. This is not an isolated measurement of the cost of each system call.

Medians from three series on ARM64. In the throughput columns, requests per second are shown. Losses are calculated relative to the baseline without the agent. Link results are aggregated only for wake with output enabled.

| Number of parallel requests | Without agent | quiet | wake | Wake losses | Without memory read via process_vm_readv | Drops | Incorrect links |
|---:|---:|---:|---:|---:|---:|---:|---:|
| 1 | 11 275 | 11 200 | 11 078 | 1,7% | 66 097 out of 66 097 | 0 | 0 |
| 16 | 62 557 | 61 088 | 60 369 | 3,5% | 358 906 out of 362 888 | 1 | 0 |
| 64 | 71 935 | 70 579 | 66 705 | 7,3% | 397 556 out of 400 505 | 0 | 0 |

| Number of parallel requests | CPU without agent / quiet / wake, μs per request | p99 without agent / quiet / wake, μs |
|---:|---:|---:|
| 1 | 49,96 / 49,99 / 53,86 | 154 / 157 / 165 |
| 16 | 53,76 / 54,81 / 57,61 | 448 / 479 / 438 |
| 64 | 48,90 / 50,31 / 54,26 | 1370 / 1399 / 1454 |

Out of 829,490 requests with output, one remained without a parent due to pending. With 64 parallelism, the output consumed approximately 3.95 μs out of 5.36 μs additional CPU per request. This measurement does not separate costs for blocking, copying, formatting, and recording. On this test setup, target 5% corresponds to throughput. It is achieved at 1 and 16 requests, but not at 64. Short loopback series do not guarantee the same result on another service.

### Previous Waker series on ARM64 without NOTIFIED support

| Mode | Requests/s | p50, μs | p99, μs | CPU, μs/request | Reads | Drops | Invalid links |
|---|---:|---:|---:|---:|---:|---:|---:|
| Without agent | 64 802 | 241 | 413 | 52.02 | — | — | — |
| Queue and oneshot | 52 008 | 303 | 486 | 71.88 | 6.53 | 1 out of 624 723 | 0 |
| Waker with oneshot check in absence of hint | 59 371 | 264 | 446 | 60.34 | 1.82 | 1 out of 711 220 | 0 |

The Waker variant processed 509,350 requests without using process_vm_readv (71.6%). For the remaining 201,870 requests, channel lookup was required. In both modes, the only bottleneck was pending. The median throughput with Waker was 14.2% higher than with constant channel lookup and 8.4% lower than without sensor usage. CPU per request increased by 16.0% compared to the no-sensor run. Target 5% reduction in throughput has not yet been achieved.

### Previous series with index

To reproduce, specify `MODES="baseline queue index"` before the test setup command. These measurements were conducted separately from the Waker series.

| Sensor | Requests/s | p50, μs | p99, μs | CPU, μs/request | Reads | Drops | Invalid links |
|---|---:|---:|---:|---:|---:|---:|---:|
| None | 63 937 | 244 | 426 | 52.52 | — | — | — |
| Queue | 51 058 | 307 | 510 | 72.98 | 6.61 | 4 out of 601 952 | 0 |
| Indexed queue | 56 817 | 275 | 463 | 63.64 | 3.00 | 11 out of 678 806 | 0 |

Compared with the run without the agent, throughput fell by 20.1% with the standard sensor and by 11.1% with the index. Both variants reported pending for every miss. The waiting task had yet to register when the second read occurred. These data cover only three short runs at a single load. A separate ten-second run recorded 0 misses out of 517 977 without the index and 4 out of 568 714 with it. The variability prevents us from attributing the difference in misses to the index itself.

## Initial address filtering

Both sensor versions use a pointer to a live task, passed to the poll wrapper. Before reading Future fields, the task's task table and trailer offset are checked. Untagged addresses are assumed. Words pointing to RELRO are excluded. Future object and candidate channel snapshots are still read through process_vm_readv. Up to 32 addresses are requested per call. Parent is not assigned during concurrent channels.

[Address index](allocation_index.h) is enabled only when building a standalone sensor with -DINDEX_ARC. Application build remains unchanged. The lab version intercepts malloc through glibc and marks possible addresses in a 512 KiB bit array. Allocations larger than the oneshot header and with sizes divisible by the machine word size are considered. The exact size of a Hyper request is not specified. Bits are not cleared upon free. Collisions and reuse of addresses increase the number of checks. As the array fills, the effect may diminish. A bit does not indicate the parent. Checks for both Waker states, channel state, and re-snapshot remain.

Index is only valid in an isolated test with the standard system allocator in Rust and glibc. It directly calls __libc_malloc, including before profile detection. With another allocator, additional malloc interception, or alternative Arc allocation paths, candidate drops and incorrect links may occur. For this reason, the index is not included in the regular sensor build.

## Event propagation and parent search

- Instead of a single lock, the task table uses 256 separate locks for independent groups. On key collision, the full task address is verified.
- The flow records the size of Future at the address of an immutable method table. The address and offset of the callback are not cached. Reading only one field might hide the second suitable channel. When a sensor has an unregistered receiver, it performs the entire search once without waiting.
- The [queue](events.h) stores up to 8192 event copies. The recording stream groups up to 128 events with a wait time of up to 1 ms. Producers take a short queue lock and perform no file I/O. Events are dropped upon overflow or when the path length exceeds 95 bytes. On normal termination, a loss counter is printed and recording waits for completion. If stderr is blocked, completion may be delayed. On emergency termination, the tail may be lost. The sync recording mode is collected only with -DSYNC_OUTPUT for the sensor.

## Short test cancellation prior to queue integration

The command `sh experiments/tokio-preload/bench.sh` runs three modes in random order on ARM64. Each mode includes two warm-up phases and 30 measurements. Medians include process startup, 120 incoming requests, 240 B attempts, and sensor event output to a pipe. Event validation is performed outside of the measurement. Read counts account for process_vm_readv calls used to discover the channel on each B attempt.

| Mode | Process time, ms | CPU, ms | Reads per attempt |
|---|---:|---:|---:|
| Without sensor | 15.32 | 18.30 | 0 |
| One address | 29.37 | 42.07 | 35.29 |
| Up to 16 addresses per call | 27.18 | 35.51 | 10.73 |

In this local scenario, the time for the process with batch reading increased by 77%. The result does not measure the latency of individual requests in the running service.

## Profile selection before memory change

[profile.h](profile.h) verifies the presence of four source paths for each of two version pairs in the available, read-only, immutable ELF segments. Then, for each candidate in the tables, it checks target architecture instructions. The outlined profile detects jumps to exception handlers and call result validation, while the inlined profile detects inlined state and reference counter checks. Sensor build mode names are not transmitted. Expected mode validation is performed separately in check.py.

Missing markers, unknown or mixed code form, absence of expected trailer offset table disables replacement until mprotect. Callback offset in profile is not specified.

For each binary, run.sh also launches two modified sensor copies. In the first, a different Tokio version is specified, in the second, poll signatures are corrupted. Both are negative tests requiring application termination without request events.

## Mechanism

1. In the probe.c constructor, it searches in PT_GNU_RELRO for the Tokio vtable template consisting of seven code addresses and three offsets. Temporarily makes pages writable, replaces poll pointers in memory, and restores read protection.
2. The poll wrapper saves and restores the current task. For inherit, aligned block allocation is tracked via posix_memalign. Inheritance at task creation is unsuitable for long-lived Hyper tasks.
3. For waiter, the sensor reads the callback dispatcher in Hyper HTTP/1 on outgoing GET. In Hyper 1.13.1, the try_send method forwards the request along with the response sender via Envelope. The response receiver waits in a different task. At request recording, Tokio oneshot provides both Waker instances. The sensor verifies that the sending side belongs to the current driver and looks up the context by the receiver task address. The main build does not intercept malloc/free.
4. Sensor reads the size and alignment of an object via its method table. Objects up to 1024 bytes with 8-byte alignment are accepted. Among the object's words, a single pointer to the active channel is searched for, whose sender matches the current task. Two different matching addresses result in connection drop. A repeated address is counted only once. The search is repeated for each request. Two identical header Arc snapshots via process_vm_readv, state 9 (both Waker registered), counters 2/1, and Waker table match are mandatory. If reading fails or the match does not occur, the connection is dropped. test.c models field shift, ambiguity, receiver change, channel closure, incorrect size, and inaccessible address.

## Scope of applicability

Do not load into arbitrary processes. The table template and callback validation do not prove ABI compatibility. A poll replacement error may cause a crash. Snapshot reads do not provide atomic guarantees. Lookup requires multiple system calls per request. Address table collisions may result in missed entries. In early runs, direct mapping yielded 113/120. After switching to four slots per bin, the final series passed with results from the table.

The test setup recognizes only GET requests with the full string at the beginning of the buffer, without TLS or multiplexing. Automatic transport retries, other compiler versions, and non-standard allocators have not been tested. The response receiver is not necessarily the initiator in an arbitrary program. This mechanism is not used in the exporter prior to independent verification of the ABI profile and task lifecycle.
