# Library compatibility

[Generated matrix](MATRIX.md) · [Machine-readable report](compatibility.json) · [Registry](registry.toml) · [Run receipts](results.json)

The unit of evidence is a fixture, its exact dependencies, build and assertions.
A successful HTTP pair on Tokio only establishes the operations listed in that row.
It gives no guarantee for arbitrary task migration, TLS, a different compiler,
musl, another CPU or another version of the same crate.

## Reading the December 2026 snapshot

The primary suite passed 19 of 19 fixtures across 33 libraries. Its receipts
predate the fixes below. The additional diagnostics use development builds
after 0.1.4 on an ARM64 Docker engine. The AMD64 static check also runs
in a separate guest with an x86-64 kernel.

| Check | ARM64 | AMD64 | Observed result |
|---|---|---|---|
| Rayon 1.12.0 and crossbeam-channel 0.5.17 | Linked | Linked | HTTP CLIENT → HTTP SERVER → Redis GET |
| parking_lot 0.12.5 | Linked | Linked | HTTP CLIENT → HTTP SERVER → lock.contention, about 100 ms |
| heed 0.22.1 | Linked | Linked | HTTP CLIENT → HTTP SERVER → LMDB COMMIT |
| Static musl | Linked | Linked in QEMU | Rosetta alone runs the application without static capture. |

The queue and mutex checks passed in both `auto` and `on` modes with unchanged
stripped binaries. The [recorded measurements](measurements/) include SHA-256
hashes for the applications and agent components.

A separate Meilisearch 1.60.2 smoke test indexed 10,000 documents per target.
Jaeger showed 43 HTTP SERVER spans on ARM64 and 45 on AMD64 due to extra task
polls. All 32 parallel searches per target preserved the incoming trace and
parent IDs. No scheduler waits appeared as lock spans in the final runs.
These application checks contribute no library coverage to the matrix.

## Reproduce the report

From the repository root with Python 3.11+ and the standard library, run

```sh
python3 compatibility/generate.py
python3 compatibility/generate.py --check
python3 -m unittest discover -s compatibility
```

These commands work offline. The fast suite and CI check the committed reports
against the registry, code inventory, manifests, locks and recorded results.
They do not run the live fixture suite.

To replace the snapshot, build the agent for the desired architecture and run

```sh
sh build-release.sh
sh compatibility/refresh.sh --all
```

The default target is Linux ARM64. Set `RUST_AGENT_ARCH=amd64` for an x86-64 build
and run. Docker and the repository's Rust image are required. Set `OFFLINE=1`
once Cargo dependencies and images are cached. Each refresh replaces the primary
snapshot and preserves the separate platform and worker measurements. Choose the set of scenarios to run.

| Option | Scope |
|---|---|
| No option | Nine loopback fixtures |
| `--databases` | Loopback plus PostgreSQL 16 and Redis 7 |
| `--all` | Every registered fixture, including MySQL, MongoDB, ScyllaDB, ClickHouse, Kafka, RabbitMQ, NATS, MQTT, TDS and the web framework pairs |

The full run uses disposable service containers without published ports.
The TDS fixture uses the real Tiberius driver against a local test peer.
The web and broker runs use plaintext with the default fixture settings.
Each fixture runs independently. A failed check still produces a report and a
nonzero exit code. For verbose diagnostics, rerun the individual script, e.g.
`sh experiments/runtime-matrix/run.sh std-blocking`.

## Additional platform and worker measurements

Build both release bundles before collecting these measurements. The two
scripts use the bundles under `target/dist`. The primary suite uses
`target/linux-$arch`. Check the recorded hashes when comparing runs.

```sh
RUST_AGENT_ARCH=arm64 sh build-release.sh
RUST_AGENT_ARCH=amd64 sh build-release.sh
STATIC_AMD64_VM=1 sh compatibility/profiles.sh
RUST_AGENT_ARCH=arm64 sh compatibility/workers.sh
RUST_AGENT_ARCH=amd64 sh compatibility/workers.sh
```

These scripts collect diagnostic results, including unsuccessful launches and
missing edges. Their exit code describes collection and report generation.
Review the **Result** column for coverage. A successful collection can contain
unsuccessful cases. Raw data stays under `target`. The summary in
[measurements](measurements/) includes artifact hashes, compiler host, Docker
engine architecture, the selected sensors, process status and counts.
Cross-platform Docker execution can introduce limitations specific to
emulation. Reproduce failures on native hardware before generalizing.

The platform run builds the standard library fixture with rustc and checks the
ELF interpreter for each architecture and linkage. It uses Debian for glibc
and installs Rust and binutils in disposable Alpine containers for musl.
Each binary runs first without the agent and then with instrumentation.
A linked result requires exactly two independent trace trees with matching
trace IDs and parent IDs within each pair. The root HTTP client owns its HTTP
server span. The Kafka producer owns its consumer span.

The worker run uses glibc and a [locked Rust fixture](workers/Cargo.toml)
with no agent dependency. One request per process isolates a direct Redis GET,
the same GET on a Rayon pool or Crossbeam receiver, a deliberately contended
parking_lot mutex, or a committed heed write followed by a verified read.
The network peer checks the raw Redis request. The wait threshold is 40 ms.
The worker and mutex cases run with automatic selection and with
`--tokio-corr on`. The inline operation controls for baseline correlation.
A failed control prevents attributing a missing link solely to a worker queue.

Set `WORKERS_BINARY` to the previously measured stripped fixture for the
selected architecture to skip building and stripping. Compare the recorded
SHA-256 with the previous run. Use the same compiler image and lockfile.

Worker coverage is limited to a blocking HTTP request waking a single parked
thread via a private futex. The first eligible outbound write or lock wait
can inherit the request before it ends. Shared wait addresses, already running
workers and work stealing have no guaranteed association. A futex wake identifies
a thread and cannot establish the identity of a queued item. Lock detection
uses the wait operation, expected value and available stack markers. When
a wait resembles a contended standard mutex, a safe self-read after wake
excludes sequence counters above 2. If the read fails the event is retained.

| Result | Observation |
|---|---|
| linked | Both HTTP spans and the expected operation have the required edges. |
| unlinked | The operation exists but its parent or trace ID differs. |
| missing | Only the HTTP pair is present. |
| unexpected | The count, operation or HTTP tree differs from the fixture contract. |
| unsupported (Rosetta) | Application exited successfully without static capture. |
| launch failed | The baseline succeeded but the instrumented run did not complete successfully. |
| stale | The fixture or collection code has changed since measurement. |

## Static AMD64 on ARM64

The extra run requires `qemu-system-x86_64` and `cpio` on the host. Omit
`STATIC_AMD64_VM=1` for Docker-only results. [The VM script](static-vm.sh)
boots a disposable Alpine kernel with loopback only. It copies the stripped
binary from the Docker run, checks its SHA-256 inside the guest before and
after execution and applies the same four-span verifier. The direct Docker
row remains separate.

Under Docker Desktop Rosetta, `execveat(AT_EMPTY_PATH)` on a close-on-exec
memfd returned ENOENT. Wrapping that error as a string inside `pre_exec`
lost the errno and surfaced EINVAL. Retrying through procfs was unreliable.
Even when the translated process ran, its system calls reached an ARM64
kernel. The static filter requires an x86-64 syscall ABI and SIGSYS context.
The launcher now detects the Rosetta mapping, warns on stderr and records
`static_memfd_unsupported_rosetta` in metadata. A zero exit in this mode
establishes application startup only. The VM test complements the
[native AMD64 Alpine CI test](https://github.com/antongrizli/rust-agent/actions/runs/50321848805).

## LMDB scope

The stripped heed 0.22.1 fixture embeds LMDB through lmdb-master-sys 0.2.6.
There is no socket protocol or dynamically imported transaction function.
The glibc preload sensor recognizes the default 64-bit LMDB metadata write
by its length, page offset, synchronous write-only descriptor and `/data.mdb`
suffix via procfs. This heuristic can miss alternate layouts and sync modes,
or match another writer with the same pattern. Duration covers the final
metadata write only. A short or failed write produces an error span.
Keys, values and file paths are never included in the event.
The fixture independently verifies the subsequent mapped read.
Set `RUST_AGENT_SENSORS=disable:lmdb` to disable capture.

## Reading results

| Status | Meaning |
|---|---|
| passed | The stripped binary passed its integrity check and all configured verifier assertions. |
| failed | The scenario reached verification and the script returned an error. Inspect the check listed in the matrix. |
| blocked | The run failed before all required receipts were collected. |
| unrun | There is no run receipt in this snapshot. |
| stale | The fixture, lockfile, checker, runner script or scenario definition changed after the recorded run. |

Receipts identify the runner, sensor artifacts, fixture and lockfile by SHA-256.
The snapshot describes those binaries. Editing agent sources does not rebuild
them or invalidate historical results. Refresh after building to measure a new
agent. Compiler and target come from the native Docker build. The standard
library uses the compiler version. The report stores the span count of each
named variant. PostgreSQL uses four driver modes, MySQL two, brokers three,
and HTTP ten server/client combinations. Aggregation requires the exact set
of variants on the same build and every verifier must pass. Span counts include all
observed spans, including those from failed checks.

The matrix reads the fixture's direct dependency edges from its own Cargo.lock.
Primary crates are selected explicitly in the registry. A raw Kafka exchange
in std-blocking is independent of the rdkafka driver. A crate enabled with a
TLS feature can still be tested only over plain HTTP. For each gap, related
direct dependencies from other top-level experiments are indexed separately.
A gap means there is no dedicated result in this registry. It does not imply
the operation is impossible or lacks a protocol decoder.

## Extend coverage

1. Add the fixture under `experiments/runtime-matrix` with its manifest, lock,
   source and verifier. Register primary crates, scope and sensors. Remove any
   matching target from the gap list. New entries start as unrun.
2. For a loopback case, add it to the shared run script and enable `loopback`.
   For a dedicated run script, select `suite = "extended"` or use
   `suite = "data"` for the shared MQTT/TDS runner. Emit one receipt per
   execution with `record.py` before verifying. Declare `variants` for
   multi-run fixtures (default is a single `default` variant). Include any
   extra inputs in the fingerprint. Avoid adding application names to the agent.
3. For each new decoder, register a representative hierarchy scenario. The
   generator checks the decoder list, coverage guard, direct scenario references
   and Jaeger export list. Counts describe declarations in source files.
   Execute `sh scripts/test-fast.sh` and `sh scripts/test-jaeger-hierarchy.sh`
   for actual regression and OTLP checks.
4. Refresh the snapshot and review the diff. Keep the fixture checks and the
   synthetic Jaeger matrix separate. The latter does not certify crate versions.
