# ScyllaDB CQL matrix

Run `sh experiments/runtime-matrix/scylla-app/run.sh` from the repository root
after building the Linux agent. Use `OFFLINE=1` with cached crates and images.
The stripped Rust client and disposable ScyllaDB 6.2 server share an isolated
loopback interface. No host ports or existing databases are used.

Two Tokio handlers synchronize before querying system.local. Each validates
a row, prepares and executes a statement with a secret bind, then checks the
server rejects an unknown column. The verifier checks the lane alias, prepared
query reuse, error code 0x2200, redaction, exact counts and HTTP parentage.

By default each request creates its own session. The pinned driver prepares
and executes discovery queries for system.peers and system.local during
session creation (cluster/control_connection.rs, query_iter). With schema
fetching disabled this gives four discovery spans per session. Together with
two HTTP and four business spans per request, the expected total is 20.

Set `SCYLLA_SHARED=1` to create one session under /scylla/warmup and share
it between handlers. Only discovery belongs to warmup. Expect 18 spans.

Run `python3 -B -m unittest` in this directory for offline verifier tests.

The shared fixture sets RUST_AGENT_CQL_COPY=1 for rust-agent-run. Build
libcql_copy.so with sh sensors/capture/tokio-corr/build.sh. The opt-in glibc
sensor observes memcpy in the target process. It pairs an allocation hint
from the submitting task with the destination address and frame digest
in the writer buffer. Entries are consumed once and expire after about
five seconds. No CQL payload is retained in this table.

Tested on ARM64 with scylla 1.10.0, uncompressed complete requests and
batches up to 4096 bytes. Inlined copies, different allocators, collisions
and fragmented writes can miss the hint and leave the normal writer
context in effect. The extra copy interception is off by default.
