# SQLite dynamic linking regression

After building the Linux agent, run `sh experiments/runtime-matrix/sqlite-app/run.sh`
from the repository root. Set `OFFLINE=1` after the Cargo cache is populated.
The fixture forces libsqlite3-sys to use pkg-config and checks the stripped
binary with ldd. Both drivers execute real in-memory queries while one HTTP
request is active.

The verifier requires a single HTTP client → server trace with two redacted
SQLite SELECT children. SQLx setup PRAGMAs must also belong to the server.
Run `python3 -m unittest test_check` in this directory to test the verifier.

The default handler runs inside a Tokio task. With SQLITE_BLOCKING=1 two
blocking HTTP handlers synchronize before starting queries. Each reads the
request line separately from traceparent and opens its own SQLite connections.
The verifier checks both trees independently.

SQLITE_REUSE=1 exercises three sequential HTTP requests sharing a SQLx
connection. The sensor matches a parked Linux SQLx 0.8 worker to its waker
by futex address. Commands drained without another park have no separate
wake signal. Queued concurrent commands and static SQLite remain unverified.
