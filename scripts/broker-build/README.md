# Broker propagation before serialization

For supported Linux ARM64 and x86_64 binaries, use the [runtime profiles](../../experiments/runtime-matrix/broker-app/README.md#static-rustls-and-nats)
to propagate context without rebuilding. The matrix runs without this wrapper.

This optional build step adds W3C propagation to the calling task before
async-nats schedules a write or librdkafka compresses the records. It works
with the Linux glibc launch agent. The application requires a **rebuild**.
Its source, Cargo.lock, registry cache and the installed libraries stay
unchanged. No application SDK or reserved header is required.

From a Cargo workspace root with Cargo.lock, Python 3.11+ and the pinned
crates.io dependencies, run the following commands. Set AGENT_REPO to the
checkout path and use the actual executable name in the last command.

```sh
cargo fetch --locked
python3 "$AGENT_REPO/scripts/broker-build/build.py" --release --offline
RUST_AGENT_BROKER_W3C=1 rust-agent-run --inject-w3c -- ./target/release/my-service
```

The script verifies the locked versions and SHA-256 digests of the cached
crates.io archives. It extracts temporary source copies, adds a call to
the preload library and asks Cargo to use the copies via `paths` overrides.
A subsequent ordinary build uses the original dependencies. Keep a separate
target directory if you need both binaries. Build and deploy the matching
runner, TLS preload, Tokio correlation and copy sensor libraries.

| Locked dependency | Calls covered |
| --- | --- |
| async-nats 0.47.0 | Client::publish and Client::publish_with_headers |
| rdkafka 0.38.0 | FutureProducer::send |

The callback only returns a header with injection enabled, a matching
sensor and an active parent. The wire ID is linked to the submitting task
over the agent's local event channel. Existing traceparent headers take
precedence regardless of case. Other application headers are preserved.
The original client performs framing, compression and TLS encryption.
With the agent absent the optional symbol lookup returns no header.

The wrapper checks every occurrence of either package in Cargo.lock.
Other versions, Git dependencies and private registry archives are outside
the tested scope. The previous socket-level path remains available to
existing binaries within its framing and allocator limits.
