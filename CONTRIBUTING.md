# Contributing

Start with a small reproducer and the [coverage matrix](compatibility/MATRIX.md).
For security reports follow [SECURITY.md](SECURITY.md). Remove credentials,
payloads and identifying metadata from public reports.

Use Docker and a Rust toolchain. Run `cargo test --locked -p rust-agent` and
`sh build-release.sh` (set `RUST_AGENT_ARCH=amd64` on x86-64).
Run `sh scripts/test-fast.sh` before submitting. It expects populated Docker
and Cargo caches. For decoders, correlation or export changes also run
`sh scripts/test-jaeger-hierarchy.sh`.

Follow [AGENTS.md](AGENTS.md) for offline fixtures, decoder registration and
exact parent-child assertions. In your pull request describe the observed
behavior, expected trace tree, platform and test results. Identify any checks
you could not run.
