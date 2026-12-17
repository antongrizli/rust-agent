# Codex CLI in Docker on Linux ARM64

Build the dual-ABI package and run the fixtures from the repository root.

```sh
sh build-release.sh
sh experiments/codex-preload/run.sh preload
sh experiments/codex-preload/run.sh static
sh experiments/codex-preload/run.sh https
sh experiments/codex-preload/run.sh wss
sh experiments/codex-preload/run.sh deflate
sh experiments/codex-preload/run.sh commands
```

The script verifies the SHA-256 digest of each pinned GitHub release. The CLI
runs with Docker networking disabled and a loopback Responses API fixture.
No host profile, prompt files or API keys are mounted. Each run writes a fresh
directory in `target/codex-preload/` with spans and the supervisor report.
The plaintext check verifies the HTTP status, W3C IDs and command hierarchy. DNS
errors are expected offline. Runtime anomaly counts depend on scheduling.

| CLI | Launch | Coverage |
| --- | --- | --- |
| 0.120.0 GNU | `LD_PRELOAD=/opt/rust-agent/libagent_auto.so` | HTTP, DNS and runtime events |
| 0.178.0 static musl | `/opt/rust-agent/rust-agent-run -- /usr/local/bin/codex exec …` | HTTP through the supported ARM64 musl I/O wrapper |

The runner automatically creates a CLIENT span named `cli.run` when it detects
Tokio and reqwest in a non-server program with `exec` or `e` as its first
argument. Set `RUST_AGENT_CLI_ROOT=1` for other subcommands or global options
before the subcommand. Use this mode only for a single client invocation. The runner
records the exit code and omits command arguments. HTTP, DNS and runtime
events fall back to the command context when they lack a more specific owner.

Static CLI mode avoids the inherited SIGSYS trap because musl blocks signals
during subprocess setup. Socket capture requires a unique match for the
supported ARM64 musl wrapper. If it is absent, the runner leaves that wrapper
untouched. Static HTTP/1 propagation requires complete headers in the first
writev vector, up to 4027 bytes, on a connected TCP fd below 1024.

## TLS checks with Jaeger v2

The `https`, `wss` and `deflate` runs mount the same 0.178.0 executable read-only as
`trace-client`. Only the agent is built. The fixture generates a temporary CA
and serves HTTPS/SSE or WSS over loopback. A disposable Jaeger shares the
isolated network namespace. The check queries Jaeger, verifies every parent
and HTTP status, compares frame sizes by direction with the server, and checks
for leaked test markers. Inspect `<run>/<mode>/jaeger.json` after exit.

The tested path uses ARM64 musl, HTTP/1.1 and unpadded TLS 1.3 AES-GCM.
The static sensor needs a supported I/O wrapper and an unambiguous set of
AES routines. It joins observations by direction and the first ciphertext
block, then associates the record with its socket. A successful upgrade
owns the WebSocket spans. The agent does not inject trace headers into TLS.
With verified full GCM update functions, the Responses decoder receives
complete WebSocket messages across multiple records. The `deflate` case
negotiates permessage-deflate and reuses the compression history across
messages. It checks RSV1 and rejects partially captured inference spans.

The TLS fixtures also check Responses telemetry. Their local server reports
`gpt-5.4-test` for the requested `gpt-5.4`, returns seven input and two output
tokens, delays the first text delta and emits a synthetic `lookup` tool request.
No tool runs. All three checks verify the inference and tool parents, usage,
observed first-text latency and absence of prompt and argument markers in
Jaeger. See [the runner guide](../../core/agent-runner/README.md#openai-responses-and-existing-genai-traces)
for attribute definitions and the read-only trace reader.

The `commands` fixture runs plain `codex exec` without `--json` using
compressed WSS and the official 0.178.0 Code Mode helper. It needs Linux
procfs and pidfds with exit-status support. Static injection runs the CLI from a memfd. Its executable path
resolves under `/`, so the fixture mounts the helper read-only at
`/codex-code-mode-host`. The two scripted requests run real shell commands in
the isolated container. Each sleeps 450 ms and prints a test marker. One
exits with 0 and the other with 7. The test checks timing, parent IDs, exit
codes and absence of the marker in Jaeger. Only this offline fixture enables
unrestricted shell execution inside the disposable container.
