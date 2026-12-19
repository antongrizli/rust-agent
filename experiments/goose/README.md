# Goose Chat Completions integration test

On Linux ARM64 or Docker Desktop with ARM64 containers, run these commands
from the repository root.

```sh
sh build-release.sh
sh experiments/goose/run.sh
```

The script verifies the SHA-256 of Goose 1.63.0, then runs the CLI, a
scripted OpenAI-compatible endpoint and Jaeger in a network namespace
with only loopback access. Downloads require network access on the host.
No external model account or API key is needed.

The fixture asks the developer shell to run a fixed command that exits
with status 7. The CLI completes successfully after the next model turn.
The verifier checks both exit codes, token counts, time to first text,
the complete parent chain and the absence of fixture secrets in Jaeger.
It saves metadata and decoded traces under `target/goose-lab/run.*/results`.
Set `RUST_AGENT_BUNDLE` to test an unpacked ARM64 release.
