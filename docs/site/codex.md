# Trace Codex in Jaeger

The built-in Codex sensor is **enabled by default**. Start Codex with the standard rust-agent launcher and each recorded turn appears as a separate trace. You can see which tools ran, how long they took, and whether the turn completed or stopped early.

If the runner and Codex are already on your Linux `PATH` and Jaeger accepts OTLP/HTTP on port 4318, use this command.

```sh
OTEL_SERVICE_NAME=codex-genai OTEL_EXPORTER_OTLP_ENDPOINT=http://127.0.0.1:4318 \
  rust-agent-run -- codex
```

The default view includes timing and span names. [Enable content capture](#choose-what-to-capture) to inspect prompts, answers, tool arguments and results.

## Follow one question from prompt to answer

In this recorded session, the user asked **“What is the weather in London today?”** The turn took **6.3 seconds**. Codex used `exec` to run a web search. The two tool bars overlap because the search ran during the script. Adding their durations would count the search time twice.

[![Jaeger timeline showing the Codex root, chat request, exec, web.search and chat response](assets/codex/01-trace-hierarchy.jpg)](assets/codex/01-trace-hierarchy.jpg)

Each turn gets its own trace. You can inspect a completed answer while the conversation is still open. To follow the next turn, search for the same `gen_ai.conversation.id`. Cancellation, failure and process exit also close an active turn. Check `codex.turn.outcome` when an answer is missing.

## Run the example on Linux

This example uses a source checkout of rust-agent, a Rust toolchain with Cargo, Node.js with npm, and Docker. It runs Jaeger in Docker and the instrumented CLI on the Linux host. The screenshots use Codex CLI 0.179.0 and Jaeger 2.23.0.

### 1. Start a local Jaeger instance

Publish the UI and OTLP/HTTP receiver on the loopback interface. This instance keeps traces in memory until it stops.

```sh
docker run --rm -d --name codex-jaeger \
  -e JAEGER_LISTEN_HOST=0.0.0.0 \
  -p 127.0.0.1:16686:16686 -p 127.0.0.1:4318:4318 \
  cr.jaegertracing.io/jaegertracing/jaeger:2.23.0
```

### 2. Build the runner and install Codex

From the repository root, build the runner and add both executables to the current shell’s search path. The runner follows the native Codex process even when you start it through the npm launcher.

```sh
cargo build --release --locked --manifest-path core/agent-runner/Cargo.toml
codex_dir=$(mktemp -d)
npm install --prefix "$codex_dir" @openai/codex@0.179.0
export PATH="$PWD/core/agent-runner/target/release:$codex_dir/node_modules/.bin:$PATH"
codex --version
```

If you need to sign in, run `codex login --device-auth`. If you already configured Codex’s own trace exporter, set `trace_exporter = "none"` in its existing `[otel]` section to keep background spans out of this view.

## Choose what to capture

The Codex sensor uses the same [sensor settings](sensors.md) as HTTP, DNS and database sensors.

| Sensor name | Default | What it controls |
| --- | --- | --- |
| `codex` | On | One trace per recorded turn with timing, tool names and outcome |
| `codex_capture_messages` | Off | User text and final answer on the root span |
| `codex_capture_tools` | Off | Arguments and results on individual tool spans |

!!! warning "Who can read the captured data?"
    Anyone with access to Jaeger can read exported prompts, answers, commands and tool output. The agent masks some common credential patterns. Other sensitive content can still appear.

To reproduce the screenshots, enable both content settings and start a new session.

```sh
export OTEL_SERVICE_NAME=codex-genai
export OTEL_EXPORTER_OTLP_ENDPOINT=http://127.0.0.1:4318
export RUST_AGENT_SENSORS='enable:codex_capture_messages,codex_capture_tools'
rust-agent-run -- codex
```

Ask a question and wait for the reply. In Docker Compose, use `http://jaeger:4318` when the collector service is named `jaeger`. Start the runner and CLI together in the Codex container.

### Override a setting

Individual environment variables take precedence over `RUST_AGENT_SENSORS`, which takes precedence over the JSON `sensors` object. For example, keep the prompt and answer while disabling tool payloads for one run.

```sh
RUST_AGENT_CODEX_CAPTURE_MESSAGES=true RUST_AGENT_CODEX_CAPTURE_TOOLS=false \
  rust-agent-run -- codex
```

To disable turn capture entirely, set `RUST_AGENT_CODEX=false` or use `RUST_AGENT_SENSORS='disable:codex'`. This takes effect even when the two content options are enabled.

## Inspect the GenAI tab

Open [Jaeger](http://localhost:16686), select service **codex-genai** and operation **invoke_agent Codex**, then click **Find Traces**. Open a trace and select a span to see its **GenAI** tab. Select any screenshot below to open it at full size.

### Inspect model and token usage

On the root span, open **Details → Attributes** for input, output, cached input, cache-write, reasoning and total token counts when Codex records them. The agent uses the final reported usage snapshot for that turn. It also exposes the provider, requested model, final response model and ID, context window, reasoning effort and time to first token when present. Input tokens account for model context and can exceed the tokens in the visible prompt.

### Read the question and final answer

Select **invoke_agent Codex**. The **Conversation** section shows the user’s question and the final reply together. Here the answer links to a Met Office forecast. You can check that link against the search results in the same trace.

[![GenAI Conversation showing the London question and Codex’s complete answer](assets/codex/02-user-request-and-codex-response.jpg)](assets/codex/02-user-request-and-codex-response.jpg)

### Check the exact query

Select **execute_tool web.search**. Under **Arguments**, the query includes a date and a location. This makes it possible to spot a wrong date or city before investigating the answer. Select **execute_tool exec** to inspect the script that issued the search and the output it received.

[![Arguments showing the dated London weather search](assets/codex/03-web-search-arguments-and-result.jpg)](assets/codex/03-web-search-arguments-and-result.jpg)

### Inspect the returned evidence

Expand **Result**, then open an individual entry. The search returned 27 results. This entry shows the Met Office domain, snippet, page title and forecast URL. Compare the URL with the one in the answer.

[![Expanded web.search result showing the Met Office City of London forecast and URL](assets/codex/04-web-search-result-detail.jpg)](assets/codex/04-web-search-result-detail.jpg)

## If the trace is missing

The runner checks the supervised process’s open file descriptors under `/proc` every 100 ms. It follows session files under `$CODEX_HOME/sessions` (default `~/.codex/sessions`) and reads new events from the current run. It pairs tool calls with outputs by call ID when available.

- **No trace** — Check that you launched `codex` or `codex-native` through the runner, that the sensor and session recording are enabled, and that the runner can read the file. Ephemeral runs produce no rollout file. Very short runs can finish between checks.
- **Timing only** — Check both content settings and any individual environment overrides. They apply to new runs. Previous traces keep their original contents.
- **Connection failure** — Check that the runner can reach the OTLP/HTTP endpoint from its own network. See [OpenTelemetry and Jaeger](telemetry.md).

Stop the local example with `docker stop codex-jaeger` when you have finished inspecting its traces.
