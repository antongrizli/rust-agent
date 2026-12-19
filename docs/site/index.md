# Trace a Rust service on Linux

rust-agent launches your existing Rust binary and exports OpenTelemetry spans.
Follow requests across HTTP, gRPC, databases, caches and message brokers
without changing application source. The release image supports Linux AMD64
and ARM64 with glibc, musl and fully static binaries.

[Deploy with Docker](deployment.md#docker-with-environment-variables){ .md-button .md-button--primary }
[Deploy on Kubernetes](deployment.md#kubernetes-with-environment-variables){ .md-button }

## What's new in 0.1.6

- [Slow Tokio polls](sensors.md#slow-tokio-polls) appear as timing diagnostics with unset span status.
- The agent uses Tokio symbols to correlate unoptimized Pingora requests and distinguish scheduler worker loops from application polls.

## Changes in 0.1.5

- Trace HTTP/1 Chat Completions, including streamed tool calls and token usage.
  The [Goose fixture](https://github.com/antongrizli/rust-agent/tree/main/experiments/goose)
  checks CLI, HTTP, model, tool and command spans against Jaeger.
- Follow forwarded chat requests when one pending request matches and explicit context is absent.
- Observe synchronous LMDB metadata commits with heed. Mapped reads remain invisible.
- Launch static AMD64 programs under Rosetta with a warning and no static capture.
  For static traces, use an x86-64 kernel. See the [matrix](compatibility.md).

## What's new in 0.1.4

- Link database migrations and background worker activity to their own traces with
  [opt-in startup and task correlation](sensors.md#startup-and-background-tasks).
- Follow SQLx and Diesel queries across more Tokio task layouts in stripped
  x86-64 binaries. Capture rustls HTTPS calls that use the x86-64 VAES path.
- Trace OpenAI Responses calls and correlate Codex tool calls with command
  execution. See the [runner guide](https://github.com/antongrizli/rust-agent/blob/main/core/agent-runner/README.md#openai-responses-and-existing-genai-traces).

The [real-world test run](https://github.com/antongrizli/rust-agent/actions/runs/50318300911)
covered Vaultwarden, two Axum services and the PostgreSQL and Redis example on Linux AMD64.

## Check library compatibility

Find your crate and version in the [compatibility matrix](compatibility.md).
Check the operation, CPU and linkage against your deployment. The primary
suite and the platform diagnostics can use different agent builds.
See [worker correlation and lock waits](sensors.md#worker-correlation-and-lock-waits)
for the expected trace shape and limitations.

## Check the launcher

With Docker running, pull the versioned image and run a short process.

```sh
docker pull ghcr.io/antongrizli/rust-agent:0.1.6
docker run --rm ghcr.io/antongrizli/rust-agent:0.1.6 -- /bin/true
```

Look for `"agent_runner":true` and exit code 0. This verifies startup.
To produce spans, launch an application that handles requests.

## Trace your first request

1. Set [`RUST_AGENT_SENSORS`](sensors.md) to `enable:http_server,grpc_client,kafka_producer;disable:http_client,grpc_server,kafka_consumer,mqtt,dns` in the application container. JSON configuration is optional.
2. Set `OTEL_SERVICE_NAME` to your service and `OTEL_EXPORTER_OTLP_ENDPOINT` to the collector's HTTP base URL. For a local backend, [start Jaeger](telemetry.md#start-jaeger).
3. [Mount the bundle](deployment.md#docker-with-environment-variables) or [install it with an init container](deployment.md#kubernetes-with-environment-variables). Put the original command after `--`.
4. Send a request that queries a database. Find the service in your tracing backend and expand its server span.

For a request that reads PostgreSQL, expect a tree like this.

```text
GET /orders/42             SERVER
└── SELECT orders          CLIENT   PostgreSQL
```

[Choose sensors](sensors.md) to control which events appear.
If a trace is missing, [check the launcher and exporter](troubleshooting.md).
