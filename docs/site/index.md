# Trace a Rust service on Linux

rust-agent launches your existing Rust binary and exports OpenTelemetry spans.
Follow requests across HTTP, gRPC, databases, caches and message brokers
without changing application source. The release image supports Linux AMD64
and ARM64 with glibc, musl and fully static binaries.

[Deploy with Docker](deployment.md#docker){ .md-button .md-button--primary }
[Deploy on Kubernetes](deployment.md#kubernetes){ .md-button }

## Check the launcher

With Docker running, pull the versioned image and run a short process.

```sh
docker pull ghcr.io/antongrizli/rust-agent:0.1.0
docker run --rm ghcr.io/antongrizli/rust-agent:0.1.0 -- /bin/true
```

Look for `"agent_runner":true` and exit code 0. This verifies startup.
To produce spans, launch an application that handles requests.

## Trace your first request

1. Download the [configuration template](rust-agent.example.json) and save it as `rust-agent.json`.
2. Set `service.name` to your service and `exporter.otlp.endpoint` to the collector's HTTP base URL. For a local backend, [start Jaeger](telemetry.md#start-jaeger).
3. [Mount the bundle](deployment.md#docker) or [install it with an init container](deployment.md#kubernetes). Put the original command after `--`.
4. Send a request that queries a database. Find the service in your tracing backend and expand its server span.

For a request that reads PostgreSQL, expect a tree like this.

```text
GET /orders/42             SERVER
└── SELECT orders          CLIENT   PostgreSQL
```

[Choose sensors](sensors.md) to control which events appear.
If a trace is missing, [check the launcher and exporter](troubleshooting.md).
