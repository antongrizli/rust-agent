# OpenTelemetry and Jaeger

## Start Jaeger

Run a local trace backend from the repository root.

```sh
docker compose -f deploy/beta-quickstart/docker-compose.yml up -d
```

For a service running directly on the host, use the following environment.
Set the executable and config paths to match your installation.

```sh
export OTEL_SERVICE_NAME=orders
export OTEL_TRACES_EXPORTER=otlp
export OTEL_EXPORTER_OTLP_TRACES_ENDPOINT=http://127.0.0.1:4318/v1/traces
export RUST_AGENT_METRICS=false
/opt/rust-agent/rust-agent-run --config ./rust-agent.json -- /app/orders --port 8080
```

For another container on the same Compose network, replace `127.0.0.1` with
`jaeger`. In Kubernetes, use the collector Service DNS name.

## Verify the trace

Send an HTTP request to your application. Open [Jaeger](http://localhost:16686),
select **orders** and click **Find Traces**. Open a trace and check that database
and outbound request spans appear below their parent.

## Send traces and metrics to a collector

Enable OTLP/HTTP JSON on the collector. Set `OTEL_EXPORTER_OTLP_ENDPOINT` to
a base URL such as `http://otel-collector:4318`, remove the trace-specific endpoint
override and set `RUST_AGENT_METRICS=true`. The agent appends `/v1/traces`
and `/v1/metrics`. Configure a collector pipeline for each signal.

See [exporter settings](deployment.md#configure-the-opentelemetry-exporter)
for authentication, certificates, timeouts and batch sizes.

## Stop the local backend

```sh
docker compose -f deploy/beta-quickstart/docker-compose.yml down
```
