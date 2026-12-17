# Inject the Rust agent into Docker and Kubernetes

Use `ghcr.io/antongrizli/rust-agent:0.1.2` for Linux AMD64 or ARM64.
The image supplies a launcher and matching sensors for glibc, musl and static binaries.
Wrap each Rust process at startup. Pass its original executable and arguments after
`--`. The examples assume the original command is `/app/orders --port 8080`.
Use the actual binary path inside the application container. Preserve any required
startup script by wrapping the final application invocation in that script.

Check registry access with `docker pull ghcr.io/antongrizli/rust-agent:0.1.2`.
If the package requires authentication, use a GitHub account with package read
access and a classic token with `read:packages`. Pass the token through stdin.

```sh
printf '%s' "$GHCR_TOKEN" | docker login ghcr.io -u "$GITHUB_USER" --password-stdin
```

For authenticated Kubernetes pulls, add the existing registry Secret to
`spec.template.spec.imagePullSecrets` in the same namespace as the Deployment.
For example, use `imagePullSecrets: [{name: ghcr-pull}]`. Preserve any existing
pull secrets.

## Run without a configuration file

Starting with 0.1.2, set `RUST_AGENT_SENSORS` on the application container.
The example traces incoming HTTP, outgoing gRPC and Kafka publishes. It disables
outgoing HTTP, incoming gRPC, Kafka receives, MQTT and DNS. Other sensors keep
their defaults. Set the collector URL
to a reachable OTLP/HTTP receiver. Quote the value so the shell preserves
the semicolon.

### Docker with environment variables

Extract the bundle into a fresh directory, then wrap the original command.
Replace `orders:1.0`, its executable and the network name for your service.

```sh
agent=$(docker create ghcr.io/antongrizli/rust-agent:0.1.2)
mkdir -p agent-0.1.2
docker cp "$agent:/opt/rust-agent/." ./agent-0.1.2/
docker rm "$agent"
docker run --rm --network observability -p 8080:8080 \
  -v "$PWD/agent-0.1.2:/opt/rust-agent:ro" \
  -e OTEL_SERVICE_NAME=orders \
  -e OTEL_EXPORTER_OTLP_ENDPOINT=http://otel-collector:4318 \
  -e 'RUST_AGENT_SENSORS=enable:http_server,grpc_client,kafka_producer;disable:http_client,grpc_server,kafka_consumer,mqtt,dns' \
  --entrypoint /opt/rust-agent/rust-agent-run orders:1.0 \
  -- /app/orders --port 8080
```

### Kubernetes with environment variables

Download the [environment-only Deployment patch](kubernetes-env.patch.yaml).
Set the target container name, service name, collector address and original
command in the patch. From the repository root, apply it to a Deployment.

```sh
kubectl -n production patch deployment orders --type=strategic \
  --patch-file deploy/kubernetes-env.patch.yaml
kubectl -n production rollout status deployment/orders
```

The init container installs the bundle. The application container receives
the settings directly through `env`. To change them after injection, run

```sh
kubectl -n production set env deployment/orders --containers=orders \
  'RUST_AGENT_SENSORS=enable:http_server,grpc_client,kafka_producer;disable:http_client,grpc_server,kafka_consumer,mqtt,dns'
```

When migrating from the file-based patch, remove the `--config` argument
and its path, the configuration mount, its ConfigMap volume and any
`RUST_AGENT_CONFIG` setting from the Pod template. Strategic merge retains
omitted mounts. The runner still reads automatically discovered files if present.

## Optional JSON configuration

From the repository root, copy the [full template](rust-agent.example.json).
This example sends telemetry to an OpenTelemetry Collector called `otel-collector`
on the same Docker network or in the same Kubernetes namespace.

```sh
jq '.service.name = "orders"
    | .exporter.kind = "otlp"
    | .exporter.otlp.endpoint = "http://otel-collector:4318"
    | .sensors.postgres = true
    | .sensors.redis = false
    | .sensors.native_otel = false' deploy/rust-agent.example.json > rust-agent.json
```

Keep the complete sensor list. Omitted fields inherit defaults. Use JSON booleans
for switches, for example `http_server`, `http_client`, `grpc`, `kafka`,
`tls_rustls`, `lock_contention` and `metrics`. Keep `mode` and `tokio_corr`
at `"auto"` for automatic selection. Set `tokio_corr` to `"off"` to disable
Tokio correlation, which can affect parent links. Enable `native_otel` to capture
supported spans created by the application's OpenTelemetry SDK.
See the [sensor settings](https://github.com/antongrizli/rust-agent/blob/main/core/agent-runner/README.md#sensor-settings).

The launcher searches `--config FILE`, `RUST_AGENT_CONFIG`, `./rust-agent.json`,
then `/etc/rust-agent/config.json` in order. CLI options take precedence over
environment variables, followed by JSON. Override individual switches with
`RUST_AGENT_<UPPERCASE_FIELD>`, for example `RUST_AGENT_REDIS=true` or
`RUST_AGENT_KAFKA=false`. Restart the process to load changes.

## Docker

Copy the bundle into an existing application image at build time. Save this as
`Dockerfile.agent` and substitute your application image and original command.

```dockerfile
FROM ghcr.io/antongrizli/rust-agent:0.1.2 AS agent
FROM orders:1.0
COPY --from=agent /opt/rust-agent/ /opt/rust-agent/
ENTRYPOINT ["/opt/rust-agent/rust-agent-run","--config","/etc/rust-agent/config.json","--","/app/orders"]
CMD ["--port","8080"]
```

```sh
docker build -f Dockerfile.agent -t orders:instrumented .
docker run --rm --network observability -p 8080:8080 \
  -v "$PWD/rust-agent.json:/etc/rust-agent/config.json:ro" \
  -e OTEL_SERVICE_NAME=orders orders:instrumented
```

To use the original image without rebuilding it, extract the bundle once per
host architecture and mount it read-only. Use an existing network shared with the collector.

```sh
agent=$(docker create ghcr.io/antongrizli/rust-agent:0.1.2)
mkdir -p agent-bundle
docker cp "$agent:/opt/rust-agent/." ./agent-bundle/
docker rm "$agent"
docker run --rm --network observability -p 8080:8080 \
  -v "$PWD/agent-bundle:/opt/rust-agent:ro" \
  -v "$PWD/rust-agent.json:/etc/rust-agent/config.json:ro" \
  --entrypoint /opt/rust-agent/rust-agent-run orders:1.0 \
  --config /etc/rust-agent/config.json -- /app/orders --port 8080
```

## Kubernetes

The [Deployment patch](kubernetes.patch.yaml) uses an init container to copy
and verify the agent in an emptyDir on every new Pod. The app mounts it
read-only. The target image can be distroless or scratch. Provide a writable
`/tmp` for the runner, using a separate emptyDir for read-only root filesystems.
Static binaries require Linux memfd, execveat and seccomp support.

For each Deployment, copy the patch and change the container name to match
the existing container exactly. Set its service name, binary and full argument
list. Repeat the container entry for each Rust container in a multi-container Pod.
Keep one shared init container per Pod. Use a distinct ConfigMap per service
if sensor settings differ. For a collector in another namespace use its service
DNS name, for example `otel-collector.observability.svc.cluster.local`.

```sh
kubectl -n production create configmap rust-agent-config \
  --from-file=config.json=rust-agent.json --dry-run=client -o yaml | kubectl apply -f -
kubectl -n production patch deployment orders --type=strategic \
  --patch-file deploy/kubernetes.patch.yaml
kubectl -n production rollout status deployment/orders
kubectl -n production logs deployment/orders -c install-rust-agent
```

For GitOps, include the patch in each workload's Kustomize overlay.
After a ConfigMap-only change, apply the new config and run
`kubectl -n production rollout restart deployment/orders`. To remove the agent,
restore the original Pod template, or use `kubectl rollout undo` if the previous
revision contains the original command and mounts.

## Configure the OpenTelemetry exporter

The agent sends **OTLP/HTTP JSON**. Enable the collector's HTTP receiver on
port 4318 and connect it to the traces pipeline and, if enabled, the metrics
pipeline. Use localhost only for a collector sharing the process's network
namespace, such as a sidecar in the same Pod.

| Purpose | JSON field | Environment variable |
| --- | --- | --- |
| Service identity | `service.name` | `OTEL_SERVICE_NAME` |
| Select OTLP | `exporter.kind` = `"otlp"` | `OTEL_TRACES_EXPORTER=otlp` |
| Base URL, appends /v1/traces and /v1/metrics | `exporter.otlp.endpoint` | `OTEL_EXPORTER_OTLP_ENDPOINT` |
| Exact trace URL | `exporter.otlp.traces_endpoint` | `OTEL_EXPORTER_OTLP_TRACES_ENDPOINT` |
| Exact metrics URL | `exporter.otlp.metrics_endpoint` | `OTEL_EXPORTER_OTLP_METRICS_ENDPOINT` |
| Shared HTTP headers | `exporter.otlp.headers` | `OTEL_EXPORTER_OTLP_HEADERS` |
| Request timeout in milliseconds | `exporter.otlp.timeout_ms` | `OTEL_EXPORTER_OTLP_TIMEOUT` |
| Maximum spans per batch | `exporter.batch.max_batch_size` | `OTEL_BSP_MAX_EXPORT_BATCH_SIZE` |

For a trace-only Jaeger endpoint, set `sensors.metrics` to `false` and use
`OTEL_EXPORTER_OTLP_TRACES_ENDPOINT=http://jaeger:4318/v1/traces`.
The CLI equivalent is `--exporter otlp --otlp-endpoint http://jaeger:4318/v1/traces`
before `--`. For HTTPS with a private CA, mount its PEM file in the application
container and set `OTEL_EXPORTER_OTLP_CERTIFICATE` to its path.

Supply authentication at runtime. Use comma-separated headers with percent-encoded
values, for example `Authorization=Bearer%20TOKEN`. In Docker pass
`-e OTEL_EXPORTER_OTLP_HEADERS` from the environment. In Kubernetes add this
entry under the application container's `env` and store the header string in the
referenced Secret. Keep credentials out of the image and ConfigMap.

```yaml
- name: OTEL_EXPORTER_OTLP_HEADERS
  valueFrom:
    secretKeyRef:
      name: otel-credentials
      key: headers
```

Send a request to the app and search your tracing backend for service
`orders`. If traces are missing, check the init container checksums, application
logs, collector DNS and HTTP receiver path. A 401 or 403 points to credentials.
A 404 often means a signal path was appended twice.

## Build the image locally

Run on a matching native Linux Docker architecture. Set `RUST_AGENT_ARCH=amd64`
for x86-64 or `arm64` for AArch64. The Docker build context is the release directory.

```sh
RUST_AGENT_ARCH=arm64 sh build-release.sh
docker build -f deploy/Dockerfile -t rust-agent:0.1.2 target/dist
docker run --rm rust-agent:0.1.2 -- /bin/true
```

Maintainers can run **Publish agent image** from the Actions tab on main.
The workflow builds both platforms, checks each bundle, runs the launcher,
then publishes the runner crate version and `latest`. Bump the crate version
before publishing a new release.
