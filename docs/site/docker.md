# Instrument Rust applications with one Docker image

Use the same `ghcr.io/antongrizli/rust-agent:0.1.3` bundle for Linux AMD64
and ARM64. Docker selects the CPU architecture. The agent selects the
library at startup. No agent compilation or libc-specific tag is needed.

> Release preview. The examples target 0.1.3. The 0.1.2 image supports
> the launcher and lacks the automatic preload selector.

| Existing application | How to start it |
| --- | --- |
| `FROM rust:1-bookworm` with dynamic glibc | [Keep the entrypoint](#keep-the-existing-entrypoint) |
| `FROM alpine` with dynamic musl | [Keep the entrypoint](#keep-the-existing-entrypoint) |
| `FROM gcr.io/distroless/cc-debian12:nonroot` with dynamic glibc | [Keep the entrypoint](#keep-the-existing-entrypoint) |
| `FROM scratch`, Distroless Static, or static Rust binary on Alpine | [Use the launcher](#launch-with-rust-agent-run) |
| Unknown linkage | [Use the launcher](#launch-with-rust-agent-run) |

The executable determines which method works. A static binary has no
dynamic loader to process `LD_PRELOAD`. The launcher handles both dynamic
and static binaries automatically.

## Keep the existing entrypoint

For a dynamic glibc 2.34+ or musl executable, add these two lines
to the end of your application Dockerfile, after its final `FROM`.

```dockerfile
COPY --from=ghcr.io/antongrizli/rust-agent:0.1.3 /opt/rust-agent/ /opt/rust-agent/
ENV LD_PRELOAD=/opt/rust-agent/libagent_auto.so
```

Use **`libagent_auto.so`** for the full sensor set. Keep the entire bundle
at this path, including `musl/`. The lower-level `librust_agent_preload.so`
is the HTTP adapter. Loading that file directly bypasses the other sensors.

The bootstrap starts the bundled `rust-agent-run` supervisor before the
application enters `main`. It probes the executable, selects the matching
glibc or musl libraries and starts the app with those libraries in
`LD_PRELOAD`. The app receives its original arguments and user. The
supervisor takes the original PID, forwards termination signals and drains
the event stream when the application exits. Both startup methods use the
same sensor selection, protocol decoders, sampling, metrics and exporters.
Actual capture depends on the application's libraries, traffic and available
hooks. No shell or user-provided configuration file is required.

Use an executable entrypoint. If a shell script starts the service, set
`LD_PRELOAD` on its final `exec` so the agent probes the service itself.
The bootstrap reads `/proc/self/exe` and `/proc/self/cmdline`. Provide a
writable `/tmp` or `TMPDIR` for the private runtime directory and event FIFO.
Preserve existing preload libraries after the bootstrap, separated by spaces.

### Use an existing image without rebuilding it

Extract the bundle once on the target architecture. Mount it read-only
and set the same preload path at runtime. Replace `orders:1.0` with your
application image.

```sh
agent=$(docker create ghcr.io/antongrizli/rust-agent:0.1.3)
bundle=$(mktemp -d)
docker cp "$agent:/opt/rust-agent/." "$bundle/"
docker rm "$agent"
chmod 755 "$bundle"
docker run --rm --network observability -p 127.0.0.1:8080:8080 \
  -v "$bundle:/opt/rust-agent:ro" \
  -e LD_PRELOAD=/opt/rust-agent/libagent_auto.so \
  -e 'RUST_AGENT_SENSORS=enable:http_server,grpc_client,redis,kafka_producer;disable:http_client,grpc_server,kafka_consumer' \
  -e OTEL_SERVICE_NAME=orders \
  -e OTEL_EXPORTER_OTLP_ENDPOINT=http://otel-collector:4318 \
  orders:1.0
```

### Select sensors and export traces

```sh
docker build -t orders:preload .
docker run --rm --read-only --tmpfs /tmp:mode=1777 --network observability -p 127.0.0.1:8080:8080 \
  -e 'RUST_AGENT_SENSORS=enable:http_server,grpc_client,redis,kafka_producer;disable:http_client,grpc_server,kafka_consumer' \
  -e OTEL_SERVICE_NAME=orders \
  -e OTEL_EXPORTER_OTLP_ENDPOINT=http://otel-collector:4318 \
  orders:preload
```

Use the network and hostname of your OTLP/HTTP JSON receiver. In another
terminal, run `curl -i http://127.0.0.1:8080/orders` against a real route,
then look for a **SERVER** span under **orders** in your tracing backend.
If the route reads Redis, expand the HTTP span and look for the Redis
command as a child. Add `redis` to the disable clause and restart to check
that the HTTP span remains without the Redis child. Omit both endpoint
variables to inspect JSON spans in container logs with default settings.

| Capture | `RUST_AGENT_SENSORS` |
| --- | --- |
| Both directions | `enable:http` |
| Incoming only | `enable:http;disable:http_client` |
| Outgoing only | `enable:http;disable:http_server` |
| Neither | `disable:http` |

These examples change HTTP directions only. Use any name in the
[sensor reference](sensors.md#select-a-direction), including protocol,
database, messaging and runtime switches. Later clauses win. An invalid
sensor name stops startup. Individual sensor variables override the list.
Leave `RUST_AGENT_CONFIG` unset for file-free deployments.

Use `OTEL_EXPORTER_OTLP_ENDPOINT` for a base URL or
`OTEL_EXPORTER_OTLP_TRACES_ENDPOINT` for a complete trace URL. For a
trace-only receiver such as Jaeger, set `RUST_AGENT_METRICS=false`.
See [exporter settings](deployment.md#configure-the-opentelemetry-exporter)
for authentication, certificates, resource attributes and batching.

### Kubernetes

Apply the [preload Deployment patch](kubernetes-preload.patch.yaml) to an
existing dynamic application. Replace `orders` with the container name and
set the collector address. The init container copies and verifies the same
registry bundle. The application container inherits its original command.

```sh
kubectl -n production patch deployment orders --type=strategic \
  --patch-file deploy/kubernetes-preload.patch.yaml
kubectl -n production rollout status deployment/orders
```

For static binaries or unknown linkage, use the
[launcher patch](deployment.md#kubernetes-with-environment-variables).

## Launch with rust-agent-run

Use the explicit launcher for static binaries or when the linkage is unknown. It reads the executable's ELF interpreter,
selects glibc or musl libraries for dynamic applications and uses
`static_memfd` for supported static applications. Leave `LD_PRELOAD` unset
for the agent in this mode. The launcher sets it when needed.

Use your existing app image in place of `orders:1.0`. Supply the original
executable and arguments. The same lines work with Rust, Alpine and
Distroless CC, including images without a shell or `mkfifo` utility.

```dockerfile
FROM ghcr.io/antongrizli/rust-agent:0.1.3 AS agent
FROM orders:1.0
COPY --from=agent /opt/rust-agent/ /opt/rust-agent/
ENTRYPOINT ["/opt/rust-agent/rust-agent-run", "--", "/app/orders"]
CMD ["--port", "8080"]
```

### Scratch and Distroless Static

For a new scratch image, copy your existing static executable into the
image. For Distroless Static, replace `FROM scratch` with
`FROM gcr.io/distroless/static-debian12:nonroot`. The host must allow
memfd, execveat and seccomp. Supply writable `/tmp` for the launcher.

```dockerfile
FROM ghcr.io/antongrizli/rust-agent:0.1.3 AS agent
FROM scratch
COPY --chmod=0755 orders /app/orders
COPY --from=agent /opt/rust-agent/ /opt/rust-agent/
USER 65532:65532
ENTRYPOINT ["/opt/rust-agent/rust-agent-run", "--", "/app/orders"]
CMD ["--port", "8080"]
```

## Run the launcher with environment variables

Build the application image for the CPU architecture of its executable.

```sh
docker build -t orders:instrumented .
docker run --rm --read-only --tmpfs /tmp:mode=1777 \
  --network observability -p 127.0.0.1:8080:8080 \
  -e OTEL_SERVICE_NAME=orders \
  -e OTEL_EXPORTER_OTLP_ENDPOINT=http://otel-collector:4318 \
  -e 'RUST_AGENT_SENSORS=enable:http_server,grpc_client;disable:http_client,grpc_server' \
  orders:instrumented
```

Replace `observability` with an existing Docker network shared with the
collector. Replace `otel-collector` with its DNS name. For a trace-only Jaeger
receiver, add `-e RUST_AGENT_METRICS=false`. For HTTPS in scratch, mount the
CA certificate and set `OTEL_EXPORTER_OTLP_CERTIFICATE` to its path.

This example captures incoming HTTP and outgoing gRPC. Other sensors keep
their defaults. Quote the sensor list so the shell preserves the semicolon.
The launcher reads these settings at startup without a JSON file.

## Verify OTLP export

Send a request to an endpoint your app serves, for example
`curl -i http://127.0.0.1:8080/orders`. Search for service **orders** in
your tracing backend and inspect the **SERVER** span and HTTP status.

On shutdown, inspect the supervisor's final JSON record in the container logs.
For automatic startup, expect `"startup":"ld_preload"`. Check `sensors` for
the effective switches and `capture_stats` for decoded events.

| Field or message | What to check |
| --- | --- |
| `facts.libc` | Expect `glibc`, `musl` or `static` for the selected binary. |
| `strategies` | Expect `ld_preload` or `ld_preload_tls` for dynamic capture, or `static_memfd` for static injection. |
| `tls_fifo_setup_failed` | Check writable `/tmp` and permission to create a FIFO. Plain HTTP can still work when this warning appears. |
| `export_stats.errors` | Check the collector address, network and HTTP receiver if the count is nonzero. |

See [sensor controls](sensors.md#select-a-direction) and
[OTLP exporter settings](deployment.md#configure-the-opentelemetry-exporter).
