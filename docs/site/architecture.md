# How a request becomes a trace

1. **Launch.** The runner uses `sensor-probe` to inspect the executable. It selects the glibc or musl preload libraries for dynamic applications. Supported static binaries use the in-memory sensor.
2. **Capture.** Sensors observe socket, TLS and runtime events in the application process. Protocol decoders assemble fragments into requests and responses.
3. **Correlate.** The agent extracts incoming W3C trace context and tracks asynchronous tasks. A PostgreSQL operation inside an HTTP request receives the same trace ID and the request span as its parent.
4. **Export.** The runner batches spans and sends them to an [OTLP endpoint](telemetry.md). With context injection enabled, supported outgoing requests carry a `traceparent` header.

## Deployment boundaries

Keep the launcher, probe and sensor libraries together from one release.
The Kubernetes init container copies them to a volume shared with the application.
The runner then launches the application inside its own container.

Static injection requires Linux memfd, execveat and seccomp support.
For the selection logic and platform constraints, see the
[architecture reference](https://github.com/antongrizli/rust-agent/blob/main/ARCHITECTURE.md)
and [sensor source map](https://github.com/antongrizli/rust-agent/tree/main/sensors).
