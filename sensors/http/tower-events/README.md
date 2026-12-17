# tower-events • adapter for existing HTTP events

A separate process for Linux reads NDJSON from tracing-subscriber and outputs one rust-agent-formatted record on a Tower call completion event. It uses the kernel from this repository without OpenTelemetry SDK. The application does not need to be rebuilt if it already publishes appropriate events.

Build from the project root and run on Linux ARM64

```sh
sh sensors/http/tower-events/build.sh
target/linux-arm64/tower-events https-server orders < server.jsonl > server-spans.jsonl
target/linux-arm64/tower-events https-client inventory < client.jsonl > client-spans.jsonl
```

Each input must contain one service, one role, and only HTTPS. The role is defined by the operator. In a typical event, there is no reliable indicator of direction. Multiple Tower layers can operate within a single process. Two events from nested layers will generate two spans. Do not connect a second span source to the same segment without deduplication. It is recommended to read an existing log copy. A direct pipeline from the application may block it when the consumer is slow. The adapter does not modify tracing settings and does not load LD_PRELOAD.

## Supported event

```json
{"timestamp":"2026-12-14T06:00:00.015Z","target":"tower_http::trace::on_response","fields":{"message":"finished processing request","latency":"15 ms","status":200},"span":{"name":"request","method":"GET","uri":"/orders/42","version":"HTTP/2.0"}}
```

The adapter expects the standard nested [tracing-subscriber JSON](https://docs.rs/tracing-subscriber/latest/tracing_subscriber/fmt/format/struct.Json.html) format with the current span. The timestamp must conform to RFC 3339. The method, URI, and HTTP version (HTTP/1.1 or HTTP/2) are required. Clients need an absolute HTTPS URI. The launch mode determines the server scheme. The adapter skips lines over 64 KiB, incomplete events, and unrelated events. It ignores on_failure events to avoid counting HTTP 503 twice. In this mode, a transport error without a response produces no span. The adapter does not support gRPC.

Start is calculated as event time minus latency. Accuracy is limited by the source, and in standard mode, 0 ms is possible. The duration_ns boundary is set to the service Tower's readiness to respond, prior to reading the body. CLIENT stores the requested query version separately, which may differ from the agreed-upon version. Query and headers are not exported. The full path is preserved and may contain sensitive segments. The adapter does not read sensors/capture/preload/agent.json, nor applies its path normalization or sampling. Application logs may still contain secrets even when the output is filtered.

## W3C

* SERVER reads only the explicitly specified field span.traceparent. A child span is created upon a valid context.
* CLIENT accepts span.client_traceparent only by contract, ensuring that its parent-id matches its own operation ID sent downstream. Simple copying of the incoming header is not permissible. If the application already exports this CLIENT, do not create it again.
* In the absence or invalidity of these fields, an independent root is created. The standard TraceLayer does not include these fields. The adapter does not inject headers and does not reconstruct the client operation's parent based on proximity in time.

[Methodology, matrix and limitations](../../../experiments/http-events/README.md)
