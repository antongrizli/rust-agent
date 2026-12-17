# span-export • universal library for continuous batch span export

Unified export layer for `rust-agent` without heavy external SDK dependencies (only `serde`, `serde_json`, and `std`). Separates telemetry collection (`LD_PRELOAD`, `tower-events`, `ring-uprobe`, `ebpf_openssl`) from the specific backend/SDK.

## Architecture

```text
[Sensors: eBPF / LD_PRELOAD / Tower]
        │  SpanRecord (non-blocking enqueue)
        ▼
[BatchProcessor] ──► bounded queue (drop on overflow)
        │             flush at max_batch_size or after flush_interval
        ▼
  trait SpanExporter
   ├── JsonlExporter          (NDJSON file / stream)
   ├── OtlpHttpExporter       (OpenTelemetry OTLP/HTTP JSON /v1/traces + retry/backoff)
   ├── OtlpMetricsExporter    (OpenTelemetry OTLP/HTTP JSON /v1/metrics for TCP/TLS metrics)
   ├── OneAgentExporter<S>    (adapter for Dynatrace OneAgent SDK: incoming/outgoing web requests)
   ├── MultiExporter          (parallel export to multiple SDKs)
   └── <any new SDK>          (implements 1 method: export_batch(&mut self, &[SpanRecord]))
```

## Connecting a new SDK

To connect any external SDK (OpenTelemetry, Dynatrace OneAgent C-API, Datadog, Jaeger, internal collector), it's sufficient to implement one trait:

```rust
use span_export::{SpanExporter, SpanRecord};

struct MySdkExporter { /* client / handle SDK */ }

impl SpanExporter for MySdkExporter {
    fn name(&self) -> &'static str { "my_sdk" }
    fn export_batch(&mut self, batch: &[SpanRecord]) -> Result<(), String> {
        // pass a batch of spans to the SDK
        Ok(())
    }
}
```

For the **Dynatrace OneAgent SDK**, it's enough to implement `OneAgentSink` (`trace_incoming_web_request`, `trace_outgoing_web_request`) — mapping `SERVER`/`CLIENT`, URL, status, duration, and W3C `traceparent` is already handled by `OneAgentExporter`.

## Usage from `rust-agent-run`

```sh
# Continuous batched sending to OpenTelemetry OTLP/HTTP collector
rust-agent-run --role server --service orders \
    --exporter otlp --otlp-endpoint http://127.0.0.1:4318/v1/traces \
    --batch-size 32 --flush-ms 200 -- ./my-app

# Attaching to a running process without restarting it (OneAgent SDK adapter)
rust-agent-run --role server --service orders \
    --exporter oneagent --spans-out oneagent.jsonl \
    --batch-size 16 --flush-ms 200 --attach-pid <PID>
```

### OTLP send buffer

`BatchProcessor::start_otlp` with non-zero limit separates serialization and sending into two threads. Packet order is preserved. The limit takes into account the allocated capacity of JSON buffers, including the sent packet during retry attempts. Memory is allocated as needed. After sending, the serializer can reuse the buffer for the next packet.

The limit does not restrict the RSS of the process. Additional memory is consumed by the input record queue, the formed packet, HTTP request, and TLS. A packet larger than the limit is sent separately after finishing previous ones. While it is being sent, serialization of subsequent packets is paused. When the budget is exhausted, it waits for the serialization stream. The `enqueue` call remains non-blocking. The input queue may drop spans when full. Timeout termination does not guarantee delivery of remaining data.
