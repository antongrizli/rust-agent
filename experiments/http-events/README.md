# Direct HTTPS • HTTP events in Rust

Reproduction from the project root in Docker Linux ARM64

```sh
sh experiments/http-events/run.sh > /tmp/http-events.jsonl
```

The [results](results.jsonl) contain only aggregates. Raw events stayed in memory and on the test container's temporary filesystem. Builds use separate Cargo.lock files. Only loopback is available during testing. The test applications have no dependency on the agent.

## What exactly was verified

One release binary per build configuration operates in two roles. The server uses Axum 0.8.9, Hyper 1.13.1, and tokio-rustls 0.26.6. The client uses Reqwest 0.13.5 via tower::service_fn. Both sides use rustls 0.23.49, Tokio 1.54.2, and a locally verified certificate. In the client side, TraceLayer wraps the execute call. Enabling Reqwest alone does not add this layer.

The second runtime-trace build includes hyper/tracing, tokio/tracing and cfg hyper_unstable_tracing, tokio_unstable. This is an experimental upper bound on event availability. In the already built binary, missing observation points cannot be added. The SHA-256 of each binary is compared before and after a series.

For each build, HTTP/1.1 and HTTP/2, four application modes, and three launch variants were tested. A total of 48 process pair launches. In each case, one warm-up request and 12 parallel requests were made. Out of 13 responses, eight returned 200 and five returned 503. Paths are verified individually. In HTTP/2 with a client-side agent, one ClientHello was additionally verified on all 13 responses. The client verifies the actual version of each response.

| Mode | Data already published by the application | SERVER | CLIENT | Associated pairs |
|---|---|---:|---:|---:|
| silent | No subscriber | 0 | 0 | 0 |
| subscriber | Standard dependency diagnostics up to TRACE level | 0 | 0 | 0 |
| tower | JSON subscriber and standard TraceLayer on both sides | 156 | 156 | 0 |
| w3c | Control with explicit context fields in span on both sides | 156 | 156 | 156 |

Values aggregate across all runs. The test client sends a separate synthetic traceparent for each request in all modes. Only in W3C does the application explicitly publish these IDs in events. For each path, the original trace ID, server's parent_span_id matching the client's span_id, and difference in the server's own ID are verified. This is the link CLIENT → remote SERVER. The parent CLIENT within the calling service is unknown. For tower, it is verified that the sets of trace IDs for the two roles do not overlap.

## What did the different layers provide

* **LD_PRELOAD.** Launches use the regular process, the diagnostic library experiments/events, and the agent's working library respectively. In registry, own control logs and tracing are visible, but events from the main application do not flow into the registry library. In agent, the client does not receive an HTTP span from socket-based TLS observation. The adapter processes the standard JSON copy separately. The presence of a subscriber in the application does not make it accessible to a second copy of tracing-core.
* **Hyper and Axum.** In a regular HTTP/1.1 build without the Tower layer, the server log showed 0 events. In the runtime-trace without preload, the same scenario produced 268 Hyper events, 65 runtime, and 132 Tokio events. No span had simultaneously method, URI, or path, status, and latency fields in its fields and span. This is a check of a specific pattern, not proof that all possible reconstruction methods are absent.
* **Reqwest and hyper-util.** In a regular HTTP/1.1 client with subscriber and without preload, there were 25 Reqwest events and 130 hyper-util events across 13 requests. Connection reuse and retries separate transport and pool events from the logical operation.
* **h2 and Tokio.** In a regular build with HTTP/2 and subscriber without preload, the server reported 706 h2 events. Internal frames and scheduler operations have different granularity. The task number does not identify an HTTP request, which was also verified in the [context experiment](../context-lab/README.md).
* **Tower HTTP 0.6.11.** The layer emits 13 events each for on_request and on_response, plus five on_failure events. A single on_response event with the current span supplies the operation fields, so the adapter needs no pending request table. Latency ends when Tower receives the response. Errors before the response, body reads, and cancellations require other events and explicit correlation.

In results.jsonl the complete field counts events with the specified set of fields, records represents the actual adapter output. Low-level event counts may vary. Successful HTTP exchanges with 200 and 503 responses were verified. The cost of TRACE logging was not measured. For adapter operation, only appropriate on_response events are required; TRACE logging for all dependencies is not necessary.

## Rationale

[TraceLayer semantics](https://docs.rs/tower-http/latest/tower_http/trace/index.html), [JSON format](https://docs.rs/tracing-subscriber/latest/tracing_subscriber/fmt/format/struct.Json.html), [subscriber registration](https://docs.rs/tracing/latest/tracing/subscriber/fn.set_global_default.html), [Hyper flags](https://docs.rs/hyper/1.13.1/hyper/), [Tokio task identifier](https://docs.rs/tokio/latest/tokio/task/struct.Id.html). [Input event contract and adapter launch](../../sensors/http/tower-events/README.md).
