# Sensor guide

Start with the protocol. Each decoder directory has a `mod.rs` entry point. Unit tests live in that file or in a neighboring `tests.rs`. The [registry](../core/agent-runner/src/decoders/mod.rs) defines Rust module names so imports such as `agent_runner::decoders::postgres` stay stable.

| Family | Event processing | Capture code |
| --- | --- | --- |
| HTTP | [HTTP/1](http/http1/), [HTTP/2](http/http2/), [gRPC](http/grpc/), [WebSocket](http/websocket/) | [TLS](capture/tls-preload/src/), [sockets](capture/preload/), [Tower](http/tower-events/) |
| QUIC | [HTTP/3](http/http3/), [probe for Quinn](http/http3/quinn_probe/) | [rustls](http/rustls-quic/observer.rs), [QUIC identifiers](capture/tls-preload/src/quic_ids.h) |
| Databases | [PostgreSQL](databases/postgres/), [MySQL](databases/mysql/), [MongoDB](databases/mongodb/), [CQL](databases/cql/), [TDS](databases/tds/), [SQLite](databases/sqlite/) | [TLS and sockets](capture/tls-preload/src/), [SQLite](capture/tokio-corr/src/sqlite_dispatch.h) |
| Brokers | [Kafka and codecs](messaging/kafka/), [AMQP](messaging/amqp/), [MQTT](messaging/mqtt/), [NATS](messaging/nats/) | [Broker hooks](capture/tls-preload/src/broker_native.h), [NATS](capture/tls-preload/src/nats_native.h) |
| Cache and network | [Redis](cache/redis/), [Memcached](cache/memcached/), [DNS](network/dns/) | [Call interception](capture/tls-preload/src/tls_preload.c) |
| Runtime | [Anomalies](runtime/runtime/), [TKE1 events](runtime/tokio_events/) | [Tokio](capture/tokio-corr/), [static binaries](capture/static-sensor/) |

## How an HTTP request that queries PostgreSQL becomes a trace

1. The [runner](../core/agent-runner/src/main.rs) selects the sensors. For TLS capture, `read_tls1_frame` in [stream.rs](../core/agent-runner/src/stream.rs) reads each record into a [Line](shared/line.rs).
2. `LiveDecoder` aggregates request fragments. The HTTP decoder identifies the request, and the [semantic module](shared/semantic/) adds attributes.
3. [Tokio Correlator](../core/correlation/tokio.rs) links the server context to the task. With this context, the PostgreSQL decoder creates a child span with the same trace ID. [Correlation rules](../core/correlation/mod.rs) determine the HTTP span parent and map events to native spans.
4. The runner sends spans to [span-export](../core/span-export/). In the test and in Jaeger, the expected tree is `SERVER → CLIENT PostgreSQL`.

## How to add a decoder

1. Create a module in the appropriate family directory. In the registry, put the path attribute on a separate line above `pub mod name;`. Wire event processing and crash draining into `LiveDecoder`.
2. Test normal input, split and truncated reads, errors, secret redaction, and crash draining. For a new hook, add a test alongside the C source.
3. In [fixtures.rs](../core/agent-runner/tests/common/fixtures.rs) add a scenario to `run_all_sensor_scenarios`. In [sensor_hierarchy.rs](../core/agent-runner/tests/sensor_hierarchy.rs) update `COVERED_DECODERS` and compare the tree via `verify_hierarchy`.
4. From the root run `sh scripts/test-fast.sh` and `sh scripts/test-jaeger-hierarchy.sh`. Ensure all child spans have a parent.

[Experiments and test setups](../experiments/README.md) are stored separately.
