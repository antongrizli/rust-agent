# Sensor settings

## Environment-only setup

The same sensor list works with [automatic preload](docker.md#keep-the-existing-entrypoint)
on dynamic glibc or musl and with the explicit launcher. Use
`LD_PRELOAD=/opt/rust-agent/libagent_auto.so` to keep the application
entrypoint. The agent probes the executable to determine which hooks apply.

Pass a quoted list to the application container.
See [Docker and Kubernetes examples](deployment.md#run-without-a-configuration-file).

```sh
export RUST_AGENT_SENSORS='enable:http_server,grpc_client,kafka_producer;disable:http_client,grpc_server,kafka_consumer,mqtt,dns'
export OTEL_SERVICE_NAME=orders
export OTEL_EXPORTER_OTLP_ENDPOINT=http://otel-collector:4318
LD_PRELOAD=/opt/rust-agent/libagent_auto.so /app/orders --port 8080
```

- Separate clauses with semicolons and sensor names with commas. Names and actions are case-insensitive. Surrounding whitespace is ignored.
- `http` sets both `http_server` and `http_client`. Use `enable:http;disable:http_client` for inbound HTTP only. Transport switches such as `http_plain` and TLS stay independent.
- Unlisted sensors keep their defaults or JSON values. Later clauses win. A blank variable leaves settings unchanged.
- Precedence from lowest to highest is defaults, JSON, `RUST_AGENT_SENSORS`, individual variables such as `RUST_AGENT_DNS=true`, then CLI options.
- Use the switch names below. Enabling or disabling `tokio_corr` sets it to on or off. Use `RUST_AGENT_TOKIO_CORR=auto` for automatic selection.
- An unknown sensor, empty list item or invalid action stops startup. The error identifies the clause and, for invalid names, the item number. Count from one.

## Select a direction

Use these names in `RUST_AGENT_SENSORS`, as JSON booleans under `sensors`,
or as individual variables such as `RUST_AGENT_GRPC_SERVER=false`.

| Technology | Outbound | Inbound |
| --- | --- | --- |
| HTTP | `http_client` | `http_server` |
| HTTP/1 | `http1_client` | `http1_server` |
| HTTP/2 | `http2_client` | `http2_server` |
| HTTP/3 | `http3_client` | `http3_server` |
| gRPC | `grpc_client` | `grpc_server` |
| Kafka | `kafka_producer` | `kafka_consumer` |
| NATS | `nats_producer` | `nats_consumer` |
| RabbitMQ | `rabbitmq_producer` | `rabbitmq_consumer` |
| MQTT | `mqtt_producer` | `mqtt_consumer` |
| WebSocket | `websocket_send` | `websocket_receive` |
| Amazon SQS | `aws_sqs_producer` | `aws_sqs_consumer` |
| Google Pub/Sub | `gcp_pubsub_producer` | `gcp_pubsub_consumer` |

For example, `disable:kafka;enable:kafka_consumer` keeps Kafka receives.
The group names `grpc`, `kafka`, `nats`, `rabbitmq`, `mqtt` and `websocket`
set both roles. In JSON and individual environment variables, specific roles
take precedence over the group at the same configuration level.

HTTP version switches narrow the corresponding HTTP direction when the
wire version is known. Keep `quic` enabled for HTTP/3. gRPC has its own
switches even though it runs over HTTP/2. The CLI `--role` restricts both
HTTP and gRPC. Keep the default auto role to mix directions.

### Client technologies

Database, cache and DNS sensors observe the application as a client. Use the
existing names below. In the grouped variable, `postgres_client` and
`redis_client` are also accepted, as are the other data store names and
`dns` with the `_client` suffix. Libraries sharing a wire protocol share a
switch, for example SQLx and Diesel using PostgreSQL.

For decoded HTTP or gRPC operations, narrow exported spans by technology.
Keep the underlying client direction enabled for these operations.

- Data services and APIs — `clickhouse`, `elasticsearch`, `opensearch`, `qdrant`, `graphql`
- Cloud — `aws`, `gcp`, `azure`, `aws_sns_producer`, `servicebus`
- AI providers — `openai`, `azure_openai`, `anthropic`, `gemini`, `ollama`

Role and technology filters apply to classified spans. Shared capture and
trace propagation can continue while one role is disabled. A retained child
can reference a suppressed parent. Keep both roles enabled for complete traces.

## Optional JSON file

Start from the [complete JSON template](rust-agent.example.json).
Set switches in the `sensors` object. Omitted switches inherit defaults.
To capture PostgreSQL calls and disable Redis, run this beside the downloaded file.

```sh
jq '.sensors.postgres = true | .sensors.redis = false' rust-agent.example.json > rust-agent.json
```

Use `--config /etc/rust-agent/config.json` or set `RUST_AGENT_CONFIG` to a mounted file.
CLI options take precedence over environment variables, followed by the JSON file.
Restart the application after changes.

## Switches by signal

| Signal | JSON fields |
| --- | --- |
| [Codex](codex.md) | `codex` (on), `codex_capture_messages` and `codex_capture_tools` (off) |
| Context | `native_otel`, `traceparent_extract`, `traceparent_inject`, `tokio_corr` |
| HTTP and TLS | `http_server`, `http_client`, `http_plain`, `tls_rustls`, `tls_openssl`, `quic`, `grpc`, `websocket` |
| Data stores | `postgres`, `mysql`, `mongodb`, `cql`, `tds`, `sqlite`, `lmdb`, `redis`, `memcached` |
| Messaging | `nats`, `kafka`, `rabbitmq`, `mqtt` |
| Runtime | `lock_contention`, `long_poll`, `blocking_fsync`, `large_alloc`, `rust_panic` |
| Other | `dns`, `static_memfd`, `tower_events`, `metrics`, `crash_flush` |

Keep `tokio_corr` at `"auto"` for automatic task correlation. It also accepts
`"on"` and `"off"`. Other switches above accept JSON booleans. To override
a boolean for one container, uppercase its name and prefix it with `RUST_AGENT_`.
For example, set `RUST_AGENT_REDIS=true` to restore Redis spans.

Enable `native_otel` for supported application SDK spans. For stripped binaries,
see [native OpenTelemetry support](https://github.com/antongrizli/rust-agent/blob/main/core/agent-runner/README.md#native-otel-after-stripping).

## Worker correlation and lock waits

For a blocking HTTP/1 server, enable plain HTTP and server capture and keep
`tokio_corr` in `auto`. The agent can follow a private futex wake to a single
parked worker. In the [worker checks](compatibility.md#worker-and-storage-checks),
the Redis GET on Rayon or Crossbeam shares the server trace ID and names the
HTTP SERVER span as its parent. A busy worker, work stealing or several
waiters on the same address can prevent correlation.

Enable `lock_contention` to capture long mutex waits even without Tokio.
The sensor takes the active context at the start of the wait. In Jaeger,
look for an INTERNAL `lock.contention` child and its `os.mutex.wait_ms`
attribute. Set `RUST_AGENT_LOCK_WAIT_MS` to tune the minimum duration.
A wait without an active context can appear in its own trace.

## Startup and background tasks

Version 0.1.4 adds two optional environment variables for the Linux preload
sensors. Both default to off. Set them on the application container before
launching the agent. Keep the corresponding protocol sensors enabled.

```sh
export RUST_AGENT_HTTP_STARTUP=1
export RUST_AGENT_BACKGROUND_TASKS=1
```

**HTTP startup.** For an HTTP/1 service, `RUST_AGENT_HTTP_STARTUP=1` groups
otherwise unparented database, DNS and runtime spans that start before the
first inbound request under `process.startup`. This includes migrations and
polls that finish after the request begins. The first request keeps its own
trace. The startup interval includes any idle time before that request.

**Background tasks.** For a bounded capture with Tokio correlation enabled,
`RUST_AGENT_BACKGROUND_TASKS=1` groups otherwise unparented Redis, PostgreSQL,
Kafka and DNS operations by the active Tokio task. With both options enabled,
startup takes precedence until the first request. Existing request parents
take precedence over either option.

In Jaeger, look for a `tokio.background_task` span with children such as
Redis `UNWATCH`, `PING` and `RPOPLPUSH`. The agent tracks up to 1,024 task
IDs per decoder and emits the parent spans when capture ends. A running
service can therefore show children before their parent appears. Allow the
launcher to finish flushing before checking for orphans.

## Full configuration

```json
--8<-- "deploy/rust-agent.example.json"
```

## Slow Tokio polls

Starting with 0.1.6, a `tokio.long_poll` span has OpenTelemetry status
`UNSET` and omits `error.type`. A slow poll can delay other tasks even
when the request succeeds. HTTP failures still appear on the HTTP spans.

In Jaeger, select the service and search for operation `tokio.long_poll`.
Inspect `tokio.poll.duration_ms` and the parent request. Update any alerts
that previously matched `error.type=blocking_async_executor` to use
`tokio.poll.reason=blocking_async_executor`. Existing traces retain their
original status.

The default threshold is 50 ms. Set `RUST_AGENT_LONG_POLL_MS` on the
monitored process to change it. With matching Tokio symbols, the agent
excludes scheduler worker lifetimes from poll timing while measuring
the application tasks those workers run.

The [Pingora test](https://github.com/antongrizli/rust-agent/blob/main/scripts/test-pingora.sh)
checks debug and release HTTP/1.1 proxies with symbols. It deliberately
blocks one request for 80 ms and verifies that the diagnostic and upstream
call share the incoming request as their parent.
