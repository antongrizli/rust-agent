# Sensor settings

## Environment-only setup

With runner 0.1.1 or later, pass a quoted list to the application container.
See [Docker and Kubernetes examples](deployment.md#run-without-a-configuration-file).

```sh
export RUST_AGENT_SENSORS='enable:http,grpc;disable:mqtt,dns'
export OTEL_SERVICE_NAME=orders
export OTEL_EXPORTER_OTLP_ENDPOINT=http://otel-collector:4318
/opt/rust-agent/rust-agent-run -- /app/orders --port 8080
```

- Separate clauses with semicolons and sensor names with commas. Names and actions are case-insensitive. Surrounding whitespace is ignored.
- `http` sets both `http_server` and `http_client`. Use `enable:http;disable:http_client` for inbound HTTP only. Transport switches such as `http_plain` and TLS stay independent.
- Unlisted sensors keep their defaults or JSON values. Later clauses win. A blank variable leaves settings unchanged.
- Precedence from lowest to highest is defaults, JSON, `RUST_AGENT_SENSORS`, individual variables such as `RUST_AGENT_DNS=true`, then CLI options.
- Use the switch names below. Enabling or disabling `tokio_corr` sets it to on or off. Use `RUST_AGENT_TOKIO_CORR=auto` for automatic selection.
- An unknown sensor, empty list item or invalid action stops startup. The error identifies the clause and, for invalid names, the item number. Count from one.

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
| Context | `native_otel`, `traceparent_extract`, `traceparent_inject`, `tokio_corr` |
| HTTP and TLS | `http_server`, `http_client`, `http_plain`, `tls_rustls`, `tls_openssl`, `quic`, `grpc`, `websocket` |
| Data stores | `postgres`, `mysql`, `mongodb`, `cql`, `tds`, `sqlite`, `redis`, `memcached` |
| Messaging | `nats`, `kafka`, `rabbitmq`, `mqtt` |
| Runtime | `lock_contention`, `long_poll`, `blocking_fsync`, `large_alloc`, `rust_panic` |
| Other | `dns`, `static_memfd`, `tower_events`, `metrics`, `crash_flush` |

Keep `tokio_corr` at `"auto"` for automatic task correlation. It also accepts
`"on"` and `"off"`. Other switches above accept JSON booleans. To override
a boolean for one container, uppercase its name and prefix it with `RUST_AGENT_`.
For example, set `RUST_AGENT_REDIS=true` to restore Redis spans.

Enable `native_otel` for supported application SDK spans. For stripped binaries,
see [native OpenTelemetry support](https://github.com/antongrizli/rust-agent/blob/main/core/agent-runner/README.md#native-otel-after-stripping).

## Full configuration

```json
--8<-- "deploy/rust-agent.example.json"
```
