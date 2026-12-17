# Troubleshooting

## The application fails to start

Check the target architecture and the executable path after `--`. Mount the
entire release directory and provide writable temporary storage at `/tmp`.
For a Kubernetes deployment named orders, inspect both startup stages.

```sh
kubectl -n production logs deployment/orders -c install-rust-agent
kubectl -n production logs deployment/orders -c orders
```

The installer should report each checksum as OK. For an image pull error,
check the Pod events and [registry access](deployment.md).

## No traces appear

Check `OTEL_SERVICE_NAME`, send a fresh request and widen the search window.
Verify the collector is reachable from the application container. Use the
collector's network name unless it shares the application's network namespace.

| Symptom | Check |
| --- | --- |
| Connection refused | Collector HTTP receiver and port 4318 |
| HTTP 401 or 403 | Authorization header and Secret value |
| HTTP 404 | Base URL versus the full trace endpoint |
| TLS certificate error | CA file mount and collector hostname |
| Unexpected metrics errors with Jaeger | Set `RUST_AGENT_METRICS=false` for trace-only export |

## Child spans are missing

Check [protocol switches](sensors.md) and keep `tokio_corr` on automatic
selection. Verify that both services propagate W3C trace context and that
the relevant TLS sensor is enabled.

## HTTP/3 status or duration is missing

Passive capture on Linux ARM64 with AES-128-GCM can miss short HTTP/3 responses
even when the request is correlated. See the [HTTP/3 limitations](https://github.com/antongrizli/rust-agent/blob/main/docs/http3-zero-code.md#passive-monitoring-limitations).
