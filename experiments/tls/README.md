# Stage 3.1. Monitoring TLS in a prebuilt application

For Linux ARM64 with dynamic glibc, enable `sensors.tls` and set `runtime.metrics_interval_ms` to a value greater than zero. TLS is disabled by default. Example of launch from the project root after build and copying the library to the host Linux

```sh
RUST_AGENT_CONFIG="$PWD/sensors/capture/preload/tls.json" \
LD_PRELOAD="$PWD/target/linux-arm64/librust_agent_preload.so" ./application
```

Sensor works in both roles independently of HTTP flags. In accumulated stderr logs, look for `tls.client` and `tls.server`. The `client_hello` counter indicates recognized prefix. `tls12` and `tls13` account for the version in ServerHello. The histogram `server_hello_ns` measures the time from first observation of ClientHello to receiving full ServerHello at the socket level. On the client, this includes network latency; on the server, counting starts upon reading. `early_alerts` accounts for an open Alert before ServerHello.

The sensor allows splitting between I/O calls and one HelloRetryRequest with an optional ChangeCipherSpec. The initial Hello from each direction must be placed in a single TLS record. The ServerHello body is limited to 4096 bytes. STARTTLS, CONNECT, and QUIC are not covered. HTTPS content, including URL, headers, and traceparent, is not available. Two HTTP requests within a single TLS connection provide one dimension of TLS. The agent does not export certificates, SNI, or keys.

## Check

`sh experiments/tls/run.sh` from the root of the project builds independent binaries and two agent variants in Docker. The test uses loopback, a temporary certificate, and verifies the content of two HTTP/1.1 exchanges on each successful connection. Agent-free control allows distinguishing library behavior from agent influence.

| Backend test setup | Client TLS 1.2 / 1.3 | Server TLS 1.2 / 1.3 | Additional OpenSSL measurements |
| --- | --- | --- | --- |
| openssl | yes / yes | yes / yes | yes |
| native-tls | yes / yes | yes / version rejected | yes |
| rustls with ring | yes / yes | yes / yes | no |

In this build, the native-tls server uses the mozilla_intermediate profile with TLS 1.3 disabled. The failure occurs in the control. When the certificate name is incorrect, the server has already selected the version, although the client later rejects the connection. Therefore, ServerHello cannot be considered a successful handshake completion.

Variant `libagent_openssl.so` is built with `--features openssl-metrics` for applications using a single compatible dynamic libssl. In the test setup, this is libssl.so.3. It measures the duration of individual SSL_connect and SSL_accept calls in `openssl_call_ns`. A return value of 1 increments `openssl_success`, all other results increment `openssl_non_success`. In non-blocking mode, a retry is possible after WANT_READ or WANT_WRITE. These counters do not allow determination of failure reasons or the full duration of asynchronous handshake.

## Stage 3.3. Two requests on the same connection

Reproduction in Docker Linux ARM64 from the project root via `sh experiments/tls/run.sh`. The test stand certificate is generated during the test. Both requests have different paths and W3C traceparent. The first request returns 200, the second returns 503. Exact bytes, including synthetic secrets, are verified. The test stand applications do not depend on the agent.

In 40 direct scenarios, check.py monitors the behavior of the connection with and without the agent. On a successful TLS connection, the socket sensor detects the start of the handshake and does not create an HTTP span for encrypted data. Dynamic calls to SSL_connect and SSL_accept on this test setup are present in both OpenSSL and native-tls; they characterize the connection and do not define boundaries between two requests.

Additionally, proxy_test.py checks two variants with a separate process on the HTTP side. The agent is loaded only into this Rust process.

```text
Rust TLS client → HTTPS → proxy → HTTP/1.1 → Rust SERVER + agent
Rust CLIENT + agent → HTTP/1.1 → proxy → HTTPS → Rust TLS server
```

| TLS backend | SERVER behind proxy | CLIENT before proxy |
|---|---|---|
| openssl | 1.2, 1.3 | 1.2, 1.3 |
| native-tls | 1.2, 1.3 | 1.2 |
| rustls | 1.2, 1.3 | 1.2, 1.3 |

11 successful scenarios yield 22 individual spans. Native-tls failure as a TLS server on 1.3 is verified in the direct matrix. Each SERVER stores incoming trace_id and parent_span_id. CLIENT receives its own context. SERVER → CLIENT linkage and W3C injection in outgoing requests are not implemented. The export contains no test token, Authorization, or Set-Cookie headers.

The proxy in the test handles only fixed loopback messages. For a real application, an existing TLS proxy with a dedicated HTTP port and [sensor configuration](../../sensors/capture/preload/https-proxy.json) is required. This configuration does not support direct HTTPS, CONNECT, HTTP/2, or HTTP/3.

## Step 3.4. Direct TLS without a proxy

Reproduction via `sh experiments/tls/run.sh` on Linux ARM64 in Docker. In the extended matrix, the same binaries are compared without agent, with regular agent, and with the openssl-metrics variant when dynamic libssl is present. ALPN support for native-tls is enabled during build of the test setup. The agent itself does not require the flag for this library.

### How to read metrics

The `tls.client` and `tls.server` have two independent sources. Each has three cumulative counters: `http1_1`, `h2`, `other`. Protocols with unknown strings are not exported. The absence of ALPN leaves all three counters zero. None of the counters measures the number of HTTP requests.

| Source | TLS 1.2 | TLS 1.3 | What it measures |
|---|---|---|---|
| server_hello_alpn | All three backends | Not available | Server selection in ServerHello, prior to confirmation of success |
| openssl_alpn | openssl and native-tls | openssl and native-tls | Selection after successful SSL_connect or SSL_accept in a special build |

In a regular build, openssl_alpn is null. For TLS 1.2, both sources can account for one connection, and their values cannot be summed. A null value does not justify assigning HTTP/1.1. The ALPN selection in TLS 1.3 is transmitted in EncryptedExtensions. On the rustls with ring test setup, dynamic libssl is not invoked. The internal method rustls CommonState::alpn_protocol requires access to connection state, which is unavailable from the socket sensor.

### Message boundary checking

116 direct checks have been added to the original 40 scenarios. Among them, there is one request, two HTTP/1.1 requests in a single record, one request and response in parts, and a fixed HTTP/2 exchange. For HTTP/2, both sides agree on h2, exchange a preface, SETTINGS, and ACK, open streams 1 and 3, and close them in reverse order (503, then 200). This is a byte-level reference check. The full HTTP/2 stack with dynamic HPACK and arbitrary frames was not verified. Actual protocol selection by the second side, message integrity, absence of synthetic secrets, and absence of false spans are verified.

In a separate experiment, lengths.py measures record sizes after the TLS handshake with a five-byte header on a local TLS server. For a single request and response, a test header X-Pad is added to bring the sizes of the paired request and response messages to the same value. Only synthetic messages were measured. The following values were obtained on all three Rust clients.

| Version | One request → response, bytes | Two requests → two responses, bytes |
|---|---|---|
| TLS 1.2 | 349 → 151 | 349 → 151 |
| TLS 1.3 | 342 → 144 | 342 → 144 |

One entry was obtained in each direction in both cases. Exact sizes depend on the cipher and test setup. This counterexample rules out exact reconstruction of request counts based on sizes, directions, and ALPN. In HTTP/2, responses cannot be matched to requests in order. Timing between entries can be used as network measurements, but the agent does not provide them as request durations.

### Other options for a prebuilt application

1. If a service already emits structured HTTP events, a separate adapter can consume them. For example, the Tower HTTP TraceLayer emits events for request start, response receipt, body completion, and error. The receipt of a response does not imply body completion. Request identification and application-provided context are required for correlation. Events are not automatically included upon library loading. An adapter for this use case is not implemented in the project.
2. Global tracing subscriber setup is limited to a single call. Experiment results (experiments/events) also point to separate registries. There is no universal access to events through a second subscriber.
3. kTLS depends on application TLS stack support and configuration. Kernel-level support alone does not provide the agent with request event data.
4. In the absence of events in the application or external TLS proxy, the current agent provides only connection metrics. For direct HTTPS, URLs, status codes, W3C IDs, and individual request durations are not obtained.

### Sources

* [RFC 7301, ALPN selection](https://www.rfc-editor.org/rfc/rfc7301.html#section-3.1)
* [RFC 8446, extensions](https://www.rfc-editor.org/rfc/rfc8446.html#section-4.2) and [record boundaries](https://www.rfc-editor.org/rfc/rfc8446.html#section-5.1)
* [RFC 9113, HTTP/2 streams](https://www.rfc-editor.org/rfc/rfc9113.html#section-5)
* [OpenSSL, SSL_get0_alpn_selected](https://docs.openssl.org/3.0/man3/SSL_CTX_set_alpn_select_cb/) and [rustls, CommonState](https://docs.rs/rustls/latest/rustls/struct.CommonState.html#method.alpn_protocol)
* [Tower HTTP TraceLayer](https://docs.rs/tower-http/latest/tower_http/trace/index.html), [tracing subscriber](https://docs.rs/tracing/latest/tracing/subscriber/fn.set_global_default.html) and [Linux kTLS](https://docs.kernel.org/networking/tls.html)
