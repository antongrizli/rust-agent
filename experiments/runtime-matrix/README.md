# Test application matrix (runtimes and library versions)

The [generated compatibility matrix](../../compatibility/MATRIX.md) lists resolved versions, test scopes and recorded results for the core and extended suites.

Nine independent zero-code applications (without dependency on `rust-agent`), built in `--release` + `strip` and verified through real `rust-agent-run` with SHA-256 integrity checks of binary files and absence of secret leakage in spans.

## Test matrix composition

| Application | Rust runtime | Web framework / client | Protocols in test |
|---|---|---|---|
| [tokio-modern](tokio-modern/Cargo.toml) | Tokio `1.54.2` (`multi_thread`) | Axum `0.8.9`, Reqwest `0.13.5` (`rustls`) | HTTP/1.1 (`SERVER` + `CLIENT`), Redis (`GET`), NATS (`HPUB` → `HMSG`) |
| [tokio-legacy](tokio-legacy/Cargo.toml) | Tokio `1.43.1` (`current_thread`) | Axum `0.7`, Reqwest `0.12` (`rustls-tls`) | HTTP/1.1 (`SERVER` + `CLIENT`), PostgreSQL v3 (`SELECT`, sanitization) |
| [actix-app](actix-app/Cargo.toml) | `actix-rt` `2.16` (`LocalSet`, `!Send`) | Actix-web `4.23` | HTTP/1.1 (`SERVER` + `CLIENT`), RabbitMQ AMQP 0-9-1 (`Basic.Publish` → `Basic.Deliver`) |
| [smol-app](smol-app/Cargo.toml) | `smol` `2.0` (`async-io`/`async-executor`, without Tokio) | `smol::net` | HTTP/1.1 (`SERVER` + `CLIENT`), MySQL v10 (`COM_QUERY`, sanitization) |
| [std-blocking](std-blocking/Cargo.toml) | `std::thread` / `std::net` (without async runtime) | `std::net` | HTTP/1.1 (`SERVER` + `CLIENT`), Kafka (`Produce` → `Fetch`) |
| [ureq-app](ureq-app/Cargo.toml) | std::thread | ureq 3.6 | HTTP/1.1 without TLS, two GET with explicit traceparent, 200 and 503, authorization header leakage check |
| [ws-app](ws-app/Cargo.toml) | Tokio | tokio-tungstenite | HTTP 101, text and binary frames, CLOSE, message binding to the corresponding side during upgrade |
| [tonic-app](tonic-app/Cargo.toml) | Tokio | tonic, tonic-health | gRPC Health/Check over h2c with automatic correlation or explicit traceparent, one unary RPC, no extra spans |
| [sqlite-app](sqlite-app/Cargo.toml) | Tokio | rusqlite, sqlx | Dynamic libsqlite3, two SELECTs inside HTTP handler, parent verification and sanitization |

## Launch

Before the first run, build the agent binaries (`sh build-release.sh`):

```sh
sh experiments/runtime-matrix/run.sh
# Subset by directory name
sh experiments/runtime-matrix/run.sh ws-app tonic-app sqlite-app ureq-app
# Repeat full offline run after rust-agent-registry warm-up:
OFFLINE=1 sh experiments/runtime-matrix/run.sh
# Check on x86_64:
RUST_AGENT_ARCH=amd64 OFFLINE=1 sh experiments/runtime-matrix/run.sh
```

[verify.py](verify.py) verifies for each application:
- return code `0` and automatic selection of `ld_preload_tls`;
- The SHA-256 checksum of the binary processed with `strip` remains unchanged.
- presence of expected spans (`SERVER`, `CLIENT`, `PRODUCER`, `CONSUMER`) and W3C correlation `trace_id`/`parent_span_id`;
- absence of `SECRET_*` lines (payload of messages and SQL literals) in the final JSONL.

### Diagnosis of HTTP/1.1 fragmentation

`OFFLINE=1 UREQ_SPLIT_STATUS=1 sh experiments/runtime-matrix/run.sh` splits the status line immediately after the space in `HTTP/1.1 `. Expectations remain strict, two spans per request. Sensor collects the first 12 bytes of the status separately for read and write. In normal mode, the test setup sends the entire response in a single write_all call.


### Extended run with Redis and PostgreSQL

```sh
sh experiments/runtime-matrix/run-coverage.sh
# After loading images and dependencies
OFFLINE=1 sh experiments/runtime-matrix/run-coverage.sh
```

The script checks nine core applications, additional modes tonic, SQLite, and ureq, then [Redis](redis-app/README.md) and [PostgreSQL](pg-app/README.md). Isolated containers are created for databases without port publication. Existing instances are not used.

- For tonic, the client does not set traceparent by default. Within a single process, the agent maps an active h2c stream to a corresponding loopback address and port pair with the same stream ID, method, and path. When W3C injection is enabled, the agent can append a traceparent header to the first complete HEADERS in the writev operation. The variant `TONIC_AUTO_CONTEXT=0` verifies explicit W3C context.
- `SQLITE_BLOCKING=1` launches two handlers on separate threads with a barrier. The query string and headers are read separately. Each thread executes queries for both drivers.
- `REDIS_BLOCKING=1 sh experiments/runtime-matrix/redis-app/run.sh` verifies blocking reads of HTTP and reuse of a single Redis connection.

Inter-process test `sh experiments/runtime-matrix/tonic-app/run-pair.sh` launches two agents. Automatic insertion is verified for the first unary POST over h2c in a single writev element. In mode `TONIC_AUTO_CONTEXT=0`, original W3C identifiers are verified. Mode `SQLITE_REUSE=1` verifies three consecutive requests on a single SQLx connection. Both tests are included in run-coverage.sh. Verified on Linux ARM64 with glibc without TLS.

## Separate database matrix

`sh experiments/runtime-matrix/run-databases.sh` sequentially launches [MySQL](mysql-app/README.md), [MongoDB](mongo-app/README.md), [ScyllaDB](scylla-app/README.md), and [ClickHouse](clickhouse-app/README.md). For the first run, four image copies and network access are required. To launch a single service, use the corresponding run.sh script in its directory. For ScyllaDB, both configurations are executed: with separate sessions and with a shared session. The SCYLLA_SHARED=1 mode enables additional buffering copy interception for CQL.

## Message brokers

`sh experiments/runtime-matrix/broker-app/run.sh` verifies Apache Kafka, RabbitMQ, and NATS JetStream. In the `BROKER_AUTO=1` mode, two HTTP requests use a shared producer without an explicit traceparent in the application. [Launch commands and constraints](broker-app/README.md).

## HTTP frameworks and clients

[web-app](web-app/README.md) tests warp, Rocket, Salvo, Poem, and Tide with isahc and Surf. The client performs two requests over a single connection. In the WEB_TLS=1 mode, the local proxy terminates TLS and forwards HTTP/1.1 to the application.

`sh experiments/runtime-matrix/run-web-brokers.sh` runs both matrices in two modes. For a fully offline repeat after loading images and dependencies, set `OFFLINE=1`.

## Competitive publications, MQTT and SQL Server

After building the agent and sensors, run from the root of the project

```sh
sh experiments/runtime-matrix/run-broker-data.sh
DATA_TLS=1 sh experiments/runtime-matrix/run-data.sh mqtt-app
sh experiments/runtime-matrix/run-data.sh tds-app
```

The first script launches [concurrent broker scenarios](broker-app/README.md), Mosquitto over TCP and via a local TLS proxy, followed by the test TDS server. With the accepted SQL Server Developer license, the `ACCEPT_EULA=Y` environment variable adds a real SQL Server 2022 to the test matrix or selects it during separate tds-app execution. The linux/amd64 container runs without host network and with a randomly generated password. For this test setup, the client trusts the SQL Server's self-signed certificate. Both scenarios require TLS after PRELOGIN. When `MARS=1`, the test adapter uses the tiberius 0.12.3 in-memory input codec, checks for MARS and server encryption support, then forwards LOGIN7 and both SMP threads over a single native-TLS connection. The public tiberius 0.12.3 API does not provide MARS. Verification requires `tls.established=true` on both SQL spans, different session IDs, and expected statuses.

For async-nats with rustls and compressed Kafka RecordBatch, the agent injects context when launching a prebuilt application on Linux ARM64 and x86_64 with glibc. For fully stripped clients, a [mode that requires neither symbols nor machine code signatures](broker-app/README.md#stripped-clients-without-symbol-files) is available. It requires an ELF stack unwind table, and for NATS also tokio-rustls metadata. By default, the agent can use ELF symbols from the application or from a file with the same GNU Build ID. The [version matrix](broker-app/README.md#reproduce-the-symbol-only-matrix) verifies execution with disabled signatures. `BROKER_BINARY=/absolute/path/broker-app` bypasses test client compilation. To independently verify gzip, Snappy, LZ4, and Zstandard, run `sh experiments/runtime-matrix/run-compressed.sh`. Set `OFFLINE=1` after loading dependencies.

The `mqtt` and `tds` sensors are enabled by default. Detection requires the first packet of the connection. Tests for MQTT 3.1.1 and 5 cover PUBLISH with QoS 0, 1, and 2, PUBACK, DUP retries, PUBREC, PUBREL, and PUBCOMP. For MQTT 5, the agent excludes properties from the message size and exports the rejection code as a number. It supports publications with an explicit topic name. The packet limit is 64 KiB. In the test, rumqttc polls the event loop in the HTTP handler task. Both sides of the MQTT exchange inherit local context. The agent leaves the message body unchanged and does not use it to propagate context between processes. The TDS decoder tracks one request per connection or per logical MARS session. FIN closes any outstanding request with an error. Spans contain the allowed operation and, when the decoder recognizes ERROR, the error number. The checks reject spans containing test passwords, parameters, or message bodies.
