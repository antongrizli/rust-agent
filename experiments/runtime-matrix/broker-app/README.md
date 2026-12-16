# Broker delivery matrix

Build the Linux runner and the tls-preload and tokio-corr sensors first.
Run from the repository root with Docker Desktop on Linux ARM64 containers.

```sh
sh experiments/runtime-matrix/broker-app/run.sh
OFFLINE=1 sh experiments/runtime-matrix/broker-app/run.sh kafka rabbitmq nats
OFFLINE=1 KAFKA_BACKEND=redpanda sh experiments/runtime-matrix/broker-app/run.sh kafka
```

The first run downloads images and crates. Cache the optional Redpanda image
separately before an offline run. Each fresh broker runs on an isolated
loopback interface without host ports. The client shares its network namespace.

| Client | Service | How the second delivery is produced |
| --- | --- | --- |
| rdkafka 0.38, bundled librdkafka 2.16 | Apache Kafka 3.9.1 or Redpanda 23.3.10 | Two readers explicitly assign the acknowledged partition and offset |
| lapin 2.5.5 | RabbitMQ 4 | Nack with requeue, then ack the redelivered message |
| async-nats 0.42 | NATS 2 JetStream | Push consumer with a 500 ms ack deadline and max_deliver=2 |

The default mode verifies that the application’s W3C IDs survive injection
unchanged. BROKER_AUTO=1 sends no application trace headers. The two HTTP
requests reuse a Kafka FutureProducer, a RabbitMQ channel or a NATS client.
Both requests publish the same bytes from separate allocations. The agent
must propagate a different trace for each request. The client checks the
received payload and presence of the trace header. The verifier checks a
CLIENT → SERVER → PRODUCER chain with two distinct CONSUMER children per
request, exact trace and span counts, and absence of the secret marker.
The harness checks SHA256 of the stripped binary and disables runtime
lock-wait and long-poll detectors. JetStream provisioning runs before capture.

## Automatic mode

```sh
BROKER_AUTO=1 OFFLINE=1 sh experiments/runtime-matrix/broker-app/run.sh
BROKER_AUTO=1 KAFKA_BACKEND=redpanda OFFLINE=1 sh experiments/runtime-matrix/broker-app/run.sh kafka
```

To enable the experimental transport in a target process, set
`RUST_AGENT_BROKER_W3C=1` and use `rust-agent-run --inject-w3c` with
the Tokio and broker sensors enabled. The glibc copy interposer
`libcql_copy.so` is built by `sh sensors/tokio-corr/build.sh`.
It matches allocation context to a copied buffer by destination address
and digest for about five seconds. The table stores no payload bytes.
A partially written frame retains its pending bytes until completion or
socket close. The agent updates the Kafka record length and CRC32C,
RabbitMQ properties or NATS HPUB header before transmission.

## Overlapping requests

```sh
BROKER_CONCURRENT=1 OFFLINE=1 sh experiments/runtime-matrix/broker-app/run.sh
BROKER_CONCURRENT=1 BROKER_TLS=1 OFFLINE=1 sh experiments/runtime-matrix/broker-app/run.sh
```

Two HTTP handlers meet at a barrier and send identical bodies from independent
allocations through one shared producer, channel or connection. The verifier
matches each HTTP path to its own destination, checks every parent and rejects
duplicate IDs. Kafka uses separate topics, one uncompressed RecordBatch v2
record per Produce and two reads of each offset. RabbitMQ and NATS use one
delivery each. Use Apache Kafka for this matrix.

The TLS fixture uses a certificate-verified loopback endpoint forwarding to
each isolated broker. Kafka uses librdkafka with OpenSSL. RabbitMQ uses lapin
with native-tls. NATS uses async-nats 0.42 with rustls in TLS-first mode.
Set `NATS_OPENSSL=1` for the separate native-tls wire test.

### Static rustls and NATS

Static TLS instrumentation has to preserve the plaintext length. For this
path only, reserve one header on each publication before enqueueing it.

```rust
let mut headers = async_nats::HeaderMap::new();
headers.insert("X-Agent-Pad", "0000000000000000000000000000000000000000000000000000000");
client.publish_with_headers(subject, headers, body.into()).await?;
```

With broker injection enabled the agent replaces that exact reservation
with a W3C header during in-place encryption. It resolves the allocation
owner for each body and sends its parent ID only through the local event
pipe. The test checks two identical bodies from simultaneous HTTP handlers.
This requires a complete HPUB copy, a single reserved header, no reply
subject and a tracked payload of at least 16 bytes. An unresolved reservation
can reach the recipient unchanged. Existing trace headers are never patched
by this NATS path. Plaintext NATS and OpenSSL need no reservation.

### Kafka RecordBatch v2

```sh
BROKER_CONCURRENT=1 KAFKA_BATCH=1 OFFLINE=1 sh experiments/runtime-matrix/broker-app/run.sh kafka
BROKER_CONCURRENT=1 KAFKA_BATCH=1 BROKER_TLS=1 OFFLINE=1 sh experiments/runtime-matrix/broker-app/run.sh kafka
```

Both handlers use the same topic and partition. Each has a distinct body
length. The verifier checks a batch count of two, both delivery offsets and
each producer's parent across two consumer reads. The Linux ARM64 glibc
transport rewrites up to eight records in one uncompressed, headerless,
single-partition batch fitting in 4096 bytes including expansion. It preserves
keys and deltas, recomputes lengths and CRC32C and uses one broker response
for all records. The decoder reads up to 1024 records in the first batch of
the first partition. Compressed batches are decode-only.

For separate frames, the transport accepts up to eight complete publications
in a write, reserving 128 bytes per expansion. AMQP requires empty properties
and a single body frame. An unsupported frame or a missing allocation owner
leaves the write unchanged. Alternative allocators, inlined copies and
consumer-group rebalancing remain unverified.
