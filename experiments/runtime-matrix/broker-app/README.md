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

The TLS matrix builds the client using the optional
[Cargo overrides](../../../scripts/broker-build/README.md). Two tasks use
ordinary `publish` and `publish_with_headers` calls through a shared client.
One supplies an unrelated application header and verifies its original value.
The agent generates one traceparent for each publication before the IO worker
encrypts the write. No X-Agent-Pad reservation is needed with this build.
The legacy fixed-size reservation still works for previously built binaries.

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
for all records. The decoder reads up to 64 batches and 1024 records in the first
partition of the first topic, with a 64 KiB decompression limit per batch.

```sh
OFFLINE=1 sh experiments/runtime-matrix/run-compressed.sh
```

This separate matrix enables the Cargo overrides for FutureProducer::send
and runs gzip, Snappy, LZ4 and Zstandard against Apache Kafka with TLS.
Set BROKER_TLS=0 to use plaintext. The verifier checks the actual codec
and record count reported for every delivery. The consumer checks that a
custom header survives. The build adapter inserts W3C before compression.
The socket-only injector passes compressed frames through unchanged.

For separate frames, the transport accepts up to eight complete publications
in a write, reserving 128 bytes per expansion. AMQP requires empty properties
and a single body frame. An unsupported frame or a missing allocation owner
leaves the write unchanged. Alternative allocators, inlined copies and
consumer-group rebalancing remain unverified.
