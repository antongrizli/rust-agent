# Broker delivery matrix

Build sensor-probe, the Linux runner and the tls-preload and tokio-corr sensors first.
Run from the repository root. Set `RUST_AGENT_ARCH=amd64` for Linux x86_64
or `RUST_AGENT_ARCH=arm64` for AArch64 during both agent build and test.
`BROKER_PLATFORM` optionally selects an independent Docker platform for the
server, for example `linux/arm64` when testing an emulated x86_64 client.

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
| async-nats 0.47 | NATS 2 JetStream | Push consumer with a 500 ms ack deadline and max_deliver=2 |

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
`libcql_copy.so` is built by `sh sensors/capture/tokio-corr/build.sh`.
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
with native-tls. NATS uses async-nats 0.47 with rustls in TLS-first mode.
Set `NATS_OPENSSL=1` for the separate native-tls wire test.

### Static rustls and NATS

The matrix uses ordinary Cargo release builds with symbols stripped. Set
`BROKER_BINARY=/absolute/path/to/broker-app` to skip Cargo and reuse the same
prebuilt fixture across runs. Its read-only mount is copied without stripping.
The harness checks SHA-256 before and after each run.

To test an existing stripped broker-app fixture without running Cargo:

```sh
export BROKER_BINARY=/absolute/path/to/broker-app
BROKER_CONCURRENT=1 BROKER_TLS=1 sh experiments/runtime-matrix/broker-app/run.sh nats
sh experiments/runtime-matrix/run-compressed.sh
```

For a supported Linux AArch64 or x86_64 glibc application, launch with
`RUST_AGENT_BROKER_W3C=1 rust-agent-run --inject-w3c -- ./application`.
With broker propagation enabled, sensor-probe resolves the client rustls
PlaintextSink methods, CommonState receive method, Tokio poll methods and
librdkafka functions by ELF symbol name. The agent checks the method table
and verifies that the entry instructions it needs to move are relocatable.
No SDK or Cargo wrapper is required.

For stripped binaries, install the matching debug file under the standard
`/usr/lib/debug/.build-id/xx/yyyy.debug` path or point
`RUST_AGENT_BROKER_SYMBOLS` to a trusted separate debug file or unstripped
copy from the same link. The probe checks architecture and GNU Build ID.
An explicit mismatch rejects the probe. A build ID identifies the build
and does not authenticate a symbol file.

Without usable symbols, the older release-specific profiles remain a fallback.
Inlining, missing functions, incompatible Rust ABI or unsupported function
entries can prevent instrumentation. The symbol path does not guarantee
compatibility with arbitrary future ABIs.

### Reproduce the symbol-only matrix

```sh
export BROKER_BINARY=/absolute/path/to/broker-app
export RUST_AGENT_BROKER_SYMBOLS=/absolute/path/to/broker-app.debug
sh experiments/runtime-matrix/run-broker-symbols.sh
```

Omit the second variable if the executable retains its function symbols.
The script requires a prebuilt fixture and sets `RUST_AGENT_BROKER_SYMBOLS_ONLY=1`
for validation. This diagnostic mode skips the probe's signature scan,
legacy broker profiles, Tokio instruction matching, optional waker hooks
and low-level rustls crypto capture. Leave it unset for normal applications.
The symbol path captures NATS plaintext at the writer and receiver.

| Linux client | Rust | rustls | librdkafka | Symbols | TLS results |
| --- | --- | --- | --- | --- | --- |
| ARM64 | 1.99.0 | 0.23.43 | 2.12.1 | separate debug file | NATS and four Kafka codecs |
| ARM64 | 1.100.1 | 0.23.49 | 2.16.0 | unstripped copy | NATS and four Kafka codecs |
| x86_64 emulated | 1.100.1 | 0.23.49 | 2.16.0 | unstripped copy | NATS and four Kafka codecs |

All three runs used stripped clients and ARM64 brokers. The second version
set used a separate fixture with the same source and dependencies pinned by
`cargo update -p rustls --precise 0.23.43` and
`cargo update -p rdkafka-sys --precise 4.10.0` before the ordinary release
build. The matrix runs the frozen executables unchanged.

Two tasks use ordinary `publish` and `publish_with_headers` calls through a shared client.
Both publish identical three-byte bodies in the TLS fixture.
One supplies an unrelated application header and verifies its original value.
The agent generates one traceparent for each publication before the IO worker
encrypts the write. No X-Agent-Pad reservation is needed. The sensor accepts
up to eight complete PUB/HPUB commands without reply subjects in at most 16
slices, with 4096 bytes including expansion. It skips writes with unknown
owners, an existing traceparent or insufficient rustls buffer capacity.
The copy tracker supports nonempty bodies. Short writes continue from the
accepted offset with the same trace IDs. A stall after a partial write returns
an I/O error to avoid replaying the PUB prefix. On x86_64 the agent captures
HMSG at rustls plaintext delivery because AES-NI may expose only a prefix.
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

This matrix exercises FutureProducer::send with gzip, Snappy, LZ4 and Zstandard against Apache Kafka with TLS.
Set BROKER_TLS=0 to use plaintext. The verifier checks the actual codec
and record count reported for every delivery. The consumer checks that a
custom header survives. The agent adds W3C in the librdkafka message constructor before compression.
The socket-only injector passes compressed frames through unchanged.
After successful delivery, the fixture also forces an invalid partition.
It checks that librdkafka returns the original custom header without an
agent-generated traceparent. The hook rolls back only headers it inserted.

For separate frames, the transport accepts up to eight complete publications
in a write, reserving 128 bytes per expansion. AMQP requires empty properties
and a single body frame. An unsupported frame or a missing allocation owner
leaves the write unchanged. Alternative allocators, inlined copies and
consumer-group rebalancing remain unverified.

## Stripped clients without symbol files

Use the prebuilt release clients from the version matrix above. All three
passed the concurrent NATS test and the four Kafka TLS tests with this command.

```sh
BROKER_BINARY=/absolute/path/to/stripped/broker-app RUST_AGENT_ARCH=arm64 \
  sh experiments/runtime-matrix/run-broker-portable.sh
```

The script rejects debug sections and .symtab, clears symbol overrides and
checks SHA-256 after each run. Only the agent needs building. For a normal
launch enable `--inject-w3c`, `RUST_AGENT_BROKER_W3C=1` and
`RUST_AGENT_BROKER_PORTABLE=1`. This mode disables instruction scanning,
the legacy Tokio fallback and general rustls crypto hooks for this process.

The Linux glibc sensors require visible copies, modern Tokio tables and
ELF unwind boundaries. The NATS writer requires a unique three-method
table adjacent to the tokio-rustls source location. This layout is compiler
dependent. Remapped paths, LTO or removed unwind information can prevent
discovery. Delivery detection observes complete HMSG copies with a trace
header and no reply subject. Split copies may be missed and repeated copies
can produce duplicate events.

Kafka TLS uses the librdkafka broker thread name and a five-second window
of up to 16 copy fingerprints. Matching uses length and a 64-bit hash.
Missing or ambiguous matches leave the batch unchanged. This is best effort
when copies are invisible or payloads are reused. Produce versions 3–11
with one topic, one partition and up to eight records are supported.
The request, expanded records and rewritten request must each fit in 4096
bytes. Fragmented writes are buffered per SSL connection until a complete
request arrives. Closing an incomplete connection discards its pending bytes.
