#!/bin/sh
set -eu
cd "$(dirname "$0")/../../.."
. ./docker-platform.sh
offline=${OFFLINE:-0}
case "${KAFKA_CODEC:-none}" in
    none) ;;
    gzip|snappy|lz4|zstd) test "${KAFKA_BATCH:-0}" = 1 ;;
    *) exit 2 ;;
esac
binary=${BROKER_BINARY:-}
symbols=${RUST_AGENT_BROKER_SYMBOLS:-}
if [ -n "$symbols" ]; then test -f "$symbols"; fi
if [ -n "$binary" ]; then
    test -f "$binary"
else
    network=""
    if [ "$offline" = 1 ]; then network="--network none"; fi
    docker run --rm --platform "$platform" $network \
        -v "$PWD/experiments/runtime-matrix/broker-app":/app:ro -w /app \
        -v "$target_volume":/target -v rust-agent-registry:/usr/local/cargo/registry \
        -e CARGO_TARGET_DIR=/target/runtime-matrix "$image" sh -ec '
        if [ "$1" = 1 ]; then set -- --offline; else set --; fi
        cargo build -j 3 --locked --release "$@"
    ' sh "$offline"
fi
if [ "$#" = 0 ]; then set -- kafka rabbitmq nats; fi
for mode in "$@"; do
    backend=$mode
    if [ "$mode" = kafka ]; then backend=${KAFKA_BACKEND:-apache}; fi
    case "$backend" in
        apache) set -- --hostname localhost -e KAFKA_NODE_ID=1 \
            -e KAFKA_PROCESS_ROLES=broker,controller \
            -e KAFKA_CONTROLLER_QUORUM_VOTERS=1@127.0.0.1:9093 \
            -e KAFKA_LISTENERS=PLAINTEXT://127.0.0.1:9092,EDGE://127.0.0.1:9094,CONTROLLER://127.0.0.1:9093 \
            -e KAFKA_CONTROLLER_LISTENER_NAMES=CONTROLLER \
            -e KAFKA_LISTENER_SECURITY_PROTOCOL_MAP=EDGE:PLAINTEXT,CONTROLLER:PLAINTEXT,PLAINTEXT:PLAINTEXT \
            -e KAFKA_OFFSETS_TOPIC_REPLICATION_FACTOR=1 \
            -e KAFKA_ADVERTISED_LISTENERS=PLAINTEXT://127.0.0.1:9092,EDGE://127.0.0.1:9095 apache/kafka:3.9.1 ;;
        redpanda) set -- docker.redpanda.com/redpandadata/redpanda:v23.3.10 redpanda start --smp 1 --memory 512M --reserve-memory 0M --overprovisioned --check=false --kafka-addr 127.0.0.1:9092 --advertise-kafka-addr 127.0.0.1:9092 ;;
        rabbitmq) set -- --hostname localhost -e RABBITMQ_NODENAME=rabbit@localhost rabbitmq:4-alpine ;;
        nats) set -- nats:2-alpine -js ;;
        *) exit 2 ;;
    esac
    db=$(docker run -d --rm --platform "${BROKER_PLATFORM:-$platform}" --network none "$@")
    trap 'docker rm -f "$db" >/dev/null' EXIT
    for i in $(seq 1 50); do
        case "$backend" in
            apache) docker logs "$db" 2>&1 | grep -q 'Kafka Server started' && break ;;
            redpanda) docker exec "$db" rpk topic create orders.events --brokers 127.0.0.1:9092 >/dev/null 2>&1 && break ;;
            rabbitmq) docker logs "$db" 2>&1 | grep -q 'Server startup complete' && break ;;
            nats) docker logs "$db" 2>&1 | grep -q 'Server is ready' && break ;;
        esac
        if [ "$i" = 50 ]; then docker logs --tail 10 "$db"; exit 1; fi
        sleep 1
    done
    if [ "$backend" = apache ]; then
        topics=orders.events
        if [ "${BROKER_CONCURRENT:-0}" = 1 ]; then topics="orders.alpha orders.beta"; fi
        if [ "${KAFKA_BATCH:-0}" = 1 ]; then topics=orders.events; fi
        for topic in $topics; do
        docker exec "$db" /opt/kafka/bin/kafka-topics.sh --bootstrap-server 127.0.0.1:9092 --create --topic "$topic" --partitions 1 --replication-factor 1
        done
    fi
    docker run --rm --platform "$platform" --network "container:$db" \
        -e NATS_OPENSSL="${NATS_OPENSSL:-0}" -e KAFKA_CODEC="${KAFKA_CODEC:-none}" -e KAFKA_BATCH="${KAFKA_BATCH:-0}" -e BROKER_CONCURRENT="${BROKER_CONCURRENT:-0}" -e BROKER_TLS="${BROKER_TLS:-0}" -e BROKER_AUTO="${BROKER_AUTO:-0}" \
        -v "${symbols:-$PWD/experiments/runtime-matrix/broker-app}":/symbols:ro \
        -e RUST_AGENT_BROKER_PORTABLE="${RUST_AGENT_BROKER_PORTABLE:-0}" \
        -e RUST_AGENT_BROKER_SYMBOLS_ONLY="${RUST_AGENT_BROKER_SYMBOLS_ONLY:-0}" \
        -v "${binary:-$PWD/experiments/runtime-matrix/broker-app}":/fixture:ro -e MODE="$mode" -v "$PWD/experiments/runtime-matrix":/matrix:ro -w /matrix/broker-app \
        -v "$PWD/compatibility:/evidence:ro" -e MATRIX_EVIDENCE="${MATRIX_EVIDENCE:-0}" \
        -v "$PWD/target/linux-$arch":/bin_agent:ro -v "$target_volume":/target:ro \
        "$image" sh -ec '
        if [ -f /fixture ]; then
            cp /fixture /tmp/broker-app
            chmod +x /tmp/broker-app
        else
            cp /target/runtime-matrix/release/broker-app /tmp/broker-app
            strip /tmp/broker-app
        fi
        if [ -f /symbols ]; then export RUST_AGENT_BROKER_SYMBOLS=/symbols; fi
        sha256sum /tmp/broker-app > /tmp/sha
        if [ "$BROKER_TLS" = 1 ]; then
            test "$BROKER_CONCURRENT" = 1
            case "$MODE" in nats) set -- 4222;; rabbitmq) set -- 5672;; kafka) set -- 9094;; *) exit 2;; esac
            . /matrix/tls_listener.sh
        fi
        if [ "$MODE" = nats ] && [ "$BROKER_CONCURRENT" = 0 ]; then timeout 15 /tmp/broker-app setup; fi

        timeout 40 env RUST_AGENT_BROKER_W3C=1 RUST_AGENT_LONG_POLL_MS=0 RUST_AGENT_LOCK_WAIT_MS=0 RUST_AGENT_BIN_DIR=/bin_agent RUST_AGENT_CAPTURE_PLAIN_HTTP=1 \
            /bin_agent/rust-agent-run --inject-w3c --service broker-app --exporter jsonl \
            --spans-out /tmp/broker-app.spans.jsonl --meta-out /tmp/broker-app.meta.json \
            -- /tmp/broker-app "$MODE"
        sha256sum -c /tmp/sha
        if [ "$MATRIX_EVIDENCE" = 1 ]; then python3 /evidence/record.py broker-app "$MODE"; fi
        python3 -B check.py "$MODE"
    '
    docker rm -f "$db" >/dev/null
    trap - EXIT
done
