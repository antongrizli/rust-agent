#!/bin/sh
set -eu
cd "$(dirname "$0")/../.."
. ./docker-platform.sh
app=$1
unset MATRIX_PASSWORD
case "$app" in mqtt-app|tds-app) ;; *) exit 2;; esac
set --
if [ "${OFFLINE:-0}" = 1 ]; then set -- --network none; fi
docker run --rm --platform "$platform" "$@" -v "$PWD/experiments/runtime-matrix":/matrix:ro -w "/matrix/$app" \
    -v "$target_volume":/target -v rust-agent-registry:/usr/local/cargo/registry -e CARGO_TARGET_DIR=/target/runtime-matrix \
    -e CARGO_NET_OFFLINE="${OFFLINE:-0}" "$image" sh -ec '
    if [ "$CARGO_NET_OFFLINE" = 1 ]; then set -- --offline; fi
    unset CARGO_NET_OFFLINE
    cargo build --locked --release "$@"'
network=none
if [ "$app" = mqtt-app ]; then
    db=$(docker run --rm -d --network none eclipse-mosquitto:2)
    trap 'docker rm -f "$db" >/dev/null' EXIT
    network="container:$db"
elif [ "${ACCEPT_EULA:-}" = Y ]; then
    export MATRIX_PASSWORD="SECRET_!aA9$(openssl rand -hex 14)"
    export MSSQL_SA_PASSWORD="$MATRIX_PASSWORD"
    db=$(docker run --platform linux/amd64 --network none -d -e ACCEPT_EULA=Y \
        -e MSSQL_PID=Developer -e MSSQL_SA_PASSWORD mcr.microsoft.com/mssql/server:2022-latest)
    trap 'docker rm -f "$db" >/dev/null' EXIT
    network="container:$db"
    for i in $(seq 1 120); do
        docker exec "$db" sh -c 'SQLCMDPASSWORD="$MSSQL_SA_PASSWORD" /opt/mssql-tools18/bin/sqlcmd -l 2 -C -U sa -S 127.0.0.1 -Q "SELECT 1"' >/dev/null 2>&1 && break
        if [ "$i" = 120 ] || [ "$(docker inspect -f '{{.State.Running}}' "$db")" != true ]; then
            docker logs --tail 12 "$db"; exit 1
        fi
        sleep 1
    done
fi
docker run --rm --platform "$platform" --network "$network" -e MARS="${MARS:-0}" -e MATRIX_PASSWORD -e DATA_TLS="${DATA_TLS:-0}" -e APP="$app" \
    -v "$PWD/experiments/runtime-matrix":/matrix:ro -w /matrix \
    -v "$PWD/compatibility:/evidence:ro" -e MATRIX_EVIDENCE="${MATRIX_EVIDENCE:-0}" \
    -v "$PWD/target/linux-$arch":/bin_agent:ro -v "$target_volume":/target:ro \
    "$image" sh -ec '
    if [ "$DATA_TLS" = 1 ] && [ "$APP" = mqtt-app ]; then set -- 1883; . /matrix/tls_listener.sh; fi
    cp "/target/runtime-matrix/release/$APP" /tmp/client
    strip /tmp/client
    sha256sum /tmp/client >/tmp/sha
    if [ "$APP" = tds-app ] && [ -z "${MATRIX_PASSWORD:-}" ]; then
        python3 -B tds-app/server.py &
        pid=$!
        for i in $(seq 1 100); do [ ! -f /tmp/ready ] || break; sleep 0.02; done
    fi
    timeout 20 env RUST_AGENT_LONG_POLL_MS=0 RUST_AGENT_LOCK_WAIT_MS=0 RUST_AGENT_BIN_DIR=/bin_agent RUST_AGENT_CAPTURE_PLAIN_HTTP=1 \
        /bin_agent/rust-agent-run --inject-w3c --service "$APP" --exporter jsonl \
        --spans-out "/tmp/$APP.spans.jsonl" --meta-out "/tmp/$APP.meta.json" -- /tmp/client
    if [ -n "${pid:-}" ]; then wait "$pid"; fi
    sha256sum -c /tmp/sha
    if [ "$MATRIX_EVIDENCE" = 1 ]; then python3 /evidence/record.py "$APP" default /tmp/client; fi
    python3 -B verify_data.py "$APP"
'
