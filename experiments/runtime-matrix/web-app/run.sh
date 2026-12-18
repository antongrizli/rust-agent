#!/bin/sh
set -eu
cd "$(dirname "$0")/../../.."
. ./docker-platform.sh
offline=${OFFLINE:-0}
network=""
if [ "$offline" = 1 ]; then network="--network none"; fi
docker run --rm --platform "$platform" $network \
    -v "$PWD/experiments/runtime-matrix/web-app":/app:ro -w /app \
    -v "$target_volume":/target -v rust-agent-registry:/usr/local/cargo/registry \
    -e CARGO_TARGET_DIR=/target/runtime-matrix "$image" sh -ec '
    if [ "$1" = 1 ]; then set -- --offline; else set --; fi
    cargo build -j 3 --locked --release "$@"
' sh "$offline"
docker run --rm --platform "$platform" -e WEB_TLS="${WEB_TLS:-0}" --network none \
    -v "$PWD/experiments/runtime-matrix":/matrix:ro -w /matrix/web-app \
    -v "$PWD/compatibility:/evidence:ro" -e MATRIX_EVIDENCE="${MATRIX_EVIDENCE:-0}" \
    -v "$PWD/target/linux-$arch":/bin_agent:ro -v "$target_volume":/target:ro \
    "$image" sh -ec '
cp /target/runtime-matrix/release/web-app /tmp/web-app
strip /tmp/web-app
sha256sum /tmp/web-app >/tmp/sha
if [ "$#" = 0 ]; then set -- warp rocket salvo poem tide; fi
if [ "$WEB_TLS" = 1 ]; then
    openssl req -x509 -newkey rsa:2048 -nodes -days 1 -subj /CN=localhost -addext subjectAltName=IP:127.0.0.1 -keyout /tmp/web.key -out /tmp/web.crt 2>/dev/null
    cat /tmp/web.crt >>/etc/ssl/certs/ca-certificates.crt
fi
rc=0
for server do
 for client in isahc surf; do
    echo "Testing $server $client"
    : > /tmp/web-app.spans.jsonl
    rm -f /tmp/ready
    python3 -B proxy.py &
    proxy=$!
    for _ in $(seq 1 100); do [ ! -f /tmp/ready ] || break; sleep 0.02; done
    timeout 15 env RUST_AGENT_LOCK_WAIT_MS=0 RUST_AGENT_LONG_POLL_MS=0 RUST_AGENT_BIN_DIR=/bin_agent RUST_AGENT_CAPTURE_PLAIN_HTTP=1 \
        /bin_agent/rust-agent-run --service web-app --inject-w3c --exporter jsonl \
        --spans-out /tmp/web-app.spans.jsonl --meta-out /tmp/web-app.meta.json \
        -- /tmp/web-app "$server" "$client" && {
            if [ "$MATRIX_EVIDENCE" = 1 ]; then python3 /evidence/record.py web-app "$server-$client"; fi
            python3 -B check.py "$server" "$client"
        } || rc=1
    wait "$proxy" || rc=1
 done
done
sha256sum -c /tmp/sha
exit "$rc"
' sh "$@"
