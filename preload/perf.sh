#!/bin/sh
# Run after preload/run.sh. Never change host permissions or kernel policy.
set -eu
cd "$(dirname "$0")/.."
umask 077
out="$PWD/target/sessions/$(date -u +%Y%m%dT%H%M%SZ)-$$"
mkdir -p "$out"
echo "$out"
image=${PERF_IMAGE:-rust-agent-perf:local}
if [ -z "${PERF_IMAGE:-}" ]; then
    docker build --platform linux/amd64 -t "$image" - < preload/Dockerfile.perf
fi
docker run --rm --platform linux/amd64 --network none --cap-add=PERFMON --read-only --tmpfs /tmp \
    -v rust-agent-target:/target:ro -v "$PWD:/src:ro" -w /src -v "$out:/sessions" \
    "$image" sh -ec 'umask 077; perf version; python3 -u preload/bench.py /sessions'
