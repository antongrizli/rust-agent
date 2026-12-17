#!/bin/sh
# Run after sensors/capture/preload/run.sh. Never change host permissions or kernel policy.
set -eu
cd "$(dirname "$0")/../../.."
. ./docker-platform.sh
case "${1:-}" in
    --long) requests=60000; hz=499 ;;
    "") requests=6000; hz=99 ;;
    *) echo "Usage: sh sensors/capture/preload/perf.sh [--long]" >&2; exit 2 ;;
esac
umask 077
out="$PWD/target/sessions/$arch-$(date -u +%Y%m%dT%H%M%SZ)-$$"
mkdir -p "$out"
echo "$out"
image=${PERF_IMAGE:-rust-agent-perf:local-$arch}
if [ -z "${PERF_IMAGE:-}" ]; then
    docker build --platform "$platform" -t "$image" - < sensors/capture/preload/Dockerfile.perf
fi
docker run --rm --platform "$platform" --network none --cap-add=PERFMON --read-only --tmpfs /tmp \
    -e PROFILE_REQUESTS="$requests" -e PROFILE_HZ="$hz" \
    -v "${target_volume}":/target:ro -v "$PWD:/src:ro" -w /src -v "$out:/sessions" \
    "$image" sh -ec 'umask 077
        perf version
        python3 -u sensors/capture/preload/bench.py /sessions
        if [ "$PROFILE_REQUESTS" = 60000 ]; then
            python3 -u sensors/capture/preload/flame.py /sessions
        fi'
