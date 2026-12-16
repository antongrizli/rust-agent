#!/bin/sh
set -eu
cd "$(dirname "$0")"
. ../../docker-platform.sh
: "${BROKER_BINARY:?Supply an absolute path to a stripped broker-app}"
case "$BROKER_BINARY" in /*) test -f "$BROKER_BINARY" ;; *) exit 2 ;; esac
docker run --rm --network none --platform "$platform" -v "$BROKER_BINARY:/fixture:ro" "$image" sh -ec '
    readelf -SW /fixture > /tmp/sections
    if grep -Eq "[.]symtab|[.]z?debug|[.]gnu_debug" /tmp/sections; then exit 2; fi
    sha256sum /fixture'
unset RUST_AGENT_BROKER_SYMBOLS RUST_AGENT_HOOK_OFFSETS RUST_AGENT_SIGNATURES
export RUST_AGENT_BROKER_PORTABLE=1 RUST_AGENT_BROKER_SYMBOLS_ONLY=0
export BROKER_CONCURRENT=1 BROKER_TLS=1 OFFLINE=1 NATS_OPENSSL=0
sh broker-app/run.sh nats
sh run-compressed.sh
echo BROKER_PORTABLE_OK
