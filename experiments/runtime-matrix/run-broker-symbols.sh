#!/bin/sh
# Accept only previously linked fixtures. Never invoke Cargo or strip.
set -eu
cd "$(dirname "$0")"
: "${BROKER_BINARY:?Supply the absolute path to a prebuilt broker-app}"
case "$BROKER_BINARY" in /*) test -f "$BROKER_BINARY" ;; *) exit 2 ;; esac
export RUST_AGENT_BROKER_SYMBOLS_ONLY=1 BROKER_CONCURRENT=1 BROKER_TLS=1 OFFLINE=1
sh broker-app/run.sh nats
sh run-compressed.sh
echo BROKER_SYMBOLS_OK
