#!/bin/sh
set -eu
cd "$(dirname "$0")"
BROKER_AUTO=0 sh broker-app/run.sh
BROKER_AUTO=1 sh broker-app/run.sh
WEB_TLS=0 sh web-app/run.sh
WEB_TLS=1 sh web-app/run.sh
echo WEB_BROKERS_OK
