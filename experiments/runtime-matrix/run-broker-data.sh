#!/bin/sh
set -eu
cd "$(dirname "$0")"
for tls in 0 1; do
    BROKER_CONCURRENT=1 BROKER_TLS=$tls sh broker-app/run.sh
    BROKER_CONCURRENT=1 BROKER_TLS=$tls KAFKA_BATCH=1 sh broker-app/run.sh kafka
    DATA_TLS=$tls sh run-data.sh mqtt-app
done
BROKER_CONCURRENT=1 BROKER_TLS=1 NATS_OPENSSL=1 sh broker-app/run.sh nats
ACCEPT_EULA= MARS=0 sh run-data.sh tds-app
if [ "${ACCEPT_EULA:-}" = Y ]; then
    MARS=0 sh run-data.sh tds-app
    MARS=1 sh run-data.sh tds-app
fi
echo BROKER_DATA_OK
