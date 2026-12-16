#!/bin/sh
set -eu
cd "$(dirname "$0")"
for codec in gzip snappy lz4 zstd; do
    echo "Checking Kafka RecordBatch v2 with $codec"
    KAFKA_CODEC=$codec KAFKA_BATCH=1 BROKER_CONCURRENT=1 BROKER_TLS=${BROKER_TLS:-1} \
        sh broker-app/run.sh kafka
done
echo COMPRESSED_KAFKA_OK
