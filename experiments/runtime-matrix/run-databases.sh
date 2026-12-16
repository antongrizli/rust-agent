#!/bin/sh
set -eu
cd "$(dirname "$0")"
for app in mysql mongo scylla clickhouse; do
    sh "$app-app/run.sh"
    if [ "$app" = scylla ]; then SCYLLA_SHARED=1 sh scylla-app/run.sh; fi
done
echo DATABASE_COVERAGE_OK
