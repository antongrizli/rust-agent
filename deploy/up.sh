#!/bin/sh
# Start local Jaeger OTLP trace viewer on http://localhost:16686 (OTLP HTTP on :4318).
set -eu
cd "$(dirname "$0")"
docker compose up -d
for i in $(seq 1 30); do
    if curl -sf http://127.0.0.1:16686/api/services >/dev/null 2>&1; then
        echo "Jaeger UI ready at http://localhost:16686 (OTLP HTTP at http://127.0.0.1:4318/v1/traces)"
        exit 0
    fi
    sleep 0.5
done
echo "Jaeger did not become ready in time" >&2
exit 1
