#!/bin/sh
# Stop and remove local Jaeger container.
set -eu
cd "$(dirname "$0")"
docker compose down
