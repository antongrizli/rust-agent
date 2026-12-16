#!/bin/sh
# Use the same binaries for the loopback fixtures and disposable DB services.
set -eu
cd "$(dirname "$0")"
TONIC_AUTO_CONTEXT=1 SQLITE_BLOCKING=0 sh run.sh
TONIC_AUTO_CONTEXT=0 SQLITE_BLOCKING=1 UREQ_SPLIT_STATUS=1 sh run.sh tonic-app sqlite-app ureq-app
SQLITE_REUSE=1 sh run.sh sqlite-app
TONIC_AUTO_CONTEXT=1 sh tonic-app/run-pair.sh
TONIC_AUTO_CONTEXT=0 sh tonic-app/run-pair.sh
REDIS_BLOCKING=0 sh redis-app/run.sh
REDIS_BLOCKING=1 sh redis-app/run.sh
sh pg-app/run.sh
echo LIBRARY_COVERAGE_OK
