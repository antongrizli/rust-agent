#!/bin/sh
# A failed fixture must remain visible in the report and in the exit status.
set -eu
cd "$(dirname "$0")/.."
status=0
python3 compatibility/run.py "$@" || status=$?
python3 compatibility/generate.py
exit "$status"
