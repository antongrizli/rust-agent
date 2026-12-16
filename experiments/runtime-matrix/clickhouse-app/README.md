# ClickHouse HTTP regression

Run `sh experiments/runtime-matrix/clickhouse-app/run.sh` from the repository
root with the Linux agent built. A disposable ClickHouse 25.8 container
shares loopback with the stripped client. The /analytics handler issues
a parameterized SELECT and a failing numeric conversion. The verifier
requires two ClickHouse CLIENT children, HTTP 200 and 400 respectively,
ERROR with error.type 400 for the conversion, and no secret literals.
