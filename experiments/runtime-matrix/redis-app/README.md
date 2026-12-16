# Redis GET

Run `sh run.sh`, then `OFFLINE=1 sh run.sh` with the Docker images and
Cargo registry cached. Run verifier tests with `python3 -m unittest test_check.py`
from this directory.

Tested on Linux arm64 with Redis 7 Alpine and redis-rs 0.29.5 (RESP2, no TLS,
CLIENT SETINFO disabled). Rust dependencies are linked into a stripped release
binary with dynamic glibc. The app shares only the disposable Redis container's
loopback network. Redis publishes no host port.

Three independent HTTP requests reuse one synchronous Redis connection inside
a Tokio task. The app checks the returned value, nil and WRONGTYPE. The verifier
requires one CLIENT → SERVER → GET chain per request. Keys are deliberately
public because the decoder exports them. Values must stay private.

Set REDIS_BLOCKING=1 to switch the accepted socket to blocking mode and run
the same checks outside a spawned Tokio task. Both modes use a single Redis
connection across three requests.
