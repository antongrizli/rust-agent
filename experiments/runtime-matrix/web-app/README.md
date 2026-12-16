# HTTP keep-alive and TLS matrix

Build the Linux runner and preload sensors, then run from the repository root.

```sh
sh experiments/runtime-matrix/web-app/run.sh
WEB_TLS=1 OFFLINE=1 sh experiments/runtime-matrix/web-app/run.sh
OFFLINE=1 sh experiments/runtime-matrix/web-app/run.sh warp tide
```

Each server (warp 0.4.4, Rocket 0.5.4, Salvo 0.85.0, Poem 3.1.12,
Tide 0.16.0) is paired with isahc 1.8.3 and Surf 2.3.2. Surf uses its
default HTTP backend with isahc 0.9.14. A single stripped binary runs one
server and one client per process. All test traffic stays on loopback in a
disposable container without external networking.

The client sends GET /ok and GET /fail with an authorization marker and
no trace header. An independent Python relay accepts exactly one client
connection, closes its listener and forwards bytes to a single upstream
connection. It checks that both requests contain a traceparent. The JSONL
verifier requires distinct trace IDs, exactly two CLIENT → SERVER pairs,
HTTP 200 and 503, and ERROR on both sides of the 503. It rejects secret
markers. The harness disables long-poll and lock-wait reporting to keep the
expected protocol span count deterministic.

WEB_TLS=1 uses a disposable, verified certificate for 127.0.0.1 in the
test container. TLS ends on the relay. The framework receives plaintext
HTTP/1.1. This covers actual client TLS and reverse-proxy deployments.
Native framework TLS termination and HTTP/2 require separate scenarios.
