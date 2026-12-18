# HTTP/1.1 overhead on Linux ARM64

Run `sh benchmarks/run.sh > run.csv` from the repository root with Docker.
Compare [raw results](results.csv) with the [README medians](../README.md#http-overhead).
The December 19 run used an Apple M2 Pro, Docker Desktop with 10 virtual CPUs,
Alpine 3.25.1, rustc 1.100.1 with -O and the public 0.1.4 bundle.

The same single-threaded [server](../deploy/quickstart/main.rs) is compiled twice
with dynamic and static musl. Each of three rounds runs dynamic baseline,
dynamic preload, static baseline and static_memfd in that order. The launcher
selects the sensor. Its stderr metadata records the actual strategies.
Each instrumented run wrote 10,500 JSONL lines to the container filesystem.

The [client](client.rs) opens one loopback connection per GET, reads through
EOF and checks the response. After 500 warmups it times 10,000 sequential
requests. Throughput divides that count by elapsed wall time. Latencies include
connect and read, with nearest-rank percentiles. Each README cell is the
median of three independent run statistics. The container has no external
network. Startup, OTLP delivery and TLS are excluded. This tiny response
emphasizes per-request costs. Concurrent services and tail latency under
load need separate measurements.
