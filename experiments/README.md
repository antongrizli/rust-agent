# Checking agent loading

[Sensor guide and instructions for adding a decoder](../sensors/README.md)

[Runtime matrix](runtime-matrix/) participates in fast regression. [Pair](pair/) serves as the HTTP and QUIC test setup. [Tokio preload](tokio-preload/) and [launch preload](launch-preload/) are retained for continued experimentation. For other directories, readiness status should be confirmed via local reports. Absence in the release build does not imply the experiment is complete.

## Additional experiment with HTTP_PROXY

The latest check for each artifact compares two runs with the same probe.so. Without HTTP_PROXY, receiver B sees two requests without context. With HTTP_PROXY, two concurrent incoming requests trigger four calls through the local test setup intermediary. In each of the three builds, Reqwest 0.13.5 accepted the configuration. For 12 out of 12 relays, B confirmed exact path and traceparent matches with the intermediary record. SHA-256 of each binary was preserved.

CLIENT records belong to fixture-relay. Time is measured from the start of its invocation B to receipt of headers. Since the application does not transmit W3C, each delivery starts an independent trace. The incoming parent remains unknown. Automatic linkage within A is still open.

This is an isolated experience for two fixed HTTP GET requests on loopback with empty response bodies. The handler accepts only the specified address B and paths /stock/42 and /price/42 without W3C. HTTPS, arbitrary headers and bodies, timeouts, and transport errors outside the experience. The probe.so library still reports only on load.

## Control runs without proxy

From the project root execute `sh experiments/run.sh`. A Docker container with support for linux/arm64 is required. The first run downloads the image and dependencies. Test requests are executed inside the container with external network disabled. Build cache is saved in volumes rust-agent-target-arm64 and rust-agent-registry.

On December 13, 2026, three pairs of runs were performed on Linux x86_64 within Docker using rustc 1.100.1, Axum 0.8.9, and Reqwest 0.13.5. For each pair, the SHA-256 hash of the binary was preserved. When probe.so was attached, the marker appeared exactly once. In the control run, no markers appeared.

| Artifact | SHA-256 | Additional Rust libraries in DT_NEEDED |
|---|---|---|
| Release | 8c986f2cf6dfd5c5af4e296b8351265dd72258330166d8cfdcb2adc78f275888 | no |
| Strip | 30996f1b99f0d9ee360de127a354497050a15b6bb7a9d9c42d37afc20f923209 | no |
| prefer-dynamic for final crate | e5f7a6b99759ab5f73a9729f1f7836e5294cecab6e2b98f68fb4aadccd20e05c | libstd |

In each run, /orders/42 returned 200 with body `200,503`. The observer received one request each to /stock/42 and /price/42 without traceparent. This is the expected behavior of a diagnostic library that only records load.

In all three files, searching among undefined dynamic symbols by names axum, reqwest, and hyper yielded zero matches. Direct replacement of these imports via a loader for the compiled binaries is not available. Extended comparison of six compilation variants (`debug-bin`, `ordinary`, `lto`, `stripped`, `dynamic`, `static`) and the final APM function availability matrix are provided in [matrix.md](matrix.md).
