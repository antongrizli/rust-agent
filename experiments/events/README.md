# Visibility of log and tracing events from the loaded library

Start from the project root via `sh experiments/run.sh`. The final check launches five processes on Linux amd64. The receiver logs only event categories and span names. The bodies and field values are not read.

The control application includes the original service via include! and emits application_control signals. In the first configuration, the receiver is called directly before the service starts. In the second configuration, the same program is launched as a separate cdylib. In both cases, the receiver emits its own observer_control. Separately, three original artifacts are verified without modifying their source code and with SHA-256 checks.

| Startup | Receiver signals | Application signals | HTTP diagnostics |
|---|---|---|---|
| Control, direct call | both | both | axum::serve, hyper_util::client::legacy, reqwest::connect, reqwest::retry |
| Same control, LD_PRELOAD | both | 0 out of 2 | missing |
| Release, stripped, prefer-dynamic via LD_PRELOAD | both in each | control events in sources missing | missing |

In the control run, no ready HTTP span tree was observed. The prefer-dynamic variant includes libstd, but log and tracing-core remain as separate copies. Registration of global handlers in cdylib serves local copies of these libraries. The hypothesis about accessing application diagnostics through public registration functions from LD_PRELOAD is rejected for verified builds. Automatic W3C propagation within A remains open.
