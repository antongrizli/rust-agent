# Connections in a prebuilt application

Launch from project root via `sh experiments/run.sh`. Inside process A, connections.py works only with librust_agent.so. Python launches a test client and dependency B, verifies HTTP responses, number of calls to B, and SHA-256 of A. No HTTP proxy is used in this experiment. External container network is disabled.

Linux amd64, glibc. The library records successful accept4 and connect attempts, including non-blocking ones. Output to stderr is synchronous and intended for small-scale testing. Counters apply to the entire process and may include other protocols.

## HTTP span on local test setup

Test includes the mode `RUST_AGENT_FIXTURE_HTTP=1`. For IPv4 neighbor 127.0.0.1, the agent detects the start of the request and the first 13 bytes of the HTTP/1.1 response with a final status code 200–599. A separate JSON line is printed to stderr for each completed operation. The test prints an example entry with status code 429.

| Field | Source and boundaries |
|---|---|
| `http.request.method`, `name` | GET, POST, PUT, DELETE, HEAD, OPTIONS or PATCH. For an unknown method, skip the attribute; operation name — HTTP |
| `url.path` | Allowed: /orders/, /stock/, /price/ with numeric ID in range of u64 and /missing. Other paths and incomplete values are skipped. Query, headers, and body do not appear in the record |
| `server.address`, `server.port` | For SERVER, local socket address of the receiving endpoint A; for CLIENT, destination address B. In the test setup, they match the HTTP service addresses. Virtual hosts and proxies require a different source |

The start time `start_unix_ns` corresponds to the first successful transmission of a request portion over the socket (read on the server, write on the client). The monotonically increasing duration `duration_ns` ends upon detection of the code and the following space. Client connection before the first write, remaining headers, and the response body exceed the measurement boundaries.

In the first operation fragment, the [general context module](../trace-context/src/lib.rs) generates a random `span_id`. When all request headers are available, the SERVER inherits the verified external context and stores the local ID. For the CLIENT, 4xx errors and both 5xx error types are recorded as ERROR with a string `error.type`. For all other responses, the status is UNSET. The service name is fixed for the test setup. If random IDs are unavailable, the record is skipped.

## Incoming W3C Trace Context

For SERVER on allowed paths, the handler checks one `traceparent` version 00 within the first 4096 bytes of the request, including the request line and the trailing headers empty line. The state stores numeric IDs and flags. Upon correct value, SERVER inherits trace ID and the sampled bit. The incoming parent-id is placed into parent_span_id. Even when sampled=0, a local record is created. In the absence of context, duplicate, error, unsupported version, or limit exceeded, a new root is started with trace_flags=1. Support for tracestate and future versions is not included in this experiment.

The test checks context reset on a single keep-alive connection, two parallel requests with the same path and trace ID, as well as requests with different paths and trace IDs. In the first case, a set of two parent spans is compared, while in the second case, exact path-level parent matching is verified. On three builds, 84 SERVERs were observed, of which 45 had a removed parent, and 156 CLIENTs. Separate checks were performed for corrupted IDs, duplicate headers, string splitting, and false traceparent in the body. The PRIVATE marker from query, header, and body is absent in the output.

## How to verify the SERVER → CLIENT link

Service A responds with a pair of statuses obtained from stock and price. For two parallel GET /orders/0 requests, the external client sets the same trace ID and different parent IDs. Service B waits for all four requests and responds with different statuses within each branch. The external client learns from response A which two calls correspond to a specific input. Only the test sees this pair. The order of request arrival at B may vary.

Trace recovery restores the expected SERVER span ID from the incoming parent ID and matches it against the parent_span_id of each CLIENT. Statuses serve as labels only in the verification scenario. In a regular scenario, all response pairs are identical. Swapping two branches between parents preserves observed methods, paths, and statuses. Time also allows both swaps under complete interval overlap. Even for two parents, there are four possible distributions of two stock and two price values, if each handler invoked both dependencies once.

For release, stripped and prefer-dynamic builds, with four CLIENT labels, no linkage and zero erroneous assignments. Across all 156 A → B calls on the main test setup, traceparent is absent. CLIENT remains in a separate trace. The output is limited by the network events available to the agent. [Explicit control](../context-lab/README.md) verifies that with context in the handler, a reliable trace tree can be obtained.

For autonomous implementation, two independent requirements remain. A verifiable context transfer is needed from the executing future handler to a specific client operation, including offloading work to another task. For continuing the trace on B, additional access to the request prior to outgoing header formation is required. The current observer sees a successful socket write only after transmission has occurred.

Experiment limitations — descriptors 0–1023, Linux SO_COOKIE, sequential exchanges without pipelining, one final status line per exchange. Switching direction of transmission serves as a signal to start the next exchange. The model is inapplicable for TLS and HTTP/2 when intermediate responses, simultaneous send and read operations occur. Under contention for a slot, an agent may miss an event. A separate connection SERVER → CLIENT remains open.

## Connection counters

| Incoming GET | Client mode | accept4 | connect | GET on B |
|---|---|---|---|---|
| 0 | simple | 0 | 0 | 0 |
| 1 | keep-alive | 1 | 2 | 2 |
| 5 | keep-alive | 1 | 2 | 10 |
| 5 | new connection per request | 5 | 2 | 10 |

Same result for release, stripped, and prefer-dynamic. Exact number of connections to B depends on the pool behavior, so the test for a series of requests verifies the fact of connection reuse. Regular release uses BIND_NOW, and the list of dynamic imports alone does not measure function calls.

Connection opening sequence does not allow reconstruction of HTTP request boundaries. For W3C, per-HTTP-message observation and client-to-server future binding are still needed. Phase 0.3 is open.

## Closure before receiving status

[Test of disconnections](../observer/disconnect.py) checks for nine unique spans on each of three builds. If the dependency interrupts the status line, CLIENT terminates with `outcome=failure`, `error.type=unexpected_eof`, and `status=ERROR`. EOF on the server allows sending a response in the reverse direction.

A successful close during an active request without recognized status yields `outcome=dropped` without an HTTP code. Upon client disconnection during waiting for two dependencies, the test observes three such entries. The reason for the close is unknown. The next request terminates with three 200 responses without carrying over the previous context.
