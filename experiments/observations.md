# Testing the limits of HTTP monitoring

Start from the project root via `sh experiments/run.sh`. The second check of each build prints JSON with observations from the external client and dependencies. Only synthetic data from the test setup is used.

In two parallel GET /orders/42 with the same trace ID and different parent ID. Service B waits on a barrier until all four calls are made before returning the first response. On regular, stripped, and prefer-dynamic builds, each run resulted in two /stock/42 (200) and two /price/42 (503). Each response from A had status 200. In all 12 calls, traceparent was absent. This test evaluates application behavior with a diagnostic load marker.

| Source | Observed | Limitation |
|---|---|---|
| External client | Passed context, status A, Content-Type, Content-Length, time to receive headers | Includes transport and client waiting |
| B | Method, path, HTTP/1.1, Host, name of Accept, neighbor's address and port, sent status | Status on side B does not prove reception of response by application A |
| Inside A, potentially Axum | Request, MatchedPath after routing, Response | Agent access to these objects is not confirmed |
| Inside A, potentially Reqwest | Request before execute, future result, status, address, errors and cancellation | Parent operation must be preserved between future polls |

In a regular build, nm -C revealed 9 text symbols with the prefix axum::, 12 reqwest::, and 23 hyper:: (names only, starting with these prefixes, type t/T). The stripped table is missing. Such local names are not dynamic imports.

The order number is the same for both inputs. Two possible distributions /stock and two distributions /price yield four valid trees based on these observations. The acceptance condition for a future agent is to pass a unique CLIENT ID on each branch and link it to the correct SERVER through the handler context. Validate the correct linkage via separate runs with different order numbers. Time and port for parent selection are inadequate.

API sources — [Axum MatchedPath](https://docs.rs/axum/latest/axum/extract/struct.MatchedPath.html), [Reqwest execute](https://docs.rs/reqwest/latest/reqwest/struct.Client.html#method.execute), [Reqwest Response](https://docs.rs/reqwest/latest/reqwest/struct.Response.html).
