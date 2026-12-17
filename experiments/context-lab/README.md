# Hyper HTTP/1.1 and Tokio context

Run `sh experiments/context-lab/run.sh` from the project root with Docker. The test setup explicitly assigns synthetic IDs and headers within a separate application. The check is performed inside the container with access restricted to loopback.

Hyper processes two sequential requests over a single accepted TCP connection. In each handler, two branches join! send requests through Reqwest. The Axum accepting side returns the observed traceparent. In the Linux amd64 run, both handlers and all four branches executed within task 4. The receiving side confirmed four different parent-ids. Specific task numbers may vary.

A regular spawn does not inherit the task_local! value; when explicitly transferring the snapshot, values 1 and 2 are obtained. The scope is cleared after each request. For this model, the server context must be limited to the future of a specific request, and the client ID should be stored separately in each operation. A single task ID cannot distinguish between sequential requests or parallel branches.

Open question from stage 0.3 — access to these boundaries in an already compiled application. The test setup does not attach the agent and does not verify automatic extraction of W3C, HTTP/2, or TLS.

## Parental relationship control

Run the second example, [parentage.rs](examples/parentage.rs), with the same command. It shares the agent's [context](../trace-context/src/lib.rs) and explicitly sets the Tokio scope during request processing. A barrier holds 100 concurrent requests to the same URL. Of those, 50 share a trace ID, and all have distinct remote parent IDs. Each incoming request triggers two operations, one in the current task and another via spawn with an explicit context snapshot.

Before sending the request, Reqwest receives a traceparent from the client operation. B creates its own SERVER and returns its ID. The external client verifies both chains: B.SERVER → A.CLIENT → A.SERVER → original parent ID, preserving trace ID, sampled flag, and ensuring no duplicates. 500 span contexts and 200 links from handlers to B were checked. This is a control test with explicit context propagation within a single application. [Verification on the original binary](../connections/README.md) runs separately.

## Context upon reuse of a connection

[Third example](examples/lifecycle.rs) compares the Tokio task ID and availability of an explicitly provided context when calling Reqwest, establishing a connection, and the first poll_frame of the POST body over HTTP/1.1. Two different calling tasks used the same connection. The connector worked only for the first request and observed its context. Both body readers operated within a separate task without this context.

The third request is canceled after the body dependency receives it. On the fourth request, the connector observed a new context, and the body reading task resumed working without it. The conclusion is limited to the tested configuration and the POST body. For GET without a body, this signal has not been verified.

For an independent agent, it is necessary to find an observable link between a specific operation and its initiation prior to handing off the work to the connection task. The context upon opening a connection cannot be propagated to all subsequent requests.

## GET request without body

Full execution of `sh experiments/run.sh` includes [dispatch.py](dispatch.py). After building three variants A and populating the Cargo cache, the check can be repeated using the command `CHECK_DISPATCH=1 sh experiments/context-lab/run.sh` from the project root.

In verified versions of Reqwest 0.13.5, hyper.call(req) is invoked, hyper-util 0.1.22 passes the request through pooled.try_send_request, and HTTP/1 in Hyper 1.13.1 calls self.dispatch.try_send(req). The envelope queue contains the request and a return result channel. Receiver::poll_recv extracts this pair.

For [two identical consecutive GET](examples/dispatch.rs) requests, the test adds the sender task's Envelope ID only to the Hyper's temporary copy. The build runs offline using a copy of Cargo.lock. Source caches and three binary A outputs are available for reading by the test and are not modified. In one run, senders 4 and 8 matched the calling tasks, and both requests were delivered to task 6. The relationship checks passed in 30 out of 30 repeated runs. The task ID is not unique per operation, for example, when multiple requests originate from the same task.

In regular, stripped, and prefer-dynamic builds, the nm -DC output does not contain hyper::, hyper_util::, or reqwest:: symbols. Direct interception of the specified functions via dynamic loader is not available here. The added ID exists only in the debug build. The agent still does not automatically bind SERVER to CLIENT.

## Queue receiver awakening

[WakeProbe](wake_probe.rs) in the Hyper time copy wraps the Waker passed to the poll_recv queue of the MPSC. Upon awakening, it records the ID of the current task and the receiver task, then invokes the original Waker. The matching checks look for a coincidence of both IDs with the transmitted Envelope. Events outside of the current task (outside) do not participate in the matching.

| Tokio | Test runs | Match for first GET | For second GET |
|---|---:|---:|---:|
| current_thread | 30 | 0 | 30 |
| two worker threads | 30 | 0 | 30 |

In Hyper 1.13.1, the channel function pre- invokes taker.want(). The first send may occur before poll_recv registers a Waker. For two threads, the result depends on scheduling, so the test outputs statistics without requiring a fixed number of wakeups. The wrapper may also influence scheduling. Each GET in this test is launched in its own task.

In three initial builds with nm -DC, tokio:: symbols are not visible. Imports for eventfd and epoll_wait are present, but no pair of IDs can be read from the control experiment. Even within the control build, task matching fails to identify a specific operation in general cases. The agent does not use wakeups for assigning parent spans.
