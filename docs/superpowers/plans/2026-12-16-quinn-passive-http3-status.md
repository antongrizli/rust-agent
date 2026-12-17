# Passive HTTP/3 AES-128-GCM on ARM64 — fix plan

> **On hold as of December 16, 2026.** Partial support has been documented as [a known limitation](../../http3-zero-code.md#passive-monitoring-limitations). Remaining tasks are deferred until a separate decision on resuming work is made.

> For the executor. Apply superpowers:executing-plans during sequential work or superpowers:subagent-driven-development during delegation. Steps are marked with flags.

**Objective** — verify the actual final status of a short response on the client side in exchange for two unchanged `secure`. Full acceptance requires the status to be confirmed on both sides.

**Architecture** — First verify the presence of an event at the agent input and its association with an active request. For already available data, reuse `Http3Decoder`. Integration condition — a proven source that distinguishes responses from parallel connections. Such a source is currently unverified in this build.

**Stack** — Linux ARM64, Rust, Quinn 0.11.12, quinn-proto 0.11.19, Python, Docker, Jaeger v2.

**Specification** — [Observability of HTTP/3](../../http3-zero-code.md), [application pair](../../../experiments/pair/README.md), [testing rules](../../../AGENTS.md). Revision `bc81a85` has been investigated.

## Limitations

- Do not modify the application, do not integrate the SDK, adapter, qlog, keys, proxy, or active checks. Both processes use the same ELF with SHA-256 `9fec6f5c0ab68d98592d44f5b6a048ffc940db4f0974262ffd9fe3cbd6935a44`.
- Passive observation only. Response acknowledgments are known exclusively to the test. Do not output from URL, trace ID, latency, file size, file number, FIN, ACK, or successful application completion.
- Perform tests locally in series up to five minutes. The original strict test preserves both sides and a non-zero exit on error. The single-client phase is evaluated separately.
- In diagnostics, only aggregates. Do not record event contents, secrets, or connection identifiers. In the absence of evidence, preserve spans with parent and without HTTP status.

## Research results on December 16

| Check | Result | Conclusion |
| --- | --- | --- |
| Main build, 24 permutations and 30 size checks | 216/216 CLIENT → SERVER pairs, 0/216 statuses per side, 54/54 strict checks failed | Exchange completed, request correlation preserved |
| 108 process reports | `responses=0`, `envelopes=0`, `quinn_statuses=0`, `ring_dropped=0`, `export_stats.dropped=0` | Match recognized responses until there is something to compare |
| Diagnostics, 24 retransmissions | On client read and server write, 384 stop on type `0x1f` | [Quinn](https://github.com/quinn-rs/quinn/blob/8192ed399a26a6e8f0aba43d10ec8badaa5b905e/quinn-proto/src/frame.rs#L697) identifies it as IMMEDIATE_ACK with no additional fields |
| Retransmission with support for `0x1f` in time copy | Stops on unknown type in response direction 0, status 0/96 | Parsing this frame separately does not resolve the issue |
| Another 24 reorders with count before and after queue read | At each end in the response direction, 762 inputs, 0 matching STREAMs before and after the queue. In the request direction, 866 inputs and 96 matching STREAMs before and after | In this test, the queue did not lose any recognized response fragments |

Input — call with an already formed agent event. This is not a number of QUIC packets. The suitable STREAM is the result of `quic_streams` on the client bidirectional stream. Both points use the same parser, so its overall error remains possible. The absence of a result does not prove the absence of bytes in the original event. The hypothesis of a 16-byte boundary remains a hypothesis.

Reproducibility was verified on the preserved sensor set `target/verified-passive-arm64` with a freshly built `rust-agent-run` binary without additional features. SHA-256 hash of the main check runner is `31968a41f2f78d27b59e65709d9281ad0ca7c9f0ae4fc4a61dcf769311b4819e`. Local logs are located in `target/quinn-plan.03q5pH/{strict,types,ack,entry}.log`. Diagnostic changes were present only in `target`. Original results in table order are stored in `target/pair.{GlYigZ,B2lXMG,8rsgRE,83xPCM}`. Standard verification reproduces the baseline result. Counter values from Task 2 are required for stage-by-stage measurements. Temporary files are not included in Git.

**Two independent risks.** [Quinn's standard TRACE output](https://github.com/quinn-rs/quinn/blob/8192ed399a26a6e8f0aba43d10ec8badaa5b905e/quinn-proto/src/connection/mod.rs#L2765-L2780) includes the stream number, offset, length, and FIN. Four different status codes share all these properties. Even if the [final `:status` field](https://www.rfc-editor.org/rfc/rfc9114.html#section-4.3.2) is available, all four connections use stream 0. Correlation therefore requires either the original request context or a local connection identity shared by both halves, together with the complete StreamId. The existing `stream_zero_all_response_orders_need_a_shared_connection_identity` test models both cases.

## What to check during code review

1. One correct CLIENT and SERVER without status should provide partial coverage and a failure in full validation.
2. Before STREAM, IMMEDIATE_ACK, unknown type, or corrupted field appear; HEADERS must not be searched by arbitrary offset.
3. Missing source and unsupported frame type require different diagnoses.
4. Four flows 0, reusing connection, late event, and task switch should not mix responses.
5. Informational response 103, cancellation, duplicate status, and emergency termination do not create a false final status.

## Work procedure

### 1. Separate client and server coverage in the report

**Files** — `scripts/e2e/passive_http3.py`, `scripts/e2e/check_pair.py`, `scripts/e2e/test_check_pair.py`.

**Interface** — `side_counts(out: Path, label: str, expected: dict[str, tuple[str, int]]) -> dict[str, int]` reads JSONL pairs A → B. The reference creates a test wrapper. Pass it only to the verification code. Return `client_correct`, `server_correct`, `both_correct`, `missing`, `wrong`, `duplicates`. The first three counters count exchanges; the last three count violations on individual sides.

- [ ] Add a falling `PairChecks.test_passive_side_counts`. For four correct CLIENT and four correct SERVER with no code, verify `(4, 0, 0, 4, 0, 0)`. Swap 200 and 503 among clients and check `wrong == 2`. Repeating one CLIENT excludes this pair from successful ones. A faulty parent excludes it from `both_correct`.
- [ ] Run `python3 -m unittest scripts.e2e.test_check_pair.PairChecks.test_passive_side_counts`. Prior to implementation, the function is expected to be absent.
- [ ] Implement counting by trace ID, role, path, and expected CLIENT span ID. Verify SERVER parent, actual status field, and absence of multiple entries per role. For each run, reconstruct `expected` from the band index and permutation `slots` in a separate clean function `expected_h3(group: int, slots: tuple[int, ...]) -> dict[str, tuple[str, int]]`, shared with `h3_requests`. Save the result to `passive.json` even if the strict check in `secure()` fails. Do not modify `strict_error` or exit conditions. Permutation affects both code and latency simultaneously, so the test does not allow the agent to evaluate code based on time.
- [ ] Repeat the unit test and verify the saved 54 sets of data. Expected: 0 correct codes and 432 missing entries on both sides, 216 linked pairs. After mandatory checks, record the report in a separate commit.

### 2. Check where the data arrives and rule out a parsing error

**Files** — `core/agent-runner/src/main.rs` at the event reception point, `src/stream.rs` in `push_parsed_into`, `src/decoders/http3.rs` in `quic_streams` and `Http3Stats` of the same crate. Tests in `src/decoders/http3.rs` and `experiments/pair/tests/quinn_readiness.rs`.

**Interface** — in the test setup compare `capture_stats.events_read` with the number of events on input. Count separately for read and write: `input_events`, `unsupported_frame`, `truncated_frame`, `eligible_streams`, `final_headers`. Do not include reprocessing in the regular loop.

- [ ] Add `immediate_ack_before_stream_preserves_final_headers` with the sequence `[0x1f, 0x0b, 0, 5, 1, 3, 0, 0, 0xdc]`. Expect one STREAM 0 at offset 0 and a single 503 status on a known connection. Test three controls with `0x1f` alone, an unknown type before the same data, and a STREAM length exceeding the remaining bytes. Expect 0 completions in each control.
- [ ] Run `cargo test --manifest-path core/agent-runner/Cargo.toml --offline --lib immediate_ack_before_stream`. Confirm failure until `0x1f` is added to the group of one-byte frames without body. Repeat after the change. Do not skip other unknown types.
- [ ] For independent validation, compare parser output against known content from synthetic Quinn tests. Separately verify scenarios `103 → 503`, split after the last byte, FIN without final block. Run `sh scripts/test-quinn-replay.sh`. Successful replay confirms only decoding.
- [ ] On replay of the original ELF, verify the aggregates of input and output against the table above. If the number of matching STREAMs changes before and after the queue, reproduce the issue on two synthetic `Line`s and resolve the loss in `push_parsed_into`. If the values match, leave the queue unchanged. Document the verified parsing of IMMEDIATE_ACK separately from the status fixes.

### 3. Prove the source and only then establish correlation

**Files** — `docs/http3-zero-code.md`, `core/agent-runner/src/stream.rs`, `core/agent-runner/src/decoders/http3.rs`. Tests in `core/agent-runner/tests/common/fixtures.rs` and `core/agent-runner/tests/sensor_hierarchy.rs`.

**Data contract** — client request and final response must share a common key. For fragments use `(StreamConnection, u64)`, where the second field is the full StreamId. Direction and offset determine half of the stream and its position within it. For completed events, direction, StreamId, original traceparent, and code are required. Server spans do not automatically inherit client status.

**Integration start condition** — demonstrate a real authorized telemetry event on two original processes with final code and linkage to a specific request. In the verified code, `QHS1` is created by tests. A working call to `process_stream_chunk` outside of tests refers to an active client. Both facts are verified by the command `rg -n 'QHS1|process_stream_chunk' core experiments sensors`. The presence of a decoder alone does not generate the source.

- [ ] Verify the origin of the event on the client side. For each of the four fixed requests in 24 permutations, the same identifier must receive all four codes exactly six times. A direct status confirmation is required, independent of the expected value matrix. Reports without input events, ACK counters, and flow stop codes do not satisfy the condition.
- [ ] If observable request and response fragments with a common connection label are available, use `Http3Decoder::open_connection()` once per connection lifetime and `process_stream_chunk(connection, stream_id, offset, &line, out, next_id)` for both directions. Account for task switching and prohibit fragment transfer after closure. If only a completed status event with original W3C context and full StreamId is available, use the existing `QHS1` path and active request check. For a single exchange, select one confirmed path.
- [ ] **If no source is confirmed**, document exactly what information is missing and what happened when reproducing the issue. Leave `response_unobserved` without a status. Keep the timeout unchanged and never substitute a status code. The task remains open. This is the expected outcome for the current build. Design a new source implementation only after identifying an available interface.
- [ ] If a source is present, add a falling `http3_passive_client_status_identity` in the hierarchy. Four identical paths, four connections with flow 0, reordered responses, repeated events, late response after closure, new lifetime with the same local number. Verify the exact code for each trace ID, one parent, no duplicates, no secrets. A broken response during failure retains the parent, `outcome=crash`, without code.
- [ ] Connect the proven path in `LiveDecoder`, rerun `cargo test --manifest-path core/agent-runner/Cargo.toml --offline --test sensor_hierarchy http3` and add the scenario to `run_all_sensor_scenarios`. The integration commit is acceptable only after passing the client phase below.

### 4. Acceptance on unchanged processes

**Files** — `scripts/test-pair.sh`, `scripts/e2e/check_pair.py`, `docs/http3-zero-code.md`. Result — a separate table of client and server coverage with application and agent build hashes.

- [ ] Before each commit run `sh scripts/test-fast.sh`. For changes to the decoder, correlation, or export also run `sh scripts/test-jaeger-hierarchy.sh`. Wait for `FAST_REGRESSION_SUITE_OK`, `JAEGER_V2_VERIFY_PASSED`, and 0 orphans.
- [ ] Verify the saved ELF and the current agent bundle. To reproduce the baseline measurement specify `RUST_AGENT_TEST_BUNDLE="$PWD/target/quinn-plan.03q5pH/bundle"`. For acceptance specify the directory containing the new agent build. By default the release directory is used, its contents must match the checked revision. If the file is missing, do not allow the test harness to build a new `secure`.

```sh
set -eu
export PAIR_SECURE_BIN="$PWD/target/pair.Cvtcwj/secure"
export RUST_AGENT_TEST_BUNDLE="${RUST_AGENT_TEST_BUNDLE:-$PWD/target/dist/rust-agent-linux-arm64}"
export PAIR_REQUEST_ONLY=0 PAIR_PEER_CHECK=0 PAIR_AES_GCM=1
unset PAIR_H3_PERMUTATIONS PAIR_H3_PASSIVE_STATS PAIR_H3_HEADER_ORDER
test -x "$PAIR_SECURE_BIN"
test -x "$RUST_AGENT_TEST_BUNDLE/rust-agent-run"
echo "9fec6f5c0ab68d98592d44f5b6a048ffc940db4f0974262ffd9fe3cbd6935a44  $PAIR_SECURE_BIN" | shasum -a 256 -c -
PAIR_JAEGER=0 PAIR_H3_PASSIVE_STATS=1 sh scripts/test-pair.sh
```

- [ ] Client stage — 96/96 in permutations and 120/120 at different sizes, 0 incorrect or duplicate CLIENTs, 216 correct connections. The strict launch will remain red until SERVER is confirmed. On failure, read `passive.json` in the Results directory.
- [ ] Full acceptance — the same 216/216 on SERVER, 0 errors in 54 tests. Then, in the same environment run `PAIR_JAEGER=1 sh scripts/test-pair.sh` for A → B and B → A. Expect 8 AES-GCM traces and 16 spans, actual codes 200, 304, 404, 503, correct parents and durations, zero drops. Verify hashes of both ELF copies after execution.
- [ ] Document results and limitations. The green Jaeger matrix on synthetic data and successful exchange without status codes does not close this issue.
