#!/usr/bin/env python3
"""Reusable Jaeger v2 (/api/v3/traces) invariant verifier for E2E CI jobs."""
import argparse
import datetime
import json
import sys
import urllib.parse
import urllib.request


def main() -> None:
    p = argparse.ArgumentParser()
    p.add_argument("--jaeger", default="http://127.0.0.1:16686")
    p.add_argument("--service", required=True)
    p.add_argument("--expect-op", action="append", default=[], help="op_name=min_spans")
    p.add_argument("--expect-any-op", action="append", default=[], help="operation that must exist (e.g. Kafka)")
    p.add_argument("--forbid-secret", action="append", default=[])
    p.add_argument("--allow-outside-op", action="append", default=[])
    p.add_argument("--lookback-minutes", type=int, default=60)
    args = p.parse_args()

    now = datetime.datetime.now(datetime.timezone.utc)
    t0 = (now - datetime.timedelta(minutes=args.lookback_minutes)).strftime("%Y-%m-%dT%H:%M:%SZ")
    t1 = (now + datetime.timedelta(minutes=5)).strftime("%Y-%m-%dT%H:%M:%SZ")

    ops_url = f"{args.jaeger}/api/v3/operations?service={urllib.parse.quote(args.service)}"
    ops_resp = json.loads(urllib.request.urlopen(ops_url, timeout=10).read().decode())
    all_ops = {o["name"] for o in ops_resp.get("operations", [])}

    for req_op in args.expect_any_op:
        assert req_op in all_ops, f"missing expected operation {req_op!r} in {sorted(all_ops)}"

    for spec in args.expect_op:
        op_name, min_spans_s = spec.rsplit("=", 1)
        min_spans = int(min_spans_s)
        qs = urllib.parse.urlencode({
            "query.service_name": args.service,
            "query.operation_name": op_name,
            "query.start_time_min": t0,
            "query.start_time_max": t1,
            "query.search_depth": "20",
        })
        raw = urllib.request.urlopen(f"{args.jaeger}/api/v3/traces?{qs}", timeout=10).read().decode()
        assert "is not in the trace" not in raw, f"Jaeger missing-parent warning in {op_name}"
        for sec in args.forbid_secret:
            assert sec not in raw, f"SECRET LEAKED ({sec}) in {op_name}!"

        by_tid = {}
        for line in raw.splitlines():
            if not line.strip():
                continue
            for rs in json.loads(line).get("result", {}).get("resourceSpans", []):
                for ss in rs.get("scopeSpans", []):
                    for sp in ss.get("spans", []):
                        by_tid.setdefault(sp["traceId"], []).append(sp)

        matched = [
            sps for sps in by_tid.values()
            if any(s.get("kind") == 2 and s["name"] == op_name for s in sps)
        ]
        assert matched, f"no SERVER trace found for {op_name!r} (ops={sorted(all_ops)})"

        best = max(matched, key=len)
        assert len(best) >= min_spans, f"{op_name}: expected >={min_spans} spans, got {len(best)}"

        srv = next(s for s in best if s.get("kind") == 2 and s["name"] == op_name)
        s0, s1 = int(srv["startTimeUnixNano"]), int(srv["endTimeUnixNano"])
        for ch in best:
            if ch["spanId"] == srv["spanId"]:
                continue
            c0, c1 = int(ch["startTimeUnixNano"]), int(ch["endTimeUnixNano"])
            assert ch.get("status", {}).get("code", 0) != 2, f"unexpected ERROR child {ch['name']} in {op_name}"
            if op_name not in args.allow_outside_op:
                assert s0 <= c0 and c1 <= s1, (
                    f"{op_name}: child {ch['name']} [{c0}..{c1}] outside parent [{s0}..{s1}]"
                )
        print(f"OK {args.service} | {op_name} ({len(best)} spans, all inside=True, err=0)")

    print(f"JAEGER_V2_VERIFY_PASSED: {args.service}")


if __name__ == "__main__":
    try:
        main()
    except AssertionError as e:
        print(f"VERIFY_FAILED: {e}", file=sys.stderr)
        sys.exit(1)
