#!/usr/bin/env python3
"""Reusable Jaeger v2 (/api/v3/traces) invariant & trace-hierarchy verifier."""
import argparse
import datetime
import json
import sys
import urllib.parse
import urllib.request

KIND_INT_MAP = {
    0: "UNSPECIFIED",
    1: "INTERNAL",
    2: "SERVER",
    3: "CLIENT",
    4: "PRODUCER",
    5: "CONSUMER",
}


def normalize_kind(kind_val) -> str:
    if isinstance(kind_val, int):
        return KIND_INT_MAP.get(kind_val, str(kind_val))
    if isinstance(kind_val, str):
        s = kind_val.strip().upper()
        if s.startswith("SPAN_KIND_"):
            return s[len("SPAN_KIND_"):]
        if s.isdigit():
            return KIND_INT_MAP.get(int(s), s)
        return s
    return "UNSPECIFIED"


def parse_jaeger_v3_ndjson(raw: str) -> dict[str, list[dict]]:
    by_tid: dict[str, list[dict]] = {}
    for line in raw.splitlines():
        if not line.strip():
            continue
        for rs in json.loads(line).get("result", {}).get("resourceSpans", []):
            for ss in rs.get("scopeSpans", []):
                for sp in ss.get("spans", []):
                    by_tid.setdefault(sp["traceId"], []).append(sp)
    return by_tid


def _tree_sort_key(node: dict) -> str:
    return json.dumps(node, sort_keys=True)


def normalize_tree(node: dict) -> dict:
    children = [normalize_tree(c) for c in node.get("children", [])]
    children.sort(key=_tree_sort_key)
    return {
        "kind": normalize_kind(node.get("kind", "")),
        "name": str(node.get("name", "")),
        "children": children,
    }


def build_and_validate_trees(
    by_tid: dict[str, list[dict]],
    allowed_root_kinds: set[str],
    forbid_orphans: bool = True,
) -> tuple[list[dict], list[str]]:
    trees: list[dict] = []
    errors: list[str] = []

    for tid in sorted(by_tid.keys()):
        spans = by_tid[tid]
        by_id: dict[str, dict] = {}
        for sp in spans:
            sid = sp["spanId"]
            if sid in by_id:
                errors.append(f"DUPLICATE_SPAN_ID trace={tid} span={sid}")
            by_id[sid] = sp
        if len(by_id) != len(spans):
            continue
        children_map: dict[str, list[str]] = {}
        roots: list[dict] = []

        for sp in spans:
            pid = sp.get("parentSpanId") or ""
            if not pid:
                roots.append(sp)
            elif pid not in by_id:
                errors.append(
                    f"DANGLING_PARENT trace={tid} span={sp['spanId']} name={sp.get('name')!r} missing_parent={pid}"
                )
            else:
                children_map.setdefault(pid, []).append(sp["spanId"])

        visited: set[str] = set()

        def build_node(sid: str, visiting: set[str]) -> dict | None:
            if sid in visiting:
                errors.append(f"CYCLE_DETECTED trace={tid} span={sid}")
                return None
            visiting.add(sid)
            visited.add(sid)
            sp = by_id[sid]
            kids = []
            for cid in children_map.get(sid, []):
                child = build_node(cid, visiting)
                if child is not None:
                    kids.append(child)
            visiting.remove(sid)
            kids.sort(key=_tree_sort_key)
            return {
                "kind": normalize_kind(sp.get("kind")),
                "name": str(sp.get("name", "")),
                "children": kids,
            }

        if len(roots) > 1:
            errors.append(f"MULTIPLE_ROOTS trace={tid} count={len(roots)}")
        for r in roots:
            r_kind = normalize_kind(r.get("kind"))
            keys = {attr["key"] for attr in r.get("attributes", [])}
            child_only = r_kind == "CLIENT" and keys.intersection(
                {"db.system", "db.system.name", "dns.question.name", "messaging.system"}
            )
            if forbid_orphans and (child_only or r_kind not in allowed_root_kinds):
                errors.append(
                    f"ORPHAN_ROOT trace={tid} span={r['spanId']} kind={r_kind} name={r.get('name')!r} "
                    f"(allowed_root_kinds={sorted(allowed_root_kinds)})"
                )
            t = build_node(r["spanId"], set())
            if t is not None:
                trees.append(t)

        for sp in spans:
            pid = sp.get("parentSpanId") or ""
            if sp["spanId"] not in visited and pid in by_id:
                errors.append(f"CYCLE_DETECTED trace={tid} span={sp['spanId']}")
                break

    trees.sort(key=_tree_sort_key)
    return trees, errors


def diff_trees(expected: list[dict], actual: list[dict]) -> list[str]:
    norm_exp = sorted((normalize_tree(t) for t in expected), key=_tree_sort_key)
    norm_act = sorted((normalize_tree(t) for t in actual), key=_tree_sort_key)
    if norm_exp == norm_act:
        return []
    return [
        "TREE_MISMATCH:",
        "--- EXPECTED ---",
        json.dumps(norm_exp, indent=2, sort_keys=True),
        "--- ACTUAL ---",
        json.dumps(norm_act, indent=2, sort_keys=True),
    ]


def verify_operation(spans: list[dict], op_name: str, min_spans: int,
                     allow_outside: bool, expect_long_poll: bool) -> int:
    srv = next(s for s in spans if normalize_kind(s.get("kind")) == "SERVER" and s["name"] == op_name)
    s0, s1 = int(srv["startTimeUnixNano"]), int(srv["endTimeUnixNano"])
    polls = 0
    for ch in spans:
        if ch["spanId"] == srv["spanId"]:
            continue
        c0, c1 = int(ch["startTimeUnixNano"]), int(ch["endTimeUnixNano"])
        error = ch.get("status", {}).get("code", 0) == 2
        if ch["name"] == "tokio.long_poll":
            assert expect_long_poll, f"unexpected long poll in {op_name}"
            assert ch.get("status", {}).get("code", 0) == 0, "long poll must have UNSET status"
            assert all(a["key"] != "error.type" for a in ch.get("attributes", []))
        if (expect_long_poll and ch["name"] == "tokio.long_poll"
                and normalize_kind(ch.get("kind")) == "INTERNAL"
                and ch.get("parentSpanId") == srv["spanId"]
                and any(a["key"] == "tokio.poll.reason" and a["value"].get("stringValue") == "blocking_async_executor"
                        for a in ch.get("attributes", []))):
            # Tokio reports the entire poll, which can return after the response write.
            assert s0 <= c0 < s1 and c0 < c1, f"{op_name}: invalid long poll interval [{c0}..{c1}]"
            polls += 1
            continue
        assert not error, f"unexpected ERROR child {ch['name']} in {op_name}"
        if not allow_outside:
            assert s0 <= c0 and c1 <= s1, (
                f"{op_name}: child {ch['name']} [{c0}..{c1}] outside parent [{s0}..{s1}]"
            )
    assert polls == int(expect_long_poll), f"{op_name}: expected {int(expect_long_poll)} long polls, got {polls}"
    # A runtime diagnostic must never substitute for a missing application span.
    assert len(spans) - polls >= min_spans, (
        f"{op_name}: expected >={min_spans} application spans, got {len(spans) - polls}"
    )
    return polls


def main() -> None:
    p = argparse.ArgumentParser()
    p.add_argument("--jaeger", default="http://127.0.0.1:16686")
    p.add_argument("--service", required=True)
    p.add_argument("--expect-op", action="append", default=[], help="op_name=min_spans")
    p.add_argument("--expect-long-poll", action="append", default=[], metavar="OP",
                   help="Require one additional long poll diagnostic under this --expect-op")
    p.add_argument("--expect-any-op", action="append", default=[], help="operation that must exist (e.g. Kafka)")
    p.add_argument("--forbid-secret", action="append", default=[])
    p.add_argument("--allow-outside-op", action="append", default=[])
    p.add_argument("--lookback-minutes", type=int, default=60)
    p.add_argument("--forbid-orphans", action="store_true", help="Fail if any trace in service is an orphan/singleton or has a dangling parentSpanId")
    p.add_argument("--allow-root-kind", default="SERVER,CLIENT", help="Comma-separated span kinds allowed as trace roots")
    p.add_argument("--dump-json", default="", help="Write normalized actual traces & trees JSON to this file")
    p.add_argument("--expect-tree", default="", help="Path to expected trees JSON file for exact expected vs actual hierarchy diff")
    args = p.parse_args()
    for op in args.expect_long_poll:
        if op not in {spec.rsplit("=", 1)[0] for spec in args.expect_op}:
            p.error(f"--expect-long-poll requires a matching --expect-op for {op!r}")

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

        by_tid = parse_jaeger_v3_ndjson(raw)
        matched = [
            sps for sps in by_tid.values()
            if any(normalize_kind(s.get("kind")) == "SERVER" and s["name"] == op_name for s in sps)
        ]
        assert matched, f"no SERVER trace found for {op_name!r} (ops={sorted(all_ops)})"

        best = max(matched, key=len)
        polls = verify_operation(best, op_name, min_spans, op_name in args.allow_outside_op,
                                 op_name in args.expect_long_poll)
        print(f"OK {args.service} | {op_name} ({len(best)} spans, expected long polls={polls}, unexpected errors=0)")

    if args.forbid_orphans or args.dump_json or args.expect_tree:
        qs_all = urllib.parse.urlencode({
            "query.service_name": args.service,
            "query.start_time_min": t0,
            "query.start_time_max": t1,
            "query.search_depth": "200",
        })
        raw_all = urllib.request.urlopen(f"{args.jaeger}/api/v3/traces?{qs_all}", timeout=15).read().decode()
        assert "is not in the trace" not in raw_all, "Jaeger missing-parent warning in service traces"
        for sec in args.forbid_secret:
            assert sec not in raw_all, f"SECRET LEAKED ({sec}) in service traces!"

        by_tid_all = parse_jaeger_v3_ndjson(raw_all)
        if args.forbid_orphans and not by_tid_all:
            raise AssertionError(f"No traces found for {args.service}")
        allowed_roots = {k.strip().upper() for k in args.allow_root_kind.split(",") if k.strip()}
        actual_trees, errs = build_and_validate_trees(
            by_tid_all,
            allowed_roots,
            forbid_orphans=args.forbid_orphans,
        )

        if args.dump_json:
            with open(args.dump_json, "w", encoding="utf-8") as fh:
                json.dump(
                    {
                        "service": args.service,
                        "trace_count": len(by_tid_all),
                        "span_count": sum(len(v) for v in by_tid_all.values()),
                        "trees": actual_trees,
                    },
                    fh,
                    indent=2,
                    sort_keys=True,
                )

        if errs:
            raise AssertionError("Trace hierarchy/orphan violations:\n  " + "\n  ".join(errs))

        if args.expect_tree:
            with open(args.expect_tree, "r", encoding="utf-8") as fh:
                expected_trees = json.load(fh)
            diffs = diff_trees(expected_trees, actual_trees)
            if diffs:
                raise AssertionError("\n".join(diffs))

        print(
            f"OK {args.service} | hierarchy verified ({len(by_tid_all)} traces, "
            f"{sum(len(v) for v in by_tid_all.values())} spans, orphans=0)"
        )

    print(f"JAEGER_V2_VERIFY_PASSED: {args.service}")


if __name__ == "__main__":
    try:
        main()
    except AssertionError as e:
        print(f"VERIFY_FAILED: {e}", file=sys.stderr)
        sys.exit(1)
