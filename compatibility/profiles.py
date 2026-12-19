"""Summarize controlled profile runs without publishing request bodies or raw events."""
from datetime import datetime, timezone
import hashlib
import json
from pathlib import Path
import re
import subprocess
import sys
import tomllib

from record import digest

HERE = Path(__file__).resolve().parent
ROOT = HERE.parent
OUTPUT = HERE / "measurements"
ARCHES = {"amd64": "x86_64", "arm64": "aarch64"}
MODES = ("gnu-dynamic", "musl-dynamic", "musl-static")
CASES = ("inline", "rayon", "crossbeam-channel", "parking_lot", "heed",
         "rayon-on", "crossbeam-channel-on", "parking_lot-on")


def linked(child, parent):
    return (child.get("parent_span_id") == parent["span_id"]
            and child["trace_id"] == parent["trace_id"])


def classify(name, spans):
    """Check both local edges, including trace ownership and duplicate operations."""
    std = name == "std-blocking"
    path = "/std/ping" if std else "/work"
    http = [s for s in spans if s["attributes"].get("url.path") == path]
    if (len(http) != 2 or {s["kind"] for s in http} != {"CLIENT", "SERVER"}
            or any(s["attributes"].get("http.response.status_code") != 200 for s in http)
            or len({s["span_id"] for s in spans}) != len(spans)):
        return "unexpected"
    client, server = sorted(http, key=lambda s: s["kind"])
    if client.get("parent_span_id") or not linked(server, client):
        return "unexpected"
    extra = [s for s in spans if s not in http]
    if not extra:
        return "missing"
    if std:
        if (len(extra) != 2 or {s["kind"] for s in extra} != {"PRODUCER", "CONSUMER"}
                or any(s["attributes"].get("messaging.system") != "kafka"
                       or s["attributes"].get("messaging.destination.name") != "std.events"
                       for s in extra)):
            return "unexpected"
        consumer, producer = sorted(extra, key=lambda s: s["kind"])
        ok = (producer["trace_id"] != client["trace_id"] and not producer.get("parent_span_id")
              and linked(consumer, producer))
    else:
        if len(extra) != 1:
            return "unexpected"
        op, = extra
        attrs = op["attributes"]
        if name.startswith("parking_lot"):
            found = (op["kind"] == "INTERNAL" and op["name"] == "lock.contention"
                     and attrs.get("os.mutex.wait_ms", 0) >= 40)
        elif name == "heed":
            found = (op["kind"] == "CLIENT" and op["name"] == "LMDB COMMIT"
                     and op.get("status") == "UNSET" and attrs.get("db.system") == "lmdb"
                     and attrs.get("db.operation.name") == "COMMIT"
                     and "db.query.text" not in attrs)
        else:
            found = (op["kind"] == "CLIENT" and attrs.get("db.system") == "redis"
                     and attrs.get("db.operation.name") == "GET")
        if not found:
            return "unexpected"
        ok = linked(op, server)
    return "linked" if ok else "unlinked"


def fingerprint(workers):
    folder = HERE / "workers" if workers else ROOT / "experiments/runtime-matrix/std-blocking"
    paths = [HERE / "profiles.py", HERE / ("workers.sh" if workers else "profiles.sh"),
             ROOT / "docker-platform.sh", folder / "src/main.rs", folder / "Cargo.toml", folder / "Cargo.lock"]
    if not workers:
        paths.append(HERE / "static-vm.sh")
    return hashlib.sha256("".join(map(digest, paths)).encode()).hexdigest()


def measurement(path, arch, mode, case):
    compiler = (path / "compiler").read_text()
    host = re.search(r"^host: (.+)$", compiler, re.M)[1]
    libc, linkage = mode.split("-")
    headers = (path / "headers").read_text()
    if (not host.startswith(ARCHES[arch] + "-") or not host.endswith("-" + libc)
            or ("INTERP" in headers) != (linkage == "dynamic")
            or (linkage == "dynamic" and ("ld-musl" in headers) != (libc == "musl"))):
        raise ValueError(f"{path}: wrong target or ELF interpreter")
    code = int((path / "exit").read_text())
    meta = json.loads((path / "meta").read_text()) if (path / "meta").exists() else {}
    raw = (path / "spans").read_text() if (path / "spans").exists() else ""
    if "SECRET_" in raw:
        raise ValueError(f"{path}: secret in spans")
    spans = list(map(json.loads, raw.splitlines()))
    result = "launch failed" if code or meta.get("exit_code") != 0 else classify(case, spans)
    if result == "launch failed" and (path / "stderr").exists():
        if "os error 22" in (path / "stderr").read_text():
            result = "launch failed (EINVAL)"
    if (arch == "amd64" and mode == "musl-static" and not spans
            and not code and meta.get("exit_code") == 0
            and "static_memfd_unsupported_rosetta" in meta.get("limitations", [])):
        result = "unsupported (Rosetta)"
    waits = [s["attributes"]["os.mutex.wait_ms"] for s in spans
             if s["name"] == "lock.contention" and "os.mutex.wait_ms" in s["attributes"]]
    return dict(arch=arch, mode=mode, case=case, status=result, spans=len(spans), exit=code,
                lock_wait_ms=waits, tokio_corr=meta.get("sensors", {}).get("tokio_corr"),
                target=host, compiler=compiler.splitlines()[0], strategies=meta.get("strategies", []),
                binary_sha256=(path / "sha").read_text().split()[0])


def save(raw, arch=None):
    workers = bool(arch)
    if workers:
        name = f"workers-{arch}"
        rows = [measurement(raw / case, arch, "gnu-dynamic", case) for case in CASES]
    else:
        name = "platforms"
        rows = [measurement(raw / f"{a}-{m}", a, m, "std-blocking") for a in ARCHES for m in MODES]
        path = raw / "amd64-musl-static"
        if (path / "vm").is_dir():
            guest = measurement(path / "vm", "amd64", "musl-static", "std-blocking")
            kernel = (path / "vm/kernel").read_text().strip()
            if not kernel.endswith(" x86_64") or guest["binary_sha256"] != digest(path / "std-blocking"):
                raise ValueError("wrong VM kernel or fixture")
            guest["kernel"] = kernel
            guest["kernel_sha256"] = digest(path / "kernel")
            guest["runtime"] = "QEMU system"
            rows.append(guest)
    agents = {}
    for a in {r["arch"] for r in rows}:
        bundle = ROOT / "target/dist" / f"rust-agent-linux-{a}"
        agents[a] = {str(f.relative_to(bundle)): digest(f) for f in bundle.rglob("*")
                     if f.is_file() and f.name != "SHA256SUMS"}
    engine = subprocess.check_output(["docker", "info", "-f", "{{.Architecture}}"], text=True).strip()
    data = dict(engine=engine, utc=datetime.now(timezone.utc).isoformat(timespec="seconds"),
                fingerprint=fingerprint(workers), agents=agents, rows=rows)
    if workers:
        packages = tomllib.loads((HERE / "workers/Cargo.lock").read_text())["package"]
        data["versions"] = {p["name"]: p["version"] for p in packages
                            if p["name"] in (*CASES, "lmdb-master-sys")}
    OUTPUT.mkdir(exist_ok=True)
    (OUTPUT / f"{name}.json").write_text(json.dumps(data, indent=2, sort_keys=True) + "\n")
    for row in rows:
        print(row["arch"], row["mode"], row["case"], row["status"])


if __name__ == "__main__":
    save(Path(sys.argv[1]), *sys.argv[2:])
