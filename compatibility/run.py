"""Run each selected fixture independently and keep only bounded evidence."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys
from datetime import datetime, timezone

from record import digest

HERE = Path(__file__).resolve().parent
ROOT = HERE.parent
MATRIX = ROOT / "experiments/runtime-matrix"


def inputs(app, config):
    """Bind the snapshot to the verified scenario, including the checker."""
    folder = MATRIX / app
    files = [MATRIX / "run.sh", MATRIX / "verify.py", ROOT / "docker-platform.sh",
             folder / "Cargo.toml", folder / "Cargo.lock", HERE / "record.py", HERE / "run.py"]
    if config.get("suite") == "data":
        files.extend(MATRIX / f for f in ("run-data.sh", "request_driver.rs", "verify_data.py"))
    elif config.get("suite"):
        files.append(folder / "run.sh")
    files.extend((folder / "src").rglob("*.rs"))
    files.extend(folder.glob("*.py"))
    files.extend((folder / "compat").rglob("*.rs"))
    files.extend((folder / "compat").rglob("Cargo.toml"))
    hashes = {str(f.relative_to(ROOT)): digest(f) for f in files}
    data = json.dumps([config, hashes], sort_keys=True).encode()
    return hashlib.sha256(data).hexdigest()


def aggregate(receipts, variants):
    if sorted(r["variant"] for r in receipts) != sorted(variants) or len(set(variants)) != len(variants):
        raise ValueError("unexpected, duplicate or missing variants")
    builds = [{k: v for k, v in r.items() if k not in ("spans", "variant")} for r in receipts]
    if any(b != builds[0] for b in builds):
        raise ValueError("build changed between runs")
    return dict(builds[0], runs=len(receipts), spans=sum(r["spans"] for r in receipts),
                variants={r["variant"]: r["spans"] for r in receipts})


def run(app, config):
    # Keep script options at their standard settings, including the local TDS peer.
    env = {k: v for k, v in os.environ.items()
           if k not in ("ACCEPT_EULA", "MARS", "NATS_OPENSSL", "RUST_AGENT_BROKER_SYMBOLS")
           and not k.startswith(("KAFKA_", "BROKER_", "RUST_AGENT_BROKER_", "SCYLLA_", "MONGO_",
                                 "MYSQL_", "REDIS_", "PG_", "DATA_", "WEB_", "SQLITE_", "UREQ_", "TONIC_"))}
    env["MATRIX_EVIDENCE"] = "1"
    if config.get("suite") == "data":
        command = ["sh", "run-data.sh", app]
    elif config.get("suite"):
        command = ["sh", app + "/run.sh"]
    else:
        command = ["sh", "run.sh", app]
    print(f"Running {app}", flush=True)
    proc = subprocess.run(command, cwd=MATRIX, env=env,
                          stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
    lines = proc.stdout.splitlines()
    receipts = [json.loads(s.removeprefix("MATRIX_RECEIPT ")) for s in lines
                if s.startswith("MATRIX_RECEIPT ")]
    variants = config.get("variants", ["default"])
    expected = len(variants)
    if not proc.returncode and len(receipts) != expected:
        raise ValueError(f"{app}: expected {expected} receipts")
    if len(receipts) == expected:
        item = aggregate(receipts, variants)
        if item["fixture"] != app or item["lock_sha256"] != digest(MATRIX / app / "Cargo.lock"):
            raise ValueError(f"{app}: inconsistent receipt")
        item["status"] = "passed" if not proc.returncode else "failed"
    else:
        item = dict(fixture=app, status="blocked")
    if proc.returncode:
        # Logs can contain request bodies. Keep only the name of the failed check.
        item["exit"] = proc.returncode
        item["check"] = next((s.split("in ")[-1] for s in reversed(lines)
                              if s.startswith('  File "') and ', in ' in s), "setup")
        print(f"{app}: {item['status']} ({item['check']})", flush=True)
    else:
        print(f"{app}: passed", flush=True)
    item["inputs_sha256"] = inputs(app, config)
    return item


def main():
    import tomllib
    registry = tomllib.loads((HERE / "registry.toml").read_text())
    parser = argparse.ArgumentParser()
    parser.add_argument("--databases", action="store_true", help="also start disposable PostgreSQL and Redis")
    parser.add_argument("--all", action="store_true", help="run every registered fixture")
    args = parser.parse_args()
    apps = [k for k, v in registry["fixtures"].items()
            if args.all or v.get("loopback") or (args.databases and v.get("suite") == "database")]
    results = [run(app, registry["fixtures"][app]) for app in apps]
    report = dict(utc=datetime.now(timezone.utc).isoformat(timespec="seconds"), results=results)
    (HERE / "results.json").write_text(json.dumps(report, indent=2, sort_keys=True) + "\n")
    return int(any(x["status"] != "passed" for x in results))


if __name__ == "__main__":
    sys.exit(main())
