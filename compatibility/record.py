"""Emit a bounded receipt inside the fixture container, before running the verifier."""
import hashlib
import json
from pathlib import Path
import subprocess
import sys


def digest(path):
    return hashlib.sha256(Path(path).read_bytes()).hexdigest()


def record(app, variant="default", binary=None):
    meta = json.loads(Path(f"/tmp/{app}.meta.json").read_text())
    if meta["exit_code"] != 0:
        raise RuntimeError("fixture failed")
    return dict(
        fixture=app, variant=variant,
        compiler=subprocess.check_output(["rustc", "-V"], text=True).strip(),
        target=subprocess.check_output(["rustc", "-vV"], text=True).split("host: ")[1].splitlines()[0],
        binary_sha256=digest(binary or "/tmp/" + app),
        lock_sha256=digest(Path(app, "Cargo.lock") if Path(app).is_dir() else "Cargo.lock"),
        runner_sha256=digest("/bin_agent/rust-agent-run"),
        sensor_sha256={name: digest("/bin_agent/" + name) for name in
                       ("sensor-probe", "libtokio_corr.so", "libtls_preload.so", "librust_agent_preload.so")},
        strategies=meta["strategies"],
        spans=len(Path(f"/tmp/{app}.spans.jsonl").read_text().splitlines()),
    )


if __name__ == "__main__":
    print("MATRIX_RECEIPT " + json.dumps(record(*sys.argv[1:])))
