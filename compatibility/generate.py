"""Generate offline compatibility reports from locked fixtures and run receipts."""
import argparse
import json
from pathlib import Path
import re
import tomllib

import profiles
from record import digest
from run import HERE, MATRIX, ROOT, inputs

AGENT = ROOT / "core/agent-runner"
TEST = AGENT / "tests/sensor_hierarchy.rs"
SCENARIOS = AGENT / "tests/common/fixtures.rs"


def require(condition, message):
    if not condition:
        raise ValueError(message)


def locked_packages(folder):
    manifest = tomllib.loads((folder / "Cargo.toml").read_text())
    packages = tomllib.loads((folder / "Cargo.lock").read_text())["package"]
    return manifest, packages


def direct_version(manifest, packages, name):
    """Follow the root dependency edge even if multiple versions are locked."""
    require(name in manifest.get("dependencies", {}), f"not a direct dependency: {name}")
    root, = [p for p in packages if p["name"] == manifest["package"]["name"] and "source" not in p]
    edge, = [e.split() for e in root["dependencies"] if e.split()[0] == name]
    match, = [p for p in packages if p["name"] == name
              and (len(edge) < 2 or p["version"] == edge[1])
              and (len(edge) < 3 or p.get("source") == edge[2].strip("()"))]
    return match["version"]


def inventory(reg):
    text = (AGENT / "src/decoders/mod.rs").read_text()
    modules = set(re.findall(r"^pub mod (\w+);", text, re.M))
    paths = {name: path for path, name in re.findall(
        r'#\[path = "(?:\.\./)+(sensors/[^"]+)"\]\s*pub mod (\w+);', text)}
    tests = TEST.read_text()
    guard = tests.split("const COVERED_DECODERS:", 1)[1].split("];", 1)[0]
    covered = set(re.findall(r'"(\w+)"', guard))
    require(modules == set(paths) == covered == set(reg["hierarchy"]),
            "decoder modules, COVERED_DECODERS and registry.hierarchy must agree")
    source = SCENARIOS.read_text()
    matrix = source.split("pub fn run_all_sensor_scenarios(", 1)[1].split("\n}", 1)[0]
    jaeger = sorted(set(re.findall(r"scenario_(\w+)\(", matrix)))
    hierarchy = sorted(set(re.findall(r"fixtures::scenario_(\w+)\(", tests)))
    sensors = {}
    for name, path in sorted(paths.items()):
        scenario = reg["hierarchy"][name]
        require(scenario in hierarchy and scenario in jaeger, f"{name}: missing scenario {scenario}")
        require((ROOT / path).is_file(), path)
        sensors[name] = dict(source=path, scenario=scenario)
    for name, path in reg["components"].items():
        folder = ROOT / path
        require(folder.is_dir() and name not in sensors, path)
        sensors[name] = dict(source=path, c_tests=sorted(
            str(f.relative_to(ROOT)) for f in folder.rglob("test*.c")))
    for name, row in sensors.items():
        path = ROOT / row["source"]
        files = [path] if path.is_file() else sorted(path.rglob("*.rs"))
        if path.name == "mod.rs":
            files += [f for f in sorted(path.parent.rglob("*.rs")) if f != path and f not in
                      [ROOT / x for x in paths.values()]]
        row["rust_tests"] = sum(len(re.findall(r"#\[test\]", f.read_text())) for f in files)
    return dict(sensors=sensors, hierarchy=hierarchy, jaeger=jaeger,
                hierarchy_tests=len(re.findall(r"#\[test\]", tests)))


def status(result, fingerprint, lock):
    if not result:
        return "unrun"
    state = result["status"]
    require(state in {"passed", "failed", "blocked"}, f"unknown result: {state}")
    if result["inputs_sha256"] != fingerprint:
        return "stale"
    if state == "blocked":
        return state
    if result["lock_sha256"] != lock:
        return "stale"
    require(result["target"] and result["compiler"] and result["strategies"], "missing build metadata")
    for value in [result["runner_sha256"], result["binary_sha256"], *result["sensor_sha256"].values()]:
        require(re.fullmatch("[0-9a-f]{64}", value), "invalid artifact digest")
    if state == "passed":
        require(result["spans"] > 0 and not result.get("exit"), "invalid success receipt")
    return state


def collect():
    reg = tomllib.loads((HERE / "registry.toml").read_text())
    evidence = json.loads((HERE / "results.json").read_text())
    receipts = {r["fixture"]: r for r in evidence["results"]}
    require(len(receipts) == len(evidence["results"]), "duplicate receipt")
    configs = reg["fixtures"]
    require(set(configs) == {p.parent.name for p in MATRIX.glob("*/Cargo.toml")},
            "register every runtime-matrix fixture")
    require(receipts.keys() <= configs.keys(),
            "unexpected receipt")
    info = inventory(reg)
    rows = {}
    libraries = {}
    for name, config in configs.items():
        require(set(config["sensors"]) <= info["sensors"].keys(), f"{name}: unknown sensor")
        folder = MATRIX / name
        manifest, packages = locked_packages(folder)
        receipt = receipts.get(name)
        state = status(receipt, inputs(name, config), digest(folder / "Cargo.lock"))
        if state in ("passed", "failed"):
            variants = receipt["variants"]
            require(sorted(variants) == sorted(config.get("variants", ["default"]))
                    and len(variants) == receipt["runs"] and sum(variants.values()) == receipt["spans"],
                    f"{name}: inconsistent variant evidence")
        versions = {}
        for lib in config["libraries"]:
            if lib == "std":
                versions[lib] = receipt["compiler"].split()[1] if state in ("passed", "failed") else None
            else:
                versions[lib] = direct_version(manifest, packages, lib)
        for lib, version in versions.items():
            libraries.setdefault(lib, []).append(dict(version=version, fixture=name, status=state))
        checker = folder / "check.py"
        if not checker.exists():
            checker = MATRIX / ("verify.py" if config.get("loopback") else "verify_data.py")
        require(checker.is_file(), name)
        rows[name] = dict(scope=config["scope"], sensors=config["sensors"], versions=versions,
                          checker=str(checker.relative_to(ROOT)), status=state,
                          loopback=config.get("loopback", False))
        if receipt and state != "stale":
            rows[name]["evidence"] = receipt
    # Other experiments provide leads for missing tests, never a successful result.
    gaps = reg["gaps"]
    targets = {lib for libs in gaps.values() for lib in libs}
    require(not targets.intersection(lib for row in rows.values() for lib in row["versions"]),
            "remove newly mapped libraries from gaps")
    leads = {}
    for lock in sorted((ROOT / "experiments").glob("*/Cargo.lock")):
        manifest, packages = locked_packages(lock.parent)
        for lib in sorted(targets.intersection(manifest.get("dependencies", {}))):
            leads.setdefault(lib, {})[lock.parent.name] = direct_version(manifest, packages, lib)
    return dict(schema=1, utc=evidence["utc"], fixtures=rows, libraries=libraries,
                gaps=gaps, related_experiments=leads, profiles=load_profiles(), **info)


def load_profiles():
    results = {}
    for path in sorted(profiles.OUTPUT.glob("*.json")):
        data = json.loads(path.read_text())
        workers = path.stem.startswith("workers-")
        if workers:
            arch = path.stem.removeprefix("workers-")
            require(arch in profiles.ARCHES, path.name)
            expected = {(arch, "gnu-dynamic", c) for c in profiles.CASES}
        else:
            require(path.stem == "platforms", path.name)
            expected = {(a, m, "std-blocking") for a in profiles.ARCHES for m in profiles.MODES}
        actual = [(r["arch"], r["mode"], r["case"]) for r in data["rows"] if "runtime" not in r]
        require(sorted(expected) == sorted(actual), f"{path.name}: incomplete or duplicate cases")
        guests = [r for r in data["rows"] if "runtime" in r]
        require(len(guests) <= 1 and not (workers and guests), f"{path.name}: unexpected VM rows")
        if guests:
            guest = guests[0]
            direct = next(r for r in data["rows"] if r["arch"] == "amd64"
                          and r["mode"] == "musl-static" and "runtime" not in r)
            require(guest["runtime"] == "QEMU system" and guest["kernel"].endswith(" x86_64")
                    and re.fullmatch(r"[a-f0-9]{64}", guest["kernel_sha256"])
                    and all(guest[k] == direct[k] for k in ("arch", "mode", "case", "binary_sha256")),
                    "VM must repeat the same static AMD64 fixture")
        current = data["fingerprint"] == profiles.fingerprint(workers)
        for r in data["rows"]:
            require(re.fullmatch("[0-9a-f]{64}", r["binary_sha256"])
                    and data["agents"][r["arch"]]["rust-agent-run"], "missing artifact identity")
            if r["status"] == "unsupported (Rosetta)":
                require(not workers and "runtime" not in r and r["arch"] == "amd64"
                        and r["mode"] == "musl-static" and r["exit"] == 0
                        and r["spans"] == 0 and not r["strategies"], "invalid Rosetta result")
            if r["status"] == "linked":
                if r["mode"] == "musl-static":
                    require("static_memfd" in r["strategies"], "missing static sensor")
                require(r["exit"] == 0 and r["spans"] == (3 if workers else 4),
                        f"{path.name}: inconsistent linked result")
            if not current:
                r["status"] = "stale"
        results[path.stem] = data
    return results


def profile_tables(groups):
    lines = ["", "## Platform checks", "",
             "Independent of the primary suite. The same stripped std-blocking fixture must produce "
             "two HTTP spans and a separate Kafka producer and consumer pair. "
             "Rosetta translates user processes only. The optional QEMU row repeats the same binary with an x86-64 kernel. Both runs count separately.", "",
             "| Engine | Target | Linkage | Strategy | Spans | Result |",
             "|---|---|---|---|---:|---|"]
    platforms = groups.get("platforms", {})
    for row in platforms.get("rows", []):
        strategy = ", ".join(row["strategies"]) or "—"
        engine = platforms["engine"]
        if "runtime" in row:
            engine += f" / {row['runtime']} ({row['kernel']})"
        lines.append(f"| {engine} | {row['target']} | {row['mode']} | "
                     f"{strategy} | {row['spans']} | {row['status']} |")
    lines += ["", "## Worker and storage checks", "",
              "Each [fixture](workers/src/main.rs) handles one HTTP request. "
              "The inline control and both worker paths issue the same Redis GET. "
              "The lock case waits on a held mutex. The storage case verifies an LMDB COMMIT child. The mapped read is checked by the application only. "
              "**Unlinked** means the operation was captured without its expected HTTP parent. "
              "**Missing** means only the HTTP pair was observed.", "",
              "A linked worker operation has the HTTP SERVER span as its direct parent. "
              "See [handoff limits and reproduction](README.md#additional-platform-and-worker-measurements).", "",
              "| Engine | Target | Case | tokio-corr option | Spans | Lock wait (ms) | Result |",
              "|---|---|---|---|---:|---:|---|"]
    for key, group in groups.items():
        if not key.startswith("workers-"):
            continue
        for row in group["rows"]:
            case = row["case"].removesuffix("-on")
            option = "auto" if case == row["case"] else "on"
            version = group["versions"].get(case, "")
            waits = ", ".join(f"{ms:.2f}" for ms in row["lock_wait_ms"]) or "—"
            lines.append(f"| {group['engine']} | {row['arch']} glibc | {case} {version} | "
                         f"{option} | {row['spans']} | {waits} | {row['status']} |")
    return lines


def repository_link(match):
    # GitHub and the Zensical snippet resolve relative paths from different roots.
    path, sep, anchor = match[1].partition("#")
    target = (HERE / path).resolve(strict=True)
    view = "tree" if target.is_dir() else "blob"
    return f"](https://github.com/antongrizli/rust-agent/{view}/main/{target.relative_to(ROOT)}{sep}{anchor})"


def markdown(data):
    rows = data["fixtures"]
    counts = {s: sum(r["status"] == s for r in rows.values())
              for s in ("passed", "failed", "blocked", "unrun", "stale")}
    verified = {(lib, r["version"]) for lib, records in data["libraries"].items()
                for r in records if r["status"] == "passed"}
    decoders = sum("scenario" in sensor for sensor in data["sensors"].values())
    supplemental = [r for group in data["profiles"].values() for r in group["rows"]]
    linked = sum(r["status"] == "linked" for r in supplemental)
    lines = ["# Library compatibility", "", "Generated by `python3 compatibility/generate.py`. "
             "[Method and reproduction](README.md) · [JSON](compatibility.json)", "",
             f"Primary suite {data['utc']}. " + " · ".join(f"**{n} {s}**" for s, n in counts.items()), "",
             f"{len(data['libraries'])} library entries across {len(rows)} fixtures. "
             f"Passed scenarios cover {len(verified)} distinct versions across "
             f"{len({lib for lib, _ in verified})} libraries. [Library index](#library-index) · "
             "[Gaps](#gaps-in-versioned-coverage) · [Sensors](#sensor-and-test-inventory)", "",
             f"Additional diagnostics — **{linked} of {len(supplemental)}** have the expected links. "
             "[Platforms](#platform-checks) · [Workers and storage](#worker-and-storage-checks)", "",
             "Only **passed** rows confirm the listed scenario on the recorded build. "
             "A version in an unrun row is a test target. Wire fixtures exercise protocols without the corresponding client crates.", "",
             "| Result | Locked libraries | Fixture and check | Scope | Sensors | Spans |",
             "|---|---|---|---|---|---:|"]
    for name, row in rows.items():
        rec = row.get("evidence", {})
        state = row["status"]
        if rec.get("check"):
            state += " (" + rec["check"] + ")"
        versions = ", ".join(f"{lib} {v or 'unknown'}" for lib, v in row["versions"].items())
        base = f"../experiments/runtime-matrix/{name}"
        lines.append(f"| {state} | [{versions}]({base}/Cargo.lock) | [{name}]({base}/) "
                     f"· [check](../{row['checker']}) | {row['scope']} | {', '.join(row['sensors'])} "
                     f"| {rec.get('spans', '—')} |")
    builds = sorted({(x["target"], x["compiler"]) for row in rows.values()
                     if (x := row.get("evidence")) and "target" in x})
    lines += ["", *[f"- `{t}`, {c}, release + strip, JSONL" for t, c in builds],
              *profile_tables(data["profiles"]), "", "## Library index", "",
              "| Primary library | Locked version and scenario |", "|---|---|"]
    for lib, records in sorted(data["libraries"].items()):
        refs = [f"{r['version']} ({r['fixture']}, {r['status']})" for r in records]
        lines.append(f"| {lib} | {', '.join(refs)} |")
    lines += ["", "## Gaps in versioned coverage", "",
              "These targets lack primary suite coverage. The separate worker table records partial results. Links identify other experiments.", ""]
    for scope, libs in data["gaps"].items():
        def render(lib):
            refs = data["related_experiments"].get(lib, {})
            if not refs:
                return lib
            name = next(iter(refs))
            return f"[{lib}](../experiments/{name}/Cargo.toml)"
        lines.append(f"- **{scope}** — " + ", ".join(map(render, libs)))
    lines += ["", "## Sensor and test inventory", "",
              f"{decoders} registered decoders and {len(data['sensors']) - decoders} supporting components. "
              f"{len(data['hierarchy'])} directly referenced scenarios in "
              f"[{data['hierarchy_tests']} hierarchy tests](../{TEST.relative_to(ROOT)}). "
              f"[Jaeger export](../{SCENARIOS.relative_to(ROOT)}) selects {len(data['jaeger'])} scenarios.",
              "", "Rust counts are literal `#[test]` declarations in the source subtree. "
              "C counts are test files. A scenario name links a decoder to one hierarchy fixture. "
              "Components are listed separately from registered decoders.", "",
              "| Sensor | Representative scenario | Rust | C | Mapped fixtures |",
              "|---|---|---:|---:|---|"]
    for name, row in data["sensors"].items():
        strategy = {"tls-preload": "ld_preload_tls", "preload": "ld_preload",
                    "static-sensor": "static_memfd"}.get(name)
        fixtures = ", ".join(n for n, r in rows.items() if name in r["sensors"]
                             or strategy in r.get("evidence", {}).get("strategies", []))
        lines.append(f"| [{name}](../{row['source']}) | {row.get('scenario', 'component')} | "
                     f"{row['rust_tests']} | {len(row.get('c_tests', []))} | {fixtures or '—'} |")
    local = sorted(set(data["hierarchy"]) - set(data["jaeger"]))
    if local:
        lines += ["", "Scenarios referenced directly in tests outside the Jaeger export list — "
                  + ", ".join(f"`{s}`" for s in local) + "."]
    return re.sub(r"\]\((?!#|https?://)([^)]+)\)", repository_link, "\n".join(lines) + "\n")


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--check", action="store_true")
    args = parser.parse_args()
    data = collect()
    outputs = {"MATRIX.md": markdown(data), "compatibility.json": json.dumps(data, indent=2, sort_keys=True) + "\n"}
    for name, body in outputs.items():
        path = HERE / name
        if args.check:
            if not path.exists() or path.read_text() != body:
                raise SystemExit(f"{name} outdated. Run python3 compatibility/generate.py")
        else:
            path.write_text(body)


if __name__ == "__main__":
    main()
