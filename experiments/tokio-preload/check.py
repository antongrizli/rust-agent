import collections
import sys

cancel = sys.argv[2] == "cancel"
services = ("slow", "retry") if cancel else ("b",)
roots = {}
out = collections.defaultdict(dict)
received = collections.Counter()
tables = 0
for line in sys.stdin:
    if line.startswith("tables "):
        _, number, profile = line.split()
        expected = {"release": "outlined", "fat": "inlined"}[sys.argv[1]]
        versions = {"Cargo.toml": "tokio-1.54.2/hyper-1.13.1",
                    "cancel": "tokio-1.54.2/hyper-1.13.1",
                    "compat/Cargo.toml": "tokio-1.54.1/hyper-1.12.0"}
        assert profile == f"{versions[sys.argv[2]]}/{expected}", profile
        tables = int(number)
        continue
    direction, path, inherited, waiter, fd, task, reason, reads = line.split()
    _, service, value = path.split("/")
    i = int(value)
    if direction == "in":
        received[service, i] += 1
        if service == "a":
            assert i not in roots and int(inherited) > 0
            roots[i] = int(inherited)
    elif service in services:
        assert i not in out[service]
        out[service][i] = (int(waiter), task, reason, int(reads))

assert tables, "sensor did not select a profile"
assert set(roots) == set(range(120)) and len(set(roots.values())) == 120
if not cancel:
    for i in range(1000, 1010):
        assert out["b"].pop(i)[0] == 0, ("false background link", i)
    assert len({x[1] for x in out["b"].values()}) < 120
for service in services:
    assert roots.keys() == out[service].keys()
    counts = collections.Counter()
    calls = fast = 0
    for i, (parent, task, reason, reads) in out[service].items():
        assert received[service, i] == 1, (service, i)
        assert parent in (0, roots[i]), (service, i, parent, roots[i])
        assert (reason == "ok") == bool(parent)
        counts[reason] += 1
        calls += reads
        fast += reads == 0
    print(service, dict(counts), "reads", calls, "fast", fast)
    assert counts["ok"] >= 114
    if sys.argv[3:4] in (["wake"], ["rings"], ["binary"]) and not cancel:
        assert fast, "Waker profile silently fell back for every request"
