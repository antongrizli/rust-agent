"""Generate offline flame graphs for this fixture from perf script stacks."""
from collections import Counter, defaultdict
from pathlib import Path
import json
import re
import subprocess
import sys


def samples(data):
    raw = subprocess.check_output(
        ["perf", "script", "-i", data, "-F", "comm,ip,sym,dso"],
        text=True, errors="replace")
    for block in raw.strip().split("\n\n"):
        thread, *lines = block.splitlines()
        stack = []
        for line in lines:
            match = re.match(r"\s*[0-9a-f]+ (.*) \((.*)\)$", line)
            if not match:
                raise ValueError(line)
            name, module = match.groups()
            name = re.sub(r"0x[0-9a-f]+", "?", name)
            stack.append(Path(module).name + " · " + name)
        yield thread.strip(), stack or ["unknown"]


def graph(folder):
    tree = [0, {}]
    inclusive = defaultdict(Counter)
    leaves = defaultdict(Counter)
    for thread, stack in samples(folder / "perf.data"):
        leaves[thread][stack[0]] += 1
        inclusive[thread].update(set(stack))
        node = tree
        node[0] += 1
        for name in [thread, *reversed(stack)]:
            node = node[1].setdefault(name, [0, {}])
            node[0] += 1
    report = (folder / "perf.log").read_text()
    expected = int(re.search(r"[(](\d+) samples", report)[1])
    if not expected or expected != tree[0]:
        raise ValueError((folder, expected, tree[0]))
    stats = {t: dict(samples=sum(c.values()), self_top=c.most_common(20),
                     inclusive_top=inclusive[t].most_common(50)) for t, c in leaves.items()}
    (folder / "hotspots.json").write_text(json.dumps(stats, indent=2))
    print(folder.name, tree[0], {t: v["samples"] for t, v in stats.items()})
    return tree


if __name__ == "__main__":
    root = Path(sys.argv[1])
    trees = {d.name: graph(d) for d in sorted(root.iterdir()) if (d / "summary.json").exists()}
    template = Path(__file__).with_name("flame.html").read_text()
    data = json.dumps(trees, separators=(",", ":")).replace("<", r"\u003c")
    (root / "flame.html").write_text(template.replace("/*DATA*/", data))
