"""Run inside the offline experiment container after the normal locked build."""
from pathlib import Path
import shutil
import subprocess
import tempfile

for variant in ("ordinary", "stripped", "dynamic"):
    symbols = subprocess.check_output(["nm", "-DC", "/target/" + variant], text=True)
    matches = [s for s in symbols.splitlines()
               if any(name in s for name in ("hyper::", "hyper_util::", "reqwest::"))]
    print(variant, "HTTP dynamic symbols", len(matches), flush=True)
    assert not matches, matches[:3]
    assert not any("tokio::" in line for line in symbols.splitlines())
    print(variant, "Tokio dynamic symbols 0", flush=True)

with tempfile.TemporaryDirectory() as tmp:
    root = Path(tmp)
    for project in ("context-lab", "trace-context"):
        shutil.copytree(project, root / project, ignore=shutil.ignore_patterns("target"))
    source, = Path("/usr/local/cargo/registry/src").glob("*/hyper-1.13.1")
    shutil.copytree(source, root / "hyper")
    dispatch = root / "hyper/src/client/dispatch.rs"
    code = dispatch.read_text()
    # Carry the sender task ID in the same envelope as the request and callback.
    for old, new, count in [
        ("struct Envelope<T, U>(Option<(T, Callback<T, U>)>);",
         "struct Envelope<T, U>(Option<(T, Callback<T, U>)>, tokio::task::Id);", 1),
        ("Some(tx))))))", "Some(tx)))), tokio::task::id()))", 4),
        ('item.map(|mut env| env.0.take().expect("envelope not dropped"))',
         'item.map(|mut env| { eprintln!("transfer {:?} {:?}", env.1, tokio::task::id());'
         ' env.0.take().expect("envelope not dropped") })', 1),
    ]:
        assert code.count(old) == count, old
        code = code.replace(old, new)
    poll = "match self.inner.poll_recv(cx) {"
    assert code.count(poll) == 1
    code = code.replace(poll, """
        let probe = std::task::Waker::from(std::sync::Arc::new(WakeProbe {
            original: cx.waker().clone(),
            receiver: tokio::task::id(),
        }));
        match self.inner.poll_recv(&mut Context::from_waker(&probe)) {
    """)
    dispatch.write_text(code + Path("context-lab/wake_probe.rs").read_text())
    lab = root / "context-lab"
    with (lab / "Cargo.toml").open("a") as manifest:
        manifest.write('\n[patch.crates-io]\nhyper = { path = "../hyper" }\n')
    subprocess.run(["cargo", "build", "--release", "--offline", "--example", "dispatch"],
                   cwd=lab, check=True)
    for mode in ("single", "multi"):
        counts = [0, 0]
        for trial in range(30):
            result = subprocess.run(["/target/release/examples/dispatch", mode], timeout=15,
                                    stderr=subprocess.PIPE, text=True, check=True)
            if trial == 0:
                print(mode, result.stderr, sep="\n", end="")
            rows = [line.split() for line in result.stderr.splitlines()]
            events = [row for row in rows if row[0] != "wake"]
            assert [row[0] for row in events] == ["caller", "transfer"] * 2
            first, a, second, b = events
            assert first[1] == a[1] and second[1] == b[1]
            assert a[2] == b[2] and len({a[1], b[1], a[2]}) == 3
            for index, transfer in enumerate((a, b)):
                counts[index] += ["wake", *transfer[1:]] in rows
        print(mode, "matching wake pairs in 30 runs", counts)
        if mode == "single":
            assert counts == [0, 30], counts
