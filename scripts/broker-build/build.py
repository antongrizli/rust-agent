"""Opt-in Cargo path overrides for the locked Linux broker clients."""
import hashlib
import io
import json
import os
from pathlib import Path
import subprocess
import sys
import tarfile
import tempfile
import tomllib

PINS = {
    "async-nats": ("0.47.0", "07d6f157065c3461096d51aacde0c326fa49f3f6e0199e204c566842cdaa5299"),
    "rdkafka": ("0.38.0", "5f1856d72dbbbea0d2a5b2eaf6af7fb3847ef2746e883b11781446a51dbc85c0"),
}


def instrument(root, name):
    if name == "async-nats":
        path = root / "src/client.rs"
        source = path.read_text()
        for method in ("publish", "publish_with_headers"):
            original = "None" if method == "publish" else "Some(headers)"
            old = f"headers: {original},"
            pos = source.index(old, source.index(f"pub async fn {method}<"))
            source = (source[:pos] + f"headers: rust_agent_headers({original}),"
                      + source[pos + len(old):])
        source += """
fn rust_agent_headers(mut headers: Option<HeaderMap>) -> Option<HeaderMap> {
    if !headers.as_ref().is_some_and(|h| h.iter().any(|(key,_)|
        AsRef::<str>::as_ref(key).eq_ignore_ascii_case("traceparent"))) {
        if let Some(value) = rust_agent_parent(b'N') {
            headers.get_or_insert_with(HeaderMap::new).insert("traceparent", value.as_str());
        }
    }
    headers
}
"""
    else:
        path = root / "src/producer/future_producer.rs"
        source = path.read_text()
        old = "let mut base_record = record.into_base_record(Box::new(tx));"
        pos = source.index(old, source.index("pub async fn send<K, P, T>")) + len(old)
        source = source[:pos] + """
        use crate::message::Headers as _;
        if !base_record.headers.as_ref().is_some_and(|headers|
            headers.iter().any(|h| h.key.eq_ignore_ascii_case("traceparent"))) {
            if let Some(value) = rust_agent_parent(b'K') {
                let headers = base_record.headers.take().unwrap_or_else(OwnedHeaders::new);
                base_record.headers = Some(headers.insert(crate::message::Header {
                    key: "traceparent", value: Some(value.as_str())
                }));
            }
        }
""" + source[pos:]
    path.write_text(source + Path(__file__).with_name("parent.rs").read_text())


def prepare(directory, name, cache):
    version, checksum = PINS[name]
    crate = f"{name}-{version}"
    path = next(cache.glob(f"index.crates.io-*/{crate}.crate"), None)
    if path is None:
        raise SystemExit(f"Run cargo fetch --locked to cache {crate} first")
    blob = path.read_bytes()
    if hashlib.sha256(blob).hexdigest() != checksum:
        raise ValueError(f"Unexpected archive for {crate}")
    with tarfile.open(fileobj=io.BytesIO(blob), mode="r:gz") as archive:
        for member in archive:
            parts = Path(member.name).parts
            if not parts or parts[0] != crate or ".." in parts or not member.isfile():
                raise ValueError(f"Unexpected crate member {member.name}")
            dest = directory / member.name
            dest.parent.mkdir(parents=True, exist_ok=True)
            dest.write_bytes(archive.extractfile(member).read())
    root = directory / crate
    instrument(root, name)
    return str(root)


def main(args):
    packages = tomllib.loads(Path("Cargo.lock").read_text())["package"]
    names = []
    for package in packages:
        name = package["name"]
        if name in PINS:
            if (package["version"], package.get("checksum")) != PINS[name]:
                raise SystemExit(f"Unsupported broker dependency {name} {package['version']}")
            names.append(name)
    if not names:
        raise SystemExit("No supported broker dependencies in Cargo.lock")
    cache = Path(os.getenv("CARGO_HOME", Path.home() / ".cargo")) / "registry/cache"
    with tempfile.TemporaryDirectory(prefix="rust-agent-brokers-") as tmp:
        paths = [prepare(Path(tmp), name, cache) for name in names]
        subprocess.run(["cargo", "--config", "paths=" + json.dumps(paths),
                        "build", "--locked", *args], check=True)


if __name__ == "__main__":
    main(sys.argv[1:])
