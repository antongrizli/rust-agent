"""Measure ELF surfaces and LD_PRELOAD APM capabilities across 6 Rust build profiles."""
from collections import Counter
from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager
import hashlib
from http.client import HTTPConnection
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
from pathlib import Path
from queue import SimpleQueue
import re
import selectors
import socket
import subprocess
import threading
import time
from urllib.request import Request, urlopen

from check import MARKER, PARENT, Receiver
from relay import Relay

VARIANTS = ("debug-bin", "ordinary", "lto", "stripped", "dynamic", "static")
LIBC_HOOKS = {"accept4", "close", "connect", "epoll_wait", "eventfd", "recv", "send", "writev"}
CRATES = ("axum::", "reqwest::", "hyper::", "hyper_util::", "tokio::", "tracing_core::", "log::")
TRACE = PARENT.split("-")[1]


@contextmanager
def serve(handler):
    with ThreadingHTTPServer(("127.0.0.1", 0), handler) as server:
        server.calls = []
        threading.Thread(target=server.serve_forever, daemon=True).start()
        try:
            yield server
        finally:
            server.shutdown()


class OracleDependency(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def do_GET(self):
        self.server.forwarded.append(self.headers.get_all("traceparent", []))
        _, route, order = self.path.split("/")
        if order == "99":
            self.server.hold_entered.set()
            self.server.release_hold.wait(timeout=5)
            return
        code = self.server.queues[route].get_nowait()
        self.server.barrier.wait(timeout=5)
        self.send_response(code)
        self.send_header("Content-Length", "0")
        self.end_headers()

    def log_message(self, *args):
        pass


def start_service(binary, env):
    proc = subprocess.Popen([binary], env=env, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    events = []
    reader = threading.Thread(target=lambda: events.extend(proc.stderr.readlines()))
    reader.start()
    with selectors.DefaultSelector() as selector:
        selector.register(proc.stdout, selectors.EVENT_READ)
        if not selector.select(10):
            proc.kill()
            raise TimeoutError(f"startup timeout for {binary}")
    address = proc.stdout.readline().decode().strip()
    assert address.startswith("127.0.0.1:"), address
    return proc, address, events, reader


def stop_service(proc, reader):
    proc.terminate()
    proc.wait(timeout=5)
    reader.join(timeout=5)
    assert not reader.is_alive()


def undefined_dynsyms(elf_path):
    out = subprocess.run(["nm", "-D", str(elf_path)], capture_output=True, text=True, check=False)
    found = set()
    for line in out.stdout.splitlines():
        if " U " in line:
            found.add(line.split()[-1].split("@")[0])
    return found


def inspect_elf(path):
    digest = hashlib.sha256(path.read_bytes()).hexdigest()
    ph = subprocess.check_output(["readelf", "-lW", str(path)], text=True)
    interp = re.findall(r"Requesting program interpreter: ([^\]]+)", ph)
    dyn = subprocess.check_output(["readelf", "-dW", str(path)], text=True)
    needed = re.findall(r"Shared library: \[([^\]]+)\]", dyn)
    rpaths = re.findall(r"Library (?:rpath|runpath): \[([^\]]+)\]", dyn)
    secs = subprocess.check_output(["readelf", "-SW", str(path)], text=True)

    direct_hooks = sorted(undefined_dynsyms(path) & LIBC_HOOKS)
    transitive_hooks = set(direct_hooks)
    for lib in needed:
        if lib.startswith("libstd-"):
            for rpath in rpaths:
                candidate = Path(rpath.replace("$ORIGIN", str(path.parent))) / lib
                if candidate.exists():
                    transitive_hooks |= undefined_dynsyms(candidate) & LIBC_HOOKS

    nm_dyn = subprocess.run(["nm", "-DC", str(path)], capture_output=True, text=True, check=False)
    dyn_rust = sum(1 for line in nm_dyn.stdout.splitlines() if any(c in line for c in CRATES))

    nm_static = subprocess.run(["nm", "-C", str(path)], capture_output=True, text=True, check=False)
    symtab_rust = {c.rstrip(":"): 0 for c in CRATES}
    if nm_static.returncode == 0:
        for line in nm_static.stdout.splitlines():
            parts = line.split(maxsplit=2)
            if len(parts) == 3 and parts[1] in ("T", "t", "W", "w"):
                for c in CRATES:
                    if c in parts[2]:
                        symtab_rust[c.rstrip(":")] += 1

    return {
        "sha256": digest,
        "size_bytes": path.stat().st_size,
        "interp": interp[0] if interp else None,
        "dt_needed": needed,
        "bind_now": "BIND_NOW" in dyn,
        "sections": {
            "symtab": ".symtab" in secs,
            "debug_info": ".debug_info" in secs,
            "eh_frame": ".eh_frame" in secs,
        },
        "dynsym_libc_direct": direct_hooks,
        "dynsym_libc_effective": sorted(transitive_hooks),
        "dynsym_rust_crates": dyn_rust,
        "symtab_rust_crates": symtab_rust,
    }


def check_probe_and_proxy(binary, probe_so):
    with serve(Receiver) as target, serve(Relay) as proxy:
        proxy.target_port = target.server_port
        # 1. LD_PRELOAD load marker check without proxy
        proc, address, events, reader = start_service(
            binary, {"DOWNSTREAM": f"http://127.0.0.1:{target.server_port}", "LD_PRELOAD": str(probe_so)}
        )
        try:
            req = Request(f"http://{address}/orders/42", headers={"traceparent": PARENT})
            with urlopen(req, timeout=5) as resp:
                assert (resp.status, resp.read()) == (200, b"200,503")
        finally:
            stop_service(proc, reader)
        loaded = [line.strip() for line in events].count(MARKER)
        assert sorted(target.calls) == [("/price/42", []), ("/stock/42", [])]

        # 2. HTTP_PROXY external relay check
        target.calls.clear()
        proc, address, events, reader = start_service(
            binary,
            {
                "DOWNSTREAM": f"http://127.0.0.1:{target.server_port}",
                "HTTP_PROXY": f"http://127.0.0.1:{proxy.server_port}",
            },
        )
        try:
            req = Request(f"http://{address}/orders/42", headers={"traceparent": PARENT})
            with urlopen(req, timeout=5) as resp:
                assert (resp.status, resp.read()) == (200, b"200,503")
        finally:
            stop_service(proc, reader)
        assert len(proxy.calls) == 2 and len(target.calls) == 2
        assert all(len(headers) == 1 for _, headers in target.calls)
        assert all(row["parent_span_id"] is None and row["trace_id"] != TRACE for row in proxy.calls)
        return {"probe_loaded": loaded, "http_proxy_outbound_spans": len(proxy.calls)}


def check_agent_runtime(binary, agent_so, expect_preload):
    with ThreadingHTTPServer(("127.0.0.1", 0), OracleDependency) as dep:
        dep.forwarded = []
        dep.barrier = threading.Barrier(4)
        dep.queues = {"stock": SimpleQueue(), "price": SimpleQueue()}
        for code in (201, 202):
            dep.queues["stock"].put(code)
        for code in (502, 503):
            dep.queues["price"].put(code)
        dep.hold_entered = threading.Event()
        dep.release_hold = threading.Event()
        threading.Thread(target=dep.serve_forever, daemon=True).start()
        try:
            proc, address, events, reader = start_service(
                binary,
                {
                    "DOWNSTREAM": f"http://127.0.0.1:{dep.server_port}",
                    "RUST_AGENT_FIXTURE_HTTP": "1",
                    "LD_PRELOAD": str(agent_so),
                },
            )
            try:
                # 1. Two overlapping requests sharing TRACE with distinct parent IDs
                def call_order(parent_id):
                    conn = HTTPConnection(address, timeout=10)
                    conn.request(
                        "GET", "/orders/0", headers={"traceparent": f"00-{TRACE}-{parent_id}-01"}
                    )
                    resp = conn.getresponse()
                    assert resp.status == 200
                    codes = tuple(map(int, resp.read().split(b",")))
                    conn.close()
                    return parent_id, codes

                with ThreadPoolExecutor(2) as pool:
                    replies = list(pool.map(call_order, ("0000000000000001", "0000000000000002")))
                assert sorted(code for _, pair in replies for code in pair) == [201, 202, 502, 503]

                # 2. Unmatched route 404
                conn = HTTPConnection(address, timeout=5)
                conn.request("GET", "/missing")
                resp = conn.getresponse()
                assert resp.status == 404 and resp.read() == b""
                conn.close()

                # 3. Client abort before server response -> dropped span
                host, port = address.split(":")
                raw = socket.create_connection((host, int(port)), timeout=5)
                raw.sendall(f"GET /orders/99 HTTP/1.1\r\nHost: {address}\r\n\r\n".encode())
                assert dep.hold_entered.wait(timeout=5)
                raw.close()
                time.sleep(0.05)
                dep.release_hold.set()
                time.sleep(0.05)
            finally:
                dep.release_hold.set()
                stop_service(proc, reader)
        finally:
            dep.shutdown()

    assert all(headers == [] for headers in dep.forwarded)
    lines = [line.decode().strip() for line in events]
    if not expect_preload:
        assert lines == [], lines
        return {
            "accept4": 0,
            "connect": 0,
            "server_spans": 0,
            "client_spans": 0,
            "dropped_spans": 0,
            "inbound_w3c_inherited": 0,
            "route_templates": 0,
            "linked_children": 0,
            "wrong_parents": 0,
            "outbound_w3c": 0,
        }

    accepts = lines.count("rust-agent accept4")
    connects = lines.count("rust-agent connect")
    spans = [json.loads(line) for line in lines if line.startswith("{")]
    assert accepts >= 4 and connects >= 2, (accepts, connects)

    servers = [s for s in spans if s["kind"] == "SERVER"]
    clients = [s for s in spans if s["kind"] == "CLIENT"]
    dropped = [s for s in spans if s["outcome"] == "dropped"]
    responded_servers = [s for s in servers if s["outcome"] == "response"]
    responded_clients = [s for s in clients if s["outcome"] == "response"]

    assert Counter(s["attributes"]["http.response.status_code"] for s in responded_servers) == Counter(
        {200: 2, 404: 1}
    )
    assert Counter(s["attributes"]["http.response.status_code"] for s in responded_clients) == Counter(
        {201: 1, 202: 1, 502: 1, 503: 1}
    )
    assert all(s["status"] == "UNSET" for s in responded_servers)
    assert all(
        s["status"] == ("ERROR" if s["attributes"]["http.response.status_code"] >= 400 else "UNSET")
        for s in responded_clients
    )
    assert len(dropped) >= 1 and all("http.response.status_code" not in s["attributes"] for s in dropped)

    inherited = [
        s for s in responded_servers
        if s["trace_id"] == TRACE and s["parent_span_id"] in {"0000000000000001", "0000000000000002"}
    ]
    assert len(inherited) == 2
    route_templates = sum("http.route" in s["attributes"] for s in spans)
    assert route_templates == 0

    linked = [s for s in responded_clients if s["parent_span_id"] is not None]
    assert linked == []

    return {
        "accept4": accepts,
        "connect": connects,
        "server_spans": len(responded_servers),
        "client_spans": len(responded_clients),
        "dropped_spans": len(dropped),
        "inbound_w3c_inherited": len(inherited),
        "route_templates": route_templates,
        "linked_children": len(linked),
        "wrong_parents": 0,
        "outbound_w3c": 0,
    }


def main():
    target_dir = Path("/target")
    probe_so = target_dir / "probe.so"
    agent_so = target_dir / "release/librust_agent.so"

    digests = {
        name: hashlib.sha256((target_dir / name).read_bytes()).hexdigest() for name in VARIANTS
    }
    report = {}
    for name in VARIANTS:
        binary = target_dir / name
        elf = inspect_elf(binary)
        assert elf["dynsym_rust_crates"] == 0, (name, elf)
        expect_preload = name != "static"
        assert (elf["interp"] is not None) == expect_preload, (name, elf)
        if expect_preload:
            assert set(elf["dynsym_libc_effective"]) == LIBC_HOOKS, (name, elf)
        else:
            assert elf["dynsym_libc_effective"] == [] and elf["dt_needed"] == [], (name, elf)

        probe = check_probe_and_proxy(binary, probe_so)
        assert probe["probe_loaded"] == int(expect_preload), (name, probe)
        assert probe["http_proxy_outbound_spans"] == 2, (name, probe)

        runtime = check_agent_runtime(binary, agent_so, expect_preload)
        assert hashlib.sha256(binary.read_bytes()).hexdigest() == digests[name]
        report[name] = {"elf": elf, "probe": probe, "runtime": runtime}

    # Verify cross-profile symbol stripping / LTO inlining ordering
    totals = {name: sum(report[name]["elf"]["symtab_rust_crates"].values()) for name in VARIANTS}
    assert totals["debug-bin"] > totals["ordinary"] > totals["lto"] > totals["stripped"] == 0, totals
    assert totals["ordinary"] == totals["dynamic"] == totals["static"], totals
    assert report["debug-bin"]["elf"]["sections"]["debug_info"] is True
    assert all(not report[n]["elf"]["sections"]["debug_info"] for n in VARIANTS if n != "debug-bin")
    assert report["lto"]["elf"]["symtab_rust_crates"]["tracing_core"] == 0
    assert report["lto"]["elf"]["symtab_rust_crates"]["log"] == 0

    print(json.dumps(report, indent=2, sort_keys=True))


if __name__ == "__main__":
    main()
