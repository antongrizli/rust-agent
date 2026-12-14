#!/usr/bin/env python3
"""Extract & verify unique machine-code prologue signatures for ring / aws-lc-rs AEAD kernels.
Usage: python3 tools/scripts/extract-sigs.py <unstripped_elf> [length=48]
"""
import json, re, subprocess, sys
from pathlib import Path

PATTERNS = [
    r"aes_gcm_enc_kernel$",
    r"aes_gcm_dec_kernel$",
    r"gcm_gmult_(clmul|v8)$",
    r"chacha20_poly1305_(seal|open)(_sse41|_avx2)?$",
    r"aesni_gcm_(encrypt|decrypt)$",
]


def load_segments(path):
    segs = []
    for line in subprocess.check_output(["readelf", "-lW", path], text=True).splitlines():
        p = line.split()
        if len(p) >= 6 and p[0] == "LOAD":
            segs.append((int(p[1], 16), int(p[2], 16), int(p[4], 16)))
    return segs


def vaddr_to_off(segs, addr):
    for foff, vaddr, fsz in segs:
        if vaddr <= addr < vaddr + fsz:
            return foff + (addr - vaddr)
    return None


def main():
    if len(sys.argv) < 2:
        print("usage: extract-sigs.py <unstripped_elf> [sig_len=48]", file=sys.stderr)
        sys.exit(2)
    path = sys.argv[1]
    sig_len = int(sys.argv[2]) if len(sys.argv) > 2 else 48
    data = Path(path).read_bytes()
    segs = load_segments(path)
    out = []
    for line in subprocess.check_output(["nm", path], text=True).splitlines():
        parts = line.split()
        if len(parts) < 3:
            continue
        addr_s, _, name = parts[0], parts[1], parts[2]
        if not any(re.search(pat, name) for pat in PATTERNS):
            continue
        off = vaddr_to_off(segs, int(addr_s, 16))
        if off is None or off + sig_len > len(data):
            continue
        sig = data[off:off + sig_len]
        out.append({
            "symbol": name,
            "file_offset": hex(off),
            "length": sig_len,
            "unique_exact": data.count(sig) == 1,
            "hex": sig.hex(),
        })
    print(json.dumps({"binary": path, "signatures": out}, indent=2))


if __name__ == "__main__":
    main()
