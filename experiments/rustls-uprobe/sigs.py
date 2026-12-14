"""Locate ring AEAD kernels by 64-byte machine-code signature (works without symbols)."""
import subprocess
from pathlib import Path

REF = "/target/rrp/release"   # unstripped reference with symbols
NAMES = {"enc": "ring_core_0_17_14__aes_gcm_enc_kernel", "dec": "ring_core_0_17_14__aes_gcm_dec_kernel",
         "ctr": "ring_core_0_17_14__aes_hw_ctr32_encrypt_blocks"}


def sym_off(path, name):
    addr = next(int(l.split()[0], 16) for l in subprocess.check_output(["nm", path], text=True).splitlines()
                if l.endswith(" " + name))
    for l in subprocess.check_output(["readelf", "-lW", path], text=True).splitlines():
        p = l.split()
        if len(p) >= 6 and p[0] == "LOAD":
            foff, vaddr, fsz = int(p[1], 16), int(p[2], 16), int(p[4], 16)
            if vaddr <= addr < vaddr + fsz:
                return foff + addr - vaddr, addr
    raise SystemExit("no segment")


SIGS = {}
for k, n in NAMES.items():
    off, _ = sym_off(REF, n)
    SIGS[k] = Path(REF).read_bytes()[off:off + 64]


def find(path):
    data = Path(path).read_bytes()
    return {k: data.find(s) for k, s in SIGS.items() if data.count(s) == 1}
