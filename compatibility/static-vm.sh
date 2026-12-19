#!/bin/sh
# Exercise the exact Docker-built fixture with an x86-64 kernel on an ARM host.
set -eu
path=$1
bundle=$2
root="$path/root"
mkdir -p "$path/vm" "$root/bin" "$root/agent" "$root/tmp" "$root/proc" "$root/dev" "$root/sys"
docker run --rm --platform linux/amd64 -v "$path:/out" alpine:3.25 sh -ec '
    apk add --no-cache linux-virt busybox-static >/dev/null
    cp /boot/vmlinuz-virt /out/kernel
    cp /bin/busybox.static /out/root/bin/busybox'
cp "$bundle"/rust-agent-run "$bundle"/sensor-probe "$bundle"/static-sensor.bin "$root/agent/"
cp "$path/std-blocking" "$root/tmp/std-blocking"
cp "$path/sha" "$path/headers" "$path/compiler" "$path/vm/"
cp "$path/sha" "$root/sha"
cat > "$root/init" <<'GUEST'
#!/bin/busybox sh
/bin/busybox --install -s /bin
export PATH=/bin
mount -t proc proc /proc
mount -t sysfs sysfs /sys
mount -t devtmpfs devtmpfs /dev
ip link set lo up
echo "KERNEL $(uname -rm)"
sha256sum -c /sha || exit 1
timeout 15 /tmp/std-blocking || exit 1
export RUST_AGENT_BIN_DIR=/agent RUST_AGENT_CAPTURE_PLAIN_HTTP=1
timeout -k 3 30 /agent/rust-agent-run --service std-blocking --exporter jsonl \
    --spans-out /spans --meta-out /meta -- /tmp/std-blocking
echo "EXIT $?"
sha256sum -c /sha || exit 1
echo "META $(base64 /meta | tr -d '\n')"
echo "SPANS $(base64 /spans | tr -d '\n')"
poweroff -f
GUEST
chmod +x "$root/init"
(cd "$root" && find . -print | cpio -o -H newc > "$path/initrd")
python3 - "$path" <<'PY'
import base64
from pathlib import Path
import subprocess
import sys

path = Path(sys.argv[1])
cmd = ["qemu-system-x86_64", "-machine", "accel=tcg", "-cpu", "max", "-m", "512",
       "-nodefaults", "-display", "none", "-serial", "stdio", "-no-reboot",
       "-kernel", "kernel", "-initrd", "initrd",
       "-append", "quiet console=ttyS0 panic=1"]
with (path / "console").open("wb") as log:
    subprocess.run(cmd, cwd=path, stdout=log, timeout=120, check=True)
for line in (path / "console").read_bytes().splitlines():
    key, _, value = line.partition(b" ")
    if key in (b"SPANS", b"META", b"EXIT", b"KERNEL"):
        if key in (b"SPANS", b"META"):
            value = base64.b64decode(value, validate=True)
        (path / "vm" / key.decode().lower()).write_bytes(value)
PY
