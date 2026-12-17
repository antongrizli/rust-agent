#!/bin/sh
# Build freestanding PIC static-sensor.bin (default: arm64; set RUST_AGENT_ARCH=amd64 for x86_64).
set -eu
cd "$(dirname "$0")/../../.."
. ./docker-platform.sh
alpine_image=${RUST_AGENT_ALPINE_IMAGE:-alpine:3.25}
out="$PWD/target/linux-$arch"
mkdir -p "$out"

docker run --rm --platform "$platform" -v "$PWD/sensors/capture:/capture:ro" -v "$out:/out" \
    "$alpine_image" sh -ec '
    apk add --no-cache gcc musl-dev linux-headers binutils >/dev/null
    mkdir -p /tmp/build
    EXTRA=""
    case "$(uname -m)" in aarch64) EXTRA="-mno-outline-atomics" ;; esac
    gcc -O2 -Wall -Wextra -Werror -fpie -fno-plt -ffreestanding -nostdlib \
        -fno-stack-protector -fno-asynchronous-unwind-tables -fvisibility=hidden $EXTRA \
        -c /capture/static-sensor/src/entry.S -o /tmp/build/entry.o
    gcc -O2 -Wall -Wextra -Werror -fpie -fno-plt -ffreestanding -nostdlib \
        -fno-stack-protector -fno-asynchronous-unwind-tables -fvisibility=hidden $EXTRA \
        -c /capture/static-sensor/src/static_sensor.c -o /tmp/build/static_sensor.o
    ld -T /capture/static-sensor/sensor.ld --no-dynamic-linker -static -Bsymbolic \
        /tmp/build/entry.o /tmp/build/static_sensor.o -o /tmp/build/static-sensor.elf
    if readelf -r /tmp/build/static-sensor.elf | grep -q "R_"; then
        echo "ERROR: static-sensor.elf contains relocations!" >&2
        readelf -r /tmp/build/static-sensor.elf >&2
        exit 1
    fi
    if readelf -S /tmp/build/static-sensor.elf | grep -q " \.got"; then
        echo "ERROR: static-sensor.elf contains .got section!" >&2
        readelf -S /tmp/build/static-sensor.elf >&2
        exit 1
    fi
    objcopy -O binary /tmp/build/static-sensor.elf /out/static-sensor.bin.new
    mv /out/static-sensor.bin.new /out/static-sensor.bin
    ls -lh /out/static-sensor.bin
'
