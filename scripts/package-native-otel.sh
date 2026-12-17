#!/bin/sh
# Stage a stripped executable and its matching companion in a fresh image root.
set -eu
if [ "$#" -ne 2 ] || [ ! -f "$1" ] || [ -e "$2" ] || [ -L "$2" ]; then
    echo "usage: $0 UNSTRIPPED_EXECUTABLE NEW_IMAGE_ROOT" >&2
    exit 2
fi
app=$(realpath -- "$1")
out=$(realpath -m -- "$2")
name=$(basename -- "$app")
stage=$(mktemp -d "$out.tmp.XXXXXXXX")
trap 'rm -rf -- "$stage"' EXIT
probe=${SENSOR_PROBE:-sensor-probe}
"$probe" "$app" --emit-companion "$stage/usr/lib/debug" >/dev/null
mkdir -p "$stage/usr/bin"
strip --strip-all -o "$stage/usr/bin/$name" "$app"
# A packaging tool that removes the build ID would break runtime discovery.
id() { LC_ALL=C readelf -n "$1" | awk '/Build ID:/ {print $3; exit}'; }
before=$(id "$app")
test -n "$before" && test "$before" = "$(id "$stage/usr/bin/$name")" || {
    echo 'GNU build ID missing or changed during packaging' >&2
    exit 1
}
chmod 755 "$stage"
mv -T -- "$stage" "$out"
trap - EXIT
