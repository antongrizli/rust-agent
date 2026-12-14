#!/bin/sh
set -eu
cd "$(dirname "$0")/../.."
. ./docker-platform.sh
docker run --rm --platform "$platform" --network none \
    -v "$PWD":/src:ro -w /src/experiments/tokio-preload \
    -v "$target_volume":/target -v rust-agent-registry:/usr/local/cargo/registry \
    -e SENSORS="${SENSORS:-probe index wake rings binary}" -e CARGO_TARGET_DIR=/target/async-corr "$image" bash -o pipefail -ec '
gcc -Wall -Wextra -Werror -O2 -shared -fPIC probe.c -o /tmp/probe.so -ldl
gcc -Wall -Wextra -Werror -O2 -shared -fPIC -DINDEX_ARC probe.c -o /tmp/index.so -ldl
gcc -Wall -Wextra -Werror -O2 -DINDEX_ARC test.c -o /tmp/test-index -ldl
/tmp/test-index
gcc -Wall -Wextra -Werror -O2 -DWAKE_PROBE -shared -fPIC probe.c -o /tmp/wake.so -ldl
gcc -Wall -Wextra -Werror -O2 -DWAKE_PROBE test.c -o /tmp/test-wake -ldl
/tmp/test-wake
gcc -Wall -Wextra -Werror -O2 test.c -o /tmp/test -ldl
/tmp/test
rustc --edition 2024 --test /src/core/agent-runner/examples/tokio-events.rs -o /tmp/test-reader
/tmp/test-reader
rustc --edition 2024 -O /src/core/agent-runner/examples/tokio-events.rs -o /tmp/reader
for kind in rings binary; do
    flags="-DWAKE_PROBE -DTHREAD_RINGS"
    if [ "$kind" = binary ]; then flags="$flags -DBINARY_EVENTS"; fi
    gcc -Wall -Wextra -Werror -O2 $flags -shared -fPIC probe.c -o /tmp/$kind.so -ldl
    gcc -Wall -Wextra -Werror -O2 $flags test.c -o /tmp/test-$kind -ldl
    /tmp/test-$kind
done
capture_events() {
    if [ "$sensor" = binary ]; then
        # The reader is a live consumer, separate from application logs.
        timeout 15 env LD_PRELOAD=/tmp/binary.so TOKIO_LAB_FD=3 /tmp/app 3>&1 1>/dev/null 2>/tmp/events |
            /tmp/reader >/tmp/decoded
        cat /tmp/decoded >>/tmp/events
    else
        timeout 15 env LD_PRELOAD=/tmp/$sensor.so /tmp/app 2>/tmp/events
    fi
}
# Only change the sensor. The exact same stripped app must still run.
cp probe.c events.h /tmp/
sed "s/tokio-1.54.[12]/tokio-0.0.0/g" profile.h >/tmp/profile.h
gcc -Wall -Wextra -Werror -O2 -shared -fPIC /tmp/probe.c -o /tmp/unknown.so -ldl
# Keep the versions but invalidate both instruction signatures.
sed "s/0x7100051f/0x7100051e/g; s/0xf240041f/0xf240041e/g; s/0xb6/0xb5/g; s/0xe1/0xe2/g" profile.h >/tmp/profile.h
gcc -Wall -Wextra -Werror -O2 -shared -fPIC /tmp/probe.c -o /tmp/wrong-code.so -ldl
for manifest in Cargo.toml compat/Cargo.toml; do
for profile in release fat; do
    echo "$manifest $profile"
    cargo build --manifest-path "$manifest" --offline --locked --profile "$profile"
    cp "$CARGO_TARGET_DIR/$profile/tokio-preload-fixture" /tmp/app
    strip /tmp/app
    sha256sum /tmp/app >/tmp/hash
    /tmp/app
    timeout 10 env LD_PRELOAD=/tmp/unknown.so /tmp/app 2>/tmp/skipped
    test ! -s /tmp/skipped
    echo "unknown profile skipped"
    timeout 10 env LD_PRELOAD=/tmp/wrong-code.so /tmp/app 2>/tmp/skipped
    grep -q "^rejected poll " /tmp/skipped
    test "$(wc -l </tmp/skipped)" -eq 1
    echo "wrong poll signature skipped"
    for sensor in ${SENSORS:-probe index wake rings binary}; do
      echo "$sensor"
      for i in $(seq 1 10); do
        capture_events
        python3 check.py "$profile" "$manifest" "$sensor" </tmp/events
      done
    done
    sha256sum -c /tmp/hash
done
done
cargo build --offline --locked --release --example cancel
cp "$CARGO_TARGET_DIR/release/examples/cancel" /tmp/app
strip /tmp/app
sha256sum /tmp/app >/tmp/hash
timeout 15 /tmp/app
for sensor in ${SENSORS:-probe index wake rings binary}; do
  echo "$sensor"
  for i in $(seq 1 10); do
    capture_events
    python3 check.py release cancel "$sensor" </tmp/events
  done
done
sha256sum -c /tmp/hash
case " ${SENSORS:-probe index wake rings binary} " in
  *" binary "*)
    cargo build --offline --locked --release
    cp "$CARGO_TARGET_DIR/release/tokio-preload-fixture" /tmp/fixture
    cargo build --offline --locked --release --example steady
    cp "$CARGO_TARGET_DIR/release/examples/steady" /tmp/steady
    strip /tmp/fixture /tmp/steady
    python3 resilience.py
    ;;
esac
'
