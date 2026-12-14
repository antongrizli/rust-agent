# Source after changing to the repository or experiments directory.
arch=${RUST_AGENT_ARCH:-arm64}
case "$arch" in
    arm64) digest=6757e19ce30d85d3a0bcbdcbdd629812e31e1ccc6e19a996e04a30777df51a8a; triple=aarch64-unknown-linux-gnu ;;
    amd64) digest=544d4010f765adba2f996d292a7c7e17ba6e980e9e55752568d861fa292bd601; triple=x86_64-unknown-linux-gnu ;;
    *) echo "Unsupported RUST_AGENT_ARCH: $arch" >&2; exit 2 ;;
esac
platform=linux/$arch
target_volume=rust-agent-target-$arch
image=rust:1-bookworm@sha256:$digest
