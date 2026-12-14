FROM rust:1-bookworm@sha256:6757e19ce30d85d3a0bcbdcbdd629812e31e1ccc6e19a996e04a30777df51a8a
RUN apt-get update -qq && apt-get install -y --no-install-recommends bpftrace clang libbpf-dev gcc && rm -rf /var/lib/apt/lists/*
