FROM alpine:3.25
ARG TARGETARCH
LABEL org.opencontainers.image.source="https://github.com/antongrizli/rust-agent"
COPY rust-agent-linux-${TARGETARCH}/ /opt/rust-agent/
WORKDIR /opt/rust-agent
RUN sha256sum -c SHA256SUMS
ENTRYPOINT ["/opt/rust-agent/rust-agent-run"]
