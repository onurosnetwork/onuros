# Development-only read-only daemon image.
# Consensus validation, inbound block admission, mining, and Stratum are disabled.
FROM rust:1.100-bookworm AS builder
WORKDIR /src
COPY . .
RUN cargo build --release --locked -p onuros-daemon

FROM debian:bookworm-slim AS runtime
RUN useradd --system --uid 10001 --home-dir /app onuros \
    && mkdir -p /data \
    && chown -R onuros:onuros /data
COPY --from=builder /src/target/release/onuros-daemon /usr/local/bin/onuros-daemon
USER onuros
VOLUME ["/data"]
EXPOSE 8545
ENTRYPOINT ["/usr/local/bin/onuros-daemon"]
CMD ["--rpc-port", "8545", "--p2p-port", "0", "--stratum-port", "0", "--bind", "0.0.0.0", "--db", "/data/node.redb", "--prune-after", "0"]
