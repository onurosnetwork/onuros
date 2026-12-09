# Multi-Stage Production Dockerfile for Wormhole Post-Quantum Node
# Build context expected at parent directory containing onuros-mayo and wormhole-chain

FROM rust:1.85-bookworm AS builder

WORKDIR /build

# Copy cryptographic core and blockchain workspace
COPY onuros-mayo /build/onuros-mayo
COPY wormhole-chain /build/wormhole-chain

WORKDIR /build/wormhole-chain
RUN cargo build --release -p wormhole-daemon -p wormhole-wallet

# Production runtime image
FROM debian:bookworm-slim

RUN apt-get update && apt-get install -y --no-install-recommends \
    ca-certificates \
    curl \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /app

COPY --from=builder /build/wormhole-chain/target/release/wormhole-daemon /usr/local/bin/wormhole-daemon
COPY --from=builder /build/wormhole-chain/target/release/wormhole-cli /usr/local/bin/wormhole-cli

# Persistent database storage
VOLUME ["/data"]

# P2P Port: 9000, RPC & WebSocket Port: 8545
EXPOSE 9000 8545

ENTRYPOINT ["wormhole-daemon"]
CMD ["--rpc-port", "8545", "--p2p-port", "9000", "--bind", "0.0.0.0", "--db", "/data/node.redb", "--mine", "--assemble-interval", "5"]
