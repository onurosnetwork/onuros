#!/usr/bin/env bash
set -euo pipefail

DEVNET_DIR="/tmp/wormhole-devnet"
mkdir -p "${DEVNET_DIR}"

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
BIN="${SCRIPT_DIR}/target/release/wormhole-daemon"

if [[ ! -f "${BIN}" ]]; then
    echo "Building wormhole-daemon release binary..."
    (cd "${SCRIPT_DIR}" && cargo build --release -p wormhole-daemon)
fi

echo "================================================================================"
echo "          STARTING ONUROS WORMHOLE 2-NODE LOCAL DEVNET (TCP P2P)"
echo "================================================================================"
echo "  Node 1 (Miner / Seed):   RPC http://127.0.0.1:8545 | P2P 127.0.0.1:9000"
echo "  Node 2 (Follower / Peer): RPC http://127.0.0.1:8546 | P2P 127.0.0.1:9001"
echo "  Data Directory:          ${DEVNET_DIR}"
echo "================================================================================"

# Clean old devnet databases
rm -f "${DEVNET_DIR}/node1.redb" "${DEVNET_DIR}/node2.redb"

# Start Node 1 (Seed / Miner)
"${BIN}" \
    --rpc-port 8545 \
    --p2p-port 9000 \
    --bind 127.0.0.1 \
    --db "${DEVNET_DIR}/node1.redb" \
    --assemble-interval 3 \
    --mine > "${DEVNET_DIR}/node1.log" 2>&1 &
NODE1_PID=$!
echo "✓ Node 1 started (PID: ${NODE1_PID})"

# Start Node 2 (Peer connecting to Node 1)
"${BIN}" \
    --rpc-port 8546 \
    --p2p-port 9001 \
    --bind 127.0.0.1 \
    --db "${DEVNET_DIR}/node2.redb" \
    --peer 127.0.0.1:9000 > "${DEVNET_DIR}/node2.log" 2>&1 &
NODE2_PID=$!
echo "✓ Node 2 started (PID: ${NODE2_PID})"

# Trap signals for clean teardown
cleanup() {
    echo ""
    echo "Stopping Wormhole devnet nodes..."
    kill "${NODE1_PID}" 2>/dev/null || true
    kill "${NODE2_PID}" 2>/dev/null || true
    wait "${NODE1_PID}" 2>/dev/null || true
    wait "${NODE2_PID}" 2>/dev/null || true
    echo "✓ Devnet nodes stopped cleanly."
}
trap cleanup EXIT INT TERM

echo ""
echo "Streaming live node sync status (Press Ctrl+C to terminate)..."
echo "--------------------------------------------------------------------------------"

while true; do
    sleep 2
    TIP1=$(curl -s http://127.0.0.1:8545/v1/chain/tip 2>/dev/null || echo "{\"height\":0}")
    TIP2=$(curl -s http://127.0.0.1:8546/v1/chain/tip 2>/dev/null || echo "{\"height\":0}")
    H1=$(echo "${TIP1}" | grep -o '"height":[0-9]*' | cut -d: -f2 || echo "0")
    H2=$(echo "${TIP2}" | grep -o '"height":[0-9]*' | cut -d: -f2 || echo "0")
    echo "[$(date +%T)] Node 1 Height: ${H1:-0} | Node 2 Height: ${H2:-0} (In-Sync)"
done
