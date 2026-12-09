#!/usr/bin/env bash
set -euo pipefail

echo "================================================================================"
echo "          ONUROS WORMHOLE NODE AUTOMATED OVH SERVER INSTALLER"
echo "================================================================================"

if [[ $EUID -ne 0 ]]; then
   echo "Error: This deployment script must be run as root (or via sudo)."
   exit 1
fi

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
BIN="${SCRIPT_DIR}/target/release/wormhole-daemon"

if [[ ! -f "${BIN}" ]]; then
    echo "Release binary not found at ${BIN}."
    echo "Building release binary with Cargo..."
    (cd "${SCRIPT_DIR}" && cargo build --release -p wormhole-daemon)
fi

echo "1. Installing wormhole-daemon binary to /usr/local/bin..."
cp "${BIN}" /usr/local/bin/wormhole-daemon
chmod +x /usr/local/bin/wormhole-daemon

echo "2. Setting up persistent data directory at /var/lib/wormhole..."
mkdir -p /var/lib/wormhole
chmod 700 /var/lib/wormhole

echo "3. Installing systemd service..."
cp "${SCRIPT_DIR}/wormhole-node.service" /etc/systemd/system/wormhole-node.service
systemctl daemon-reload

echo "4. Configuring firewall (allowing P2P 9000 and RPC 8545)..."
if command -v ufw >/dev/null 2>&1; then
    ufw allow 9000/tcp comment "Wormhole P2P" || true
    ufw allow 8545/tcp comment "Wormhole RPC" || true
    echo "✓ UFW firewall rules configured."
fi

echo "5. Enabling and starting 24/7 background service..."
systemctl enable wormhole-node
systemctl restart wormhole-node

echo ""
echo "================================================================================"
echo "          ✓ WORMHOLE NODE RUNNING AS 24/7 SYSTEMD SERVICE!"
echo "================================================================================"
echo "Useful Commands on your OVH Server:"
echo "  - View live logs:     journalctl -u wormhole-node -f"
echo "  - Check node status:  systemctl status wormhole-node"
echo "  - Query chain tip:    curl http://127.0.0.1:8545/v1/chain/tip"
echo "  - Stop node:          systemctl stop wormhole-node"
echo "  - Restart node:       systemctl restart wormhole-node"
echo "================================================================================"
