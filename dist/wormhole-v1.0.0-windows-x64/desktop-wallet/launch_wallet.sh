#!/usr/bin/env bash
set -euo pipefail

DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
cd "${DIR}"

echo "================================================================================"
echo "       STARTING ONUROS WORMHOLE POST-QUANTUM SHIELDED DESKTOP WALLET"
echo "================================================================================"
echo "Node Target: https://explorer.onuros.com"
echo "Local GUI:   http://127.0.0.1:3344"
echo "================================================================================"

node server.js
