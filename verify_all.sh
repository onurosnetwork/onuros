#!/usr/bin/env bash
set -euo pipefail

echo "Onuros workspace verification"
echo "Status: source-level checks only; a pass does not certify cryptographic soundness."

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
cd "${SCRIPT_DIR}"

echo "[1/4] Rust formatting"
cargo fmt --all -- --check

echo "[2/4] Full Rust workspace tests"
cargo test --workspace --features onuros-storage/test-utils --no-fail-fast

echo "[3/4] Clippy"
cargo clippy --workspace --all-targets --features onuros-storage/test-utils -- -D warnings

echo "[4/4] Desktop wallet bridge security regression tests"
node --test onuros-desktop-wallet/tests/*.test.js

echo "All configured software checks completed. Independent cryptographic audit, fuzzing, formal verification, and adversarial multi-node testnet remain separate release gates."
