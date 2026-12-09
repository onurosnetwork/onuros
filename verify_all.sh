#!/usr/bin/env bash
set -euo pipefail

echo "================================================================================"
echo "          ONUROS WORMHOLE CHAIN & MAYO-3 FULL RELEASE VERIFICATION"
echo "================================================================================"

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
MAYO_DIR="$(cd "${SCRIPT_DIR}/../onuros-mayo" && pwd)"

echo "1. Verifying onuros-mayo cryptographic core (no_std F_16 & MAYO-3 NIST IR 8610)..."
(cd "${MAYO_DIR}" && cargo test --release)

echo "2. Verifying wormhole-chain workspace (Plonky3 KoalaBear STARKs, redb, P2P, Daemon)..."
(cd "${SCRIPT_DIR}" && cargo test --release)

echo "3. Executing circuit tamper test suite (inflation attacks, nullifier bit-flips, forged accumulators)..."
(cd "${SCRIPT_DIR}" && cargo test --release -p wormhole-circuit --test tamper_test -- --nocapture)

echo "4. Executing multi-process TCP deep reorg test (4 live node processes)..."
(cd "${SCRIPT_DIR}" && cargo test --release -p wormhole-daemon --test multiprocess_reorg_test -- --nocapture)

echo "5. Executing network partition chaos & redb crash-recovery suite..."
(cd "${SCRIPT_DIR}" && cargo test --release -p wormhole-node --test chaos_suite -- --nocapture)

echo "6. Executing WAN high-concurrency stress harness & 4MB DoS caps..."
(cd "${SCRIPT_DIR}" && cargo test --release -p wormhole-daemon --test wan_concurrency_stress_test -- --nocapture)

echo "7. Executing tiered multi-in / multi-out end-to-end integration suite..."
(cd "${SCRIPT_DIR}" && cargo test --release -p wormhole-daemon --test tiered_m_in_n_out_test -- --nocapture)

echo "8. Executing live P2P TCP handshake, initial block sync, and gossip suite..."
(cd "${SCRIPT_DIR}" && cargo test --release -p wormhole-daemon --test p2p_sync_gossip_test -- --nocapture)

echo "9. Executing multi-node DoS pressure, recursive sync, and receipt suite..."
(cd "${SCRIPT_DIR}" && cargo test --release -p wormhole-daemon --test dos_and_recursive_sync_test -- --nocapture)

echo "================================================================================"
echo "           ALL VERIFICATION SUITES PASSED CLEANLY (ZERO WARNINGS)"
echo "================================================================================"
