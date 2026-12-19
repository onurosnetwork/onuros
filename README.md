# Onuros Network (`onuros`)

> **Onuros Network — development-stage privacy blockchain protocol**

[![License](https://img.shields.io/badge/license-MIT%2FApache--2.0-blue.svg)](LICENSE)
[![CI Test Suite](https://github.com/onurosnetwork/onuros-core/actions/workflows/ci.yml/badge.svg)](https://github.com/onurosnetwork/onuros-core/actions/workflows/ci.yml)
[![Consensus](https://img.shields.io/badge/consensus-LWMA%20PoW%20(5.0s)-cyan.svg)]()
[![MAYO-3 candidate](https://img.shields.io/badge/signature-MAYO--3%20candidate-purple.svg)]()
[![Live Explorer](https://img.shields.io/badge/live-explorer.onuros.com-brightgreen.svg)](https://explorer.onuros.com)
[![Security Policy](https://img.shields.io/badge/security-policy-orange.svg)](SECURITY.md)
[![Specification](https://img.shields.io/badge/specification-OIP--0001-blueviolet.svg)](docs/OIP-0001.md)

---

> **Security status (2026-12-17): NOT production-ready.** This repository is under active audit. On the containment branch, P2P, mining, block production, transaction admission, faucet issuance, checkpoint proofs, Proof of Innocence, compliance verification, and wallet note-scanning RPCs are disabled. Full transaction-bound STARK proofs, recursive proof verification, authenticated P2P identity, and canonical block-import validation are not implemented. Do not treat the historical performance, finality, storage, or cryptographic claims below as verified guarantees. See [AUDIT.md](AUDIT.md) for the current verified status.

## Architectural Specifications & Metrics

* **Signature dependency:** The code uses the MAYO-3 candidate signature implementation. This repository has not received an independent cryptographic audit or NIST certification; dependency presence is not a security certification.
* **Proof system status:** Transaction-bound STARK proving, recursive aggregation, and independent proof verification are **not implemented**. The corresponding proof APIs fail closed; no production proof latency or soundness claim is made.
* **Consensus & Block Cadence:**
  * **Block Time:** `5.0 seconds` target via 60-window Linear Weighted Moving Average (LWMA) difficulty adjustment.
  * **Mempool Preflight:** Fee and nullifier admission filters are implemented; no production latency guarantee is claimed.
  * **Reorganization policy:** `MAX_REORG_DEPTH = 100` is a local automatic-reorg limit, **not cryptographic finality** and not protection against all majority-work attacks or network partitions.
  * **Proposed Coinbase Maturity:** `60 blocks` is the configured design parameter; mining and issuance are disabled on this branch.
* **160-Byte Block Header Format:** The header format contains state-root, aggregate-proof-hash, and coinbase-commitment fields; the consensus verifier that authenticates those values is not implemented.
* **Proposed emission schedule:** A `0.50 ONRS` initial reward and capped emission schedule are design parameters; live block production and issuance are disabled on the containment branch.
* **Launch model:** The proposed design targets no premine or presale; this has not been validated through live consensus issuance because block production is disabled.
* **Stateless Storage Growth:** **Precisely `1.26 GB/year`** for full stateless consensus nodes ($1.01\text{ GB}$ headers + $0.20\text{ GB}$ compact filters + $0.05\text{ GB}$ indices). Purges historical undo records older than 1,000 blocks (`--prune-after 1000`).
* **Wallet scanning:** Address-only and fuzzy note-scanning RPCs are disabled until authenticated privacy-preserving scan tags and ownership checks are implemented.
* **Fee policy:** The code defines a `0.001 ONRS` minimum fee. Fee distribution to miners is not active because block production and consensus payout validation are disabled.
* **Mining and pools:** Solo mining, Stratum, pool-share admission, and payouts are disabled until consensus-backed block validation and deterministic payout commitments are implemented.
* **Wallet interfaces:** GUI and desktop-wallet interfaces are experimental; transaction submission and proof-dependent functions are unavailable on the containment branch.

---

## Workspace Layout

```text
onuros/
├── onuros-protocol/         # Notes, nullifiers, 112B wire protocol, compact filters
├── onuros-circuit/          # Plonky3 AIR over KoalaBear (Transition AIR, MultiSlot, Recursive)
├── onuros-storage/          # ACID redb engine + stateless pruning & atomic reorg journal
├── onuros-node/             # Consensus, mempool, LWMA DAA, P2P network, Mini-Pool
├── onuros-daemon/           # Axum JSON-RPC & WebSocket server + block assembler
├── onuros-wallet/           # Key separation, note scanning & transfer generator
├── onuros-gui/              # Portable Native Desktop GUI Wallet (Onuros-Wallet.exe)
├── onuros-miner/            # AVX2/BLAKE3 multi-threaded PoW miner (Onuros-Miner.exe)
├── onuros-stress/           # 1,000+ QTPS network load testing & benchmarking harness
├── onuros-wasm/             # WebAssembly compute engine (BLAKE3 hashing & MAYO-3 in browser)
├── onuros-explorer/         # Web Explorer, In-Browser Shielded Web Wallet & Download Center
├── docs/OIP-0001.md         # Canonical Genesis & Wire Protocol Specification
└── SECURITY.md              # Security Policy, Threat Model & Vulnerability Disclosure
```

---

## Build and review the containment branch

The containment branch is intended for source review and testing, not for operating a live network. It deliberately disables P2P, mining, block production, transaction admission, and proof-dependent RPCs.

```bash
git clone https://github.com/onurosnetwork/onuros.git
cd onuros
git checkout security/hotfix-fail-closed-import-and-mining

# Run the workspace test suite and lint checks.
cargo test --workspace
cargo clippy --workspace --all-targets -- -D warnings

# Build the daemon for local code inspection or isolated testing.
cargo build --release -p onuros-daemon
```

Do not expose the RPC service as a public production node. A successful build does not make the protocol production-ready; see [AUDIT.md](AUDIT.md) for the release blockers.

---

## Formal Specification & Security

* **Protocol Standards:** See [docs/OIP-0001.md](docs/OIP-0001.md) for full mathematical formulas and wire specifications.
* **Security Policy & Disclosure:** See [SECURITY.md](SECURITY.md) for reporting procedures and threat model guarantees.

---

## License

Dual-licensed under either of:
* Apache License, Version 2.0 ([LICENSE-APACHE](LICENSE-APACHE))
* MIT License ([LICENSE-MIT](LICENSE-MIT))

at your option.


