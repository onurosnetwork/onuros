# Onuros Network (`onuros`)

> **The Post-Quantum Private Layer-1 Blockchain with 5.0s STARK Finality, MAYO-3 Cryptography & Sub-Second Zero-Scan Synchronization**

[![License](https://img.shields.io/badge/license-MIT%2FApache--2.0-blue.svg)](LICENSE)
[![CI Test Suite](https://github.com/onurosnetwork/onuros-core/actions/workflows/ci.yml/badge.svg)](https://github.com/onurosnetwork/onuros-core/actions/workflows/ci.yml)
[![Consensus](https://img.shields.io/badge/consensus-LWMA%20PoW%20(5.0s)-cyan.svg)]()
[![Post--Quantum](https://img.shields.io/badge/quantum--safe-MAYO--3%20Level%203-purple.svg)]()
[![Live Explorer](https://img.shields.io/badge/live-explorer.onuros.com-brightgreen.svg)](https://explorer.onuros.com)
[![Security Policy](https://img.shields.io/badge/security-policy-orange.svg)](SECURITY.md)
[![Specification](https://img.shields.io/badge/specification-OIP--0001-blueviolet.svg)](docs/OIP-0001.md)

---

## Architectural Specifications & Metrics

* **Post-Quantum Cryptography:** NIST IR 8610 Level 3 **MAYO-3** multivariate polynomial digital signatures (681-byte signatures). Zero elliptic curves, zero pairing vulnerabilities. Hardened with `subtle::ConstantTimeEq` and `zeroize::ZeroizeOnDrop`.
* **Recursive STARK Engine:** Plonky3 recursive STARK proofs over the **KoalaBear prime field** ($p = 2^{31} - 2^{24} + 1$).
  * **Client-Side STARK Verification:** `< 2.5 ms` inside WebAssembly / consumer CPU.
  * **Recursive Block Prover (1,000 txs):** `~24.5 ms` on dedicated prover nodes.
* **Consensus & Block Cadence:**
  * **Block Time:** `5.0 seconds` target via 60-window Linear Weighted Moving Average (LWMA) difficulty adjustment.
  * **Mempool Preflight:** `< 50 µs` sub-second local validation.
  * **Consensus Finality Horizon:** `100 blocks` (~8.3 minutes, `MAX_REORG_DEPTH = 100`), permanently preventing 51% history rewrites.
  * **Coinbase Maturity:** `60 blocks` (~5 minutes) required before mined notes can be spent.
* **160-Byte Block Headers:** Canonical v2 headers binding state root, aggregate STARK hash, and miner coinbase commitment.
* **Bitcoin-Style Halving Emission & 25.2M Hard Cap:** Initial block reward of **`0.50 ONRS`** halving cleanly every 4 years (`25,228,800 blocks` at 5.0s cadence) across 26 eras (~104 years) to an exact mathematical hard cap of **`25,228,800 ONRS`**.
* **100% Pure Fair Launch:** Exactly **0.00% Premine**, 0% Presale, and 0% Foundation Tax. Genesis contains zero spendable coins. Mining begins under identical public difficulty at Block 1.
* **Stateless Storage Growth:** **Precisely `1.26 GB/year`** for full stateless consensus nodes ($1.01\text{ GB}$ headers + $0.20\text{ GB}$ compact filters + $0.05\text{ GB}$ indices). Purges historical undo records older than 1,000 blocks (`--prune-after 1000`).
* **BIP 157/158 Compact Block Filters:** 32-byte server-side GCS filters enabling sub-second, zero-query-leakage wallet balance synchronization.
* **Economic Anti-Spam Security:** Mandatory minimum fee of `0.001 ONRS` (100,000 atomic units) with 100% of fees distributed to block miners.
* **Decentralized Mini-Pools:** Protocol-native share coordinator with PPLNS multi-coinbase distributions.
* **In-Browser WebAssembly Suite:** Native in-browser WebWorker miner and AES-256-GCM client-side Shielded Web Wallet.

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

## Secure Installation Methods

We provide three methods to run an Onuros node, ordered from most secure to quickest:

### Method 1: Build from Source (Recommended for Auditors & Developers)
```bash
# Clone the repository
git clone https://github.com/onurosnetwork/onuros.git
cd onuros

# Compile the release daemon
cargo build --release -p onuros-daemon

# Run the node
./target/release/onuros-daemon \
  --bind 0.0.0.0 \
  --rpc-port 8545 \
  --p2p-port 9000 \
  --db /var/lib/onuros/node.redb \
  --peer 15.235.81.241:9000 \
  --prune-after 1000
```

### Method 2: Docker Container (Isolated Execution)
```bash
docker run -d \
  --name onuros-node \
  -p 8545:8545 -p 9000:9000 \
  -v onuros-data:/var/lib/onuros \
  onurosnetwork/node:latest
```

### Method 3: Automated Quickstart Script (Inspectable)
You can inspect the installation script before executing:
```bash
# View script contents
curl -sSf https://onuros.com/install.sh | less

# Execute installer
curl -sSf https://onuros.com/install.sh | sudo bash
```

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


