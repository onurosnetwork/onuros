# Onuros Network (`onuros`)

> **The Post-Quantum Private Layer-1 Blockchain with 5.0s STARK Finality, MAYO-3 Cryptography & Sub-Second Zero-Scan Synchronization**

[![License](https://img.shields.io/badge/license-MIT%2FApache--2.0-blue.svg)](LICENSE)
[![Tests](https://img.shields.io/badge/tests-44%20passing-brightgreen.svg)]()
[![Consensus](https://img.shields.io/badge/consensus-LWMA%20PoW%20(5.0s)-cyan.svg)]()
[![Post--Quantum](https://img.shields.io/badge/quantum--safe-MAYO--3%20Level%203-purple.svg)]()
[![Live Explorer](https://img.shields.io/badge/live-explorer.onuros.com-brightgreen.svg)](https://explorer.onuros.com)

---

## Architectural Highlights

* **Post-Quantum Cryptography:** NIST IR 8610 Level 3 **MAYO-3** multivariate polynomial digital signatures (616-byte signatures). Zero elliptic curves, zero pairing vulnerabilities.
* **Recursive STARK Engine:** Plonky3 recursive STARK proofs over the **KoalaBear field** ($p = 2^{31} - 2^{24} + 1$).
* **5.0-Second Cadence:** Low-latency block generation via 60-window Linear Weighted Moving Average (LWMA) difficulty adjustment.
* **160-Byte Block Headers:** Canonical v2 headers binding state root, aggregate STARK hash, and miner coinbase commitment.
* **Consensus Finality:** Hard finality depth cap (`MAX_REORG_DEPTH = 100` blocks, ~8.3 minutes), permanently preventing 51% deep history rewrites.
* **Stateless Storage Pruning:** Purges historical transaction payloads and undo journals older than 1,000 blocks, maintaining an ultra-lean $< 2\text{ GB}$ node footprint.
* **BIP 157/158 Compact Block Filters:** 32-byte server-side GCS filters enabling sub-second, zero-query-leakage wallet balance synchronization.
* **Economic Anti-Spam Security:** Mandatory minimum fee of `0.001 ONRS` (100,000 atomic units) with fee distribution to miners.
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
└── onuros-explorer/         # Web Explorer, In-Browser Shielded Web Wallet & Download Center
```

---

## Building from Source

```bash
# Compile all workspace tools in release mode
cargo build --release

# Run all unit tests
cargo test --workspace
```

---

## Running a Full Node

```bash
./target/release/onuros-daemon \
  --bind 0.0.0.0 \
  --rpc-port 8545 \
  --p2p-port 9000 \
  --db /var/lib/onuros/node.redb \
  --mine \
  --prune-after 1000
```

---

## License

Dual-licensed under MIT or Apache-2.0.
