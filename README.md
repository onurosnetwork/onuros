# Wormhole Chain

A high-throughput, post-quantum shielded blockchain combining **MAYO-3** digital signatures (NIST IR 8610 Round 3 candidate) with **Plonky3 STARKs** over the **KoalaBear** field and an embedded ACID state engine (`redb`).

---

## Highlights

- **Post-Quantum Cryptography:** Protected by MAYO-3 (NIST Level 3 PQ signature, 681 bytes) and transparent STARKs over KoalaBear ($p = 2^{31} - 2^{24} + 1$). Zero trusted setup, zero elliptic curve pairing vulnerabilities.
- **Ultra-Compact L1 Footprint:**
  - 112-byte public state transition statements (Nullifier, Output Commitment, Anchor, Fee).
  - ~150 KB aggregate STARK proof per block.
  - 1,000 transactions occupy only **~262 KB per block** (vs 8 MB in legacy lattices).
  - 6,000 transactions occupy **~822 KB per block** delivering **~100 QTPS** at 60s (or **~600 QTPS** at 10s).
- **Hardened In-Circuit Math:** Strict 29-bit range-check polynomial decomposition ($< 2^{29} < p/2$) eliminating finite-field wrap-around inflation attacks modulo $p$.
- **Network Privacy:** Dandelion++ transaction relay with 90% stem probability, isolated stempools, and randomized 10–30s embargo timers preventing IP-to-transaction correlation.
- **ACID Reorg & Rollback:** Atomic per-block `BlockUndo` journal in `redb` supporting sub-millisecond multi-block rollbacks, nullifier resurrection, and zero-corruption crash recovery.

---

## Workspace Layout

```text
wormhole-chain/
├── wormhole-circuit/    # Plonky3 AIR over KoalaBear (Transition AIR, MultiSlot AIR, Recursive AIR)
├── wormhole-daemon/     # Axum REST & WebSocket RPC server + circuit block assembler
├── wormhole-node/       # P2P gossip, Dandelion++ router, peer manager, DAA, PoW mining solver
├── wormhole-protocol/   # 112-byte wire format, Notes, Nullifiers, Merkle trees, Checkpoints
├── wormhole-storage/    # ACID redb engine + atomic rollback & reorg journal
├── wormhole-wallet/     # Argon2id/ChaCha20 vault, key separation (SK/IVK/OVK), CLI binary
├── AUDIT.md             # Detailed cryptographic & engineering soundness audit
├── AUDIT_PREP.md        # Pre-audit security brief, threat model & domain separation registry
├── verify_all.sh        # Complete test and benchmark verification script
└── Cargo.toml
```

---

## Build & Test

```bash
# Run all release test suites across workspaces
cargo test --release
```

See [AUDIT.md](AUDIT.md) for full benchmark figures and cryptographic soundness breakdown.
