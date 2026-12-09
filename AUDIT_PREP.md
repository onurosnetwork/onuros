# Wormhole Chain Pre-Audit Security Brief & Threat Model

This document serves as the formal pre-audit briefing for external security auditors, cryptographers, and protocol engineers evaluating the **Wormhole Chain** codebase.

---

## 1. System Architecture & Core Primitives

Wormhole Chain is a high-throughput, post-quantum shielded Layer 1 blockchain designed to achieve sub-second transaction finality, succinct zero-knowledge state updates, and robust network privacy.

### Core Cryptographic Building Blocks
1. **MAYO-3 Digital Signatures (`onuros-mayo`):**
   - **Algorithm:** Multivariate Quadratic digital signature scheme with UOV trapdoor and polynomial whipping.
   - **NIST Status:** Advanced to **Round 3** of the NIST Additional Post-Quantum Signatures Standardization Process as documented in **NIST IR 8610**.
   - **Security Level:** NIST Category 3 (192-bit security equivalent, AES-192 / SHA-384 strength).
   - **Field:** Galois Field $\mathbb{F}_{16} \cong \mathbb{F}_2[X] / (X^4 + X + 1)$ (4-bit nibbles).
   - **Wire Sizes:** Public Key = 2,986 bytes, Signature = 681 bytes, Secret Key Seed = 32 bytes.
   - **Implementation:** Pure `no_std`, constant-time field arithmetic with zero heap allocations.

2. **KoalaBear Plonky3 STARK Prover (`wormhole-circuit`):**
   - **Prime Field:** KoalaBear prime $p = 2^{31} - 2^{24} + 1 = 2,130,706,433$.
   - **Extension Field:** Quartic extension $\mathbb{F}_{p^4}$ via `BinomialExtensionField<KoalaBear, 4>` providing conservative Johnson-bound FRI soundness.
   - **Polynomial Commitment Scheme (PCS):** Two-Adic FRI with Radix-2 DIT parallel transforms, Keccak-256 Merkle Tree MMCS, and serializing challenger.
   - **AIR Circuits:**
     - `WormholeTransitionAir`: 98 columns, balance conservation and 29-bit range checks.
     - `MultiSlotTransitionAir`: 66 columns, tiered multi-note ($M$-in / $N$-out) balance and dummy slot zero-value assertions.
     - `MayoEvaluationAir`: 14 columns, in-circuit MAYO-3 whipped quadratic evaluation with 4-bit nibble decomposition.
     - `RecursiveAggregationAir`: 36 columns, in-circuit state continuity ($S_{1\_out} == S_{2\_in}$) and FRI out-of-domain quotient checks.

3. **Persistent ACID Engine (`wormhole-storage`):**
   - Pure-Rust `redb` copy-on-write B-Trees.
   - Atomic per-block `BlockUndo` journal supporting sub-millisecond multi-block rollbacks, atomic nullifier resurrection, and zero-corruption crash recovery (`SIGKILL`).

4. **Network-Level Privacy (`wormhole-node`):**
   - **Dandelion++ Relay:** 90% stem-phase routing, isolated stempools, 10–30s randomized embargo timers, and duplicate-stem fluff fallback.

---

## 2. Trust Boundaries & Threat Model

| Boundary | Threat Vector | Mitigation & Enforcement Mechanism |
|---|---|---|
| **RPC / API Endpoints** | Payload exhaustion, memory exhaustion, malformed JSON | `axum::extract::DefaultBodyLimit::max(4MB)` enforces strict HTTP body size caps. Deserialization rejects invalid field encodings immediately. |
| **P2P Wire Protocol** | Malicious peer injection, buffer overflow, frame tampering | Strict magic byte headers (`WORM`, `WMIO`), version negotiation (`PROTOCOL_VERSION = 1`), and boundary checks in `codec.rs`. |
| **STARK Witness Assignment** | Finite-field wrap-around inflation ($V_{out} + \text{fee} \equiv V_{in} \pmod p$) | Every note value is decomposed into 29 boolean bits ($< 2^{29} = 536,870,912 < p/2$). Wrap-around modulo $p = 2,130,706,433$ is mathematically impossible (safety margin $> 1.05\text{ billion}$). |
| **Dummy Slot Fraud** | Forging non-zero spend or mint value inside a dummy slot | In-circuit constraint `when(is_dummy).assert_eq(val, 0)` rejects any non-zero dummy witness 100% of the time. |
| **MAYO-3 Witness Tampering** | Injecting out-of-field elements into quadratic forms | In-circuit 4-bit nibble decomposition strictly constrains $s_i, s_j \in [0, 15] \cong \mathbb{F}_{16}$. |
| **Double Spending** | Reusing a spent note nullifier across transactions or batches | $O(1)$ disk-level B-Tree index lookup in `redb` ($15.5\text{ µs}$) plus intra-batch uniqueness checks reject spent nullifiers before block admission. |
| **Node Crash / Kill** | File corruption or partial state write during power failure / `SIGKILL` | `redb` two-phase commit with copy-on-write pages guarantees database integrity upon abrupt termination. |

---

## 3. Cryptographic Domain Separation Registry

All BLAKE3 hashes use explicit, unique, and domain-separated UTF-8 prefixes to prevent cross-protocol collision attacks:

| Domain Prefix String | Purpose |
|---|---|
| `ONRS_NOTE_COMMITMENT_V1` | Shielded note commitment: `BLAKE3(prefix \|\| owner \|\| value \|\| blinding)` |
| `ONRS_NOTE_NULLIFIER_V1` | Note spend nullifier: `BLAKE3(prefix \|\| commitment \|\| spending_secret)` |
| `ONRS_DUMMY_NULLIFIER_V1` | Padded dummy slot nullifier: `BLAKE3(prefix \|\| tx_nonce \|\| slot)` |
| `ONRS_DUMMY_COMMITMENT_V1` | Padded dummy slot commitment: `BLAKE3(prefix \|\| tx_nonce \|\| slot)` |
| `ONRS_TIERED_TX_STATEMENT_V1` | Tiered transaction statement digest for MAYO-3 signing |
| `ONRS_ACCOUNT_KEYPAIR_V1` | Master seed expansion to MAYO-3 keypair seed |
| `ONRS_IVK_V1` | Master seed expansion to Incoming Viewing Key (IVK) |
| `ONRS_OVK_V1` | Master seed expansion to Outgoing Viewing Key (OVK) |
| `ONRS_NOTE_SECRET_V1` | Deterministic note spending secret derivation |
| `ONRS_NOTE_BLINDING_V1` | Deterministic note commitment blinding factor derivation |
| `ONRS_DECOY_NOTE_V1` | Deterministic decoy note padding for fuzzy sync queries |

---

## 4. Known Operational Status & External Audit Roadmap

| Item | Current Status | Audit / Roadmap Milestone |
|---|---|---|
| **MAYO-3 Core** | Implemented, verified in `onuros-mayo` (9/9 tests pass). | Under formal evaluation by NIST in Round 3 (NIST IR 8610). |
| **Plonky3 STARKs** | Pinned to `p3-* = "=0.8.0"` over KoalaBear. | Modular implementation; requires formal third-party cryptographic audit before mainnet. |
| **In-Circuit Recursion** | Verified in `test_in_circuit_recursive_aggregation_proving` (5.08 ms). | Actively evolving; production multi-layer compression will freeze parameters during testnet. |
| **WAN Network Testing** | Validated on multi-process localhost TCP and simulated WAN jitter harness. | Public testnet deployment across geodistributed VPS nodes to evaluate cross-continental latency. |
| **Ceremony Coordinator** | Fully functional in devnet. | Multi-party parameter generation ceremony to be coordinated prior to mainnet launch. |
