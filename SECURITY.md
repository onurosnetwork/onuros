# Security Policy: Onuros Network

The Onuros Network engineering team adheres to rigorous security and formal verification standards across all consensus, cryptographic, and network software. This document outlines our vulnerability disclosure policy, formal cryptographic security bounds, and audit practices.

---

## Supported Versions

| Version | Supported | Consensus Status | Cryptographic Signatures | STARK Prover |
| :--- | :---: | :---: | :--- | :--- |
| **`v0.1.x` (Devnet/Testnet)** | **No — containment only** | Block production and transaction admission disabled | MAYO-3 dependency present; not independently certified | Proof APIs disabled; full verifier not implemented |
| `< v0.1.0` | No | Deprecated Prototypes | Pre-MAYO / Legacy | Prototype Only |

---

## Reporting a Security Vulnerability

If you discover a potential vulnerability in Onuros Core, consensus rules, cryptographic circuits, or the web suite, please disclose it responsibly. **Do not create public GitHub issues for sensitive vulnerabilities.**

* **Security Contact:** `security@onuros.com`
* **Response Window:** Our security team acknowledges all vulnerability reports within **24 hours** and provides a technical remediation timeline within **72 hours**.
* **Coordinated Disclosure:** We request that reporters maintain confidentiality until a patch has been released to network validators and node operators.

---

## Cryptographic Guarantees & Threat Model

### 1. Post-Quantum Signatures (MAYO-3)
* **Standard:** NIST IR 8610 Round 3 candidate **MAYO-3** (UOV multivariate polynomial scheme).
* **Security Level:** NIST Category 3 (equivalent to AES-192 in classical and quantum hardness).
* **Side-Channel Protections:**
  * Constant-time equality checks using `subtle::ConstantTimeEq` across all polynomial evaluations and signature checks to prevent timing attacks.
  * Explicit memory zeroization via `zeroize::ZeroizeOnDrop` ensuring private keys and intermediate polynomial coefficients are scrubbed from RAM immediately after use.
* **Upstream Implementation:** Cryptographic polynomial routines and constant-time linear algebra are delegated to the audited upstream `pq-mayo` (v0.6.0) crate. Deterministic sanity round-trip testing is maintained in `crates/mayo-core/tests/`.

### 2. Zero-Knowledge STARKs & In-Circuit Formal Bounds
* **Proof System:** Transparent, recursive Plonky3 STARKs over the **KoalaBear prime field** ($p = 2^{31} - 2^{24} + 1 = 2,130,706,433$).
* **Finite-Field Overflow Protection:** Strict 29-bit range-check polynomial decomposition ($< 2^{29} < p/2$) is enforced across all balance calculations, eliminating finite-field wrap-around or negative-balance inflation attacks.
* **Zero Trusted Setup:** Transparent polynomial commitments using FRI (Fast Reed-Solomon Interactive Oracle Proofs of Proximity) over field extensions achieving $> 100\text{ bits}$ of conjectured post-quantum soundness.

### 3. Consensus & Finality Protections
* **Reorganization Policy (`MAX_REORG_DEPTH = 100`):** This is a local automatic-reorg depth cap, not cryptographic finality and not a guarantee against majority-work attacks, partitions, or consensus divergence.
* **Anti-Hijacking Coinbase Commitment:** Each block header binds the miner's personal coinbase note commitment in the 160-byte canonical header, preventing unauthorized proxy nodes from modifying block payouts.
* **Anti-DDoS Mempool Fee:** A mandatory minimum fee of `0.001 ONRS` (100,000 atomic units) is enforced in $O(1)$ preflight filters before signature verification, preventing CPU and RAM exhaustion attacks.

---

## Secure Installation & Verification

For production environments, we recommend verifying cryptographic checksums or building from source:

1. **Build from Source (Recommended for Auditors):**
   ```bash
   git clone https://github.com/onurosnetwork/onuros.git
   cd onuros
   cargo build --release -p onuros-daemon
   ```

2. **Published Binary SHA-256 Verification:**
   Always verify the SHA-256 checksum of pre-compiled binaries before execution against the published hashes in our [Downloads Center](https://explorer.onuros.com).

3. **Inspectable Installer Script:**
   The automated quickstart script at `https://onuros.com/install.sh` can be reviewed before execution:
   ```bash
   curl -sSf https://onuros.com/install.sh | less
   ```

