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
* **Parameter claim:** The selected parameter set is commonly described as Category 3; this repository does not certify that claim and no independent cryptographic review has been completed.
* **Side-Channel Protections:**
  * Constant-time equality checks using `subtle::ConstantTimeEq` across all polynomial evaluations and signature checks to prevent timing attacks.
  * Explicit memory zeroization via `zeroize::ZeroizeOnDrop` ensuring private keys and intermediate polynomial coefficients are scrubbed from RAM immediately after use.
* **Upstream Implementation:** Cryptographic routines are delegated to the upstream `pq-mayo` dependency. Dependency provenance and upstream review status should be checked separately; the Onuros wrapper has not been independently audited.

### 2. Transaction Proofs and Recursive STARKs
* **Current status:** Full transaction-bound proofs and recursive verification are not implemented. Partial AIR code is not a complete transaction-validity proof, and proof APIs fail closed.
* **No soundness claim:** Do not infer a cryptographic soundness level from the field, AIR constraints, or presence of Plonky3/FRI dependencies. A complete proof specification, independent verifier, parameter analysis, and external cryptographic review are required before activation.

### 3. Consensus & Finality Protections
* **Reorganization Policy (`MAX_REORG_DEPTH = 100`):** This is a local automatic-reorg depth cap, not cryptographic finality and not a guarantee against majority-work attacks, partitions, or consensus divergence.
* **Coinbase Commitment:** The header format contains a coinbase commitment field, but the complete consensus validator that would enforce block/payout correctness is not implemented.
* **Mempool Fee Filter:** The mempool checks a minimum fee before expensive verification. This is one admission control, not a guarantee against all CPU, memory, or network denial-of-service attacks.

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

