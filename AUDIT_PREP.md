# OnurosNetwork Cryptographic Pre-Audit Brief

> **Status warning (2026-12-16):** This is an implementation-status brief, not a security certification. The current repository does not contain a complete transaction-validity STARK, a recursive STARK verifier, or a sound Proof-of-Innocence prover/verifier. Do not use this document to claim production-ready zero-knowledge verification.

## 1. Implemented cryptographic components

- **MAYO implementation:** The repository contains a MAYO signature implementation and transaction host-side integrity validation. The existence of the signature library does not establish that the complete MAYO verification relation is enforced inside the current STARK.
- **STARK framework:** Plonky3 is configured over KoalaBear with a quartic extension, Two-Adic FRI PCS, Keccak-based Merkle commitments, and a serializing challenger.
- **Single-batch AIR:** `WormholeTransitionAir` is a 98-column balance/range witness circuit. The current batch proving entrypoint supplies empty public inputs and does not bind the proof to the complete transaction statement, note commitments, nullifiers, or signatures.
- **Multi-slot AIR:** `MultiSlotTransitionAir` is a 124-column circuit with 29-bit range constraints for input, output, fee, and accumulator; dummy-slot zero constraints; accumulator transition constraints; and a mandatory terminal-row constraint. Its latest width and fee-fixture corrections require successful CI validation.
- **MAYO evaluation AIR:** `MayoEvaluationAir` constrains a limited quadratic-evaluation witness. It must not be represented as a complete in-circuit MAYO signature verifier without a complete relation and security review.
- **Transaction host validation:** Host-side integrity checks, signature checks, range checks, checked arithmetic, and tier-shape validation are separate from proving those relations inside a STARK.
- **Nullifier derivation:** Current code uses note-bound `ONRS_NOTE_NULLIFIER_V2` derived from the note's commitment-bound blinding. This fixes caller-selectable nullifiers, but changes all historical nullifiers; it is a consensus-breaking migration requiring a coordinated activation/version plan before any existing network upgrade.
- **Tiered public statement:** Current code uses the versioned `WMI2` format. Its public transaction nonce is signed and encoded; dummy input nullifiers and dummy output commitments are checked against that nonce and slot index. This host-side validation is not a complete transaction STARK.
- **Tiered RPC:** `POST /v1/tx/tiered/submit` now fails closed with service unavailable because the endpoint previously verified only a public statement signature and did not verify private slot witnesses or atomically admit the transaction to the mempool.
- **Regular transaction RPC:** `POST /v1/tx/submit` now fails closed. The former endpoint accepted plaintext note values, blinding, Merkle witness, and spending-secret material, while no complete privacy-preserving client proof was verified. It must not be reopened until client-side proof generation and consensus verification are implemented.
- **Mempool concurrency:** Nullifier reservation and capacity checks are repeated under the write locks. Concurrent duplicate submissions and zero-capacity admission have regression tests; CI confirmation is pending.
- **Fork choice:** Branch comparison now checks compact targets, sequential heights, parent-hash linkage, and a shared starting parent. This is not a substitute for full block validity/proof verification.

## 2. Not implemented — production blockers

| Capability | Current status | Required work |
|---|---|---|
| Complete transaction STARK | Not implemented | Bind public statement; prove ownership/authorization, note commitments, nullifiers, input/output balance, fees, ranges, and signature relation. |
| Recursive STARK verification | Not implemented | Verify child commitments, Fiat–Shamir transcript, FRI, Merkle openings, quotient/OOD checks, and public statement inside the outer circuit. |
| Recursive checkpoints | Not implemented | Prove and verify a complete sequence of consensus state transitions and bind all checkpoint claims. |
| Proof of Innocence | Not implemented | Implement witness constraints, chain membership, association-set policy membership/non-membership, scope binding, prover, and independent verifier. |
| Consensus proof integration | Not implemented as a sound aggregate proof | Ensure consensus rejects any block whose required proof is absent, malformed, or invalid. |
| External cryptographic review | Pending | Independent review of protocol specification, AIR constraints, transcript, PCS/FRI parameters, implementation, and test evidence. |

The recursive aggregation and checkpoint entrypoints currently fail closed. Wallet-side Proof-of-Innocence generation and verification also fail closed. Default innocence artifacts carry an unverified status and no proof bytes.

## 3. Current AIR dimensions

- `WormholeTransitionAir`: 98 columns (11 base columns plus 87 range bits).
- `MultiSlotTransitionAir`: 124 columns (8 base columns plus 116 bits for input, output, fee, and accumulator).
- `MayoEvaluationAir`: 14 columns; this is not by itself a complete MAYO signature verifier.
- `RecursiveAggregationAir`: 36 columns; its current validity witness flag does not constitute recursive child-proof verification.

## 4. Threat model and required adversarial evidence

The audit must test at minimum:

- Forged or malformed proofs; altered commitments, nullifiers, roots, and public statements.
- Invalid signatures and attempts to bypass signature verification.
- Double-spend, replay, duplicate-nullifier, and cross-domain replay attempts.
- Amount overflow, underflow, field wraparound, non-canonical encodings, and invalid range boundaries.
- Missing, early, duplicated, or malformed terminal rows; non-zero dummy slots; invalid accumulator transitions.
- Invalid Merkle paths, incorrect roots, and inconsistent checkpoint transitions.
- Malformed network/RPC payloads, resource exhaustion, reorgs, and crash recovery.
- Cross-node consensus disagreement and upgrade/version incompatibility.

Tests must assert rejection deterministically. A test that catches a panic or silently skips verification is not sufficient evidence of sound rejection.

## 5. Validation and release gates

1. All workspace tests pass on the exact release commit.
2. Clippy and formatting checks pass; dependency and unsafe-code review is complete.
3. Adversarial tests and fuzzing cover all consensus and proof boundaries.
4. The node's consensus path uses the production verifier and fails closed on absent or invalid proofs.
5. Reproducible release builds and multi-node integration tests pass.
6. Independent cryptographic reviewers sign off on the protocol, AIR, transcript, FRI/PCS parameters, and implementation.
7. No unresolved critical or high-severity findings remain.

Until these gates are met, the system must not be described as fully proven, recursively verified, or production-ready on the basis of its current STARK infrastructure.
