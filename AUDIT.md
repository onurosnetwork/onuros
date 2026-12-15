# Onuros Security Audit Status

**Status: NOT PRODUCTION READY. This is an internal source review, not an independent cryptographic audit.**

This document records what was confirmed in source during the current security containment review. It supersedes earlier claims that the proof system, recursive aggregation, transaction privacy, and node pipeline were production-ready.

## Confirmed critical findings

| Area | Finding | Status in containment branch |
|---|---|---|
| Aggregate STARK generation | The prior implementation returned a 150,000-byte buffer filled with 0xAB plus a public metadata hash. It did not generate a STARK proof. | Generation now returns an error. |
| Aggregate STARK verification | The prior verifier checked a magic prefix and payload length, then returned success without verifying a STARK/FRI proof. | Verification now returns an error. |
| Block aggregation | The prior aggregator mutated state and emitted the fabricated proof buffer as a block. | Block aggregation now fails closed. |
| Checkpoint proof | The prior checkpoint creator emitted a fixed 0xEE buffer with a metadata digest; verification checked only that digest and magic prefix. | Creation now emits metadata only; verification fails closed. |
| Recursive AIR | The current recursive AIR uses witness columns for validity and OOD quotient flags. It does not verify child STARK proofs, FRI openings, transcripts, or Merkle authentication. | Not enabled for consensus; requires a genuine recursive verifier. |
| Privacy Pools AIR | The current implementation contains placeholder constraints and dummy witness generation. | Not production-valid; must not authorize transactions. |
| Transaction AIR | Current circuits do not prove the full relation: note membership, owner authorization, nullifier derivation, output openings, complete state transition, and full integer conservation. | Not enabled for consensus. |
| P2P block admission | The previous daemon callback decoded peer blocks and passed them to raw storage commit without canonical proof verification. | Inbound blocks now fail closed. |
| P2P transaction admission | The previous daemon callback accepted all inbound transaction bytes. | Inbound transactions now fail closed. |
| RPC | Transaction, faucet, wallet scan, compliance, checkpoint, and mining operations were exposed before a complete production validation boundary existed. | Critical routes now return HTTP 503. |
| Mining | The prior daemon could start template generation and Stratum despite the placeholder proof system. | Template generation and mining startup are disabled. |
| Faucet authority | A deterministic faucet private seed was embedded in shared source copies and exported publicly. | Removed from current source in core/wallet/miner/explorer copies; any authority derived from it must be retired. |

## Additional security observations

- A host-side MAYO signature check, Merkle membership check, or balance check is not a substitute for a complete proof that a light client can verify.
- A block's proof hash only commits to the bytes; it does not establish that the bytes are a valid proof.
- The current recursive AIR does not implement recursion merely by checking a caller-provided boolean or zero-valued witness column.
- The storage API still exposes raw block commit operations in the legacy codebase. It must be replaced by a private-constructor validated-block boundary before re-enabling block admission.
- The persistent state transition must be bound to the canonical parent state, all nullifiers, output commitments, coinbase/reward rules, and the independently verified transaction proof.
- Wallet note scanning and fuzzy-sync endpoints can reveal sensitive address or wallet activity when performed server-side. They remain disabled until a privacy-preserving protocol and client-side verification model are established.
- The public branch protection configuration was observed as disabled on the primary repository's main branch. Require protected branches and required CI before production development resumes.

## What is currently implemented

- MAYO key/signature primitives and host-side verification code exist; this review has not independently audited their implementation or established formal conformance to a finalized standard.
- The protocol contains BLAKE3-based note commitments, nullifiers, and Merkle nodes.
- The codebase contains experimental Plonky3 AIRs over KoalaBear and host-side transaction preflight logic.
- Persistent storage and reorganization code exist, but the legacy raw block commit API is not itself a consensus-validation boundary.
- P2P, RPC, wallet, miner, explorer, and mobile components exist in separate repositories and require cross-repository compatibility and security testing.

## Additional wallet and browser findings

| Area | Finding | Containment |
|---|---|---|
| WASM innocence verifier | The prior exported function returned success for any non-empty proof bytes plus non-empty anchors; it did not verify an innocence proof. | Returns false until a real verifier exists. |
| WASM soundness reporting | The prior API reported a fixed 128-bit soundness value without a production verifier. | Reports zero/unavailable. |
| Bundled WASM binary | The precompiled explorer binary was not rebuilt from reviewed source and retained the unsafe verifier behavior. | Removed from the security branches; service-worker cache version bumped. |
| Browser mining | The explorer worker could load the stale binary and submit shares to the node. | Worker disabled; template submission remains disabled. |
| Desktop wallet backend | The Node backend simulated wallet keys, faucet notes, balances, and transfer receipts rather than producing valid chain transactions. | Wallet endpoints return HTTP 503. |
| Desktop bridge CORS | The loopback server previously granted wildcard CORS, allowing arbitrary websites to call and read its local API. | Wildcard CORS removed; state-changing requests require the exact loopback Origin and JSON content type; server remains loopback-only. |
| Browser GUI wallet | The legacy GUI derived placeholder addresses/view keys from SHA-256 and used CryptoJS password encryption with default parameters. | Wallet creation, unlock, restore, sync, send, faucet, and innocence actions disabled. |
| Rust wallet vault | The Argon2id/ChaCha20Poly1305 vault did not zeroize derived keys on every early-return path and did not reject unknown KDF/version metadata. | RAII zeroization, version/KDF checks, and ciphertext length checks added. |
| Wallet note state | Tracked-note blinding and spending secrets were serializable as ordinary strings. | Secret fields excluded from serialization and zeroized on drop; restored records fail closed until safely re-derived. |
| Mobile biometric unlock | The legacy biometric key was derived from a public credential ID and was not authenticator-bound. | Biometric unlock disabled; legacy biometric records removed after password unlock. |
| Mobile vault | New mobile vaults used a relatively low PBKDF2 iteration count and localStorage. | New vaults use 600,000 iterations with legacy migration; localStorage/native secure-storage limitation is documented. |

## Release gates

Do not enable mainnet or real-value operation until all gates pass:

1. Freeze a canonical protocol specification and versioned wire formats.
2. Implement the complete private transaction relation, including exact BLAKE3 constraints or a formally versioned hash migration.
3. Implement and independently validate full MAYO authorization or another complete ownership relation inside the transaction proof.
4. Implement bounded integer arithmetic, complete state transition, and all consensus rules in the proof/public statement.
5. Implement an independent STARK/FRI verifier and genuine recursive proof verification.
6. Put all block acceptance and storage writes behind an unforgeable validated-block boundary.
7. Restore P2P, mining, RPC, wallet scanning, checkpoints, and reorg handling only through that validated pipeline.
8. Add full integration, adversarial, property-based, fuzz, cross-platform determinism, and upgrade/migration tests.
9. Run reproducible CI, dependency and supply-chain review, and independent cryptographic/security audits.
10. Complete testnet adversarial operations and incident-response rehearsal before mainnet.

## Verification scope

The current work is a source-level containment patch. It has not yet been proven by a complete workspace test run, fuzzing, formal verification, third-party cryptographic review, or a live multi-node adversarial testnet. No claim of production readiness is made.
