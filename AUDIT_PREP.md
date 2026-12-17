# OnurosNetwork Pre-Audit Brief — Current Verified Status

**This is not a completed independent audit and is not a production-readiness statement.** It records source-level findings and containment controls observed on the security containment branch as of 2026-12-17.

## Release status

The containment branch intentionally disables network operation that cannot yet be validated safely:

- P2P listener and outbound peer workers are disabled because the current Hello message does not authenticate persistent peer identities.
- Stratum, local mining, block assembly, and mining RPCs are disabled.
- Transaction and tiered-transaction admission RPCs return HTTP 503.
- Faucet issuance, epoch-proof retrieval, checkpoint verification, Proof of Innocence, compliance verification, and wallet note-scanning RPCs are disabled.
- Partial transaction AIR proving and block/recursive proof verification fail closed.
- Network performance values that are not backed by live measurements are returned as unknown rather than fabricated.

This means the branch is a safety containment build, **not a functioning blockchain release**.

## Critical implementation gaps

| Area | Current finding | Required audit/remediation work |
|---|---|---|
| Transaction validity | The existing partial AIR does not prove the complete transaction relation. | Define and implement a statement-bound proof for ownership, Merkle membership, nullifiers, output commitments, balance conservation, fees, and all public inputs; independently verify it. |
| Recursive STARK | The recursive AIR is not a verifier for child STARK proofs. | Implement commitment, transcript, OOD, FRI, Merkle-path, child-statement, and state-transition verification; add adversarial proof tests. |
| Block consensus | There is no complete canonical block-import validator. | Validate network/genesis, parent/height, DAA, MTP/future timestamps, PoW, transaction validity, coinbase/reward/fee rules, and canonical post-state root before storage commit. |
| P2P identity | Peer Hello messages carry a claimed node ID but no cryptographic proof of key possession. | Add persistent peer keys, mutual challenge-response, trust policy, domain-separated transcript signatures, anti-replay/downgrade protections, and hostile-network tests. |
| Checkpoints/light clients | Checkpoint verification is unavailable; a header PoW check alone cannot authenticate state transitions. | Authenticate checkpoint proof and terminal header/difficulty context before trusting any state root. |
| Mining/pools | Block production, Stratum, and pool-share RPCs are disabled; pool payouts are not a consensus-enforced reward mechanism. | Implement deterministic consensus-backed reward and payout commitments, authenticated miner identities, and reorg/replay tests. |
| Wallet discovery | Address-only and fuzzy scan routes are disabled because authenticated scan tags and ownership proofs are absent. | Design privacy-preserving note discovery with ownership challenge/response and anti-enumeration protections. |
| Compliance | The previous Proof of Innocence frame was synthetic, not a sound proof. | Implement and independently review a real proof relation for association-set membership, chain anchoring, and auditor-scope binding. |

## Storage and trust boundaries

`WormholeStore::commit_block` is a low-level atomic storage operation. It enforces storage consistency and state-root invariants; it does not validate consensus, PoW, DAA, transaction proofs/signatures, reward rules, or block timestamps. It must never be treated as a network block-admission validator.

Tests that directly commit synthetic blocks exercise storage and reorganization primitives only. They do not establish that those blocks are consensus-valid.

## Cryptography and performance claims

- The presence of MAYO-3 and Plonky3 dependencies does not by itself establish independent cryptographic security, NIST certification, transaction-proof soundness, or recursive-proof soundness.
- The existing partial AIR circuits must not be described as complete transaction-validity proofs.
- No production TPS, network hashrate, recursive proving latency, client verification latency, or orphan-rate guarantee is established by this brief.
- A local maximum reorganization depth is not cryptographic finality and cannot prevent all majority-work attacks or network partitions.

## Audit evidence and release gate

Workspace tests and Clippy are necessary build checks, not a substitute for independent cryptographic and consensus review. Reviewers should reproduce all CI runs against the exact PR head commits and inspect the full source and dependency graph.

Do not enable P2P, mining, Stratum, transaction admission, faucet issuance, compliance proofs, checkpoint sync, or block import until the corresponding gaps above are implemented, independently reviewed, and covered by adversarial tests.
