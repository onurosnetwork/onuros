# OnurosNetwork security audit status

**Status: incomplete; not approved for production.** This document records the state of the containment branch, not a claim that the protocol is secure or the audit is complete.

## Containment currently enforced by this branch

- P2P listener and outbound peer workers are not started. The current P2P handshake authenticates only a claimed node identifier and is not a cryptographic peer-identity protocol.
- Stratum listener is not started.
- Local mining worker, block assembly, template production, and aggregate-proof generation are disabled.
- HTTP transaction submission and tiered transaction submission return HTTP 503. The handlers must not admit transactions to the mempool.
- HTTP mining-work, mining-submit, and pool-share endpoints return HTTP 503.
- Faucet issuance returns an error until a network-specific issuance authority and consensus-enforced issuance policy exist.
- Compliance verification and Proof of Innocence generation/verification are disabled. The previous implementation used a synthetic proof frame and metadata checks, not a cryptographic STARK proof.
- Epoch proof retrieval is disabled until real epoch proof generation and verification exist. Network telemetry no longer fills unknown orphan rate, proving latency, verification latency, hashrate, block time, or target bits with fabricated defaults; unavailable measurements are returned as `null`.
- Partial transaction-batch STARK proving and block/aggregate proof verification fail closed. A proof API that always rejects is containment, not a working verifier.
- Block commits through the RPC mining/pool paths are not reachable while these services are disabled; proof verification also rejects before those paths could commit.

This deliberately prevents the node from processing transactions or advancing the chain. It is not a usable network release.

## Critical protocol work still missing

| Area | Verified status | Required before re-enabling |
|---|---|---|
| Transaction validity | Full transaction relation is not proven by the current partial AIR. RPC admission is disabled. | A sound proof binding all input ownership, Merkle membership, nullifiers, output commitments, balance conservation, fees, and public statement; independent verifier and adversarial tests. |
| Recursive STARK | The current recursive AIR is not a verifier for child STARK proofs. Checkpoint verification is unavailable. | Verify commitments, transcript challenges, OOD evaluations, FRI queries/folds, Merkle authentication paths, child statements, and canonical state transition. |
| Block consensus | No complete canonical block-import validator is implemented. | Enforce network/genesis identity, parent/height continuity, DAA, MTP/future-time limits, PoW, transaction validity, coinbase/reward/fee rules, and resulting state root before storage commit. |
| P2P identity | Hello messages do not prove control of a persistent peer key and do not prevent MITM/replay. | Mutual challenge-response with persistent keys, trusted identity policy, domain-separated transcript signatures, anti-replay/downgrade protections, and hostile network tests. |
| Mining and payouts | Production, Stratum, and pool RPCs are disabled. Existing pool payout logic is not a consensus-enforced reward mechanism. | Consensus-derived reward calculation, authenticated miner identity, deterministic payout commitments, accounting invariants, and end-to-end reorg/replay tests. |
| Faucet | Issuance is disabled. | Explicit authority model, supply cap, rate limits, replay protection, and consensus enforcement. |
| Proof of Innocence / compliance | Synthetic proof frame is not a sound proof; generation, verification, and RPC are disabled. | Implement and independently verify the complete non-membership/association-set relation with a real proof system; bind the auditor scope and chain anchor in the proven statement. |
| Wallet scanning | The note-scan RPC remains disabled until ownership challenge/response is implemented. | Privacy-preserving ownership proof and anti-enumeration controls. |

## Additional audit observations

- `WormholeStore::commit_block` is a low-level atomic storage operation. It does not independently validate consensus. It must not be exposed as a network block-admission API.
- Some test suites exercise storage/reorganization primitives by directly committing synthetic blocks. Those tests do not demonstrate consensus validity or live network safety.
- The transaction witness contains note openings and a spending-secret field. The old HTTP submission format exposed witness material to the node; the RPC is now disabled.
- Historical claims elsewhere in this repository about production-ready recursive proofs, complete transaction STARK soundness, live Dandelion++ networking, or fully validated global consensus are not accepted as evidence without source-level verification and reproducible independent tests.

## Release gate

Do not enable P2P, mining, Stratum, transaction admission, faucet issuance, or block import until the corresponding critical work above is implemented, independently reviewed, and covered by adversarial tests. A green compile/test workflow is necessary but is not a cryptographic security audit.
