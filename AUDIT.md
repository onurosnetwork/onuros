# Wormhole Chain Cryptographic & Engineering Audit

This document provides a transparent, auditable breakdown of what is cryptographically enforced and verified in code versus what is actively evolving or pending external audit.

---

## 1. Proven vs. Staged Cryptographic Status

| Capability | Engineering Maturity | Exact Mechanism | Verification Evidence |
|---|---|---|---|
| **MAYO-3 Digital Signatures** | **Implementation present — independent review pending** | NIST Level 3 Multivariate Quadratic signature over $\mathbb{F}_{16}$ (681 B signature). Evaluated under NIST IR 8610 (Round 3 candidate). | Verified across all keygen, sign, verify, and hostile byte-tamper tests (`tamper_test.rs`). |
| **Circuit 29-bit Range Checks** | **AIR constraints present — full relation/integration review pending** | 87 in-circuit boolean bits proving each value $< 2^{29} < p/2$. Prevents finite-field wrap-around inflation mod KoalaBear prime $p$. | Rejects $V_{out} = p - 50$ inflation attacks 100% of the time in `test_tamper_field_overflow_inflation_fails_stark`. |
| **Tiered M-in / N-out Shielded Txs** | **Host-side implementation — proof binding and protocol review pending** | Constant-shape quantized action-slots (`Standard 2x2` and `Batch 4x8`) with zero-value dummy slot padding and encrypted memos. | Verified in `test_standard_tier_2x2_lifecycle` and `test_tiered_multi_in_multi_out_end_to_end`. |
| **Multi-Slot KoalaBear AIR** | **Constraint repair committed — validation pending** | Requires an active row on every trace row, zero accumulator at the first row, a unique final marker on the last row, transition-linked accumulator and fee, and 29-bit range checks for input, output, fee, and accumulator. Trace schedule processes inputs then outputs and includes an explicit terminal row. | Added adversarial missing/early-final-marker tests, dummy-slot tamper coverage, and 29-bit total-range rejection coverage; CI must pass before this is considered validated. Transaction commitments, nullifiers, and signature remain outside this AIR and are not yet bound by this proof. |
| **Verifiable Payment Receipts** | **Implementation present — independent review pending** | Cryptographic proof of payment using note commitment and state tree Merkle verification without spending key leakage. | Verified in `test_selective_payment_receipt_verification`. |
| **Single-Batch STARK Prover** | **Experimental witness check — not a complete transaction proof** | The current batch function performs host-side transaction checks, then proves a balance/range trace with empty public inputs; the proof is not bound to the transaction commitments, nullifiers, signatures, or public statement. | Must not be presented as proof of transaction validity until the complete relation and public-input binding are implemented. |
| **In-Circuit Recursive STARKs** | **Not implemented — fail closed** | The current AIR trusts a witness-supplied validity flag; it does not verify child commitments, transcript challenges, FRI openings, or Merkle authentication. Recursive prover/checkpoint entrypoints return errors. | Recursive aggregation and checkpoint proofs are unavailable until an actual in-circuit verifier is implemented. |
| **ACID Storage & Reorg Engine** | **Implementation and tests present — consensus/crash review pending** | Pure-Rust `redb` copy-on-write B-Trees with per-block `BlockUndo` journal. | Verified in `reorg_test.rs` and `test_four_node_live_tcp_testbed_and_deep_nested_reorg` (reverts nullifiers & leaves atomically). |
| **Dandelion++ Network Privacy** | **Relay implementation present — network privacy analysis pending** | 90% stem-phase routing, isolated stempools, 10–30s randomized embargo timers, and duplicate-stem fluff fallback. | Verified in `test_dandelion_stem_and_fluff_lifecycle`. |
| **Live Multi-Process Networking** | **Integration tests present — WAN/deployment validation pending** | Real localhost TCP sockets (`127.0.0.1:19545..19548`) with Axum HTTP, WebSockets, and broadcast buses. | Verified in `multiprocess_reorg_test.rs` across 4 independent node processes. |
| **WAN & Global Load Testing** | **Pending Future Milestone** | Wide-area network latency, dynamic NAT traversal, and high-concurrency peer churn across geodistributed VPS. | Currently benchmarked on localhost TCP and high-speed local interfaces. |
| **External Security Audit** | **Pending Third-Party Review** | Formal mathematical verification of circuit constraints and independent code audit by tier-1 security firms. | Internal audits and negative tamper suites pass; external audit engagement pending. |

---

## 2. Categorization of System Soundness

### A. Verified Components and Explicit Limitations

- **MAYO-3 signatures:** Host-side transaction integrity validation invokes the signature verification path. This is distinct from proving signature verification inside the STARK.
- **Single-batch STARK:** The current prover checks host-side transaction integrity and then proves a balance/range witness trace with empty public inputs. It is not a complete transaction-validity proof and does not bind note commitments, nullifiers, signatures, or the full public statement.
- **Multi-slot AIR:** The circuit constrains 29-bit input/output/fee/accumulator values, dummy-slot zero values, accumulator transitions, and a mandatory terminal row. Its latest width repair and tests require successful CI validation. This AIR is not yet bound to the complete signed transaction statement.
- **Nullifiers and Merkle paths:** Host-side transaction validation and state-tree routines exist, but their correctness is not thereby proven inside the current batch STARK. Consensus enforcement must be assessed separately from proof claims.
- **Recursive STARKs and checkpoints:** Not implemented. The recursive AIR's witness validity flag is not child-proof verification; prover and checkpoint verification entrypoints fail closed.
- **Proof of Innocence:** Not implemented. Wallet generation and verification fail closed; default artifacts are explicitly unverified.
- **Consensus and storage:** PoW, transaction admission, nullifier indexing, and ACID reorg handling require separate code-path review and adversarial integration evidence. They must not be described as properties proven by the current STARK.

### B. Network & Distributed Consensus Hardening

- **Block production is disabled:** the aggregator previously fabricated repeated placeholder bytes as an aggregate proof. That path now fails closed before mutating state; daemon proof generation and verification also remain disabled.
- **Mempool preservation:** assembler paths restore drained, unspent transactions when proof generation or storage preflight fails. This requires CI validation.
- **Nullifier migration risk:** the current note-bound V2 nullifier derivation differs from the prior V1 formula. It changes the nullifier for every existing note and is a consensus-breaking protocol change unless an explicit activation height, compatibility/migration strategy, and wallet upgrade are specified. Do not deploy this change on an existing network without a coordinated protocol upgrade.
- **Recursive checkpoints:** checkpoint creation has no proof bytes and verification fails closed. Light clients must not accept placeholder checkpoints.
- **Tiered transaction admission:** the tiered RPC previously returned acceptance after verifying only the public-statement signature and did not admit the transaction to the mempool. It now returns service unavailable until complete witness/proof validation and atomic admission exist.
- **Regular transaction privacy:** the ordinary RPC previously accepted private note values, blinding, Merkle witness, and spending-secret material at the node without a complete privacy-preserving proof. It now fails closed with service unavailable and does not parse or retain the witness. Reopening requires client-side proving and complete consensus verification.
- **Tiered dummy slots:** the public statement is versioned as WMI2 and binds a signed transaction nonce; host verification checks dummy nullifiers and commitments against that nonce and slot. This is not an in-circuit transaction proof.
- **Regular RPC admission:** current canonical anchor is checked; coinbase maturity storage errors fail closed; note timelocks use median time past from recent canonical headers. CI must confirm these changes.
- **Block import:** P2P block reception remains disabled until a production block/transaction proof verifier exists. Mining, pool, and Stratum paths likewise refuse canonical block commit when the verifier is unavailable.
- **Dandelion++ Relay:** Transactions travel anonymously along stem lines before diffuse fluffing, breaking IP-to-transaction correlation.
- **Cumulative Work Fork Choice:** Competing branches are evaluated using exact per-header work $\lfloor 2^{256} / (\text{target}+1) \rfloor$ and a checked 320-bit cumulative accumulator. Invalid compact targets and malformed/insufficient-PoW branches are rejected. This implementation is committed on the audit branch; CI validation is pending. The local reorganization-depth limit remains policy, not cryptographic finality.
- **Atomic Rollback:** Reorgs revert blocks, resurrect spent nullifiers, and restore Merkle trees in a single atomic ACID write transaction.
- **DAA & MTP Guards:** Damped proportional difficulty adjustment over 10-block windows, enforced with Median-Time-Past (11 blocks) and 2-hour future drift rejection.

### C. Development & Testing Status
- **Plonky3 Version:** Pinned to `p3-* = "=0.8.0"` over KoalaBear field ($p = 2^{31} - 2^{24} + 1$).
- **Test Coverage:** The pre-existing audit recorded 59 automated unit, integration, and chaos tests passing in release mode. The current audit-branch changes add further adversarial tests; those new changes have not yet been compiled or run in CI, so the historical result must not be treated as validation of this branch.


| **Tiered Transaction Host Validation** | **Hardening committed — validation pending** | Enforces tier-sized nullifier and output-commitment vectors before indexing, rejects unsupported flags, and uses checked arithmetic for input/output totals and fee addition. | Added malformed-vector and unsupported-flag regression tests; CI validation pending. Dummy-slot statement binding and full transaction AIR binding remain open. |

---

## 3. Follow-up Security Audit — 2026-12-17

This section records the current code-path review of the three active workstreams. It supersedes any older wording above that could imply these features are production-ready.

### 3.1 P2P identity authentication and replay protection

**Status: NOT IMPLEMENTED — do not treat the current Hello handshake as authenticated.**

Evidence:
- `onuros-node/src/p2p/message.rs`: protocol v1 Hello carries a caller-selected `node_id`, protocol version, network magic, tip height, and tip hash. It carries no public key, challenge, signature, or session transcript.
- `onuros-node/src/p2p/transport.rs`: `valid_node_id` checks only string syntax. The supplied identity is not cryptographically authenticated. Peer-manager keys are transport socket addresses, not stable cryptographic identities.
- The current handshake therefore provides protocol compatibility and peer-tip exchange only. It does not prevent an active intermediary from substituting an identity, prove continuity across reconnects, or provide replay protection.

Available cryptographic building block:
- The pinned MAYO-3 dependency exposes `MayoKeyPair`, `MayoPublicKey`, `MayoSecretKey`, and `MayoSignature`. The wrapper uses a 32-byte seed, a 2,986-byte public key, and a 681-byte signature.
- Merely signing a fresh challenge with an unpinned ephemeral key is not sufficient peer authentication: an active intermediary can present its own key. A stable identity needs a protected persistent node key and a trusted binding to the expected peer key.

Required protocol work before enabling authenticated peers:
1. Define protocol v2 with a mutual challenge-response exchange. Both fresh nonces, both public keys, network magic, protocol version, and connection roles must be bound into one domain-separated transcript; both sides sign the same canonical transcript.
2. Persist node identity seeds safely (exclusive file creation, restrictive permissions, symlink protection, atomic write, and zeroization) and derive the public-key fingerprint.
3. Add explicit peer-key pinning or a separately specified trust/discovery model. Do not silently use trust-on-first-use as protection against first-connection interception.
4. Reject replayed, missing, malformed, mismatched, or wrong-network authentication messages before registering a peer. Bound authentication work and payload sizes.
5. Add cross-connection replay, wrong-key, wrong-network, downgrade, and active-intermediary tests.

**Current protection:** source-IP and connection-level abuse controls remain active. They are rate/abuse controls, not cryptographic identity authentication. Do not claim authenticated P2P until protocol v2 and peer-key trust are implemented and tested.

### 3.2 Genuine recursive STARK proving and verification

**Status: NOT IMPLEMENTED — all consensus and checkpoint entrypoints must remain fail-closed.**

Evidence:
- `onuros-circuit/src/recursive_air.rs` explicitly documents that child proof bytes, commitments, transcript challenges, FRI queries, Merkle authentication paths, and authenticated out-of-domain evaluations are absent. The `is_valid` and `ood_quotient` columns are witness-supplied claims.
- `onuros-circuit/src/stark_engine.rs`: `generate_recursive_trace` is a continuity-only demonstration trace. `prove_recursive_aggregation` and `prove_checkpoint_recursive` return errors; checkpoint verification delegates to the unavailable protocol verifier.
- `onuros-protocol/src/checkpoint.rs`: `verify_checkpoint` always rejects because no recursive verifier is wired in. `create` creates a statement with empty proof bytes, not a valid checkpoint.
- `onuros-daemon/src/circuit_prover.rs`: aggregate block proving and production block-proof verification return errors.

Required work before enabling recursive proofs:
1. Freeze a versioned child-proof and public-statement encoding, including all transcript parameters and domain separators.
2. Implement an in-circuit verifier for the exact pinned Plonky3/KoalaBear proof system: commitment authentication, Fiat–Shamir transcript, OOD checks, FRI folding/query checks, Merkle paths, and child-statement binding.
3. Bind the recursive statement to every required consensus transition: parent/child roots, heights, transaction/nullifier accumulators, fees/rewards, and network/version context.
4. Prove soundness against malformed encodings, altered commitments, invalid FRI paths, replayed child proofs, wrong public statements, and boundary values.
5. Independently review the construction and measure prover/verifier cost before changing any fail-closed guard.

Do not replace witness-supplied flags with host-side booleans, placeholder bytes, or a hash-only check. Those do not implement recursive proof verification.

### 3.3 Consensus block-import and storage commit boundaries

**Status: NETWORK IMPORTS FAIL CLOSED; low-level storage remains a structural primitive.**

Production path review:
- `onuros-daemon/src/main.rs`: the live P2P block callback rejects every received block while production aggregate-STARK verification is unavailable. The transaction callback likewise rejects every received transaction while complete production transaction verification/admission is unavailable.
- `onuros-daemon/src/server.rs`: the mining-submit route checks the miner solution, recomputes the state root, calls `CircuitProver::verify_block_stark_proof`, and only then calls `WormholeStore::commit_block`. The verifier currently returns an error, so this production path cannot commit a block.
- `onuros-daemon/src/assembler.rs`: direct block production is disabled; template generation fails when genuine aggregate proof generation is unavailable.
- `onuros-daemon/src/main.rs`: Stratum is not opened. The Stratum server's authorization path remains disabled.
- `onuros-storage/src/store.rs`: `commit_block` enforces append-only height/hash continuity, transaction count, duplicate/spent nullifiers, output/coinbase uniqueness, and recomputed state root. Its own comments correctly state that it does **not** verify PoW, DAA, timestamp rules, transaction signatures/semantics, or aggregate proofs.

Security boundary:
- Storage consistency checks are not a substitute for consensus validation. `commit_block` is a public low-level storage API and must only be called by a trusted import path after full consensus validation.
- The currently inspected production daemon has one commit call, in the guarded mining-submit route. P2P imports reject before reaching storage. Storage unit tests call the primitive directly to test database invariants; those tests do not establish consensus validity.
- A future P2P import implementation must validate network/genesis identity, exact parent and height, DAA target, MTP/future timestamp bounds, PoW, full transaction validity and proof relation, coinbase/reward/fee rules, and the canonical post-state root before commit. It must not trust peer-supplied state roots or proof hashes.
- A future checkpoint/snapshot import must independently authenticate the terminal header and difficulty context; the current checkpoint format cannot anchor post-checkpoint DAA history and remains rejected.

**No consensus bypass was enabled by this follow-up.** P2P imports, transaction imports, recursive checkpoints, aggregate proof generation, and production aggregate proof verification remain disabled until their complete validation paths exist.

### 3.4 Verification status

The latest observed CI run at the time of this audit update is run #639 on the audit branch. It was still in progress; no passing result is claimed here. All changes in this section are audit findings and implementation prerequisites, not a claim that the three workstreams are complete.
