# Independent Security Review — PR #1

- **Repository:** onurosnetwork/onuros
- **Reviewed branch:** `security/fail-closed-peer-block-import`
- **Review date:** 2026-12-15
- **Disposition:** **Do not merge or deploy as a production release.**
- **Review type:** Source-level review of the fail-closed consensus changes and the v2 statement / tiered protocol / Merkle code. This is not a formal cryptographic audit and no Rust build, test suite, fuzzing, or multi-node test was run.

## Executive summary

The fail-closed direction is justified: the current codebase does not yet have a complete, mathematically verified private-transaction proof and a single canonical block validator. Keeping peer block import, mining-template generation, and block submission disabled is safer than accepting blocks based on incomplete checks.

This review found two concrete malformed-input issues in protocol code and one protocol-freeze gap. The two code issues have been patched on this branch; the fixes still require compilation and test execution.

## Findings

### F-01 — Merkle membership verifier ignored high bits of a u64 leaf index

- **Severity:** High (proof-verification correctness)
- **Location:** `onuros-protocol/src/merkle.rs`, `MerkleProof::verify`
- **Evidence:** The Merkle path has exactly 32 siblings, but verification previously consumed only index bits 0 through 31. A proof with `leaf_index = i + 2^32` therefore followed the same left/right path as index `i` and could verify against the same root.
- **Impact:** Two different leaf indices could be treated as the same membership position. Any caller relying on the full u64 index would receive a false assurance that the claimed index was authenticated.
- **Fix committed:** Verification now rejects indices greater than or equal to `2^32`; proof generation also rejects indices outside the 32-level capacity and uses a checked conversion to `usize`.
- **Regression test added:** Mutating a valid proof's index by `2^32` must fail, and proof generation at `2^32` must reject.
- **Status:** Patch committed; not compiled or executed.

### F-02 — Tiered public-input decoder could panic on a truncated payload and accepted trailing bytes

- **Severity:** Medium (untrusted-input robustness / canonical-encoding violation)
- **Location:** `onuros-protocol/src/tiered_tx.rs`, `TieredPublicInputs::decode`
- **Evidence:** After reading the nullifier slots, the decoder indexed `bytes[cursor]` to obtain the commitment count without first checking that the byte existed. A truncated input ending immediately after the nullifier slots could panic instead of returning an error. After reading fee and flags, the decoder returned without requiring the cursor to equal the input length, so arbitrary trailing bytes were silently accepted.
- **Impact:** Malformed peer/RPC data could trigger a panic in a caller that invokes this decoder without a panic boundary. Trailing-byte acceptance also creates non-canonical wire encodings and can cause different components to disagree about the exact message being processed.
- **Fix committed:** The decoder now explicitly rejects a missing commitment-count byte and rejects any trailing bytes.
- **Regression tests added:** Missing commitment-count byte and trailing-byte cases.
- **Status:** Patch committed; not compiled or executed.

### F-03 — v2 statement codec does not yet enforce consensus policy for identifiers or flags

- **Severity:** Medium (protocol-freeze / integration requirement; not a standalone exploit in the current disabled path)
- **Location:** `onuros-protocol/src/proof_statement.rs`, `PrivateTxStatementV2::validate_shape` / `decode`
- **Evidence:** The codec enforces tier-dependent slot counts, magic, version, and exact length. It accepts arbitrary `network_id`, `proof_system_id`, and `flags` values, including all-zero identifiers and unknown flag bits.
- **Impact:** If a future caller mistakes successful decoding for consensus validation, statements using an unconfigured network, unapproved proof system, or undefined flags could pass the serialization layer. The code comments correctly say this is serialization only, but the API boundary must remain explicit.
- **Required action:** Before consensus integration, add a separate policy validator that checks the configured genesis-derived network ID, a nonzero and allow-listed proof-system ID, a frozen flag mask, tier policy, and any fee/mode rules. Keep this separate from byte decoding if callers need to parse statements for diagnostics.
- **Status:** Not fixed in this review because the v2 codec is explicitly serialization-only and the final flag registry / proof-system ID have not been frozen.

## Important design risks that remain open

1. **No complete private transaction proof exists.** The v2 statement is not a proof. The current experimental AIR does not establish note commitment correctness, Merkle membership, nullifier derivation, MAYO authorization, complete value conservation, or complete statement binding.
2. **No hiding proof system has been established.** The documented current PCS configuration is non-hiding. A STARK label alone does not provide zero knowledge.
3. **MAYO authorization is not proven inside the current AIR.** Host-side signature verification and an integer field adapter do not constitute a sound private authorization relation.
4. **No canonical block validator is complete.** Parent/height, target/PoW, timestamps/MTP, transaction proofs, nullifier uniqueness, state-root recomputation, reward accounting, and fork choice must be checked by one validator used by every import/production path.
5. **Fail-closed containment must be checked against every write path.** P2P, RPC, Stratum, local mining, recovery/import, checkpoint restore, and storage replay must not independently write canonical state.
6. **No execution evidence yet.** The branch has not been compiled or tested in the environment available for this review. New tests are source additions only until CI or a reproducible local run confirms them.

## Required acceptance gates

- Run formatting, workspace compilation, all unit/integration tests, and no-std builds for affected crates.
- Add fuzzing for `TieredPublicInputs::decode`, v2 statement decoding, proof-envelope parsing, and Merkle proof parsing.
- Run the new regression tests and confirm the exact failure behavior on supported 32-bit and 64-bit targets.
- Add property tests for Merkle roots/proofs across odd/even leaf counts, boundary indices, and maximum supported capacity.
- Freeze v2 network ID derivation, proof-system ID registry, flag mask, byte layout, and cross-implementation vectors.
- Obtain an external cryptographic review of the actual AIR, PCS, transcript, MAYO relation, and composition before any privacy/security claims.
- Keep consensus imports and block production disabled until a complete canonical validator and adversarial multi-node tests are accepted.

## Final recommendation

**Keep PR #1 open as a draft and do not merge or deploy it as a normal release.** The two concrete parser/verifier issues have been patched, but those patches are untested. The branch remains a containment branch, not a functioning consensus release. A mergeable GitHub status is not evidence of compilation, correctness, or cryptographic security.
