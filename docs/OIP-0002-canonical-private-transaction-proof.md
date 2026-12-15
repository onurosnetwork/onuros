# OIP-0002: Canonical Private Transaction Proof Specification

- **Status:** Draft specification
- **Version:** 0.1.0
- **Scope:** Consensus-verifiable proof statement and witness for shielded transfers
- **Implementation status:** Specification only. No complete private transaction AIR, zero-knowledge PCS, MAYO verifier circuit, or production proof verifier is implemented by this document.

## 1. Security objective

A valid proof must establish an authorized, value-conserving state transition without revealing the spent note, owner, value, spending secret, or note-opening randomness. Public consensus data is limited to the statement fields defined below and proof bytes. Every public field must be cryptographically bound to the proof.

A verifier must reject malformed, non-canonical, wrong-network, wrong-version, or cryptographically invalid proofs. Host-side preflight checks are useful for early rejection but never substitute for proof verification.

This specification does not authorize enabling peer block import, checkpoint fast-sync, or consensus acceptance. Those remain disabled until a separate complete block-validation path is implemented and independently reviewed.

## 2. Existing v1 facts and compatibility boundary

The current WormholePublicInputs encoding is exactly 112 bytes:

| Offset | Length | Current field |
|---|---:|---|
| 0 | 32 | anchor |
| 32 | 32 | nullifier |
| 64 | 32 | output commitment |
| 96 | 8 | fee, little-endian u64 |
| 104 | 8 | flags, little-endian u64 |

Its signing digest is BLAKE3 over the domain string ONRS_WORMHOLE_TX_V1 followed by those 112 bytes.

The current note commitment is BLAKE3 over ONRS_NOTE_COMMITMENT_V1 || owner || value_le || blinding || unlock_timestamp_le. The current nullifier is BLAKE3 over ONRS_NOTE_NULLIFIER_V1 || spending_secret || note_commitment. Merkle parents use BLAKE3 over ONRS_MERKLE_NODE_V1 || left || right, with a 32-level path.

These are existing host-side definitions, not proof-circuit guarantees. The current AIR only checks a limited balance/range relation; it does not constrain these hash computations, membership, nullifier derivation, MAYO authorization, or the full statement. Do not treat a proof produced by that AIR as a valid v1 or v2 transaction proof.

**Compatibility rule:** Do not silently reinterpret the 112-byte v1 flags field as a network identifier, proof version, or chain domain. A new version must have a new magic/domain and explicit canonical encoding. Legacy v1 acceptance must be a separately configured consensus policy, not inferred from a proof's shape.

## 3. Proposed canonical v2 public statement

The v2 statement is a fixed-shape object. Its canonical serialized encoding is little-endian for integers and byte-for-byte deterministic. The proof verifier receives the statement as public input; every field must be cryptographically bound to the proof.

| Field | Encoding | Purpose |
|---|---|---|
| magic | 4 bytes: ONP2 | Versioned statement discriminator |
| statement_version | u16 LE | Must equal 2 |
| network_id | 32 bytes | Hash of the chain's canonical genesis/network identity |
| proof_system_id | 32 bytes | Identifier binding the exact AIR, PCS, transcript, and parameter set |
| transaction_tier | u8 | Standard2x2 or Batch4x8 |
| anchor_root | 32 bytes | Root against which all real input memberships are proven |
| nullifiers | fixed tier capacity × 32 bytes | Real nullifiers plus canonical dummy-slot nullifiers |
| output_commitments | fixed tier capacity × 32 bytes | Real output commitments plus canonical dummy commitments |
| fee | u64 LE | Public fee in atomic units |
| flags | u64 LE | Only explicitly specified consensus flags; unknown bits reject |

For Standard2x2, the statement contains exactly two nullifier slots and two output commitment slots. For Batch4x8, it contains exactly four nullifier slots and eight output commitment slots. No vector lengths or omitted slots are permitted in the proof statement. The tier determines the exact byte length.

The statement digest must use a new explicit domain, such as ONRS_PRIVATE_TX_STATEMENT_V2, and hash the complete canonical encoding. It must not be derived from debug output, JSON, or a variable-order map.

network_id must be derived from a canonical genesis/network identifier and fixed by consensus configuration. proof_system_id must bind all circuit and cryptographic parameters so proofs cannot be replayed across incompatible circuits or parameter sets.

The final byte offsets and hash construction are a protocol-freeze decision. They must be published with test vectors before implementation is treated as interoperable.

## 4. Private witness

For each real input slot, the witness must include:
- complete note opening: owner/address, value, blinding, unlock timestamp;
- spending secret;
- leaf index and all 32 Merkle siblings;
- authorization material required to prove control of the note's MAYO identity;
- randomness required by the signature relation.

For each real output slot, the witness must include:
- recipient owner/address;
- value, blinding, unlock timestamp;
- memo/encryption witness material if the protocol proves any memo-related validity.

The witness also includes the tier-padding nonce or equivalent private randomness required to derive dummy slot values. Dummy slots must be unambiguously distinguished by constrained flags and must not create spendable value or bypass input authorization.

Private witness data must never be copied into public inputs, logs, tracing spans, panic messages, or RPC errors. Secret buffers must be zeroized where practical, and proof-generation APIs must avoid accidental Debug output of witness contents.

## 5. Required proof relations

A production proof is valid only if all applicable relations below are constrained by the AIR or by a separately sound proof component cryptographically composed into the final proof.

### 5.1 Canonical statement binding
- Bind every byte/field of the public statement to the proof's public inputs.
- Enforce exact tier, slot counts, network ID, statement version, proof-system ID, fee, and flags.
- Reject unknown flag bits and non-canonical encodings.
- Enforce that every public nullifier and output commitment is derived from its corresponding witness slot.

### 5.2 Note commitment

For each real note, prove the commitment is computed from the exact canonical note preimage, including owner, value, blinding, and unlock timestamp. The circuit hash must be exactly compatible with the selected protocol hash, or the protocol must explicitly version and migrate to a circuit-friendly hash. A host-computed BLAKE3 value supplied as an unconstrained witness is insufficient.

### 5.3 Merkle membership

For every real input, prove that its note commitment is a leaf under anchor_root, using the canonical 32-level path, leaf-index bits, left/right ordering, and exact node domain separation. The root used by all inputs must equal the public anchor.

### 5.4 Nullifier derivation and uniqueness

For every real input, constrain the nullifier to the canonical derivation from its spending secret and note commitment. Enforce valid slot semantics. The consensus state transition must independently reject a nullifier already present in the spent-nullifier set and duplicate nullifiers within the same transaction/block.

Dummy nullifiers must use a domain-separated construction and must not be accepted as real spends. Their derivation must be constrained, not merely copied from a host-generated list.

### 5.5 Authorization

Prove that the spender controls the owner identity committed in the note and that the transaction is authorized for the complete public statement. The current host MAYO signature verification is not a circuit relation. The existing MayoEvaluationAir is not a MAYO-3 signature verifier.

A production design must select one reviewed approach:
1. implement and independently verify the exact MAYO parameter-set verification relation inside the proof system; or
2. use a separately verified authorization proof that is soundly composed and bound to the same statement without revealing the owner.

A public signature check outside the ZK proof is not equivalent if it reveals the sender identity or leaves the private note owner unbound. An integer embedding of GF(16) into KoalaBear must not be treated as preserving GF(16) multiplication. The field representation must implement exact extension-field arithmetic or a reviewed bit/lookup representation with complete constraints.

### 5.6 Value conservation and range

For all real input and output slots:

    sum(input_values) = sum(output_values) + fee

All values and the fee must be range-constrained to the protocol's chosen integer domain. The accumulator must have enough constrained width to prevent modular wraparound. Dummy input and output values must be exactly zero. Overflow and underflow must reject, not wrap or truncate.

The current 29-bit range is an implementation limit of the experimental AIR, not a finalized monetary limit. A future protocol parameter must select maximum note value, aggregate transaction value, fee, and field-modulus safety with explicit analysis.

### 5.7 Timelocks and output semantics

Prove that each input note is spendable under the consensus timestamp/height rule, with the rule and time source fixed by protocol version. Bind every output commitment to its output note opening and enforce all output-specific validity rules.

### 5.8 Fee and special transaction modes

Ordinary transfers must obey the canonical fee policy. Faucet mint and hash-for-gas modes are special transaction types and must have separate explicit relations and authorization rules. A zero-fee flag must not bypass fee admission unless its proof and consensus conditions are satisfied. Unknown or conflicting mode flags reject.

## 6. Zero-knowledge and proof-system requirements

The current engine aliases Pcs to Plonky3 TwoAdicFriPcs. That is not a hiding PCS. A production shielded transaction proof must use a reviewed zero-knowledge construction that hides witness-dependent trace data, including masking/randomization and a hiding commitment scheme where required by the security model.

Before choosing a Plonky3 hiding PCS or another backend, verify the exact API and security properties of the pinned dependency version. Do not infer hiding from the word STARK, from a random transcript challenge, or from Merkle commitments alone.

Required properties:
- documented zero-knowledge definition and leakage analysis;
- soundness and knowledge-soundness assumptions for the selected PCS and FRI parameters;
- cryptographically secure randomness for all masks and blinding;
- domain separation for network, statement, AIR, transcript, and parameter set;
- deterministic canonical serialization with strict size limits;
- verifier behavior that rejects malformed proofs without panicking or unbounded allocation;
- test vectors independently generated and verified by at least two implementations where practical;
- parameter/version migration rules and explicit verifier allow-lists.

Proof size, prover RAM, proving time, verification time, and privacy leakage must be measured on reproducible hardware and published as measurements, not targets.

## 7. Proof encoding and verifier API

The eventual proof envelope must contain:
- proof magic and envelope version;
- statement version and proof-system identifier;
- canonical public statement bytes;
- serialized proof bytes;
- any required public parameter identifier.

The verifier must:
1. enforce an overall maximum envelope and proof size before allocation;
2. parse with checked arithmetic and reject trailing bytes;
3. check network and allow-listed proof-system identifiers;
4. decode canonical statement bytes and re-encode to confirm byte-for-byte canonicality;
5. verify the proof against the exact public statement;
6. return a typed success/failure result without panic;
7. expose no witness-dependent failure details.

A statement hash or magic prefix is not a proof. An empty, truncated, opaque, or unverified proof byte vector must always reject.

## 8. Consensus integration boundary

No block importer may trust a proof-generation result or a peer-provided boolean. All block acceptance paths must call one canonical validator that checks, at minimum:
- parent hash and sequential height;
- target/difficulty and proof-of-work;
- timestamp rules and median-time-past;
- canonical transaction decoding and size limits;
- every transaction proof against the block's network and state anchor;
- nullifier uniqueness against prior state and within the block;
- output commitment insertion and exact state-root recomputation;
- coinbase/subsidy/fee accounting and reward bounds;
- fork-choice and reorganization rules.

P2P, RPC, Stratum/mining submission, recovery/import, and storage replay must not bypass this validator. Until it exists and passes adversarial multi-node tests, inbound peer block import and checkpoint fast-sync remain disabled.

## 9. Implementation sequence and acceptance gates

1. **Freeze the statement:** publish exact v2 byte offsets, tier layouts, domain strings, network ID derivation, flag registry, and test vectors.
2. **Freeze cryptographic primitives:** select the ZK PCS, transcript, field representation, hash strategy, MAYO relation strategy, and parameter set through a documented security review.
3. **Build small independent gadgets:** range checks, canonical note commitment, Merkle path, nullifier derivation, and value accumulator. Each gadget gets positive, negative, boundary, and mutation tests.
4. **Bind public statement:** demonstrate that changing any public byte invalidates the proof; prove there are no unconstrained witness/public columns.
5. **Integrate authorization:** implement the exact MAYO parameter set and prove the owner-to-key relation, or document a sound composed alternative.
6. **Compose tier circuits:** implement Standard2x2 and Batch4x8 with constrained dummy slots and constant public shape.
7. **Implement proof envelope and verifier:** add strict decoding, fuzzing, malformed-proof tests, panic-safety tests, and independent test vectors.
8. **Audit privacy and soundness:** independent cryptographic review, transcript/PCS review, side-channel review, and measured leakage analysis.
9. **Only then consider consensus integration:** implement and test the canonical block validator separately. Do not re-enable network imports as a side effect of completing the transaction circuit.

### Minimum adversarial test matrix

- flip each public statement field independently;
- change network ID, proof-system ID, version, tier, flags, fee, anchor, nullifier, and output commitment;
- mutate each note field, spending secret, leaf index, and each Merkle sibling;
- mutate signature, public key, and owner/address binding;
- duplicate nullifiers within a transaction and against prior state;
- make dummy slots non-zero or derive dummy values incorrectly;
- test zero, maximum, maximum-plus-one, overflow, and underflow values;
- test timelock boundary values;
- truncate, extend, reorder, and corrupt every proof-envelope section;
- feed malformed proofs designed to trigger verifier panics or excessive allocation;
- run cross-network and cross-version replay tests;
- test privacy across repeated proofs and chosen witness variations.

## 10. Explicit non-claims

This document does not claim that Onuros currently has:
- a complete private transaction proof;
- a hiding STARK/PCS;
- a MAYO-3 verification circuit;
- constrained BLAKE3 note/nullifier/Merkle relations;
- sound recursive proof verification;
- production-ready recursive checkpoints;
- independently audited cryptographic security;
- validated production TPS, proof size, or prover RAM.

Those claims require implementation, reproducible tests, and independent review. Until then, the safe state is fail-closed.
