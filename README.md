# Onuros Network

Onuros is an experimental privacy-focused proof-of-work blockchain project. This repository contains the primary Rust workspace for protocol, circuits, node, storage, daemon, miner, and WASM components.

> **SECURITY STATUS: NOT PRODUCTION READY.**
>
> The current source does not contain a complete production shielded-transaction proof system or an independent production block-proof verifier. Block production, mining, inbound P2P admission, transaction submission, checkpoint verification, and sensitive wallet RPC operations are disabled in the security containment branch. Do not use this code to secure real funds or operate a public mainnet.

## Current status

- MAYO signature primitives and host-side transaction checks exist. Their implementation and conformance have not been independently audited in this project.
- Plonky3 AIRs are experimental subcircuits, not a complete transaction-validity proof.
- The transaction AIR does not currently prove the complete note membership, ownership authorization, nullifier derivation, output opening, state transition, and bounded value-conservation relation.
- The BLAKE3 host implementation and test vectors do not establish that BLAKE3 is constrained inside the STARK proof.
- The previous aggregate prover emitted fixed-pattern bytes rather than a genuine STARK proof. The previous verifier accepted magic/length checks rather than verifying STARK/FRI. Both paths now fail closed in the containment branch.
- The previous checkpoint path accepted a metadata digest and magic prefix rather than a recursive proof. It now fails closed.
- The previous daemon accepted inbound transactions and committed peer-supplied blocks without complete canonical proof verification. Those P2P callbacks now fail closed.
- Transaction, faucet, checkpoint, wallet scanning, compliance, and mining RPC operations are disabled until their complete secure validation paths exist.
- Mining template generation and Stratum startup are disabled in the containment branch.
- The legacy desktop wallet backend and browser GUI use simulated/placeholder wallet behavior; their wallet operations are disabled.
- The browser miner and stale precompiled WASM verifier have been disabled/removed; explorer data is informational only.
- The MAYO core dependency is pinned to a reviewed Git commit rather than a non-portable sibling-directory path.

## Workspace

- onuros-protocol — notes, nullifiers, transaction formats, Merkle primitives, checkpoint metadata.
- onuros-circuit — experimental Plonky3 AIRs and proof-system research.
- onuros-storage — redb persistence, state tree, and reorganization journal.
- onuros-node — block structures, mining, DAA, networking, and mempool.
- onuros-daemon — RPC, P2P orchestration, block assembly, and mining integration.
- onuros-wallet — wallet logic.
- onuros-miner — command-line mining and stress tools.
- onuros-wasm — browser/WASM cryptographic components; source verifier is fail-closed until rebuilt and independently reviewed.
- onuros-gui and onuros-desktop-wallet — legacy prototypes, disabled and not approved for real funds.

## Build and test

Install a current stable Rust toolchain:

```bash
cargo fmt --all -- --check
cargo test --workspace --features onuros-storage/test-utils --no-fail-fast
cargo clippy --workspace --all-targets --features onuros-storage/test-utils -- -D warnings
```

A passing test suite does not establish cryptographic soundness or production readiness. The security containment branch is being updated to replace tests that asserted synthetic proof success with tests that assert unsafe paths remain disabled.

## Production release gates

1. Complete and version the protocol specification, public statement, wire formats, and monetary/consensus rules.
2. Implement the full shielded transaction relation, including Merkle membership, owner authorization, nullifier derivation, output commitment openings, timelocks, and state-tree transition.
3. Constrain exact BLAKE3 semantics inside the proof system or perform a formally specified, versioned hash migration.
4. Prove bounded integer arithmetic and value conservation for every supported transaction tier.
5. Implement a production STARK/FRI verifier and genuine recursive verification with independent adversarial test vectors.
6. Place block acceptance and persistent writes behind an unforgeable validated-block boundary.
7. Restore P2P, mining, RPC, wallet scanning, checkpoint sync, and reorganization only through the validated pipeline.
8. Audit MAYO implementation, key derivation, secret handling, and cross-platform deterministic behavior.
9. Add full integration, property-based, fuzz, denial-of-service, and multi-node adversarial tests.
10. Complete reproducible CI, dependency/supply-chain review, independent cryptographic audit, testnet migration, and incident-response rehearsal.

## Security

Do not submit private keys, seed phrases, or wallet recovery material in issues or pull requests. Report suspected vulnerabilities privately to maintainers.

## License

Dual-licensed under Apache-2.0 or MIT, at your option.
