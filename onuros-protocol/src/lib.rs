#![cfg_attr(not(feature = "std"), no_std)]

#[cfg(feature = "std")]
extern crate std;

#[cfg(not(feature = "std"))]
extern crate alloc;

pub mod checkpoint;
pub mod compact_filter;
pub mod fuzzy_sync;
pub mod innocence;
pub mod merkle;
pub mod note;
pub mod public_inputs;
pub mod proof_statement;
pub mod tiered_tx;
pub mod transaction;

pub use checkpoint::CheckpointProof;
pub use compact_filter::{CompactBlockFilter, COMPACT_FILTER_BITS, COMPACT_FILTER_BYTES};
pub use fuzzy_sync::{address_to_bucket, FuzzyNoteCandidate, FuzzySyncQuery};
pub use innocence::{AuditorScope, InnocenceArtifact, InnocenceStatement, InnocenceWitness};
pub use merkle::{hash_nodes, IncrementalMerkleTree, MerkleProof, MERKLE_DEPTH};
pub use note::Note;
pub use public_inputs::{WormholePublicInputs, WORMHOLE_PUBLIC_INPUT_BYTES};
pub use proof_statement::{PrivateTxStatementV2, PROOF_STATEMENT_V2_MAGIC, PROOF_STATEMENT_V2_VERSION};
pub use tiered_tx::{
    derive_dummy_commitment, derive_dummy_nullifier, InputSlotWitness, OutputSlotWitness,
    TieredPublicInputs, TieredTransaction, TransactionTier, TIERED_TX_MAGIC,
};
pub use transaction::{
    solve_hash_for_gas, verify_hash_for_gas, WormholeTransaction, FAUCET_TREASURY_SEED,
    FLAG_FAUCET_MINT, FLAG_HASH_FOR_GAS, HASH_FOR_GAS_TARGET_BITS, MINIMUM_TX_FEE,
};
