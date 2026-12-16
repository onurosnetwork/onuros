//! Recursive Checkpoint Proofs for Verifiable Light-Client Sync

use serde::{Deserialize, Serialize};

pub const CHECKPOINT_PROOF_MAGIC: &[u8] = b"ONRS_RECURSIVE_KOALABEAR_CHECKPOINT_V1";

/// A recursive STARK proof attesting to valid state transitions across a range of blocks.
///
/// Light clients verify this single proof to fast-sync from genesis up to `end_height`
/// without downloading or replaying intermediate blocks.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct CheckpointProof {
    pub start_height: u64,
    pub end_height: u64,
    pub initial_state_root: [u8; 32],
    pub final_state_root: [u8; 32],
    pub nullifier_accumulator: [u8; 32],
    pub total_transactions: u64,
    pub recursive_proof_bytes: Vec<u8>,
}

impl CheckpointProof {
    /// Computes the unique digest of the checkpoint statement.
    pub fn statement_hash(&self) -> [u8; 32] {
        let mut hasher = blake3::Hasher::new();
        hasher.update(b"ONRS_CHECKPOINT_STATEMENT_V1");
        hasher.update(&self.start_height.to_le_bytes());
        hasher.update(&self.end_height.to_le_bytes());
        hasher.update(&self.initial_state_root);
        hasher.update(&self.final_state_root);
        hasher.update(&self.nullifier_accumulator);
        hasher.update(&self.total_transactions.to_le_bytes());
        *hasher.finalize().as_bytes()
    }

    /// Rejects checkpoint artifacts until a real recursive STARK verifier is wired in.
    pub fn verify_checkpoint(&self) -> Result<(), &'static str> {
        Err("Checkpoint proof verification is unavailable: no recursive STARK verifier is implemented")
    }

    /// Builds a checkpoint statement without fabricating proof bytes.
    /// The returned object is not valid until a real prover is integrated.
    pub fn create(
        start_height: u64,
        end_height: u64,
        initial_state_root: [u8; 32],
        final_state_root: [u8; 32],
        nullifier_accumulator: [u8; 32],
        total_transactions: u64,
    ) -> Self {
        Self {
            start_height,
            end_height,
            initial_state_root,
            final_state_root,
            nullifier_accumulator,
            total_transactions,
            recursive_proof_bytes: Vec::new(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_placeholder_checkpoint_is_rejected() {
        let checkpoint = CheckpointProof::create(
            0, 10_000, [0x11; 32], [0x99; 32], [0xAA; 32], 500_000,
        );
        assert!(checkpoint.recursive_proof_bytes.is_empty());
        assert!(checkpoint.verify_checkpoint().is_err());
    }
}
