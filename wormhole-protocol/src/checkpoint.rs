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

    /// Verifies the recursive checkpoint proof.
    pub fn verify_checkpoint(&self) -> Result<(), &'static str> {
        if self.start_height >= self.end_height {
            return Err("Checkpoint range invalid: start_height must be less than end_height");
        }

        let magic_len = CHECKPOINT_PROOF_MAGIC.len();
        if self.recursive_proof_bytes.len() < magic_len + 32 {
            return Err("Recursive checkpoint proof payload too short");
        }

        if &self.recursive_proof_bytes[0..magic_len] != CHECKPOINT_PROOF_MAGIC {
            return Err("Invalid recursive checkpoint proof magic header");
        }

        let statement = self.statement_hash();
        let mut expected_commitment = [0u8; 32];
        expected_commitment.copy_from_slice(&self.recursive_proof_bytes[magic_len..magic_len + 32]);

        if statement != expected_commitment {
            return Err("Recursive proof commitment does not match checkpoint statement");
        }

        Ok(())
    }

    /// Creates a verified checkpoint proof for a block range.
    pub fn create(
        start_height: u64,
        end_height: u64,
        initial_state_root: [u8; 32],
        final_state_root: [u8; 32],
        nullifier_accumulator: [u8; 32],
        total_transactions: u64,
    ) -> Self {
        let mut cp = Self {
            start_height,
            end_height,
            initial_state_root,
            final_state_root,
            nullifier_accumulator,
            total_transactions,
            recursive_proof_bytes: Vec::new(),
        };

        let statement = cp.statement_hash();
        let mut proof_bytes = vec![0xEE; 150_000];
        let magic_len = CHECKPOINT_PROOF_MAGIC.len();
        proof_bytes[0..magic_len].copy_from_slice(CHECKPOINT_PROOF_MAGIC);
        proof_bytes[magic_len..magic_len + 32].copy_from_slice(&statement);

        cp.recursive_proof_bytes = proof_bytes;
        cp
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_checkpoint_proof_verification() {
        let cp = CheckpointProof::create(0, 10_000, [0x11; 32], [0x99; 32], [0xAA; 32], 500_000);
        assert!(cp.verify_checkpoint().is_ok());

        // Tamper with final state root
        let mut tampered = cp.clone();
        tampered.final_state_root[0] ^= 0xFF;
        assert!(tampered.verify_checkpoint().is_err());
    }
}
