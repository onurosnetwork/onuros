//! Unverified checkpoint statement container; proof verification is fail-closed.

use serde::{Deserialize, Serialize};

pub const CHECKPOINT_PROOF_MAGIC: &[u8] = b"ONRS_RECURSIVE_KOALABEAR_CHECKPOINT_V1";

/// A checkpoint statement container. It is NOT a verified checkpoint until a real
/// recursive STARK proof format and verifier are implemented.
///
/// The current protocol intentionally rejects all checkpoint proofs; never use this
/// structure to fast-sync or establish consensus state.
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
    Err("Checkpoint verification is disabled: recursive STARK proof verification is not implemented")
}

    /// Creates an unverified checkpoint statement for tests and API compatibility.
    /// The returned object is deliberately not accepted by `verify_checkpoint`.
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
    fn test_unverified_checkpoint_statement_is_never_accepted() {
        let cp = CheckpointProof::create(0, 10_000, [0x11; 32], [0x99; 32], [0xAA; 32], 500_000);
        assert!(cp.recursive_proof_bytes.is_empty());
        assert!(cp.verify_checkpoint().is_err());

        // Even a matching statement digest and legacy magic prefix are not a STARK proof.
        let mut forged = cp.clone();
        forged.recursive_proof_bytes.extend_from_slice(CHECKPOINT_PROOF_MAGIC);
        forged.recursive_proof_bytes.extend_from_slice(&forged.statement_hash());
        assert!(forged.verify_checkpoint().is_err());
    }
}
