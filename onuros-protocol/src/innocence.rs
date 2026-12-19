//! Off-Chain Privacy Pools & Proof of Innocence Structure
//!
//! Provides the data definitions for generating mathematically verifiable zero-knowledge
//! proofs of innocence. These proofs demonstrate that a user's funds do NOT originate
//! from a blacklisted set of deposits, without revealing the user's actual deposit,
//! identity, or current balance.

use crate::merkle::MerkleProof;
use crate::note::Note;
use serde::{Deserialize, Serialize};

/// Identifies the specific context under which the proof is being generated.
/// This acts as a domain separator to prevent proof replay attacks across different
/// exchanges or compliance audits.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct AuditorScope {
    pub auditor_public_key_hex: String,
    pub session_id: String,
}

impl AuditorScope {
    /// Computes the ephemeral scope tag: BLAKE3("ONRS_INNOCENCE_SCOPE_V1" || auditor_pubkey || session_id)
    pub fn compute_tag(&self) -> [u8; 32] {
        let mut hasher = blake3::Hasher::new();
        hasher.update(b"ONRS_INNOCENCE_SCOPE_V1");
        hasher.update(self.auditor_public_key_hex.as_bytes());
        hasher.update(self.session_id.as_bytes());
        *hasher.finalize().as_bytes()
    }
}

/// The off-chain private witness data required by the Plonky3 Innocence Prover.
/// This data NEVER leaves the user's wallet and is never broadcasted to the network.
#[derive(Clone, Debug)]
pub struct InnocenceWitness {
    /// The unspent note representing the user's current funds.
    pub current_note: Note,
    /// The user's secret spending key for deriving the nullifier.
    pub spending_secret: [u8; 32],
    /// Proof that `current_note` exists in the canonical Onuros chain state.
    pub chain_merkle_proof: MerkleProof,
    /// The historical funding transaction/note that originated the current note.
    /// In a multi-hop trace, this is the earliest known root deposit note.
    pub genesis_deposit_note: Note,
    /// Proof that `genesis_deposit_note` exists in the approved Association Set (or does NOT exist in the blacklist).
    pub association_set_proof: MerkleProof,
}

/// The public mathematical statement output by the Innocence Prover.
/// This artifact is safe to hand to an exchange or regulator.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct InnocenceStatement {
    /// The canonical Onuros chain state root that the note belongs to.
    pub chain_anchor_hex: String,
    /// The Merkle root of the approved Association Set (or blacklist) the proof was checked against.
    pub association_set_root_hex: String,
    /// The ephemeral scope tag binding this proof to a specific audit session.
    pub scope_tag_hex: String,
    /// The mathematically verified timestamp of the chain anchor.
    pub min_timestamp: u64,
}

/// The complete exportable `.json` artifact representing a mathematically sound Proof of Innocence.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct InnocenceArtifact {
    pub version: u8,
    pub protocol: String,
    pub statement: InnocenceStatement,
    /// The Plonky3 STARK proof validating the statement against the private witness.
    pub plonky3_stark_proof_hex: String,
    pub status: String,
}

impl Default for InnocenceArtifact {
    fn default() -> Self {
        Self {
            version: 1,
            protocol: "Onuros-Wormhole-Innocence-V1".to_string(),
            statement: InnocenceStatement {
                chain_anchor_hex: String::new(),
                association_set_root_hex: String::new(),
                scope_tag_hex: String::new(),
                min_timestamp: 0,
            },
            plonky3_stark_proof_hex: String::new(),
            status: "UNVERIFIED_NO_PROOF_GENERATED".to_string(),
        }
    }
}


#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn default_artifact_never_claims_proven_innocence() {
        let artifact = InnocenceArtifact::default();
        assert!(artifact.plonky3_stark_proof_hex.is_empty());
        assert_eq!(artifact.status, "UNVERIFIED_NO_PROOF_GENERATED");
    }
}
