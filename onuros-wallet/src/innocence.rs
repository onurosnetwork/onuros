//! Experimental privacy-pool artifact interface.
//!
//! No sound innocence/association-set proof circuit or verifier is implemented.
//! These functions fail closed and must not issue or accept compliance claims.

use crate::account::WalletAccount;
use crate::sync::TrackedNote;
use serde_json;
use onuros_protocol::{AuditorScope, InnocenceArtifact, MerkleProof};

/// Format identifier only; it is not evidence of a valid innocence proof.
pub const INNOCENCE_PROOF_MAGIC: &[u8] = b"ONRS_INNOCENCE_PROOF_V1";

/// Proof generation is disabled until the complete note-ownership, chain-membership,
/// association-set membership, scope-binding, and recursive verification relation exists.
pub fn generate_innocence_proof(
    _account: &WalletAccount,
    _tracked_note: &TrackedNote,
    _chain_anchor: [u8; 32],
    _chain_merkle_proof: MerkleProof,
    _association_set_root: [u8; 32],
    _association_merkle_proof: MerkleProof,
    _auditor_scope: &AuditorScope,
) -> Result<InnocenceArtifact, &'static str> {
    Err("innocence proof generation is disabled: no sound privacy-pool proof system is implemented")
}

/// No production verifier exists. Metadata, a digest, or a magic prefix is not a proof.
pub fn verify_innocence_proof(
    _artifact: &InnocenceArtifact,
    _expected_auditor_scope: &AuditorScope,
    _expected_association_set_root: [u8; 32],
) -> Result<bool, &'static str> {
    Err("innocence proof verification is disabled: no sound privacy-pool proof verifier is implemented")
}

/// Helper to serialize artifact to formatted JSON.
pub fn export_artifact_to_json(artifact: &InnocenceArtifact) -> Result<String, String> {
    serde_json::to_string_pretty(artifact).map_err(|e| e.to_string())
}

/// Helper to parse artifact from JSON string.
pub fn import_artifact_from_json(json_str: &str) -> Result<InnocenceArtifact, String> {
    serde_json::from_str(json_str).map_err(|e| e.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;
    use onuros_protocol::InnocenceStatement;

    #[test]
    fn metadata_and_placeholder_bytes_are_never_accepted_as_proof() {
        let artifact = InnocenceArtifact {
            version: 1,
            protocol: "Onuros-Wormhole-Innocence-V1".to_string(),
            statement: InnocenceStatement {
                chain_anchor_hex: "00".repeat(32),
                association_set_root_hex: "11".repeat(32),
                scope_tag_hex: "22".repeat(32),
                min_timestamp: 0,
            },
            plonky3_stark_proof_hex: "ee".repeat(150_000),
            status: "PROVABLY_DISASSOCIATED_FROM_TAINTED_SETS".to_string(),
        };
        let scope = AuditorScope {
            auditor_public_key_hex: "010203".to_string(),
            session_id: "test".to_string(),
        };
        assert!(verify_innocence_proof(&artifact, &scope, [0x11; 32]).is_err());
    }
}
