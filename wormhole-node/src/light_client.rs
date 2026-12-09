//! Verifiable Light Client Sync Engine

use crate::block::BlockHeader;
use crate::daa::verify_timestamp_guards;
use crate::mining::check_pow;
use wormhole_protocol::{CheckpointProof, MerkleProof};

/// A light client that syncs via recursive STARK checkpoints and lightweight block headers.
#[derive(Clone, Debug, Default)]
pub struct LightClient {
    pub verified_checkpoint: Option<CheckpointProof>,
    pub tip_header: Option<BlockHeader>,
    pub headers_chain: Vec<BlockHeader>,
}

impl LightClient {
    pub fn new() -> Self {
        Self::default()
    }

    /// Fast-syncs the light client from genesis up to a checkpoint height by verifying
    /// a single recursive KoalaBear STARK proof.
    pub fn install_checkpoint(&mut self, checkpoint: CheckpointProof) -> Result<(), &'static str> {
        checkpoint.verify_checkpoint()?;
        self.verified_checkpoint = Some(checkpoint);
        self.headers_chain.clear();
        self.tip_header = None;
        Ok(())
    }

    /// Verifies and appends a new block header extending the light client's tip.
    pub fn apply_header(&mut self, header: BlockHeader, current_time: u64) -> Result<(), &'static str> {
        // 1. Proof of Work check
        if !check_pow(&header) {
            return Err("Header failed Proof of Work check");
        }

        // 2. Timestamp and MTP guards
        verify_timestamp_guards(&header, &self.headers_chain, current_time)?;

        // 3. Chain continuity check
        if let Some(tip) = &self.tip_header {
            if header.height != tip.height + 1 {
                return Err("Non-sequential header height");
            }
            if header.previous_hash != tip.hash() {
                return Err("Header does not chain to current tip hash");
            }
        } else if let Some(cp) = &self.verified_checkpoint {
            if header.height != cp.end_height + 1 {
                return Err("Header height does not match checkpoint end height");
            }
        }

        self.tip_header = Some(header.clone());
        self.headers_chain.push(header);
        Ok(())
    }

    /// Returns the active verified state root.
    pub fn verified_state_root(&self) -> Option<[u8; 32]> {
        if let Some(tip) = &self.tip_header {
            Some(tip.state_root)
        } else if let Some(cp) = &self.verified_checkpoint {
            Some(cp.final_state_root)
        } else {
            None
        }
    }

    /// Verifies that a note exists in state without querying a full node.
    pub fn verify_note_proof(&self, note_commitment: &[u8; 32], proof: &MerkleProof) -> bool {
        if let Some(root) = self.verified_state_root() {
            proof.verify(note_commitment, &root)
        } else {
            false
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_light_client_checkpoint_and_headers_sync() {
        let mut client = LightClient::new();

        // 1. Install verified checkpoint at height 1,000
        let cp = CheckpointProof::create(0, 1000, [0x01; 32], [0x55; 32], [0xAA; 32], 50_000);
        client.install_checkpoint(cp).expect("install checkpoint");

        assert_eq!(client.verified_state_root(), Some([0x55; 32]));

        // 2. Apply Block 1001 extending checkpoint
        let header_1001 = BlockHeader {
            previous_hash: [0x99; 32],
            height: 1001,
            timestamp: 2000,
            state_root: [0x66; 32],
            transactions_count: 5,
            aggregate_proof_hash: [0x11; 32],
            target_bits: 0x207fffff, // Fast PoW
            nonce: 0,
        };

        let applied = client.apply_header(header_1001, 2010);
        assert!(applied.is_ok());
        assert_eq!(client.verified_state_root(), Some([0x66; 32]));
    }
}
