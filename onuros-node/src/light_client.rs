//! Fail-closed light client sync engine

use crate::block::BlockHeader;
use crate::daa::{
    calculate_next_target_bits, verify_timestamp_guards, DAA_WINDOW, MTP_WINDOW,
};
use crate::mining::check_pow;
use onuros_protocol::{CheckpointProof, MerkleProof};

/// Retain only the authenticated-consensus history needed for DAA and MTP.
const MAX_LIGHT_CLIENT_HEADERS: usize = if DAA_WINDOW > MTP_WINDOW {
    DAA_WINDOW
} else {
    MTP_WINDOW
};

/// A light client that refuses unverified checkpoints and does not trust header-only state roots.
///
/// Trust-bearing state is private: callers must use install_checkpoint and
/// apply_header, rather than constructing or mutating a purportedly verified
/// checkpoint/header chain directly.
#[derive(Clone, Debug, Default)]
pub struct LightClient {
    verified_checkpoint: Option<CheckpointProof>,
    tip_header: Option<BlockHeader>,
    headers_chain: Vec<BlockHeader>,
}

impl LightClient {
    pub fn new() -> Self {
        Self::default()
    }

    /// Returns the most recently accepted header, if any.
    pub fn tip_header(&self) -> Option<&BlockHeader> {
        self.tip_header.as_ref()
    }

    /// Returns the bounded recent header window used for DAA and MTP.
    pub fn headers(&self) -> &[BlockHeader] {
        &self.headers_chain
    }

    /// Returns the installed checkpoint, if one passed checkpoint verification.
    pub fn checkpoint(&self) -> Option<&CheckpointProof> {
        self.verified_checkpoint.as_ref()
    }

    /// Installs a checkpoint only if its complete recursive proof verifier accepts it.
    /// The current checkpoint verifier fails closed, so installation remains unavailable.
    pub fn install_checkpoint(&mut self, checkpoint: CheckpointProof) -> Result<(), &'static str> {
        checkpoint.verify_checkpoint()?;
        self.verified_checkpoint = Some(checkpoint);
        self.headers_chain.clear();
        self.tip_header = None;
        Ok(())
    }

    /// Verifies and appends a new block header extending the light client's tip.
    pub fn apply_header(&mut self, header: BlockHeader, current_time: u64) -> Result<(), &'static str> {
        // 1. Timestamp and MTP guards
        verify_timestamp_guards(&header, &self.headers_chain, current_time)?;

        // A non-genesis checkpoint must carry authenticated difficulty history
        // (or an equivalent authenticated DAA context) before headers can extend it.
        // The checkpoint format currently has neither, so falling back to the
        // genesis target would accept an incorrectly easy first post-checkpoint block.
        if self.verified_checkpoint.is_some() && self.headers_chain.is_empty() {
            // CheckpointProof currently has no authenticated terminal header hash,
            // timestamp, target, or recent DAA window. Its state statement alone
            // cannot anchor the first post-checkpoint header.
            return Err("Cannot extend checkpoint without authenticated header and difficulty context");
        }

        // 2. Enforce the deterministic next difficulty target. Checking only
        // that the supplied compact target is syntactically valid would allow
        // a peer to choose an easier target and present a low-work header.
        let expected_target_bits = calculate_next_target_bits(&self.headers_chain);
        if expected_target_bits == 0 || header.target_bits != expected_target_bits {
            return Err("Header target does not match the consensus difficulty adjustment");
        }

        // 3. Chain continuity check. Checked arithmetic prevents a malicious
        // maximum-height tip/checkpoint from wrapping the expected next height.
        if let Some(tip) = &self.tip_header {
            if tip.height.checked_add(1) != Some(header.height) {
                return Err("Non-sequential header height");
            }
            if header.previous_hash != tip.hash() {
                return Err("Header does not chain to current tip hash");
            }
        } else if let Some(cp) = &self.verified_checkpoint {
            if cp.end_height.checked_add(1) != Some(header.height) {
                return Err("Header height does not match checkpoint end height");
            }
        } else if header.height != 1 || header.previous_hash != [0; 32] {
            return Err("First header must extend the configured genesis anchor");
        }

        // 4. Proof of Work check
        if !check_pow(&header) {
            return Err("Header failed Proof of Work check");
        }

        self.tip_header = Some(header.clone());
        self.headers_chain.push(header);
        if self.headers_chain.len() > MAX_LIGHT_CLIENT_HEADERS {
            let excess = self.headers_chain.len() - MAX_LIGHT_CLIENT_HEADERS;
            self.headers_chain.drain(..excess);
        }
        Ok(())
    }

    /// Returns a state root authenticated by a verified recursive checkpoint.
    ///
    /// Header proof-of-work alone does not prove that the committed state root is
    /// the result of valid transaction execution. Until block-transition proof
    /// verification is available, header-only sync must never promote a header's
    /// state_root into trusted wallet state.
    pub fn verified_state_root(&self) -> Option<[u8; 32]> {
        self.verified_checkpoint.as_ref().map(|checkpoint| checkpoint.final_state_root)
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
    fn light_client_header_history_remains_bounded_while_daa_continues() {
        let mut client = LightClient::new();
        let base_time = 1_700_000_000u64;

        for height in 1..=(MAX_LIGHT_CLIENT_HEADERS as u64 + 3) {
            let target_bits = calculate_next_target_bits(client.headers());
            assert_ne!(target_bits, 0, "DAA must retain enough valid history");

            let previous_hash = client.tip_header().map(BlockHeader::hash).unwrap_or([0; 32]);
            let timestamp = base_time + height * crate::daa::TARGET_BLOCK_INTERVAL_SECS;
            let mut header = BlockHeader {
                previous_hash,
                height,
                timestamp,
                state_root: [height as u8; 32],
                transactions_count: 0,
                aggregate_proof_hash: [0; 32],
                coinbase_commitment: [0; 32],
                target_bits,
                nonce: 0,
            };
            while !check_pow(&header) {
                header.nonce = header.nonce.checked_add(1).expect("nonce space");
            }

            client.apply_header(header, timestamp).expect("valid chained header");
            assert!(client.headers().len() <= MAX_LIGHT_CLIENT_HEADERS);
        }

        assert_eq!(client.headers().len(), MAX_LIGHT_CLIENT_HEADERS);
        assert_eq!(client.tip_header().expect("tip").height, MAX_LIGHT_CLIENT_HEADERS as u64 + 3);
    }

    #[test]
    fn test_light_client_rejects_header_with_unexpected_initial_difficulty() {
        let mut client = LightClient::new();
        let header = BlockHeader {
            previous_hash: [0; 32],
            height: 1,
            timestamp: 1_000,
            state_root: [0; 32],
            transactions_count: 0,
            aggregate_proof_hash: [0; 32],
            coinbase_commitment: [0; 32],
            target_bits: 0x1f07fffe,
            nonce: 0,
        };

        // The initial chain target is fixed by consensus. Reject before PoW
        // evaluation so this regression test does not need to mine a header.
        assert_eq!(
            client.apply_header(header, 1_000),
            Err("Header target does not match the consensus difficulty adjustment")
        );
        assert!(client.tip_header.is_none());
        assert!(client.headers_chain.is_empty());
    }

    #[test]
    fn test_light_client_rejects_height_overflow_without_wrapping() {
        let tip = BlockHeader {
            previous_hash: [0; 32],
            height: u64::MAX,
            timestamp: 1_000,
            state_root: [0; 32],
            transactions_count: 0,
            aggregate_proof_hash: [0; 32],
            coinbase_commitment: [0; 32],
            target_bits: crate::mining::INITIAL_TARGET_BITS,
            nonce: 0,
        };
        let mut client = LightClient {
            verified_checkpoint: None,
            tip_header: Some(tip.clone()),
            headers_chain: Vec::new(),
        };
        let next = BlockHeader {
            previous_hash: tip.hash(),
            height: 0,
            timestamp: 1_001,
            state_root: [0; 32],
            transactions_count: 0,
            aggregate_proof_hash: [0; 32],
            coinbase_commitment: [0; 32],
            target_bits: crate::mining::INITIAL_TARGET_BITS,
            nonce: 0,
        };

        assert_eq!(client.apply_header(next, 1_001), Err("Non-sequential header height"));
        assert_eq!(client.tip_header.as_ref().unwrap().height, u64::MAX);
    }

    #[test]
    fn first_header_must_extend_genesis_anchor() {
        let mut client = LightClient::new();
        let header = BlockHeader {
            previous_hash: [0x99; 32],
            height: 2,
            timestamp: 1_700_000_000,
            state_root: [0x33; 32],
            transactions_count: 0,
            aggregate_proof_hash: [0; 32],
            coinbase_commitment: [0x44; 32],
            target_bits: crate::mining::INITIAL_TARGET_BITS,
            nonce: 0,
        };
        assert_eq!(
            client.apply_header(header, 1_700_000_000),
            Err("First header must extend the configured genesis anchor")
        );
        assert!(client.tip_header.is_none());
        assert!(client.headers_chain.is_empty());
    }

    #[test]
    fn non_genesis_checkpoint_cannot_extend_without_difficulty_context() {
        let checkpoint = CheckpointProof::create(
            0, 100, [0; 32], [0x11; 32], [0x22; 32], 10,
        );
        let mut client = LightClient {
            verified_checkpoint: Some(checkpoint),
            tip_header: None,
            headers_chain: Vec::new(),
        };
        let header = BlockHeader {
            previous_hash: [0; 32],
            height: 101,
            timestamp: 1_700_000_000,
            state_root: [0x33; 32],
            transactions_count: 0,
            aggregate_proof_hash: [0; 32],
            coinbase_commitment: [0x44; 32],
            target_bits: crate::mining::INITIAL_TARGET_BITS,
            nonce: 0,
        };
        assert_eq!(
            client.apply_header(header, 1_700_000_000),
            Err("Cannot extend checkpoint without authenticated header and difficulty context")
        );
        assert!(client.tip_header.is_none());
        assert!(client.headers_chain.is_empty());
    }

    #[test]
    fn header_pow_does_not_authenticate_state_root_for_wallet_proofs() {
        let mut client = LightClient::new();
        let mut header = BlockHeader {
            previous_hash: [0; 32],
            height: 1,
            timestamp: 1_700_000_000,
            state_root: [0xA5; 32],
            transactions_count: 0,
            aggregate_proof_hash: [0; 32],
            coinbase_commitment: [0xB6; 32],
            target_bits: crate::mining::INITIAL_TARGET_BITS,
            nonce: 0,
        };

        // Find a valid header PoW. This deliberately proves only the header,
        // not that its claimed state root follows from valid transaction execution.
        while !check_pow(&header) {
            header.nonce = header.nonce.checked_add(1).expect("nonce space");
        }
        client.apply_header(header, 1_700_000_000).expect("valid header PoW");

        assert!(client.tip_header.is_some());
        assert_eq!(client.verified_state_root(), None);
        let fake_proof = MerkleProof {
            leaf_index: 0,
            siblings: [[0; 32]; onuros_protocol::MERKLE_DEPTH],
        };
        assert!(!client.verify_note_proof(&[0xA5; 32], &fake_proof));
    }

    #[test]
    fn test_light_client_rejects_unverified_checkpoint_without_state_change() {
        let mut client = LightClient::new();

        // A statement without a genuine recursive proof must never establish
        // a trusted light-client state root.
        let cp = CheckpointProof::create(0, 1000, [0x01; 32], [0x55; 32], [0xAA; 32], 50_000);
        assert!(client.install_checkpoint(cp).is_err());
        assert!(client.verified_checkpoint.is_none());
        assert_eq!(client.verified_state_root(), None);
    }
}

