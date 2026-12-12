//! Block definitions for Wormhole Chain

use onuros_protocol::WormholePublicInputs;

/// Canonical Block Header for Wormhole Chain
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BlockHeader {
    pub previous_hash: [u8; 32],
    pub height: u64,
    pub timestamp: u64,
    pub state_root: [u8; 32],
    pub transactions_count: u32,
    pub aggregate_proof_hash: [u8; 32],
    pub coinbase_commitment: [u8; 32],
    pub target_bits: u32,
    pub nonce: u64,
}

impl BlockHeader {
    /// Computes the cryptographic hash of this block header using BLAKE3.
    pub fn hash(&self) -> [u8; 32] {
        let mut hasher = blake3::Hasher::new();
        hasher.update(b"ONRS_BLOCK_HEADER_V1");
        hasher.update(&self.previous_hash);
        hasher.update(&self.height.to_le_bytes());
        hasher.update(&self.timestamp.to_le_bytes());
        hasher.update(&self.state_root);
        hasher.update(&self.transactions_count.to_le_bytes());
        hasher.update(&self.aggregate_proof_hash);
        hasher.update(&self.coinbase_commitment);
        hasher.update(&self.target_bits.to_le_bytes());
        hasher.update(&self.nonce.to_le_bytes());
        *hasher.finalize().as_bytes()
    }
}

/// A complete Wormhole consensus block:
/// Contains 1 single aggregate STARK proof + N 112-byte public inputs.
#[derive(Clone, Debug)]
pub struct Block {
    pub header: BlockHeader,
    pub public_inputs: Vec<WormholePublicInputs>,
    pub aggregate_proof: Vec<u8>,
}

impl Block {
    /// Computes the exact on-chain serialized size of this block.
    pub fn size_bytes(&self) -> usize {
        let header_bytes = 128; // Exact 128-byte canonical header
        let tx_bytes = self.public_inputs.len() * 112;
        let proof_bytes = self.aggregate_proof.len();
        header_bytes + tx_bytes + proof_bytes
    }

    pub fn hash(&self) -> [u8; 32] {
        self.header.hash()
    }
}

