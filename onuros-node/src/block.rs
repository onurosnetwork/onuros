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

/// Block payload data model: a header, public inputs, and proof bytes.
///
/// This structure alone does not establish consensus validity. No complete
/// canonical consensus-admission boundary is implemented on this branch, and
/// production block import/relay remains disabled. Placeholder or unverified
/// proof bytes are not evidence of a valid block.
#[derive(Clone, Debug)]
pub struct Block {
    pub header: BlockHeader,
    pub public_inputs: Vec<WormholePublicInputs>,
    pub aggregate_proof: Vec<u8>,
}

impl Block {
    /// Computes the exact on-chain serialized size of this block.
    pub fn size_bytes(&self) -> usize {
        let header_bytes = 160; // Canonical v2 header, including the coinbase commitment
        let framing_bytes = 8; // Transaction count and aggregate-proof length prefixes
        let tx_bytes = self.public_inputs.len() * onuros_protocol::WORMHOLE_PUBLIC_INPUT_BYTES;
        let proof_bytes = self.aggregate_proof.len();
        header_bytes + framing_bytes + tx_bytes + proof_bytes
    }

    pub fn hash(&self) -> [u8; 32] {
        self.header.hash()
    }
}

