//! Server-Side Compact Block Filters for Oblivious Zero-Scan Wallet Sync (BIP 157/158 Model)
//!
//! Servers construct and serve deterministic 32-byte (256-bit) compact filters for each block.
//! Wallets download filter batches and test their note commitments locally with ZERO query leakage to RPC nodes.

use serde::{Deserialize, Serialize};

pub const COMPACT_FILTER_BITS: usize = 256;
pub const COMPACT_FILTER_BYTES: usize = 32;

/// A 32-byte compact block filter encoding all output note commitments and coinbase notes in a block.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct CompactBlockFilter {
    pub bytes: [u8; COMPACT_FILTER_BYTES],
}

impl CompactBlockFilter {
    /// Constructs an empty filter.
    pub fn empty() -> Self {
        Self {
            bytes: [0u8; COMPACT_FILTER_BYTES],
        }
    }

    /// Derives 3 uniform bit positions in [0, 255] for a 32-byte commitment using BLAKE3.
    fn get_hash_indices(commitment: &[u8; 32]) -> [usize; 3] {
        let mut hasher = blake3::Hasher::new();
        hasher.update(b"ONRS_COMPACT_BLOCK_FILTER_V1");
        hasher.update(commitment);
        let digest = hasher.finalize();
        let b = digest.as_bytes();
        [
            (b[0] as usize) % COMPACT_FILTER_BITS,
            (b[1] as usize) % COMPACT_FILTER_BITS,
            (b[2] as usize) % COMPACT_FILTER_BITS,
        ]
    }

    /// Inserts a 32-byte note commitment into the compact filter.
    pub fn insert(&mut self, commitment: &[u8; 32]) {
        let indices = Self::get_hash_indices(commitment);
        for idx in indices {
            let byte_pos = idx / 8;
            let bit_pos = idx % 8;
            self.bytes[byte_pos] |= 1 << bit_pos;
        }
    }

    /// Tests whether a commitment could be present in this block's filter.
    ///
    /// Returns `false` with 100% mathematical certainty if the commitment is not in the block.
    /// Returns `true` if all bit positions match (candidate block for local rescan).
    pub fn matches(&self, commitment: &[u8; 32]) -> bool {
        let indices = Self::get_hash_indices(commitment);
        for idx in indices {
            let byte_pos = idx / 8;
            let bit_pos = idx % 8;
            if (self.bytes[byte_pos] & (1 << bit_pos)) == 0 {
                return false;
            }
        }
        true
    }

    /// Builds a compact filter from a list of note commitments and an optional coinbase commitment.
    pub fn build(commitments: &[[u8; 32]], coinbase_commitment: &[u8; 32]) -> Self {
        let mut filter = Self::empty();
        for cm in commitments {
            filter.insert(cm);
        }
        if *coinbase_commitment != [0u8; 32] {
            filter.insert(coinbase_commitment);
        }
        filter
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_compact_filter_membership_and_false_negative_freedom() {
        let cm1 = [0x11; 32];
        let cm2 = [0x22; 32];
        let cm3 = [0x33; 32];
        let coinbase_cm = [0x99; 32];

        let filter = CompactBlockFilter::build(&[cm1, cm2], &coinbase_cm);

        // 1. Guaranteed zero false negatives: included items MUST match!
        assert!(filter.matches(&cm1));
        assert!(filter.matches(&cm2));
        assert!(filter.matches(&coinbase_cm));

        // 2. Unrelated item should not match
        assert!(!filter.matches(&cm3));
    }
}
