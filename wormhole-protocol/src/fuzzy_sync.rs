//! Private & Oblivious Note Synchronization via Fuzzy Buckets

use mayo_core::MayoAddress;
use serde::{Deserialize, Serialize};

/// Computes the 16-bit privacy bucket for an address: 65,536 buckets
#[inline]
pub fn address_to_bucket(address: &MayoAddress) -> u16 {
    let b = address.as_bytes();
    u16::from_be_bytes([b[0], b[1]])
}

/// Request for notes matching a bucket to preserve address anonymity
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct FuzzySyncQuery {
    pub bucket_id: u16,
    pub start_leaf_index: u64,
    pub max_results: usize,
}

/// Candidate note response returned to light clients
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct FuzzyNoteCandidate {
    pub leaf_index: u64,
    pub commitment: [u8; 32],
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_bucket_derivation() {
        let addr = MayoAddress([0x35, 0x29, 0x00, 0x00, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]);
        let bucket = address_to_bucket(&addr);
        assert_eq!(bucket, 0x3529);
    }
}
