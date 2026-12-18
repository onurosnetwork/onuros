//! Multi-Miner Proof-of-Work & Block Template Mining Protocol

use crate::block::{Block, BlockHeader};
use onuros_protocol::{Note, WormholePublicInputs};

/// Default minimum difficulty target (devnet/test target)
pub const INITIAL_TARGET_BITS: u32 = 0x1f07ffff;

/// Number of blocks required before newly mined coinbase rewards can be spent (5 minutes @ 5s blocks)
pub const COINBASE_MATURITY_BLOCKS: u64 = 60;

/// Converts compact target bits into a 256-bit target threshold: `[u8; 32]`.
pub fn bits_to_target(bits: u32) -> [u8; 32] {
    let exponent = (bits >> 24) as usize;
    let mantissa = bits & 0x007f_ffff;
    if (bits & 0x0080_0000) != 0 || mantissa == 0 || exponent == 0 || exponent > 32 {
        return [0; 32];
    }

    let mut target = [0u8; 32];
    if exponent <= 3 {
        let val = mantissa >> (8 * (3 - exponent));
        target[31] = (val & 0xFF) as u8;
        target[30] = ((val >> 8) & 0xFF) as u8;
        target[29] = ((val >> 16) & 0xFF) as u8;
    } else {
        let offset = 32 - exponent;
        target[offset] = ((mantissa >> 16) & 0xFF) as u8;
        if offset + 1 < 32 {
            target[offset + 1] = ((mantissa >> 8) & 0xFF) as u8;
        }
        if offset + 2 < 32 {
            target[offset + 2] = (mantissa & 0xFF) as u8;
        }
    }

    if target_to_bits(&target) != bits {
        return [0; 32];
    }
    target
}

/// Converts a 256-bit target threshold into compact target bits.
pub fn target_to_bits(target: &[u8; 32]) -> u32 {
    let mut first_nonzero = 0;
    while first_nonzero < 32 && target[first_nonzero] == 0 {
        first_nonzero += 1;
    }
    if first_nonzero == 32 {
        return 0;
    }

    let exponent = (32 - first_nonzero) as u32;
    let mut mantissa = (target[first_nonzero] as u32) << 16;
    if first_nonzero + 1 < 32 {
        mantissa |= (target[first_nonzero + 1] as u32) << 8;
    }
    if first_nonzero + 2 < 32 {
        mantissa |= target[first_nonzero + 2] as u32;
    }

    if mantissa & 0x0080_0000 != 0 {
        mantissa >>= 8;
        (exponent + 1) << 24 | mantissa
    } else {
        exponent << 24 | mantissa
    }
}

/// Rejects negative, zero, overflowing, and non-canonical compact targets.
pub fn is_valid_compact_target(bits: u32) -> bool {
    let target = bits_to_target(bits);
    target != [0; 32] && target_to_bits(&target) == bits
}

/// Validates whether a block header meets its specified target difficulty.
pub fn check_pow(header: &BlockHeader) -> bool {
    if !is_valid_compact_target(header.target_bits) {
        return false;
    }
    header.hash() <= bits_to_target(header.target_bits)
}


/// Block template sent to miners containing pending transactions and coinbase specification.
#[derive(Clone, Debug)]
pub struct BlockTemplate {
    pub height: u64,
    pub previous_hash: [u8; 32],
    pub timestamp: u64,
    pub target_bits: u32,
    pub state_root: [u8; 32],
    pub public_inputs: Vec<WormholePublicInputs>,
    pub aggregate_proof: Vec<u8>,
    pub aggregate_proof_hash: [u8; 32],
    pub coinbase_reward: u64,
    pub shielded_coinbase_note: Note,
}

impl BlockTemplate {
    /// Attempts to find a valid nonce satisfying target difficulty up to `max_iterations`.
    pub fn mine_solution(&self, post_state_root: [u8; 32], start_nonce: u64, max_iterations: u64) -> Option<Block> {
        if !is_valid_compact_target(self.target_bits) {
            return None;
        }
        // Match the canonical block payload limits enforced by storage/decoding.
        // Reject oversized templates before hashing the proof or searching nonces.
        if self.public_inputs.len() > 50_000 || self.aggregate_proof.len() > 10_000_000 {
            return None;
        }
        // Refuse to mine a template whose advertised aggregate-proof digest or
        // coinbase amount does not match its payload. Otherwise miners could
        // produce a header committing to inconsistent template metadata.
        if blake3::hash(&self.aggregate_proof).as_bytes() != &self.aggregate_proof_hash {
            return None;
        }
        if self.shielded_coinbase_note.value != self.coinbase_reward {
            return None;
        }
        let transactions_count = u32::try_from(self.public_inputs.len()).ok()?;
        let mut header = BlockHeader {
            previous_hash: self.previous_hash,
            height: self.height,
            timestamp: self.timestamp,
            state_root: post_state_root,
            transactions_count,
            aggregate_proof_hash: self.aggregate_proof_hash,
            coinbase_commitment: self.shielded_coinbase_note.commitment(),
            target_bits: self.target_bits,
            nonce: start_nonce,
        };

        let target = bits_to_target(self.target_bits);

        for n in 0..max_iterations {
            let Some(nonce) = start_nonce.checked_add(n) else {
                break;
            };
            header.nonce = nonce;
            if header.hash() <= target {
                return Some(Block {
                    header,
                    public_inputs: self.public_inputs.clone(),
                    aggregate_proof: self.aggregate_proof.clone(),
                });
            }
        }

        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use mayo_core::MayoAddress;

    #[test]
    fn compact_target_rejects_negative_zero_overflow_and_noncanonical_values() {
        for invalid in [0x1d80ffff, 0x2100ffff, 0x1d000000, 0x00000001, 0, 0x1f0007ff] {
            assert!(!is_valid_compact_target(invalid));
            assert_eq!(bits_to_target(invalid), [0; 32]);
        }
        assert!(is_valid_compact_target(INITIAL_TARGET_BITS));
        assert_eq!(target_to_bits(&bits_to_target(INITIAL_TARGET_BITS)), INITIAL_TARGET_BITS);
        assert!(is_valid_compact_target(0x207fffff));
    }

    #[test]
    fn proof_of_work_rejects_invalid_compact_targets() {
        let header = BlockHeader {
            previous_hash: [0; 32],
            height: 1,
            timestamp: 1_700_000_000,
            state_root: [0; 32],
            transactions_count: 0,
            aggregate_proof_hash: [0; 32],
            coinbase_commitment: [0; 32],
            target_bits: 0x2100ffff,
            nonce: 0,
        };
        assert!(!check_pow(&header));
    }

    #[test]
    fn test_bits_and_target_conversion() {
        let bits = INITIAL_TARGET_BITS;
        let target = bits_to_target(bits);
        assert_ne!(target, [0u8; 32]);
        assert_ne!(target, [0xFF; 32]);
    }

    #[test]
    fn mining_rejects_payloads_over_canonical_block_limits() {
        let coinbase_note = Note::new(MayoAddress([0xCC; 32]), 1, [0x01; 32]);
        let mut oversized_proof = BlockTemplate {
            height: 1,
            previous_hash: [0; 32],
            timestamp: 1_700_000_000,
            target_bits: 0x207fffff,
            state_root: [0; 32],
            public_inputs: Vec::new(),
            aggregate_proof: vec![0; 10_000_001],
            aggregate_proof_hash: *blake3::hash(&vec![0; 10_000_001]).as_bytes(),
            coinbase_reward: 1,
            shielded_coinbase_note: coinbase_note.clone(),
        };
        assert!(oversized_proof.mine_solution([0; 32], 0, 1).is_none());

        oversized_proof.aggregate_proof.clear();
        oversized_proof.aggregate_proof_hash =
            *blake3::hash(&oversized_proof.aggregate_proof).as_bytes();
        oversized_proof.public_inputs = vec![WormholePublicInputs {
            anchor: [0; 32],
            nullifier: [1; 32],
            output_commitment: [2; 32],
            fee: 1,
            flags: 0,
        }; 50_001];
        assert!(oversized_proof.mine_solution([0; 32], 0, 1).is_none());
    }

    #[test]
    fn test_miner_solves_block_template() {
        let coinbase_addr = MayoAddress([0xCC; 32]);
        let coinbase_note = Note::new(coinbase_addr, 50_000_000_000, [0x01; 32]);

        let template = BlockTemplate {
            height: 1,
            previous_hash: [0u8; 32],
            timestamp: 1700000000,
            target_bits: 0x207fffff, // Very easy test target
            state_root: [0x55; 32],
            public_inputs: Vec::new(),
            aggregate_proof: vec![0xAB; 100],
            aggregate_proof_hash: [0x11; 32],
            coinbase_reward: 50_000_000_000,
            shielded_coinbase_note: coinbase_note,
        };

        let mut valid_template = template.clone();
        valid_template.aggregate_proof_hash = *blake3::hash(&valid_template.aggregate_proof).as_bytes();
        let mined_block = valid_template.mine_solution([0x55; 32], 0, 100_000).expect("should find valid nonce");
        assert!(check_pow(&mined_block.header));

        let mut bad_proof_commitment = valid_template.clone();
        bad_proof_commitment.aggregate_proof_hash = [0x99; 32];
        assert!(bad_proof_commitment.mine_solution([0x55; 32], 0, 100_000).is_none());

        let mut bad_coinbase_amount = valid_template;
        bad_coinbase_amount.coinbase_reward += 1;
        assert!(bad_coinbase_amount.mine_solution([0x55; 32], 0, 100_000).is_none());
    }
}

