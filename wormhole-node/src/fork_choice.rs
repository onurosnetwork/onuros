//! Canonical Fork Choice & Cumulative Work Chain Selection

use crate::block::BlockHeader;
use crate::mining::bits_to_target;

/// Computes the approximate 128-bit work represented by a difficulty target.
pub fn target_to_work(target_bits: u32) -> u128 {
    let target = bits_to_target(target_bits);
    // Work = 2^256 / (target + 1)
    // Approximate by taking top 16 bytes:
    let mut top_val = 0u128;
    for i in 0..16 {
        top_val = (top_val << 8) | (target[i] as u128);
    }
    if top_val == 0 {
        u128::MAX
    } else {
        u128::MAX / (top_val + 1)
    }
}

/// Evaluates competing chain branches and selects the canonical chain based on cumulative work.
pub struct ForkChoiceSelector;

impl ForkChoiceSelector {
    /// Compares two competing branches. Returns true if `branch_b` has strictly more cumulative work than `branch_a`.
    pub fn is_heavier(branch_a: &[BlockHeader], branch_b: &[BlockHeader]) -> bool {
        let work_a: u128 = branch_a.iter().map(|h| target_to_work(h.target_bits)).sum();
        let work_b: u128 = branch_b.iter().map(|h| target_to_work(h.target_bits)).sum();

        if work_b > work_a {
            true
        } else if work_b == work_a {
            // Tie-break by longest chain
            branch_b.len() > branch_a.len()
        } else {
            false
        }
    }

    /// Finds the fork height where two branches diverge given their headers.
    pub fn find_fork_point(branch_a: &[BlockHeader], branch_b: &[BlockHeader]) -> Option<u64> {
        let min_len = branch_a.len().min(branch_b.len());
        let mut fork_height = 0;

        for i in 0..min_len {
            if branch_a[i].hash() == branch_b[i].hash() {
                fork_height = branch_a[i].height;
            } else {
                break;
            }
        }

        Some(fork_height)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_work_computation_and_fork_choice() {
        let header_easy = BlockHeader {
            previous_hash: [0; 32],
            height: 1,
            timestamp: 1000,
            state_root: [0; 32],
            transactions_count: 0,
            aggregate_proof_hash: [0; 32],
            target_bits: 0x207fffff,
            nonce: 0,
        };

        let header_hard = BlockHeader {
            previous_hash: [0; 32],
            height: 1,
            timestamp: 1000,
            state_root: [0; 32],
            transactions_count: 0,
            aggregate_proof_hash: [0; 32],
            target_bits: 0x1e07ffff, // Harder target (smaller target value)
            nonce: 0,
        };

        let work_easy = target_to_work(header_easy.target_bits);
        let work_hard = target_to_work(header_hard.target_bits);

        assert!(work_hard > work_easy, "Harder target must yield more cumulative work");
        assert!(ForkChoiceSelector::is_heavier(&[header_easy], &[header_hard]));
    }
}
