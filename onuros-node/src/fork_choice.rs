//! Canonical Fork Choice & Cumulative Work Chain Selection

use crate::block::BlockHeader;
use crate::mining::{bits_to_target, check_pow, is_valid_compact_target, INITIAL_TARGET_BITS};

/// Computes the approximate 128-bit work represented by a difficulty target.
pub fn target_to_work(target_bits: u32) -> u128 {
    // Invalid compact targets decode to zero. They must contribute zero work,
    // never the maximum possible work.
    if !is_valid_compact_target(target_bits) {
        return 0;
    }
    let target = bits_to_target(target_bits);
    // Work = 2^256 / (target + 1), capped to u128.
    // Approximate by taking the most significant 128 target bits:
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

/// Local policy limit for automatic reorganizations (~8.3 minutes at 5-second blocks).
/// This is not cryptographic finality and cannot prevent a network partition from
/// producing divergent locally accepted chains.
pub const MAX_REORG_DEPTH: u64 = 100;

/// Returns whether a supplied branch is internally linked and has valid compact targets.
/// The first header may begin at any height; subsequent headers must be consecutive
/// and each must reference the preceding header hash.
fn is_well_formed_branch(branch: &[BlockHeader]) -> bool {
    if branch.iter().any(|header| !is_valid_compact_target(header.target_bits) || !check_pow(header)) {
        return false;
    }

    branch.windows(2).all(|pair| {
        pair[0].height.checked_add(1) == Some(pair[1].height)
            && pair[1].previous_hash == pair[0].hash()
    })
}

/// Evaluates competing chain branches and selects the canonical chain based on cumulative work.
pub struct ForkChoiceSelector;

impl ForkChoiceSelector {
    /// Evaluates whether a candidate branch should replace the current active tip.
    /// Rejects reorganizations deeper than `MAX_REORG_DEPTH`.
    pub fn should_reorganize(
        current_tip_height: u64,
        fork_height: u64,
        branch_current: &[BlockHeader],
        branch_candidate: &[BlockHeader],
    ) -> Result<bool, &'static str> {
        if fork_height > current_tip_height {
            return Err("Fork height cannot exceed the current canonical tip");
        }
        let depth = current_tip_height - fork_height;
        if depth > MAX_REORG_DEPTH {
            return Err("Deep reorganization rejected by local policy (MAX_REORG_DEPTH = 100)");
        }

        Ok(Self::is_heavier(branch_current, branch_candidate))
    }

    /// Compares two competing branches. Returns true if `branch_b` has strictly more
    /// cumulative work than `branch_a`. Invalid compact targets invalidate the
    /// candidate branch; sums saturate because this API intentionally caps work at u128.
    pub fn is_heavier(branch_a: &[BlockHeader], branch_b: &[BlockHeader]) -> bool {
        if !is_well_formed_branch(branch_a) || !is_well_formed_branch(branch_b) {
            return false;
        }
        if let (Some(a), Some(b)) = (branch_a.first(), branch_b.first()) {
            if a.height != b.height || a.previous_hash != b.previous_hash {
                return false;
            }
        }
        let work_a = branch_a.iter().fold(0u128, |sum, h| {
            sum.saturating_add(target_to_work(h.target_bits))
        });
        let work_b = branch_b.iter().fold(0u128, |sum, h| {
            sum.saturating_add(target_to_work(h.target_bits))
        });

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
        if min_len == 0 {
            return None;
        }

        // The common parent of two different height-1 branches is the implicit
        // genesis block. More generally, branches supplied from a shared
        // starting height have a common parent when their first headers point
        // to the same previous hash and have the same height.
        let first_a = &branch_a[0];
        let first_b = &branch_b[0];
        let mut fork_height = if first_a.height == first_b.height
            && first_a.previous_hash == first_b.previous_hash
            && first_a.height > 0
        {
            Some(first_a.height - 1)
        } else {
            None
        };

        for i in 0..min_len {
            if branch_a[i].hash() == branch_b[i].hash() {
                fork_height = Some(branch_a[i].height);
            } else {
                break;
            }
        }

        fork_height
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn mine_header(mut header: BlockHeader) -> BlockHeader {
        for _ in 0..1_000_000 {
            if check_pow(&header) {
                return header;
            }
            header.nonce = header.nonce.wrapping_add(1);
        }
        panic!("test header did not meet its proof-of-work target");
    }

    #[test]
    fn test_work_computation_and_fork_choice() {
        let header_easy = mine_header(BlockHeader {
            previous_hash: [0; 32],
            height: 1,
            timestamp: 1000,
            state_root: [0; 32],
            transactions_count: 0,
            aggregate_proof_hash: [0; 32],
            coinbase_commitment: [0u8; 32],
            target_bits: 0x207fffff,
            nonce: 0,
        });

        let header_hard = mine_header(BlockHeader {
            previous_hash: [0; 32],
            height: 1,
            timestamp: 1000,
            state_root: [0; 32],
            transactions_count: 0,
            aggregate_proof_hash: [0; 32],
            coinbase_commitment: [0u8; 32],
            target_bits: INITIAL_TARGET_BITS, // Harder target than the easy test target
            nonce: 0,
        });

        let work_easy = target_to_work(header_easy.target_bits);
        let work_hard = target_to_work(header_hard.target_bits);

        assert!(work_hard > work_easy, "Harder target must yield more cumulative work");
        assert!(ForkChoiceSelector::is_heavier(&[header_easy.clone()], &[header_hard.clone()]));
    }

    #[test]
    fn test_fork_point_recognizes_shared_genesis_parent() {
        let mut a = BlockHeader {
            previous_hash: [0x44; 32],
            height: 1,
            timestamp: 1000,
            state_root: [0xA1; 32],
            transactions_count: 0,
            aggregate_proof_hash: [0; 32],
            coinbase_commitment: [0; 32],
            target_bits: 0x207fffff,
            nonce: 1,
        };
        let mut b = a.clone();
        a.state_root = [0xA2; 32];
        b.state_root = [0xB2; 32];

        assert_eq!(ForkChoiceSelector::find_fork_point(&[a], &[b]), Some(0));
    }

    #[test]
    fn test_fork_point_recognizes_zero_hash_genesis_parent() {
        let mut a = BlockHeader {
            previous_hash: [0; 32],
            height: 1,
            timestamp: 1000,
            state_root: [0xA1; 32],
            transactions_count: 0,
            aggregate_proof_hash: [0; 32],
            coinbase_commitment: [0; 32],
            target_bits: 0x207fffff,
            nonce: 0,
        };
        let mut b = a.clone();
        a.state_root = [0xA2; 32];
        b.state_root = [0xB2; 32];

        assert_eq!(ForkChoiceSelector::find_fork_point(&[a], &[b]), Some(0));
        assert_eq!(ForkChoiceSelector::find_fork_point(&[], &[]), None);
    }

    #[test]
    fn test_fork_point_recognizes_shared_parent_above_genesis() {
        let mut a = BlockHeader {
            previous_hash: [0x55; 32],
            height: 50,
            timestamp: 1000,
            state_root: [0xA1; 32],
            transactions_count: 0,
            aggregate_proof_hash: [0; 32],
            coinbase_commitment: [0; 32],
            target_bits: 0x207fffff,
            nonce: 1,
        };
        let mut b = a.clone();
        a.state_root = [0xA2; 32];
        b.state_root = [0xB2; 32];

        assert_eq!(ForkChoiceSelector::find_fork_point(&[a], &[b]), Some(49));
    }

    #[test]
    fn test_fork_choice_rejects_disconnected_candidate_headers() {
        let first = BlockHeader {
            previous_hash: [0; 32],
            height: 1,
            timestamp: 1000,
            state_root: [1; 32],
            transactions_count: 0,
            aggregate_proof_hash: [0; 32],
            coinbase_commitment: [0; 32],
            target_bits: 0x207fffff,
            nonce: 1,
        };
        let mut disconnected = first.clone();
        disconnected.height = 2;
        disconnected.previous_hash = [0xFF; 32];

        assert!(!ForkChoiceSelector::is_heavier(&[first], &[disconnected]));
    }

    #[test]
    fn test_fork_choice_rejects_branches_with_different_starting_parent() {
        let a = BlockHeader {
            previous_hash: [1; 32],
            height: 10,
            timestamp: 1000,
            state_root: [1; 32],
            transactions_count: 0,
            aggregate_proof_hash: [0; 32],
            coinbase_commitment: [0; 32],
            target_bits: 0x207fffff,
            nonce: 1,
        };
        let mut b = a.clone();
        b.previous_hash = [2; 32];
        b.target_bits = 0x1e07ffff;

        assert!(!ForkChoiceSelector::is_heavier(&[a], &[b]));
    }

    #[test]
    fn test_invalid_compact_target_never_receives_maximum_work() {
        assert_eq!(target_to_work(0x2100ffff), 0);

        let valid = mine_header(BlockHeader {
            previous_hash: [0; 32],
            height: 1,
            timestamp: 1000,
            state_root: [0; 32],
            transactions_count: 0,
            aggregate_proof_hash: [0; 32],
            coinbase_commitment: [0u8; 32],
            target_bits: 0x207fffff,
            nonce: 0,
        });
        let mut invalid = valid.clone();
        invalid.target_bits = 0x2100ffff;

        assert!(!ForkChoiceSelector::is_heavier(&[valid], &[invalid]));
    }

    #[test]
    fn test_deep_reorg_rejection_at_local_policy_horizon() {
        let h_a = mine_header(BlockHeader {
            previous_hash: [0; 32],
            height: 150,
            timestamp: 1000,
            state_root: [0; 32],
            transactions_count: 0,
            aggregate_proof_hash: [0; 32],
            coinbase_commitment: [0u8; 32],
            target_bits: 0x207fffff,
            nonce: 0,
        });
        let h_b = mine_header(BlockHeader {
            previous_hash: [0; 32],
            height: 150,
            timestamp: 1000,
            state_root: [0; 32],
            transactions_count: 0,
            aggregate_proof_hash: [0; 32],
            coinbase_commitment: [0u8; 32],
            target_bits: INITIAL_TARGET_BITS,
            nonce: 0,
        });

        // Reorg of 50 blocks (< 100) is permitted
        let valid_reorg = ForkChoiceSelector::should_reorganize(150, 100, &[h_a.clone()], &[h_b.clone()]);
        assert!(valid_reorg.is_ok());
        assert!(valid_reorg.unwrap());

        // Deep reorg of 101 blocks (> MAX_REORG_DEPTH 100) must be strictly rejected
        let hostile_deep_reorg = ForkChoiceSelector::should_reorganize(150, 49, &[h_a], &[h_b]);
        assert!(hostile_deep_reorg.is_err());
        assert_eq!(
            hostile_deep_reorg.unwrap_err(),
            "Deep reorganization rejected by local policy (MAX_REORG_DEPTH = 100)"
        );
    }
    #[test]
    fn fork_choice_rejects_fork_height_above_current_tip() {
        let result = ForkChoiceSelector::should_reorganize(10, 11, &[], &[]);
        assert_eq!(
            result,
            Err("Fork height cannot exceed the current canonical tip")
        );
    }

    #[test]
    fn fork_choice_rejects_header_with_valid_target_but_insufficient_pow() {
        let mut header = BlockHeader {
            previous_hash: [0; 32],
            height: 1,
            timestamp: 1000,
            state_root: [0; 32],
            transactions_count: 0,
            aggregate_proof_hash: [0; 32],
            coinbase_commitment: [0; 32],
            target_bits: 0x1d00ffff,
            nonce: 0,
        };
        assert!(is_valid_compact_target(header.target_bits));
        assert!(is_valid_compact_target(0x1c00ffff));
        while check_pow(&header) {
            header.nonce = header.nonce.wrapping_add(1);
        }
        let mut heavier_claim = header.clone();
        heavier_claim.target_bits = 0x1c00ffff;
        assert!(!ForkChoiceSelector::is_heavier(&[header], &[heavier_claim]));
    }

}
