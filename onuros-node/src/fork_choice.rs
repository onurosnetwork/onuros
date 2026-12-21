//! Fork Choice Work Comparison (not a complete consensus validator)

use crate::block::BlockHeader;
use crate::mining::{bits_to_target, check_pow, is_valid_compact_target};

/// Exact 320-bit accumulator for chain work. Five little-endian limbs are
/// sufficient for a 256-bit per-block work value summed over at most u64::MAX
/// headers. Ordering is numeric, not the array's native lexicographic order.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct ChainWork([u64; 5]);

impl Ord for ChainWork {
    fn cmp(&self, other: &Self) -> core::cmp::Ordering {
        for i in (0..5).rev() {
            match self.0[i].cmp(&other.0[i]) {
                core::cmp::Ordering::Equal => {}
                ordering => return ordering,
            }
        }
        core::cmp::Ordering::Equal
    }
}

impl PartialOrd for ChainWork {
    fn partial_cmp(&self, other: &Self) -> Option<core::cmp::Ordering> {
        Some(self.cmp(other))
    }
}

impl ChainWork {
    fn from_target(target: &[u8; 32]) -> Self {
        let mut value = Self::default();
        for (i, byte) in target.iter().rev().enumerate() {
            value.0[i / 8] |= (*byte as u64) << ((i % 8) * 8);
        }
        value
    }

    fn add_one(&mut self) -> bool {
        for limb in &mut self.0 {
            let (next, overflow) = limb.overflowing_add(1);
            *limb = next;
            if !overflow { return true; }
        }
        false
    }

    fn shift_left_one_and_add_bit(&mut self, bit: u64) {
        let mut carry = bit;
        for limb in &mut self.0 {
            let next_carry = *limb >> 63;
            *limb = (*limb << 1) | carry;
            carry = next_carry;
        }
        debug_assert_eq!(carry, 0);
    }

    fn subtract(&mut self, other: &Self) {
        let mut borrow = false;
        for i in 0..5 {
            let (a, b1) = self.0[i].overflowing_sub(other.0[i]);
            let (b, b2) = a.overflowing_sub(borrow as u64);
            self.0[i] = b;
            borrow = b1 || b2;
        }
        debug_assert!(!borrow);
    }

    fn set_bit(&mut self, bit: usize) {
        self.0[bit / 64] |= 1u64 << (bit % 64);
    }

    fn checked_add(self, other: Self) -> Option<Self> {
        let mut result = Self::default();
        let mut carry = false;
        for i in 0..5 {
            let (a, c1) = self.0[i].overflowing_add(other.0[i]);
            let (b, c2) = a.overflowing_add(carry as u64);
            result.0[i] = b;
            carry = c1 || c2;
        }
        if carry { None } else { Some(result) }
    }
}

/// Computes exact per-block work: floor(2^256 / (target + 1)).
/// Invalid compact targets contribute no work. The 320-bit long division
/// explicitly represents the 2^256 numerator without truncation.
pub fn target_to_work(target_bits: u32) -> ChainWork {
    if !is_valid_compact_target(target_bits) {
        return ChainWork::default();
    }

    let target = bits_to_target(target_bits);
    let mut divisor = ChainWork::from_target(&target);
    // Valid compact targets have a clear sign bit and therefore fit below
    // 2^255; adding one cannot overflow this 320-bit representation.
    if !divisor.add_one() {
        return ChainWork::default();
    }

    let mut remainder = ChainWork::default();
    let mut quotient = ChainWork::default();
    // Numerator is exactly 2^256.
    for bit in (0..320).rev() {
        remainder.shift_left_one_and_add_bit(if bit == 256 { 1 } else { 0 });
        if remainder >= divisor {
            remainder.subtract(&divisor);
            quotient.set_bit(bit);
        }
    }
    quotient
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
    /// candidate branch. Cumulative work is compared exactly using 320-bit arithmetic.
    pub fn is_heavier(branch_a: &[BlockHeader], branch_b: &[BlockHeader]) -> bool {
        // A work comparison is meaningful only when both candidates provide a
        // non-empty, independently verifiable branch rooted at a shared parent.
        // Treating an empty slice as zero accumulated work could otherwise make
        // an unrelated non-empty branch appear eligible for selection.
        if branch_a.is_empty() || branch_b.is_empty() {
            return false;
        }
        if !is_well_formed_branch(branch_a) || !is_well_formed_branch(branch_b) {
            return false;
        }
        if let (Some(a), Some(b)) = (branch_a.first(), branch_b.first()) {
            if a.height != b.height || a.previous_hash != b.previous_hash {
                return false;
            }
        }
        let work_a = branch_a.iter().try_fold(ChainWork::default(), |sum, h| {
            sum.checked_add(target_to_work(h.target_bits))
        });
        let work_b = branch_b.iter().try_fold(ChainWork::default(), |sum, h| {
            sum.checked_add(target_to_work(h.target_bits))
        });
        let (Some(work_a), Some(work_b)) = (work_a, work_b) else {
            // Arithmetic overflow must never produce a chain-selection decision.
            return false;
        };

        if work_b > work_a {
            true
        } else if work_b == work_a {
            // Tie-break by longest chain
            branch_b.len() > branch_a.len()
        } else {
            false
        }
    }

    /// Compares branches only after validating every candidate header against
    /// the same canonical predecessor context and then against its accepted
    /// predecessors within that branch. Unlike `is_heavier`, this enforces
    /// expected DAA targets, parent/height continuity, MTP, future drift, and PoW.
    ///
    /// This remains header-only fork-choice validation; callers must separately
    /// validate transaction proofs, reward rules, network identity, and state roots.
    pub fn is_heavier_with_context(
        branch_a: &[BlockHeader],
        branch_b: &[BlockHeader],
        canonical_history: &[BlockHeader],
        current_time: u64,
    ) -> Result<bool, &'static str> {
        if branch_a.is_empty() || branch_b.is_empty() {
            return Err("Both candidate branches must be non-empty");
        }
        if canonical_history.is_empty() {
            return Err("Canonical predecessor context is required");
        }
        if branch_a[0].height != branch_b[0].height
            || branch_a[0].previous_hash != branch_b[0].previous_hash
        {
            return Err("Candidate branches do not share the same fork parent");
        }

        fn validate_branch(
            branch: &[BlockHeader],
            canonical_history: &[BlockHeader],
            current_time: u64,
        ) -> Result<(), &'static str> {
            let mut history = canonical_history.to_vec();
            for header in branch {
                crate::daa::validate_header_context(header, &history, current_time)?;
                history.push(header.clone());
                if history.len() > crate::daa::MTP_WINDOW {
                    history.remove(0);
                }
            }
            Ok(())
        }

        validate_branch(branch_a, canonical_history, current_time)?;
        validate_branch(branch_b, canonical_history, current_time)?;
        Ok(Self::is_heavier(branch_a, branch_b))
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
    use crate::INITIAL_TARGET_BITS;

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
    fn exact_work_uses_full_target_precision_and_wide_accumulation() {
        // For 0x207fffff, floor(2^256 / (target + 1)) is exactly 2.
        let easy = target_to_work(0x207fffff);
        assert_eq!(easy.0, [2, 0, 0, 0, 0]);

        // A harder target must contribute strictly more exact work.
        let hard = target_to_work(INITIAL_TARGET_BITS);
        assert_eq!(hard.0, [8_192, 0, 0, 0, 0]);
        assert!(hard > easy);

        // The smallest canonical compact target is 1, whose exact work is 2^255.
        // Summing two such blocks crosses 2^255 and exceeds the old u128 ceiling.
        let maximum = target_to_work(0x0101_0000);
        assert_eq!(maximum.0, [0, 0, 0, 1u64 << 63, 0]);
        let doubled = maximum.checked_add(maximum).expect("wide work addition");
        assert_eq!(doubled.0, [0, 0, 0, 0, 1]);

        // Accumulation must not saturate at u128 or lose low-order work.
        let total = (0..10_000).try_fold(ChainWork::default(), |sum, _| {
            sum.checked_add(easy)
        }).expect("320-bit work accumulator should not overflow");
        assert_eq!(total.0, [20_000, 0, 0, 0, 0]);
    }

    #[test]
    fn exact_work_rejects_invalid_compact_target() {
        assert_eq!(target_to_work(0x2100ffff), ChainWork::default());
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
        assert!(ForkChoiceSelector::is_heavier(std::slice::from_ref(&header_easy), std::slice::from_ref(&header_hard)));
    }

    #[test]
    fn fork_choice_rejects_empty_branch_comparisons() {
        let candidate = mine_header(BlockHeader {
            previous_hash: [0; 32],
            height: 1,
            timestamp: 1_000,
            state_root: [0; 32],
            transactions_count: 0,
            aggregate_proof_hash: [0; 32],
            coinbase_commitment: [0; 32],
            target_bits: 0x207fffff,
            nonce: 0,
        });

        assert!(!ForkChoiceSelector::is_heavier(&[], &[candidate.clone()]));
        assert!(!ForkChoiceSelector::is_heavier(&[candidate], &[]));
        assert!(!ForkChoiceSelector::is_heavier(&[], &[]));
    }

    #[test]
    fn contextual_fork_choice_enforces_daa_and_timestamp_rules() {
        fn mine(mut header: BlockHeader) -> BlockHeader {
            for _ in 0..1_000_000 {
                if check_pow(&header) { return header; }
                header.nonce = header.nonce.wrapping_add(1);
            }
            panic!("test header did not meet proof-of-work target");
        }
        let parent = mine(BlockHeader {
            previous_hash: [0; 32], height: 0, timestamp: 1_000,
            state_root: [0; 32], transactions_count: 0,
            aggregate_proof_hash: [0; 32], coinbase_commitment: [0; 32],
            target_bits: INITIAL_TARGET_BITS, nonce: 0,
        });
        let first_a = mine(BlockHeader {
            previous_hash: parent.hash(), height: 1, timestamp: 1_001,
            state_root: [1; 32], transactions_count: 0,
            aggregate_proof_hash: [0; 32], coinbase_commitment: [0; 32],
            target_bits: INITIAL_TARGET_BITS, nonce: 0,
        });
        let first_b = mine(BlockHeader {
            previous_hash: parent.hash(), height: 1, timestamp: 1_001,
            state_root: [2; 32], transactions_count: 0,
            aggregate_proof_hash: [0; 32], coinbase_commitment: [0; 32],
            target_bits: INITIAL_TARGET_BITS, nonce: 0,
        });
        let second_b = mine(BlockHeader {
            previous_hash: first_b.hash(), height: 2, timestamp: 1_002,
            state_root: [3; 32], transactions_count: 0,
            aggregate_proof_hash: [0; 32], coinbase_commitment: [0; 32],
            target_bits: INITIAL_TARGET_BITS, nonce: 0,
        });
        assert!(ForkChoiceSelector::is_heavier_with_context(
            &[first_a.clone()],
            &[first_b.clone(), second_b],
            &[parent.clone()],
            1_002,
        ).unwrap());

        let mut wrong_target = mine(BlockHeader {
            previous_hash: parent.hash(), height: 1, timestamp: 1_001,
            state_root: [4; 32], transactions_count: 0,
            aggregate_proof_hash: [0; 32], coinbase_commitment: [0; 32],
            target_bits: 0x207fffff, nonce: 0,
        });
        wrong_target.nonce = 0;
        while check_pow(&wrong_target) {
            wrong_target.nonce = wrong_target.nonce.wrapping_add(1);
        }
        assert!(ForkChoiceSelector::is_heavier_with_context(
            &[first_a.clone()],
            &[wrong_target],
            &[parent],
            1_002,
        ).is_err());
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
        assert_eq!(target_to_work(0x2100ffff), ChainWork::default());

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
        let valid_reorg = ForkChoiceSelector::should_reorganize(150, 100, std::slice::from_ref(&h_a), std::slice::from_ref(&h_b));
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
