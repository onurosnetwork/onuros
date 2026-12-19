//! Genesis Parameters & Fair Launch Consensus Definition

use serde::{Deserialize, Serialize};

pub const GENESIS_TIMESTAMP: u64 = 1_796_935_000;
pub const COIN: u64 = 100_000_000; // 8 decimal places (100,000,000 atomic units = 1.0 ONRS)

/// Total Maximum Supply Cap (Theoretical): 25,228,800 ONRS
pub const TOTAL_MAX_SUPPLY_ONRS: u64 = 25_228_800;
pub const TOTAL_MAX_SUPPLY_ATOMIC: u64 = TOTAL_MAX_SUPPLY_ONRS * COIN;

/// Exact Computed Supply Cap (Integer Bitshift Sum across 26 Halvings): 25,228,796.97 ONRS
pub const EXACT_COMPUTED_MAX_SUPPLY_ONRS: f64 = 25_228_796.972544;
pub const EXACT_COMPUTED_MAX_SUPPLY_ATOMIC: u64 = 2_522_879_697_254_400;

/// Initial Block Reward: 0.50 ONRS (50,000,000 atomic units)
pub const INITIAL_BLOCK_REWARD_ONRS: f64 = 0.50;
pub const INITIAL_BLOCK_REWARD_ATOMIC: u64 = 50_000_000;

/// Halving Interval: Exactly 4 years of 365 days at 5.0s blocks (4 * 365 * 86,400 / 5 = 25,228,800 blocks)
pub const HALVING_INTERVAL_BLOCKS: u64 = 25_228_800;

/// Maximum Halvings: 26 (approx. 104 years of proof-of-work emission)
pub const MAX_HALVINGS: u64 = 26;

/// Pre-mine Allocation: Exactly 0.00 ONRS (0% Pre-mine, 0% Presale, 0% Foundation Tax)
pub const TOTAL_PREMINE_ONRS: u64 = 0;
pub const TOTAL_PREMINE_ATOMIC: u64 = 0;

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct GenesisSummaryResponse {
    pub total_main_supply_onrs: u64,
    pub exact_computed_supply_onrs: f64,
    pub team_premine_total_onrs: u64,
    pub team_premine_percent: f64,
    pub pow_mined_total_onrs: u64,
    pub pow_mined_percent: f64,
    pub genesis_timestamp: u64,
    pub initial_reward_onrs: f64,
    pub halving_interval_blocks: u64,
    pub fair_launch_definition: String,
}

/// Computes the exact block reward in atomic units at a given block height.
/// Halves every 25,228,800 blocks (~4 years of 365 days at 5.0s block interval).
#[inline(always)]
pub fn calculate_block_reward(height: u64) -> u64 {
    // The canonical chain starts at height 1; height 0 is the empty pre-chain
    // state and must not count as a mined reward. Each era therefore contains
    // exactly HALVING_INTERVAL_BLOCKS mined blocks.
    if height == 0 {
        return 0;
    }
    let halvings = (height - 1) / HALVING_INTERVAL_BLOCKS;
    if halvings >= MAX_HALVINGS {
        return 0;
    }
    INITIAL_BLOCK_REWARD_ATOMIC >> halvings
}

pub fn get_genesis_summary() -> GenesisSummaryResponse {
    GenesisSummaryResponse {
        total_main_supply_onrs: TOTAL_MAX_SUPPLY_ONRS,
        exact_computed_supply_onrs: EXACT_COMPUTED_MAX_SUPPLY_ONRS,
        team_premine_total_onrs: 0,
        team_premine_percent: 0.0,
        pow_mined_total_onrs: TOTAL_MAX_SUPPLY_ONRS,
        pow_mined_percent: 100.0,
        genesis_timestamp: GENESIS_TIMESTAMP,
        initial_reward_onrs: INITIAL_BLOCK_REWARD_ONRS,
        halving_interval_blocks: HALVING_INTERVAL_BLOCKS,
        fair_launch_definition: "No premine, no presale, no instamine, no foundation tax; 100% of the 25,228,800 ONRS supply is mined publicly by proof-of-work validators.".to_string(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_halving_schedule_and_exact_hard_cap() {
        let summary = get_genesis_summary();
        assert_eq!(summary.team_premine_total_onrs, 0);
        assert_eq!(summary.pow_mined_total_onrs, 25_228_800);
        assert_eq!(summary.pow_mined_percent, 100.0);

        // Height zero is the empty pre-chain state. Era 0 contains exactly
        // HALVING_INTERVAL_BLOCKS mined blocks, starting at height 1.
        assert_eq!(calculate_block_reward(0), 0);
        assert_eq!(calculate_block_reward(1), 50_000_000);
        assert_eq!(calculate_block_reward(HALVING_INTERVAL_BLOCKS), 50_000_000);

        // Era 1 begins on the block immediately after the first full era.
        assert_eq!(calculate_block_reward(HALVING_INTERVAL_BLOCKS + 1), 25_000_000);
        assert_eq!(calculate_block_reward(2 * HALVING_INTERVAL_BLOCKS), 25_000_000);

        // Era 2 begins after two complete eras.
        assert_eq!(calculate_block_reward(2 * HALVING_INTERVAL_BLOCKS + 1), 12_500_000);

        // Era 25 is the final non-zero era, with one atomic unit per block.
        assert_eq!(calculate_block_reward(25 * HALVING_INTERVAL_BLOCKS + 1), 1);
        assert_eq!(calculate_block_reward(26 * HALVING_INTERVAL_BLOCKS), 1);

        // Era 26 begins after exactly 26 full emission eras.
        assert_eq!(calculate_block_reward(26 * HALVING_INTERVAL_BLOCKS + 1), 0);

        // Mathematical summation over the entire 104-year schedule
        let mut cumulative_atomic: u128 = 0;
        for era in 0..MAX_HALVINGS {
            let reward = calculate_block_reward(era * HALVING_INTERVAL_BLOCKS + 1);
            let era_total = (HALVING_INTERVAL_BLOCKS as u128) * (reward as u128);
            cumulative_atomic += era_total;
        }

        let total_onrs = (cumulative_atomic as f64) / (COIN as f64);
        assert!(total_onrs <= 25_228_800.0);
        assert_eq!(total_onrs, 25_228_796.972544);
    }
}