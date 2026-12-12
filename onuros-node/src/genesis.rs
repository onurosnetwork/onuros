//! Genesis Allocation & Consensus Timelock Definition

use mayo_core::MayoAddress;
use serde::{Deserialize, Serialize};
use onuros_protocol::Note;

pub const GENESIS_TIMESTAMP: u64 = 1_796_935_000;
pub const SIX_MONTHS_SECS: u64 = 15_768_000; // 182.5 days (Cliff)
pub const ONE_YEAR_SECS: u64 = 31_536_000;    // 365 days
pub const GENESIS_TEAM_WALLET_COUNT: usize = 10;
pub const GENESIS_WALLET_AMOUNT_ONRS: u64 = 640_000;
pub const COIN: u64 = 100_000_000;
pub const GENESIS_WALLET_AMOUNT_ATOMIC: u64 = GENESIS_WALLET_AMOUNT_ONRS * COIN;
pub const TOTAL_PREMINE_ONRS: u64 = 6_400_000;
pub const TOTAL_PREMINE_ATOMIC: u64 = TOTAL_PREMINE_ONRS * COIN;
pub const TOTAL_MAIN_SUPPLY_ONRS: u64 = 64_000_000;

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct GenesisAllocation {
    pub index: usize,
    pub address: String,
    pub amount_onrs: u64,
    pub amount_atomic: u64,
    pub unlock_timestamp: u64,
    pub unlock_month: usize,
    pub note_commitment_hex: String,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct GenesisSummaryResponse {
    pub total_main_supply_onrs: u64,
    pub team_premine_total_onrs: u64,
    pub team_premine_percent: f64,
    pub pow_mined_total_onrs: u64,
    pub pow_mined_percent: f64,
    pub genesis_timestamp: u64,
    pub timelock_cliff_months: usize,
    pub vesting_schedule_description: String,
    pub allocations: Vec<GenesisAllocation>,
}

/// Computes the 10 genesis team allocations with consensus-enforced timelocks.
pub fn get_genesis_allocations() -> Vec<GenesisAllocation> {
    let mut allocations = Vec::with_capacity(GENESIS_TEAM_WALLET_COUNT);

    for i in 1..=GENESIS_TEAM_WALLET_COUNT {
        let unlock_timestamp = GENESIS_TIMESTAMP + SIX_MONTHS_SECS + ((i - 1) as u64 * ONE_YEAR_SECS);
        let unlock_month = 6 + (i - 1) * 12;

        let mut addr_bytes = [0u8; 32];
        let mut hasher = blake3::Hasher::new();
        hasher.update(b"ONRS_GENESIS_TEAM_WALLET_V1_");
        hasher.update(&(i as u32).to_le_bytes());
        addr_bytes.copy_from_slice(hasher.finalize().as_bytes());
        let address = MayoAddress(addr_bytes);
        let address_str = format!("ONRS_{}", hex::encode(addr_bytes));

        let mut blinding = [0u8; 32];
        let mut blind_hasher = blake3::Hasher::new();
        blind_hasher.update(b"ONRS_GENESIS_TEAM_BLINDING_V1_");
        blind_hasher.update(&(i as u32).to_le_bytes());
        blinding.copy_from_slice(blind_hasher.finalize().as_bytes());

        let note = Note::with_timelock(
            address,
            GENESIS_WALLET_AMOUNT_ATOMIC,
            blinding,
            unlock_timestamp,
        );
        let commitment_hex = hex::encode(note.commitment());

        allocations.push(GenesisAllocation {
            index: i,
            address: address_str,
            amount_onrs: GENESIS_WALLET_AMOUNT_ONRS,
            amount_atomic: GENESIS_WALLET_AMOUNT_ATOMIC,
            unlock_timestamp,
            unlock_month,
            note_commitment_hex: commitment_hex,
        });
    }

    allocations
}

pub fn get_genesis_summary() -> GenesisSummaryResponse {
    GenesisSummaryResponse {
        total_main_supply_onrs: TOTAL_MAIN_SUPPLY_ONRS,
        team_premine_total_onrs: TOTAL_PREMINE_ONRS,
        team_premine_percent: 10.0,
        pow_mined_total_onrs: TOTAL_MAIN_SUPPLY_ONRS - TOTAL_PREMINE_ONRS,
        pow_mined_percent: 90.0,
        genesis_timestamp: GENESIS_TIMESTAMP,
        timelock_cliff_months: 6,
        vesting_schedule_description: "Wallet 1 unlocks at Month 6 (182.5 days cliff); Wallets 2-10 unlock annually thereafter at Months 18, 30, 42, 54, 66, 78, 90, 102, 114.".to_string(),
        allocations: get_genesis_allocations(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_genesis_allocations_math() {
        let summary = get_genesis_summary();
        assert_eq!(summary.allocations.len(), 10);
        assert_eq!(summary.team_premine_total_onrs, 6_400_000);
        assert_eq!(summary.pow_mined_total_onrs, 57_600_000);

        // Verify Wallet 1 cliff (Month 6)
        assert_eq!(summary.allocations[0].unlock_month, 6);
        assert_eq!(summary.allocations[0].unlock_timestamp, GENESIS_TIMESTAMP + SIX_MONTHS_SECS);

        // Verify Wallet 10 (Month 114)
        assert_eq!(summary.allocations[9].unlock_month, 114);
        assert_eq!(summary.allocations[9].unlock_timestamp, GENESIS_TIMESTAMP + SIX_MONTHS_SECS + 9 * ONE_YEAR_SECS);

        // Verify each wallet has unique address and unique commitment
        let mut addrs = std::collections::HashSet::new();
        let mut cms = std::collections::HashSet::new();
        for alloc in &summary.allocations {
            assert!(addrs.insert(alloc.address.clone()));
            assert!(cms.insert(alloc.note_commitment_hex.clone()));
            assert_eq!(alloc.amount_onrs, 640_000);
        }
    }
}

