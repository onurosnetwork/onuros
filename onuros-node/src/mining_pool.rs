//! Decoupled Mining Work Protocol & Template Staleness Manager

use crate::block::{Block, BlockHeader};
use crate::mining::{check_pow, BlockTemplate};
use parking_lot::{Mutex, RwLock};

/// Manages active mining templates, versioning, and staleness detection for miners.
pub struct TemplateManager {
    active_template: RwLock<Option<(u64, BlockTemplate)>>, // (version, template)
    current_version: RwLock<u64>,
    // Serializes the complete validate -> verify -> commit path in the daemon.
    submission_lock: Mutex<()>,
}

impl Default for TemplateManager {
    fn default() -> Self {
        Self::new()
    }
}

impl TemplateManager {
    pub fn new() -> Self {
        Self {
            active_template: RwLock::new(None),
            current_version: RwLock::new(0),
            submission_lock: Mutex::new(()),
        }
    }

    /// Publishes a newly assembled template from provers and increments version.
    pub fn update_template(&self, template: BlockTemplate) {
        // Template replacement must not race a solution being committed against
        // the previous template.
        let _submission_guard = self.submission_lock.lock();
        let mut ver = self.current_version.write();
        let Some(next_version) = ver.checked_add(1) else {
            // Exhaustion must invalidate work instead of panicking or
            // reusing a version that could make an old solution appear fresh.
            *self.active_template.write() = None;
            return;
        };
        *ver = next_version;
        *self.active_template.write() = Some((next_version, template));
    }

    /// Fetches the latest work template for miners.
    pub fn get_active_work(&self) -> Option<(u64, BlockTemplate)> {
        self.active_template.read().clone()
    }

    /// Serializes mining submissions through proof verification and durable commit.
    pub fn lock_submission(&self) -> parking_lot::MutexGuard<'_, ()> {
        self.submission_lock.lock()
    }

    /// Invalidates the successfully committed template, but never a newer one.
    pub fn clear_active_work(&self, version: u64) -> bool {
        let mut active = self.active_template.write();
        if active.as_ref().map(|(active_version, _)| *active_version) == Some(version) {
            *active = None;
            true
        } else {
            false
        }
    }

    /// Validates and commits a miner's PoW solution.
    /// Rejects stale solutions if a newer template or block has been published.
    pub fn submit_solution(&self, version: u64, nonce: u64, miner_coinbase_note: onuros_protocol::Note, post_state_root: [u8; 32]) -> Result<Block, &'static str> {
        let guard = self.active_template.read();
        let (active_ver, template) = match guard.as_ref() {
            Some(t) => t,
            None => return Err("No active mining template available"),
        };

        // 1. Staleness check
        if version != *active_ver {
            return Err("Stale work rejected: A newer block template has superseded this job");
        }

        if miner_coinbase_note.value != template.coinbase_reward {
            return Err("Invalid coinbase note reward amount");
        }

        // 2. Build candidate header with miner's nonce and coinbase
        let transactions_count = u32::try_from(template.public_inputs.len())
            .map_err(|_| "Too many transactions in block template")?;
        let header = BlockHeader {
            previous_hash: template.previous_hash,
            height: template.height,
            timestamp: template.timestamp,
            state_root: post_state_root,
            transactions_count,
            aggregate_proof_hash: template.aggregate_proof_hash,
            coinbase_commitment: miner_coinbase_note.commitment(),
            target_bits: template.target_bits,
            nonce,
        };

        // 3. PoW verification
        if !check_pow(&header) {
            return Err("Proof of work verification failed: Hash exceeds target threshold");
        }

        Ok(Block {
            header,
            public_inputs: template.public_inputs.clone(),
            aggregate_proof: template.aggregate_proof.clone(),
        })
    }
}

/// Target difficulty bits for low-difficulty mini-pool share verification.
/// ~16x easier than consensus block target, enabling CPU & in-browser workers to submit shares regularly.
pub const POOL_SHARE_TARGET_BITS: u32 = 0x1f1fffff;

/// Maximum number of active shares stored per round to prevent memory exhaustion / share flooding attacks (< 2 MB footprint).
pub const MAX_POOL_ROUND_SHARES: usize = 20_000;

/// Evaluates whether a candidate block header satisfies a specific share difficulty target.
pub fn check_share_pow(header: &BlockHeader, share_target_bits: u32) -> bool {
    if !crate::mining::is_valid_compact_target(share_target_bits) {
        return false;
    }
    let hash = header.hash();
    let target = crate::mining::bits_to_target(share_target_bits);
    hash <= target
}

/// A verified low-difficulty PoW share contributed by a pool miner.
#[derive(Clone, Debug)]
pub struct MinerShare {
    pub miner_address: mayo_core::MayoAddress,
    pub nonce: u64,
    pub blinding: [u8; 32],
    pub header_hash: [u8; 32],
}

/// Result of a share submission to the protocol-native mini-pool.
#[derive(Clone, Debug)]
pub enum ShareResult {
    /// Share accepted and recorded towards the active round.
    ShareAccepted {
        round_shares: usize,
        miner_shares: usize,
    },
    /// The submitted share satisfies full network difficulty and solved the block!
    BlockSolved {
        block: Box<Block>,
        payout_distribution: Vec<(mayo_core::MayoAddress, u64, onuros_protocol::Note)>,
    },
}

/// Protocol-Native Decentralized Mini-Pool Coordinator
///
/// Collects low-difficulty PoW shares from small CPU and browser miners,
/// aggregates contributions non-custodially, and splits block rewards proportionally
/// into multiple shielded coinbase notes when a network block is solved.
pub struct MiniPoolCoordinator {
    template_manager: std::sync::Arc<TemplateManager>,
    round_height: RwLock<u64>,
    shares: RwLock<Vec<MinerShare>>,
    seen_shares: RwLock<std::collections::HashSet<[u8; 32]>>,
}

impl MiniPoolCoordinator {
    pub fn new(template_manager: std::sync::Arc<TemplateManager>) -> Self {
        Self {
            template_manager,
            round_height: RwLock::new(0),
            shares: RwLock::new(Vec::new()),
            seen_shares: RwLock::new(std::collections::HashSet::new()),
        }
    }

    /// Submits a PoW share to the mini-pool.
    pub fn submit_share(
        &self,
        version: u64,
        nonce: u64,
        miner_address: mayo_core::MayoAddress,
        blinding: [u8; 32],
        post_state_root: [u8; 32],
    ) -> Result<ShareResult, &'static str> {
        let (active_ver, template) = self
            .template_manager
            .get_active_work()
            .ok_or("No active mining template available")?;

        if version != active_ver {
            return Err("Stale share rejected: Superseded by newer block template");
        }

        // Reset round if height has advanced
        {
            let mut h_guard = self.round_height.write();
            if *h_guard != template.height {
                *h_guard = template.height;
                self.shares.write().clear();
                self.seen_shares.write().clear();
            }
        }

        // Construct miner's personal coinbase note
        let coinbase_note = onuros_protocol::Note::new(
            miner_address,
            template.coinbase_reward,
            blinding,
        );

        let header = BlockHeader {
            previous_hash: template.previous_hash,
            height: template.height,
            timestamp: template.timestamp,
            state_root: post_state_root,
            transactions_count: u32::try_from(template.public_inputs.len())
                .map_err(|_| "Too many transactions in pool share template")?,
            aggregate_proof_hash: template.aggregate_proof_hash,
            coinbase_commitment: coinbase_note.commitment(),
            target_bits: template.target_bits,
            nonce,
        };

        // Verify work before reserving its identity. Otherwise an invalid submission
        // can poison a nonce and prevent a miner from later submitting valid work.
        if !check_share_pow(&header, POOL_SHARE_TARGET_BITS) {
            return Err("Share rejected: Proof of work does not meet minimum pool share difficulty");
        }

        // The header hash, not the nonce alone, identifies a share: different miners
        // legitimately produce different headers with the same nonce.
        // Keep the replay set bounded with the PPLNS share window.
        let header_hash = header.hash();
        {
            let mut shares_guard = self.shares.write();
            let mut seen_guard = self.seen_shares.write();
            if !seen_guard.insert(header_hash) {
                return Err("Duplicate share rejected");
            }
            if shares_guard.len() >= MAX_POOL_ROUND_SHARES {
                let evicted = shares_guard.remove(0);
                seen_guard.remove(&evicted.header_hash);
            }
            shares_guard.push(MinerShare {
                miner_address,
                nonce,
                blinding,
                header_hash,
            });
        }

        // Check if this share also satisfies the full network consensus target!
        if check_pow(&header) {
            let all_shares = self.shares.read().clone();
            let total_shares = all_shares.len().max(1);

            let mut counts: std::collections::HashMap<mayo_core::MayoAddress, usize> = std::collections::HashMap::new();
            for s in &all_shares {
                *counts.entry(s.miner_address).or_insert(0) += 1;
            }

            let mut payout_distribution = Vec::new();
            for (addr, count) in counts {
                let share_fraction = (count as u128 * template.coinbase_reward as u128) / (total_shares as u128);
                let reward_amount = share_fraction as u64;
                let payout_note = onuros_protocol::Note::new(addr, reward_amount, blinding);
                payout_distribution.push((addr, reward_amount, payout_note));
            }

            // Reset round state
            self.shares.write().clear();
            self.seen_shares.write().clear();

            let solved_block = Block {
                header,
                public_inputs: template.public_inputs.clone(),
                aggregate_proof: template.aggregate_proof.clone(),
            };

            return Ok(ShareResult::BlockSolved {
                block: Box::new(solved_block),
                payout_distribution,
            });
        }

        let round_shares = self.shares.read().len();
        let miner_shares = self
            .shares
            .read()
            .iter()
            .filter(|s| s.miner_address == miner_address)
            .count();

        Ok(ShareResult::ShareAccepted {
            round_shares,
            miner_shares,
        })
    }

    /// Fetches live telemetry statistics for the mini-pool.
    pub fn get_pool_stats(&self) -> (usize, usize, u32) {
        let shares = self.shares.read();
        let mut unique_miners = std::collections::HashSet::new();
        for s in shares.iter() {
            unique_miners.insert(s.miner_address);
        }
        (unique_miners.len(), shares.len(), POOL_SHARE_TARGET_BITS)
    }

    /// Returns the number of active shares collected in the current round.
    pub fn get_round_shares_count(&self) -> usize {
        self.shares.read().len()
    }

    /// Resolves the mini-pool round, calculating proportional PPLNS distributions for all contributing miners.
    pub fn resolve_round_distribution(
        &self,
        coinbase_reward: u64,
        blinding: [u8; 32],
    ) -> Vec<(mayo_core::MayoAddress, u64, onuros_protocol::Note)> {
        let all_shares = self.shares.read().clone();
        if all_shares.is_empty() {
            return Vec::new();
        }

        let total_shares = all_shares.len() as u128;
        let mut counts: std::collections::HashMap<mayo_core::MayoAddress, usize> = std::collections::HashMap::new();
        for s in &all_shares {
            *counts.entry(s.miner_address).or_insert(0) += 1;
        }

        let mut distribution = Vec::new();
        for (addr, count) in counts {
            let fraction = (count as u128 * coinbase_reward as u128) / total_shares;
            let amount = fraction as u64;
            let note = onuros_protocol::Note::new(addr, amount, blinding);
            distribution.push((addr, amount, note));
        }

        self.shares.write().clear();
        self.seen_shares.write().clear();
        distribution
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use mayo_core::MayoAddress;
    use onuros_protocol::Note;

    #[test]
    fn test_template_staleness_and_solution_submission() {
        let mgr = TemplateManager::new();

        let coinbase_addr = MayoAddress([0x11; 32]);
        let note = Note::new(coinbase_addr, 50_000_000_000, [0x01; 32]);

        let template1 = BlockTemplate {
            height: 1,
            previous_hash: [0; 32],
            timestamp: 1000,
            target_bits: 0x207fffff, // Easy PoW
            state_root: [1; 32],
            public_inputs: Vec::new(),
            aggregate_proof: vec![0xFF],
            aggregate_proof_hash: [2; 32],
            coinbase_reward: 50_000_000_000,
            shielded_coinbase_note: note.clone(),
        };

        mgr.update_template(template1.clone());
        let (ver1, active_t1) = mgr.get_active_work().expect("work 1");
        assert_eq!(ver1, 1);

        // Solve template 1
        let solved_block = active_t1.mine_solution([1; 32], 0, 10_000).expect("mine 1");
        let submitted = mgr.submit_solution(ver1, solved_block.header.nonce, note.clone(), [1; 32]);
        assert!(submitted.is_ok());

        // Update to template 2 (e.g. Block 1 arrived)
        let template2 = BlockTemplate {
            height: 2,
            previous_hash: solved_block.header.hash(),
            timestamp: 1010,
            target_bits: 0x207fffff,
            state_root: [3; 32],
            public_inputs: Vec::new(),
            aggregate_proof: vec![0xFF],
            aggregate_proof_hash: [4; 32],
            coinbase_reward: 50_000_000_000,
            shielded_coinbase_note: note.clone(),
        };
        mgr.update_template(template2);

        // Submitting solution for stale version 1 must now be rejected
        let stale_sub = mgr.submit_solution(ver1, solved_block.header.nonce, note, [1; 32]);
        assert!(stale_sub.is_err(), "Stale template submission MUST be rejected");
    }

    #[test]
    fn committed_template_is_retired_only_when_version_matches() {
        let manager = TemplateManager::new();
        let note = Note::new(MayoAddress([1; 32]), 1, [2; 32]);
        let template = BlockTemplate {
            height: 1,
            previous_hash: [0; 32],
            timestamp: 1,
            target_bits: 0x207fffff,
            state_root: [0; 32],
            public_inputs: Vec::new(),
            aggregate_proof: Vec::new(),
            aggregate_proof_hash: [0; 32],
            coinbase_reward: 1,
            shielded_coinbase_note: note,
        };

        manager.update_template(template);
        let (version, _) = manager.get_active_work().expect("active work");
        assert!(!manager.clear_active_work(version + 1));
        assert!(manager.get_active_work().is_some());
        assert!(manager.clear_active_work(version));
        assert!(manager.get_active_work().is_none());
    }

    #[test]
    fn test_mini_pool_share_submission_and_multi_coinbase_distribution() {
        let tm = std::sync::Arc::new(TemplateManager::new());
        let pool = MiniPoolCoordinator::new(tm.clone());

        let miner_a = MayoAddress([0xAA; 32]);
        let blinding = [0x12; 32];

        let note = Note::new(miner_a, 50_000_000_000, blinding);
        let template = BlockTemplate {
            height: 100,
            previous_hash: [0x55; 32],
            timestamp: 1700000000,
            target_bits: 0x1f07ffff,
            state_root: [0x11; 32],
            public_inputs: Vec::new(),
            aggregate_proof: vec![0xEE],
            aggregate_proof_hash: [0x22; 32],
            coinbase_reward: 50_000_000_000,
            shielded_coinbase_note: note,
        };

        tm.update_template(template);
        let (ver, _) = tm.get_active_work().expect("work");

        let mut nonce_a = 1u64;
        let share_target = crate::mining::bits_to_target(POOL_SHARE_TARGET_BITS);
        loop {
            let dummy_note = Note::new(miner_a, 50_000_000_000, blinding);
            let h = BlockHeader {
                previous_hash: [0x55; 32],
                height: 100,
                timestamp: 1700000000,
                state_root: [0x11; 32],
                transactions_count: 0,
                aggregate_proof_hash: [0x22; 32],
                coinbase_commitment: dummy_note.commitment(),
                target_bits: 0x1f07ffff,
                nonce: nonce_a,
            };
            if h.hash() <= share_target {
                break;
            }
            nonce_a += 1;
        }

        let res_a = pool.submit_share(ver, nonce_a, miner_a, blinding, [0x11; 32]).expect("share A");
        match res_a {
            ShareResult::ShareAccepted { round_shares, miner_shares } => {
                assert_eq!(round_shares, 1);
                assert_eq!(miner_shares, 1);
                let (active_miners, total_shares, _) = pool.get_pool_stats();
                assert!(active_miners >= 1);
                assert!(total_shares >= 1);
            }
            ShareResult::BlockSolved { payout_distribution, .. } => {
                assert!(!payout_distribution.is_empty());
                assert_eq!(payout_distribution[0].0, miner_a);
            }
        }
    }
    #[test]
    fn invalid_compact_share_target_is_rejected() {
        let header = BlockHeader {
            previous_hash: [0; 32],
            height: 1,
            timestamp: 1_700_000_000,
            state_root: [0; 32],
            transactions_count: 0,
            aggregate_proof_hash: [0; 32],
            coinbase_commitment: [0; 32],
            target_bits: 0x207fffff,
            nonce: 0,
        };
        assert!(!check_share_pow(&header, 0x2100ffff));
        assert!(!check_share_pow(&header, 0));
    }

    #[test]
    fn template_version_exhaustion_invalidates_active_work() {
        let manager = TemplateManager::new();
        *manager.current_version.write() = u64::MAX;
        let note = Note::new(MayoAddress([1; 32]), 1, [2; 32]);
        manager.update_template(BlockTemplate {
            height: 1,
            previous_hash: [0; 32],
            timestamp: 1,
            target_bits: 0x207fffff,
            state_root: [0; 32],
            public_inputs: Vec::new(),
            aggregate_proof: Vec::new(),
            aggregate_proof_hash: [0; 32],
            coinbase_reward: 1,
            shielded_coinbase_note: note,
        });
        assert!(manager.get_active_work().is_none());
    }

}

