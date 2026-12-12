//! Decoupled Mining Work Protocol & Template Staleness Manager

use crate::block::{Block, BlockHeader};
use crate::mining::{check_pow, BlockTemplate};
use parking_lot::RwLock;

/// Manages active mining templates, versioning, and staleness detection for miners.
pub struct TemplateManager {
    active_template: RwLock<Option<(u64, BlockTemplate)>>, // (version, template)
    current_version: RwLock<u64>,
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
        }
    }

    /// Publishes a newly assembled template from provers and increments version.
    pub fn update_template(&self, template: BlockTemplate) {
        let mut ver = self.current_version.write();
        *ver += 1;
        let version = *ver;
        *self.active_template.write() = Some((version, template));
    }

    /// Fetches the latest work template for miners.
    pub fn get_active_work(&self) -> Option<(u64, BlockTemplate)> {
        self.active_template.read().clone()
    }

    /// Validates and commits a miner's PoW solution.
    /// Rejects stale solutions if a newer template or block has been published.
    pub fn submit_solution(&self, version: u64, nonce: u64, miner_coinbase_note: wormhole_protocol::Note) -> Result<Block, &'static str> {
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
        let header = BlockHeader {
            previous_hash: template.previous_hash,
            height: template.height,
            timestamp: template.timestamp,
            state_root: template.state_root,
            transactions_count: template.public_inputs.len() as u32,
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

#[cfg(test)]
mod tests {
    use super::*;
    use mayo_core::MayoAddress;
    use wormhole_protocol::Note;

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
        let solved_block = active_t1.mine_solution(0, 10_000).expect("mine 1");
        let submitted = mgr.submit_solution(ver1, solved_block.header.nonce, note.clone());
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
        let stale_sub = mgr.submit_solution(ver1, solved_block.header.nonce, note);
        assert!(stale_sub.is_err(), "Stale template submission MUST be rejected");
    }
}
