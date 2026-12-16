//! Fail-closed block aggregation boundary.
//!
//! The previous implementation emitted a fixed 150 KB buffer of 0xAB bytes
//! and labeled its hash as an aggregate STARK proof. That is not a proof and
//! must never be admitted to consensus or advertised as a valid block.

use crate::block::Block;
use crate::mempool::Mempool;
use onuros_protocol::IncrementalMerkleTree;

/// Block production is unavailable until a genuine aggregate proof prover and
/// a matching independent verifier are implemented and activated.
pub struct BlockAggregator {
    current_height: u64,
    state_tree: IncrementalMerkleTree,
}

impl BlockAggregator {
    pub fn new(initial_tree: IncrementalMerkleTree) -> Self {
        Self {
            current_height: 0,
            state_tree: initial_tree,
        }
    }

    pub fn state_root(&self) -> [u8; 32] {
        self.state_tree.root()
    }

    pub fn current_height(&self) -> u64 {
        self.current_height
    }

    /// Refuses block production rather than emitting unauthenticated proof bytes.
    pub fn aggregate_block(
        &mut self,
        _mempool: &Mempool,
        _max_batch_size: usize,
        _timestamp: u64,
    ) -> Result<Block, &'static str> {
        Err("block production is disabled: no sound aggregate STARK prover and verifier are configured")
    }

    /// Refuses direct block assembly until the complete validation/proving pipeline exists.
    pub fn build_block_from_transactions(
        &mut self,
        _transactions: &[onuros_protocol::WormholeTransaction],
        _timestamp: u64,
    ) -> Result<Block, &'static str> {
        Err("block assembly is disabled: no sound aggregate STARK prover and verifier are configured")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn block_production_fails_closed_without_a_real_prover() {
        let mut aggregator = BlockAggregator::new(IncrementalMerkleTree::new());
        let mempool = Mempool::new();

        assert!(aggregator
            .aggregate_block(&mempool, 10, 1_700_000_000)
            .is_err());
        assert!(aggregator
            .build_block_from_transactions(&[], 1_700_000_000)
            .is_err());
        assert_eq!(aggregator.current_height(), 0);
        assert_eq!(aggregator.state_root(), IncrementalMerkleTree::new().root());
    }
}
