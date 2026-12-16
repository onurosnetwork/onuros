//! Wormhole Block Aggregation & State Transition Engine

use crate::block::Block;
use crate::mempool::Mempool;
use std::collections::HashSet;
use onuros_protocol::{IncrementalMerkleTree, WormholeTransaction};

/// Aggregator responsible for batching Wormhole transactions into canonical blocks.
pub struct BlockAggregator {
    current_height: u64,
    previous_block_hash: [u8; 32],
    state_tree: IncrementalMerkleTree,
    spent_nullifiers: HashSet<[u8; 32]>,
}

impl BlockAggregator {
    pub fn new(initial_tree: IncrementalMerkleTree) -> Self {
        Self {
            current_height: 0,
            previous_block_hash: [0u8; 32],
            state_tree: initial_tree,
            spent_nullifiers: HashSet::new(),
        }
    }

    pub fn state_root(&self) -> [u8; 32] {
        self.state_tree.root()
    }

    pub fn current_height(&self) -> u64 {
        self.current_height
    }

    /// Aggregates a batch of transactions from the mempool into a new block.
    pub fn aggregate_block(
        &mut self,
        mempool: &Mempool,
        max_batch_size: usize,
        timestamp: u64,
    ) -> Result<Block, &'static str> {
        let transactions = mempool.drain_batch(max_batch_size);
        if transactions.is_empty() {
            return Err("Cannot aggregate empty block: No pending transactions in mempool");
        }

        match self.build_block_from_transactions(&transactions, timestamp) {
            Ok(block) => Ok(block),
            Err(error) => {
                // A failed proof/build must not silently discard drained transactions.
                for tx in transactions {
                    mempool.reinsert_orphaned(tx);
                }
                Err(error)
            }
        }
    }

    /// Builds a canonical block directly from a vector of validated transactions.
    ///
    /// Block production is deliberately disabled until a genuine aggregate STARK
    /// prover and verifier are integrated. Never fabricate proof bytes or mutate
    /// canonical state while the required proof system is unavailable.
    pub fn build_block_from_transactions(
        &mut self,
        _transactions: &[WormholeTransaction],
        _timestamp: u64,
    ) -> Result<Block, &'static str> {
        Err("Block production is disabled: genuine aggregate STARK proving and verification are unavailable")
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use mayo_core::MayoKeyPair;
    use onuros_protocol::Note;

    #[test]
    fn test_block_aggregation_pipeline() {
        let mut rng = rand::rng();
        let mut tree = IncrementalMerkleTree::new();

        // 1. Setup accounts and initial notes
        let sender = MayoKeyPair::generate(&mut rng).expect("sender");
        let recipient = MayoKeyPair::generate(&mut rng).expect("recipient");

        let initial_note = Note::new(sender.public_key.address(), 500_000, [0x01; 32]);
        let leaf_idx = tree.append(initial_note.commitment());
        let anchor = tree.root();
        let proof = tree.prove(leaf_idx).expect("proof");

        // 2. Build transaction
        let fee = onuros_protocol::MINIMUM_TX_FEE;
        let out_note = Note::new(recipient.public_key.address(), 400_000, [0x02; 32]);
        let tx = WormholeTransaction::create(
            &sender,
            [0x11; 32],
            initial_note,
            proof,
            anchor,
            out_note,
            fee,
            &mut rng,
        )
        .expect("tx");

        // Direct block construction must re-verify transactions instead of
        // trusting that every caller used the mempool first.
        let mut tampered_tx = tx.clone();
        tampered_tx.output_note.value += 1;
        let mut bypassed_mempool_aggregator = BlockAggregator::new(IncrementalMerkleTree::new());
        let untouched_root = bypassed_mempool_aggregator.state_root();
        assert!(bypassed_mempool_aggregator
            .build_block_from_transactions(&[tampered_tx], 1_700_000_000)
            .is_err());
        assert_eq!(bypassed_mempool_aggregator.current_height(), 0);
        assert_eq!(bypassed_mempool_aggregator.state_root(), untouched_root);

        // 3. Mempool submission
        let mempool = Mempool::new();
        mempool.submit(tx.clone()).expect("mempool submit");

        // 4. Block production must fail closed until a real aggregate STARK exists.
        let mut aggregator = BlockAggregator::new(tree);
        let initial_root = aggregator.state_root();
        let error = aggregator
            .aggregate_block(&mempool, 10, 1_700_000_000)
            .expect_err("placeholder proof bytes must never produce a block");
        assert!(error.contains("genuine aggregate STARK"));
        assert_eq!(aggregator.current_height(), 0);
        assert_eq!(aggregator.state_root(), initial_root);
        assert_eq!(mempool.size(), 1, "failed block production must restore drained transactions");
    }
}

