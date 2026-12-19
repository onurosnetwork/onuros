//! Wormhole Block Aggregation & State Transition Engine

use crate::block::Block;
use crate::mempool::Mempool;
use onuros_protocol::{IncrementalMerkleTree, WormholeTransaction};

/// Aggregator responsible for batching Wormhole transactions into canonical blocks.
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

    /// Aggregates a batch of transactions from the mempool into a new block.
    pub fn aggregate_block(
        &mut self,
        _mempool: &Mempool,
        _max_batch_size: usize,
        _timestamp: u64,
    ) -> Result<Block, &'static str> {
        // Block production is disabled until genuine aggregate STARK proving
        // and verification are integrated. Do not drain the mempool and then
        // attempt a best-effort restoration: concurrent submissions could take
        // a nullifier reservation while an admitted transaction is temporarily
        // absent, making reinsert_orphaned fail and silently losing that tx.
        Err("Block production is disabled: genuine aggregate STARK proving and verification are unavailable")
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
        assert_eq!(mempool.size(), 1, "disabled block production must leave the mempool untouched");
        assert!(mempool.fast_preflight_check(&[tx.public_inputs.nullifier], fee).is_err(),
            "the original nullifier reservation must remain active");
    }
}

