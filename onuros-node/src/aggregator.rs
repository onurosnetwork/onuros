//! Wormhole Block Aggregation & State Transition Engine

use crate::block::{Block, BlockHeader};
use crate::mempool::Mempool;
use std::collections::HashSet;
use onuros_protocol::{IncrementalMerkleTree, WormholeTransaction};

/// Simulation/test aggregator for batching legacy single-input transactions.
///
/// This type is not a consensus block assembler: it does not validate transaction
/// proofs, PoW, difficulty, timestamps, rewards, or canonical state-transition rules.
/// Its output contains placeholder proof bytes and must never be admitted to a chain.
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

    /// Simulates batching transactions from the mempool into a placeholder block.
    ///
    /// The returned block is test/benchmark data only and is not consensus-valid.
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
                // A failed build must not silently discard transactions drained
                // from the mempool. Re-admission re-runs all transaction checks.
                for tx in transactions {
                    mempool.reinsert_orphaned(tx);
                }
                Err(error)
            }
        }
    }

    /// Builds a simulated placeholder block from transactions that pass local integrity checks.
    ///
    /// This is not canonical consensus construction: the aggregate proof is fabricated,
    /// the coinbase commitment is zero, and consensus/PoW/DAA/reward checks are absent.
    pub fn build_block_from_transactions(
        &mut self,
        transactions: &[WormholeTransaction],
        timestamp: u64,
    ) -> Result<Block, &'static str> {
        if transactions.is_empty() {
            return Err("Cannot aggregate empty block");
        }
        const MAX_AGGREGATED_TRANSACTIONS: usize = 50_000;
        if transactions.len() > MAX_AGGREGATED_TRANSACTIONS {
            return Err("Block transaction count exceeds protocol maximum");
        }
        let transaction_count = u32::try_from(transactions.len())
            .map_err(|_| "Block transaction count exceeds u32")?;
        let expected_anchor = self.state_tree.root();
        let next_height = self.current_height
            .checked_add(1)
            .ok_or("Block height overflow")?;
        let mut public_inputs = Vec::with_capacity(transactions.len());
        let mut batch_nullifiers = HashSet::new();

        // Validate every transaction before mutating aggregator state. This public
        // builder must not rely on prior mempool admission.
        for tx in transactions {
            tx.verify_integrity()?;
            if tx.public_inputs.anchor != expected_anchor {
                return Err("Transaction anchor does not match current block pre-state root");
            }
            let nf = tx.public_inputs.nullifier;

            // Reject intra-batch duplicate nullifiers
            if !batch_nullifiers.insert(nf) {
                return Err("Intra-batch double-spend rejected: Duplicate nullifier in same block");
            }

            // Reject historically spent nullifiers
            if self.spent_nullifiers.contains(&nf) {
                return Err("Historical double-spend rejected: Nullifier already spent");
            }

            public_inputs.push(tx.public_inputs);
        }

        // 2. Commit state transitions: apply output commitments to state tree
        for tx in transactions {
            self.spent_nullifiers.insert(tx.public_inputs.nullifier);
            self.state_tree.append(tx.public_inputs.output_commitment);
        }

        let new_state_root = self.state_tree.root();
        self.current_height = next_height;

        // 3. Generate aggregate proof frame
        let mut proof_hasher = blake3::Hasher::new();
        proof_hasher.update(b"ONRS_AGGREGATE_STARK_KOALABEAR_V1");
        proof_hasher.update(&self.current_height.to_le_bytes());
        for pi in &public_inputs {
            proof_hasher.update(&pi.to_bytes());
        }
        let aggregate_proof_hash = *proof_hasher.finalize().as_bytes();

        // Simulated compact recursive STARK proof bytes for KoalaBear (e.g. ~150 KB)
        // In full pipeline, generated by Plonky3 outer recursion circuit
        let aggregate_proof = vec![0xAB; 150_000];

        // 4. Construct block header
        let header = BlockHeader {
            previous_hash: self.previous_block_hash,
            height: self.current_height,
            timestamp,
            state_root: new_state_root,
            transactions_count: transaction_count,
            aggregate_proof_hash,
            coinbase_commitment: [0u8; 32], // Zero for non-mined mock blocks
            target_bits: crate::mining::INITIAL_TARGET_BITS,
            nonce: 0,
        };

        // Compute block hash for next chaining
        self.previous_block_hash = header.hash();

        Ok(Block {
            header,
            public_inputs,
            aggregate_proof,
        })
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

        // 3. Mempool submission
        let mempool = Mempool::new();
        mempool.submit(tx.clone()).expect("mempool submit");

        // 4. Block aggregation
        let mut aggregator = BlockAggregator::new(tree);
        let block = aggregator.aggregate_block(&mempool, 10, 1700000000).expect("aggregate");

        assert_eq!(block.header.height, 1);
        assert_eq!(block.header.transactions_count, 1);
        assert_eq!(block.public_inputs.len(), 1);

        // Block size should be ~150 KB proof + 112B tx + 116B header
        let size = block.size_bytes();
        assert!(size < 160_000, "Block size should be compact: got {size}");
    }

    #[test]
    fn invalid_transaction_is_rejected_before_aggregator_state_changes() {
        let mut rng = rand::rng();
        let mut tree = IncrementalMerkleTree::new();
        let sender = MayoKeyPair::generate(&mut rng).expect("sender");
        let recipient = MayoKeyPair::generate(&mut rng).expect("recipient");
        let input = Note::new(sender.public_key.address(), 500_000, [0x11; 32]);
        let leaf = tree.append(input.commitment());
        let anchor = tree.root();
        let proof = tree.prove(leaf).expect("proof");
        let output = Note::new(recipient.public_key.address(), 400_000, [0x22; 32]);
        let mut tx = WormholeTransaction::create(
            &sender, [0x33; 32], input, proof, anchor, output,
            onuros_protocol::MINIMUM_TX_FEE, &mut rng,
        ).expect("transaction");
        tx.output_note.value += 1;

        let mut aggregator = BlockAggregator::new(tree);
        let root_before = aggregator.state_root();
        assert!(aggregator.build_block_from_transactions(&[tx], 1_700_000_001).is_err());
        assert_eq!(aggregator.current_height(), 0);
        assert_eq!(aggregator.state_root(), root_before);
    }

    #[test]
    fn transaction_with_noncanonical_anchor_is_rejected() {
        let mut rng = rand::rng();
        let mut tree = IncrementalMerkleTree::new();
        let sender = MayoKeyPair::generate(&mut rng).expect("sender");
        let recipient = MayoKeyPair::generate(&mut rng).expect("recipient");
        let input = Note::new(sender.public_key.address(), 500_000, [0x41; 32]);
        let leaf = tree.append(input.commitment());
        let anchor = tree.root();
        let proof = tree.prove(leaf).expect("proof");
        let output = Note::new(recipient.public_key.address(), 400_000, [0x42; 32]);
        let mut tx = WormholeTransaction::create(
            &sender, [0x43; 32], input, proof, anchor, output,
            onuros_protocol::MINIMUM_TX_FEE, &mut rng,
        ).expect("transaction");
        tx.public_inputs.anchor[0] ^= 1;

        let mut aggregator = BlockAggregator::new(tree);
        let root_before = aggregator.state_root();
        assert!(aggregator.build_block_from_transactions(&[tx], 1_700_000_002).is_err());
        assert_eq!(aggregator.current_height(), 0);
        assert_eq!(aggregator.state_root(), root_before);
    }
}

