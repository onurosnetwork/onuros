//! Background Mempool & Block Assembler Engine

use crate::circuit_prover::CircuitProver;
use crate::types::{BlockResponse, WsNotification};
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};
use tokio::sync::broadcast;
use onuros_node::{Block, BlockHeader, Mempool};
use onuros_storage::WormholeStore;

/// Service that coordinates transaction pooling, circuit assembly, and block commitment.
pub struct BlockAssemblerService {
    pub store: WormholeStore,
    pub mempool: Arc<Mempool>,
    pub ws_sender: broadcast::Sender<WsNotification>,
}

impl BlockAssemblerService {
    pub fn new(
        store: WormholeStore,
        mempool: Arc<Mempool>,
        ws_sender: broadcast::Sender<WsNotification>,
    ) -> Self {
        Self {
            store,
            mempool,
            ws_sender,
        }
    }

    /// Filters transactions against canonical nullifier state. If storage becomes
    /// unavailable mid-scan, restore every transaction not proven spent.
    fn collect_unspent_transactions(
        &self,
        candidate_txs: Vec<onuros_protocol::WormholeTransaction>,
    ) -> Result<Vec<onuros_protocol::WormholeTransaction>, String> {
        let mut remaining = candidate_txs.into_iter();
        let mut valid_txs = Vec::new();

        while let Some(tx) = remaining.next() {
            match self.store.is_nullifier_spent(&tx.public_inputs.nullifier) {
                Ok(true) => {
                    // Already-spent transactions are intentionally discarded.
                }
                Ok(false) => valid_txs.push(tx),
                Err(error) => {
                    self.mempool.reinsert_orphaned(tx);
                    for pending in valid_txs {
                        self.mempool.reinsert_orphaned(pending);
                    }
                    for pending in remaining {
                        self.mempool.reinsert_orphaned(pending);
                    }
                    return Err(format!("Storage query failed: {error}"));
                }
            }
        }

        Ok(valid_txs)
    }

    /// Assembles a pending batch of transactions (or a heartbeat block) into a new canonical block and commits to disk.
    pub fn produce_block(&self, max_batch_size: usize) -> Result<Option<Block>, String> {
        let candidate_txs = self.mempool.drain_batch(max_batch_size);
        let valid_txs = self.collect_unspent_transactions(candidate_txs)?;

        let tip = self.store.get_chain_tip().map_err(|e| e.to_string())?;
        let (current_height, previous_hash) = tip.unwrap_or((0, [0u8; 32]));
        let next_height = current_height + 1;

        let timestamp = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs();

        // 2. Invoke Plonky3 STARK circuit proof assembly
        let aggregate_proof = match CircuitProver::assemble_aggregate_stark_proof(next_height, &valid_txs) {
            Ok(proof) => proof,
            Err(error) => {
                // Proof generation is fail-closed. Preserve valid transactions
                // in the mempool so an unavailable prover does not destroy them.
                for tx in valid_txs {
                    self.mempool.reinsert_orphaned(tx);
                }
                return Err(format!("Circuit proof generation error: {error}"));
            }
        };

        let mut proof_hasher = blake3::Hasher::new();
        proof_hasher.update(&aggregate_proof);
        let aggregate_proof_hash = *proof_hasher.finalize().as_bytes();

        let public_inputs: Vec<_> = valid_txs.iter().map(|tx| tx.public_inputs).collect();

        // 3. Assemble block header with DAA target bits
        let current_state_root = self.store.get_state_root().map_err(|e| e.to_string())?;
        let recent_headers = self
            .store
            .get_recent_headers(onuros_node::DAA_WINDOW + 2)
            .unwrap_or_default();
        let target_bits = onuros_node::calculate_next_target_bits(&recent_headers);

        let header = BlockHeader {
            previous_hash,
            height: next_height,
            timestamp,
            state_root: current_state_root,
            transactions_count: public_inputs.len() as u32,
            aggregate_proof_hash,
            coinbase_commitment: [0u8; 32],
            target_bits,
            nonce: 0,
        };

        let block = Block {
            header,
            public_inputs,
            aggregate_proof,
        };

        // 4. Commit to disk storage (atomic ACID write)
        self.store
            .commit_block(&block)
            .map_err(|e| format!("Failed to commit block to storage: {e}"))?;

        // 5. Broadcast to WebSocket subscribers
        let block_dto = BlockResponse::from(&block);
        let _ = self.ws_sender.send(WsNotification::NewBlock(block_dto));

        Ok(Some(block))
    }

    /// Pulls transactions from mempool and generates a PoW BlockTemplate for miners.
    pub fn produce_template(&self, max_txs: usize) -> Result<Option<onuros_node::BlockTemplate>, String> {
        let txs = self.mempool.drain_batch(max_txs);
        let valid_txs = self.collect_unspent_transactions(txs)?;

        let tip = self.store.get_chain_tip().map_err(|e| e.to_string())?;
        let (current_height, previous_hash) = tip.unwrap_or((0, [0u8; 32]));
        let next_height = current_height + 1;

        let timestamp = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs();

        let aggregate_proof = match CircuitProver::assemble_aggregate_stark_proof(next_height, &valid_txs) {
            Ok(proof) => proof,
            Err(error) => {
                // Keep valid transactions available while the production prover is disabled.
                for tx in valid_txs {
                    self.mempool.reinsert_orphaned(tx);
                }
                return Err(format!("Circuit proof generation error: {error}"));
            }
        };

        let mut proof_hasher = blake3::Hasher::new();
        proof_hasher.update(&aggregate_proof);
        let aggregate_proof_hash = *proof_hasher.finalize().as_bytes();

        let public_inputs: Vec<_> = valid_txs.iter().map(|tx| tx.public_inputs).collect();
        let current_state_root = self.store.get_state_root().map_err(|e| e.to_string())?;

        let recent_headers = self
            .store
            .get_recent_headers(onuros_node::DAA_WINDOW + 2)
            .unwrap_or_default();
        let target_bits = onuros_node::calculate_next_target_bits(&recent_headers);

        let total_fees: u64 = valid_txs.iter().map(|tx| tx.public_inputs.fee).sum();
        let block_reward = onuros_node::calculate_block_reward(next_height)
            .saturating_add(total_fees);

        Ok(Some(onuros_node::BlockTemplate {
            height: next_height,
            previous_hash,
            timestamp,
            target_bits,
            state_root: current_state_root,
            public_inputs,
            aggregate_proof,
            aggregate_proof_hash,
            coinbase_reward: block_reward,
            shielded_coinbase_note: onuros_protocol::Note::new(
                mayo_core::MayoAddress([0; 32]), // Dummy owner
                block_reward,
                [0; 32], // Dummy blinding
            ),
        }))
    }
}


#[cfg(test)]
mod tests {
    use super::*;
    use mayo_core::MayoKeyPair;
    use onuros_node::Mempool;
    use onuros_protocol::{IncrementalMerkleTree, Note, WormholeTransaction, MINIMUM_TX_FEE};

    #[test]
    fn template_prover_failure_preserves_mempool_transactions() {
        let mut rng = rand::rng();
        let sender = MayoKeyPair::generate(&mut rng).expect("sender keypair");
        let recipient = MayoKeyPair::generate(&mut rng).expect("recipient keypair");
        let mut tree = IncrementalMerkleTree::new();
        let input = Note::new(sender.public_key.address(), 500_000, [0x31; 32]);
        let leaf = tree.append(input.commitment());
        let anchor = tree.root();
        let proof = tree.prove(leaf).expect("membership proof");
        let output = Note::new(recipient.public_key.address(), 400_000, [0x32; 32]);
        let tx = WormholeTransaction::create(
            &sender,
            [0x33; 32],
            input,
            proof,
            anchor,
            output,
            MINIMUM_TX_FEE,
            &mut rng,
        )
        .expect("valid transaction");

        let dir = tempfile::tempdir().expect("tempdir");
        let store = WormholeStore::open(dir.path().join("template-fail.redb")).expect("store");
        let mempool = Arc::new(Mempool::new());
        mempool.submit(tx).expect("mempool admission");
        let (ws_sender, _) = broadcast::channel(8);
        let assembler = BlockAssemblerService::new(store, mempool.clone(), ws_sender);

        let result = assembler.produce_template(1);
        assert!(result.is_err(), "template creation must fail closed without a real prover");
        assert_eq!(mempool.size(), 1, "template failure must not lose admitted transactions");
    }
}
