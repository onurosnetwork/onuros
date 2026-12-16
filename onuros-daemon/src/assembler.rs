//! Background Mempool & Block Assembler Engine

use crate::circuit_prover::CircuitProver;
use crate::types::WsNotification;
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};
use tokio::sync::broadcast;
use onuros_node::{Block, Mempool};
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

    /// Filters a speculative template snapshot against canonical nullifier state.
    /// A storage error aborts template creation; selected transactions remain in the
    /// mempool because template selection never releases their reservations.
    fn collect_unspent_transactions(
        &self,
        candidate_txs: Vec<onuros_protocol::WormholeTransaction>,
    ) -> Result<Vec<onuros_protocol::WormholeTransaction>, String> {
        let mut valid_txs = Vec::with_capacity(candidate_txs.len());
        let mut already_spent = Vec::new();

        for tx in candidate_txs {
            match self.store.is_nullifier_spent(&tx.public_inputs.nullifier) {
                Ok(true) => already_spent.push(tx.public_inputs.nullifier),
                Ok(false) => valid_txs.push(tx),
                Err(error) => return Err(format!("Storage query failed: {error}")),
            }
        }

        // Remove only transactions proven spent by canonical storage.
        self.mempool.remove_committed(&already_spent);
        Ok(valid_txs)
    }

    /// Direct block production is intentionally disabled. Blocks must be finalized
    /// through a miner-submitted template with a verified proof of work and a
    /// production block-proof verifier; this method has neither.
    pub fn produce_block(&self, _max_batch_size: usize) -> Result<Option<Block>, String> {
        Err("Direct block production is disabled: blocks must be finalized through validated mining work".to_string())
    }

    /// Builds a speculative mining template from a non-destructive mempool snapshot.
    /// Transactions remain reserved until the corresponding block is committed.
    pub fn produce_template(&self, max_txs: usize) -> Result<Option<onuros_node::BlockTemplate>, String> {
        let candidate_txs = self.mempool.select_batch(max_txs);
        let valid_txs = self.collect_unspent_transactions(candidate_txs)?;

        let template_result = (|| -> Result<onuros_node::BlockTemplate, String> {
            let tip = self.store.get_chain_tip().map_err(|e| e.to_string())?;
            let (current_height, previous_hash) = tip.unwrap_or((0, [0u8; 32]));
            let next_height = current_height
                .checked_add(1)
                .ok_or_else(|| "Block height overflow".to_string())?;

            let timestamp = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map_err(|e| format!("System clock is before UNIX epoch: {e}"))?
                .as_secs();

            let aggregate_proof = CircuitProver::assemble_aggregate_stark_proof(next_height, &valid_txs)
                .map_err(|error| format!("Circuit proof generation error: {error}"))?;

            let mut proof_hasher = blake3::Hasher::new();
            proof_hasher.update(&aggregate_proof);
            let aggregate_proof_hash = *proof_hasher.finalize().as_bytes();

            let public_inputs: Vec<_> = valid_txs.iter().map(|tx| tx.public_inputs).collect();
            let current_state_root = self.store.get_state_root().map_err(|e| e.to_string())?;

            let recent_headers = self
                .store
                .get_recent_headers(onuros_node::DAA_WINDOW + 2)
                .map_err(|e| format!("Difficulty history query failed: {e}"))?;
            let target_bits = onuros_node::calculate_next_target_bits(&recent_headers);
            if target_bits == 0 {
                return Err("Difficulty adjustment rejected malformed or insufficient header history".to_string());
            }

            let total_fees = valid_txs.iter().try_fold(0u64, |total, tx| {
                total.checked_add(tx.public_inputs.fee)
                    .ok_or_else(|| "Block fee total overflow".to_string())
            })?;
            let base_reward = onuros_node::calculate_block_reward(next_height);
            let block_reward = base_reward
                .checked_add(total_fees)
                .ok_or_else(|| "Block reward plus fees overflow".to_string())?;

            // Apply consensus timestamp rules before publishing work. Miners cannot
            // change this timestamp when submitting a nonce, so validating the
            // template here covers both RPC miners and the daemon's local solver.
            let coinbase_note = onuros_protocol::Note::new(
                mayo_core::MayoAddress([0; 32]),
                block_reward,
                [0; 32],
            );
            let candidate_header = onuros_node::BlockHeader {
                previous_hash,
                height: next_height,
                timestamp,
                state_root: current_state_root,
                transactions_count: u32::try_from(public_inputs.len())
                    .map_err(|_| "Too many transactions in mining template".to_string())?,
                aggregate_proof_hash,
                coinbase_commitment: coinbase_note.commitment(),
                target_bits,
                nonce: 0,
            };
            let validation_time = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map_err(|e| format!("System clock is before UNIX epoch: {e}"))?
                .as_secs();
            onuros_node::verify_timestamp_guards(
                &candidate_header,
                &recent_headers,
                validation_time,
            )
            .map_err(|error| format!("Block timestamp rejected by consensus rules: {error}"))?;

            Ok(onuros_node::BlockTemplate {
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
                    mayo_core::MayoAddress([0; 32]), // Placeholder owner; miner supplies the real owner.
                    block_reward,
                    [0; 32], // Placeholder blinding; miner supplies the real blinding.
                ),
            })
        })();

        template_result.map(Some)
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

        let direct_result = assembler.produce_block(1);
        assert!(direct_result.is_err(), "direct block commits must remain disabled");
        assert_eq!(mempool.size(), 1, "direct block rejection must preserve mempool transactions");
        assert!(assembler.store.get_chain_tip().expect("chain tip query").is_none());

        let result = assembler.produce_template(1);
        assert!(result.is_err(), "template creation must fail closed without a real prover");
        assert_eq!(mempool.size(), 1, "failed template creation must not lose admitted transactions");
        assert!(assembler.store.get_chain_tip().expect("chain tip query").is_none());
    }
}
