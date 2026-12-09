//! Shielded Transaction Mempool with Double-Spend Protection

use parking_lot::RwLock;
use std::collections::{HashMap, HashSet};
use wormhole_protocol::WormholeTransaction;

/// In-memory mempool tracking pending Wormhole transactions and reserved nullifiers.
pub struct Mempool {
    pending: RwLock<HashMap<[u8; 32], WormholeTransaction>>,
    spent_nullifiers: RwLock<HashSet<[u8; 32]>>,
}

impl Default for Mempool {
    fn default() -> Self {
        Self::new()
    }
}

impl Mempool {
    pub fn new() -> Self {
        Self {
            pending: RwLock::new(HashMap::new()),
            spent_nullifiers: RwLock::new(HashSet::new()),
        }
    }

    /// Submits a new verified Wormhole transaction into the mempool.
    /// Rejects duplicate nullifiers instantly.
    pub fn submit(&self, tx: WormholeTransaction) -> Result<(), &'static str> {
        // 1. Verify semantic validity
        tx.verify_integrity()?;

        let nullifier = tx.public_inputs.nullifier;
        let mut nullifiers = self.spent_nullifiers.write();

        // 2. Reject double-spend attempt
        if nullifiers.contains(&nullifier) {
            return Err("Double spend rejected: Nullifier already reserved in mempool");
        }

        // 3. Insert and reserve
        nullifiers.insert(nullifier);
        let tx_hash = tx.public_inputs.signing_digest();
        self.pending.write().insert(tx_hash, tx);

        Ok(())
    }

    /// Fetches a batch of up to `max_count` transactions for block aggregation.
    pub fn drain_batch(&self, max_count: usize) -> Vec<WormholeTransaction> {
        let mut pending = self.pending.write();
        let mut batch = Vec::with_capacity(max_count);
        let keys: Vec<[u8; 32]> = pending.keys().take(max_count).cloned().collect();

        for key in keys {
            if let Some(tx) = pending.remove(&key) {
                batch.push(tx);
            }
        }
        batch
    }

    pub fn len(&self) -> usize {
        self.pending.read().len()
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }
}
