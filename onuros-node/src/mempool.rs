//! Shielded Transaction Mempool with Fast-Rejection Filters & Bounded Capacity

use parking_lot::RwLock;
use std::collections::{BTreeMap, HashMap, HashSet};
use onuros_protocol::WormholeTransaction;

pub const DEFAULT_MAX_MEMPOOL_CAPACITY: usize = 10_000;
pub const MIN_FEE_ATOMIC_ONRS: u64 = onuros_protocol::MINIMUM_TX_FEE; // 100,000 atomic units = 0.001 ONRS minimum anti-DDoS fee

/// Bounded in-memory mempool with fast pre-checks, fee-priority eviction, and nullifier reservation.
pub struct Mempool {
    pending: RwLock<HashMap<[u8; 32], WormholeTransaction>>,
    spent_nullifiers: RwLock<HashSet<[u8; 32]>>,
    by_fee: RwLock<BTreeMap<u64, Vec<[u8; 32]>>>,
    max_capacity: usize,
}

impl Default for Mempool {
    fn default() -> Self {
        Self::new_with_capacity(DEFAULT_MAX_MEMPOOL_CAPACITY)
    }
}

impl Mempool {
    pub fn new() -> Self {
        Self::new_with_capacity(DEFAULT_MAX_MEMPOOL_CAPACITY)
    }

    pub fn new_with_capacity(max_capacity: usize) -> Self {
        Self {
            pending: RwLock::new(HashMap::new()),
            spent_nullifiers: RwLock::new(HashSet::new()),
            by_fee: RwLock::new(BTreeMap::new()),
            max_capacity,
        }
    }

    /// Cheap O(1) preflight check executed BEFORE expensive MAYO-3 signature verification.
    pub fn fast_preflight_check(&self, nullifiers: &[[u8; 32]], fee: u64) -> Result<(), &'static str> {
        if self.max_capacity == 0 {
            return Err("Mempool capacity is zero");
        }
        if fee < MIN_FEE_ATOMIC_ONRS {
            return Err("Transaction fee below minimum network threshold");
        }

        let pending_nullifiers = self.spent_nullifiers.read();
        for nf in nullifiers {
            if pending_nullifiers.contains(nf) {
                return Err("Double spend rejected: Nullifier already reserved in mempool");
            }
        }

        let pending_len = self.pending.read().len();
        if pending_len >= self.max_capacity {
            // Check if fee is high enough to evict lowest fee transaction
            let fees = self.by_fee.read();
            if let Some((&lowest_fee, _)) = fees.iter().next() {
                if fee <= lowest_fee {
                    return Err("Mempool full: Fee too low for priority admission");
                }
            }
        }

        Ok(())
    }

    /// Cheap O(1) preflight check with consensus timelock validation.
    pub fn fast_preflight_check_with_timelock(
        &self,
        nullifiers: &[[u8; 32]],
        fee: u64,
        unlock_timestamp: u64,
        median_time_past: u64,
    ) -> Result<(), &'static str> {
        if unlock_timestamp > 0 && median_time_past < unlock_timestamp {
            return Err("Consensus timelock violation: Note cannot be spent before unlock_timestamp (MTP < unlock_timestamp)");
        }
        self.fast_preflight_check(nullifiers, fee)
    }

    /// Submits a verified Wormhole transaction into the mempool.
    pub fn submit(&self, tx: WormholeTransaction) -> Result<(), &'static str> {
        let nullifier = tx.public_inputs.nullifier;
        let fee = tx.public_inputs.fee;
        let is_faucet = (tx.public_inputs.flags & onuros_protocol::FLAG_FAUCET_MINT) != 0;
        if self.max_capacity == 0 {
            return Err("Mempool capacity is zero");
        }
        // Faucet mints remain fee-exempt; all ordinary transactions pay the minimum fee.
        if !is_faucet {
            self.fast_preflight_check(&[nullifier], fee)?;
        } else {
            let pending_nullifiers = self.spent_nullifiers.read();
            if pending_nullifiers.contains(&nullifier) {
                return Err("Double spend rejected: Nullifier already reserved in mempool");
            }
            if self.pending.read().len() >= self.max_capacity {
                return Err("Mempool full: No capacity for fee-exempt transaction");
            }
        }

        // 2. Cryptographic and semantic verification
        tx.verify_integrity()?;

        // Re-check admission while holding the write locks. The earlier
        // preflight is only an optimization; it cannot reserve a nullifier.
        // This closes the race where two concurrent submissions both pass
        // the read-only preflight for the same note.
        let mut nullifiers = self.spent_nullifiers.write();
        let mut pending = self.pending.write();
        let mut by_fee = self.by_fee.write();

        if nullifiers.contains(&nullifier) {
            return Err("Double spend rejected: Nullifier already reserved in mempool");
        }

        // Capacity and fee-priority checks must also be repeated under lock:
        // concurrent admissions may have filled the pool since preflight.
        if pending.len() >= self.max_capacity {
            if is_faucet {
                return Err("Mempool full: No capacity for fee-exempt transaction");
            }

            // Remove stale empty fee buckets before selecting the eviction
            // candidate, otherwise an empty first bucket can block eviction.
            by_fee.retain(|_, hashes| !hashes.is_empty());
            let lowest_fee = by_fee.keys().next().copied()
                .ok_or("Mempool index inconsistent: pending transactions have no fee entries")?;
            if fee <= lowest_fee {
                return Err("Mempool full: Fee too low for priority admission");
            }

            let evict_hash = by_fee
                .iter_mut()
                .next()
                .and_then(|(_, hashes)| hashes.pop())
                .ok_or("Mempool index inconsistent: missing eviction candidate")?;
            let Some(evicted_tx) = pending.remove(&evict_hash) else {
                // Repair both stale indices before rejecting this admission.
                nullifiers.remove(&evict_hash);
                by_fee.retain(|_, hashes| !hashes.is_empty());
                return Err("Mempool index inconsistent: fee entry has no pending transaction");
            };
            nullifiers.remove(&evicted_tx.public_inputs.nullifier);
            by_fee.retain(|_, hashes| !hashes.is_empty());
        }

        let tx_hash = tx.public_inputs.nullifier;
        nullifiers.insert(nullifier);
        by_fee.entry(fee).or_default().push(tx_hash);
        pending.insert(tx_hash, tx);

        Ok(())
    }

    /// Submits a verified Wormhole transaction into the mempool with consensus timelock validation.
    pub fn submit_with_mtp(&self, tx: WormholeTransaction, median_time_past: u64) -> Result<(), &'static str> {
        tx.check_timelock(median_time_past)?;
        self.submit(tx)
    }

    /// Removes transactions committed in a block and frees their nullifier reservations.
    pub fn remove_committed(&self, spent_nfs: &[[u8; 32]]) {
        let mut nullifiers = self.spent_nullifiers.write();
        let mut pending = self.pending.write();
        let mut by_fee = self.by_fee.write();

        let mut to_remove_hashes = Vec::new();
        for (hash, tx) in pending.iter() {
            if spent_nfs.contains(&tx.public_inputs.nullifier) {
                to_remove_hashes.push((*hash, tx.public_inputs.fee));
            }
        }

        for (hash, fee) in to_remove_hashes {
            if let Some(tx) = pending.remove(&hash) {
                nullifiers.remove(&tx.public_inputs.nullifier);
                if let Some(hashes) = by_fee.get_mut(&fee) {
                    hashes.retain(|h| h != &hash);
                    if hashes.is_empty() {
                        by_fee.remove(&fee);
                    }
                }
            }
        }
    }

    /// Re-inserts orphaned transactions during a chain reorganization.
    pub fn reinsert_orphaned(&self, tx: WormholeTransaction) -> bool {
        // A transaction already admitted to this mempool must not be lost
        // merely because unrelated submissions filled the capacity while a
        // block/template attempt was in progress. Revalidate it, then restore
        // it under the same global lock order without applying admission caps.
        if tx.verify_integrity().is_err() {
            return false;
        }

        let nullifier = tx.public_inputs.nullifier;
        let fee = tx.public_inputs.fee;
        let tx_hash = nullifier;

        let mut nullifiers = self.spent_nullifiers.write();
        let mut pending = self.pending.write();
        let mut by_fee = self.by_fee.write();

        if nullifiers.contains(&nullifier) || pending.contains_key(&tx_hash) {
            return false;
        }

        nullifiers.insert(nullifier);
        by_fee.entry(fee).or_default().push(tx_hash);
        pending.insert(tx_hash, tx);
        true
    }

    /// Returns a fee-prioritized snapshot without releasing nullifier reservations.
    /// Mining templates are speculative: building or replacing a template must not
    /// remove transactions from the canonical mempool before a block is committed.
    pub fn select_batch(&self, max_count: usize) -> Vec<WormholeTransaction> {
        if max_count == 0 {
            return Vec::new();
        }

        let pending = self.pending.read();
        let by_fee = self.by_fee.read();
        let mut batch = Vec::with_capacity(max_count);

        for hashes in by_fee.values().rev() {
            for hash in hashes.iter().rev() {
                if let Some(tx) = pending.get(hash) {
                    batch.push(tx.clone());
                    if batch.len() >= max_count {
                        return batch;
                    }
                }
            }
        }

        batch
    }

    /// Fetches a batch of up to `max_count` transactions ordered by fee priority.
    pub fn drain_batch(&self, max_count: usize) -> Vec<WormholeTransaction> {
        if max_count == 0 {
            return Vec::new();
        }

        // Keep the global lock order identical to submit/remove_committed:
        // nullifiers -> pending -> fee index. A different order can deadlock
        // when block assembly drains while RPC admission is submitting.
        let mut nullifiers = self.spent_nullifiers.write();
        let mut pending = self.pending.write();
        let mut by_fee = self.by_fee.write();

        let mut batch = Vec::with_capacity(max_count);

        // Drain highest fee first
        for (&_fee, hashes) in by_fee.iter_mut().rev() {
            while let Some(hash) = hashes.pop() {
                if let Some(tx) = pending.remove(&hash) {
                    nullifiers.remove(&tx.public_inputs.nullifier);
                    batch.push(tx);
                } else {
                    // Repair a stale fee-index entry so it cannot leave a
                    // phantom nullifier reservation blocking future spends.
                    nullifiers.remove(&hash);
                }
                if batch.len() >= max_count {
                    break;
                }
            }
            if batch.len() >= max_count {
                break;
            }
        }

        by_fee.retain(|_, hashes| !hashes.is_empty());
        batch
    }

    pub fn size(&self) -> usize {
        self.pending.read().len()
    }

    pub fn len(&self) -> usize {
        self.size()
    }

    pub fn is_empty(&self) -> bool {
        self.size() == 0
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use mayo_core::MayoKeyPair;
    use onuros_protocol::{IncrementalMerkleTree, Note};

    fn dummy_tx(val: u64, fee: u64) -> WormholeTransaction {
        let mut rng = rand::rng();
        let mut tree = IncrementalMerkleTree::new();
        let kp = MayoKeyPair::generate(&mut rng).unwrap();
        let note = Note::new(kp.public_key.address(), val, [1; 32]);
        let leaf = tree.append(note.commitment());
        let proof = tree.prove(leaf).unwrap();
        let out = Note::new(kp.public_key.address(), val - fee, [2; 32]);
        WormholeTransaction::create(&kp, [3; 32], note, proof, tree.root(), out, fee, &mut rng).unwrap()
    }

    #[test]
    fn selecting_template_batch_preserves_mempool_and_nullifier_reservations() {
        let mempool = Mempool::new();
        let tx = dummy_tx(1_000_000, MIN_FEE_ATOMIC_ONRS);
        let nullifier = tx.public_inputs.nullifier;
        mempool.submit(tx.clone()).expect("submit transaction");

        let selected = mempool.select_batch(1);
        assert_eq!(selected.len(), 1);
        assert_eq!(selected[0].public_inputs.nullifier, nullifier);
        assert_eq!(mempool.size(), 1);
        assert!(mempool.fast_preflight_check(&[nullifier], MIN_FEE_ATOMIC_ONRS).is_err());
    }

    #[test]
    fn draining_zero_transactions_does_not_change_mempool() {
        let mempool = Mempool::new();
        let tx = dummy_tx(1_000_000, MIN_FEE_ATOMIC_ONRS);
        mempool.submit(tx).expect("submit transaction");

        assert!(mempool.drain_batch(0).is_empty());
        assert_eq!(mempool.size(), 1);
        assert_eq!(mempool.drain_batch(1).len(), 1);
        assert!(mempool.is_empty());
    }

    #[test]
    fn zero_capacity_mempool_rejects_all_submissions() {
        let mempool = Mempool::new_with_capacity(0);
        let tx = dummy_tx(1_000_000, MIN_FEE_ATOMIC_ONRS);

        assert!(mempool
            .fast_preflight_check(&[tx.public_inputs.nullifier], MIN_FEE_ATOMIC_ONRS)
            .is_err());
        assert!(mempool.submit(tx).is_err());
        assert_eq!(mempool.size(), 0);
    }

    #[test]
    fn concurrent_duplicate_nullifier_submission_reserves_exactly_once() {
        use std::sync::{Arc, Barrier};
        use std::thread;

        let mempool = Arc::new(Mempool::new());
        let tx = dummy_tx(1_000_000, MIN_FEE_ATOMIC_ONRS);
        let barrier = Arc::new(Barrier::new(3));

        let handles: Vec<_> = (0..2)
            .map(|_| {
                let mempool = mempool.clone();
                let tx = tx.clone();
                let barrier = barrier.clone();
                thread::spawn(move || {
                    barrier.wait();
                    mempool.submit(tx)
                })
            })
            .collect();

        barrier.wait();
        let accepted = handles
            .into_iter()
            .map(|handle| handle.join().expect("submission thread"))
            .filter(|result| result.is_ok())
            .count();

        assert_eq!(accepted, 1, "only one concurrent spend may reserve a nullifier");
        assert_eq!(mempool.size(), 1);
    }

    #[test]
    fn test_mempool_fast_preflight_and_eviction() {
        let mempool = Mempool::new_with_capacity(2);
        let tx1 = dummy_tx(1_000_000, 100_000);
        let tx2 = dummy_tx(1_000_000, 200_000);

        mempool.submit(tx1.clone()).expect("submit 1");
        mempool.submit(tx2.clone()).expect("submit 2");
        assert_eq!(mempool.size(), 2);

        // Submitting duplicate nullifier fails fast
        assert!(mempool.fast_preflight_check(&[tx1.public_inputs.nullifier], 300_000).is_err());

        // Low fee transaction rejected when full (fee <= lowest_fee 100,000)
        let tx_low = dummy_tx(1_000_000, 100_000);
        assert!(mempool.submit(tx_low).is_err());

        // High fee transaction evicts lowest fee (tx1 with fee 100,000)
        let tx3 = dummy_tx(1_000_000, 500_000);
        assert!(mempool.submit(tx3).is_ok());
        assert_eq!(mempool.size(), 2);
    }
    #[test]
    fn orphaned_transaction_is_restored_even_if_new_submissions_fill_capacity() {
        let mempool = Mempool::new_with_capacity(1);
        let orphaned = dummy_tx(1_000_000, MIN_FEE_ATOMIC_ONRS);
        let replacement = dummy_tx(1_000_000, MIN_FEE_ATOMIC_ONRS + 1);

        mempool.submit(orphaned.clone()).expect("initial admission");
        let drained = mempool.drain_batch(1);
        assert_eq!(drained.len(), 1);

        mempool.submit(replacement).expect("new transaction uses freed slot");
        assert!(mempool.reinsert_orphaned(orphaned));
        assert_eq!(mempool.size(), 2, "restoration must not silently drop an admitted transaction");
    }

    #[test]
    fn draining_stale_fee_entry_clears_phantom_nullifier_reservation() {
        let mempool = Mempool::new();
        let phantom = [0xE1; 32];
        mempool.spent_nullifiers.write().insert(phantom);
        mempool.by_fee.write().entry(MIN_FEE_ATOMIC_ONRS).or_default().push(phantom);

        assert!(mempool.drain_batch(1).is_empty());
        assert!(!mempool.spent_nullifiers.read().contains(&phantom));
        assert!(mempool.by_fee.read().is_empty());
    }

    #[test]
    fn full_mempool_fails_closed_when_fee_index_is_inconsistent() {
        let mempool = Mempool::new_with_capacity(1);
        let existing = dummy_tx(1_000_000, MIN_FEE_ATOMIC_ONRS);
        let candidate = dummy_tx(1_000_000, MIN_FEE_ATOMIC_ONRS + 1);
        mempool.pending.write().insert(existing.public_inputs.nullifier, existing);
        let result = mempool.submit(candidate);
        assert!(result.is_err());
        assert_eq!(mempool.size(), 1);
    }

}

