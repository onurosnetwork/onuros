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
        if fee < MIN_FEE_ATOMIC_ONRS {
            return Err("Transaction fee below minimum network threshold");
        }
        if self.max_capacity == 0 {
            return Err("Mempool capacity is zero");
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

        // 1. Fast pre-check (Faucet mints are exempt; all user transactions must pay >= MIN_FEE_ATOMIC_ONRS)
        if !is_faucet {
            self.fast_preflight_check(&[nullifier], fee)?;
        } else {
            let pending_nullifiers = self.spent_nullifiers.read();
            if pending_nullifiers.contains(&nullifier) {
                return Err("Double spend rejected: Nullifier already reserved in mempool");
            }
        }

        // 2. Cryptographic and semantic verification
        tx.verify_integrity()?;

        // Recheck admission while holding the write lock. The earlier fast
        // preflight is intentionally lock-light, so concurrent submissions can
        // both pass it; only this serialized check can reserve a nullifier.
        let mut nullifiers = self.spent_nullifiers.write();
        if nullifiers.contains(&nullifier) {
            return Err("Double spend rejected: Nullifier already reserved in mempool");
        }
        let mut pending = self.pending.write();
        let mut by_fee = self.by_fee.write();

        // Recheck capacity and fee priority under the same locks used for insert.
        // A zero-capacity mempool must reject rather than silently overfill.
        if pending.len() >= self.max_capacity {
            let Some((&lowest_fee, _)) = by_fee.iter().next() else {
                return Err("Mempool full: no transaction can be admitted");
            };
            if fee <= lowest_fee {
                return Err("Mempool full: Fee too low for priority admission");
            }
            let remove_fee_bucket = if let Some(hashes) = by_fee.get_mut(&lowest_fee) {
                if let Some(evict_hash) = hashes.pop() {
                    if let Some(evicted_tx) = pending.remove(&evict_hash) {
                        nullifiers.remove(&evicted_tx.public_inputs.nullifier);
                    }
                }
                hashes.is_empty()
            } else {
                false
            };
            if remove_fee_bucket {
                by_fee.remove(&lowest_fee);
            }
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
    pub fn reinsert_orphaned(&self, tx: WormholeTransaction) {
        let _ = self.submit(tx);
    }

    /// Fetches a batch of up to `max_count` transactions ordered by fee priority.
    pub fn drain_batch(&self, max_count: usize) -> Vec<WormholeTransaction> {
        if max_count == 0 {
            return Vec::new();
        }

        // Keep the global lock order consistent with submit/remove_committed:
        // nullifiers -> pending -> fee index. Reversing the first two can
        // deadlock a submitter holding a nullifier read lock against this drain.
        let mut nullifiers = self.spent_nullifiers.write();
        let mut pending = self.pending.write();
        let mut by_fee = self.by_fee.write();

        let mut batch = Vec::with_capacity(max_count);
        let mut drained_hashes = Vec::new();

        // Drain highest fee first
        for (&_fee, hashes) in by_fee.iter_mut().rev() {
            while let Some(hash) = hashes.pop() {
                if let Some(tx) = pending.remove(&hash) {
                    nullifiers.remove(&tx.public_inputs.nullifier);
                    batch.push(tx);
                    drained_hashes.push(hash);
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
    fn test_concurrent_duplicate_nullifier_submission_is_serialized() {
        use std::sync::{Arc, Barrier};
        use std::thread;

        let mempool = Arc::new(Mempool::new());
        let tx = dummy_tx(1_000_000, MIN_FEE_ATOMIC_ONRS);
        let barrier = Arc::new(Barrier::new(3));

        let mut workers = Vec::new();
        for _ in 0..2 {
            let pool = Arc::clone(&mempool);
            let tx = tx.clone();
            let barrier = Arc::clone(&barrier);
            workers.push(thread::spawn(move || {
                barrier.wait();
                pool.submit(tx).is_ok()
            }));
        }

        barrier.wait();
        let accepted = workers
            .into_iter()
            .map(|worker| worker.join().unwrap())
            .filter(|accepted| *accepted)
            .count();
        assert_eq!(accepted, 1, "only one concurrent submission may reserve a nullifier");
        assert_eq!(mempool.size(), 1);
    }

    #[test]
    fn test_zero_sized_drain_does_not_remove_transactions() {
        let mempool = Mempool::new();
        let tx = dummy_tx(1_000_000, MIN_FEE_ATOMIC_ONRS);
        mempool.submit(tx).expect("submit");
        assert!(mempool.drain_batch(0).is_empty());
        assert_eq!(mempool.size(), 1);
    }

    #[test]
    fn test_zero_capacity_mempool_rejects_submission() {
        let mempool = Mempool::new_with_capacity(0);
        assert_eq!(
            mempool.fast_preflight_check(&[[0x42; 32]], MIN_FEE_ATOMIC_ONRS),
            Err("Mempool capacity is zero"),
            "zero-capacity pools should reject before expensive transaction verification"
        );
        let tx = dummy_tx(1_000_000, MIN_FEE_ATOMIC_ONRS);
        assert!(mempool.submit(tx).is_err());
        assert!(mempool.is_empty());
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
}

