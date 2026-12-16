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

        // Lock order must match remove_committed and drain_batch.
        let mut nullifiers = self.spent_nullifiers.write();
        let mut pending = self.pending.write();
        let mut by_fee = self.by_fee.write();

        // Preflight runs before expensive verification; repeat all admission
        // decisions under the write locks to make reservation and eviction atomic.
        if nullifiers.contains(&nullifier) {
            return Err("Double spend rejected: Nullifier already reserved in mempool");
        }

        if pending.len() >= self.max_capacity {
            let lowest_fee = by_fee
                .keys()
                .next()
                .copied()
                .ok_or("Mempool index inconsistent: pending transactions have no fee entry")?;
            if is_faucet || fee <= lowest_fee {
                return Err("Mempool full: Fee too low for priority admission");
            }

            let (evict_hash, bucket_empty) = {
                let hashes = by_fee
                    .get_mut(&lowest_fee)
                    .ok_or("Mempool index inconsistent: lowest fee entry missing")?;
                let evict_hash = hashes
                    .pop()
                    .ok_or("Mempool index inconsistent: lowest fee bucket empty")?;
                (evict_hash, hashes.is_empty())
            };
            let evicted_tx = pending
                .remove(&evict_hash)
                .ok_or("Mempool index inconsistent: eviction transaction missing")?;
            nullifiers.remove(&evicted_tx.public_inputs.nullifier);
            if bucket_empty {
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
    fn test_concurrent_duplicate_nullifier_is_reserved_once() {
        use std::sync::{Arc, Barrier};
        use std::thread;

        let mempool = Arc::new(Mempool::new_with_capacity(4));
        let tx = dummy_tx(1_000_000, 100_000);
        let duplicate = tx.clone();
        let barrier = Arc::new(Barrier::new(3));

        let pool_a = Arc::clone(&mempool);
        let gate_a = Arc::clone(&barrier);
        let a = thread::spawn(move || {
            gate_a.wait();
            pool_a.submit(tx)
        });
        let pool_b = Arc::clone(&mempool);
        let gate_b = Arc::clone(&barrier);
        let b = thread::spawn(move || {
            gate_b.wait();
            pool_b.submit(duplicate)
        });

        barrier.wait();
        let result_a = a.join().expect("submit thread A");
        let result_b = b.join().expect("submit thread B");
        assert_ne!(result_a.is_ok(), result_b.is_ok());
        assert_eq!(mempool.size(), 1);
    }

    #[test]
    fn test_concurrent_capacity_admission_preserves_highest_fee() {
        use std::sync::{Arc, Barrier};
        use std::thread;

        let mempool = Arc::new(Mempool::new_with_capacity(1));
        let low_fee = dummy_tx(1_000_000, 100_000);
        let high_fee = dummy_tx(1_000_000, 500_000);
        let barrier = Arc::new(Barrier::new(3));

        let low_pool = Arc::clone(&mempool);
        let low_gate = Arc::clone(&barrier);
        let low = thread::spawn(move || {
            low_gate.wait();
            low_pool.submit(low_fee)
        });
        let high_pool = Arc::clone(&mempool);
        let high_gate = Arc::clone(&barrier);
        let high = thread::spawn(move || {
            high_gate.wait();
            high_pool.submit(high_fee)
        });

        barrier.wait();
        let _ = low.join().expect("low-fee submit thread");
        let _ = high.join().expect("high-fee submit thread");
        assert_eq!(mempool.size(), 1);
        let winner = mempool.drain_batch(1);
        assert_eq!(winner.len(), 1);
        assert_eq!(winner[0].public_inputs.fee, 500_000);
    }

    #[test]
    fn test_drain_zero_returns_no_transactions() {
        let mempool = Mempool::new_with_capacity(4);
        mempool.submit(dummy_tx(1_000_000, 100_000)).expect("submit");
        assert!(mempool.drain_batch(0).is_empty());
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
}

