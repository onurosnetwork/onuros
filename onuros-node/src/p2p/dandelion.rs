//! Dandelion++ Network-Level Privacy Routing
//!
//! Protects shielded transactions from IP-to-transaction graph correlation
//! via two-phase stem and fluff diffusion with isolated stempools and embargo timers.

use parking_lot::RwLock;
use rand::{CryptoRng, Rng, RngExt};
use std::collections::{HashMap, HashSet, VecDeque};
use std::time::{Duration, Instant};
use onuros_protocol::WormholeTransaction;

pub const DEFAULT_STEM_PROBABILITY_PERCENT: u32 = 90; // 90% chance to continue in Stem phase
pub const DEFAULT_EMBARGO_MIN_SECS: u64 = 10;
pub const DEFAULT_EMBARGO_MAX_SECS: u64 = 30;
pub const EPOCH_DURATION_SECS: u64 = 600; // 10-minute epochs
pub const MAX_STEMPOOL_ENTRIES: usize = 10_000;
pub const MAX_FLUFFED_CACHE_ENTRIES: usize = 50_000;

#[derive(Default)]
struct FluffedCache {
    hashes: HashSet<[u8; 32]>,
    order: VecDeque<[u8; 32]>,
}

impl FluffedCache {
    fn contains(&self, hash: &[u8; 32]) -> bool { self.hashes.contains(hash) }
    fn insert(&mut self, hash: [u8; 32]) {
        if self.hashes.contains(&hash) { return; }
        self.hashes.insert(hash);
        self.order.push_back(hash);
        while self.order.len() > MAX_FLUFFED_CACHE_ENTRIES {
            if let Some(oldest) = self.order.pop_front() { self.hashes.remove(&oldest); }
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DandelionPhase {
    Stem,
    Fluff,
}

#[derive(Clone, Debug)]
pub struct StemTransaction {
    pub tx: WormholeTransaction,
    pub tx_hash: [u8; 32],
    pub embargo_expiry: Instant,
    pub hops: u32,
}

/// Dandelion++ Router managing stem paths, stempools, and embargo timeouts.
pub struct DandelionRouter {
    stempool: RwLock<HashMap<[u8; 32], StemTransaction>>,
    fluffed_set: RwLock<FluffedCache>,
    current_stem_peer: RwLock<Option<String>>,
    epoch_started: RwLock<Instant>,
    stem_probability_percent: u32,
}

impl Default for DandelionRouter {
    fn default() -> Self {
        Self::new(DEFAULT_STEM_PROBABILITY_PERCENT)
    }
}

impl DandelionRouter {
    pub fn new(stem_probability_percent: u32) -> Self {
        Self {
            stempool: RwLock::new(HashMap::new()),
            fluffed_set: RwLock::new(FluffedCache::default()),
            current_stem_peer: RwLock::new(None),
            epoch_started: RwLock::new(Instant::now()),
            stem_probability_percent: stem_probability_percent.min(100),
        }
    }

    /// Updates the outbound stem peer if the epoch duration has elapsed.
    pub fn rotate_epoch_if_needed<R: CryptoRng + Rng>(&self, available_peers: &[String], rng: &mut R) {
        if available_peers.is_empty() {
            *self.current_stem_peer.write() = None;
            return;
        }

        let mut epoch_start = self.epoch_started.write();
        if epoch_start.elapsed() >= Duration::from_secs(EPOCH_DURATION_SECS) || self.current_stem_peer.read().is_none() {
            let idx = rng.random_range(0..available_peers.len());
            *self.current_stem_peer.write() = Some(available_peers[idx].clone());
            *epoch_start = Instant::now();
        }
    }

    /// Evaluates whether an incoming transaction should continue in Stem or transition to Fluff.
    pub fn process_incoming_tx<R: CryptoRng + Rng>(
        &self,
        tx: WormholeTransaction,
        incoming_phase: DandelionPhase,
        rng: &mut R,
    ) -> (DandelionPhase, Option<String>) {
        let tx_hash = tx.public_inputs.signing_digest();

        // 1. If already fluffed, ignore or pass through to mempool
        if self.fluffed_set.read().contains(&tx_hash) {
            return (DandelionPhase::Fluff, None);
        }

        // 2. If incoming was already Fluff, commit to fluff
        if incoming_phase == DandelionPhase::Fluff {
            self.fluffed_set.write().insert(tx_hash);
            self.stempool.write().remove(&tx_hash);
            return (DandelionPhase::Fluff, None);
        }

        // 3. Duplicate stem check: if already in stempool, immediate fluff fallback
        if self.stempool.read().contains_key(&tx_hash) {
            self.fluffed_set.write().insert(tx_hash);
            self.stempool.write().remove(&tx_hash);
            return (DandelionPhase::Fluff, None);
        }

        // 4. Random coin-flip for Stem vs Fluff
        let roll: u32 = rng.random_range(0..100);
        if roll < self.stem_probability_percent {
            // Continue along Stem line
            let stem_peer = self.current_stem_peer.read().clone();
            if let Some(target_peer) = stem_peer {
                let embargo_secs = rng.random_range(DEFAULT_EMBARGO_MIN_SECS..=DEFAULT_EMBARGO_MAX_SECS);
                let entry = StemTransaction {
                    tx,
                    tx_hash,
                    embargo_expiry: Instant::now() + Duration::from_secs(embargo_secs),
                    hops: 1,
                };
                {
                    let mut stempool = self.stempool.write();
                    if stempool.len() < MAX_STEMPOOL_ENTRIES {
                        stempool.insert(tx_hash, entry);
                        return (DandelionPhase::Stem, Some(target_peer));
                    }
                }
                // Under resource pressure, fall back to fluff rather than
                // retaining another transaction in the bounded stem pool.
                self.fluffed_set.write().insert(tx_hash);
                return (DandelionPhase::Fluff, None);
            }
        }

        // 5. Fluff phase transition
        self.fluffed_set.write().insert(tx_hash);
        (DandelionPhase::Fluff, None)
    }

    /// Polls stempool for expired embargo timers, returning transactions that must be fluffed immediately.
    pub fn poll_expired_embargoes(&self) -> Vec<WormholeTransaction> {
        let mut stempool = self.stempool.write();
        let mut fluffed = self.fluffed_set.write();
        let now = Instant::now();

        let mut to_fluff = Vec::new();
        let mut expired_hashes = Vec::new();

        for (hash, stem_tx) in stempool.iter() {
            if now >= stem_tx.embargo_expiry {
                expired_hashes.push(*hash);
                to_fluff.push(stem_tx.tx.clone());
                fluffed.insert(*hash);
            }
        }

        for hash in expired_hashes {
            stempool.remove(&hash);
        }

        to_fluff
    }

    pub fn stempool_len(&self) -> usize {
        self.stempool.read().len()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use mayo_core::MayoKeyPair;
    use onuros_protocol::{IncrementalMerkleTree, Note};

    fn make_test_tx() -> WormholeTransaction {
        let mut rng = rand::rng();
        let mut tree = IncrementalMerkleTree::new();
        let sender = MayoKeyPair::generate(&mut rng).expect("sender");
        let recip = MayoKeyPair::generate(&mut rng).expect("recip");
        let note = Note::new(sender.public_key.address(), 500_000, [0x01; 32]);
        let leaf = tree.append(note.commitment());
        let root = tree.root();
        let proof = tree.prove(leaf).expect("proof");
        let out_note = Note::new(recip.public_key.address(), 450_000, [0x02; 32]);
        WormholeTransaction::create(&sender, [0x99; 32], note, proof, root, out_note, 50_000, &mut rng).expect("tx")
    }

    #[test]
    fn test_dandelion_stem_and_fluff_lifecycle() {
        let mut rng = rand::rng();
        let router = DandelionRouter::new(100); // 100% stem probability for deterministic test

        let peers = vec!["peer_a".to_string(), "peer_b".to_string()];
        router.rotate_epoch_if_needed(&peers, &mut rng);

        let tx = make_test_tx();

        // 1. First hop: routed to stem peer
        let (phase1, target_peer) = router.process_incoming_tx(tx.clone(), DandelionPhase::Stem, &mut rng);
        assert_eq!(phase1, DandelionPhase::Stem);
        assert!(target_peer.is_some());
        assert_eq!(router.stempool_len(), 1);

        // 2. Duplicate stem incoming -> immediate fluff fallback!
        let (phase2, _) = router.process_incoming_tx(tx.clone(), DandelionPhase::Stem, &mut rng);
        assert_eq!(phase2, DandelionPhase::Fluff, "Duplicate stem must immediately trigger fluff diffusion");
        assert_eq!(router.stempool_len(), 0);
    }

    #[test]
    fn fluffed_cache_evicts_oldest_hash_at_capacity() {
        let mut cache = FluffedCache::default();
        for i in 0..=MAX_FLUFFED_CACHE_ENTRIES {
            let mut hash = [0u8; 32];
            hash[..8].copy_from_slice(&(i as u64).to_le_bytes());
            cache.insert(hash);
        }
        let mut oldest = [0u8; 32];
        oldest[..8].copy_from_slice(&0u64.to_le_bytes());
        let mut newest = [0u8; 32];
        newest[..8].copy_from_slice(&(MAX_FLUFFED_CACHE_ENTRIES as u64).to_le_bytes());
        assert_eq!(cache.hashes.len(), MAX_FLUFFED_CACHE_ENTRIES);
        assert!(!cache.contains(&oldest));
        assert!(cache.contains(&newest));
    }

    #[test]
    fn full_stempool_falls_back_to_fluff_without_growing() {
        let mut rng = rand::rng();
        let router = DandelionRouter::new(100);
        router.rotate_epoch_if_needed(&["peer_a".to_string()], &mut rng);
        let tx = make_test_tx();
        {
            let mut stempool = router.stempool.write();
            for i in 0..MAX_STEMPOOL_ENTRIES {
                let mut hash = [0u8; 32];
                hash[..8].copy_from_slice(&(i as u64).to_le_bytes());
                stempool.insert(hash, StemTransaction {
                    tx: tx.clone(),
                    tx_hash: hash,
                    embargo_expiry: Instant::now() + Duration::from_secs(60),
                    hops: 1,
                });
            }
        }
        let (phase, target) = router.process_incoming_tx(tx, DandelionPhase::Stem, &mut rng);
        assert_eq!(phase, DandelionPhase::Fluff);
        assert!(target.is_none());
        assert_eq!(router.stempool_len(), MAX_STEMPOOL_ENTRIES);
    }

}

