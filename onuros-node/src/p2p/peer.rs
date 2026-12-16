//! Peer Management & Misbehavior Scoring

use parking_lot::RwLock;
use std::collections::{HashMap, HashSet};

pub const DEFAULT_STARTING_SCORE: i32 = 100;
pub const BAN_THRESHOLD_SCORE: i32 = 0;

pub const PENALTY_INVALID_POW: i32 = 50;
pub const PENALTY_INVALID_STARK_PROOF: i32 = 100;
pub const PENALTY_SPAM_TX: i32 = 25;
pub const REWARD_VALID_BLOCK: i32 = 5;

#[derive(Clone, Debug)]
pub struct PeerState {
    pub peer_id: String,
    pub tip_height: u64,
    pub tip_hash: [u8; 32],
    pub score: i32,
    pub is_banned: bool,
}

pub struct PeerManager {
    peers: RwLock<HashMap<String, PeerState>>,
    banned_peers: RwLock<HashSet<String>>,
    max_peers: usize,
}

impl PeerManager {
    pub fn new(max_peers: usize) -> Self {
        Self {
            peers: RwLock::new(HashMap::new()),
            banned_peers: RwLock::new(HashSet::new()),
            max_peers,
        }
    }

    /// Adds or updates peer tip state.
    pub fn update_peer(&self, peer_id: &str, height: u64, hash: [u8; 32]) -> Result<(), &'static str> {
        if self.banned_peers.read().contains(peer_id) {
            return Err("Peer is banned");
        }
        let mut peers = self.peers.write();
        if let Some(peer) = peers.get_mut(peer_id) {
            if peer.is_banned {
                return Err("Peer is banned");
            }
            peer.tip_height = height;
            peer.tip_hash = hash;
            return Ok(());
        }

        if peers.len() >= self.max_peers {
            return Err("Max peers reached");
        }

        peers.insert(
            peer_id.to_string(),
            PeerState {
                peer_id: peer_id.to_string(),
                tip_height: height,
                tip_hash: hash,
                score: DEFAULT_STARTING_SCORE,
                is_banned: false,
            },
        );
        Ok(())
    }

    /// Penalizes a peer for malicious or invalid protocol messages.
    /// If score falls to or below BAN_THRESHOLD_SCORE, the peer ID remains banned after disconnect.
    pub fn penalize_peer(&self, peer_id: &str, penalty: i32) {
        if penalty <= 0 { return; }
        let should_ban = if let Some(peer) = self.peers.write().get_mut(peer_id) {
            peer.score = peer.score.saturating_sub(penalty);
            if peer.score <= BAN_THRESHOLD_SCORE {
                peer.is_banned = true;
                true
            } else {
                false
            }
        } else {
            false
        };
        if should_ban {
            self.banned_peers.write().insert(peer_id.to_string());
        }
    }

    pub fn reward_peer(&self, peer_id: &str, reward: i32) {
        if reward <= 0 || self.is_banned(peer_id) { return; }
        let mut peers = self.peers.write();
        if let Some(peer) = peers.get_mut(peer_id) {
            if !peer.is_banned {
                peer.score = peer.score.saturating_add(reward).min(200);
            }
        }
    }

    /// Removes a disconnected peer so stale entries do not exhaust the peer limit.
    pub fn remove_peer(&self, peer_id: &str) {
        self.peers.write().remove(peer_id);
    }

    pub fn is_banned(&self, peer_id: &str) -> bool {
        self.banned_peers.read().contains(peer_id)
            || self.peers.read().get(peer_id).map(|p| p.is_banned).unwrap_or(false)
    }

    pub fn active_peers_count(&self) -> usize {
        self.peers.read().values().filter(|p| !p.is_banned).count()
    }

    pub fn contains_peer(&self, peer_id: &str) -> bool {
        self.peers.read().contains_key(peer_id)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn peer_limit_is_reusable_after_disconnect() {
        let peers = PeerManager::new(1);
        peers.update_peer("peer-a", 1, [1; 32]).expect("first peer");
        assert!(peers.update_peer("peer-b", 1, [2; 32]).is_err());

        peers.remove_peer("peer-a");
        peers.update_peer("peer-b", 1, [2; 32]).expect("slot freed");
        assert!(peers.contains_peer("peer-b"));
        assert_eq!(peers.active_peers_count(), 1);
    }

    #[test]
    fn ban_survives_disconnect_and_peer_slot_is_reusable() {
        let peers = PeerManager::new(1);
        peers.update_peer("peer-a", 1, [1; 32]).expect("peer");
        peers.penalize_peer("peer-a", 100);
        assert!(peers.is_banned("peer-a"));
        peers.remove_peer("peer-a");

        peers.update_peer("peer-b", 1, [2; 32]).expect("freed slot");
        assert!(peers.update_peer("peer-a", 2, [3; 32]).is_err());
        assert!(peers.is_banned("peer-a"));
    }

    #[test]
    fn peer_score_updates_are_saturating_and_reject_negative_penalties() {
        let peers = PeerManager::new(1);
        peers.update_peer("peer-a", 1, [1; 32]).expect("peer");

        peers.reward_peer("peer-a", i32::MAX);
        assert_eq!(peers.peers.read().get("peer-a").unwrap().score, 200);

        peers.penalize_peer("peer-a", -1);
        assert_eq!(peers.peers.read().get("peer-a").unwrap().score, 200);
    }
}
