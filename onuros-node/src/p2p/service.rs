//! Network Service Actor & Message Router

use crate::p2p::message::P2pMessage;
use crate::p2p::peer::PeerManager;
use parking_lot::RwLock;
use std::collections::HashMap;
use std::sync::Arc;
use tokio::sync::mpsc;

pub struct NetworkService {
    pub peer_manager: Arc<PeerManager>,
    outbound_channels: RwLock<HashMap<String, mpsc::Sender<P2pMessage>>>,
}

impl NetworkService {
    pub fn new(max_peers: usize) -> Self {
        Self {
            peer_manager: Arc::new(PeerManager::new(max_peers)),
            outbound_channels: RwLock::new(HashMap::new()),
        }
    }

    /// Registers a new active peer channel for bidirectional messaging.
    pub fn register_peer(
        &self,
        peer_id: &str,
        sender: mpsc::Sender<P2pMessage>,
    ) -> Result<(), &'static str> {
        if self.peer_manager.is_banned(peer_id) {
            return Err("Cannot connect banned peer");
        }
        if !self.peer_manager.contains_peer(peer_id) {
            return Err("Peer must complete handshake admission before channel registration");
        }
        self.outbound_channels.write().insert(peer_id.to_string(), sender);
        Ok(())
    }

    /// Removes a disconnected peer and its outbound channel.
    pub fn unregister_peer(&self, peer_id: &str) {
        self.outbound_channels.write().remove(peer_id);
        self.peer_manager.remove_peer(peer_id);
    }

    /// Broadcasts a newly mined or validated block payload to all active peers.
    pub fn broadcast_block(&self, block_bytes: Vec<u8>) {
        let msg = P2pMessage::BroadcastBlock { block_bytes };
        self.broadcast_message(msg);
    }

    /// Broadcasts a validated transaction payload to all active peers.
    pub fn broadcast_tx(&self, tx_bytes: Vec<u8>) {
        let msg = P2pMessage::BroadcastTx { tx_bytes };
        self.broadcast_message(msg);
    }

    fn broadcast_message(&self, msg: P2pMessage) {
        // Outbound queues are bounded. Disconnect peers that cannot keep up
        // rather than allowing unbounded memory growth under slow-reader pressure.
        let slow_or_closed: Vec<String> = {
            let channels = self.outbound_channels.read();
            channels.iter()
                .filter_map(|(peer_id, tx)| {
                    if self.peer_manager.is_banned(peer_id) || tx.try_send(msg.clone()).is_err() {
                        Some(peer_id.clone())
                    } else {
                        None
                    }
                })
                .collect()
        };
        for peer_id in slow_or_closed {
            self.unregister_peer(&peer_id);
        }
    }

    /// Sends a direct message to a specific peer.
    pub fn send_to(&self, peer_id: &str, msg: P2pMessage) -> Result<(), &'static str> {
        if self.peer_manager.is_banned(peer_id) {
            return Err("Peer is banned");
        }
        if let Some(ch) = self.outbound_channels.read().get(peer_id) {
            ch.try_send(msg).map_err(|_| "Peer outbound queue is full or disconnected")?;
            Ok(())
        } else {
            Err("Peer not connected")
        }
    }
}


#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn channel_registration_requires_admitted_peer() {
        let network = NetworkService::new(1);
        let (sender, _receiver) = mpsc::channel(1);
        assert!(network.register_peer("unadmitted", sender).is_err());
    }

    #[test]
    fn slow_peer_is_removed_when_bounded_queue_fills() {
        let network = NetworkService::new(1);
        network.peer_manager.update_peer("peer-a", 1, [1; 32]).expect("admit peer");
        let (sender, _receiver) = mpsc::channel(1);
        network.register_peer("peer-a", sender).expect("register peer");

        network.broadcast_tx(vec![1]);
        assert!(network.peer_manager.contains_peer("peer-a"));
        network.broadcast_tx(vec![2]);

        assert!(!network.peer_manager.contains_peer("peer-a"));
    }
}
