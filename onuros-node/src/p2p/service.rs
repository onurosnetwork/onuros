//! Network Service Actor & Message Router

use crate::p2p::message::P2pMessage;
use crate::p2p::peer::PeerManager;
use parking_lot::RwLock;
use std::collections::HashMap;
use std::sync::Arc;
use tokio::sync::mpsc;

pub struct NetworkService {
    pub peer_manager: Arc<PeerManager>,
    outbound_channels: RwLock<HashMap<String, mpsc::UnboundedSender<P2pMessage>>>,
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
        sender: mpsc::UnboundedSender<P2pMessage>,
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
        let channels = self.outbound_channels.read();
        for (peer_id, tx) in channels.iter() {
            if !self.peer_manager.is_banned(peer_id) {
                let _ = tx.send(msg.clone());
            }
        }
    }

    /// Sends a direct message to a specific peer.
    pub fn send_to(&self, peer_id: &str, msg: P2pMessage) -> Result<(), &'static str> {
        if self.peer_manager.is_banned(peer_id) {
            return Err("Peer is banned");
        }
        if let Some(ch) = self.outbound_channels.read().get(peer_id) {
            ch.send(msg).map_err(|_| "Failed to send to peer channel")?;
            Ok(())
        } else {
            Err("Peer not connected")
        }
    }
}
