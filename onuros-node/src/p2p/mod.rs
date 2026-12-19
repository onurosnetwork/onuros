//! P2P Networking & Gossip Layer

pub mod dandelion;
pub mod message;
pub mod peer;
pub mod service;
pub mod transport;

pub use dandelion::{DandelionPhase, DandelionRouter, StemTransaction};
pub use message::{P2pMessage, MAX_P2P_FRAME_SIZE, P2P_MAGIC, PROTOCOL_VERSION};
pub use peer::{PeerManager, PeerState};
pub use service::NetworkService;
pub use transport::{
    handle_p2p_connection, read_p2p_message, spawn_outbound_peer_worker, start_p2p_listener,
    write_p2p_message, P2pConnectionCallbacks,
};
