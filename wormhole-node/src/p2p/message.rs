//! P2P Wire Protocol Message Types

use serde::{Deserialize, Serialize};

#[derive(Serialize, Deserialize, Clone, Debug)]
pub enum P2pMessage {
    /// Node handshake sharing canonical tip state
    Hello {
        node_id: String,
        tip_height: u64,
        tip_hash: [u8; 32],
    },
    /// Request blocks starting from a given height
    GetBlocks {
        start_height: u64,
        max_count: u32,
    },
    /// Response containing canonical encoded blocks
    BlocksResponse {
        blocks_payload: Vec<Vec<u8>>,
    },
    /// Gossip a newly assembled or mined block payload
    BroadcastBlock {
        block_bytes: Vec<u8>,
    },
    /// Gossip a raw transaction wire payload across the mempool
    BroadcastTx {
        tx_bytes: Vec<u8>,
    },
}
