//! P2P Wire Protocol Message Types & Framing

use serde::{Deserialize, Serialize};

pub const PROTOCOL_VERSION: u32 = 1;
pub const P2P_MAGIC: [u8; 4] = [0x57, 0x4F, 0x52, 0x4D]; // "WORM"
pub const MAX_P2P_FRAME_SIZE: usize = 8 * 1024 * 1024; // 8 MB frame cap

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub enum P2pMessage {
    /// Node handshake sharing canonical tip state and protocol version
    Hello {
        protocol_version: u32,
        magic: [u8; 4],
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

impl P2pMessage {
    pub fn new_hello(node_id: String, tip_height: u64, tip_hash: [u8; 32]) -> Self {
        Self::Hello {
            protocol_version: PROTOCOL_VERSION,
            magic: P2P_MAGIC,
            node_id,
            tip_height,
            tip_hash,
        }
    }

    /// Serializes message into length-prefixed bytes for TCP streaming.
    pub fn encode_frame(&self) -> Result<Vec<u8>, std::io::Error> {
        let payload = serde_json::to_vec(self)
            .map_err(|error| std::io::Error::new(std::io::ErrorKind::InvalidData, error))?;
        if payload.len() > MAX_P2P_FRAME_SIZE {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "P2P frame exceeded max allowable size",
            ));
        }
        let len = u32::try_from(payload.len()).map_err(|_| {
            std::io::Error::new(std::io::ErrorKind::InvalidData, "P2P frame length overflow")
        })?;
        let mut frame = Vec::with_capacity(4 + payload.len());
        frame.extend_from_slice(&len.to_be_bytes());
        frame.extend_from_slice(&payload);
        Ok(frame)
    }

    /// Deserializes a message from JSON slice.
    pub fn decode_payload(bytes: &[u8]) -> Result<Self, serde_json::Error> {
        serde_json::from_slice(bytes)
    }
}


#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn encode_frame_rejects_payloads_above_protocol_limit() {
        let message = P2pMessage::BroadcastTx {
            tx_bytes: vec![0u8; MAX_P2P_FRAME_SIZE],
        };
        let error = message.encode_frame().expect_err("oversized frame must be rejected");
        assert_eq!(error.kind(), std::io::ErrorKind::InvalidData);
    }

    #[test]
    fn encode_frame_emits_length_prefix_matching_payload() {
        let message = P2pMessage::new_hello("node-a".to_string(), 1, [7u8; 32]);
        let frame = message.encode_frame().expect("encode hello");
        let declared_len = u32::from_be_bytes(frame[..4].try_into().expect("length prefix")) as usize;
        assert_eq!(declared_len, frame.len() - 4);
        assert!(declared_len <= MAX_P2P_FRAME_SIZE);
    }
}
