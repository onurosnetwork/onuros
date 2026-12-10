//! RPC Request and Response DTOs

use serde::{Deserialize, Serialize};
use wormhole_node::Block;
use wormhole_protocol::WormholePublicInputs;

#[derive(Serialize, Deserialize, Debug, Clone)]
pub struct TxSubmitRequest {
    pub public_inputs_hex: String,
    pub sender_public_key_hex: String,
    pub signature_hex: String,
    pub input_value: u64,
    pub input_blinding_hex: String,
    pub spending_secret_hex: String,
    pub output_owner: String,
    pub output_value: u64,
    pub output_blinding_hex: String,
    pub merkle_leaf_index: u64,
    pub merkle_siblings_hex: Vec<String>,
}

#[derive(Serialize, Deserialize, Debug, Clone)]
pub struct TxSubmitResponse {
    pub status: String,
    pub tx_hash: String,
    pub fee: u64,
}

#[derive(Serialize, Deserialize, Debug, Clone)]
pub struct TieredTxSubmitRequest {
    pub tiered_public_inputs_hex: String,
    pub sender_public_key_hex: String,
    pub signature_hex: String,
}

#[derive(Serialize, Deserialize, Debug, Clone)]
pub struct TieredTxSubmitResponse {
    pub status: String,
    pub tx_hash: String,
    pub tier: u8,
    pub fee: u64,
}

#[derive(Serialize, Deserialize, Debug, Clone)]
pub struct FaucetClaimRequest {
    pub address: String,
    pub amount: u64,
}

#[derive(Serialize, Deserialize, Debug, Clone)]
pub struct FaucetClaimResponse {
    pub status: String,
    pub commitment_hex: String,
    pub amount: u64,
    pub tx_hash: String,
}

#[derive(Serialize, Deserialize, Debug, Clone)]
pub struct ChainTipResponse {
    pub height: u64,
    pub tip_hash: String,
    pub state_root: String,
    pub note_count: u64,
}

#[derive(Serialize, Deserialize, Debug, Clone)]
pub struct BlockResponse {
    pub height: u64,
    pub previous_hash: String,
    pub timestamp: u64,
    pub state_root: String,
    pub transactions_count: u32,
    pub aggregate_proof_hash: String,
    pub total_size_bytes: usize,
    pub public_inputs: Vec<WormholePublicInputsDto>,
}

#[derive(Serialize, Deserialize, Debug, Clone)]
pub struct WormholePublicInputsDto {
    pub anchor: String,
    pub nullifier: String,
    pub output_commitment: String,
    pub fee: u64,
    pub flags: u64,
}

impl From<&WormholePublicInputs> for WormholePublicInputsDto {
    fn from(pi: &WormholePublicInputs) -> Self {
        Self {
            anchor: hex::encode(pi.anchor),
            nullifier: hex::encode(pi.nullifier),
            output_commitment: hex::encode(pi.output_commitment),
            fee: pi.fee,
            flags: pi.flags,
        }
    }
}

impl From<&Block> for BlockResponse {
    fn from(b: &Block) -> Self {
        Self {
            height: b.header.height,
            previous_hash: hex::encode(b.header.previous_hash),
            timestamp: b.header.timestamp,
            state_root: hex::encode(b.header.state_root),
            transactions_count: b.header.transactions_count,
            aggregate_proof_hash: hex::encode(b.header.aggregate_proof_hash),
            total_size_bytes: b.size_bytes(),
            public_inputs: b.public_inputs.iter().map(WormholePublicInputsDto::from).collect(),
        }
    }
}

#[derive(Serialize, Deserialize, Debug, Clone)]
pub struct NoteScanRequest {
    pub address: String,
}

#[derive(Serialize, Deserialize, Debug, Clone)]
pub struct ScannedNoteDto {
    pub id: u64,
    pub value: u64,
    pub commitment_hex: String,
    pub tx_hash: String,
    pub timestamp: u64,
}

#[derive(Serialize, Deserialize, Debug, Clone)]
pub struct NoteScanResponse {
    pub address: String,
    pub notes: Vec<ScannedNoteDto>,
    pub total_notes_in_state: u64,
    pub current_state_root: String,
}

#[derive(Serialize, Deserialize, Debug, Clone)]
#[serde(tag = "event", content = "data")]
pub enum WsNotification {
    #[serde(rename = "new_block")]
    NewBlock(BlockResponse),
    #[serde(rename = "tx_accepted")]
    TxAccepted { tx_hash: String, fee: u64 },
    #[serde(rename = "chain_reorg")]
    ChainReorg { old_height: u64, new_height: u64 },
}
