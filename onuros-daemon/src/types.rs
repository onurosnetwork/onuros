//! RPC Request and Response DTOs

use serde::{Deserialize, Serialize};
use onuros_node::Block;
use onuros_protocol::{AuditorScope, InnocenceArtifact, WormholePublicInputs};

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
pub struct NetworkStatsResponse {
    pub current_height: u64,
    pub tip_hash: String,
    pub state_root: String,
    pub note_count: u64,
    pub last_epoch: u64,
    pub average_block_time_secs: Option<f64>,
    pub target_block_time_secs: f64,
    pub current_target_bits: Option<u32>,
    pub estimated_network_hashrate_mhs: Option<f64>,
    pub active_pool_miners: usize,
    pub active_round_shares: usize,
    pub mempool_pending_txs: usize,
    pub mempool_max_capacity: usize,
    pub mandatory_minimum_fee_onrs: f64,
    pub finality_reorg_depth_cap: u64,
    pub coinbase_maturity_window: u64,
    pub stateless_pruned_height: u64,
    pub devnet_orphan_rate_pct: Option<f64>,
    pub in_circuit_proving_time_ms: Option<f64>,
    pub client_verification_time_ms: Option<f64>,
    pub consensus_version: String,
}

#[derive(Serialize, Deserialize, Debug, Clone)]
pub struct BlockResponse {
    pub height: u64,
    pub previous_hash: String,
    pub timestamp: u64,
    pub state_root: String,
    pub transactions_count: u32,
    pub aggregate_proof_hash: String,
    pub coinbase_commitment: String,
    pub target_bits: u32,
    pub nonce: u64,
    pub total_size_bytes: usize,
    pub is_pruned: bool,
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
        let is_pruned = b.header.transactions_count > 0 && b.public_inputs.is_empty();
        Self {
            height: b.header.height,
            previous_hash: hex::encode(b.header.previous_hash),
            timestamp: b.header.timestamp,
            state_root: hex::encode(b.header.state_root),
            transactions_count: b.header.transactions_count,
            aggregate_proof_hash: hex::encode(b.header.aggregate_proof_hash),
            coinbase_commitment: hex::encode(b.header.coinbase_commitment),
            target_bits: b.header.target_bits,
            nonce: b.header.nonce,
            total_size_bytes: b.size_bytes(),
            is_pruned,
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
    // Secret note material must never be serialized in a public RPC response.
    #[serde(default, skip_serializing)]
    pub blinding_hex: String,
    #[serde(default, skip_serializing)]
    pub spending_secret_hex: String,
    #[serde(default)]
    pub leaf_index: u64,
}

#[derive(Serialize, Deserialize, Debug, Clone)]
pub struct MerkleProofResponse {
    pub leaf_index: u64,
    pub anchor: String,
    pub siblings: Vec<String>,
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

#[derive(Serialize, Deserialize, Debug, Clone)]
pub struct ComplianceVerifyRequest {
    pub artifact: InnocenceArtifact,
    pub auditor_scope: AuditorScope,
    pub approved_association_root_hex: String,
}

#[derive(Serialize, Deserialize, Debug, Clone)]
pub struct ComplianceVerifyResponse {
    pub status: String,
    pub is_valid: bool,
    pub chain_anchor_valid: bool,
    pub association_set_valid: bool,
    pub scope_binding_valid: bool,
    pub verified_at: u64,
}

#[derive(Serialize, Deserialize, Debug, Clone)]
pub struct MiningWorkResponse {
    pub job_id: String,
    pub height: u64,
    pub target_bits: u32,
    pub header_blob_hex: String, // 160 bytes hex
    pub expected_reward: u64,
    pub coinbase_blinding_hex: String,
}

#[derive(Serialize, Deserialize, Debug, Clone)]
pub struct MiningSubmitRequest {
    pub job_id: String,
    pub nonce: u64,
    pub miner_address: String,
    pub coinbase_blinding_hex: String,
}

#[derive(Serialize, Deserialize, Debug, Clone)]
pub struct MiningSubmitResponse {
    pub status: String,
    pub block_hash: String,
}

#[derive(Serialize, Deserialize, Debug, Clone)]
pub struct PruneStatusResponse {
    pub pruned_height: u64,
    pub current_tip: u64,
    pub mode: String,
}

#[derive(Serialize, Deserialize, Debug, Clone)]
pub struct CompactFilterDto {
    pub height: u64,
    pub filter_hex: String,
}

#[derive(Serialize, Deserialize, Debug, Clone)]
pub struct BlockFiltersResponse {
    pub start_height: u64,
    pub count: usize,
    pub filters: Vec<CompactFilterDto>,
}

#[derive(Serialize, Deserialize, Debug, Clone)]
pub struct ShareSubmitRequest {
    pub job_id: String,
    pub nonce: u64,
    pub miner_address: String,
    pub coinbase_blinding_hex: String,
}

#[derive(Serialize, Deserialize, Debug, Clone)]
pub struct ShareSubmitResponse {
    pub status: String,
    pub round_shares: usize,
    pub miner_shares: usize,
    pub block_solved: bool,
    pub block_hash: Option<String>,
}

#[derive(Serialize, Deserialize, Debug, Clone)]
pub struct PoolStatsResponse {
    pub active_miners: usize,
    pub round_shares: usize,
    pub share_target_bits: u32,
}


#[cfg(test)]
mod scanned_note_serialization_tests {
    use super::ScannedNoteDto;

    #[test]
    fn public_scan_dto_never_serializes_private_note_secrets() {
        let note = ScannedNoteDto {
            id: 1,
            value: 10,
            commitment_hex: "public-commitment".to_string(),
            tx_hash: "public-tx".to_string(),
            timestamp: 1,
            blinding_hex: "private-blinding".to_string(),
            spending_secret_hex: "private-spending-secret".to_string(),
            leaf_index: 0,
        };

        let encoded = serde_json::to_string(&note).expect("serialize public scan dto");
        assert!(!encoded.contains("private-blinding"));
        assert!(!encoded.contains("private-spending-secret"));
    }
}
