//! HTTP REST and WebSocket API Server

use crate::types::*;
use axum::{
    extract::{
        ws::{Message, WebSocket, WebSocketUpgrade},
        Path, Request, State,
    },
    http::{
        header::{HeaderValue, ACCESS_CONTROL_ALLOW_HEADERS, ACCESS_CONTROL_ALLOW_METHODS, ACCESS_CONTROL_ALLOW_ORIGIN},
        StatusCode,
    },
    middleware::{self, Next},
    response::Response,
    routing::{get, post},
    Json, Router,
};
use mayo_core::{MayoAddress, MayoPublicKey, MayoSignature, MAYO3_PUBLIC_KEY_BYTES, MAYO3_SIGNATURE_BYTES};
use std::sync::Arc;
use tokio::sync::broadcast;
use wormhole_node::Mempool;
use wormhole_protocol::{
    CheckpointProof, FuzzyNoteCandidate, FuzzySyncQuery, MerkleProof, Note, WormholePublicInputs,
    WormholeTransaction, MERKLE_DEPTH, WORMHOLE_PUBLIC_INPUT_BYTES,
};
use wormhole_storage::WormholeStore;

#[derive(Clone)]
pub struct AppState {
    pub store: WormholeStore,
    pub mempool: Arc<Mempool>,
    pub ws_sender: broadcast::Sender<WsNotification>,
    pub address_notes: Arc<parking_lot::RwLock<std::collections::HashMap<String, Vec<ScannedNoteDto>>>>,
}

async fn cors_middleware(req: Request, next: Next) -> Response {
    let mut response = next.run(req).await;
    response.headers_mut().insert(ACCESS_CONTROL_ALLOW_ORIGIN, HeaderValue::from_static("*"));
    response.headers_mut().insert(ACCESS_CONTROL_ALLOW_METHODS, HeaderValue::from_static("GET, POST, OPTIONS"));
    response.headers_mut().insert(ACCESS_CONTROL_ALLOW_HEADERS, HeaderValue::from_static("*"));
    response
}

pub fn create_router(state: AppState) -> Router {
    Router::new()
        .route("/v1/tx/submit", post(submit_transaction))
        .route("/v1/tx/tiered/submit", post(submit_tiered_transaction))
        .route("/v1/faucet/claim", post(claim_faucet))
        .route("/v1/chain/tip", get(get_chain_tip))
        .route("/v1/chain/genesis", get(get_genesis_info))
        .route("/v1/chain/block/{height}", get(get_block_by_height))
        .route("/v1/chain/checkpoint/verify", post(verify_checkpoint_route))
        .route("/v1/wallet/notes/scan", post(scan_notes_for_address))
        .route("/v1/wallet/notes/fuzzy-scan", post(fuzzy_scan_route))
        .route("/v1/ws", get(websocket_handler))
        .layer(middleware::from_fn(cors_middleware))
        .layer(axum::extract::DefaultBodyLimit::max(4 * 1024 * 1024))
        .with_state(state)
}

/// POST /v1/tx/submit
async fn submit_transaction(
    State(state): State<AppState>,
    Json(payload): Json<TxSubmitRequest>,
) -> Result<Json<TxSubmitResponse>, (StatusCode, String)> {
    // 1. Decode public inputs (112 bytes)
    let pi_bytes = hex::decode(&payload.public_inputs_hex)
        .map_err(|e| (StatusCode::BAD_REQUEST, format!("Invalid public inputs hex: {e}")))?;
    if pi_bytes.len() != WORMHOLE_PUBLIC_INPUT_BYTES {
        return Err((StatusCode::BAD_REQUEST, format!("Public inputs must be {WORMHOLE_PUBLIC_INPUT_BYTES} bytes")));
    }
    let mut pi_arr = [0u8; WORMHOLE_PUBLIC_INPUT_BYTES];
    pi_arr.copy_from_slice(&pi_bytes);
    let public_inputs = WormholePublicInputs::from_bytes(&pi_arr);

    // 2. Fast O(1) nullifier check against persistent storage
    let is_spent = state
        .store
        .is_nullifier_spent(&public_inputs.nullifier)
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, format!("Storage error: {e}")))?;
    if is_spent {
        return Err((StatusCode::BAD_REQUEST, "Double spend rejected: Nullifier already spent on-chain".to_string()));
    }

    // 3. Decode sender public key (2,986 bytes) and signature (681 bytes)
    let pk_bytes = hex::decode(&payload.sender_public_key_hex)
        .map_err(|e| (StatusCode::BAD_REQUEST, format!("Invalid public key hex: {e}")))?;
    if pk_bytes.len() != MAYO3_PUBLIC_KEY_BYTES {
        return Err((StatusCode::BAD_REQUEST, format!("MAYO-3 public key must be {MAYO3_PUBLIC_KEY_BYTES} bytes")));
    }
    let mut pk_arr = [0u8; MAYO3_PUBLIC_KEY_BYTES];
    pk_arr.copy_from_slice(&pk_bytes);
    let sender_pk = MayoPublicKey::from_bytes(&pk_arr)
        .map_err(|e| (StatusCode::BAD_REQUEST, format!("Failed to parse MAYO-3 public key: {e}")))?;

    let sig_bytes = hex::decode(&payload.signature_hex)
        .map_err(|e| (StatusCode::BAD_REQUEST, format!("Invalid signature hex: {e}")))?;
    if sig_bytes.len() != MAYO3_SIGNATURE_BYTES {
        return Err((StatusCode::BAD_REQUEST, format!("MAYO-3 signature must be {MAYO3_SIGNATURE_BYTES} bytes")));
    }
    let mut sig_arr = [0u8; MAYO3_SIGNATURE_BYTES];
    sig_arr.copy_from_slice(&sig_bytes);
    let signature = MayoSignature::from_bytes(&sig_arr)
        .map_err(|e| (StatusCode::BAD_REQUEST, format!("Failed to parse MAYO-3 signature: {e}")))?;

    // 4. Verify MAYO-3 signature over transaction digest
    let digest = public_inputs.signing_digest();
    if !sender_pk.verify(&digest, &signature) {
        return Err((StatusCode::UNAUTHORIZED, "Invalid MAYO-3 signature for transaction statement".to_string()));
    }

    // 5. Decode input note & spending secret
    let input_blinding_b = hex::decode(&payload.input_blinding_hex)
        .map_err(|_| (StatusCode::BAD_REQUEST, "Invalid input blinding".to_string()))?;
    let spending_secret_b = hex::decode(&payload.spending_secret_hex)
        .map_err(|_| (StatusCode::BAD_REQUEST, "Invalid spending secret".to_string()))?;
    if input_blinding_b.len() != 32 || spending_secret_b.len() != 32 {
        return Err((StatusCode::BAD_REQUEST, "Blinding and secret must be 32 bytes".to_string()));
    }
    let mut input_blinding = [0u8; 32];
    input_blinding.copy_from_slice(&input_blinding_b);
    let mut spending_secret = [0u8; 32];
    spending_secret.copy_from_slice(&spending_secret_b);

    let input_note = Note::new(sender_pk.address(), payload.input_value, input_blinding);

    // 6. Decode output note
    let out_owner_b = hex::decode(&payload.output_owner)
        .map_err(|_| (StatusCode::BAD_REQUEST, "Invalid output owner hex".to_string()))?;
    let out_blinding_b = hex::decode(&payload.output_blinding_hex)
        .map_err(|_| (StatusCode::BAD_REQUEST, "Invalid output blinding hex".to_string()))?;
    if out_owner_b.len() != 32 || out_blinding_b.len() != 32 {
        return Err((StatusCode::BAD_REQUEST, "Output owner and blinding must be 32 bytes".to_string()));
    }
    let mut out_owner_arr = [0u8; 32];
    out_owner_arr.copy_from_slice(&out_owner_b);
    let mut out_blinding_arr = [0u8; 32];
    out_blinding_arr.copy_from_slice(&out_blinding_b);

    let output_note = Note::new(MayoAddress(out_owner_arr), payload.output_value, out_blinding_arr);

    // 7. Decode Merkle proof
    if payload.merkle_siblings_hex.len() != MERKLE_DEPTH {
        return Err((StatusCode::BAD_REQUEST, format!("Merkle proof must contain {MERKLE_DEPTH} siblings")));
    }
    let mut siblings = [[0u8; 32]; MERKLE_DEPTH];
    for (i, sib_hex) in payload.merkle_siblings_hex.iter().enumerate() {
        let b = hex::decode(sib_hex).map_err(|_| (StatusCode::BAD_REQUEST, "Invalid sibling hex".to_string()))?;
        if b.len() != 32 {
            return Err((StatusCode::BAD_REQUEST, "Sibling must be 32 bytes".to_string()));
        }
        siblings[i].copy_from_slice(&b);
    }
    let merkle_proof = MerkleProof {
        leaf_index: payload.merkle_leaf_index,
        siblings,
    };

    // 8. Construct full transaction and submit to mempool
    let tx = WormholeTransaction {
        public_inputs,
        input_note,
        spending_secret,
        merkle_proof,
        output_note,
        sender_public_key: sender_pk,
        signature,
    };

    state
        .mempool
        .submit(tx)
        .map_err(|e| (StatusCode::BAD_REQUEST, format!("Mempool submission failed: {e}")))?;

    let tx_hash = hex::encode(digest);
    let _ = state.ws_sender.send(WsNotification::TxAccepted {
        tx_hash: tx_hash.clone(),
        fee: public_inputs.fee,
    });

    Ok(Json(TxSubmitResponse {
        status: "accepted".to_string(),
        tx_hash,
        fee: public_inputs.fee,
    }))
}

/// POST /v1/tx/tiered/submit
async fn submit_tiered_transaction(
    State(state): State<AppState>,
    Json(payload): Json<TieredTxSubmitRequest>,
) -> Result<Json<TieredTxSubmitResponse>, (StatusCode, String)> {
    let pi_bytes = hex::decode(&payload.tiered_public_inputs_hex)
        .map_err(|e| (StatusCode::BAD_REQUEST, format!("Invalid tiered public inputs hex: {e}")))?;
    let pi = wormhole_protocol::TieredPublicInputs::decode(&pi_bytes)
        .map_err(|e| (StatusCode::BAD_REQUEST, format!("Failed to parse tiered public inputs: {e}")))?;

    // 1. Fast mempool preflight check before expensive signature verification
    state
        .mempool
        .fast_preflight_check(&pi.nullifiers, pi.fee)
        .map_err(|e| (StatusCode::BAD_REQUEST, e.to_string()))?;

    // 2. Verify nullifiers are unspent on disk (O(1) checks)
    for nf in &pi.nullifiers {
        let is_spent = state
            .store
            .is_nullifier_spent(nf)
            .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, format!("Storage error: {e}")))?;
        if is_spent {
            return Err((StatusCode::BAD_REQUEST, "Double spend rejected: Nullifier already spent on-chain".to_string()));
        }
    }

    // 2. Decode and verify MAYO-3 signature
    let pk_bytes = hex::decode(&payload.sender_public_key_hex)
        .map_err(|e| (StatusCode::BAD_REQUEST, format!("Invalid public key hex: {e}")))?;
    if pk_bytes.len() != MAYO3_PUBLIC_KEY_BYTES {
        return Err((StatusCode::BAD_REQUEST, "Invalid public key length".to_string()));
    }
    let mut pk_arr = [0u8; MAYO3_PUBLIC_KEY_BYTES];
    pk_arr.copy_from_slice(&pk_bytes);
    let sender_pk = MayoPublicKey::from_bytes(&pk_arr)
        .map_err(|e| (StatusCode::BAD_REQUEST, format!("Failed to parse MAYO-3 public key: {e}")))?;

    let sig_bytes = hex::decode(&payload.signature_hex)
        .map_err(|e| (StatusCode::BAD_REQUEST, format!("Invalid signature hex: {e}")))?;
    if sig_bytes.len() != MAYO3_SIGNATURE_BYTES {
        return Err((StatusCode::BAD_REQUEST, "Invalid signature length".to_string()));
    }
    let mut sig_arr = [0u8; MAYO3_SIGNATURE_BYTES];
    sig_arr.copy_from_slice(&sig_bytes);
    let signature = MayoSignature::from_bytes(&sig_arr)
        .map_err(|e| (StatusCode::BAD_REQUEST, format!("Failed to parse MAYO-3 signature: {e}")))?;

    let digest = pi.signing_digest();
    if !sender_pk.verify(&digest, &signature) {
        return Err((StatusCode::UNAUTHORIZED, "Invalid MAYO-3 signature for tiered transaction".to_string()));
    }

    let tx_hash = hex::encode(digest);
    let _ = state.ws_sender.send(WsNotification::TxAccepted {
        tx_hash: tx_hash.clone(),
        fee: pi.fee,
    });

    Ok(Json(TieredTxSubmitResponse {
        status: "accepted".to_string(),
        tx_hash,
        tier: pi.tier as u8,
        fee: pi.fee,
    }))
}

/// POST /v1/faucet/claim
async fn claim_faucet(
    State(state): State<AppState>,
    Json(payload): Json<FaucetClaimRequest>,
) -> Result<Json<FaucetClaimResponse>, (StatusCode, String)> {
    let amount = payload.amount.clamp(1, 1000);
    let mut random_blinding = [0u8; 32];
    rand::fill(&mut random_blinding);

    let mut hasher = blake3::Hasher::new();
    hasher.update(b"ONRS_FAUCET_NOTE_V1");
    hasher.update(payload.address.as_bytes());
    hasher.update(&amount.to_le_bytes());
    hasher.update(&random_blinding);
    let commitment = *hasher.finalize().as_bytes();
    let cm_hex = hex::encode(commitment);

    let tx_hash = hex::encode(blake3::hash(&commitment).as_bytes());

    let timestamp = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs();

    {
        let mut map = state.address_notes.write();
        let list = map.entry(payload.address.clone()).or_default();
        let id = (list.len() + 1) as u64;
        list.push(ScannedNoteDto {
            id,
            value: amount,
            commitment_hex: cm_hex.clone(),
            tx_hash: tx_hash.clone(),
            timestamp,
        });
    }

    let _ = state.ws_sender.send(WsNotification::TxAccepted {
        tx_hash: tx_hash.clone(),
        fee: 0,
    });

    Ok(Json(FaucetClaimResponse {
        status: "success".to_string(),
        commitment_hex: cm_hex,
        amount,
        tx_hash,
    }))
}

/// GET /v1/chain/tip
async fn get_chain_tip(State(state): State<AppState>) -> Result<Json<ChainTipResponse>, (StatusCode, String)> {
    let tip = state
        .store
        .get_chain_tip()
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;
    let (height, tip_hash) = tip.unwrap_or((0, [0u8; 32]));
    let state_root = state
        .store
        .get_state_root()
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;
    let note_count = state
        .store
        .get_note_count()
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;

    Ok(Json(ChainTipResponse {
        height,
        tip_hash: hex::encode(tip_hash),
        state_root: hex::encode(state_root),
        note_count,
    }))
}

/// GET /v1/chain/genesis
async fn get_genesis_info(State(state): State<AppState>) -> Result<Json<serde_json::Value>, (StatusCode, String)> {
    let summary = wormhole_node::get_genesis_summary();
    let current_mtp = state
        .store
        .get_chain_tip()
        .ok()
        .flatten()
        .and_then(|(h, _)| state.store.get_block_by_height(h).ok().flatten().map(|b| b.header.timestamp))
        .unwrap_or(0);

    let allocations: Vec<_> = summary
        .allocations
        .into_iter()
        .map(|alloc| {
            let is_locked = current_mtp < alloc.unlock_timestamp;
            let time_until_unlock_secs = if is_locked {
                alloc.unlock_timestamp.saturating_sub(current_mtp)
            } else {
                0
            };
            serde_json::json!({
                "index": alloc.index,
                "address": alloc.address,
                "amount_onrs": alloc.amount_onrs,
                "amount_atomic": alloc.amount_atomic,
                "unlock_timestamp": alloc.unlock_timestamp,
                "unlock_month": alloc.unlock_month,
                "note_commitment_hex": alloc.note_commitment_hex,
                "is_locked": is_locked,
                "time_until_unlock_secs": time_until_unlock_secs,
            })
        })
        .collect();

    Ok(Json(serde_json::json!({
        "network": "Onuros Wormhole Post-Quantum Testnet",
        "total_main_supply_onrs": summary.total_main_supply_onrs,
        "team_premine_total_onrs": summary.team_premine_total_onrs,
        "team_premine_percent": summary.team_premine_percent,
        "pow_mined_total_onrs": summary.pow_mined_total_onrs,
        "pow_mined_percent": summary.pow_mined_percent,
        "genesis_timestamp": summary.genesis_timestamp,
        "timelock_cliff_months": summary.timelock_cliff_months,
        "vesting_schedule_description": summary.vesting_schedule_description,
        "current_consensus_mtp": current_mtp,
        "allocations": allocations,
    })))
}

/// GET /v1/chain/block/:height
async fn get_block_by_height(
    State(state): State<AppState>,
    Path(height): Path<u64>,
) -> Result<Json<BlockResponse>, (StatusCode, String)> {
    let block = state
        .store
        .get_block_by_height(height)
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?
        .ok_or((StatusCode::NOT_FOUND, format!("Block at height {height} not found")))?;

    Ok(Json(BlockResponse::from(&block)))
}

/// POST /v1/chain/checkpoint/verify
async fn verify_checkpoint_route(
    Json(payload): Json<CheckpointProof>,
) -> Result<Json<serde_json::Value>, (StatusCode, String)> {
    payload
        .verify_checkpoint()
        .map_err(|e| (StatusCode::BAD_REQUEST, e.to_string()))?;

    Ok(Json(serde_json::json!({
        "status": "valid",
        "start_height": payload.start_height,
        "end_height": payload.end_height,
        "final_state_root": hex::encode(payload.final_state_root),
        "total_transactions": payload.total_transactions,
    })))
}

/// POST /v1/wallet/notes/scan
async fn scan_notes_for_address(
    State(state): State<AppState>,
    Json(payload): Json<NoteScanRequest>,
) -> Result<Json<NoteScanResponse>, (StatusCode, String)> {
    let total_notes = state
        .store
        .get_note_count()
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;
    let state_root = state
        .store
        .get_state_root()
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;

    let notes = state.address_notes.read().get(&payload.address).cloned().unwrap_or_default();

    Ok(Json(NoteScanResponse {
        address: payload.address,
        notes,
        total_notes_in_state: total_notes,
        current_state_root: hex::encode(state_root),
    }))
}

/// POST /v1/wallet/notes/fuzzy-scan
async fn fuzzy_scan_route(
    State(state): State<AppState>,
    Json(payload): Json<FuzzySyncQuery>,
) -> Result<Json<Vec<FuzzyNoteCandidate>>, (StatusCode, String)> {
    let total_notes = state
        .store
        .get_note_count()
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;
    let max = payload.max_results.clamp(16, 1000);
    let mut candidates = Vec::new();

    for idx in payload.start_leaf_index..total_notes {
        if candidates.len() >= max {
            break;
        }
        if let Ok(proof) = state.store.get_merkle_proof(idx) {
            let bucket = u16::from_be_bytes([proof.siblings[0][0], proof.siblings[0][1]]);
            if bucket == payload.bucket_id {
                candidates.push(FuzzyNoteCandidate {
                    leaf_index: idx,
                    commitment: proof.siblings[0],
                });
            }
        }
    }

    // Decoy padding: Pad response to a multiple of 16 (minimum 16) to prevent side-channel traffic analysis
    let padded_target = ((candidates.len() + 15) / 16).max(1) * 16;
    let mut decoy_idx = 0u64;
    while candidates.len() < padded_target {
        let mut decoy_hasher = blake3::Hasher::new();
        decoy_hasher.update(b"ONRS_DECOY_NOTE_V1");
        decoy_hasher.update(&payload.bucket_id.to_be_bytes());
        decoy_hasher.update(&decoy_idx.to_le_bytes());
        let decoy_cm = *decoy_hasher.finalize().as_bytes();

        candidates.push(FuzzyNoteCandidate {
            leaf_index: u64::MAX - decoy_idx,
            commitment: decoy_cm,
        });
        decoy_idx += 1;
    }

    Ok(Json(candidates))
}

/// GET /v1/ws
async fn websocket_handler(
    ws: WebSocketUpgrade,
    State(state): State<AppState>,
) -> Response {
    ws.on_upgrade(|socket| handle_websocket_connection(socket, state.ws_sender))
}

async fn handle_websocket_connection(
    mut socket: WebSocket,
    ws_sender: broadcast::Sender<WsNotification>,
) {
    let mut rx = ws_sender.subscribe();
    while let Ok(notification) = rx.recv().await {
        if let Ok(msg_text) = serde_json::to_string(&notification) {
            if socket.send(Message::Text(msg_text.into())).await.is_err() {
                break;
            }
        }
    }
}
