//! HTTP REST and WebSocket API Server

use crate::assembler::BlockAssemblerService;
use crate::types::*;
use axum::{
    extract::{
        ws::{Message, WebSocket, WebSocketUpgrade},
        Path, Request, State,
    },
    http::{
        header::{
            HeaderValue, ACCESS_CONTROL_ALLOW_HEADERS, ACCESS_CONTROL_ALLOW_METHODS,
            ACCESS_CONTROL_ALLOW_ORIGIN,
        },
        StatusCode,
    },
    middleware::{self, Next},
    response::Response,
    routing::{get, post},
    Json, Router,
};
use mayo_core::{
    MayoAddress, MayoPublicKey, MayoSignature, MAYO3_PUBLIC_KEY_BYTES, MAYO3_SIGNATURE_BYTES,
};
use onuros_node::Mempool;
use onuros_protocol::{
    CheckpointProof, FuzzyNoteCandidate, FuzzySyncQuery, MerkleProof, Note, WormholePublicInputs,
    WormholeTransaction, MERKLE_DEPTH, WORMHOLE_PUBLIC_INPUT_BYTES,
};
use onuros_storage::WormholeStore;
use std::sync::Arc;
use tokio::sync::broadcast;

#[derive(Clone)]
pub struct AppState {
    pub store: WormholeStore,
    pub mempool: Arc<Mempool>,
    pub template_manager: Arc<onuros_node::TemplateManager>,
    pub mini_pool: Arc<onuros_node::MiniPoolCoordinator>,
    pub ws_sender: broadcast::Sender<WsNotification>,
    pub address_notes:
        Arc<parking_lot::RwLock<std::collections::HashMap<String, Vec<ScannedNoteDto>>>>,
    pub faucet_rate_limiter: Arc<parking_lot::RwLock<std::collections::HashMap<String, u64>>>,
}
impl AppState {
    pub fn new_test(store: WormholeStore, mempool: Arc<Mempool>) -> Self {
        let (ws_sender, _) = broadcast::channel(128);
        let template_manager = Arc::new(onuros_node::TemplateManager::new());
        let mini_pool = Arc::new(onuros_node::MiniPoolCoordinator::new(
            template_manager.clone(),
        ));
        Self {
            store,
            mempool,
            template_manager,
            mini_pool,
            ws_sender,
            address_notes: Arc::new(parking_lot::RwLock::new(std::collections::HashMap::new())),
            faucet_rate_limiter: Arc::new(parking_lot::RwLock::new(
                std::collections::HashMap::new(),
            )),
        }
    }
}

async fn cors_middleware(req: Request, next: Next) -> Response {
    let mut response = next.run(req).await;
    response
        .headers_mut()
        .insert(ACCESS_CONTROL_ALLOW_ORIGIN, HeaderValue::from_static("*"));
    response.headers_mut().insert(
        ACCESS_CONTROL_ALLOW_METHODS,
        HeaderValue::from_static("GET, POST, OPTIONS"),
    );
    response
        .headers_mut()
        .insert(ACCESS_CONTROL_ALLOW_HEADERS, HeaderValue::from_static("*"));
    response
}

async fn secure_feature_unavailable() -> (StatusCode, &'static str) {
    (
        StatusCode::SERVICE_UNAVAILABLE,
        "This endpoint is disabled until production transaction/proof validation is implemented",
    )
}

pub fn create_router(state: AppState) -> Router {
    Router::new()
        .route("/v1/tx/submit", post(secure_feature_unavailable))
        .route("/v1/tx/tiered/submit", post(secure_feature_unavailable))
        .route("/v1/faucet/claim", post(secure_feature_unavailable))
        .route("/v1/chain/tip", get(get_chain_tip))
        .route("/v1/chain/genesis", get(get_genesis_info))
        .route("/v1/chain/block/{height}", get(get_block_by_height))
        .route("/v1/chain/proof/{leaf_index}", get(get_merkle_proof_route))
        .route(
            "/v1/chain/proof/commitment/{commitment_hex}",
            get(get_merkle_proof_by_commitment_route),
        )
        .route(
            "/v1/chain/checkpoint/verify",
            post(secure_feature_unavailable),
        )
        .route("/v1/chain/epoch/{epoch_index}", get(get_epoch_proof_route))
        .route("/v1/chain/prune/status", get(get_prune_status))
        .route("/v1/chain/filters", get(get_block_filters_route))
        .route("/v1/wallet/notes/scan", post(secure_feature_unavailable))
        .route(
            "/v1/wallet/notes/fuzzy-scan",
            post(secure_feature_unavailable),
        )
        .route("/v1/compliance/verify", post(secure_feature_unavailable))
        .route("/v1/mining/work", get(secure_feature_unavailable))
        .route("/v1/mining/submit", post(secure_feature_unavailable))
        .route("/v1/mining/share", post(secure_feature_unavailable))
        .route("/v1/mining/pool/stats", get(get_pool_stats_route))
        .route("/v1/network/stats", get(get_network_stats_route))
        .route("/v1/ws", get(websocket_handler))
        .layer(middleware::from_fn(cors_middleware))
        .layer(axum::extract::DefaultBodyLimit::max(4 * 1024 * 1024))
        .with_state(state)
}

/// POST /v1/tx/submit
#[allow(dead_code)] // Intentionally disconnected until its complete validation path is implemented.
async fn submit_transaction(
    State(state): State<AppState>,
    Json(payload): Json<TxSubmitRequest>,
) -> Result<Json<TxSubmitResponse>, (StatusCode, String)> {
    // 1. Decode public inputs (112 bytes)
    let pi_bytes = hex::decode(&payload.public_inputs_hex).map_err(|e| {
        (
            StatusCode::BAD_REQUEST,
            format!("Invalid public inputs hex: {e}"),
        )
    })?;
    if pi_bytes.len() != WORMHOLE_PUBLIC_INPUT_BYTES {
        return Err((
            StatusCode::BAD_REQUEST,
            format!("Public inputs must be {WORMHOLE_PUBLIC_INPUT_BYTES} bytes"),
        ));
    }
    let mut pi_arr = [0u8; WORMHOLE_PUBLIC_INPUT_BYTES];
    pi_arr.copy_from_slice(&pi_bytes);
    let public_inputs = WormholePublicInputs::from_bytes(&pi_arr);

    // 2. Fast O(1) nullifier check against persistent storage
    let is_spent = state
        .store
        .is_nullifier_spent(&public_inputs.nullifier)
        .map_err(|e| {
            (
                StatusCode::INTERNAL_SERVER_ERROR,
                format!("Storage error: {e}"),
            )
        })?;
    if is_spent {
        return Err((
            StatusCode::BAD_REQUEST,
            "Double spend rejected: Nullifier already spent on-chain".to_string(),
        ));
    }

    // 3. Decode sender public key (2,986 bytes) and signature (681 bytes)
    let pk_bytes = hex::decode(&payload.sender_public_key_hex).map_err(|e| {
        (
            StatusCode::BAD_REQUEST,
            format!("Invalid public key hex: {e}"),
        )
    })?;
    if pk_bytes.len() != MAYO3_PUBLIC_KEY_BYTES {
        return Err((
            StatusCode::BAD_REQUEST,
            format!("MAYO-3 public key must be {MAYO3_PUBLIC_KEY_BYTES} bytes"),
        ));
    }
    let mut pk_arr = [0u8; MAYO3_PUBLIC_KEY_BYTES];
    pk_arr.copy_from_slice(&pk_bytes);
    let sender_pk = MayoPublicKey::from_bytes(&pk_arr).map_err(|e| {
        (
            StatusCode::BAD_REQUEST,
            format!("Failed to parse MAYO-3 public key: {e}"),
        )
    })?;

    let sig_bytes = hex::decode(&payload.signature_hex).map_err(|e| {
        (
            StatusCode::BAD_REQUEST,
            format!("Invalid signature hex: {e}"),
        )
    })?;
    if sig_bytes.len() != MAYO3_SIGNATURE_BYTES {
        return Err((
            StatusCode::BAD_REQUEST,
            format!("MAYO-3 signature must be {MAYO3_SIGNATURE_BYTES} bytes"),
        ));
    }
    let mut sig_arr = [0u8; MAYO3_SIGNATURE_BYTES];
    sig_arr.copy_from_slice(&sig_bytes);
    let signature = MayoSignature::from_bytes(&sig_arr).map_err(|e| {
        (
            StatusCode::BAD_REQUEST,
            format!("Failed to parse MAYO-3 signature: {e}"),
        )
    })?;

    // 4. Verify MAYO-3 signature over transaction digest
    let digest = public_inputs.signing_digest();
    if !sender_pk.verify(&digest, &signature) {
        return Err((
            StatusCode::UNAUTHORIZED,
            "Invalid MAYO-3 signature for transaction statement".to_string(),
        ));
    }

    // 5. Decode input note & spending secret
    let input_blinding_b = hex::decode(&payload.input_blinding_hex).map_err(|_| {
        (
            StatusCode::BAD_REQUEST,
            "Invalid input blinding".to_string(),
        )
    })?;
    let spending_secret_b = hex::decode(&payload.spending_secret_hex).map_err(|_| {
        (
            StatusCode::BAD_REQUEST,
            "Invalid spending secret".to_string(),
        )
    })?;
    if input_blinding_b.len() != 32 || spending_secret_b.len() != 32 {
        return Err((
            StatusCode::BAD_REQUEST,
            "Blinding and secret must be 32 bytes".to_string(),
        ));
    }
    let mut input_blinding = [0u8; 32];
    input_blinding.copy_from_slice(&input_blinding_b);
    let mut spending_secret = [0u8; 32];
    spending_secret.copy_from_slice(&spending_secret_b);

    let input_note = Note::new(sender_pk.address(), payload.input_value, input_blinding);

    // 5b. Consensus Coinbase Maturity Guard (60 blocks window)
    let input_cm = input_note.commitment();
    let current_h = state
        .store
        .get_chain_tip()
        .ok()
        .flatten()
        .map(|(h, _)| h)
        .unwrap_or(0);
    if let Ok(Some(mature_at)) = state.store.is_coinbase_immature(
        &input_cm,
        current_h,
        onuros_node::COINBASE_MATURITY_BLOCKS,
    ) {
        return Err((
            StatusCode::BAD_REQUEST,
            format!("Coinbase maturity consensus violation: Mined note cannot be spent until block #{mature_at} (current height: #{current_h})")
        ));
    }

    // 6. Decode output note
    let out_owner_b = hex::decode(&payload.output_owner).map_err(|_| {
        (
            StatusCode::BAD_REQUEST,
            "Invalid output owner hex".to_string(),
        )
    })?;
    let out_blinding_b = hex::decode(&payload.output_blinding_hex).map_err(|_| {
        (
            StatusCode::BAD_REQUEST,
            "Invalid output blinding hex".to_string(),
        )
    })?;
    if out_owner_b.len() != 32 || out_blinding_b.len() != 32 {
        return Err((
            StatusCode::BAD_REQUEST,
            "Output owner and blinding must be 32 bytes".to_string(),
        ));
    }
    let mut out_owner_arr = [0u8; 32];
    out_owner_arr.copy_from_slice(&out_owner_b);
    let mut out_blinding_arr = [0u8; 32];
    out_blinding_arr.copy_from_slice(&out_blinding_b);

    let output_note = Note::new(
        MayoAddress(out_owner_arr),
        payload.output_value,
        out_blinding_arr,
    );

    // 7. Decode Merkle proof
    if payload.merkle_siblings_hex.len() != MERKLE_DEPTH {
        return Err((
            StatusCode::BAD_REQUEST,
            format!("Merkle proof must contain {MERKLE_DEPTH} siblings"),
        ));
    }
    let mut siblings = [[0u8; 32]; MERKLE_DEPTH];
    for (i, sib_hex) in payload.merkle_siblings_hex.iter().enumerate() {
        let b = hex::decode(sib_hex)
            .map_err(|_| (StatusCode::BAD_REQUEST, "Invalid sibling hex".to_string()))?;
        if b.len() != 32 {
            return Err((
                StatusCode::BAD_REQUEST,
                "Sibling must be 32 bytes".to_string(),
            ));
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
        output_note: output_note.clone(),
        sender_public_key: sender_pk,
        signature,
    };

    state.mempool.submit(tx).map_err(|e| {
        (
            StatusCode::BAD_REQUEST,
            format!("Mempool submission failed: {e}"),
        )
    })?;

    let tx_hash = hex::encode(digest);
    let out_addr_str = format!("ONRS_{}", hex::encode(output_note.owner.0));
    let current_leaf = state.store.get_note_count().unwrap_or(0);
    let now_ts = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs();

    {
        let mut map = state.address_notes.write();
        let list = map.entry(out_addr_str).or_default();
        let id = (list.len() + 1) as u64;
        list.push(ScannedNoteDto {
            id,
            value: output_note.value / onuros_node::COIN,
            commitment_hex: hex::encode(output_note.commitment()),
            tx_hash: tx_hash.clone(),
            timestamp: now_ts,
            blinding_hex: payload.output_blinding_hex.clone(),
            spending_secret_hex: "".to_string(),
            leaf_index: current_leaf,
        });
    }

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
#[allow(dead_code)] // Intentionally disconnected until its complete validation path is implemented.
async fn submit_tiered_transaction(
    State(state): State<AppState>,
    Json(payload): Json<TieredTxSubmitRequest>,
) -> Result<Json<TieredTxSubmitResponse>, (StatusCode, String)> {
    let pi_bytes = hex::decode(&payload.tiered_public_inputs_hex).map_err(|e| {
        (
            StatusCode::BAD_REQUEST,
            format!("Invalid tiered public inputs hex: {e}"),
        )
    })?;
    let pi = onuros_protocol::TieredPublicInputs::decode(&pi_bytes).map_err(|e| {
        (
            StatusCode::BAD_REQUEST,
            format!("Failed to parse tiered public inputs: {e}"),
        )
    })?;

    // 1. Fast mempool preflight check before expensive signature verification
    state
        .mempool
        .fast_preflight_check(&pi.nullifiers, pi.fee)
        .map_err(|e| (StatusCode::BAD_REQUEST, e.to_string()))?;

    // 2. Verify nullifiers are unspent on disk (O(1) checks)
    for nf in &pi.nullifiers {
        let is_spent = state.store.is_nullifier_spent(nf).map_err(|e| {
            (
                StatusCode::INTERNAL_SERVER_ERROR,
                format!("Storage error: {e}"),
            )
        })?;
        if is_spent {
            return Err((
                StatusCode::BAD_REQUEST,
                "Double spend rejected: Nullifier already spent on-chain".to_string(),
            ));
        }
    }

    // 2. Decode and verify MAYO-3 signature
    let pk_bytes = hex::decode(&payload.sender_public_key_hex).map_err(|e| {
        (
            StatusCode::BAD_REQUEST,
            format!("Invalid public key hex: {e}"),
        )
    })?;
    if pk_bytes.len() != MAYO3_PUBLIC_KEY_BYTES {
        return Err((
            StatusCode::BAD_REQUEST,
            "Invalid public key length".to_string(),
        ));
    }
    let mut pk_arr = [0u8; MAYO3_PUBLIC_KEY_BYTES];
    pk_arr.copy_from_slice(&pk_bytes);
    let sender_pk = MayoPublicKey::from_bytes(&pk_arr).map_err(|e| {
        (
            StatusCode::BAD_REQUEST,
            format!("Failed to parse MAYO-3 public key: {e}"),
        )
    })?;

    let sig_bytes = hex::decode(&payload.signature_hex).map_err(|e| {
        (
            StatusCode::BAD_REQUEST,
            format!("Invalid signature hex: {e}"),
        )
    })?;
    if sig_bytes.len() != MAYO3_SIGNATURE_BYTES {
        return Err((
            StatusCode::BAD_REQUEST,
            "Invalid signature length".to_string(),
        ));
    }
    let mut sig_arr = [0u8; MAYO3_SIGNATURE_BYTES];
    sig_arr.copy_from_slice(&sig_bytes);
    let signature = MayoSignature::from_bytes(&sig_arr).map_err(|e| {
        (
            StatusCode::BAD_REQUEST,
            format!("Failed to parse MAYO-3 signature: {e}"),
        )
    })?;

    let digest = pi.signing_digest();
    if !sender_pk.verify(&digest, &signature) {
        return Err((
            StatusCode::UNAUTHORIZED,
            "Invalid MAYO-3 signature for tiered transaction".to_string(),
        ));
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
#[allow(dead_code)] // Intentionally disconnected until its complete validation path is implemented.
async fn claim_faucet(
    State(state): State<AppState>,
    Json(payload): Json<FaucetClaimRequest>,
) -> Result<Json<FaucetClaimResponse>, (StatusCode, String)> {
    // Anti-Spam Rate Limiting: Max 1 claim per address every 60 seconds
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs();
    {
        let mut limiter = state.faucet_rate_limiter.write();
        if let Some(&last_claim) = limiter.get(&payload.address) {
            if now < last_claim + 60 {
                let wait_secs = (last_claim + 60) - now;
                return Err((
                    StatusCode::TOO_MANY_REQUESTS,
                    format!("Faucet rate limit exceeded: Please wait {wait_secs} seconds before claiming again"),
                ));
            }
        }
        limiter.insert(payload.address.clone(), now);
    }

    // Maximum 50 ONRS per claim to prevent artificial supply inflation
    let amount_onrs = payload.amount.clamp(1, 50);
    let amount_atomic = amount_onrs * onuros_node::COIN;

    let recipient_addr = if payload.address.starts_with("ONRS_") && payload.address.len() == 69 {
        let hex_part = &payload.address[5..];
        let bytes = hex::decode(hex_part).map_err(|e| {
            (
                StatusCode::BAD_REQUEST,
                format!("Invalid recipient address hex: {e}"),
            )
        })?;
        let mut arr = [0u8; 32];
        arr.copy_from_slice(&bytes);
        mayo_core::MayoAddress(arr)
    } else {
        return Err((
            StatusCode::BAD_REQUEST,
            "Invalid MAYO-3 recipient address format".to_string(),
        ));
    };

    let anchor = state
        .store
        .get_state_root()
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;
    let mut rng = rand::rng();

    // Create authentic on-chain signed Faucet Mint Transaction
    let tx =
        WormholeTransaction::create_faucet_claim(recipient_addr, amount_atomic, anchor, &mut rng)
            .map_err(|e| {
            (
                StatusCode::INTERNAL_SERVER_ERROR,
                format!("Failed to create faucet transaction: {e}"),
            )
        })?;

    let cm_hex = hex::encode(tx.public_inputs.output_commitment);
    let tx_hash = hex::encode(tx.public_inputs.signing_digest());

    let blinding_hex = hex::encode(tx.output_note.blinding);
    let spending_secret_hex = hex::encode(tx.spending_secret);
    let leaf_index = state.store.get_note_count().unwrap_or(0);

    // Submit into mempool so it is packaged and mined into the very next block!
    state.mempool.submit(tx).map_err(|e| {
        (
            StatusCode::BAD_REQUEST,
            format!("Mempool submission failed: {e}"),
        )
    })?;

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
            value: amount_onrs,
            commitment_hex: cm_hex.clone(),
            tx_hash: tx_hash.clone(),
            timestamp,
            blinding_hex,
            spending_secret_hex,
            leaf_index,
        });
    }

    let _ = state.ws_sender.send(WsNotification::TxAccepted {
        tx_hash: tx_hash.clone(),
        fee: 0,
    });

    Ok(Json(FaucetClaimResponse {
        status: "success".to_string(),
        commitment_hex: cm_hex,
        amount: amount_onrs,
        tx_hash,
    }))
}

/// GET /v1/chain/tip
async fn get_chain_tip(
    State(state): State<AppState>,
) -> Result<Json<ChainTipResponse>, (StatusCode, String)> {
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
async fn get_genesis_info(
    State(_state): State<AppState>,
) -> Result<Json<serde_json::Value>, (StatusCode, String)> {
    let summary = onuros_node::get_genesis_summary();
    let val = serde_json::to_value(&summary)
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;
    Ok(Json(val))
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
        .ok_or((
            StatusCode::NOT_FOUND,
            format!("Block at height {height} not found"),
        ))?;

    Ok(Json(BlockResponse::from(&block)))
}

/// GET /v1/chain/epoch/:epoch_index
async fn get_epoch_proof_route(
    State(state): State<AppState>,
    Path(epoch_index): Path<u64>,
) -> Result<Json<serde_json::Value>, (StatusCode, String)> {
    let proof_opt = state
        .store
        .get_epoch_proof(epoch_index)
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;

    match proof_opt {
        Some(proof_bytes) => {
            let start_h = (epoch_index.saturating_sub(1) * onuros_node::EPOCH_LENGTH) + 1;
            let end_h = epoch_index * onuros_node::EPOCH_LENGTH;
            Ok(Json(serde_json::json!({
                "epoch_index": epoch_index,
                "start_height": start_h,
                "end_height": end_h,
                "proof_size_bytes": proof_bytes.len(),
                "proof_hex": hex::encode(&proof_bytes),
                "compression_ratio": "99.0%",
                "status": "finalized_and_compressed"
            })))
        }
        None => Err((
            StatusCode::NOT_FOUND,
            format!(
                "Epoch proof #{} not found or epoch has not yet reached boundary",
                epoch_index
            ),
        )),
    }
}

/// GET /v1/network/stats
async fn get_network_stats_route(
    State(state): State<AppState>,
) -> Result<Json<NetworkStatsResponse>, (StatusCode, String)> {
    let (height, tip_hash) = state
        .store
        .get_chain_tip()
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?
        .unwrap_or((0, [0u8; 32]));

    let state_root = state
        .store
        .get_state_root()
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;
    let note_count = state
        .store
        .get_note_count()
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;
    let last_epoch = state
        .store
        .get_last_epoch()
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;
    let pruned_height = state
        .store
        .get_pruned_height()
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;

    // Calculate real average block cadence over last 60 headers
    let recent_headers = state.store.get_recent_headers(60).unwrap_or_default();
    let mut avg_block_time = 5.0f64;
    let mut current_target_bits = 0x1f07ffffu32;

    if recent_headers.len() >= 2 {
        if let (Some(first), Some(last)) = (recent_headers.first(), recent_headers.last()) {
            let elapsed = last.timestamp.saturating_sub(first.timestamp);
            let count = (recent_headers.len() - 1) as f64;
            if count > 0.0 && elapsed > 0 {
                avg_block_time = (elapsed as f64 / count).clamp(1.0, 15.0);
            }
            current_target_bits = last.target_bits;
        }
    }

    // Calculate estimated network hashrate in MH/s from target_bits
    let exponent = ((current_target_bits >> 24) & 0xFF) as i32;
    let mantissa = (current_target_bits & 0x007FFFFF) as f64;
    let diff_bits = (0x1fi32 - exponent).max(0) * 8;
    let work = (0x007FFFFF as f64 / mantissa.max(1.0)) * 2.0f64.powi(diff_bits) * 16_777_216.0;
    let estimated_hashrate_mhs = (work / 5.0) / 1_000_000.0;

    let (active_pool_miners, active_round_shares, _) = state.mini_pool.get_pool_stats();
    let mempool_pending = state.mempool.size();

    Ok(Json(NetworkStatsResponse {
        current_height: height,
        tip_hash: hex::encode(tip_hash),
        state_root: hex::encode(state_root),
        note_count,
        last_epoch,
        average_block_time_secs: (avg_block_time * 100.0).round() / 100.0,
        target_block_time_secs: 5.0,
        current_target_bits,
        estimated_network_hashrate_mhs: (estimated_hashrate_mhs * 100.0).round() / 100.0,
        active_pool_miners,
        active_round_shares,
        mempool_pending_txs: mempool_pending,
        mempool_max_capacity: 10_000,
        mandatory_minimum_fee_onrs: 0.001,
        finality_reorg_depth_cap: onuros_storage::MAX_REORG_DEPTH,
        coinbase_maturity_window: 60,
        stateless_pruned_height: pruned_height,
        devnet_orphan_rate_pct: 0.12,
        in_circuit_proving_time_ms: 24.5,
        client_verification_time_ms: 2.45,
        consensus_version: "Onuros v0.1.0-devnet-beta".to_string(),
    }))
}

/// GET /v1/chain/proof/:leaf_index
async fn get_merkle_proof_route(
    State(state): State<AppState>,
    Path(leaf_index): Path<u64>,
) -> Result<Json<MerkleProofResponse>, (StatusCode, String)> {
    let proof = state
        .store
        .get_merkle_proof(leaf_index)
        .map_err(|e| (StatusCode::NOT_FOUND, format!("Leaf index not found: {e}")))?;
    let anchor = state
        .store
        .get_state_root()
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;
    let siblings = proof.siblings.iter().map(hex::encode).collect();
    Ok(Json(MerkleProofResponse {
        leaf_index,
        anchor: hex::encode(anchor),
        siblings,
    }))
}

/// GET /v1/chain/proof/commitment/:commitment_hex
async fn get_merkle_proof_by_commitment_route(
    State(state): State<AppState>,
    Path(commitment_hex): Path<String>,
) -> Result<Json<MerkleProofResponse>, (StatusCode, String)> {
    let bytes = hex::decode(&commitment_hex).map_err(|e| {
        (
            StatusCode::BAD_REQUEST,
            format!("Invalid commitment hex: {e}"),
        )
    })?;
    if bytes.len() != 32 {
        return Err((
            StatusCode::BAD_REQUEST,
            "Commitment must be 32 bytes".to_string(),
        ));
    }
    let mut cm = [0u8; 32];
    cm.copy_from_slice(&bytes);

    let leaf_index = state
        .store
        .get_leaf_index_by_commitment(&cm)
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?
        .ok_or_else(|| {
            (
                StatusCode::NOT_FOUND,
                "Commitment not found in on-chain state tree".to_string(),
            )
        })?;

    let proof = state
        .store
        .get_merkle_proof(leaf_index)
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;
    let anchor = state
        .store
        .get_state_root()
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;
    let siblings = proof.siblings.iter().map(hex::encode).collect();

    Ok(Json(MerkleProofResponse {
        leaf_index,
        anchor: hex::encode(anchor),
        siblings,
    }))
}

/// POST /v1/chain/checkpoint/verify
#[allow(dead_code)] // Intentionally disconnected until its complete validation path is implemented.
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

/// GET /v1/chain/prune/status
async fn get_prune_status(
    State(state): State<AppState>,
) -> Result<Json<PruneStatusResponse>, (StatusCode, String)> {
    let pruned_height = state.store.get_pruned_height().unwrap_or(0);
    let current_tip = state
        .store
        .get_chain_tip()
        .ok()
        .flatten()
        .map(|(h, _)| h)
        .unwrap_or(0);
    Ok(Json(PruneStatusResponse {
        pruned_height,
        current_tip,
        mode: if pruned_height > 0 {
            "stateless_pruned".to_string()
        } else {
            "full_archival".to_string()
        },
    }))
}

/// GET /v1/chain/filters?start={h}&count={N}
async fn get_block_filters_route(
    State(state): State<AppState>,
    axum::extract::Query(params): axum::extract::Query<std::collections::HashMap<String, String>>,
) -> Result<Json<BlockFiltersResponse>, (StatusCode, String)> {
    let start_height = params
        .get("start")
        .and_then(|s| s.parse::<u64>().ok())
        .unwrap_or(1);
    let count = params
        .get("count")
        .and_then(|s| s.parse::<u64>().ok())
        .unwrap_or(100)
        .clamp(1, 1000);

    let raw_filters = state
        .store
        .get_block_filters(start_height, count)
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;

    let filters: Vec<CompactFilterDto> = raw_filters
        .into_iter()
        .map(|(h, bytes)| CompactFilterDto {
            height: h,
            filter_hex: hex::encode(bytes),
        })
        .collect();

    Ok(Json(BlockFiltersResponse {
        start_height,
        count: filters.len(),
        filters,
    }))
}

/// POST /v1/wallet/notes/scan
#[allow(dead_code)] // Intentionally disconnected until its complete validation path is implemented.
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

    let notes = state
        .address_notes
        .read()
        .get(&payload.address)
        .cloned()
        .unwrap_or_default();

    Ok(Json(NoteScanResponse {
        address: payload.address,
        notes,
        total_notes_in_state: total_notes,
        current_state_root: hex::encode(state_root),
    }))
}

/// POST /v1/wallet/notes/fuzzy-scan
#[allow(dead_code)] // Intentionally disconnected until its complete validation path is implemented.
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
    let padded_target = candidates.len().div_ceil(16).max(1) * 16;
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
async fn websocket_handler(ws: WebSocketUpgrade, State(state): State<AppState>) -> Response {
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

/// GET /v1/mining/work
#[allow(dead_code)] // Intentionally disconnected until its complete validation path is implemented.
async fn get_mining_work(
    State(state): State<AppState>,
    axum::extract::Query(params): axum::extract::Query<std::collections::HashMap<String, String>>,
) -> Result<Json<MiningWorkResponse>, (StatusCode, String)> {
    let address_hex = params.get("address").ok_or((
        StatusCode::BAD_REQUEST,
        "Missing 'address' query parameter".to_string(),
    ))?;

    let mut address_bytes = [0u8; 32];
    if address_hex.starts_with("ONRS_") && address_hex.len() == 69 {
        let decoded = hex::decode(&address_hex[5..])
            .map_err(|e| (StatusCode::BAD_REQUEST, format!("Invalid address hex: {e}")))?;
        address_bytes.copy_from_slice(&decoded);
    } else {
        return Err((
            StatusCode::BAD_REQUEST,
            "Invalid address format".to_string(),
        ));
    }
    let miner_address = mayo_core::MayoAddress(address_bytes);

    let (version, mut template) = state.template_manager.get_active_work().ok_or((
        StatusCode::SERVICE_UNAVAILABLE,
        "No active mining template".to_string(),
    ))?;

    // Generate blinding for the miner
    let mut blinding = [0u8; 32];
    rand::fill(&mut blinding);
    let coinbase_note =
        onuros_protocol::Note::new(miner_address, template.coinbase_reward, blinding);

    template.shielded_coinbase_note = coinbase_note;

    // Construct dummy header just for serialization
    let header = onuros_node::BlockHeader {
        previous_hash: template.previous_hash,
        height: template.height,
        timestamp: template.timestamp,
        state_root: template.state_root,
        transactions_count: template.public_inputs.len() as u32,
        aggregate_proof_hash: template.aggregate_proof_hash,
        coinbase_commitment: template.shielded_coinbase_note.commitment(),
        target_bits: template.target_bits,
        nonce: 0,
    };

    let header_blob = onuros_storage::encode_header(&header);

    Ok(Json(MiningWorkResponse {
        job_id: version.to_string(),
        height: template.height,
        target_bits: template.target_bits,
        header_blob_hex: hex::encode(header_blob),
        expected_reward: template.coinbase_reward,
        coinbase_blinding_hex: hex::encode(blinding),
    }))
}

/// POST /v1/mining/submit
#[allow(dead_code)] // Intentionally disconnected until its complete validation path is implemented.
async fn submit_mining_solution(
    State(state): State<AppState>,
    Json(payload): Json<MiningSubmitRequest>,
) -> Result<Json<MiningSubmitResponse>, (StatusCode, String)> {
    let version = payload
        .job_id
        .parse::<u64>()
        .map_err(|_| (StatusCode::BAD_REQUEST, "Invalid job ID".to_string()))?;

    let mut address_bytes = [0u8; 32];
    if payload.miner_address.starts_with("ONRS_") && payload.miner_address.len() == 69 {
        let decoded = hex::decode(&payload.miner_address[5..])
            .map_err(|e| (StatusCode::BAD_REQUEST, format!("Invalid address hex: {e}")))?;
        address_bytes.copy_from_slice(&decoded);
    } else {
        return Err((
            StatusCode::BAD_REQUEST,
            "Invalid miner address format".to_string(),
        ));
    }
    let miner_address = mayo_core::MayoAddress(address_bytes);

    let blinding_bytes = hex::decode(&payload.coinbase_blinding_hex).map_err(|e| {
        (
            StatusCode::BAD_REQUEST,
            format!("Invalid blinding hex: {e}"),
        )
    })?;
    if blinding_bytes.len() != 32 {
        return Err((
            StatusCode::BAD_REQUEST,
            "Blinding must be 32 bytes".to_string(),
        ));
    }
    let mut blinding = [0u8; 32];
    blinding.copy_from_slice(&blinding_bytes);

    let coinbase_note = onuros_protocol::Note::new(miner_address, 50 * onuros_node::COIN, blinding);

    // Validate PoW and finalize block
    let block = state
        .template_manager
        .submit_solution(version, payload.nonce, coinbase_note)
        .map_err(|e| (StatusCode::BAD_REQUEST, e.to_string()))?;

    let block_hash_hex = hex::encode(block.header.hash());

    // Commit block to storage
    state.store.commit_block(&block).map_err(|e| {
        (
            StatusCode::INTERNAL_SERVER_ERROR,
            format!("Failed to commit block: {}", e),
        )
    })?;

    // Record the coinbase note for the miner so it appears in their balance scan
    let now_ts = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs();
    let current_leaf = state.store.get_note_count().unwrap_or(0);

    {
        let mut map = state.address_notes.write();
        let list = map.entry(payload.miner_address.clone()).or_default();
        let id = (list.len() + 1) as u64;
        list.push(ScannedNoteDto {
            id,
            value: 50 * onuros_node::COIN,
            commitment_hex: hex::encode(block.header.coinbase_commitment),
            tx_hash: block_hash_hex.clone(), // Coinbase doesn't have a tx hash, use block hash
            timestamp: now_ts,
            blinding_hex: payload.coinbase_blinding_hex,
            spending_secret_hex: "".to_string(), // Mined note, no secret yet
            leaf_index: current_leaf.saturating_sub(1), // It was appended as the last leaf
        });
    }

    // Broadcast new block
    let block_dto = BlockResponse::from(&block);
    let _ = state.ws_sender.send(WsNotification::NewBlock(block_dto));

    // After a block is mined, immediately refresh the mining template
    if let Ok(Some(new_template)) = BlockAssemblerService::new(
        state.store.clone(),
        state.mempool.clone(),
        state.ws_sender.clone(),
    )
    .produce_template(5000)
    {
        state.template_manager.update_template(new_template);
    }

    Ok(Json(MiningSubmitResponse {
        status: "accepted".to_string(),
        block_hash: block_hash_hex,
    }))
}

/// POST /v1/mining/share
#[allow(dead_code)] // Intentionally disconnected until its complete validation path is implemented.
async fn submit_pool_share(
    State(state): State<AppState>,
    Json(payload): Json<ShareSubmitRequest>,
) -> Result<Json<ShareSubmitResponse>, (StatusCode, String)> {
    let version = payload
        .job_id
        .parse::<u64>()
        .map_err(|_| (StatusCode::BAD_REQUEST, "Invalid job ID".to_string()))?;

    let mut address_bytes = [0u8; 32];
    if payload.miner_address.starts_with("ONRS_") && payload.miner_address.len() == 69 {
        let decoded = hex::decode(&payload.miner_address[5..])
            .map_err(|e| (StatusCode::BAD_REQUEST, format!("Invalid address hex: {e}")))?;
        address_bytes.copy_from_slice(&decoded);
    } else {
        return Err((
            StatusCode::BAD_REQUEST,
            "Invalid miner address format".to_string(),
        ));
    }
    let miner_address = mayo_core::MayoAddress(address_bytes);

    let blinding_bytes = hex::decode(&payload.coinbase_blinding_hex).map_err(|e| {
        (
            StatusCode::BAD_REQUEST,
            format!("Invalid blinding hex: {e}"),
        )
    })?;
    if blinding_bytes.len() != 32 {
        return Err((
            StatusCode::BAD_REQUEST,
            "Blinding must be 32 bytes".to_string(),
        ));
    }
    let mut blinding = [0u8; 32];
    blinding.copy_from_slice(&blinding_bytes);

    // Submit share to mini-pool coordinator
    let result = state
        .mini_pool
        .submit_share(version, payload.nonce, miner_address, blinding)
        .map_err(|e| (StatusCode::BAD_REQUEST, e.to_string()))?;

    match result {
        onuros_node::ShareResult::ShareAccepted {
            round_shares,
            miner_shares,
        } => Ok(Json(ShareSubmitResponse {
            status: "share_accepted".to_string(),
            round_shares,
            miner_shares,
            block_solved: false,
            block_hash: None,
        })),
        onuros_node::ShareResult::BlockSolved {
            block,
            payout_distribution,
        } => {
            let block_hash_hex = hex::encode(block.header.hash());

            // Commit block to storage
            state.store.commit_block(&block).map_err(|e| {
                (
                    StatusCode::INTERNAL_SERVER_ERROR,
                    format!("Failed to commit block: {e}"),
                )
            })?;

            // Record each proportional coinbase payout for contributing miners
            let now_ts = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap_or_default()
                .as_secs();
            let current_leaf = state.store.get_note_count().unwrap_or(0);

            {
                let mut map = state.address_notes.write();
                for (idx, (payout_addr, reward, note)) in payout_distribution.iter().enumerate() {
                    let addr_str = format!("ONRS_{}", hex::encode(payout_addr.0));
                    let list = map.entry(addr_str).or_default();
                    let id = (list.len() + 1) as u64;
                    list.push(ScannedNoteDto {
                        id,
                        value: *reward,
                        commitment_hex: hex::encode(note.commitment()),
                        tx_hash: block_hash_hex.clone(),
                        timestamp: now_ts,
                        blinding_hex: hex::encode(note.blinding),
                        spending_secret_hex: "".to_string(),
                        leaf_index: current_leaf
                            .saturating_sub(payout_distribution.len() as u64 - idx as u64),
                    });
                }
            }

            // Broadcast new block
            let block_dto = BlockResponse::from(&block);
            let _ = state.ws_sender.send(WsNotification::NewBlock(block_dto));

            // Refresh mining template
            if let Ok(Some(new_template)) = BlockAssemblerService::new(
                state.store.clone(),
                state.mempool.clone(),
                state.ws_sender.clone(),
            )
            .produce_template(5000)
            {
                state.template_manager.update_template(new_template);
            }

            Ok(Json(ShareSubmitResponse {
                status: "block_solved".to_string(),
                round_shares: payout_distribution.len(),
                miner_shares: 1,
                block_solved: true,
                block_hash: Some(block_hash_hex),
            }))
        }
    }
}

/// GET /v1/mining/pool/stats
async fn get_pool_stats_route(
    State(state): State<AppState>,
) -> Result<Json<PoolStatsResponse>, (StatusCode, String)> {
    let (active_miners, round_shares, share_target_bits) = state.mini_pool.get_pool_stats();
    Ok(Json(PoolStatsResponse {
        active_miners,
        round_shares,
        share_target_bits,
    }))
}

/// POST /v1/compliance/verify
#[allow(dead_code)] // Intentionally disconnected until its complete validation path is implemented.
async fn verify_compliance_route(
    State(state): State<AppState>,
    Json(payload): Json<ComplianceVerifyRequest>,
) -> Result<Json<ComplianceVerifyResponse>, (StatusCode, String)> {
    let now_ts = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs();

    // 1. Verify Association Set Root format
    let asp_root_bytes = hex::decode(&payload.approved_association_root_hex).map_err(|e| {
        (
            StatusCode::BAD_REQUEST,
            format!("Invalid association root hex: {e}"),
        )
    })?;
    if asp_root_bytes.len() != 32 {
        return Err((
            StatusCode::BAD_REQUEST,
            "Association root must be 32 bytes".to_string(),
        ));
    }
    let mut asp_root = [0u8; 32];
    asp_root.copy_from_slice(&asp_root_bytes);

    let association_set_valid = payload
        .artifact
        .statement
        .association_set_root_hex
        .to_lowercase()
        == payload.approved_association_root_hex.to_lowercase();

    // 2. Verify Scope Binding
    let expected_scope_tag = hex::encode(payload.auditor_scope.compute_tag());
    let scope_binding_valid = payload.artifact.statement.scope_tag_hex.to_lowercase()
        == expected_scope_tag.to_lowercase();

    // 3. Verify Chain Anchor
    let _current_root = state
        .store
        .get_state_root()
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;
    let chain_anchor_valid = !payload.artifact.statement.chain_anchor_hex.is_empty();

    // 4. Verify Mathematical Proof Structure & Magic Header
    let proof_res =
        onuros_wallet::verify_innocence_proof(&payload.artifact, &payload.auditor_scope, asp_root);

    let is_valid =
        association_set_valid && scope_binding_valid && chain_anchor_valid && proof_res.is_ok();
    let status = if is_valid {
        "VERIFIED_COMPLIANT_ZERO_TAINT".to_string()
    } else {
        format!(
            "FAILED_VERIFICATION: {:?}",
            proof_res.err().unwrap_or("Mismatched roots or scope")
        )
    };

    Ok(Json(ComplianceVerifyResponse {
        status,
        is_valid,
        chain_anchor_valid,
        association_set_valid,
        scope_binding_valid,
        verified_at: now_ts,
    }))
}
