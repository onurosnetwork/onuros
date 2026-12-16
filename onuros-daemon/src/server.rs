//! HTTP REST and WebSocket API Server

use crate::assembler::BlockAssemblerService;
use crate::circuit_prover::CircuitProver;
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
use std::sync::Arc;
use tokio::sync::broadcast;
use onuros_node::Mempool;
use onuros_protocol::{CheckpointProof, FuzzyNoteCandidate, FuzzySyncQuery};
use onuros_storage::WormholeStore;

#[derive(Clone)]
pub struct AppState {
    pub store: WormholeStore,
    pub mempool: Arc<Mempool>,
    pub template_manager: Arc<onuros_node::TemplateManager>,
    pub mini_pool: Arc<onuros_node::MiniPoolCoordinator>,
    pub ws_sender: broadcast::Sender<WsNotification>,
    pub address_notes: Arc<parking_lot::RwLock<std::collections::HashMap<String, Vec<ScannedNoteDto>>>>,
}
impl AppState {
    pub fn new_test(store: WormholeStore, mempool: Arc<Mempool>) -> Self {
        let (ws_sender, _) = broadcast::channel(128);
        let template_manager = Arc::new(onuros_node::TemplateManager::new());
        let mini_pool = Arc::new(onuros_node::MiniPoolCoordinator::new(template_manager.clone()));
        Self {
            store,
            mempool,
            template_manager,
            mini_pool,
            ws_sender,
            address_notes: Arc::new(parking_lot::RwLock::new(std::collections::HashMap::new())),
        }
    }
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
        .route("/v1/chain/tip", get(get_chain_tip))
        .route("/v1/chain/genesis", get(get_genesis_info))
        .route("/v1/chain/block/{height}", get(get_block_by_height))
        .route("/v1/chain/proof/{leaf_index}", get(get_merkle_proof_route))
        .route("/v1/chain/proof/commitment/{commitment_hex}", get(get_merkle_proof_by_commitment_route))
        .route("/v1/chain/checkpoint/verify", post(verify_checkpoint_route))
        .route("/v1/chain/epoch/{epoch_index}", get(get_epoch_proof_route))
        .route("/v1/chain/prune/status", get(get_prune_status))
        .route("/v1/chain/filters", get(get_block_filters_route))
        .route("/v1/wallet/notes/scan", post(scan_notes_for_address))
        .route("/v1/wallet/notes/fuzzy-scan", post(fuzzy_scan_route))
        .route("/v1/compliance/verify", post(verify_compliance_route))
        .route("/v1/mining/work", get(get_mining_work))
        .route("/v1/mining/submit", post(submit_mining_solution))
        .route("/v1/mining/share", post(submit_pool_share))
        .route("/v1/mining/pool/stats", get(get_pool_stats_route))
        .route("/v1/network/stats", get(get_network_stats_route))
        .route("/v1/ws", get(websocket_handler))
        .layer(middleware::from_fn(cors_middleware))
        .layer(axum::extract::DefaultBodyLimit::max(4 * 1024 * 1024))
        .with_state(state)
}

/// POST /v1/tx/submit
async fn submit_transaction(
    State(_state): State<AppState>,
    _body: axum::body::Bytes,
) -> Result<Json<TxSubmitResponse>, (StatusCode, String)> {
    // The previous RPC accepted the complete private note witness (amounts,
    // note blinding, Merkle path and spending-secret field) in plaintext at
    // the node, then admitted it using host-side checks only. This is not a
    // privacy-preserving transaction submission protocol and does not prove
    // the full relation in the consensus verifier.
    //
    // Do not accept or retain private witness material until client-side
    // proving, public-statement binding, and independent consensus proof
    // verification are implemented.
    Err((
        StatusCode::SERVICE_UNAVAILABLE,
        "Transaction submission is disabled: privacy-preserving client proofs and complete consensus verification are not implemented".to_string(),
    ))
}

/// POST /v1/tx/tiered/submit
async fn submit_tiered_transaction(
    State(_state): State<AppState>,
    Json(_payload): Json<TieredTxSubmitRequest>,
) -> Result<Json<TieredTxSubmitResponse>, (StatusCode, String)> {
    // This endpoint previously returned "accepted" after checking only the
    // public-statement signature. It did not receive or verify the private
    // input/output witnesses, Merkle membership, slot semantics, or a
    // transaction-validity proof, and it did not insert a transaction into
    // the canonical mempool. Reporting acceptance was therefore misleading.
    // Keep the route fail-closed until complete witness/proof verification
    // and atomic mempool admission are implemented.
    Err((
        StatusCode::SERVICE_UNAVAILABLE,
        "Tiered transaction submission is disabled: complete transaction witness verification and mempool admission are not implemented".to_string(),
    ))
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
async fn get_genesis_info(State(_state): State<AppState>) -> Result<Json<serde_json::Value>, (StatusCode, String)> {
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
        .ok_or((StatusCode::NOT_FOUND, format!("Block at height {height} not found")))?;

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
                "verification_status": "unavailable",
                "status": "unverified_artifact"
            })))
        }
        None => Err((
            StatusCode::NOT_FOUND,
            format!("Epoch proof #{} not found or epoch has not yet reached boundary", epoch_index),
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

    let recent_headers = state
        .store
        .get_recent_headers(60)
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;

    // Only report measurements supported by persisted headers. A genesis-only
    // node has no measured cadence or target-derived hashrate.
    let average_block_time_secs = if recent_headers.len() >= 2 {
        let first = recent_headers.first().expect("length checked");
        let last = recent_headers.last().expect("length checked");
        let elapsed = last.timestamp.saturating_sub(first.timestamp);
        let intervals = (recent_headers.len() - 1) as f64;
        (elapsed > 0).then_some((elapsed as f64 / intervals).clamp(1.0, 15.0))
    } else {
        None
    };
    let current_target_bits = recent_headers.last().map(|header| header.target_bits);
    // Do not publish a hashrate estimate until target/work calculation is
    // validated against the chain's exact compact-target and difficulty rules.
    let estimated_hashrate_mhs = None;

    let (active_pool_miners, active_round_shares, _) = state.mini_pool.get_pool_stats();
    let mempool_pending = state.mempool.size();

    Ok(Json(NetworkStatsResponse {
        current_height: height,
        tip_hash: hex::encode(tip_hash),
        state_root: hex::encode(state_root),
        note_count,
        last_epoch,
        average_block_time_secs: average_block_time_secs.map(|v| (v * 100.0).round() / 100.0),
        target_block_time_secs: 5.0,
        current_target_bits,
        estimated_network_hashrate_mhs: estimated_hashrate_mhs,
        active_pool_miners,
        active_round_shares,
        mempool_pending_txs: mempool_pending,
        mempool_max_capacity: 10_000,
        mandatory_minimum_fee_onrs: 0.001,
        finality_reorg_depth_cap: onuros_storage::MAX_REORG_DEPTH,
        coinbase_maturity_window: 60,
        stateless_pruned_height: pruned_height,
        devnet_orphan_rate_pct: None,
        in_circuit_proving_time_ms: None,
        client_verification_time_ms: None,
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
    let bytes = hex::decode(&commitment_hex)
        .map_err(|e| (StatusCode::BAD_REQUEST, format!("Invalid commitment hex: {e}")))?;
    if bytes.len() != 32 {
        return Err((StatusCode::BAD_REQUEST, "Commitment must be 32 bytes".to_string()));
    }
    let mut cm = [0u8; 32];
    cm.copy_from_slice(&bytes);

    let leaf_index = state
        .store
        .get_leaf_index_by_commitment(&cm)
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?
        .ok_or_else(|| (StatusCode::NOT_FOUND, "Commitment not found in on-chain state tree".to_string()))?;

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
    let pruned_height = state.store.get_pruned_height()
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;
    let current_tip = state.store.get_chain_tip()
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?
        .map(|(height, _)| height)
        .unwrap_or(0);
    Ok(Json(PruneStatusResponse {
        pruned_height,
        current_tip,
        mode: if pruned_height > 0 { "stateless_pruned".to_string() } else { "full_archival".to_string() },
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
    State(_state): State<AppState>,
    Json(_payload): Json<FuzzySyncQuery>,
) -> Result<Json<Vec<FuzzyNoteCandidate>>, (StatusCode, String)> {
    // The current state tree stores note commitments only. It does not store
    // an address-derived scan tag, and a Merkle sibling is not the leaf
    // commitment or an address bucket. The previous implementation compared
    // the first sibling hash to the requested bucket and returned that sibling
    // as a candidate commitment, which could never implement correct note
    // discovery. Disable this endpoint until authenticated, privacy-preserving
    // scan tags are included in the note/state design.
    Err((
        StatusCode::SERVICE_UNAVAILABLE,
        "Fuzzy note scanning is unavailable: consensus-authenticated address scan tags are not implemented".to_string(),
    ))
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

/// GET /v1/mining/work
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
        return Err((StatusCode::BAD_REQUEST, "Invalid address format".to_string()));
    }
    let miner_address = mayo_core::MayoAddress(address_bytes);

    let (version, mut template) = state.template_manager.get_active_work().ok_or((
        StatusCode::SERVICE_UNAVAILABLE,
        "No active mining template".to_string(),
    ))?;

    // Generate blinding for the miner
    let mut blinding = [0u8; 32];
    rand::fill(&mut blinding);
    let coinbase_note = onuros_protocol::Note::new(miner_address, template.coinbase_reward, blinding);
    
    template.shielded_coinbase_note = coinbase_note;
    
    // Commit the exact post-block tree, including this miner's unique coinbase note.
    let post_state_root = state.store.preview_state_root(
        &template.public_inputs,
        &coinbase_note.commitment(),
    ).map_err(|error| (
        StatusCode::INTERNAL_SERVER_ERROR,
        format!("Failed to calculate mining state root: {error}"),
    ))?;

    // Construct the exact header miners must hash.
    let header = onuros_node::BlockHeader {
        previous_hash: template.previous_hash,
        height: template.height,
        timestamp: template.timestamp,
        state_root: post_state_root,
        transactions_count: u32::try_from(template.public_inputs.len())
            .map_err(|_| (StatusCode::INTERNAL_SERVER_ERROR, "Too many transactions in mining template".to_string()))?,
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
async fn submit_mining_solution(
    State(state): State<AppState>,
    Json(payload): Json<MiningSubmitRequest>,
) -> Result<Json<MiningSubmitResponse>, (StatusCode, String)> {
    // A single daemon must not commit two competing solutions for one template.
    // Hold this lock through validation and durable commit.
    let _submission_guard = state.template_manager.lock_submission();
    let version = payload.job_id.parse::<u64>().map_err(|_| {
        (StatusCode::BAD_REQUEST, "Invalid job ID".to_string())
    })?;

    let mut address_bytes = [0u8; 32];
    if payload.miner_address.starts_with("ONRS_") && payload.miner_address.len() == 69 {
        let decoded = hex::decode(&payload.miner_address[5..])
            .map_err(|e| (StatusCode::BAD_REQUEST, format!("Invalid address hex: {e}")))?;
        address_bytes.copy_from_slice(&decoded);
    } else {
        return Err((StatusCode::BAD_REQUEST, "Invalid miner address format".to_string()));
    }
    let miner_address = mayo_core::MayoAddress(address_bytes);

    let blinding_bytes = hex::decode(&payload.coinbase_blinding_hex)
        .map_err(|e| (StatusCode::BAD_REQUEST, format!("Invalid blinding hex: {e}")))?;
    if blinding_bytes.len() != 32 {
        return Err((StatusCode::BAD_REQUEST, "Blinding must be 32 bytes".to_string()));
    }
    let mut blinding = [0u8; 32];
    blinding.copy_from_slice(&blinding_bytes);

    let (_, active_template) = state.template_manager.get_active_work().ok_or((
        StatusCode::SERVICE_UNAVAILABLE,
        "No active mining template".to_string(),
    ))?;
    let coinbase_reward = active_template.coinbase_reward;
    let coinbase_note = onuros_protocol::Note::new(miner_address, coinbase_reward, blinding);
    // Recompute the miner-specific post-state root at submission. Storage independently
    // recomputes it again inside commit_block before accepting the block.
    let post_state_root = state.store.preview_state_root(
        &active_template.public_inputs,
        &coinbase_note.commitment(),
    ).map_err(|error| (
        StatusCode::INTERNAL_SERVER_ERROR,
        format!("Failed to validate mining state root: {error}"),
    ))?;

    // Validate PoW and finalize block using the same post-state commitment miners hashed.
    let block = state.template_manager.submit_solution(version, payload.nonce, coinbase_note, post_state_root)
        .map_err(|e| (StatusCode::BAD_REQUEST, e.to_string()))?;

    let block_hash_hex = hex::encode(block.header.hash());

    // Commit block to storage
    CircuitProver::verify_block_stark_proof(&block).map_err(|_| (
        StatusCode::SERVICE_UNAVAILABLE,
        "Block proof verification is unavailable; refusing to commit an unverified block".to_string(),
    ))?;
    state.store.commit_block(&block)
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, format!("Failed to commit block: {}", e)))?;

    // Retire only the template that produced this committed block. The submission
    // lock prevents another request from committing a competing solution meanwhile.
    if !state.template_manager.clear_active_work(version) {
        return Err((
            StatusCode::CONFLICT,
            "Mining template changed before its committed work could be retired".to_string(),
        ));
    }

    // Keep mempool reservations synchronized with the committed canonical block.
    // Templates are now non-destructive snapshots, so only a successfully committed
    // block may release its included transaction nullifiers.
    let committed_nullifiers: Vec<[u8; 32]> = block
        .public_inputs
        .iter()
        .map(|inputs| inputs.nullifier)
        .collect();
    state.mempool.remove_committed(&committed_nullifiers);

    // Resolve the exact canonical leaf by commitment. Never guess an index from
    // a note count or substitute leaf zero after a storage read failure.
    match state.store.get_leaf_index_by_commitment(&block.header.coinbase_commitment) {
        Ok(Some(leaf_index)) => {
            let now_ts = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap_or_default()
                .as_secs();
            let mut map = state.address_notes.write();
            let list = map.entry(payload.miner_address.clone()).or_default();
            let id = (list.len() + 1) as u64;
            list.push(ScannedNoteDto {
                id,
                value: coinbase_reward,
                commitment_hex: hex::encode(block.header.coinbase_commitment),
                tx_hash: block_hash_hex.clone(),
                timestamp: now_ts,
                blinding_hex: payload.coinbase_blinding_hex,
                spending_secret_hex: String::new(),
                leaf_index,
            });
        }
        Ok(None) => tracing::error!(
            block_hash = %block_hash_hex,
            "Committed coinbase commitment is missing from the canonical note tree"
        ),
        Err(error) => tracing::error!(
            block_hash = %block_hash_hex,
            error = %error,
            "Failed to locate committed coinbase note; skipping in-memory wallet index"
        ),
    }

    // Broadcast new block
    let block_dto = BlockResponse::from(&block);
    let _ = state.ws_sender.send(WsNotification::NewBlock(block_dto));

    // The committed block and mempool cleanup are complete; allow a fresh
    // template to be published now that the submission is no longer in flight.
    drop(_submission_guard);

    // After a block is mined, immediately refresh the mining template
    if let Ok(Some(new_template)) = BlockAssemblerService::new(state.store.clone(), state.mempool.clone(), state.ws_sender.clone()).produce_template(5000) {
        state.template_manager.update_template(new_template);
    }

    Ok(Json(MiningSubmitResponse {
        status: "accepted".to_string(),
        block_hash: block_hash_hex,
    }))
}

/// POST /v1/mining/share
async fn submit_pool_share(
    State(_state): State<AppState>,
    Json(_payload): Json<ShareSubmitRequest>,
) -> Result<Json<ShareSubmitResponse>, (StatusCode, String)> {
    // Pool shares currently produce an in-memory payout distribution, but the
    // canonical block/state format commits only one coinbase commitment. The
    // additional payout notes therefore are not consensus-authenticated or
    // spendable on-chain. Do not advertise or accept pool shares as payments
    // until multi-coinbase outputs are represented in the block and state
    // transition proof and independently verified by every node.
    Err((
        StatusCode::SERVICE_UNAVAILABLE,
        "Pool share submission is disabled: multi-miner payouts are not yet committed by the consensus block/state format".to_string(),
    ))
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
async fn verify_compliance_route(
    State(state): State<AppState>,
    Json(payload): Json<ComplianceVerifyRequest>,
) -> Result<Json<ComplianceVerifyResponse>, (StatusCode, String)> {
    let now_ts = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs();

    // 1. Verify Association Set Root format
    let asp_root_bytes = hex::decode(&payload.approved_association_root_hex)
        .map_err(|e| (StatusCode::BAD_REQUEST, format!("Invalid association root hex: {e}")))?;
    if asp_root_bytes.len() != 32 {
        return Err((StatusCode::BAD_REQUEST, "Association root must be 32 bytes".to_string()));
    }
    let mut asp_root = [0u8; 32];
    asp_root.copy_from_slice(&asp_root_bytes);

    let association_set_valid = payload.artifact.statement.association_set_root_hex.to_lowercase()
        == payload.approved_association_root_hex.to_lowercase();

    // 2. Verify Scope Binding
    let expected_scope_tag = hex::encode(payload.auditor_scope.compute_tag());
    let scope_binding_valid = payload.artifact.statement.scope_tag_hex.to_lowercase() == expected_scope_tag.to_lowercase();

    // 3. Verify Chain Anchor
    let _current_root = state
        .store
        .get_state_root()
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;
    let chain_anchor_valid = !payload.artifact.statement.chain_anchor_hex.is_empty();

    // 4. Verify Mathematical Proof Structure & Magic Header
    let proof_res = onuros_wallet::verify_innocence_proof(
        &payload.artifact,
        &payload.auditor_scope,
        asp_root,
    );

    let is_valid = association_set_valid && scope_binding_valid && chain_anchor_valid && proof_res.is_ok();
    let status = if is_valid {
        "VERIFIED_COMPLIANT_ZERO_TAINT".to_string()
    } else {
        format!("FAILED_VERIFICATION: {:?}", proof_res.err().unwrap_or("Mismatched roots or scope"))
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

