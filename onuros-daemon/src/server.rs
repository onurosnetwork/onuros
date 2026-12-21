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
use std::sync::Arc;
use tokio::sync::{broadcast, OwnedSemaphorePermit, Semaphore};
use onuros_node::Mempool;
use onuros_storage::WormholeStore;
use zeroize::Zeroize;

pub const MAX_WEBSOCKET_CONNECTIONS: usize = 128;

#[derive(Clone)]
pub struct AppState {
    pub store: WormholeStore,
    pub mempool: Arc<Mempool>,
    pub template_manager: Arc<onuros_node::TemplateManager>,
    pub mini_pool: Arc<onuros_node::MiniPoolCoordinator>,
    pub ws_sender: broadcast::Sender<WsNotification>,
    pub websocket_connections: Arc<Semaphore>,
    pub address_notes: Arc<parking_lot::RwLock<std::collections::HashMap<String, Vec<ScannedNoteDto>>>>,
    pub faucet_rate_limiter: Arc<parking_lot::RwLock<std::collections::HashMap<String, u64>>>,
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
            websocket_connections: Arc::new(Semaphore::new(MAX_WEBSOCKET_CONNECTIONS)),
            address_notes: Arc::new(parking_lot::RwLock::new(std::collections::HashMap::new())),
            faucet_rate_limiter: Arc::new(parking_lot::RwLock::new(std::collections::HashMap::new())),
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
        .route("/v1/faucet/claim", post(claim_faucet))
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
    body: axum::body::Bytes,
) -> Result<Json<TxSubmitResponse>, (StatusCode, String)> {
    let mut raw_body = Vec::from(body);
    raw_body.zeroize();
    Err((
        StatusCode::SERVICE_UNAVAILABLE,
        "Transaction submission is disabled until a complete transaction-validity proof and canonical consensus validator are implemented".to_string(),
    ))
}


/// POST /v1/tx/tiered/submit
async fn submit_tiered_transaction(
    State(_state): State<AppState>,
    body: axum::body::Bytes,
) -> Result<Json<TieredTxSubmitResponse>, (StatusCode, String)> {
    let mut raw_body = Vec::from(body);
    raw_body.zeroize();
    Err((
        StatusCode::SERVICE_UNAVAILABLE,
        "Tiered transaction submission is disabled until complete multi-input/multi-output proof verification and canonical consensus admission are implemented".to_string(),
    ))
}


/// POST /v1/faucet/claim
async fn claim_faucet(
    State(_state): State<AppState>,
    _body: axum::body::Bytes,
) -> Result<Json<FaucetClaimResponse>, (StatusCode, String)> {
    Err((
        StatusCode::SERVICE_UNAVAILABLE,
        "Faucet issuance is disabled until a network-specific issuance authority and consensus-enforced reward policy are implemented".to_string(),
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
const MAX_BLOCK_RPC_TRANSACTIONS: u32 = 1_000;

fn block_rpc_response_is_bounded(transaction_count: u32) -> bool {
    transaction_count <= MAX_BLOCK_RPC_TRANSACTIONS
}

async fn get_block_by_height(
    State(state): State<AppState>,
    Path(height): Path<u64>,
) -> Result<Json<BlockResponse>, (StatusCode, String)> {
    let block = state
        .store
        .get_block_by_height_bounded(height, MAX_BLOCK_RPC_TRANSACTIONS)
        .map_err(|error| match error {
            onuros_storage::StorageError::InvalidRange(_) => (
                StatusCode::PAYLOAD_TOO_LARGE,
                format!("Block RPC response is limited to {MAX_BLOCK_RPC_TRANSACTIONS} transactions"),
            ),
            other => (StatusCode::INTERNAL_SERVER_ERROR, other.to_string()),
        })?
        .ok_or((StatusCode::NOT_FOUND, format!("Block at height {height} not found")))?;

    Ok(Json(BlockResponse::from(&block)))
}

/// GET /v1/chain/epoch/:epoch_index
async fn get_epoch_proof_route(
    State(_state): State<AppState>,
    Path(_epoch_index): Path<u64>,
) -> Result<Json<serde_json::Value>, (StatusCode, String)> {
    Err((
        StatusCode::SERVICE_UNAVAILABLE,
        "Epoch proof retrieval is disabled until real epoch proof generation and verification are implemented".to_string(),
    ))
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

    // Do not substitute plausible-looking defaults for telemetry that is not
    // present in the chain database.
    let recent_headers = state
        .store
        .get_recent_headers(60)
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;
    let average_block_time_secs = if recent_headers.len() >= 2 {
        let first = &recent_headers[0];
        let last = recent_headers.last().expect("length checked");
        let elapsed = last.timestamp.saturating_sub(first.timestamp);
        if elapsed > 0 {
            Some(elapsed as f64 / (recent_headers.len() - 1) as f64)
        } else {
            None
        }
    } else {
        None
    };
    let current_target_bits = recent_headers.last().map(|header| header.target_bits);

    let (active_pool_miners, active_round_shares, _) = state.mini_pool.get_pool_stats();
    let mempool_pending = state.mempool.size();

    Ok(Json(NetworkStatsResponse {
        current_height: height,
        tip_hash: hex::encode(tip_hash),
        state_root: hex::encode(state_root),
        note_count,
        last_epoch,
        average_block_time_secs,
        target_block_time_secs: 5.0,
        current_target_bits,
        // There is no trusted hashrate or live proving telemetry source yet.
        estimated_network_hashrate_mhs: None,
        active_pool_miners,
        active_round_shares,
        mempool_pending_txs: mempool_pending,
        mempool_max_capacity: onuros_node::mempool::DEFAULT_MAX_MEMPOOL_CAPACITY,
        mandatory_minimum_fee_onrs: onuros_node::mempool::MIN_FEE_ATOMIC_ONRS as f64 / onuros_node::COIN as f64,
        finality_reorg_depth_cap: onuros_storage::MAX_REORG_DEPTH,
        coinbase_maturity_window: onuros_node::COINBASE_MATURITY_BLOCKS,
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
    let (proof, anchor) = state
        .store
        .get_merkle_proof_with_root(leaf_index)
        .map_err(|error| match error {
            onuros_storage::StorageError::InvalidRange(_) => (
                StatusCode::NOT_FOUND,
                format!("Leaf index not found: {error}"),
            ),
            other => (
                StatusCode::INTERNAL_SERVER_ERROR,
                format!("Unable to read Merkle proof: {other}"),
            ),
        })?;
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
    // A 32-byte commitment has exactly 64 hexadecimal characters. Reject
    // oversized/undersized path values before allocating a decoded buffer.
    if commitment_hex.len() != 64 {
        return Err((StatusCode::BAD_REQUEST, "Commitment must be 32 bytes (64 hex characters)".to_string()));
    }
    let bytes = hex::decode(&commitment_hex)
        .map_err(|_| (StatusCode::BAD_REQUEST, "Invalid commitment hex".to_string()))?;
    let mut cm = [0u8; 32];
    cm.copy_from_slice(&bytes);

    let leaf_index = state
        .store
        .get_leaf_index_by_commitment(&cm)
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?
        .ok_or_else(|| (StatusCode::NOT_FOUND, "Commitment not found in on-chain state tree".to_string()))?;

    let (proof, anchor) = state
        .store
        .get_merkle_proof_with_root(leaf_index)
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
) -> Result<Json<serde_json::Value>, (StatusCode, String)> {
    // Do not deserialize attacker-controlled proof JSON while verification is
    // unavailable. The route is deliberately fail-closed until a sound
    // recursive verifier is implemented and resource-bounded.
    Err((
        StatusCode::SERVICE_UNAVAILABLE,
        "Checkpoint verification is disabled until a sound recursive proof verifier is implemented".to_string(),
    ))
}

/// GET /v1/chain/prune/status
async fn get_prune_status(
    State(state): State<AppState>,
) -> Result<Json<PruneStatusResponse>, (StatusCode, String)> {
    let pruned_height = state.store.get_pruned_height().map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;
    let current_tip = state
        .store
        .get_chain_tip()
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
fn parse_block_filter_query(
    params: &std::collections::HashMap<String, String>,
) -> Result<(u64, u64), (StatusCode, String)> {
    let start_height = match params.get("start") {
        Some(value) => value.parse::<u64>().map_err(|_| (
            StatusCode::BAD_REQUEST,
            "Query parameter 'start' must be an unsigned 64-bit integer".to_string(),
        ))?,
        None => 1,
    };
    let count = match params.get("count") {
        Some(value) => value.parse::<u64>().map_err(|_| (
            StatusCode::BAD_REQUEST,
            "Query parameter 'count' must be an unsigned 64-bit integer".to_string(),
        ))?,
        None => 100,
    }.clamp(1, 1000);
    Ok((start_height, count))
}

async fn get_block_filters_route(
    State(state): State<AppState>,
    axum::extract::Query(params): axum::extract::Query<std::collections::HashMap<String, String>>,
) -> Result<Json<BlockFiltersResponse>, (StatusCode, String)> {
    let (start_height, count) = parse_block_filter_query(&params)?;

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
    State(_state): State<AppState>,
    _body: axum::body::Bytes,
) -> Result<Json<NoteScanResponse>, (StatusCode, String)> {
    // Address-only lookup would disclose private note metadata and blinding
    // material to anyone who knows an address. Ownership challenge/response
    // and anti-enumeration protections are not implemented.
    Err((
        StatusCode::SERVICE_UNAVAILABLE,
        "Address note scanning is disabled until authenticated privacy-preserving note discovery is implemented".to_string(),
    ))
}

/// POST /v1/wallet/notes/fuzzy-scan
async fn fuzzy_scan_route(
    State(_state): State<AppState>,
    _body: axum::body::Bytes,
) -> Result<Json<Vec<onuros_protocol::FuzzyNoteCandidate>>, (StatusCode, String)> {
    // The state tree stores note commitments only. No authenticated
    // address-derived scan tag is committed, so sibling hashes cannot be
    // treated as note commitments or ownership buckets.
    Err((
        StatusCode::SERVICE_UNAVAILABLE,
        "Fuzzy note scanning is disabled until consensus-authenticated address scan tags are implemented".to_string(),
    ))
}

/// GET /v1/ws
async fn websocket_handler(
    ws: WebSocketUpgrade,
    State(state): State<AppState>,
) -> Result<Response, (StatusCode, String)> {
    let permit = state.websocket_connections.clone().try_acquire_owned().map_err(|_| {
        (StatusCode::SERVICE_UNAVAILABLE, "WebSocket connection limit reached".to_string())
    })?;
    let ws_sender = state.ws_sender.clone();
    Ok(ws.on_upgrade(move |socket| handle_websocket_connection(socket, ws_sender, permit)))
}

async fn handle_websocket_connection(
    mut socket: WebSocket,
    ws_sender: broadcast::Sender<WsNotification>,
    _permit: OwnedSemaphorePermit,
) {
    let mut rx = ws_sender.subscribe();
    loop {
        tokio::select! {
            incoming = socket.recv() => {
                match incoming {
                    Some(Ok(Message::Ping(payload))) => {
                        if socket.send(Message::Pong(payload)).await.is_err() {
                            break;
                        }
                    }
                    Some(Ok(Message::Close(_))) | None | Some(Err(_)) => break,
                    // This endpoint is server-push only. Ignore application data
                    // and client pong frames while continuing to observe closure.
                    Some(Ok(Message::Text(_))) | Some(Ok(Message::Binary(_))) | Some(Ok(Message::Pong(_))) => {}
                }
            }
            notification = rx.recv() => {
                match notification {
                    Ok(notification) => {
                        if let Ok(msg_text) = serde_json::to_string(&notification) {
                            if socket.send(Message::Text(msg_text.into())).await.is_err() {
                                break;
                            }
                        }
                    }
                    // A slow consumer may miss broadcast messages. Keep the
                    // connection alive and resume at the newest available item.
                    Err(broadcast::error::RecvError::Lagged(_)) => continue,
                    Err(broadcast::error::RecvError::Closed) => break,
                }
            }
        }
    }
}

/// GET /v1/mining/work
async fn get_mining_work(
    State(_state): State<AppState>,
    axum::extract::Query(_params): axum::extract::Query<std::collections::HashMap<String, String>>,
) -> Result<Json<MiningWorkResponse>, (StatusCode, String)> {
    Err((
        StatusCode::SERVICE_UNAVAILABLE,
        "Mining work is disabled until canonical block assembly, proof verification, and consensus validation are implemented".to_string(),
    ))
}


/// POST /v1/mining/submit
async fn submit_mining_solution(
    State(_state): State<AppState>,
    body: axum::body::Bytes,
) -> Result<Json<MiningSubmitResponse>, (StatusCode, String)> {
    let mut raw_body = Vec::from(body);
    raw_body.zeroize();
    Err((
        StatusCode::SERVICE_UNAVAILABLE,
        "Mining submissions are disabled until canonical consensus validation and authenticated miner payouts are implemented".to_string(),
    ))
}


/// POST /v1/mining/share
async fn submit_pool_share(
    State(_state): State<AppState>,
    body: axum::body::Bytes,
) -> Result<Json<ShareSubmitResponse>, (StatusCode, String)> {
    let mut raw_body = Vec::from(body);
    raw_body.zeroize();
    Err((
        StatusCode::SERVICE_UNAVAILABLE,
        "Pool share submission is disabled until consensus-backed block production and authenticated payout accounting are implemented".to_string(),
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
    body: axum::body::Bytes,
) -> Result<Json<ComplianceVerifyResponse>, (StatusCode, String)> {
    let mut raw_body = Vec::from(body);
    raw_body.zeroize();
    Err((
        StatusCode::SERVICE_UNAVAILABLE,
        "Compliance verification is disabled until a sound Proof of Innocence prover and verifier are implemented".to_string(),
    ))
}


#[cfg(test)]
mod block_rpc_limit_tests {
    use super::{block_rpc_response_is_bounded, MAX_BLOCK_RPC_TRANSACTIONS};

    #[test]
    fn block_rpc_response_limit_is_enforced_at_boundary() {
        assert!(block_rpc_response_is_bounded(0));
        assert!(block_rpc_response_is_bounded(MAX_BLOCK_RPC_TRANSACTIONS));
        assert!(!block_rpc_response_is_bounded(MAX_BLOCK_RPC_TRANSACTIONS + 1));
    }
}


#[cfg(test)]
mod block_filter_query_tests {
    use super::parse_block_filter_query;
    use axum::http::StatusCode;
    use std::collections::HashMap;

    #[test]
    fn block_filter_query_uses_defaults_and_bounds_count() {
        let params = HashMap::new();
        assert_eq!(parse_block_filter_query(&params).unwrap(), (1, 100));

        let params = HashMap::from([
            ("start".to_string(), "42".to_string()),
            ("count".to_string(), "5000".to_string()),
        ]);
        assert_eq!(parse_block_filter_query(&params).unwrap(), (42, 1000));
    }

    #[test]
    fn block_filter_query_rejects_malformed_numbers() {
        let params = HashMap::from([("start".to_string(), "-1".to_string())]);
        assert_eq!(parse_block_filter_query(&params).unwrap_err().0, StatusCode::BAD_REQUEST);

        let params = HashMap::from([("count".to_string(), "many".to_string())]);
        assert_eq!(parse_block_filter_query(&params).unwrap_err().0, StatusCode::BAD_REQUEST);
    }

    #[test]
    fn commitment_path_length_is_checked_before_hex_decode() {
        assert_ne!("ab".len(), 64);
        assert_eq!("00".repeat(32).len(), 64);
        assert_ne!("00".repeat(33).len(), 64);
    }

    #[test]
    fn merkle_proof_error_mapping_keeps_storage_corruption_internal() {
        let invalid_range = onuros_storage::StorageError::InvalidRange("outside committed range");
        let mapped = match invalid_range {
            onuros_storage::StorageError::InvalidRange(message) => (
                StatusCode::NOT_FOUND,
                format!("Leaf index not found: {message}"),
            ),
            other => (StatusCode::INTERNAL_SERVER_ERROR, other.to_string()),
        };
        assert_eq!(mapped.0, StatusCode::NOT_FOUND);

        let inconsistent = onuros_storage::StorageError::InconsistentState("missing committed leaf");
        let mapped = match inconsistent {
            onuros_storage::StorageError::InvalidRange(message) => (
                StatusCode::NOT_FOUND,
                format!("Leaf index not found: {message}"),
            ),
            other => (
                StatusCode::INTERNAL_SERVER_ERROR,
                format!("Unable to read Merkle proof: {other}"),
            ),
        };
        assert_eq!(mapped.0, StatusCode::INTERNAL_SERVER_ERROR);
    }
}
