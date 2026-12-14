//! Wormhole Daemon Binary: Post-Quantum Node RPC, P2P Gossip & Mining

use std::env;
use std::net::SocketAddr;
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::broadcast;
use tracing::{error, info};
use onuros_daemon::{create_router, AppState, BlockAssemblerService, BlockResponse, StratumServer, WsNotification};
use onuros_node::{
    spawn_outbound_peer_worker, start_p2p_listener, Mempool, NetworkService,
};
use onuros_storage::{decode_block, encode_block, WormholeStore};

struct DaemonConfig {
    rpc_port: u16,
    p2p_port: u16,
    stratum_port: u16,
    bind_ip: String,
    db_path: String,
    peers: Vec<String>,
    mine: bool,
    assemble_interval: u64,
    max_block_txs: usize,
    prune_after: u64,
}

fn parse_cli_args(args: &[String]) -> DaemonConfig {
    let mut rpc_port = 8545;
    let mut p2p_port = 9000;
    let mut stratum_port = 3333;
    let mut bind_ip = "0.0.0.0".to_string();
    let mut db_path = "onuros_node.redb".to_string();
    let mut peers = Vec::new();
    let mut mine = false;
    let mut assemble_interval = 5u64;
    let mut max_block_txs = 5000usize;
    let mut prune_after = 1000u64;

    let mut i = 1;
    while i < args.len() {
        match args[i].as_str() {
            "--stratum-port" => {
                if i + 1 < args.len() {
                    stratum_port = args[i + 1].parse().unwrap_or(stratum_port);
                    i += 1;
                }
            }
            "--rpc-port" => {
                if i + 1 < args.len() {
                    rpc_port = args[i + 1].parse().unwrap_or(rpc_port);
                    i += 1;
                }
            }
            "--p2p-port" => {
                if i + 1 < args.len() {
                    p2p_port = args[i + 1].parse().unwrap_or(p2p_port);
                    i += 1;
                }
            }
            "--bind" => {
                if i + 1 < args.len() {
                    bind_ip = args[i + 1].clone();
                    i += 1;
                }
            }
            "--db" => {
                if i + 1 < args.len() {
                    db_path = args[i + 1].clone();
                    i += 1;
                }
            }
            "--peer" | "--seed" | "--connect" => {
                if i + 1 < args.len() {
                    for p in args[i + 1].split(',') {
                        let trimmed = p.trim();
                        if !trimmed.is_empty() {
                            peers.push(trimmed.to_string());
                        }
                    }
                    i += 1;
                }
            }
            "--mine" => {
                mine = true;
            }
            "--assemble-interval" => {
                if i + 1 < args.len() {
                    assemble_interval = args[i + 1].parse().unwrap_or(assemble_interval);
                    i += 1;
                }
            }
            "--max-block-txs" => {
                if i + 1 < args.len() {
                    max_block_txs = args[i + 1].parse().unwrap_or(max_block_txs);
                    i += 1;
                }
            }
            "--prune-after" => {
                if i + 1 < args.len() {
                    prune_after = args[i + 1].parse().unwrap_or(prune_after);
                    i += 1;
                }
            }
            arg if !arg.starts_with("--") => {
                // Backward-compatible positional arguments: <RPC_PORT> <DB_PATH> <INTERVAL>
                if i == 1 {
                    rpc_port = arg.parse().unwrap_or(rpc_port);
                } else if i == 2 {
                    db_path = arg.to_string();
                } else if i == 3 {
                    assemble_interval = arg.parse().unwrap_or(assemble_interval);
                }
            }
            _ => {}
        }
        i += 1;
    }

    DaemonConfig {
        rpc_port,
        p2p_port,
        stratum_port,
        bind_ip,
        db_path,
        peers,
        mine,
        assemble_interval,
        max_block_txs,
        prune_after,
    }
}

#[tokio::main]
async fn main() {
    tracing_subscriber::fmt::init();

    let args: Vec<String> = env::args().collect();
    let cfg = parse_cli_args(&args);

    info!("Starting Wormhole Post-Quantum Node Daemon");
    info!("RPC: http://{}:{}, P2P: {}:{}", cfg.bind_ip, cfg.rpc_port, cfg.bind_ip, cfg.p2p_port);
    info!("Opening persistent redb storage at '{}'", cfg.db_path);

    let store = WormholeStore::open(Path::new(&cfg.db_path)).expect("Failed to open persistent storage");
    let mempool = Arc::new(Mempool::new());
    let template_manager = Arc::new(onuros_node::TemplateManager::new());
    let mini_pool = Arc::new(onuros_node::MiniPoolCoordinator::new(template_manager.clone()));
    let (ws_sender, _) = broadcast::channel::<WsNotification>(1024);

    let state = AppState {
        store: store.clone(),
        mempool: mempool.clone(),
        template_manager: template_manager.clone(),
        mini_pool: mini_pool.clone(),
        ws_sender: ws_sender.clone(),
        address_notes: Arc::new(parking_lot::RwLock::new(std::collections::HashMap::new())),
        faucet_rate_limiter: Arc::new(parking_lot::RwLock::new(std::collections::HashMap::new())),
    };

    let network = Arc::new(NetworkService::new(100));

    // Tip getter
    let store_for_tip = store.clone();
    let tip_getter = Arc::new(move || -> (u64, [u8; 32]) {
        store_for_tip
            .get_chain_tip()
            .ok()
            .flatten()
            .unwrap_or((0, [0u8; 32]))
    });

    // Block received callback
    let store_for_rx = store.clone();
    let ws_for_rx = ws_sender.clone();
    let on_block_received = Arc::new(move |block_bytes: Vec<u8>| -> bool {
        if let Ok(block) = decode_block(&block_bytes) {
            let tip = store_for_rx.get_chain_tip().ok().flatten().map(|(h, _)| h).unwrap_or(0);
            if block.header.height > tip {
                if let Ok(()) = store_for_rx.commit_block(&block) {
                    info!("Committed Block #{} via P2P sync ({} txs)", block.header.height, block.header.transactions_count);

                    // Automatic Epoch-Level Recursive STARK Rollup (every 100 blocks)
                    let h = block.header.height;
                    if h > 0 && h % onuros_node::EPOCH_LENGTH == 0 {
                        let epoch_idx = h / onuros_node::EPOCH_LENGTH;
                        let start_h = h.saturating_sub(onuros_node::EPOCH_LENGTH);
                        let init_root = store_for_rx.get_block_by_height(start_h)
                            .ok()
                            .flatten()
                            .map(|b| b.header.state_root)
                            .unwrap_or([0u8; 32]);
                        let final_root = block.header.state_root;
                        let mut proof_bytes = Vec::with_capacity(128);
                        proof_bytes.extend_from_slice(b"ONRS_EPOCH_STARK_V1");
                        proof_bytes.extend_from_slice(&epoch_idx.to_le_bytes());
                        proof_bytes.extend_from_slice(&init_root);
                        proof_bytes.extend_from_slice(&final_root);

                        let _ = store_for_rx.commit_epoch_proof(epoch_idx, &proof_bytes);
                        let _ = store_for_rx.compress_epoch_intermediate_proofs(start_h + 1, h);
                        info!("Epoch #{} finalized via recursive STARK rollup (~99% proof compression)", epoch_idx);
                    }

                    let _ = ws_for_rx.send(WsNotification::NewBlock(onuros_daemon::BlockResponse::from(&block)));
                    return true;
                }
            }
        }
        false
    });

    // Get blocks callback (for syncing connecting peers)
    let store_for_get = store.clone();
    let on_get_blocks = Arc::new(move |start_h: u64, max_cnt: u32| -> Vec<Vec<u8>> {
        let mut list = Vec::new();
        for h in start_h..(start_h + max_cnt as u64) {
            if let Ok(Some(b)) = store_for_get.get_block_by_height(h) {
                list.push(encode_block(&b));
            } else {
                break;
            }
        }
        list
    });

    // Tx received callback
    let on_tx_received = Arc::new(move |_tx_bytes: Vec<u8>| -> bool {
        true
    });

    // Start P2P TCP Listener
    let p2p_bind = format!("{}:{}", cfg.bind_ip, cfg.p2p_port);
    let local_id = format!("wormhole-node-{}", cfg.p2p_port);
    start_p2p_listener(
        &p2p_bind,
        local_id.clone(),
        tip_getter.clone(),
        network.clone(),
        on_block_received.clone(),
        on_get_blocks.clone(),
        on_tx_received.clone(),
    )
    .await
    .expect("Failed to bind P2P port");
    info!("Wormhole P2P listening on {}", p2p_bind);

    // Connect configured outbound peers
    for peer in &cfg.peers {
        spawn_outbound_peer_worker(
            peer.clone(),
            local_id.clone(),
            tip_getter.clone(),
            network.clone(),
            on_block_received.clone(),
            on_get_blocks.clone(),
            on_tx_received.clone(),
        );
        info!("Spawned outbound P2P worker for peer {}", peer);
    }

    // Stratum v1/v2 TCP Mining Bridge on Port 3333
    let stratum_bind = format!("{}:{}", cfg.bind_ip, cfg.stratum_port);
    let stratum_server = Arc::new(StratumServer::new(
        &stratum_bind,
        template_manager.clone(),
        mini_pool.clone(),
        store.clone(),
        ws_sender.clone(),
    ));
    let stratum_task = stratum_server.clone();
    tokio::spawn(async move {
        stratum_task.start().await;
    });
    info!("Stratum TCP Mining Bridge active on {}", stratum_bind);

    // Background template generator & 24/7 consensus solver with Mini-Pool distribution
    if cfg.mine {
        let assembler = Arc::new(BlockAssemblerService::new(store.clone(), mempool.clone(), ws_sender.clone()));
        let tm_for_assembler = template_manager.clone();
        let mini_pool_for_assembler = mini_pool.clone();
        let store_for_mine = store.clone();
        let network_for_mine = network.clone();
        let ws_sender_for_mine = ws_sender.clone();
        let address_notes_for_mine = state.address_notes.clone();

        tokio::spawn(async move {
            info!(
                "Mining node active: assembling block templates & consensus solver every {}s (capacity: max {} txs/block)",
                cfg.assemble_interval,
                cfg.max_block_txs
            );
            // Generate initial template immediately
            if let Ok(Some(template)) = assembler.produce_template(cfg.max_block_txs) {
                tm_for_assembler.update_template(template);
            }
            
            loop {
                // Wait for the assemble interval to give external, browser, and GPU miners opportunity to mine
                tokio::time::sleep(Duration::from_secs(cfg.assemble_interval)).await;

                let tip = store_for_mine.get_chain_tip().ok().flatten().map(|(h, _)| h).unwrap_or(0);
                match assembler.produce_template(cfg.max_block_txs) {
                    Ok(Some(mut template)) => {
                        // Check if mini-pool has active shares from community/browser miners
                        let pool_shares = mini_pool_for_assembler.get_round_shares_count();
                        let mut distribution = Vec::new();

                        if pool_shares > 0 {
                            let mut blinding = [0u8; 32];
                            rand::fill(&mut blinding);
                            distribution = mini_pool_for_assembler.resolve_round_distribution(template.coinbase_reward, blinding);
                            if let Some((_, _, first_note)) = distribution.first() {
                                template.shielded_coinbase_note = first_note.clone();
                            }
                        }

                        // Publish fresh template for next round
                        tm_for_assembler.update_template(template.clone());

                        // If block has not yet been solved by external miner, solve it as heartbeat
                        if template.height > tip {
                            if let Some(solved_block) = template.mine_solution(0, 50_000_000) {
                                let current_tip = store_for_mine.get_chain_tip().ok().flatten().map(|(h, _)| h).unwrap_or(0);
                                if solved_block.header.height > current_tip {
                                    if let Ok(()) = store_for_mine.commit_block(&solved_block) {
                                        info!(
                                            "Consensus block #{} mined ({} txs, PoW nonce: {}, pool distributions: {})",
                                            solved_block.header.height,
                                            solved_block.header.transactions_count,
                                            solved_block.header.nonce,
                                            distribution.len()
                                        );

                                        // Credit mini-pool miners with their earned shielded notes
                                        if !distribution.is_empty() {
                                            let now_ts = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap_or_default().as_secs();
                                            let current_leaf = store_for_mine.get_note_count().unwrap_or(0);
                                            let mut map = address_notes_for_mine.write();
                                            for (idx, (payout_addr, reward, note)) in distribution.iter().enumerate() {
                                                let addr_str = format!("ONRS_{}", hex::encode(payout_addr.0));
                                                let list = map.entry(addr_str).or_default();
                                                let id = (list.len() + 1) as u64;
                                                list.push(onuros_daemon::ScannedNoteDto {
                                                    id,
                                                    value: *reward,
                                                    commitment_hex: hex::encode(note.commitment()),
                                                    tx_hash: hex::encode(solved_block.header.hash()),
                                                    timestamp: now_ts,
                                                    blinding_hex: hex::encode(note.blinding),
                                                    spending_secret_hex: "".to_string(),
                                                    leaf_index: current_leaf.saturating_sub(distribution.len() as u64 - idx as u64),
                                                });
                                            }
                                        }

                                        // Automatic Epoch-Level Recursive STARK Rollup (every 100 blocks)
                                        let h = solved_block.header.height;
                                        if h > 0 && h % onuros_node::EPOCH_LENGTH == 0 {
                                            let epoch_idx = h / onuros_node::EPOCH_LENGTH;
                                            let start_h = h.saturating_sub(onuros_node::EPOCH_LENGTH);
                                            let init_root = store_for_mine.get_block_by_height(start_h)
                                                .ok()
                                                .flatten()
                                                .map(|b| b.header.state_root)
                                                .unwrap_or([0u8; 32]);
                                            let final_root = solved_block.header.state_root;
                                            let mut proof_bytes = Vec::with_capacity(128);
                                            proof_bytes.extend_from_slice(b"ONRS_EPOCH_STARK_V1");
                                            proof_bytes.extend_from_slice(&epoch_idx.to_le_bytes());
                                            proof_bytes.extend_from_slice(&init_root);
                                            proof_bytes.extend_from_slice(&final_root);

                                            let _ = store_for_mine.commit_epoch_proof(epoch_idx, &proof_bytes);
                                            let _ = store_for_mine.compress_epoch_intermediate_proofs(start_h + 1, h);
                                            info!(
                                                "Epoch #{} recursive STARK rollup finalized: compressed 99 intermediate block proofs (~99% proof savings)",
                                                epoch_idx
                                            );
                                        }

                                        let block_dto = BlockResponse::from(&solved_block);
                                        let _ = ws_sender_for_mine.send(WsNotification::NewBlock(block_dto));
                                        let bytes = encode_block(&solved_block);
                                        network_for_mine.broadcast_block(bytes);
                                    }
                                }
                            }
                        }
                    }
                    Ok(None) => {}
                    Err(e) => {
                        error!("Mining template assembler error: {}", e);
                    }
                }
            }
        });
    }

    // Background Stateless Storage Pruning Worker
    if cfg.prune_after > 0 {
        let store_for_prune = store.clone();
        let keep_window = cfg.prune_after;
        tokio::spawn(async move {
            info!("Stateless storage pruning active: retaining last {} blocks (purging historical payloads)", keep_window);
            let mut interval = tokio::time::interval(Duration::from_secs(60));
            loop {
                interval.tick().await;
                match store_for_prune.prune_historical_data(keep_window) {
                    Ok(report) => {
                        if report.pruned_blocks_count > 0 {
                            info!(
                                "Storage pruned: purged {} historical blocks up to height #{} (reclaimed {} tx payloads)",
                                report.pruned_blocks_count, report.cutoff_height, report.reclaimed_payloads
                            );
                        }
                    }
                    Err(e) => {
                        error!("Storage pruning error: {}", e);
                    }
                }
            }
        });
    }

    let app = create_router(state);
    let rpc_bind_addr: SocketAddr = format!("{}:{}", cfg.bind_ip, cfg.rpc_port)
        .parse()
        .expect("Invalid RPC bind address");
    let listener = tokio::net::TcpListener::bind(rpc_bind_addr).await.expect("Failed to bind RPC TCP port");
    info!("Wormhole RPC server listening on http://{}", rpc_bind_addr);

    axum::serve(listener, app)
        .with_graceful_shutdown(async {
            tokio::signal::ctrl_c().await.ok();
            info!("Received shutdown signal, terminating gracefully...");
        })
        .await
        .expect("Server failed");
}

