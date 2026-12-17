//! Wormhole Daemon Binary: Post-Quantum Node RPC, P2P Gossip & Mining

use std::env;
use std::net::SocketAddr;
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::broadcast;
use tracing::{error, info, warn};
use onuros_daemon::{create_router, AppState, WsNotification};
use onuros_node::{
    spawn_outbound_peer_worker, start_p2p_listener, Mempool, NetworkService,
};
use onuros_storage::WormholeStore;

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
    info!("RPC: http://{}:{}, P2P listener disabled (configured port {}), Stratum listener disabled (configured port {})", cfg.bind_ip, cfg.rpc_port, cfg.p2p_port, cfg.stratum_port);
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

    // P2P is disabled until peers prove possession of persistent, trusted
    // cryptographic identities. A caller-selected node name is not authentication.
    if !cfg.peers.is_empty() {
        warn!("Ignoring configured peers: P2P is disabled until authenticated peer identities are implemented");
    }
    info!("P2P listener disabled pending authenticated peer identity protocol");

    // Stratum is disabled while block-template generation and proof verification
    // are unavailable. Do not advertise a mining endpoint that cannot safely commit.
    info!("Stratum listener disabled on configured port {} pending complete block-proof verification", cfg.stratum_port);

    // Local mining is disabled until complete transaction proofs and canonical
    // consensus validation are implemented. No template is published or block
    // produced, and the mempool remains untouched.
    if cfg.mine {
        warn!(
            "Mining requested but disabled: transaction-bound proof generation and consensus validation are unavailable (interval {}s, max {} txs)",
            cfg.assemble_interval,
            cfg.max_block_txs
        );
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

