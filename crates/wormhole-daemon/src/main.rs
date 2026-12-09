//! Wormhole Daemon Binary: Post-Quantum Node RPC & Background Block Assembler

use std::env;
use std::net::SocketAddr;
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::broadcast;
use tracing::{error, info};
use wormhole_daemon::{create_router, AppState, BlockAssemblerService, WsNotification};
use wormhole_node::Mempool;
use wormhole_storage::WormholeStore;

#[tokio::main]
async fn main() {
    tracing_subscriber::fmt::init();

    let args: Vec<String> = env::args().collect();
    let port: u16 = args.get(1).and_then(|p| p.parse().ok()).unwrap_or(8545);
    let db_path = args.get(2).map(|s| s.as_str()).unwrap_or("wormhole_node.redb");
    let assemble_interval = args.get(3).and_then(|s| s.parse().ok()).unwrap_or(5u64);

    info!("Starting Wormhole Post-Quantum Node Daemon on port {}", port);
    info!("Opening persistent redb storage at '{}'", db_path);

    let store = WormholeStore::open(Path::new(db_path)).expect("Failed to open persistent storage");
    let mempool = Arc::new(Mempool::new());
    let (ws_sender, _) = broadcast::channel::<WsNotification>(1024);

    let state = AppState {
        store: store.clone(),
        mempool: mempool.clone(),
        ws_sender: ws_sender.clone(),
    };

    let assembler = Arc::new(BlockAssemblerService::new(store, mempool, ws_sender));

    // Spawn background block assembly loop
    let assembler_clone = assembler.clone();
    tokio::spawn(async move {
        info!("Background Block Assembler running with {}s interval", assemble_interval);
        let mut interval = tokio::time::interval(Duration::from_secs(assemble_interval));
        loop {
            interval.tick().await;
            match assembler_clone.produce_block(1000) {
                Ok(Some(block)) => {
                    info!(
                        "Produced Block #{} with {} transactions ({} bytes)",
                        block.header.height,
                        block.header.transactions_count,
                        block.size_bytes()
                    );
                }
                Ok(None) => {}
                Err(e) => {
                    error!("Error producing block: {}", e);
                }
            }
        }
    });

    let app = create_router(state);
    let addr = SocketAddr::from(([0, 0, 0, 0], port));
    let listener = tokio::net::TcpListener::bind(addr).await.expect("Failed to bind TCP port");
    info!("Wormhole RPC server listening on http://{}", addr);

    axum::serve(listener, app)
        .with_graceful_shutdown(async {
            tokio::signal::ctrl_c().await.ok();
            info!("Received shutdown signal, terminating gracefully...");
        })
        .await
        .expect("Server failed");
}
