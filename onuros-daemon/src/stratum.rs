//! High-Performance Stratum v1/v2 TCP Mining Bridge on Port 3333
//!
//! Provides direct compatibility with GPU mining rigs, HiveOS, RaveOS, and ASIC hardware.

use onuros_node::TemplateManager;
use serde::{Deserialize, Serialize};
use std::sync::Arc;
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::net::{TcpListener, TcpStream};
use tracing::{error, info, warn};

#[derive(Serialize, Deserialize, Debug)]
struct StratumRequest {
    id: Option<serde_json::Value>,
    method: String,
    #[serde(default)]
    params: Vec<serde_json::Value>,
}

#[derive(Serialize, Deserialize, Debug)]
struct StratumResponse {
    id: Option<serde_json::Value>,
    result: Option<serde_json::Value>,
    error: Option<serde_json::Value>,
}

#[derive(Serialize, Deserialize, Debug)]
struct StratumNotification {
    id: Option<serde_json::Value>,
    method: String,
    params: Vec<serde_json::Value>,
}

pub struct StratumServer {
    bind_addr: String,
    template_manager: Arc<TemplateManager>,
}

impl StratumServer {
    pub fn new(bind_addr: &str, template_manager: Arc<TemplateManager>) -> Self {
        Self {
            bind_addr: bind_addr.to_string(),
            template_manager,
        }
    }

    pub async fn start(self: Arc<Self>) {
        info!("Stratum endpoint listening on {} (pool share submissions disabled)", self.bind_addr);
        let listener = match TcpListener::bind(&self.bind_addr).await {
            Ok(l) => l,
            Err(e) => {
                error!("Failed to bind Stratum TCP port {}: {}", self.bind_addr, e);
                return;
            }
        };

        loop {
            match listener.accept().await {
                Ok((socket, peer_addr)) => {
                    let server = Arc::clone(&self);
                    tokio::spawn(async move {
                        server.handle_client(socket, peer_addr).await;
                    });
                }
                Err(e) => {
                    warn!("Stratum connection accept error: {}", e);
                }
            }
        }
    }

    async fn handle_client(self: Arc<Self>, socket: TcpStream, peer_addr: std::net::SocketAddr) {
        info!("Stratum client connected: {}", peer_addr);
        let (reader, mut writer) = socket.into_split();
        let mut lines = BufReader::new(reader).lines();

        let mut authenticated_address: Option<MayoAddress> = None;
        let mut worker_name = format!("{}", peer_addr);

        while let Ok(Some(line)) = lines.next_line().await {
            let line = line.trim();
            if line.is_empty() {
                continue;
            }

            let req: StratumRequest = match serde_json::from_str(line) {
                Ok(r) => r,
                Err(e) => {
                    warn!("Invalid Stratum JSON-RPC line from {}: {}", peer_addr, e);
                    continue;
                }
            };

            match req.method.as_str() {
                "mining.subscribe" => {
                    // Stratum subscribe: returns subscription IDs and extranonce1 / extranonce2_size
                    let res = StratumResponse {
                        id: req.id,
                        result: Some(serde_json::json!([
                            [
                                ["mining.set_difficulty", "b4b6693b72a50c7116db18d6497cac52"],
                                ["mining.notify", "ae6812eb4cd7735a302a8a9e12f87517"]
                            ],
                            "08000002",
                            4
                        ])),
                        error: None,
                    };
                    if let Ok(mut json) = serde_json::to_string(&res) {
                        json.push('\n');
                        let _ = writer.write_all(json.as_bytes()).await;
                    }
                }

                "mining.authorize" => {
                    // Stratum pool shares are disabled until miner payouts are
                    // represented and verified by consensus. Do not tell clients
                    // that authorization succeeded or send them unusable work.
                    let res = StratumResponse {
                        id: req.id,
                        result: Some(serde_json::json!(false)),
                        error: Some(serde_json::json!([
                            20,
                            "Stratum mining is disabled until consensus-backed miner payouts are implemented",
                            null
                        ])),
                    };
                    if let Ok(mut json) = serde_json::to_string(&res) {
                        json.push('\n');
                        let _ = writer.write_all(json.as_bytes()).await;
                    }
                }

                "mining.submit" => {
                    // Pool shares are not backed by consensus-authenticated multi-miner
                    // payout outputs. Reject rather than acknowledge unpayable work.
                    let res = StratumResponse {
                        id: req.id,
                        result: Some(serde_json::json!(false)),
                        error: Some(serde_json::json!([20, "Stratum pool shares are disabled until miner payouts are committed by consensus", null])),
                    };
                    if let Ok(mut json) = serde_json::to_string(&res) {
                        json.push('\n');
                        let _ = writer.write_all(json.as_bytes()).await;
                    }
                }

                _ => {
                    // Unsupported method response
                    let res = StratumResponse {
                        id: req.id,
                        result: None,
                        error: Some(serde_json::json!([21, "Method not supported", null])),
                    };
                    if let Ok(mut json) = serde_json::to_string(&res) {
                        json.push('\n');
                        let _ = writer.write_all(json.as_bytes()).await;
                    }
                }
            }
        }
    }
}
