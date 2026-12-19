//! High-Performance Stratum v1/v2 TCP Mining Bridge on Port 3333
//!
//! Provides direct compatibility with GPU mining rigs, HiveOS, RaveOS, and ASIC hardware.

use crate::types::WsNotification;
use crate::circuit_prover::CircuitProver;
use mayo_core::MayoAddress;
use onuros_node::{MiniPoolCoordinator, ShareResult, TemplateManager};
use onuros_storage::WormholeStore;
use serde::{Deserialize, Serialize};
use std::sync::Arc;
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::broadcast;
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

/// Parses a Stratum payout address. Only an exact 32-byte hexadecimal address is accepted.
fn parse_miner_address(value: &str) -> Option<MayoAddress> {
    let hex_str = value.strip_prefix("ONRS_").unwrap_or(value);
    let bytes = hex::decode(hex_str).ok()?;
    let address: [u8; 32] = bytes.try_into().ok()?;
    Some(MayoAddress(address))
}

/// Parses a Stratum nonce without silently converting malformed input to zero.
fn parse_submit_nonce(value: &serde_json::Value) -> Option<u64> {
    if let Some(number) = value.as_u64() {
        return Some(number);
    }
    let text = value.as_str()?;
    let hex_text = text.strip_prefix("0x").or_else(|| text.strip_prefix("0X")).unwrap_or(text);
    if hex_text.is_empty() || hex_text.len() > 16 || !hex_text.bytes().all(|b| b.is_ascii_hexdigit()) {
        return None;
    }
    u64::from_str_radix(hex_text, 16).ok()
}

pub struct StratumServer {
    bind_addr: String,
    template_manager: Arc<TemplateManager>,
    mini_pool: Arc<MiniPoolCoordinator>,
    store: WormholeStore,
    ws_sender: broadcast::Sender<WsNotification>,
}

impl StratumServer {
    pub fn new(
        bind_addr: &str,
        template_manager: Arc<TemplateManager>,
        mini_pool: Arc<MiniPoolCoordinator>,
        store: WormholeStore,
        ws_sender: broadcast::Sender<WsNotification>,
    ) -> Self {
        Self {
            bind_addr: bind_addr.to_string(),
            template_manager,
            mini_pool,
            store,
            ws_sender,
        }
    }

    pub async fn start(self: Arc<Self>) {
        info!("Stratum TCP Mining Bridge listening on {}", self.bind_addr);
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
                    // Stratum username is the payout address. Reject malformed or
                    // truncated values rather than inventing a payout destination.
                    let parsed = req.params.first().and_then(|value| value.as_str())
                        .and_then(parse_miner_address);
                    let Some(address) = parsed else {
                        let res = StratumResponse {
                            id: req.id,
                            result: Some(serde_json::json!(false)),
                            error: Some(serde_json::json!([20, "Invalid ONRS payout address: expected exactly 32 hexadecimal bytes", null])),
                        };
                        if let Ok(mut json) = serde_json::to_string(&res) {
                            json.push('\n');
                            let _ = writer.write_all(json.as_bytes()).await;
                        }
                        continue;
                    };
                    worker_name = req.params.first().and_then(|value| value.as_str())
                        .unwrap_or("worker").to_string();
                    authenticated_address = Some(address);

                    let res = StratumResponse {
                        id: req.id,
                        result: Some(serde_json::json!(true)),
                        error: None,
                    };
                    if let Ok(mut json) = serde_json::to_string(&res) {
                        json.push('\n');
                        let _ = writer.write_all(json.as_bytes()).await;
                    }

                    // Push initial mining difficulty and current block notify
                    let diff_notify = StratumNotification {
                        id: None,
                        method: "mining.set_difficulty".to_string(),
                        params: vec![serde_json::json!(1.0)],
                    };
                    if let Ok(mut json) = serde_json::to_string(&diff_notify) {
                        json.push('\n');
                        let _ = writer.write_all(json.as_bytes()).await;
                    }

                    // Push current active template
                    if let Some((ver, tmpl)) = self.template_manager.get_active_work() {
                        let job_id = format!("job_{}", ver);
                        let prev_hash_hex = hex::encode(tmpl.previous_hash);
                        let notify = StratumNotification {
                            id: None,
                            method: "mining.notify".to_string(),
                            params: vec![
                                serde_json::json!(job_id),
                                serde_json::json!(prev_hash_hex),
                                serde_json::json!("01000000010000000000000000000000000000000000000000000000000000000000000000ffffffff"),
                                serde_json::json!("00000000"),
                                serde_json::json!([]),
                                serde_json::json!("00000002"),
                                serde_json::json!(format!("{:08x}", tmpl.target_bits)),
                                serde_json::json!(format!("{:08x}", tmpl.timestamp)),
                                serde_json::json!(true),
                            ],
                        };
                        if let Ok(mut json) = serde_json::to_string(&notify) {
                            json.push('\n');
                            let _ = writer.write_all(json.as_bytes()).await;
                        }
                    }
                }

                "mining.submit" => {
                    // Shares cannot be credited until mining.authorize accepts a payout address.
                    let Some(miner_addr) = authenticated_address else {
                        let res = StratumResponse {
                            id: req.id,
                            result: Some(serde_json::json!(false)),
                            error: Some(serde_json::json!([24, "Worker is not authorized", null])),
                        };
                        if let Ok(mut json) = serde_json::to_string(&res) {
                            json.push('\n');
                            let _ = writer.write_all(json.as_bytes()).await;
                        }
                        continue;
                    };
                    // params: [worker_name, job_id, extranonce2, ntime, nonce]
                    if req.params.len() != 5 {
                        let res = StratumResponse {
                            id: req.id,
                            result: Some(serde_json::json!(false)),
                            error: Some(serde_json::json!([20, "Invalid mining.submit parameters", null])),
                        };
                        if let Ok(mut json) = serde_json::to_string(&res) {
                            json.push('\n');
                            let _ = writer.write_all(json.as_bytes()).await;
                        }
                        continue;
                    }
                    let Some(job_id_str) = req.params.get(1).and_then(|v| v.as_str()) else {
                        let res = StratumResponse {
                            id: req.id,
                            result: Some(serde_json::json!(false)),
                            error: Some(serde_json::json!([20, "Invalid Stratum job identifier", null])),
                        };
                        if let Ok(mut json) = serde_json::to_string(&res) {
                            json.push('\n');
                            let _ = writer.write_all(json.as_bytes()).await;
                        }
                        continue;
                    };
                    let version_text = job_id_str.strip_prefix("job_").unwrap_or(job_id_str);
                    let Ok(version) = version_text.parse::<u64>() else {
                        let res = StratumResponse {
                            id: req.id,
                            result: Some(serde_json::json!(false)),
                            error: Some(serde_json::json!([20, "Invalid Stratum job identifier", null])),
                        };
                        if let Ok(mut json) = serde_json::to_string(&res) {
                            json.push('\n');
                            let _ = writer.write_all(json.as_bytes()).await;
                        }
                        continue;
                    };
                    let Some(nonce) = req.params.get(4).and_then(parse_submit_nonce) else {
                        let res = StratumResponse {
                            id: req.id,
                            result: Some(serde_json::json!(false)),
                            error: Some(serde_json::json!([20, "Invalid Stratum nonce", null])),
                        };
                        if let Ok(mut json) = serde_json::to_string(&res) {
                            json.push('\n');
                            let _ = writer.write_all(json.as_bytes()).await;
                        }
                        continue;
                    };

                    // Random deterministic blinding per submission
                    let blinding = *blake3::hash(&nonce.to_le_bytes()).as_bytes();

                    match self.mini_pool.submit_share(version, nonce, miner_addr, blinding) {
                        Ok(ShareResult::ShareAccepted { .. }) => {
                            let res = StratumResponse {
                                id: req.id,
                                result: Some(serde_json::json!(true)),
                                error: None,
                            };
                            if let Ok(mut json) = serde_json::to_string(&res) {
                                json.push('\n');
                                let _ = writer.write_all(json.as_bytes()).await;
                            }
                        }
                        Ok(ShareResult::BlockSolved {
                            block: solved_block,
                            payout_distribution: distribution,
                        }) => {
                            info!(
                                "Stratum worker {} SOLVED FULL CANONICAL BLOCK #{}! Rewarding {} pool contributors.",
                                worker_name, solved_block.header.height, distribution.len()
                            );
                            if let Err(reason) = CircuitProver::verify_block_stark_proof(&solved_block) {
                                error!("Rejected Stratum block: proof verification unavailable: {}", reason);
                                let res = StratumResponse {
                                    id: req.id,
                                    result: Some(serde_json::json!(false)),
                                    error: Some(serde_json::json!([20, reason, null])),
                                };
                                if let Ok(mut json) = serde_json::to_string(&res) {
                                    json.push('\n');
                                    let _ = writer.write_all(json.as_bytes()).await;
                                }
                                continue;
                            }

                            if let Err(error) = self.store.commit_block_validated(&solved_block) {
                                error!("Rejected Stratum block: storage commit failed: {}", error);
                                let res = StratumResponse {
                                    id: req.id,
                                    result: Some(serde_json::json!(false)),
                                    error: Some(serde_json::json!([20, "Block commit failed", null])),
                                };
                                if let Ok(mut json) = serde_json::to_string(&res) {
                                    json.push('\n');
                                    let _ = writer.write_all(json.as_bytes()).await;
                                }
                                continue;
                            }

                            let _ = self.ws_sender.send(WsNotification::NewBlock(
                                crate::types::BlockResponse::from(&solved_block),
                            ));

                            let res = StratumResponse {
                                id: req.id,
                                result: Some(serde_json::json!(true)),
                                error: None,
                            };
                            if let Ok(mut json) = serde_json::to_string(&res) {
                                json.push('\n');
                                let _ = writer.write_all(json.as_bytes()).await;
                            }
                        }
                        Err(err_msg) => {
                            let res = StratumResponse {
                                id: req.id,
                                result: Some(serde_json::json!(false)),
                                error: Some(serde_json::json!([20, err_msg, null])),
                            };
                            if let Ok(mut json) = serde_json::to_string(&res) {
                                json.push('\n');
                                let _ = writer.write_all(json.as_bytes()).await;
                            }
                        }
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

#[cfg(test)]
mod stratum_address_tests {
    use super::parse_miner_address;

    #[test]
    fn payout_address_requires_exactly_32_hex_bytes() {
        assert!(parse_miner_address(&format!("ONRS_{}", "ab".repeat(32))).is_some());
        assert!(parse_miner_address(&"cd".repeat(32)).is_some());
        assert!(parse_miner_address("not-an-address").is_none());
        assert!(parse_miner_address(&"ef".repeat(31)).is_none());
        assert!(parse_miner_address(&"ef".repeat(33)).is_none());
    }

    #[test]
    fn submit_nonce_rejects_malformed_or_oversized_values() {
        assert_eq!(super::parse_submit_nonce(&serde_json::json!("0x10")), Some(16));
        assert_eq!(super::parse_submit_nonce(&serde_json::json!("ffffffffffffffff")), Some(u64::MAX));
        assert_eq!(super::parse_submit_nonce(&serde_json::json!(42)), Some(42));
        assert_eq!(super::parse_submit_nonce(&serde_json::json!("")), None);
        assert_eq!(super::parse_submit_nonce(&serde_json::json!("xyz")), None);
        assert_eq!(super::parse_submit_nonce(&serde_json::json!("10000000000000000")), None);
        assert_eq!(super::parse_submit_nonce(&serde_json::json!(-1)), None);
    }
}
