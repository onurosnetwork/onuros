//! Live TCP Transport, Handshake & Gossip Loop

use crate::p2p::message::{P2pMessage, MAX_P2P_FRAME_SIZE, P2P_MAGIC, PROTOCOL_VERSION};
use crate::p2p::service::NetworkService;
use crate::p2p::peer::PENALTY_PROTOCOL_VIOLATION;
use parking_lot::Mutex;
use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::Arc;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{mpsc, Semaphore};
use tokio::time::{sleep, timeout, Duration};

const MAX_BLOCKS_PER_RESPONSE: u32 = 500;
const MAX_INBOUND_CONNECTIONS: usize = 64;
const MAX_INBOUND_CONNECTIONS_PER_IP: usize = 8;
const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(15);
// Close peers that complete the handshake but never send another protocol message.
// This prevents idle sockets from occupying all bounded inbound connection slots.
const P2P_IDLE_TIMEOUT: Duration = Duration::from_secs(300);

const MAX_NODE_ID_BYTES: usize = 128;

/// Bounds simultaneous unauthenticated inbound handshakes from a single IP.
/// Entries exist only while a connection permit is held, so this map is itself
/// bounded by MAX_INBOUND_CONNECTIONS.
struct InboundIpLimiter {
    active: Arc<Mutex<HashMap<IpAddr, usize>>>,
    max_per_ip: usize,
}

impl InboundIpLimiter {
    fn new(max_per_ip: usize) -> Self {
        Self {
            active: Arc::new(Mutex::new(HashMap::new())),
            max_per_ip,
        }
    }

    fn try_acquire(&self, ip: IpAddr) -> Option<InboundIpPermit> {
        let mut active = self.active.lock();
        let count = active.entry(ip).or_insert(0);
        if *count >= self.max_per_ip {
            return None;
        }
        *count += 1;
        Some(InboundIpPermit {
            active: self.active.clone(),
            ip,
        })
    }
}

struct InboundIpPermit {
    active: Arc<Mutex<HashMap<IpAddr, usize>>>,
    ip: IpAddr,
}

impl Drop for InboundIpPermit {
    fn drop(&mut self) {
        let mut active = self.active.lock();
        let remove = if let Some(count) = active.get_mut(&self.ip) {
            *count = count.saturating_sub(1);
            *count == 0
        } else {
            false
        };
        if remove {
            active.remove(&self.ip);
        }
    }
}

fn valid_node_id(node_id: &str) -> bool {
    !node_id.is_empty()
        && node_id.len() <= MAX_NODE_ID_BYTES
        && node_id.bytes().all(|byte| {
            byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.' | b':')
        })
}

fn blocks_response_within_limit(block_count: usize) -> bool {
    block_count <= MAX_BLOCKS_PER_RESPONSE as usize
}

fn blocks_response_within_request(block_count: usize, requested_count: Option<usize>) -> bool {
    requested_count.is_some_and(|limit| block_count <= limit)
}

/// Reads a length-prefixed P2P message from an async stream.
pub async fn read_p2p_message<R: AsyncReadExt + Unpin>(
    reader: &mut R,
) -> Result<P2pMessage, std::io::Error> {
    let mut len_buf = [0u8; 4];
    reader.read_exact(&mut len_buf).await?;
    let len = u32::from_be_bytes(len_buf) as usize;
    if len > MAX_P2P_FRAME_SIZE {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "P2P frame exceeded max allowable size",
        ));
    }
    let mut payload = vec![0u8; len];
    reader.read_exact(&mut payload).await?;
    P2pMessage::decode_payload(&payload)
        .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e.to_string()))
}

/// Writes a length-prefixed P2P message to an async stream.
pub async fn write_p2p_message<W: AsyncWriteExt + Unpin>(
    writer: &mut W,
    msg: &P2pMessage,
) -> Result<(), std::io::Error> {
    let frame = msg
        .encode_frame()
        .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e.to_string()))?;
    writer.write_all(&frame).await?;
    writer.flush().await?;
    Ok(())
}

/// Callbacks supplied by the daemon for protocol messages received on a peer connection.
/// Keeping these related handlers together makes the connection boundary explicit.
#[derive(Clone)]
pub struct P2pConnectionCallbacks {
    pub on_block_received: Arc<dyn Fn(Vec<u8>) -> bool + Send + Sync>,
    pub on_get_blocks: Arc<dyn Fn(u64, u32) -> Vec<Vec<u8>> + Send + Sync>,
    pub on_tx_received: Arc<dyn Fn(Vec<u8>) -> bool + Send + Sync>,
}

/// Handles a bidirectional P2P connection lifecycle over an active TCP stream.
///
/// Security boundary: this transport only frames and routes messages. The
/// on_block_received callback MUST perform full consensus validation (network
/// identity, header continuity, DAA, timestamps, proof of work, aggregate proof,
/// state transition and canonical state-root checks) before committing a block.
/// The on_tx_received callback must likewise perform full transaction admission.
pub async fn handle_p2p_connection(
    stream: TcpStream,
    peer_addr: String,
    local_node_id: String,
    local_tip: (u64, [u8; 32]),
    network: Arc<NetworkService>,
    callbacks: P2pConnectionCallbacks,
) -> Result<(), std::io::Error> {
    let source_ip = stream.peer_addr()?.ip();
    if network.peer_manager.is_source_ip_banned(source_ip) {
        return Err(std::io::Error::new(
            std::io::ErrorKind::ConnectionRefused,
            "P2P source IP is banned",
        ));
    }
    let (mut reader, mut writer) = stream.into_split();

    // 1. Send Local Hello Handshake
    let hello = P2pMessage::new_hello(local_node_id, local_tip.0, local_tip.1);
    write_p2p_message(&mut writer, &hello).await?;

    // 2. Receive Peer Hello Handshake
    let peer_hello = match timeout(HANDSHAKE_TIMEOUT, read_p2p_message(&mut reader)).await {
        Err(_) => {
            return Err(std::io::Error::new(
                std::io::ErrorKind::TimedOut,
                "P2P hello handshake timed out",
            ));
        }
        Ok(Err(error)) => {
            if error.kind() == std::io::ErrorKind::InvalidData {
                network.peer_manager.penalize_source_ip(source_ip);
            }
            return Err(error);
        }
        Ok(Ok(message)) => message,
    };
    let (peer_height, peer_hash) = match peer_hello {
        P2pMessage::Hello {
            protocol_version,
            magic,
            node_id,
            tip_height,
            tip_hash,
        } => {
            if !valid_node_id(&node_id) {
                network.peer_manager.penalize_source_ip(source_ip);
                return Err(std::io::Error::new(
                    std::io::ErrorKind::InvalidData,
                    "Invalid P2P node identifier",
                ));
            }
            if protocol_version != PROTOCOL_VERSION || magic != P2P_MAGIC {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::InvalidData,
                    "Incompatible P2P protocol version or magic bytes",
                ));
            }
            (tip_height, tip_hash)
        }
        _ => {
            network.peer_manager.penalize_source_ip(source_ip);
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "Expected Hello handshake as first message",
            ));
        }
    };

    network.peer_manager
        .update_peer(&peer_addr, peer_height, peer_hash)
        .map_err(|error| std::io::Error::new(std::io::ErrorKind::ConnectionRefused, error))?;

    // 3. Register Outbound Channel
    let (outbound_tx, mut outbound_rx) = mpsc::channel::<P2pMessage>(128);
    network.register_peer(&peer_addr, outbound_tx)
        .map_err(|error| std::io::Error::new(std::io::ErrorKind::ConnectionRefused, error))?;

    // Track the response budget for the one outstanding sync request. A peer
    // must not send unsolicited blocks or exceed the count we requested.
    let mut pending_blocks_limit: Option<usize> = None;

    // 4. Initial Block Sync: If peer is ahead, request missing blocks
    if peer_height > local_tip.0 {
        if let Some(start_height) = local_tip.0.checked_add(1) {
            let req = P2pMessage::GetBlocks {
                start_height,
                max_count: MAX_BLOCKS_PER_RESPONSE,
            };
            if network.send_to(&peer_addr, req).is_err() {
                network.unregister_peer(&peer_addr);
                return Err(std::io::Error::new(std::io::ErrorKind::WouldBlock, "Outbound P2P queue is full"));
            }
            pending_blocks_limit = Some(MAX_BLOCKS_PER_RESPONSE as usize);
        }
    }

    // 5. Spawn Outbound Writer Task
    let mut writer_handle = tokio::spawn(async move {
        while let Some(msg) = outbound_rx.recv().await {
            if write_p2p_message(&mut writer, &msg).await.is_err() {
                break;
            }
        }
    });

    // 6. Read Loop for Incoming Gossip & Sync
    loop {
        let msg = tokio::select! {
            result = timeout(P2P_IDLE_TIMEOUT, read_p2p_message(&mut reader)) => match result {
                Ok(Ok(message)) => message,
                Ok(Err(error)) => {
                    if error.kind() == std::io::ErrorKind::InvalidData {
                        network.peer_manager.penalize_peer_from_ip(&peer_addr, source_ip, PENALTY_PROTOCOL_VIOLATION);
                    }
                    break;
                }
                Err(_) => break,
            },
            _ = &mut writer_handle => break,
        };
        match msg {
            P2pMessage::GetBlocks {
                start_height,
                max_count,
            } => {
                let response_limit = max_count.min(MAX_BLOCKS_PER_RESPONSE) as usize;
                let mut blocks = (callbacks.on_get_blocks)(start_height, response_limit as u32);
                // The storage callback is local code, but keep the wire contract
                // bounded even if it accidentally returns more than requested.
                blocks.truncate(response_limit);
                let resp = P2pMessage::BlocksResponse {
                    blocks_payload: blocks,
                };
                if network.send_to(&peer_addr, resp).is_err() {
                    // Leave the loop through the shared cleanup path below.
                    break;
                }
            }
            P2pMessage::BlocksResponse { blocks_payload } => {
                // A peer must not exceed the maximum response size requested
                // by this protocol version. Reject the whole response before
                // invoking any block-import callbacks.
                if !blocks_response_within_limit(blocks_payload.len())
                    || !blocks_response_within_request(blocks_payload.len(), pending_blocks_limit)
                {
                    tracing::warn!(
                        peer = %peer_addr,
                        received = blocks_payload.len(),
                        maximum = MAX_BLOCKS_PER_RESPONSE,
                        requested = ?pending_blocks_limit,
                        "Rejecting unsolicited or oversized P2P blocks response"
                    );
                    network.peer_manager.penalize_peer_from_ip(&peer_addr, source_ip, PENALTY_PROTOCOL_VIOLATION);
                    break;
                }
                pending_blocks_limit = None;
                for payload in blocks_payload {
                    (callbacks.on_block_received)(payload);
                }
            }
            P2pMessage::BroadcastBlock { block_bytes } => {
                let is_new = (callbacks.on_block_received)(block_bytes.clone());
                if is_new {
                    // Gossip to other connected peers
                    network.broadcast_block(block_bytes);
                }
            }
            P2pMessage::BroadcastTx { tx_bytes } => {
                let is_new = (callbacks.on_tx_received)(tx_bytes.clone());
                if is_new {
                    network.broadcast_tx(tx_bytes);
                }
            }
            P2pMessage::Hello { .. } => {
                // Hello is legal only as the first message. Repeated handshakes
                // after admission are protocol violations, not harmless gossip.
                network.peer_manager.penalize_peer_from_ip(&peer_addr, source_ip, PENALTY_PROTOCOL_VIOLATION);
                break;
            }
        }
    }

    writer_handle.abort();
    network.unregister_peer(&peer_addr);
    Ok(())
}

#[cfg(test)]
mod response_limit_tests {
    use super::{
        blocks_response_within_limit, blocks_response_within_request, valid_node_id,
        InboundIpLimiter, MAX_NODE_ID_BYTES,
    };
    use std::net::{IpAddr, Ipv4Addr};

    #[test]
    fn inbound_handshake_slots_are_bounded_per_ip_and_released() {
        let limiter = InboundIpLimiter::new(2);
        let ip = IpAddr::V4(Ipv4Addr::new(192, 0, 2, 10));
        let first = limiter.try_acquire(ip).expect("first permit");
        let second = limiter.try_acquire(ip).expect("second permit");
        assert!(limiter.try_acquire(ip).is_none());

        drop(first);
        let third = limiter.try_acquire(ip).expect("slot released");
        assert!(limiter.try_acquire(ip).is_none());

        drop(second);
        drop(third);
        assert!(limiter.try_acquire(ip).is_some());
    }

    #[test]
    fn blocks_response_accepts_limit_and_rejects_one_over() {
        assert!(blocks_response_within_limit(500));
        assert!(!blocks_response_within_limit(501));
    }

    #[test]
    fn blocks_response_must_match_an_outstanding_request() {
        assert!(blocks_response_within_request(12, Some(12)));
        assert!(!blocks_response_within_request(13, Some(12)));
        assert!(!blocks_response_within_request(0, None));
    }

    #[test]
    fn node_id_requires_bounded_ascii_identifier() {
        assert!(valid_node_id("wormhole-node-19545"));
        assert!(!valid_node_id(""));
        assert!(!valid_node_id("node id with spaces"));
        assert!(!valid_node_id(&"a".repeat(MAX_NODE_ID_BYTES + 1)));
        assert!(!valid_node_id("node/../other"));
    }
}

/// Starts an inbound TCP listener accepting incoming peer connections.
///
/// The listener bounds global and per-source-IP concurrent handshakes. Callers
/// remain responsible for consensus validation in the supplied receive callbacks.
pub async fn start_p2p_listener(
    bind_addr: &str,
    local_node_id: String,
    local_tip_getter: Arc<dyn Fn() -> (u64, [u8; 32]) + Send + Sync>,
    network: Arc<NetworkService>,
    on_block_received: Arc<dyn Fn(Vec<u8>) -> bool + Send + Sync>,
    on_get_blocks: Arc<dyn Fn(u64, u32) -> Vec<Vec<u8>> + Send + Sync>,
    on_tx_received: Arc<dyn Fn(Vec<u8>) -> bool + Send + Sync>,
) -> Result<(), std::io::Error> {
    let listener = TcpListener::bind(bind_addr).await?;
    let inbound_slots = Arc::new(Semaphore::new(MAX_INBOUND_CONNECTIONS));
    let inbound_ip_limiter = InboundIpLimiter::new(MAX_INBOUND_CONNECTIONS_PER_IP);
    tokio::spawn(async move {
        loop {
            let (stream, addr) = match listener.accept().await {
                Ok(connection) => connection,
                Err(error) => {
                    tracing::warn!(error = %error, "P2P listener accept failed; retrying");
                    sleep(Duration::from_secs(1)).await;
                    continue;
                }
            };
            if network.peer_manager.is_source_ip_banned(addr.ip()) {
                drop(stream);
                continue;
            }
            let permit = match inbound_slots.clone().try_acquire_owned() {
                Ok(permit) => permit,
                Err(_) => {
                    // Bound unauthenticated sockets so idle handshakes cannot
                    // create an unbounded number of connection tasks.
                    drop(stream);
                    continue;
                }
            };
            // Do not let one remote IP occupy every inbound handshake slot.
            let Some(ip_permit) = inbound_ip_limiter.try_acquire(addr.ip()) else {
                drop(stream);
                continue;
            };
            let peer_addr = addr.to_string();
            let net = network.clone();
            let node_id = local_node_id.clone();
            let tip = local_tip_getter();
            let block_rx = on_block_received.clone();
            let get_bl = on_get_blocks.clone();
            let tx_rx = on_tx_received.clone();

            tokio::spawn(async move {
                let _permit = permit;
                let _ip_permit = ip_permit;
                let _ = handle_p2p_connection(
                    stream,
                    peer_addr,
                    node_id,
                    tip,
                    net,
                    P2pConnectionCallbacks {
                        on_block_received: block_rx,
                        on_get_blocks: get_bl,
                        on_tx_received: tx_rx,
                    },
                )
                .await;
            });
        }
    });
    Ok(())
}

const OUTBOUND_RETRY_INITIAL: Duration = Duration::from_secs(3);
const OUTBOUND_RETRY_MAX: Duration = Duration::from_secs(60);
const OUTBOUND_CONNECT_TIMEOUT: Duration = Duration::from_secs(15);

fn next_outbound_retry_delay(current: Duration) -> Duration {
    current.saturating_mul(2).min(OUTBOUND_RETRY_MAX)
}

/// Spawns a background task establishing and maintaining an outbound TCP peer connection.
/// Failed or short-lived sessions use capped exponential backoff to avoid a permanent
/// three-second reconnect loop against an unavailable or rejecting endpoint.
pub fn spawn_outbound_peer_worker(
    peer_addr: String,
    local_node_id: String,
    local_tip_getter: Arc<dyn Fn() -> (u64, [u8; 32]) + Send + Sync>,
    network: Arc<NetworkService>,
    on_block_received: Arc<dyn Fn(Vec<u8>) -> bool + Send + Sync>,
    on_get_blocks: Arc<dyn Fn(u64, u32) -> Vec<Vec<u8>> + Send + Sync>,
    on_tx_received: Arc<dyn Fn(Vec<u8>) -> bool + Send + Sync>,
) {
    tokio::spawn(async move {
        let mut retry_delay = OUTBOUND_RETRY_INITIAL;
        loop {
            let connect_result = timeout(OUTBOUND_CONNECT_TIMEOUT, TcpStream::connect(&peer_addr)).await;
            if let Ok(Ok(stream)) = connect_result {
                let session_started = tokio::time::Instant::now();
                let tip = local_tip_getter();
                let _ = handle_p2p_connection(
                    stream,
                    peer_addr.clone(),
                    local_node_id.clone(),
                    tip,
                    network.clone(),
                    P2pConnectionCallbacks {
                        on_block_received: on_block_received.clone(),
                        on_get_blocks: on_get_blocks.clone(),
                        on_tx_received: on_tx_received.clone(),
                    },
                )
                .await;

                // A session that remained healthy for at least 30 seconds earns
                // a fresh initial retry interval; short failures keep backing off.
                if session_started.elapsed() >= Duration::from_secs(30) {
                    retry_delay = OUTBOUND_RETRY_INITIAL;
                } else {
                    retry_delay = next_outbound_retry_delay(retry_delay);
                }
            } else {
                retry_delay = next_outbound_retry_delay(retry_delay);
            }
            sleep(retry_delay).await;
        }
    });
}

#[cfg(test)]
mod outbound_retry_tests {
    use super::{next_outbound_retry_delay, OUTBOUND_RETRY_INITIAL, OUTBOUND_RETRY_MAX};
    use std::time::Duration;

    #[test]
    fn outbound_retry_backoff_doubles_and_caps() {
        let first = next_outbound_retry_delay(OUTBOUND_RETRY_INITIAL);
        assert_eq!(first, Duration::from_secs(6));
        let second = next_outbound_retry_delay(first);
        assert_eq!(second, Duration::from_secs(12));
        assert_eq!(next_outbound_retry_delay(OUTBOUND_RETRY_MAX), OUTBOUND_RETRY_MAX);
    }
}
