//! Fail-closed block assembly boundary.
//!
//! The previous assembly path consumed mempool transactions and generated
//! fixed-pattern placeholder proof bytes. Until a genuine transaction prover,
//! independent verifier, and consensus state-transition pipeline exist, this
//! service must not create block candidates or mining templates.

use crate::types::WsNotification;
use onuros_node::Mempool;
use onuros_storage::WormholeStore;
use std::sync::Arc;
use tokio::sync::broadcast;

pub struct BlockAssemblerService {
    pub store: WormholeStore,
    pub mempool: Arc<Mempool>,
    pub ws_sender: broadcast::Sender<WsNotification>,
}

impl BlockAssemblerService {
    pub fn new(
        store: WormholeStore,
        mempool: Arc<Mempool>,
        ws_sender: broadcast::Sender<WsNotification>,
    ) -> Self {
        Self {
            store,
            mempool,
            ws_sender,
        }
    }

    /// Block production is disabled until complete transaction validation,
    /// proof generation, independent verification, and validated storage exist.
    pub fn produce_block(
        &self,
        _max_batch_size: usize,
    ) -> Result<Option<onuros_node::Block>, String> {
        Err("block production disabled: no production transaction proof and consensus verifier are configured".to_string())
    }

    /// Mining templates must never contain placeholder or unauthenticated proof bytes.
    pub fn produce_template(
        &self,
        _max_txs: usize,
    ) -> Result<Option<onuros_node::BlockTemplate>, String> {
        Err("mining template generation disabled: no production transaction proof and consensus verifier are configured".to_string())
    }
}
