//! Fail-closed block assembly boundary.
//!
//! The storage layer enforces structural database invariants only. Until the
//! complete transaction-bound proof and canonical consensus validator exist,
//! this service must not drain the mempool, create block templates, or commit
//! candidate blocks.

use std::sync::Arc;
use tokio::sync::broadcast;
use onuros_node::{Block, Mempool};
use onuros_storage::WormholeStore;
use crate::types::WsNotification;

/// Block assembly remains unavailable until consensus validation is complete.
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

    /// Block production is disabled. Importantly, this does not drain the mempool.
    pub fn produce_block(&self, _max_batch_size: usize) -> Result<Option<Block>, String> {
        Err("Block production is disabled until transaction-bound proof generation and canonical consensus validation are implemented".to_string())
    }

    /// Mining templates are disabled until a sound block proof can be generated.
    /// This does not drain or mutate pending mempool transactions.
    pub fn produce_template(
        &self,
        _max_txs: usize,
    ) -> Result<Option<onuros_node::BlockTemplate>, String> {
        Err("Mining template generation is disabled until transaction-bound proof generation and canonical consensus validation are implemented".to_string())
    }
}
