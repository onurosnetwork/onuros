//! Stratum TCP mining bridge (currently disabled fail-closed).
//!
//! Pool shares are not represented by consensus-authenticated multi-miner
//! payout outputs. Until that consensus support exists, opening a public TCP
//! listener would provide no usable mining service and would expose an
//! unnecessary unauthenticated connection surface.

use onuros_node::TemplateManager;
use std::sync::Arc;

pub struct StratumServer {
    bind_addr: String,
}

impl StratumServer {
    pub fn new(bind_addr: &str, _template_manager: Arc<TemplateManager>) -> Self {
        Self {
            bind_addr: bind_addr.to_string(),
        }
    }

    /// Does not bind or accept sockets while Stratum payouts are unsupported.
    pub async fn start(self: Arc<Self>) {
        tracing::warn!(
            bind_addr = %self.bind_addr,
            "Stratum listener is disabled until miner payouts are committed and verified by consensus"
        );
    }
}
