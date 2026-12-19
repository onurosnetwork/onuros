//! Wormhole Chain Consensus Node & Aggregation Engine

pub mod aggregator;
pub mod block;
pub mod daa;
pub mod fork_choice;
pub mod genesis;
pub mod light_client;
pub mod mempool;
pub mod mining;
pub mod mining_pool;
pub mod p2p;

pub use aggregator::BlockAggregator;
pub use block::{Block, BlockHeader};
pub use daa::*;
pub use fork_choice::ForkChoiceSelector;
pub use genesis::*;
pub use light_client::LightClient;
pub use mempool::Mempool;
pub use mining::*;
pub use mining_pool::{
    check_share_pow, MinerShare, MiniPoolCoordinator, ShareResult, TemplateManager,
    POOL_SHARE_TARGET_BITS,
};
pub use p2p::*;

/// Intended epoch interval in blocks. Recursive STARK aggregation and proof
/// compression are not implemented; this constant alone does not imply finality.
pub const EPOCH_LENGTH: u64 = 100;
