//! Block-throughput benchmark placeholder.
//!
//! The former benchmark measured a synthetic in-memory block builder that
//! emitted fabricated aggregate-proof bytes. Block production is now disabled
//! until a genuine aggregate STARK prover/verifier is available, so no TPS or
//! block-size performance claim can be made from this fixture.

use onuros_node::BlockAggregator;
use onuros_protocol::IncrementalMerkleTree;

#[test]
fn block_production_fails_closed_until_real_aggregate_prover_exists() {
    let mut aggregator = BlockAggregator::new(IncrementalMerkleTree::new());
    let initial_root = aggregator.state_root();

    let result = aggregator.build_block_from_transactions(&[], 1_700_000_000);

    assert!(result.is_err());
    assert_eq!(aggregator.current_height(), 0);
    assert_eq!(aggregator.state_root(), initial_root);
}