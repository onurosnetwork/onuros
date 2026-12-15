//! This is a security regression test, not a throughput benchmark.
//! Block assembly must remain disabled until genuine aggregate proofs exist.

use onuros_node::BlockAggregator;
use onuros_protocol::IncrementalMerkleTree;

#[test]
fn block_aggregator_does_not_emit_placeholder_proof_blocks() {
    let mut aggregator = BlockAggregator::new(IncrementalMerkleTree::new());
    let transactions = Vec::new();

    assert!(aggregator
        .build_block_from_transactions(&transactions, 1_700_000_000)
        .is_err());
    assert_eq!(aggregator.current_height(), 0);
}
