//! Security regression tests replacing the former synthetic TPS benchmark.
//! The previous benchmark exercised fabricated proof bytes and must not be
//! reported as network capacity or production throughput.

use onuros_daemon::{BlockAssemblerService, CircuitProver, WsNotification};
use onuros_node::mining::INITIAL_TARGET_BITS;
use onuros_node::{Block, BlockHeader, Mempool};
use onuros_storage::WormholeStore;
use std::sync::Arc;
use tokio::sync::broadcast;

#[test]
fn proof_and_block_production_paths_fail_closed() {
    let block = Block {
        header: BlockHeader {
            previous_hash: [0; 32],
            height: 1,
            timestamp: 1_700_000_000,
            state_root: [0; 32],
            transactions_count: 0,
            aggregate_proof_hash: [0; 32],
            coinbase_commitment: [0; 32],
            target_bits: INITIAL_TARGET_BITS,
            nonce: 0,
        },
        public_inputs: Vec::new(),
        aggregate_proof: vec![0xAB; 150_000],
    };
    assert!(CircuitProver::verify_block_stark_proof(&block).is_err());
    assert!(CircuitProver::assemble_aggregate_stark_proof(1, &[]).is_err());

    let store = WormholeStore::open_ephemeral().expect("store");
    let mempool = Arc::new(Mempool::new());
    let (ws_sender, _) = broadcast::channel::<WsNotification>(8);
    let assembler = BlockAssemblerService::new(store, mempool, ws_sender);
    assert!(assembler.produce_block(1).is_err());
    assert!(assembler.produce_template(1).is_err());
}
