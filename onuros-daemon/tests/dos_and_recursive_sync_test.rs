//! Security regression tests for disabled consensus/proof paths.
//! These tests do not claim P2P sync, recursive proof verification, or throughput.

use onuros_circuit::stark_engine::{prove_checkpoint_recursive, verify_checkpoint_recursive};
use onuros_node::block::{Block, BlockHeader};
use onuros_node::mining::INITIAL_TARGET_BITS;
use onuros_node::mempool::MIN_FEE_ATOMIC_ONRS;
use onuros_node::Mempool;
use onuros_protocol::{CheckpointProof, WormholePublicInputs};
use onuros_storage::WormholeStore;

fn synthetic_block() -> Block {
    Block {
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
        public_inputs: Vec::<WormholePublicInputs>::new(),
        aggregate_proof: vec![0xAB; 150_000],
    }
}

#[test]
fn raw_block_commits_fail_closed_but_storage_fixture_helper_is_explicit() {
    let store = WormholeStore::open_ephemeral().expect("store");
    let block = synthetic_block();

    assert!(store.commit_block(&block).is_err());
    assert_eq!(store.get_chain_tip().expect("tip"), None);

    // This method exists only when the test-utils feature is explicitly enabled.
    store
        .commit_block_for_tests(&block)
        .expect("test fixture commit");
    assert_eq!(store.get_chain_tip().unwrap().unwrap().0, 1);
}

#[test]
fn recursive_checkpoint_proving_and_verification_fail_closed() {
    let root0 = [0x11; 32];
    let _root1 = [0x55; 32];
    let root2 = [0x99; 32];

    assert!(prove_checkpoint_recursive(1, 5, root0, &[], root2, [0xAA; 32], 5).is_err());

    let metadata = CheckpointProof::create(1, 5, root0, root2, [0xAA; 32], 5);
    assert!(metadata.recursive_proof_bytes.is_empty());
    assert!(metadata.verify_checkpoint().is_err());
    assert!(verify_checkpoint_recursive(&metadata).is_err());
}

#[test]
fn mempool_preflight_still_rejects_low_fees() {
    let mempool = Mempool::new();
    assert!(mempool
        .fast_preflight_check(&[[0x55; 32]], MIN_FEE_ATOMIC_ONRS)
        .is_ok());
    assert!(mempool
        .fast_preflight_check(&[[0x66; 32]], MIN_FEE_ATOMIC_ONRS - 1)
        .is_err());
}
