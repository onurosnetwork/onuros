use onuros_node::{Block, BlockHeader};
use onuros_protocol::WormholePublicInputs;
use onuros_storage::WormholeStore;

#[test]
fn test_atomic_rollback_and_branch_reorg() {
    let store = WormholeStore::open_ephemeral().expect("open store");

    let genesis_root = store.get_state_root().expect("root");
    assert_eq!(store.get_note_count().expect("notes"), 0);

    // =========================================================================
    // 1. Commit Branch A: Blocks 1A, 2A, 3A
    // =========================================================================
    let pi_1a_1 = WormholePublicInputs {
        anchor: genesis_root,
        nullifier: [0xA0; 32],
        output_commitment: [0x10; 32],
        fee: 100,
        flags: 0,
    };
    let pi_1a_2 = WormholePublicInputs {
        anchor: genesis_root,
        nullifier: [0xA1; 32],
        output_commitment: [0x11; 32],
        fee: 100,
        flags: 0,
    };
    let mut block_1a = Block {
        header: BlockHeader {
            previous_hash: [0u8; 32],
            height: 1,
            timestamp: 1000,
            state_root: [0u8; 32],
            transactions_count: 2,
            aggregate_proof_hash: [0x01; 32],
            target_bits: 0x1f07ffff,
            nonce: 0,
            coinbase_commitment: [0u8; 32],
        },
        public_inputs: vec![pi_1a_1, pi_1a_2],
        aggregate_proof: vec![0x1A],
    };
    block_1a.header.state_root = store.preview_state_root(&block_1a.public_inputs, &block_1a.header.coinbase_commitment).expect("preview post-block state root");
    store.commit_block(&block_1a).expect("commit 1A");
    let root_1a = store.get_state_root().expect("root 1a");
    let tip_1a = store.get_chain_tip().expect("tip").expect("tip 1a");

    let pi_2a = WormholePublicInputs {
        anchor: root_1a,
        nullifier: [0xB0; 32],
        output_commitment: [0x20; 32],
        fee: 100,
        flags: 0,
    };
    let mut block_2a = Block {
        header: BlockHeader {
            previous_hash: tip_1a.1,
            height: 2,
            timestamp: 1010,
            state_root: [0u8; 32],
            transactions_count: 1,
            aggregate_proof_hash: [0x02; 32],
            target_bits: 0x1f07ffff,
            nonce: 0,
            coinbase_commitment: [0u8; 32],
        },
        public_inputs: vec![pi_2a],
        aggregate_proof: vec![0x2A],
    };
    block_2a.header.state_root = store.preview_state_root(&block_2a.public_inputs, &block_2a.header.coinbase_commitment).expect("preview post-block state root");
    store.commit_block(&block_2a).expect("commit 2A");
    let root_2a = store.get_state_root().expect("root 2a");
    let tip_2a = store.get_chain_tip().expect("tip").expect("tip 2a");

    let pi_3a = WormholePublicInputs {
        anchor: root_2a,
        nullifier: [0xC0; 32],
        output_commitment: [0x30; 32],
        fee: 100,
        flags: 0,
    };
    let mut block_3a = Block {
        header: BlockHeader {
            previous_hash: tip_2a.1,
            height: 3,
            timestamp: 1020,
            state_root: [0u8; 32],
            transactions_count: 1,
            aggregate_proof_hash: [0x03; 32],
            target_bits: 0x1f07ffff,
            nonce: 0,
            coinbase_commitment: [0u8; 32],
        },
        public_inputs: vec![pi_3a],
        aggregate_proof: vec![0x3A],
    };
    block_3a.header.state_root = store.preview_state_root(&block_3a.public_inputs, &block_3a.header.coinbase_commitment).expect("preview post-block state root");
    store.commit_block(&block_3a).expect("commit 3A");
    let root_3a = store.get_state_root().expect("root 3a");

    // Verify tip is at 3A with 4 notes and 4 nullifiers
    assert_eq!(store.get_chain_tip().unwrap().unwrap().0, 3);
    assert_eq!(store.get_note_count().unwrap(), 4);
    assert!(store.is_nullifier_spent(&[0xA0; 32]).unwrap());
    assert!(store.is_nullifier_spent(&[0xA1; 32]).unwrap());
    assert!(store.is_nullifier_spent(&[0xB0; 32]).unwrap());
    assert!(store.is_nullifier_spent(&[0xC0; 32]).unwrap());

    // =========================================================================
    // 2. Atomic Rollback: Revert from 3A back to Height 1
    // =========================================================================
    let rolled_back = store.rollback_to_height(1).expect("rollback to height 1");
    assert_eq!(rolled_back, 2, "Should revert blocks 3 and 2");

    // Tip must be back at Block 1A
    let current_tip = store.get_chain_tip().unwrap().expect("tip at 1");
    assert_eq!(current_tip.0, 1);
    assert_eq!(current_tip.1, tip_1a.1);

    // State root must match root_1a exactly
    assert_eq!(store.get_state_root().unwrap(), root_1a);
    assert_ne!(store.get_state_root().unwrap(), root_3a);

    // Note count must be back to 2
    assert_eq!(store.get_note_count().unwrap(), 2);

    // Blocks 2A and 3A must no longer exist in block store
    assert!(store.get_block_by_height(2).unwrap().is_none());
    assert!(store.get_block_by_height(3).unwrap().is_none());
    assert!(store.get_block_by_height(1).unwrap().is_some());

    // Nullifiers from block 2A and 3A must be freed (unspent)
    assert!(!store.is_nullifier_spent(&[0xB0; 32]).unwrap(), "0xB0 should be freed by rollback");
    assert!(!store.is_nullifier_spent(&[0xC0; 32]).unwrap(), "0xC0 should be freed by rollback");

    // Nullifiers from block 1A must still be spent
    assert!(store.is_nullifier_spent(&[0xA0; 32]).unwrap());
    assert!(store.is_nullifier_spent(&[0xA1; 32]).unwrap());

    // Merkle proof for note 1 (from block 1A) must verify against restored root_1a
    let proof_1 = store.get_merkle_proof(1).expect("proof 1");
    assert!(proof_1.verify(&[0x11; 32], &root_1a));

    // =========================================================================
    // 3. Apply Branch B from Height 1: Blocks 2B, 3B, 4B (Reorganization)
    // =========================================================================
    // Note: 0xB0 was freed by rollback, so Branch B can legally reuse/spend it!
    let pi_2b = WormholePublicInputs {
        anchor: root_1a,
        nullifier: [0xB0; 32], // Respent on new branch!
        output_commitment: [0x88; 32],
        fee: 200,
        flags: 0,
    };
    let mut block_2b = Block {
        header: BlockHeader {
            previous_hash: tip_1a.1,
            height: 2,
            timestamp: 2010,
            state_root: [0u8; 32],
            transactions_count: 1,
            aggregate_proof_hash: [0x2B; 32],
            target_bits: 0x1f07ffff,
            nonce: 0,
            coinbase_commitment: [0u8; 32],
        },
        public_inputs: vec![pi_2b],
        aggregate_proof: vec![0x2B],
    };
    block_2b.header.state_root = store.preview_state_root(&block_2b.public_inputs, &block_2b.header.coinbase_commitment).expect("preview post-block state root");
    store.commit_block(&block_2b).expect("commit 2B");
    let tip_2b = store.get_chain_tip().unwrap().unwrap();

    let pi_3b = WormholePublicInputs {
        anchor: store.get_state_root().unwrap(),
        nullifier: [0xD0; 32],
        output_commitment: [0x99; 32],
        fee: 200,
        flags: 0,
    };
    let mut block_3b = Block {
        header: BlockHeader {
            previous_hash: tip_2b.1,
            height: 3,
            timestamp: 2020,
            state_root: [0u8; 32],
            transactions_count: 1,
            aggregate_proof_hash: [0x3B; 32],
            target_bits: 0x1f07ffff,
            nonce: 0,
            coinbase_commitment: [0u8; 32],
        },
        public_inputs: vec![pi_3b],
        aggregate_proof: vec![0x3B],
    };
    block_3b.header.state_root = store.preview_state_root(&block_3b.public_inputs, &block_3b.header.coinbase_commitment).expect("preview post-block state root");
    store.commit_block(&block_3b).expect("commit 3B");

    // Tip is now Height 3 on Branch B
    assert_eq!(store.get_chain_tip().unwrap().unwrap().0, 3);
    assert_eq!(store.get_note_count().unwrap(), 4);
    assert!(store.is_nullifier_spent(&[0xB0; 32]).unwrap());
    assert!(store.is_nullifier_spent(&[0xD0; 32]).unwrap());
    assert!(!store.is_nullifier_spent(&[0xC0; 32]).unwrap(), "0xC0 was only on discarded branch A");

    // =========================================================================
    // 4. Rollback All the Way to Height 0 (Genesis)
    // =========================================================================
    let reverted_all = store.rollback_to_height(0).expect("rollback to genesis");
    assert_eq!(reverted_all, 3);

    assert_eq!(store.get_chain_tip().unwrap(), None);
    assert_eq!(store.get_note_count().unwrap(), 0);
    assert_eq!(store.get_state_root().unwrap(), genesis_root);
    assert!(!store.is_nullifier_spent(&[0xA0; 32]).unwrap());
    assert!(!store.is_nullifier_spent(&[0xB0; 32]).unwrap());
}

#[test]
fn test_edge_case_double_spend_rejection() {
    let store = WormholeStore::open_ephemeral().expect("open store");
    let genesis_root = store.get_state_root().expect("root");

    let pi = WormholePublicInputs {
        anchor: genesis_root,
        nullifier: [0x55; 32],
        output_commitment: [0x11; 32],
        fee: 100,
        flags: 0,
    };
    let mut block1 = Block {
        header: BlockHeader {
            previous_hash: [0u8; 32],
            height: 1,
            timestamp: 1000,
            state_root: [0u8; 32],
            transactions_count: 1,
            aggregate_proof_hash: [0x01; 32],
            target_bits: 0x1f07ffff,
            nonce: 0,
            coinbase_commitment: [0u8; 32],
        },
        public_inputs: vec![pi.clone()],
        aggregate_proof: vec![0],
    };
    block1.header.state_root = store.preview_state_root(&block1.public_inputs, &block1.header.coinbase_commitment).expect("preview post-block state root");
    store.commit_block(&block1).expect("commit block 1");

    // Attempt double spend of nullifier 0x55 in Block 2
    let mut block2_double_spend = Block {
        header: BlockHeader {
            previous_hash: block1.header.hash(),
            height: 2,
            timestamp: 1010,
            state_root: [0u8; 32],
            transactions_count: 1,
            aggregate_proof_hash: [0x02; 32],
            target_bits: 0x1f07ffff,
            nonce: 0,
            coinbase_commitment: [0u8; 32],
        },
        public_inputs: vec![pi],
        aggregate_proof: vec![0],
    };
    block2_double_spend.header.state_root = store.preview_state_root(&block2_double_spend.public_inputs, &block2_double_spend.header.coinbase_commitment).expect("preview post-block state root");

    let res = store.commit_block(&block2_double_spend);
    assert!(res.is_err(), "Double spending an already-spent nullifier MUST be rejected");
}

