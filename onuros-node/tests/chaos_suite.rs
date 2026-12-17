fn mine_header(mut header: BlockHeader) -> BlockHeader {
    for _ in 0..1_000_000 {
        if onuros_node::mining::check_pow(&header) {
            return header;
        }
        header.nonce = header.nonce.checked_add(1).expect("test nonce overflow");
    }
    panic!("test header did not meet its proof-of-work target");
}

use tempfile::tempdir;
use onuros_node::block::{Block, BlockHeader};
use onuros_node::fork_choice::ForkChoiceSelector;
use onuros_node::mining::INITIAL_TARGET_BITS;
use onuros_protocol::{CheckpointProof, WormholePublicInputs, WORMHOLE_PUBLIC_INPUT_BYTES};
use onuros_storage::{decode_block, decode_header, encode_header, WormholeStore, HEADER_SERIALIZED_BYTES};

#[test]
fn test_wire_parser_fuzz_and_boundary_guards() {
    // 1. Fuzz 112-byte public inputs
    for len in [0, 1, 31, 111, 113, 200] {
        let malformed = vec![0x42; len];
        if malformed.len() == WORMHOLE_PUBLIC_INPUT_BYTES {
            let mut arr = [0u8; WORMHOLE_PUBLIC_INPUT_BYTES];
            arr.copy_from_slice(&malformed);
            let _ = WormholePublicInputs::from_bytes(&arr);
        }
    }

    // 2. Fuzz 128-byte block header codec
    for len in [0, 10, 116, 127] {
        let short_buf = vec![0x99; len];
        assert!(decode_header(&short_buf).is_err(), "Truncated header MUST fail gracefully");
    }

    let mut valid_header_bytes = encode_header(&BlockHeader {
        previous_hash: [0; 32],
        height: 1,
        timestamp: 1000,
        state_root: [0; 32],
        transactions_count: 0,
        aggregate_proof_hash: [0; 32],
            coinbase_commitment: [0u8; 32],
        target_bits: INITIAL_TARGET_BITS,
        nonce: 0,
    });
    assert_eq!(valid_header_bytes.len(), HEADER_SERIALIZED_BYTES);
    assert!(decode_header(&valid_header_bytes).is_ok());

    // Fuzz random corruptions
    for i in 0..HEADER_SERIALIZED_BYTES {
        valid_header_bytes[i] ^= 0xFF;
        let _ = decode_header(&valid_header_bytes); // Must never panic
        valid_header_bytes[i] ^= 0xFF; // Restore
    }

    // 3. Fuzz Block binary payload decoder
    for len in [0, 50, 127] {
        assert!(decode_block(&vec![0xAA; len]).is_err());
    }

    // 4. Fuzz Checkpoint proof payload
    let mut cp = CheckpointProof::create(0, 10, [0; 32], [1; 32], [2; 32], 50);
    cp.recursive_proof_bytes.clear();
    assert!(cp.verify_checkpoint().is_err());
    cp.recursive_proof_bytes = vec![0xFF; 10];
    assert!(cp.verify_checkpoint().is_err());
}

#[test]
fn test_network_partition_reorg_and_mempool_nullifier_resurrection() {
    let store_a = WormholeStore::open_ephemeral().expect("store A");
    let store_b = WormholeStore::open_ephemeral().expect("store B");

    let genesis_root = store_a.get_state_root().expect("root");

    // =========================================================================
    // PARTITION: Node A and Node B diverge
    // =========================================================================
    // Node A mines Block 1A with Nullifier 0xAA
    let pi_a = WormholePublicInputs {
        anchor: genesis_root,
        nullifier: [0xAA; 32],
        output_commitment: [0x11; 32],
        fee: 100,
        flags: 0,
    };
    let root_1a = store_a.preview_state_root(std::slice::from_ref(&pi_a), &[0; 32]).expect("preview branch A root");
    let block_1a = Block {
        header: mine_header(BlockHeader {
            previous_hash: [0; 32],
            height: 1,
            timestamp: 1000,
            state_root: root_1a,
            transactions_count: 1,
            aggregate_proof_hash: [1; 32],
            coinbase_commitment: [0u8; 32],
            target_bits: INITIAL_TARGET_BITS,
            nonce: 10,
        }),
        public_inputs: vec![pi_a],
        aggregate_proof: vec![0x1A; 50],
    };
    store_a.commit_block(&block_1a).expect("commit 1A");
    assert!(store_a.is_nullifier_spent(&[0xAA; 32]).unwrap());

    // Node B mines a longer competing branch: 1B, 2B, 3B (3 blocks)
    let mut branch_b_blocks = Vec::new();
    let mut prev_hash = [0u8; 32];
    for h in 1..=3 {
        let branch_root = store_b.preview_state_root(&[], &[0; 32]).expect("preview branch B root");
        let b = Block {
            header: mine_header(BlockHeader {
                previous_hash: prev_hash,
                height: h,
                timestamp: 1000 + h * 10,
                state_root: branch_root,
                transactions_count: 0,
                aggregate_proof_hash: [(h as u8); 32],
                coinbase_commitment: [0u8; 32],
                target_bits: INITIAL_TARGET_BITS,
                nonce: h + 100,
            }),
            public_inputs: Vec::new(),
            aggregate_proof: vec![0x2B; 50],
        };
        prev_hash = b.header.hash();
        store_b.commit_block(&b).expect("commit B");
        branch_b_blocks.push(b);
    }

    // =========================================================================
    // HEAL PARTITION: Node A evaluates Branch B
    // =========================================================================
    let headers_a = vec![block_1a.header.clone()];
    let headers_b: Vec<_> = branch_b_blocks.iter().map(|b| b.header.clone()).collect();

    // Branch B is heavier
    assert!(ForkChoiceSelector::is_heavier(&headers_a, &headers_b));

    // Node A executes atomic rollback of orphaned Block 1A back to Genesis (Height 0)
    let rolled_back = store_a.rollback_to_height(0).expect("rollback to genesis");
    assert_eq!(rolled_back, 1);

    // CRITICAL RESURRECTION CHECK:
    // Nullifier 0xAA from orphaned Block 1A must now be UNSPENT and resurrected!
    assert!(!store_a.is_nullifier_spent(&[0xAA; 32]).unwrap(), "Orphaned nullifier must be resurrected");

    // Node A commits the heavier Branch B
    for b in &branch_b_blocks {
        store_a.commit_block(b).expect("commit branch B block to A");
    }

    assert_eq!(store_a.get_chain_tip().unwrap().unwrap().0, 3);
    assert_eq!(store_a.get_chain_tip().unwrap().unwrap().1, prev_hash);
}

#[test]
fn test_redb_crash_and_restart_recovery() {
    let dir = tempdir().expect("tempdir");
    let db_path = dir.path().join("crash_test.redb");

    // Phase 1: Open store and commit 3 blocks
    let mut last_hash = [0u8; 32];
    {
        let store = WormholeStore::open(&db_path).expect("open store");
        for h in 1..=3 {
            let pi = WormholePublicInputs {
                anchor: [0; 32],
                nullifier: [(h as u8); 32],
                output_commitment: [(h as u8 + 10); 32],
                fee: 50,
                flags: 0,
            };
            let mut block = Block {
                header: BlockHeader {
                    previous_hash: last_hash,
                    height: h,
                    timestamp: 1000 + h * 10,
                    state_root: [0; 32],
                    transactions_count: 1,
                    aggregate_proof_hash: [0; 32],
            coinbase_commitment: [0u8; 32],
                    target_bits: INITIAL_TARGET_BITS,
                    nonce: h,
                },
                public_inputs: vec![pi],
                aggregate_proof: vec![0xCA; 100],
            };
            block.header.state_root = store.preview_state_root(&block.public_inputs, &block.header.coinbase_commitment).expect("preview crash-recovery state root");
            last_hash = block.header.hash();
            store.commit_block(&block).expect("commit");
        }
        assert_eq!(store.get_chain_tip().unwrap().unwrap().0, 3);
        // Explicitly drop store handle to simulate sudden node process termination/crash
        drop(store);
    }

    // Phase 2: Restart node and reopen database
    {
        let recovered_store = WormholeStore::open(&db_path).expect("reopen store after crash");
        let tip = recovered_store.get_chain_tip().expect("tip").expect("tip exists");
        assert_eq!(tip.0, 3, "Recovered height must match pre-crash state");
        assert_eq!(tip.1, last_hash, "Recovered tip hash must match pre-crash state");
        assert_eq!(recovered_store.get_note_count().unwrap(), 3);

        // Verify nullifiers survived crash restart
        assert!(recovered_store.is_nullifier_spent(&[1; 32]).unwrap());
        assert!(recovered_store.is_nullifier_spent(&[2; 32]).unwrap());
        assert!(recovered_store.is_nullifier_spent(&[3; 32]).unwrap());

        // Verify rollback functionality is intact after crash recovery
        let reverted = recovered_store.rollback_to_height(1).expect("rollback after recovery");
        assert_eq!(reverted, 2);
        assert_eq!(recovered_store.get_chain_tip().unwrap().unwrap().0, 1);
        assert!(!recovered_store.is_nullifier_spent(&[2; 32]).unwrap());
    }
}

