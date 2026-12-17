use std::sync::Arc;
use std::time::Duration;
use tempfile::tempdir;
use tokio::sync::broadcast;
use onuros_circuit::stark_engine::prove_checkpoint_recursive;
use onuros_daemon::WsNotification;
use onuros_node::block::{Block, BlockHeader};
use onuros_node::mining::INITIAL_TARGET_BITS;
use onuros_node::{
    spawn_outbound_peer_worker, start_p2p_listener, Mempool, NetworkService,
};
use onuros_protocol::{Note, WormholePublicInputs, MINIMUM_TX_FEE};
use onuros_storage::{decode_block, encode_block, WormholeStore};
use onuros_wallet::PaymentReceipt;

#[tokio::test]
async fn test_multi_node_dos_pressure_recursive_sync_and_receipt_verification() {
    let dir1 = tempdir().expect("tempdir 1");
    let store1 = WormholeStore::open(&dir1.path().join("dos_n1.redb")).expect("store1");
    let mempool1 = Arc::new(Mempool::new());
    let (_ws1, _) = broadcast::channel::<WsNotification>(100);
    let net1 = Arc::new(NetworkService::new(50));

    let dir2 = tempdir().expect("tempdir 2");
    let store2 = WormholeStore::open(&dir2.path().join("dos_n2.redb")).expect("store2");
    let _mempool2 = Arc::new(Mempool::new());
    let (_ws2, _) = broadcast::channel::<WsNotification>(100);
    let net2 = Arc::new(NetworkService::new(50));

    // =========================================================================
    // 1. FAST MEMPOOL ADMISSION & DOS REJECTION UNDER PRESSURE
    // =========================================================================
    let nf_dup = [0x55; 32];
    assert!(mempool1.fast_preflight_check(&[nf_dup], MINIMUM_TX_FEE).is_ok());

    // Fee below network threshold rejected immediately in O(1)
    assert!(mempool1.fast_preflight_check(&[[0x66; 32]], 5).is_err());

    // =========================================================================
    // 2. BUILD STATE ON NODE 1 (Heights 1 to 5)
    // =========================================================================
    let mut prev = [0u8; 32];
    let mut receipts = Vec::new();
    let recip_addr = mayo_core::MayoAddress([0x33; 32]);

    for h in 1..=5 {
        let blinding = [(h as u8 + 10); 32];
        let note = Note::new(recip_addr, 50_000 * h, blinding);
        let cm = note.commitment();

        let pi = WormholePublicInputs {
            anchor: [0; 32],
            nullifier: [(h as u8 + 0x80); 32],
            output_commitment: cm,
            fee: MINIMUM_TX_FEE,
            flags: 0,
        };
        let tx_hash = pi.signing_digest();

        let mut b = Block {
            header: BlockHeader {
                previous_hash: prev,
                height: h,
                timestamp: 1000 + h * 10,
                state_root: [(h as u8); 32],
                transactions_count: 1,
                aggregate_proof_hash: [(h as u8); 32],
                coinbase_commitment: [0; 32],
                target_bits: INITIAL_TARGET_BITS,
                nonce: h * 200,
            },
            public_inputs: vec![pi],
            aggregate_proof: vec![0],
        };
    b.header.state_root = store1.preview_state_root(&b.public_inputs, &b.header.coinbase_commitment).expect("preview post-block state root");
        prev = b.header.hash();
        store1.commit_block(&b).expect("commit block");

        if h == 2 {
            // Generate selective payment receipt for Block 2 payment
            receipts.push(PaymentReceipt::create(tx_hash, recip_addr, 100_000, blinding));
        }
    }

    assert_eq!(store1.get_chain_tip().unwrap().unwrap().0, 5);

    // =========================================================================
    // 3. RECURSIVE CHECKPOINT PROOF MUST FAIL CLOSED UNTIL IMPLEMENTED
    // =========================================================================
    // Chain synchronization and receipt verification below are independent of
    // recursive proof support. Do not let this integration test imply that a
    // witness-only checkpoint is a cryptographically verified recursive proof.
    let _tip1_root = store1.get_state_root().unwrap();
    let intermediate = vec![([1u8; 32], [2u8; 32]), ([2u8; 32], [5u8; 32])];
    let checkpoint_result = prove_checkpoint_recursive(
        1,
        5,
        [1u8; 32],
        &intermediate,
        [5u8; 32],
        [0xAA; 32],
        5,
    );
    assert!(
        checkpoint_result.is_err(),
        "recursive checkpoint generation must fail closed until a real recursive verifier exists"
    );

    // =========================================================================
    // 4. LIVE TCP P2P SYNC (Node 2 catches up to Node 1)
    // =========================================================================
    let s1_tip = store1.clone();
    let tip1 = Arc::new(move || s1_tip.get_chain_tip().ok().flatten().unwrap_or((0, [0u8; 32])));
    let s1_rx = store1.clone();
    let on_block1 = Arc::new(move |bytes: Vec<u8>| -> bool {
        if let Ok(b) = decode_block(&bytes) {
            let tip = s1_rx.get_chain_tip().ok().flatten().map(|(h, _)| h).unwrap_or(0);
            if b.header.height > tip {
                return s1_rx.commit_block(&b).is_ok();
            }
        }
        false
    });
    let s1_get = store1.clone();
    let get_blocks1 = Arc::new(move |start: u64, count: u32| -> Vec<Vec<u8>> {
        let mut list = Vec::new();
        for h in start..(start + count as u64) {
            if let Ok(Some(b)) = s1_get.get_block_by_height(h) {
                list.push(encode_block(&b));
            } else {
                break;
            }
        }
        list
    });

    start_p2p_listener(
        "127.0.0.1:19901",
        "dos-node-1".to_string(),
        tip1,
        net1,
        on_block1,
        get_blocks1,
        Arc::new(|_| true),
    )
    .await
    .expect("bind node 1");

    let s2_tip = store2.clone();
    let tip2 = Arc::new(move || s2_tip.get_chain_tip().ok().flatten().unwrap_or((0, [0u8; 32])));
    let s2_rx = store2.clone();
    let on_block2 = Arc::new(move |bytes: Vec<u8>| -> bool {
        if let Ok(b) = decode_block(&bytes) {
            let tip = s2_rx.get_chain_tip().ok().flatten().map(|(h, _)| h).unwrap_or(0);
            if b.header.height > tip {
                return s2_rx.commit_block(&b).is_ok();
            }
        }
        false
    });

    start_p2p_listener(
        "127.0.0.1:19902",
        "dos-node-2".to_string(),
        tip2.clone(),
        net2.clone(),
        on_block2.clone(),
        Arc::new(|_, _| Vec::new()),
        Arc::new(|_| true),
    )
    .await
    .expect("bind node 2");

    spawn_outbound_peer_worker(
        "127.0.0.1:19901".to_string(),
        "dos-node-2".to_string(),
        tip2,
        net2,
        on_block2,
        Arc::new(|_, _| Vec::new()),
        Arc::new(|_| true),
    );

    // Wait for Node 2 to sync to Height 5
    let mut synced = false;
    for _ in 0..60 {
        tokio::time::sleep(Duration::from_millis(100)).await;
        if let Ok(Some((h, _))) = store2.get_chain_tip() {
            if h == 5 {
                synced = true;
                break;
            }
        }
    }
    assert!(synced, "Node 2 must sync to height 5 over live TCP");

    // =========================================================================
    // 5. SELECTIVE PAYMENT RECEIPT VERIFICATION ON NODE 2
    // =========================================================================
    let receipt = &receipts[0];
    let receipt_valid = receipt.verify_against_store(recip_addr, &store2).expect("verify receipt");
    assert!(receipt_valid, "Selective disclosure receipt must verify on synced node 2");

    // =========================================================================
    // 6. REORG & NULLIFIER RESURRECTION ON NODE 2
    // =========================================================================
    assert!(store2.is_nullifier_spent(&[0x85; 32]).unwrap());
    let rolled = store2.rollback_to_height(3).expect("rollback to 3");
    assert_eq!(rolled, 2);
    assert_eq!(store2.get_chain_tip().unwrap().unwrap().0, 3);

    // Nullifiers from rolled-back blocks 4 and 5 are resurrected as UNSPENT on disk!
    assert!(!store2.is_nullifier_spent(&[0x85; 32]).unwrap(), "Nullifier 0x85 must be resurrected upon reorg");
}

