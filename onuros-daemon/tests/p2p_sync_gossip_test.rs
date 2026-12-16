use onuros_daemon::WsNotification;
use onuros_node::block::{Block, BlockHeader};
use onuros_node::mining::INITIAL_TARGET_BITS;
use onuros_node::{spawn_outbound_peer_worker, start_p2p_listener, Mempool, NetworkService};
use onuros_protocol::WormholePublicInputs;
use onuros_storage::{decode_block, encode_block, WormholeStore};
use std::sync::Arc;
use std::time::Duration;
use tempfile::tempdir;
use tokio::sync::broadcast;

#[tokio::test]
async fn test_p2p_transport_with_explicit_test_only_block_acceptor() {
    let dir1 = tempdir().expect("tempdir 1");
    let store1 = WormholeStore::open(&dir1.path().join("n1.redb")).expect("store1");
    let _mempool1 = Arc::new(Mempool::new());
    let (_ws1, _) = broadcast::channel::<WsNotification>(100);
    let net1 = Arc::new(NetworkService::new(50));

    let dir2 = tempdir().expect("tempdir 2");
    let store2 = WormholeStore::open(&dir2.path().join("n2.redb")).expect("store2");
    let _mempool2 = Arc::new(Mempool::new());
    let (_ws2, _) = broadcast::channel::<WsNotification>(100);
    let net2 = Arc::new(NetworkService::new(50));

    // =========================================================================
    // 1. COMMIT 3 BLOCKS ONTO NODE 1 BEFORE NODE 2 CONNECTS
    // =========================================================================
    let mut prev_hash = [0u8; 32];
    for h in 1..=3 {
        let pi = WormholePublicInputs {
            anchor: [0; 32],
            nullifier: [(h as u8); 32],
            output_commitment: [(h as u8 + 10); 32],
            fee: 10,
            flags: 0,
        };
        let b = Block {
            header: BlockHeader {
                previous_hash: prev_hash,
                height: h,
                timestamp: 1000 + h * 10,
                state_root: [(h as u8); 32],
                transactions_count: 1,
                aggregate_proof_hash: [(h as u8); 32],
                coinbase_commitment: [0; 32],
                target_bits: INITIAL_TARGET_BITS,
                nonce: h * 100,
            },
            public_inputs: vec![pi],
            aggregate_proof: vec![0],
        };
        prev_hash = b.header.hash();
        store1.commit_block_for_tests(&b).expect("commit on node 1");
    }
    assert_eq!(store1.get_chain_tip().unwrap().unwrap().0, 3);
    assert_eq!(store2.get_chain_tip().unwrap(), None); // Node 2 starts at genesis

    // =========================================================================
    // 2. SETUP P2P HANDLERS FOR NODE 1
    // =========================================================================
    let s1_tip = store1.clone();
    let tip1 = Arc::new(move || {
        s1_tip
            .get_chain_tip()
            .ok()
            .flatten()
            .unwrap_or((0, [0u8; 32]))
    });

    // Transport-layer test only: this callback bypasses consensus intentionally for the test fixture.
    // Production daemon callbacks reject inbound blocks until a real verifier exists.
    let s1_rx = store1.clone();
    let on_block1 = Arc::new(move |bytes: Vec<u8>| -> bool {
        if let Ok(b) = decode_block(&bytes) {
            let tip = s1_rx
                .get_chain_tip()
                .ok()
                .flatten()
                .map(|(h, _)| h)
                .unwrap_or(0);
            if b.header.height > tip {
                return s1_rx.commit_block_for_tests(&b).is_ok();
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

    let on_tx1 = Arc::new(move |_| true);

    // Bind Node 1 P2P on 127.0.0.1:19801
    start_p2p_listener(
        "127.0.0.1:19801",
        "node-1".to_string(),
        tip1.clone(),
        net1.clone(),
        on_block1,
        get_blocks1,
        on_tx1,
    )
    .await
    .expect("bind node 1 p2p");

    // =========================================================================
    // 3. SETUP P2P HANDLERS FOR NODE 2 & CONNECT TO NODE 1
    // =========================================================================
    let s2_tip = store2.clone();
    let tip2 = Arc::new(move || {
        s2_tip
            .get_chain_tip()
            .ok()
            .flatten()
            .unwrap_or((0, [0u8; 32]))
    });

    let s2_rx = store2.clone();
    let on_block2 = Arc::new(move |bytes: Vec<u8>| -> bool {
        if let Ok(b) = decode_block(&bytes) {
            let tip = s2_rx
                .get_chain_tip()
                .ok()
                .flatten()
                .map(|(h, _)| h)
                .unwrap_or(0);
            if b.header.height > tip {
                return s2_rx.commit_block_for_tests(&b).is_ok();
            }
        }
        false
    });

    let s2_get = store2.clone();
    let get_blocks2 = Arc::new(move |start: u64, count: u32| -> Vec<Vec<u8>> {
        let mut list = Vec::new();
        for h in start..(start + count as u64) {
            if let Ok(Some(b)) = s2_get.get_block_by_height(h) {
                list.push(encode_block(&b));
            } else {
                break;
            }
        }
        list
    });

    let on_tx2 = Arc::new(move |_| true);

    // Bind Node 2 P2P on 127.0.0.1:19802
    start_p2p_listener(
        "127.0.0.1:19802",
        "node-2".to_string(),
        tip2.clone(),
        net2.clone(),
        on_block2.clone(),
        get_blocks2,
        on_tx2,
    )
    .await
    .expect("bind node 2 p2p");

    // Node 2 dials Node 1 over real TCP
    spawn_outbound_peer_worker(
        "127.0.0.1:19801".to_string(),
        "node-2".to_string(),
        tip2.clone(),
        net2.clone(),
        on_block2.clone(),
        Arc::new(|_, _| Vec::new()),
        Arc::new(|_| true),
    );

    // =========================================================================
    // 4. WAIT FOR INITIAL SYNC OVER TCP (Height 0 -> Height 3)
    // =========================================================================
    let mut synced = false;
    for _ in 0..50 {
        tokio::time::sleep(Duration::from_millis(100)).await;
        if let Ok(Some((h, _))) = store2.get_chain_tip() {
            if h == 3 {
                synced = true;
                break;
            }
        }
    }
    assert!(
        synced,
        "Node 2 must catch up from Height 0 to Height 3 via P2P initial sync"
    );

    let tip1_final = store1.get_chain_tip().unwrap().unwrap();
    let tip2_final = store2.get_chain_tip().unwrap().unwrap();
    assert_eq!(tip1_final.0, tip2_final.0);
    assert_eq!(
        tip1_final.1, tip2_final.1,
        "Tip hashes must match after initial sync"
    );

    // =========================================================================
    // 5. TEST REAL-TIME GOSSIP: NODE 1 MINES BLOCK 4 & BROADCASTS OVER TCP
    // =========================================================================
    let pi4 = WormholePublicInputs {
        anchor: [0; 32],
        nullifier: [0x44; 32],
        output_commitment: [0x55; 32],
        fee: 10,
        flags: 0,
    };
    let block4 = Block {
        header: BlockHeader {
            previous_hash: tip1_final.1,
            height: 4,
            timestamp: 2000,
            state_root: [4; 32],
            transactions_count: 1,
            aggregate_proof_hash: [4; 32],
            coinbase_commitment: [0; 32],
            target_bits: INITIAL_TARGET_BITS,
            nonce: 400,
        },
        public_inputs: vec![pi4],
        aggregate_proof: vec![0],
    };

    store1
        .commit_block_for_tests(&block4)
        .expect("commit block 4 on node 1");
    net1.broadcast_block(encode_block(&block4));

    // Wait for Node 2 to receive and commit Block 4 via TCP gossip
    let mut gossiped = false;
    for _ in 0..50 {
        tokio::time::sleep(Duration::from_millis(100)).await;
        if let Ok(Some((h, hash))) = store2.get_chain_tip() {
            if h == 4 && hash == block4.header.hash() {
                gossiped = true;
                break;
            }
        }
    }
    assert!(
        gossiped,
        "Node 2 must receive and commit Block 4 via live TCP gossip"
    );

    // Verify nullifier from block 4 is marked spent on Node 2
    assert!(store2.is_nullifier_spent(&[0x44; 32]).unwrap());
}
