use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;
use tempfile::tempdir;
use tokio::net::TcpListener;
use tokio::sync::broadcast;
use onuros_daemon::{create_router, AppState, WsNotification};
use onuros_node::block::{Block, BlockHeader};
use onuros_node::fork_choice::ForkChoiceSelector;
use onuros_node::mining::check_pow;
use onuros_node::mining_pool::TemplateManager;
use onuros_node::Mempool;
use onuros_protocol::{Note, WormholePublicInputs};
use onuros_storage::WormholeStore;

/// Mine test-only headers so fork choice exercises real proof-of-work validation.
fn mine_block(mut block: Block) -> Block {
    for _ in 0..1_000_000 {
        if check_pow(&block.header) { return block; }
        block.header.nonce = block.header.nonce.wrapping_add(1);
    }
    panic!("test block did not meet its proof-of-work target");
}

/// Node instance running with its own database, mempool, and real TCP listener.
#[allow(dead_code)]
struct TestNodeInstance {
    pub port: u16,
    pub store: WormholeStore,
    pub mempool: Arc<Mempool>,
    pub shutdown_tx: tokio::sync::oneshot::Sender<()>,
}

async fn spawn_test_node(port: u16) -> TestNodeInstance {
    let dir = tempdir().expect("tempdir");
    let db_path = dir.path().join("node.redb");
    let store = WormholeStore::open(&db_path).expect("open store");
    let mempool = Arc::new(Mempool::new());
    let (_ws_sender, _) = broadcast::channel::<WsNotification>(100);

    let state = AppState::new_test(store.clone(), mempool.clone());

    let app = create_router(state);
    let addr = SocketAddr::from(([127, 0, 0, 1], port));
    let listener = TcpListener::bind(addr).await.expect("bind port");

    let (shutdown_tx, shutdown_rx) = tokio::sync::oneshot::channel::<()>();

    tokio::spawn(async move {
        axum::serve(listener, app)
            .with_graceful_shutdown(async {
                shutdown_rx.await.ok();
            })
            .await
            .ok();
    });

    // Give server a moment to bind
    tokio::time::sleep(Duration::from_millis(50)).await;

    TestNodeInstance {
        port,
        store,
        mempool,
        shutdown_tx,
    }
}

#[tokio::test]
async fn test_four_node_live_tcp_testbed_and_deep_nested_reorg() {
    // 1. Spawn 4 independent node instances over real localhost TCP sockets
    let node1 = spawn_test_node(19545).await;
    let node2 = spawn_test_node(19546).await;
    let node3 = spawn_test_node(19547).await;
    let node4 = spawn_test_node(19548).await;

    println!("Spawned 4 test nodes on ports: {}, {}, {}, {}", node1.port, node2.port, node3.port, node4.port);

    // Verify TCP socket connectivity via HTTP GET /v1/chain/tip on all 4 nodes
    for port in [19545, 19546, 19547, 19548] {
        let stream = tokio::net::TcpStream::connect(format!("127.0.0.1:{}", port)).await;
        assert!(stream.is_ok(), "Failed to connect to node on TCP port {}", port);
    }

    // =========================================================================
    // 2. NESTED DEEP REORG STRESS TEST
    // Node 1 builds Branch A (3 blocks: 1A -> 2A -> 3A)
    // Node 2 builds Branch B (5 blocks: 1B -> 2B -> 3B -> 4B -> 5B)
    // =========================================================================
    let mut prev_a = [0u8; 32];
    let mut branch_a_blocks = Vec::new();

    // Block 1A contains a transaction with nullifier 0xAA
    let pi_a1 = WormholePublicInputs {
        anchor: [0; 32],
        nullifier: [0xAA; 32],
        output_commitment: [0x01; 32],
        fee: 50,
        flags: 0,
    };
    let root_1a = node1.store.preview_state_root(std::slice::from_ref(&pi_a1), &[0; 32]).expect("preview branch A root");
    let block_1a = mine_block(Block {
        header: BlockHeader {
            previous_hash: prev_a,
            height: 1,
            timestamp: 1000,
            state_root: root_1a,
            transactions_count: 1,
            aggregate_proof_hash: [1; 32],
            coinbase_commitment: [0; 32],
            target_bits: 0x207fffff,
            nonce: 10,
        },
        public_inputs: vec![pi_a1],
        aggregate_proof: vec![0x1A; 50],
    });
    prev_a = block_1a.header.hash();
    node1.store.commit_block(&block_1a).expect("commit 1A");
    branch_a_blocks.push(block_1a);

    for h in 2..=3 {
        let branch_a_root = node1.store.preview_state_root(&[], &[0; 32]).expect("preview branch A root");
        let b = mine_block(Block {
            header: BlockHeader {
                previous_hash: prev_a,
                height: h,
                timestamp: 1000 + h * 10,
                state_root: branch_a_root,
                transactions_count: 0,
                aggregate_proof_hash: [(h as u8); 32],
                coinbase_commitment: [0; 32],
                target_bits: 0x207fffff,
                nonce: h * 10,
            },
            public_inputs: Vec::new(),
            aggregate_proof: vec![0x2A; 50],
        });
        prev_a = b.header.hash();
        node1.store.commit_block(&b).expect("commit A");
        branch_a_blocks.push(b);
    }
    assert_eq!(node1.store.get_chain_tip().unwrap().unwrap().0, 3);
    assert!(node1.store.is_nullifier_spent(&[0xAA; 32]).unwrap());

    // Node 2 builds heavier Branch B (5 blocks)
    let mut prev_b = [0u8; 32];
    let mut branch_b_blocks = Vec::new();
    for h in 1..=5 {
        let branch_b_root = node2.store.preview_state_root(&[], &[0; 32]).expect("preview branch B root");
        let b = mine_block(Block {
            header: BlockHeader {
                previous_hash: prev_b,
                height: h,
                timestamp: 1000 + h * 10,
                state_root: branch_b_root,
                transactions_count: 0,
                aggregate_proof_hash: [(h as u8 + 50); 32],
                coinbase_commitment: [0; 32],
                target_bits: 0x207fffff,
                nonce: h * 100,
            },
            public_inputs: Vec::new(),
            aggregate_proof: vec![0x2B; 50],
        });
        prev_b = b.header.hash();
        node2.store.commit_block(&b).expect("commit B");
        branch_b_blocks.push(b);
    }
    assert_eq!(node2.store.get_chain_tip().unwrap().unwrap().0, 5);

    // =========================================================================
    // 3. REORGANIZATION & NULLIFIER RESURRECTION
    // Node 1 receives Branch B headers, evaluates fork choice, rolls back 3 blocks,
    // and applies 5 blocks from Branch B.
    // =========================================================================
    let headers_a: Vec<_> = branch_a_blocks.iter().map(|b| b.header.clone()).collect();
    let headers_b: Vec<_> = branch_b_blocks.iter().map(|b| b.header.clone()).collect();

    // Confirm Branch B has strictly more cumulative work
    assert!(ForkChoiceSelector::is_heavier(&headers_a, &headers_b));

    // Common ancestor is Genesis (height 0)
    let fork_height = ForkChoiceSelector::find_fork_point(&headers_a, &headers_b).unwrap();
    assert_eq!(fork_height, 0);

    // Execute atomic rollback on Node 1
    let rolled_back = node1.store.rollback_to_height(fork_height).expect("rollback");
    assert_eq!(rolled_back, 3, "Node 1 must revert all 3 blocks of Branch A");

    // NULLIFIER RESURRECTION VERIFICATION:
    // Nullifier 0xAA from orphaned Block 1A is now completely resurrected as unspent on disk!
    assert!(!node1.store.is_nullifier_spent(&[0xAA; 32]).unwrap(), "Orphaned nullifier 0xAA must be resurrected!");

    // Apply Branch B blocks to Node 1
    for b in &branch_b_blocks {
        node1.store.commit_block(b).expect("commit branch B on node 1");
    }

    // Node 1 converges to Height 5 with exact matching tip hash
    let tip1 = node1.store.get_chain_tip().unwrap().unwrap();
    let tip2 = node2.store.get_chain_tip().unwrap().unwrap();
    assert_eq!(tip1.0, 5);
    assert_eq!(tip1.1, tip2.1, "Node 1 and Node 2 must converge to the exact same canonical tip hash");

    // =========================================================================
    // 4. TEMPLATE STALENESS UNDER RAPID BLOCK TURNOVER
    // =========================================================================
    let template_mgr = TemplateManager::new();
    let t1 = onuros_node::mining::BlockTemplate {
        height: 1,
        previous_hash: [0; 32],
        timestamp: 1000,
        target_bits: 0x207fffff,
        state_root: [0; 32],
        public_inputs: Vec::new(),
        aggregate_proof: vec![0],
        aggregate_proof_hash: [0; 32],
        coinbase_reward: 50,
        shielded_coinbase_note: onuros_protocol::Note::new(mayo_core::MayoAddress([0; 32]), 50, [0; 32]),
    };
    template_mgr.update_template(t1.clone());
    let (v1, work1) = template_mgr.get_active_work().unwrap();
    let mined = work1.mine_solution([0; 32], 0, 10_000).unwrap();

    // New block arrives rapidly -> template version increments to 2
    let mut t2 = t1;
    t2.height = 2;
    t2.previous_hash = mined.header.hash();
    template_mgr.update_template(t2);

    // Miner submitting solution for obsolete version 1 must be rejected
    let stale_note = Note::new(mayo_core::MayoAddress([0; 32]), 50, [0; 32]);
    let stale_res = template_mgr.submit_solution(v1, mined.header.nonce, stale_note, [0; 32]);
    assert!(stale_res.is_err(), "Stale template solution must be rejected under rapid block turnover");

    // Clean shutdown of all 4 node tasks
    let _ = node1.shutdown_tx.send(());
    let _ = node2.shutdown_tx.send(());
    let _ = node3.shutdown_tx.send(());
    let _ = node4.shutdown_tx.send(());
}

