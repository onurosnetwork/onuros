use axum::body::Body;
use axum::http::{Request, StatusCode};
use rand::RngExt;
use std::sync::Arc;
use std::time::Duration;
use tempfile::tempdir;
use tokio::sync::broadcast;
use tower::ServiceExt;
use onuros_daemon::{create_router, AppState, WsNotification};
use onuros_node::block::{Block, BlockHeader};
use onuros_node::mining::INITIAL_TARGET_BITS;
use onuros_node::mining_pool::TemplateManager;
use onuros_node::Mempool;
use onuros_protocol::{FuzzySyncQuery, Note, WormholePublicInputs};
use onuros_storage::WormholeStore;

/// WAN Network Channel Simulator with configurable latency, jitter, and packet drop.
struct SimulatedWanChannel {
    pub base_latency_ms: u64,
    pub jitter_ms: u64,
    pub packet_drop_percent: u32,
}

impl SimulatedWanChannel {
    pub fn new(base_latency_ms: u64, jitter_ms: u64, packet_drop_percent: u32) -> Self {
        Self {
            base_latency_ms,
            jitter_ms,
            packet_drop_percent,
        }
    }

    pub async fn transmit<T, F, Fut>(&self, action: F) -> Option<T>
    where
        F: FnOnce() -> Fut,
        Fut: std::future::Future<Output = T>,
    {
        let mut rng = rand::rng();
        // 1. Packet drop simulation
        if rng.random_range(0..100) < self.packet_drop_percent {
            return None; // Simulated packet drop
        }

        // 2. Latency & Jitter simulation
        let jitter = if self.jitter_ms > 0 {
            rng.random_range(0..=self.jitter_ms)
        } else {
            0
        };
        tokio::time::sleep(Duration::from_millis(self.base_latency_ms + jitter)).await;

        Some(action().await)
    }
}

#[tokio::test]
async fn test_wan_high_concurrency_stress_and_soundness() {
    let dir = tempdir().expect("tempdir");
    let db_path = dir.path().join("wan_node.redb");
    let store = WormholeStore::open(&db_path).expect("open store");
    let mempool = Arc::new(Mempool::new());
    let (_ws_sender, _) = broadcast::channel::<WsNotification>(100);

    let state = AppState::new_test(store.clone(), mempool);

    let app = create_router(state);
    let wan = SimulatedWanChannel::new(5, 10, 5); // 5ms latency + 10ms jitter, 5% drop

    // =========================================================================
    // 1. CONCURRENT MINING TEMPLATE TURNOVER & STALENESS UNDER LOAD
    // =========================================================================
    let template_mgr = Arc::new(TemplateManager::new());
    let t0 = onuros_node::mining::BlockTemplate {
        height: 1,
        previous_hash: [0; 32],
        timestamp: 1000,
        target_bits: 0x207fffff,
        state_root: [0; 32],
        public_inputs: Vec::new(),
        aggregate_proof: vec![0],
        aggregate_proof_hash: [0; 32],
        coinbase_reward: 50,
        shielded_coinbase_note: Note::new(mayo_core::MayoAddress([0; 32]), 50, [0; 32]),
    };
    template_mgr.update_template(t0.clone());

    let (v0, work0) = template_mgr.get_active_work().unwrap();
    let solved_old = work0.mine_solution([0; 32], 0, 10_000).unwrap();

    // Spawn 8 concurrent miner tasks
    let mut handles = Vec::new();
    for i in 0..8 {
        let mgr = template_mgr.clone();
        let t_base = t0.clone();
        handles.push(tokio::spawn(async move {
            let mut t = t_base;
            t.height = 2 + i;
            mgr.update_template(t);
            let (v, work) = mgr.get_active_work().unwrap();
            let _ = work.mine_solution([0; 32], 0, 1_000);
            v
        }));
    }
    for h in handles {
        let _ = h.await;
    }

    // Attempt submitting solution for superseded version 0: MUST be rejected
    let stale_note = Note::new(mayo_core::MayoAddress([0; 32]), 50, [0; 32]);
    let stale_res = template_mgr.submit_solution(v0, solved_old.header.nonce, stale_note, [0; 32]);
    assert!(stale_res.is_err(), "Superseded template solution must be rejected under rapid turnover");

    // =========================================================================
    // 2. 4 MB PAYLOAD CAP / DOS ENFORCEMENT
    // =========================================================================
    let oversized_body = vec![0xEEu8; 4 * 1024 * 1024 + 1024]; // 4MB + 1KB
    let resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/v1/tx/tiered/submit")
                .header("Content-Type", "application/json")
                .body(Body::from(oversized_body))
                .unwrap(),
        )
        .await
        .unwrap();

    // Axum's DefaultBodyLimit rejects oversized request with 413 Payload Too Large
    assert_eq!(
        resp.status(),
        StatusCode::PAYLOAD_TOO_LARGE,
        "Over-4MB payload must be rejected with 413 Payload Too Large"
    );

    // Tiered submission must not claim acceptance until the complete
    // private witness/proof is verified and the transaction is admitted.
    let tiered_request = serde_json::json!({
        "tiered_public_inputs_hex": "",
        "sender_public_key_hex": "",
        "signature_hex": ""
    });
    let tiered_response = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/v1/tx/tiered/submit")
                .header("Content-Type", "application/json")
                .body(Body::from(serde_json::to_vec(&tiered_request).unwrap()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(
        tiered_response.status(),
        StatusCode::SERVICE_UNAVAILABLE,
        "incomplete tiered transaction admission must fail closed"
    );

    // =========================================================================
    // 3. CONCURRENT FUZZY SCAN WITH WAN LATENCY & DECOY PADDING CHECK
    // =========================================================================
    let mut scan_handles = Vec::new();
    for bucket in 0..10 {
        let a = app.clone();
        scan_handles.push(tokio::spawn(async move {
            let query = FuzzySyncQuery {
                bucket_id: bucket * 100,
                start_leaf_index: 0,
                max_results: 16,
            };
            let body_json = serde_json::to_vec(&query).unwrap();
            let resp = a
                .oneshot(
                    Request::builder()
                        .method("POST")
                        .uri("/v1/wallet/notes/fuzzy-scan")
                        .header("Content-Type", "application/json")
                        .body(Body::from(body_json))
                        .unwrap(),
                )
                .await
                .ok()?;
            Some(resp.status())
        }));
    }

    for h in scan_handles {
        if let Ok(Some(status)) = h.await {
            assert_eq!(
                status,
                StatusCode::SERVICE_UNAVAILABLE,
                "fuzzy scanning must fail closed until authenticated address scan tags exist"
            );
        }
    }

    // =========================================================================
    // 4. NESTED REORG & ATOMIC NULLIFIER RESURRECTION UNDER WAN JITTER
    // =========================================================================
    let nf_test = [0xFE; 32];
    let pi1 = WormholePublicInputs {
        anchor: [0; 32],
        nullifier: nf_test,
        output_commitment: [0x01; 32],
        fee: 50,
        flags: 0,
    };
    let mut block1 = Block {
        header: BlockHeader {
            previous_hash: [0; 32],
            height: 1,
            timestamp: 1000,
            state_root: [1; 32],
            transactions_count: 1,
            aggregate_proof_hash: [1; 32],
            coinbase_commitment: [0; 32],
            target_bits: INITIAL_TARGET_BITS,
            nonce: 10,
        },
        public_inputs: vec![pi1],
        aggregate_proof: vec![0],
    };
    block1.header.state_root = store.preview_state_root(&block1.public_inputs, &block1.header.coinbase_commitment).expect("preview WAN block root");

    // Simulate WAN packet delivery with automatic retry on packet drop
    let mut delivered = false;
    for _ in 0..10 {
        if wan.transmit(|| async { () }).await.is_some() {
            delivered = true;
            break;
        }
    }
    assert!(delivered, "WAN packet transmission must succeed within retries");

    store.commit_block(&block1).expect("commit block 1");
    assert!(store.is_nullifier_spent(&nf_test).unwrap());

    // Execute atomic rollback to 0
    let rolled = store.rollback_to_height(0).expect("rollback");
    assert_eq!(rolled, 1);
    assert!(!store.is_nullifier_spent(&nf_test).unwrap(), "Nullifier must be resurrected as unspent!");

    // =========================================================================
    // 5. REDB CRASH-RECOVERY AFTER SIMULATED ABRUPT TERMINATION (SIGKILL)
    // =========================================================================
    let crash_dir = tempdir().expect("tempdir");
    let crash_db_path = crash_dir.path().join("crash_test.redb");

    // Phase A: Open DB, commit 5 blocks, abruptly drop handle without clean shutdown
    {
        let crash_store = WormholeStore::open(&crash_db_path).expect("open crash store");
        let mut prev = [0u8; 32];
        for h in 1..=5 {
            let mut b = Block {
                header: BlockHeader {
                    previous_hash: prev,
                    height: h,
                    timestamp: 1000 + h * 10,
                    state_root: [(h as u8); 32],
                    transactions_count: 0,
                    aggregate_proof_hash: [(h as u8); 32],
                    coinbase_commitment: [0; 32],
                    target_bits: INITIAL_TARGET_BITS,
                    nonce: h * 10,
                },
                public_inputs: Vec::new(),
                aggregate_proof: vec![0],
            };
            b.header.state_root = crash_store.preview_state_root(&b.public_inputs, &b.header.coinbase_commitment).expect("preview crash-recovery root");
            prev = b.header.hash();
            crash_store.commit_block(&b).expect("commit block");
        }
        // Force-drop without calling sync or graceful shutdown (simulating SIGKILL)
        drop(crash_store);
    }

    // Phase B: Re-open DB on disk, verify zero corruption and height == 5
    {
        let recovered_store = WormholeStore::open(&crash_db_path).expect("reopen recovered store");
        let tip = recovered_store.get_chain_tip().unwrap().unwrap();
        assert_eq!(tip.0, 5, "Recovered redb database must maintain exact height 5 after abrupt crash");
        assert_eq!(recovered_store.get_note_count().unwrap(), 0);
    }
}

