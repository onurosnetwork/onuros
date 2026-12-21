use axum::body::Body;
use axum::http::{Request, StatusCode};
use mayo_core::MayoKeyPair;
use std::sync::Arc;
use tokio::sync::broadcast;
use tower::ServiceExt;
use onuros_daemon::{create_router, AppState, BlockAssemblerService, TxSubmitRequest, WsNotification};
use onuros_node::Mempool;
use onuros_protocol::{IncrementalMerkleTree, Note, WormholeTransaction};
use onuros_storage::WormholeStore;

#[tokio::test]
async fn test_daemon_rpc_endpoints_and_block_production_disabled() {
    let mut rng = rand::rng();
    let store = WormholeStore::open_ephemeral().expect("store");
    let mempool = Arc::new(Mempool::new());
    let (ws_sender, _) = broadcast::channel::<WsNotification>(100);

    let state = AppState::new_test(store.clone(), mempool.clone());
    let app = create_router(state);

    // 1. GET /v1/chain/tip at genesis
    let response = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/v1/chain/tip")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();

    assert_eq!(response.status(), StatusCode::OK);

    // 1b. GET /v1/chain/genesis audits team pre-mine and timelock
    let gen_response = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/v1/chain/genesis")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();

    assert_eq!(gen_response.status(), StatusCode::OK);
    let gen_body = axum::body::to_bytes(gen_response.into_body(), 100_000).await.unwrap();
    let gen_json: serde_json::Value = serde_json::from_slice(&gen_body).unwrap();
    assert_eq!(gen_json["total_main_supply_onrs"], 25_228_800);
    assert_eq!(gen_json["team_premine_total_onrs"], 0);
    assert_eq!(gen_json["team_premine_percent"], 0.0);
    assert_eq!(gen_json["pow_mined_total_onrs"], 25_228_800);
    assert_eq!(gen_json["pow_mined_percent"], 100.0);
    assert_eq!(gen_json["initial_reward_onrs"], 0.5);
    assert!(gen_json["fair_launch_definition"].as_str().unwrap().contains("No premine"));

    // 2. Setup initial note in storage
    let mut tree = IncrementalMerkleTree::new();
    let sender = MayoKeyPair::generate(&mut rng).expect("sender");
    let recip = MayoKeyPair::generate(&mut rng).expect("recip");

    let input_note = Note::new(sender.public_key.address(), 500_000, [0x01; 32]);
    let leaf_idx = tree.append(input_note.commitment());
    let root = tree.root();
    let proof = tree.prove(leaf_idx).expect("proof");

    let out_note = Note::new(recip.public_key.address(), 400_000, [0x02; 32]);
    let tx = WormholeTransaction::create(
        &sender,
        [0x99; 32],
        input_note.clone(),
        proof.clone(),
        root,
        out_note.clone(),
        onuros_protocol::MINIMUM_TX_FEE,
        &mut rng,
    )
    .expect("tx");

    // 3. POST /v1/tx/submit with valid transaction
    let req_dto = TxSubmitRequest {
        public_inputs_hex: hex::encode(tx.public_inputs.to_bytes()),
        sender_public_key_hex: hex::encode(tx.sender_public_key.as_bytes()),
        signature_hex: hex::encode(tx.signature.as_bytes()),
        input_value: input_note.value,
        input_blinding_hex: hex::encode(input_note.blinding),
        spending_secret_hex: hex::encode(tx.spending_secret),
        output_owner: hex::encode(out_note.owner.as_bytes()),
        output_value: out_note.value,
        output_blinding_hex: hex::encode(out_note.blinding),
        merkle_leaf_index: proof.leaf_index,
        merkle_siblings_hex: proof.siblings.iter().map(hex::encode).collect(),
    };

    let response = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/v1/tx/submit")
                .header("content-type", "application/json")
                .body(Body::from(serde_json::to_vec(&req_dto).unwrap()))
                .unwrap(),
        )
        .await
        .unwrap();

    assert_eq!(response.status(), StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(mempool.len(), 0, "disabled RPC must not admit transactions");

    // 4. Test duplicate submission (Double spend) -> must be rejected by mempool
    let dup_response = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/v1/tx/submit")
                .header("content-type", "application/json")
                .body(Body::from(serde_json::to_vec(&req_dto).unwrap()))
                .unwrap(),
        )
        .await
        .unwrap();

    assert_eq!(dup_response.status(), StatusCode::SERVICE_UNAVAILABLE);

    // 5. Produce Block using BlockAssemblerService
    let assembler = BlockAssemblerService::new(store.clone(), mempool.clone(), ws_sender.clone());
    assert!(assembler.produce_block(10).is_err(), "block production must remain disabled");
    assert_eq!(mempool.len(), 0, "failed block production must not drain the mempool");

    // 6. Query GET /v1/chain/block/1
    let block_response = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/v1/chain/block/1")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();

    assert_eq!(block_response.status(), StatusCode::NOT_FOUND);

    // 7. Re-submitting the same pending tx must still be rejected by the mempool
    let spent_response = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/v1/tx/submit")
                .header("content-type", "application/json")
                .body(Body::from(serde_json::to_vec(&req_dto).unwrap()))
                .unwrap(),
        )
        .await
        .unwrap();

    assert_eq!(spent_response.status(), StatusCode::SERVICE_UNAVAILABLE);

    // Mining work must not be advertised while consensus-backed production is disabled.
    let mining_work_response = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/v1/mining/work?address=ONRS_0000000000000000000000000000000000000000000000000000000000000000")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(mining_work_response.status(), StatusCode::SERVICE_UNAVAILABLE);

    // Tiered transaction, block-solution, and pool-share RPCs must also fail closed.
    let tiered_payload = serde_json::json!({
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
                .header("content-type", "application/json")
                .body(Body::from(tiered_payload.to_string()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(tiered_response.status(), StatusCode::SERVICE_UNAVAILABLE);

    for (uri, payload) in [
        (
            "/v1/mining/submit",
            serde_json::json!({
                "job_id": "1",
                "nonce": 1,
                "miner_address": "ONRS_0000000000000000000000000000000000000000000000000000000000000000",
                "coinbase_blinding_hex": "0000000000000000000000000000000000000000000000000000000000000000"
            }),
        ),
        (
            "/v1/mining/share",
            serde_json::json!({
                "job_id": "1",
                "nonce": 1,
                "miner_address": "ONRS_0000000000000000000000000000000000000000000000000000000000000000",
                "coinbase_blinding_hex": "0000000000000000000000000000000000000000000000000000000000000000"
            }),
        ),
    ] {
        let response = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri(uri)
                    .header("content-type", "application/json")
                    .body(Body::from(payload.to_string()))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::SERVICE_UNAVAILABLE, "{uri}");
    }

    // Do not report synthetic epoch proof status or invented performance telemetry.
    let epoch_response = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/v1/chain/epoch/1")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(epoch_response.status(), StatusCode::SERVICE_UNAVAILABLE);

    let stats_response = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/v1/network/stats")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(stats_response.status(), StatusCode::OK);
    let stats_body = axum::body::to_bytes(stats_response.into_body(), 100_000).await.unwrap();
    let stats_json: serde_json::Value = serde_json::from_slice(&stats_body).unwrap();
    assert!(stats_json["average_block_time_secs"].is_null());
    assert!(stats_json["current_target_bits"].is_null());
    assert!(stats_json["estimated_network_hashrate_mhs"].is_null());
    assert!(stats_json["devnet_orphan_rate_pct"].is_null());
    assert!(stats_json["in_circuit_proving_time_ms"].is_null());
    assert!(stats_json["client_verification_time_ms"].is_null());

    // 8. Test POST /v1/chain/checkpoint/verify
    let cp_response = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/v1/chain/checkpoint/verify")
                .header("content-type", "application/json")
                .body(Body::from("{malformed checkpoint JSON"))
                .unwrap(),
        )
        .await
        .unwrap();

    // The disabled endpoint rejects before parsing attacker-controlled JSON.
    assert_eq!(cp_response.status(), StatusCode::SERVICE_UNAVAILABLE);

    // Address-only note discovery must not disclose private note metadata.
    let scan_response = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/v1/wallet/notes/scan")
                .header("content-type", "application/json")
                .body(Body::from("{malformed note scan JSON"))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(scan_response.status(), StatusCode::SERVICE_UNAVAILABLE);

    // Disabled endpoints must fail closed without parsing attacker-controlled JSON.
    for uri in ["/v1/faucet/claim", "/v1/wallet/notes/fuzzy-scan"] {
        let response = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri(uri)
                    .header("content-type", "application/json")
                    .body(Body::from("{malformed request JSON"))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::SERVICE_UNAVAILABLE, "{uri}");
    }

    // 9. Test POST /v1/wallet/notes/fuzzy-scan
    let fuzzy_query = onuros_protocol::FuzzySyncQuery {
        bucket_id: 0x1234,
        start_leaf_index: 0,
        max_results: 10,
    };
    let fuzzy_response = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/v1/wallet/notes/fuzzy-scan")
                .header("content-type", "application/json")
                .body(Body::from(serde_json::to_vec(&fuzzy_query).unwrap()))
                .unwrap(),
        )
        .await
        .unwrap();

    assert_eq!(fuzzy_response.status(), StatusCode::SERVICE_UNAVAILABLE);
    // Compliance claims must never be accepted from the placeholder proof frame.
    let compliance_response = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/v1/compliance/verify")
                .header("content-type", "application/json")
                .body(Body::from("{}"))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(compliance_response.status(), StatusCode::SERVICE_UNAVAILABLE);

}

