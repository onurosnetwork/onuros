use axum::body::Body;
use axum::http::{Request, StatusCode};
use std::sync::Arc;
use tokio::sync::broadcast;
use tower::ServiceExt;
use onuros_daemon::{create_router, AppState, BlockAssemblerService, WsNotification};
use onuros_node::Mempool;
use onuros_storage::WormholeStore;

#[tokio::test]
async fn test_daemon_rpc_endpoints_and_block_production() {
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
    assert_eq!(gen_json["exact_computed_supply_onrs"], 25_228_796.972544);
    assert_eq!(gen_json["team_premine_total_onrs"], 0);
    assert_eq!(gen_json["team_premine_percent"], 0.0);
    assert_eq!(gen_json["pow_mined_total_onrs"], 25_228_800);
    assert_eq!(gen_json["pow_mined_percent"], 100.0);
    assert_eq!(gen_json["initial_reward_onrs"], 0.5);
    assert_eq!(gen_json["halving_interval_blocks"], 25_228_800);

    // Send opaque private-witness bytes to prove the disabled endpoint does not accept them.
    let private_witness_payload = b"private witness must not be accepted";

    // 3. POST /v1/tx/submit must fail closed even for a well-formed request body.
    let response = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/v1/tx/submit")
                .header("content-type", "application/octet-stream")
                .body(Body::from(private_witness_payload.to_vec()))
                .unwrap(),
        )
        .await
        .unwrap();

    assert_eq!(response.status(), StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(mempool.len(), 0, "private witness must not enter the mempool");

    // 4. Test duplicate submission (Double spend) -> must be rejected by mempool
    let dup_response = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/v1/tx/submit")
                .header("content-type", "application/json")
                .body(Body::from(private_witness_payload.to_vec()))
                .unwrap(),
        )
        .await
        .unwrap();

    assert_eq!(dup_response.status(), StatusCode::SERVICE_UNAVAILABLE);

    // 5. Block production must fail closed until a genuine aggregate prover exists.
    let assembler = BlockAssemblerService::new(store.clone(), mempool.clone(), ws_sender.clone());
    let production_error = assembler.produce_block(10).expect_err("proof generation must be disabled");
    assert!(production_error.contains("Direct block production is disabled"));
    assert_eq!(mempool.len(), 0, "no private witness should have been admitted");

    // 6. No block may be committed without a genuine aggregate proof.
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

    // Mining must not advertise work or accept solutions while consensus
    // validation and a genuine aggregate proof verifier are unavailable.
    let work_response = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/v1/mining/work?address=ONRS_0000000000000000000000000000000000000000000000000000000000000000")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(work_response.status(), StatusCode::SERVICE_UNAVAILABLE);

    let mining_submit = serde_json::json!({
        "job_id": "1",
        "nonce": 1,
        "miner_address": "ONRS_0000000000000000000000000000000000000000000000000000000000000000",
        "coinbase_blinding_hex": "0000000000000000000000000000000000000000000000000000000000000000"
    });
    let mining_submit_response = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/v1/mining/submit")
                .header("content-type", "application/json")
                .body(Body::from(mining_submit.to_string()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(mining_submit_response.status(), StatusCode::SERVICE_UNAVAILABLE);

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

    // 7. Test POST /v1/chain/checkpoint/verify
    let cp = onuros_protocol::CheckpointProof::create(0, 10, [0; 32], [1; 32], [2; 32], 50);
    let cp_response = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/v1/chain/checkpoint/verify")
                .header("content-type", "application/json")
                .body(Body::from(serde_json::to_vec(&cp).unwrap()))
                .unwrap(),
        )
        .await
        .unwrap();

    // A statement commitment is not a recursive STARK proof and must be rejected.
    assert_eq!(cp_response.status(), StatusCode::BAD_REQUEST);

    // 8. Fuzzy scanning must fail closed until authenticated scan tags exist.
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

    // Address-only scans must not disclose wallet note metadata or blinding material.
    let scan_response = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/v1/wallet/notes/scan")
                .header("content-type", "application/json")
                .body(Body::from(r#"{"address":"ONRS_0000000000000000000000000000000000000000000000000000000000000000"}"#))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(scan_response.status(), StatusCode::SERVICE_UNAVAILABLE);
    // Compliance must fail closed until the actual proof relation is implemented.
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

