use axum::body::Body;
use axum::http::{Request, StatusCode};
use mayo_core::MayoKeyPair;
use std::sync::Arc;
use tokio::sync::broadcast;
use tower::ServiceExt;
use onuros_daemon::{create_router, AppState, BlockAssemblerService, TxSubmitRequest, WsNotification};
use onuros_node::block::{Block, BlockHeader};
use onuros_node::mining::INITIAL_TARGET_BITS;
use onuros_node::Mempool;
use onuros_protocol::{IncrementalMerkleTree, Note, WormholeTransaction};
use onuros_storage::WormholeStore;

#[tokio::test]
async fn test_daemon_rpc_endpoints_and_block_production() {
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
    assert_eq!(gen_json["exact_computed_supply_onrs"], 25_228_796.972544);
    assert_eq!(gen_json["team_premine_total_onrs"], 0);
    assert_eq!(gen_json["team_premine_percent"], 0.0);
    assert_eq!(gen_json["pow_mined_total_onrs"], 25_228_800);
    assert_eq!(gen_json["pow_mined_percent"], 100.0);
    assert_eq!(gen_json["initial_reward_onrs"], 0.5);
    assert_eq!(gen_json["halving_interval_blocks"], 25_228_800);

    // 2. Seed a note commitment into the canonical storage tree. This
    // fixture exercises RPC admission only; the seed block is not a consensus
    // validation test and its proof bytes are deliberately not treated as valid.
    let sender = MayoKeyPair::generate(&mut rng).expect("sender");
    let recip = MayoKeyPair::generate(&mut rng).expect("recip");
    let input_note = Note::new(sender.public_key.address(), 500_000, [0x01; 32]);
    let seed_block = Block {
        header: BlockHeader {
            previous_hash: [0; 32],
            height: 1,
            timestamp: 1_700_000_000,
            state_root: [0; 32],
            transactions_count: 1,
            aggregate_proof_hash: [0; 32],
            coinbase_commitment: [0; 32],
            target_bits: INITIAL_TARGET_BITS,
            nonce: 0,
        },
        public_inputs: vec![onuros_protocol::WormholePublicInputs {
            anchor: store.get_state_root().expect("initial root"),
            nullifier: [0xEE; 32],
            output_commitment: input_note.commitment(),
            fee: 100_000,
            flags: 0,
        }],
        aggregate_proof: Vec::new(),
    };
    store.commit_block(&seed_block).expect("seed note commitment");
    let root = store.get_state_root().expect("canonical root");
    let proof = store.get_merkle_proof(0).expect("canonical Merkle proof");

    let out_note = Note::new(recip.public_key.address(), 400_000, [0x02; 32]);
    let tx = WormholeTransaction::create(
        &sender,
        [0x99; 32],
        input_note.clone(),
        proof.clone(),
        root,
        out_note.clone(),
        100_000,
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

    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(mempool.len(), 1);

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

    assert_eq!(dup_response.status(), StatusCode::BAD_REQUEST);

    // 5. Block production must fail closed until a genuine aggregate prover exists.
    let assembler = BlockAssemblerService::new(store.clone(), mempool.clone(), ws_sender.clone());
    let production_error = assembler.produce_block(10).expect_err("proof generation must be disabled");
    assert!(production_error.contains("aggregate STARK proving is disabled"));
    assert_eq!(mempool.len(), 1, "failed proof generation must preserve pending transactions");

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

    // 7. Re-submitting the same tx now that it's on-chain -> must be rejected by O(1) nullifier check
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

    assert_eq!(spent_response.status(), StatusCode::BAD_REQUEST);

    // 8. Test POST /v1/chain/checkpoint/verify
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

    assert_eq!(fuzzy_response.status(), StatusCode::OK);
}

