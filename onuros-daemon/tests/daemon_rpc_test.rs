use axum::body::Body;
use axum::http::{Request, StatusCode};
use onuros_daemon::{create_router, AppState, BlockAssemblerService};
use onuros_node::Mempool;
use onuros_protocol::CheckpointProof;
use onuros_storage::WormholeStore;
use std::sync::Arc;
use tower::ServiceExt;

#[tokio::test]
async fn rpc_exposes_read_only_status_and_fails_closed_for_unverified_operations() {
    let store = WormholeStore::open_ephemeral().expect("store");
    let mempool = Arc::new(Mempool::new());
    let app = create_router(AppState::new_test(store.clone(), mempool.clone()));

    let tip = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/v1/chain/tip")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(tip.status(), StatusCode::OK);

    let disabled = [
        ("/v1/tx/submit", "POST"),
        ("/v1/tx/tiered/submit", "POST"),
        ("/v1/faucet/claim", "POST"),
        ("/v1/chain/checkpoint/verify", "POST"),
        ("/v1/wallet/notes/scan", "POST"),
        ("/v1/wallet/notes/fuzzy-scan", "POST"),
        ("/v1/compliance/verify", "POST"),
        ("/v1/mining/work", "GET"),
        ("/v1/mining/submit", "POST"),
        ("/v1/mining/share", "POST"),
    ];

    for (path, method) in disabled {
        let response = app
            .clone()
            .oneshot(
                Request::builder()
                    .method(method)
                    .uri(path)
                    .header("content-type", "application/json")
                    .body(Body::from("{}"))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::SERVICE_UNAVAILABLE, "{path}");
    }

    let checkpoint = CheckpointProof::create(0, 10, [0; 32], [1; 32], [2; 32], 50);
    assert!(checkpoint.recursive_proof_bytes.is_empty());
    assert!(checkpoint.verify_checkpoint().is_err());

    let assembler =
        BlockAssemblerService::new(store, mempool, tokio::sync::broadcast::channel(8).0);
    assert!(assembler.produce_block(10).is_err());
    assert!(assembler.produce_template(10).is_err());
}
