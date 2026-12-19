use onuros_circuit::stark_engine::prove_checkpoint_recursive;
use onuros_node::Mempool;
use onuros_protocol::MINIMUM_TX_FEE;

#[test]
fn test_disabled_network_and_checkpoint_paths_fail_closed() {
    // The mempool's fast preflight must accept the actual configured minimum fee,
    // and reject fees below that threshold.
    let mempool = Mempool::new();
    assert!(mempool
        .fast_preflight_check(&[[0x55; 32]], MINIMUM_TX_FEE)
        .is_ok());
    assert!(mempool
        .fast_preflight_check(&[[0x66; 32]], MINIMUM_TX_FEE - 1)
        .is_err());

    // Recursive checkpoint proving is deliberately unavailable until the
    // implementation is cryptographically sound. Tests must not expect a
    // placeholder proof to authorize peer synchronization.
    let checkpoint = prove_checkpoint_recursive(
        1,
        5,
        [1u8; 32],
        &[([1u8; 32], [2u8; 32]), ([2u8; 32], [5u8; 32])],
        [5u8; 32],
        [0xAA; 32],
        5,
    );
    assert!(
        checkpoint.is_err(),
        "checkpoint generation must fail closed while recursive verification is unavailable"
    );
}
