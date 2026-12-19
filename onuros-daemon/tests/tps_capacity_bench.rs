//! Regression coverage for the fail-closed block-production boundary.
//!
//! This is intentionally not a TPS benchmark: block production and proof
//! verification remain disabled until transaction-bound proofs and canonical
//! consensus validation are implemented. The test ensures a failed production
//! attempt cannot consume pending transactions or advance chain state.

use std::sync::Arc;
use tempfile::tempdir;
use tokio::sync::broadcast;

use mayo_core::MayoKeyPair;
use onuros_daemon::{BlockAssemblerService, WsNotification};
use onuros_node::Mempool;
use onuros_protocol::{IncrementalMerkleTree, Note, WormholeTransaction, MINIMUM_TX_FEE};
use onuros_storage::WormholeStore;

#[test]
fn disabled_block_production_preserves_mempool_and_chain_state() {
    let mut rng = rand::rng();
    let sender = MayoKeyPair::generate(&mut rng).expect("sender keygen");
    let recipient = MayoKeyPair::generate(&mut rng).expect("recipient keygen");

    let mut state_tree = IncrementalMerkleTree::new();
    let input_note = Note::new(sender.public_key.address(), 200_000, [0x42; 32]);
    let leaf = state_tree.append(input_note.commitment());
    let anchor = state_tree.root();
    let proof = state_tree.prove(leaf).expect("input note proof");
    let output_note = Note::new(recipient.public_key.address(), 100_000, [0x24; 32]);

    let tx = WormholeTransaction::create(
        &sender,
        [0x11; 32],
        input_note,
        proof,
        anchor,
        output_note,
        MINIMUM_TX_FEE,
        &mut rng,
    )
    .expect("valid transaction");

    let mempool = Arc::new(Mempool::new_with_capacity(4));
    mempool.submit(tx).expect("mempool admission");

    let dir = tempdir().expect("temporary storage directory");
    let store = WormholeStore::open(dir.path().join("node.redb")).expect("storage open");
    let (ws_sender, _) = broadcast::channel::<WsNotification>(8);
    let assembler = BlockAssemblerService::new(store.clone(), mempool.clone(), ws_sender);

    assert!(assembler.produce_block(4).is_err());
    assert!(assembler.produce_template(4).is_err());
    assert_eq!(mempool.len(), 1, "disabled production must not drain pending transactions");
    assert!(
        store.get_chain_tip().expect("chain tip query").is_none(),
        "disabled production must not advance chain state"
    );
}
