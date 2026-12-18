use mayo_core::MayoKeyPair;
use onuros_node::block::{Block, BlockHeader};
use onuros_node::mining::INITIAL_TARGET_BITS;
use onuros_protocol::{
    IncrementalMerkleTree, Note, TransactionTier, WormholePublicInputs,
};
use onuros_storage::{StorageError, WormholeStore};
use onuros_wallet::{build_tiered_transfer, TrackedNote, WalletAccount, WalletState};

#[test]
fn test_tiered_multi_in_multi_out_is_rejected_by_legacy_block_format() {
    let mut rng = rand::rng();
    let store = WormholeStore::open_ephemeral().expect("store");

    let account = WalletAccount::from_seed(onuros_wallet::MasterSeed::from_bytes([0x44; 32])).expect("account");
    let my_addr = account.address();

    let recip1 = MayoKeyPair::generate(&mut rng).expect("recip 1");
    let recip2 = MayoKeyPair::generate(&mut rng).expect("recip 2");
    let recip3 = MayoKeyPair::generate(&mut rng).expect("recip 3");

    // =========================================================================
    // 1. FUND WALLET WITH 3 SMALL NOTES (Consolidation scenario)
    // Note 1: 300,000 ONRS
    // Note 2: 400,000 ONRS
    // Note 3: 500,000 ONRS (Total balance: 1,200,000 ONRS)
    // =========================================================================
    let mut tree = IncrementalMerkleTree::new();
    let mut funding_pis = Vec::new();

    let blind1 = account.derive_blinding(1);
    let secret1 = account.derive_spending_secret(1);
    let n1 = Note::new(my_addr, 300_000, blind1);

    let blind2 = account.derive_blinding(2);
    let secret2 = account.derive_spending_secret(2);
    let n2 = Note::new(my_addr, 400_000, blind2);

    let blind3 = account.derive_blinding(3);
    let secret3 = account.derive_spending_secret(3);
    let n3 = Note::new(my_addr, 500_000, blind3);

    for (i, note) in [&n1, &n2, &n3].iter().enumerate() {
        let cm = note.commitment();
        tree.append(cm);
        funding_pis.push(WormholePublicInputs {
            anchor: [0; 32],
            nullifier: [(i as u8 + 1); 32],
            output_commitment: cm,
            fee: 0,
            flags: 0,
        });
    }

    let genesis_block = Block {
        header: BlockHeader {
            previous_hash: [0; 32],
            height: 1,
            timestamp: 1000,
            state_root: [0; 32],
            transactions_count: 3,
            aggregate_proof_hash: [0; 32],
            coinbase_commitment: [0; 32],
            target_bits: INITIAL_TARGET_BITS,
            nonce: 0,
        },
        public_inputs: funding_pis,
        aggregate_proof: vec![0],
    };
    store.commit_block(&genesis_block).expect("commit genesis");

    let mut wallet_state = WalletState::new();
    wallet_state.add_note(TrackedNote::new(300_000, blind1, secret1, 0));
    wallet_state.add_note(TrackedNote::new(400_000, blind2, secret2, 1));
    wallet_state.add_note(TrackedNote::new(500_000, blind3, secret3, 2));

    assert_eq!(wallet_state.spendable_balance(), 1_200_000);

    // =========================================================================
    // 2. SEND-MANY MULTI-RECIPIENT TRANSFER (Batch 4-in / 8-out Tier)
    // Pay Recip1: 250,000
    // Pay Recip2: 350,000
    // Pay Recip3: 200,000
    // Fee:        100,000 (the current mandatory protocol minimum)
    // Total Send: 900,000 (Requires Note 3 [500k] + Note 2 [400k], change = 0)
    // =========================================================================
    let recipients = vec![
        (recip1.public_key.address(), 250_000, [0xAA; 64]),
        (recip2.public_key.address(), 350_000, [0xBB; 64]),
        (recip3.public_key.address(), 200_000, [0xCC; 64]),
    ];

    let (tiered_tx, receipts) = build_tiered_transfer(
        &account,
        &mut wallet_state,
        &store,
        &recipients,
        100_000,
        &mut rng,
    )
    .expect("build send-many");

    assert_eq!(tiered_tx.public_inputs.tier, TransactionTier::Batch4x8);
    assert_eq!(receipts.len(), 3);
    assert!(tiered_tx.verify_integrity().is_ok());

    // Building a transfer must not mark confirmed notes spent. The wallet
    // remains at its confirmed balance until the chain records the nullifiers.
    assert_eq!(wallet_state.spendable_balance(), 1_200_000);

    // The legacy block format stores one nullifier and one output commitment
    // per record. Flattening this 4x8 statement would repeat nullifiers and is
    // not a valid representation of one canonical tiered transaction.
    let mut block2_pis = Vec::new();
    for (i, cm) in tiered_tx.public_inputs.output_commitments.iter().enumerate() {
        block2_pis.push(WormholePublicInputs {
            anchor: store.get_state_root().expect("state root"),
            nullifier: tiered_tx.public_inputs.nullifiers
                [i.min(tiered_tx.public_inputs.nullifiers.len() - 1)],
            output_commitment: *cm,
            fee: if i == 0 { 100_000 } else { 0 },
            flags: 0,
        });
    }

    let tip_before = store.get_chain_tip().expect("tip before");
    let root_before = store.get_state_root().expect("root before");
    let note_count_before = store.get_note_count().expect("note count before");
    let block_2 = Block {
        header: BlockHeader {
            previous_hash: tip_before.expect("funding block tip").1,
            height: 2,
            timestamp: 1010,
            state_root: [0; 32],
            transactions_count: block2_pis.len() as u32,
            aggregate_proof_hash: [0; 32],
            coinbase_commitment: [0; 32],
            target_bits: INITIAL_TARGET_BITS,
            nonce: 0,
        },
        public_inputs: block2_pis,
        aggregate_proof: vec![0],
    };

    let error = store.commit_block(&block_2).expect_err(
        "legacy one-nullifier/one-output records must not flatten an M-in/N-out transaction",
    );
    assert!(matches!(error, StorageError::DoubleSpend(2)));

    // Rejection must be atomic: no output, nullifier, root, note count, or tip
    // from the malformed flattened representation may be committed.
    assert_eq!(store.get_chain_tip().expect("tip after"), tip_before);
    assert_eq!(store.get_state_root().expect("root after"), root_before);
    assert_eq!(store.get_note_count().expect("note count after"), note_count_before);
    for nullifier in &tiered_tx.public_inputs.nullifiers {
        assert!(!store.is_nullifier_spent(nullifier).expect("nullifier lookup"));
    }
}
