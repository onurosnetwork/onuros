// // Host-side transaction construction test only; the circuit is not a complete transaction-validity proof.
use mayo_core::MayoKeyPair;
use onuros_node::block::{Block, BlockHeader};
use onuros_node::mining::INITIAL_TARGET_BITS;
use onuros_protocol::{IncrementalMerkleTree, Note, TransactionTier, WormholePublicInputs};
use onuros_storage::WormholeStore;
use onuros_wallet::{build_tiered_transfer, TrackedNote, WalletAccount, WalletState};

#[test]
fn test_tiered_transfer_construction_host_side_only() {
    let mut rng = rand::rng();
    let store = WormholeStore::open_ephemeral().expect("store");

    let account = WalletAccount::from_seed(onuros_wallet::MasterSeed::from_bytes([0x44; 32]))
        .expect("account");
    let my_addr = account.address();

    let recip1 = MayoKeyPair::generate(&mut rng).expect("recip 1");
    let recip2 = MayoKeyPair::generate(&mut rng).expect("recip 2");
    let recip3 = MayoKeyPair::generate(&mut rng).expect("recip 3");

    // =========================================================================
    // 1. FUND WALLET WITH 3 SMALL NOTES (Consolidation scenario)
    // Note 1: 30,000 ONRS
    // Note 2: 40,000 ONRS
    // Note 3: 50,000 ONRS (Total balance: 120,000 ONRS)
    // =========================================================================
    let mut tree = IncrementalMerkleTree::new();
    let mut funding_pis = Vec::new();

    let blind1 = account.derive_blinding(1);
    let secret1 = account.derive_spending_secret(1);
    let n1 = Note::new(my_addr, 30_000, blind1);

    let blind2 = account.derive_blinding(2);
    let secret2 = account.derive_spending_secret(2);
    let n2 = Note::new(my_addr, 40_000, blind2);

    let blind3 = account.derive_blinding(3);
    let secret3 = account.derive_spending_secret(3);
    let n3 = Note::new(my_addr, 50_000, blind3);

    for (i, note) in [&n1, &n2, &n3].iter().enumerate() {
        let cm = note.commitment();
        tree.append(cm).expect("append funding note");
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
    store
        .commit_block_for_tests(&genesis_block)
        .expect("commit genesis");

    let mut wallet_state = WalletState::new();
    wallet_state.add_note(TrackedNote::new(30_000, blind1, secret1, 0));
    wallet_state.add_note(TrackedNote::new(40_000, blind2, secret2, 1));
    wallet_state.add_note(TrackedNote::new(50_000, blind3, secret3, 2));

    assert_eq!(wallet_state.spendable_balance(), 120_000);

    // =========================================================================
    // 2. SEND-MANY MULTI-RECIPIENT TRANSFER (Batch 4-in / 8-out Tier)
    // Pay Recip1: 25,000
    // Pay Recip2: 35,000
    // Pay Recip3: 20,000
    // Fee:        10,000
    // Total Send: 90,000 (Requires spending Note 3 [50k] + Note 2 [40k] = 90k, change = 0)
    // =========================================================================
    let recipients = vec![
        (recip1.public_key.address(), 25_000, [0xAA; 64]),
        (recip2.public_key.address(), 35_000, [0xBB; 64]),
        (recip3.public_key.address(), 20_000, [0xCC; 64]),
    ];

    let (tiered_tx, receipts) = build_tiered_transfer(
        &account,
        &mut wallet_state,
        &store,
        &recipients,
        10_000,
        &mut rng,
    )
    .expect("build send-many");

    assert_eq!(tiered_tx.public_inputs.tier, TransactionTier::Batch4x8);
    assert_eq!(receipts.len(), 3);
    assert!(tiered_tx.verify_integrity().is_ok());

    // Remaining balance in wallet must be Note 1 (30,000)
    assert_eq!(wallet_state.spendable_balance(), 30_000);

    // Commit tiered transaction in Block 2
    let mut block2_pis = Vec::new();
    for (i, cm) in tiered_tx
        .public_inputs
        .output_commitments
        .iter()
        .enumerate()
    {
        block2_pis.push(WormholePublicInputs {
            anchor: store.get_state_root().unwrap(),
            nullifier: tiered_tx.public_inputs.nullifiers
                [i.min(tiered_tx.public_inputs.nullifiers.len() - 1)],
            output_commitment: *cm,
            fee: if i == 0 { 10_000 } else { 0 },
            flags: 0,
        });
    }

    let block_2 = Block {
        header: BlockHeader {
            previous_hash: store.get_chain_tip().unwrap().unwrap().1,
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
    store
        .commit_block_for_tests(&block_2)
        .expect("commit block 2");

    // =========================================================================
    // 3. SELECTIVE PAYMENT RECEIPT VERIFICATION
    // Counterparties verify payment receipts against blockchain state
    // =========================================================================
    assert!(receipts[0]
        .verify_against_store(recip1.public_key.address(), &store)
        .unwrap());
    assert!(receipts[1]
        .verify_against_store(recip2.public_key.address(), &store)
        .unwrap());
    assert!(receipts[2]
        .verify_against_store(recip3.public_key.address(), &store)
        .unwrap());

    // Receipt verification fails if amount or recipient is forged
    let mut forged_receipt = receipts[0].clone();
    forged_receipt.amount = 999_999;
    assert!(!forged_receipt
        .verify_against_store(recip1.public_key.address(), &store)
        .unwrap());

    // =========================================================================
    // 4. DEEP REORG & MULTI-INPUT NULLIFIER RESURRECTION
    // Simulate chain reorg reverting Block 2 back to Height 1
    // =========================================================================
    let rolled = store.rollback_to_height(1).expect("rollback");
    assert_eq!(rolled, 1);

    // Re-sync wallet against rolled-back chain state:
    // Spent notes (Note 2 and Note 3) are resurrected as UNSPENT on disk!
    let mut resynced_state = WalletState::new();
    resynced_state.add_note(TrackedNote::new(30_000, blind1, secret1, 0));
    resynced_state.add_note(TrackedNote::new(40_000, blind2, secret2, 1));
    resynced_state.add_note(TrackedNote::new(50_000, blind3, secret3, 2));

    let balance = resynced_state
        .sync_with_store(&store, my_addr)
        .expect("resync");
    assert_eq!(
        balance, 120_000,
        "All 3 notes must be resurrected upon rollback"
    );
}
