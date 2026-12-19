use mayo_core::MayoKeyPair;
use onuros_node::block::{Block, BlockHeader};
use onuros_node::mining::INITIAL_TARGET_BITS;
use onuros_protocol::{
    IncrementalMerkleTree, Note, TransactionTier, WormholePublicInputs,
};
use onuros_storage::WormholeStore;
use onuros_wallet::{build_tiered_transfer, TrackedNote, WalletAccount, WalletState};

#[test]
fn test_tiered_multi_in_multi_out_end_to_end() {
    let mut rng = rand::rng();
    let store = WormholeStore::open_ephemeral().expect("store");

    let account = WalletAccount::from_seed(onuros_wallet::MasterSeed::from_bytes([0x44; 32])).expect("account");
    let my_addr = account.address();

    let recip1 = MayoKeyPair::generate(&mut rng).expect("recip 1");
    let recip2 = MayoKeyPair::generate(&mut rng).expect("recip 2");
    let recip3 = MayoKeyPair::generate(&mut rng).expect("recip 3");

    // =========================================================================
    // 1. FUND WALLET WITH 3 SMALL NOTES (Consolidation scenario)
    // Note 1: 100,000 ONRS
    // Note 2: 100,000 ONRS
    // Note 3: 100,000 ONRS (Total balance: 300,000 ONRS)
    // =========================================================================
    let mut tree = IncrementalMerkleTree::new();
    let mut funding_pis = Vec::new();

    let blind1 = account.derive_blinding(1);
    let secret1 = account.derive_spending_secret(1);
    let n1 = Note::new(my_addr, 100_000, blind1);

    let blind2 = account.derive_blinding(2);
    let secret2 = account.derive_spending_secret(2);
    let n2 = Note::new(my_addr, 100_000, blind2);

    let blind3 = account.derive_blinding(3);
    let secret3 = account.derive_spending_secret(3);
    let n3 = Note::new(my_addr, 100_000, blind3);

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

    let mut genesis_block = Block {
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
    genesis_block.header.state_root = store.preview_state_root(&genesis_block.public_inputs, &genesis_block.header.coinbase_commitment).expect("preview post-block state root");
    store.commit_block(&genesis_block).expect("commit genesis");

    let mut wallet_state = WalletState::new();
    wallet_state.add_note(TrackedNote::new(100_000, blind1, secret1, 0));
    wallet_state.add_note(TrackedNote::new(100_000, blind2, secret2, 1));
    wallet_state.add_note(TrackedNote::new(100_000, blind3, secret3, 2));

    assert_eq!(wallet_state.spendable_balance(), 300_000);

    // =========================================================================
    // 2. SEND-MANY MULTI-RECIPIENT TRANSFER (Batch 4-in / 8-out Tier)
    // Pay Recip1: 25,000
    // Pay Recip2: 35,000
    // Pay Recip3: 20,000
    // Fee:       100,000 (protocol minimum)
    // Total Send: 180,000 (funded by the 300,000 ONRS wallet)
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
        100_000,
        &mut rng,
    )
    .expect("build send-many");

    assert_eq!(tiered_tx.public_inputs.tier, TransactionTier::Batch4x8);
    assert_eq!(receipts.len(), 3);
    assert!(tiered_tx.verify_integrity().is_ok());

    // Only the two selected 100,000-unit inputs are reserved. The third
    // 100,000-unit note was not needed and remains spendable; pending change
    // is not credited until its commitment is confirmed in canonical storage.
    assert_eq!(wallet_state.spendable_balance(), 100_000);

    // Commit the real input/output slots as paired block actions. The block
    // statement has one row per max(inputs, outputs); zero values are explicit
    // no-input / no-output markers and are not persisted as state elements.
    let real_nullifiers: Vec<[u8; 32]> = tiered_tx.input_slots.iter()
        .enumerate()
        .filter(|(_, slot)| !slot.is_dummy)
        .map(|(index, _)| tiered_tx.public_inputs.nullifiers[index])
        .collect();
    let real_commitments: Vec<[u8; 32]> = tiered_tx.output_slots.iter()
        .enumerate()
        .filter(|(_, slot)| !slot.is_dummy)
        .map(|(index, _)| tiered_tx.public_inputs.output_commitments[index])
        .collect();
    let action_count = real_nullifiers.len().max(real_commitments.len());
    let anchor = store.get_state_root().expect("state root");
    let mut block2_pis = Vec::with_capacity(action_count);
    for index in 0..action_count {
        block2_pis.push(WormholePublicInputs {
            anchor,
            nullifier: real_nullifiers.get(index).copied().unwrap_or([0u8; 32]),
            output_commitment: real_commitments.get(index).copied().unwrap_or([0u8; 32]),
            fee: if index == 0 { 100_000 } else { 0 },
            flags: 0,
        });
    }

    let mut block_2 = Block {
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
    block_2.header.state_root = store.preview_state_root(&block_2.public_inputs, &block_2.header.coinbase_commitment).expect("preview post-block state root");
    store.commit_block(&block_2).expect("commit block 2");

    // Canonical confirmation clears input reservations and promotes the exact
    // change commitment using its actual state-tree leaf index.
    let confirmed_balance = wallet_state.sync_with_store(&store, my_addr).expect("sync confirmed transfer");
    assert_eq!(confirmed_balance, 120_000);
    assert_eq!(wallet_state.notes.len(), 4);
    assert_eq!(wallet_state.notes.iter().filter(|note| note.is_spent).count(), 2);
    assert!(wallet_state.notes.iter().all(|note| note.pending_tx_hash_hex.is_empty()));
    assert_eq!(wallet_state.notes[3].value, 20_000);
    assert!(!wallet_state.notes[3].is_spent);
    assert!(wallet_state.pending_changes.is_empty());

    // =========================================================================
    // 3. SELECTIVE PAYMENT RECEIPT VERIFICATION
    // Counterparties verify payment receipts against blockchain state
    // =========================================================================
    assert!(receipts[0].verify_against_store(recip1.public_key.address(), &store).unwrap());
    assert!(receipts[1].verify_against_store(recip2.public_key.address(), &store).unwrap());
    assert!(receipts[2].verify_against_store(recip3.public_key.address(), &store).unwrap());

    // Receipt verification fails if amount or recipient is forged
    let mut forged_receipt = receipts[0].clone();
    forged_receipt.amount = 999_999;
    assert!(!forged_receipt.verify_against_store(recip1.public_key.address(), &store).unwrap());

    // =========================================================================
    // 4. DEEP REORG & MULTI-INPUT NULLIFIER RESURRECTION
    // Simulate chain reorg reverting Block 2 back to Height 1
    // =========================================================================
    let rolled = store.rollback_to_height(1).expect("rollback");
    assert_eq!(rolled, 1);

    // Re-sync wallet against rolled-back chain state:
    // Spent notes (Note 2 and Note 3) are resurrected as UNSPENT on disk!
    let balance = wallet_state.sync_with_store(&store, my_addr).expect("resync");
    assert_eq!(balance, 300_000, "All 3 notes must be resurrected upon rollback");
}

