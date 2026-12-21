//! Coin Selection & Multi-Recipient Tiered Transaction Builder

use crate::account::WalletAccount;
use crate::receipt::PaymentReceipt;
use crate::sync::{TrackedNote, WalletState};
use mayo_core::MayoAddress;
use rand::{CryptoRng, Rng, RngExt};
use onuros_protocol::{
    Note, TieredTransaction, TransactionTier, MINIMUM_TX_FEE,
};
use onuros_storage::WormholeStore;

/// Greedy coin selection algorithm for multi-note spending.
pub fn select_coins(
    notes: &[TrackedNote],
    target_amount: u64,
    fee: u64,
    max_slots: usize,
) -> Result<(Vec<TrackedNote>, u64), &'static str> {
    let needed = target_amount.checked_add(fee).ok_or("Amount + fee overflow")?;
    if max_slots == 0 {
        return Err("Maximum input slots must be greater than zero");
    }

    let mut seen_leaf_indices = std::collections::HashSet::new();
    let mut unspent: Vec<_> = Vec::new();
    for note in notes.iter().filter(|n| !n.is_spent) {
        if !seen_leaf_indices.insert(note.leaf_index) {
            return Err("Duplicate wallet input leaf index");
        }
        unspent.push(note.clone());
    }
    // Sort descending by note value to minimize number of inputs
    unspent.sort_by(|a, b| b.value.cmp(&a.value));

    let mut selected = Vec::new();
    let mut accumulated = 0u64;

    for note in unspent {
        accumulated = accumulated.checked_add(note.value).ok_or("Selected input value overflow")?;
        selected.push(note);
        if accumulated >= needed {
            break;
        }
        if selected.len() >= max_slots {
            return Err("Cannot fund transaction: Exceeds maximum input slots for tier");
        }
    }

    if accumulated < needed {
        return Err("Insufficient spendable balance in wallet");
    }

    let change = accumulated - needed;
    Ok((selected, change))
}

/// Builds, signs, and executes a multi-recipient tiered transaction with automatic change and receipts.
pub fn build_tiered_transfer<R: CryptoRng + Rng>(
    account: &WalletAccount,
    wallet_state: &mut WalletState,
    store: &WormholeStore,
    recipients: &[(MayoAddress, u64, [u8; 64])],
    fee: u64,
    rng: &mut R,
) -> Result<(TieredTransaction, Vec<PaymentReceipt>), &'static str> {
    if recipients.is_empty() {
        return Err("At least one recipient required");
    }

    // 1. Choose tier based on number of recipients
    let tier = if recipients.len() <= 1 {
        TransactionTier::Standard2x2 // 2 in / 2 out
    } else {
        TransactionTier::Batch4x8 // 4 in / 8 out
    };

    let total_send = recipients.iter().try_fold(0u64, |sum, (_, value, _)| {
        sum.checked_add(*value).ok_or("Recipient total overflow")
    })?;

    // 2. Validate the wallet's cryptographic note identities before
    // selection. This catches duplicate commitments even if corrupt entries
    // claim different Merkle leaf indices.
    let mut seen_commitments = std::collections::HashSet::with_capacity(wallet_state.notes.len());
    let mut seen_nullifiers = std::collections::HashSet::with_capacity(wallet_state.notes.len());
    for tracked in wallet_state.notes.iter().filter(|note| !note.is_spent) {
        let (note, secret) = tracked.to_note(account.address())?;
        if !seen_commitments.insert(note.commitment()) {
            return Err("Duplicate wallet note commitment");
        }
        if !seen_nullifiers.insert(note.derive_nullifier(&secret)) {
            return Err("Duplicate wallet note nullifier");
        }
    }

    // Coin selection
    let (selected_notes, change) = select_coins(
        &wallet_state.notes,
        total_send,
        fee,
        tier.input_slots(),
    )?;

    // 3. Fetch anchor and Merkle proofs for selected notes
    let mut anchor: Option<[u8; 32]> = None;
    let mut real_inputs = Vec::with_capacity(selected_notes.len());
    let mut spent_leaf_indices = Vec::new();

    for tracked in &selected_notes {
        let (note, secret) = tracked.to_note(account.address())?;
        let nullifier = note.derive_nullifier(&secret);
        if store
            .is_nullifier_spent(&nullifier)
            .map_err(|_| "Failed to check input note spend status")?
        {
            return Err("Selected input note is already spent");
        }
        let (proof, proof_anchor) = store
            .get_merkle_proof_with_root(tracked.leaf_index)
            .map_err(|_| "Failed to fetch Merkle proof and anchor for input note")?;
        if proof.leaf_index != tracked.leaf_index
            || !proof.verify(&note.commitment(), &proof_anchor)
        {
            return Err("Stored Merkle proof does not match selected input note");
        }
        if let Some(expected_anchor) = anchor {
            if proof_anchor != expected_anchor {
                return Err("Merkle proofs were read from different state snapshots");
            }
        } else {
            anchor = Some(proof_anchor);
        }

        spent_leaf_indices.push(tracked.leaf_index);
        real_inputs.push((note, secret, proof));
    }

    let anchor = anchor.ok_or("No Merkle anchor available for selected inputs")?;

    // 4. Form outputs: recipients + automatic change note back to sender
    let mut real_outputs = Vec::new();
    let mut receipts_data = Vec::new();

    for (addr, val, memo) in recipients {
        let mut blinding = [0u8; 32];
        rng.fill(&mut blinding);
        let note = Note::new(*addr, *val, blinding);
        receipts_data.push((*addr, *val, blinding, *memo));
        real_outputs.push((note, *memo));
    }

    let mut change_tracked = None;
    if change > 0 {
        let mut change_blinding = [0u8; 32];
        rng.fill(&mut change_blinding);
        let change_note = Note::new(account.address(), change, change_blinding);
        let change_secret = account.derive_spending_secret(wallet_state.notes.len() as u64);

        change_tracked = Some((change, change_blinding, change_secret));
        real_outputs.push((change_note, [0u8; 64]));
    }

    // 5. Create and sign tiered transaction
    let tx = TieredTransaction::create(
        tier,
        &account.keypair,
        real_inputs,
        real_outputs,
        anchor,
        fee,
        rng,
    )?;

    // 6. Preflight integrity verification
    tx.verify_integrity()?;

    let tx_hash = tx.public_inputs.signing_digest();

    // 7. Generate payment receipts for each recipient
    let mut receipts = Vec::with_capacity(receipts_data.len());
    for (addr, val, blinding, memo) in receipts_data {
        receipts.push(PaymentReceipt::create(tx_hash, addr, val, blinding, memo));
    }

    // Building a transaction is not confirmation that it was admitted to the
    // mempool or included in a block. Keep wallet notes untouched here:
    // marking inputs spent or adding provisional change would strand funds if
    // broadcast/admission fails. Wallet sync applies spend state from canonical
    // nullifiers after block inclusion.

    Ok((tx, receipts))
}

#[cfg(test)]
mod tests {
    use super::*;
    use mayo_core::MayoKeyPair;
    use onuros_node::{Block, BlockHeader};
    use onuros_protocol::WormholePublicInputs;

    #[test]
    fn coin_selection_rejects_duplicate_leaf_indices() {
        let first = TrackedNote::new(100, [0x01; 32], [0x02; 32], 5);
        let duplicate = TrackedNote::new(200, [0x03; 32], [0x04; 32], 5);
        assert!(matches!(
            select_coins(&[first, duplicate], 1, 0, 2),
            Err("Duplicate wallet input leaf index")
        ));
    }

    #[test]
    fn multi_transfer_rejects_duplicate_commitments_with_different_leaf_indices() {
        let mut rng = rand::rng();
        let account = WalletAccount::from_seed(crate::vault::MasterSeed::from_bytes([0x73; 32]))
            .expect("account");
        let recipient = MayoKeyPair::generate(&mut rng).expect("recipient");
        let store = WormholeStore::open_ephemeral().expect("store");
        let mut wallet_state = WalletState::new();
        wallet_state.add_note(TrackedNote::new(500, [0x15; 32], [0x25; 32], 1));
        wallet_state.add_note(TrackedNote::new(500, [0x15; 32], [0x26; 32], 2));

        let result = build_tiered_transfer(
            &account,
            &mut wallet_state,
            &store,
            &[(recipient.public_key.address(), 100, [0u8; 64])],
            MINIMUM_TX_FEE,
            &mut rng,
        );

        assert!(matches!(result, Err("Duplicate wallet note commitment")));
    }

    #[test]
    fn coin_selection_rejects_zero_input_capacity() {
        let note = TrackedNote::new(100, [0x01; 32], [0x02; 32], 0);
        assert!(matches!(
            select_coins(&[note], 1, 0, 0),
            Err("Maximum input slots must be greater than zero")
        ));
    }

    #[test]
    fn test_multi_transfer_with_coin_selection_and_change() {
        let mut rng = rand::rng();
        let store = WormholeStore::open_ephemeral().expect("store");

        let account = WalletAccount::from_seed(crate::vault::MasterSeed::from_bytes([0x88; 32])).expect("account");
        let my_addr = account.address();
        let recip1 = MayoKeyPair::generate(&mut rng).expect("recip 1");
        let recip2 = MayoKeyPair::generate(&mut rng).expect("recip 2");

        // Seed wallet with two notes: 300,000 and 400,000 (total: 700,000)
        let note1 = Note::new(my_addr, 300_000, [0x01; 32]);
        let note2 = Note::new(my_addr, 400_000, [0x02; 32]);

        let block = Block {
            header: BlockHeader {
                previous_hash: [0; 32],
                height: 1,
                timestamp: 1000,
                state_root: [0; 32],
                transactions_count: 2,
                aggregate_proof_hash: [0; 32],
                coinbase_commitment: [0; 32],
                target_bits: 0x1f07ffff,
                nonce: 0,
            },
            public_inputs: vec![
                WormholePublicInputs {
                    anchor: [0; 32],
                    nullifier: [0x10; 32],
                    output_commitment: note1.commitment(),
                    fee: 0,
                    flags: 0,
                },
                WormholePublicInputs {
                    anchor: [0; 32],
                    nullifier: [0x20; 32],
                    output_commitment: note2.commitment(),
                    fee: 0,
                    flags: 0,
                },
            ],
            aggregate_proof: vec![0],
        };
        store.commit_block(&block).expect("commit block");

        let mut wallet_state = WalletState::new();
        wallet_state.add_note(TrackedNote::new(300_000, [0x01; 32], [0x11; 32], 0));
        wallet_state.add_note(TrackedNote::new(400_000, [0x02; 32], [0x22; 32], 1));

        // Multi-recipient payout: 25,000 to Recip1, 20,000 to Recip2, protocol-minimum fee.
        let recipients = vec![
            (recip1.public_key.address(), 25_000, [0u8; 64]),
            (recip2.public_key.address(), 20_000, [0u8; 64]),
        ];

        let (tx, receipts) = build_tiered_transfer(
            &account,
            &mut wallet_state,
            &store,
            &recipients,
            MINIMUM_TX_FEE,
            &mut rng,
        )
        .expect("build tiered transfer");

        assert_eq!(tx.public_inputs.tier, TransactionTier::Batch4x8);
        assert_eq!(receipts.len(), 2);
        assert!(tx.verify_integrity().is_ok());

        // Construction alone must not mutate confirmed wallet balance. Inputs
        // remain available until canonical chain sync observes their nullifiers.
        assert_eq!(wallet_state.spendable_balance(), 700_000);
        assert!(wallet_state.notes.iter().all(|note| !note.is_spent));
    }
}

