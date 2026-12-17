//! Coin Selection & Multi-Recipient Tiered Transaction Builder

use crate::account::WalletAccount;
use crate::receipt::PaymentReceipt;
use crate::sync::{PendingChange, TrackedNote, WalletState};
use mayo_core::MayoAddress;
use rand::{CryptoRng, Rng, RngExt};
use onuros_protocol::{
    Note, TieredTransaction, TransactionTier, WormholePublicInputs,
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
        return Err("Transaction tier does not allow any inputs");
    }

    let mut unspent: Vec<_> = notes
        .iter()
        .filter(|n| n.is_confirmed && !n.is_spent && n.pending_tx_hash_hex.is_empty() && n.value > 0)
        .cloned()
        .collect();
    // Sort descending by note value to minimize number of inputs.
    unspent.sort_by_key(|note| std::cmp::Reverse(note.value));

    let mut selected = Vec::new();
    let mut seen_leaf_indices = std::collections::HashSet::new();
    let mut remaining = needed;

    for note in unspent {
        if !seen_leaf_indices.insert(note.leaf_index) {
            return Err("Duplicate tracked note leaf index");
        }

        // Compare against the remaining amount before adding. This avoids a u64
        // overflow when the mathematical input sum exceeds u64::MAX even though
        // the requested amount is already fully funded by the current note.
        if note.value >= remaining {
            let change = note.value - remaining;
            selected.push(note);
            return Ok((selected, change));
        }

        remaining -= note.value;
        selected.push(note);
        if selected.len() >= max_slots {
            return Err("Cannot fund transaction: Exceeds maximum input slots for tier");
        }
    }

    Err("Insufficient spendable balance in wallet")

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

    let total_send = recipients.iter().try_fold(0u64, |total, (_, value, _)| total.checked_add(*value).ok_or("Recipient total overflow"))?;

    // 2. Coin selection
    let (selected_notes, change) = select_coins(
        &wallet_state.notes,
        total_send,
        fee,
        tier.input_slots(),
    )?;

    // 3. Fetch anchor and Merkle proofs for selected notes
    let anchor = store
        .get_state_root()
        .map_err(|_| "Failed to query state root")?;

    let mut real_inputs = Vec::with_capacity(selected_notes.len());
    let mut spent_leaf_indices = Vec::new();

    for tracked in &selected_notes {
        let (note, secret) = tracked.to_note(account.address())?;
        let nullifier = note.derive_nullifier(&secret);
        if store.is_nullifier_spent(&nullifier)
            .map_err(|_| "Failed to check input note spend status")?
        {
            return Err("Selected input note is already spent in canonical storage");
        }

        let proof = store
            .get_merkle_proof(tracked.leaf_index)
            .map_err(|_| "Failed to fetch Merkle proof for input note")?;
        if !proof.verify(&note.commitment(), &anchor) {
            return Err("Input note Merkle proof does not match the selected note and anchor");
        }

        spent_leaf_indices.push(tracked.leaf_index);
        real_inputs.push((note, secret, proof));
    }

    // 4. Form outputs: recipients + automatic change note back to sender
    let mut real_outputs = Vec::new();
    let mut receipts_data = Vec::new();

    for (addr, val, memo) in recipients {
        let mut blinding = [0u8; 32];
        rng.fill(&mut blinding);
        let note = Note::new(*addr, *val, blinding);
        receipts_data.push((*addr, *val, blinding));
        real_outputs.push((note, *memo));
    }

    let mut pending_change_data = None;
    if change > 0 {
        // Derive a fresh note key from a random nonce, not the wallet note count.
        let change_nonce = rng.random::<u64>();
        let change_blinding = account.derive_blinding(change_nonce);
        let change_secret = account.derive_spending_secret(change_nonce);
        let change_note = Note::new(account.address(), change, change_blinding);
        pending_change_data = Some((change, change_blinding, change_secret, change_note.commitment()));
        // Its canonical leaf index is unknown until block inclusion.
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
    // Keep the transaction digest for local pending-input reservation.
    let tx_hash = tx.public_inputs.signing_digest();

    // A tiered transaction expands to canonical public action rows in the
    // block: each row pairs one real nullifier with one real output commitment,
    // using zero markers for exhausted sides. Receipts must bind to the exact
    // row digest that the chain stores, not the off-chain tiered statement hash.
    let real_nullifiers: Vec<[u8; 32]> = tx.input_slots.iter()
        .enumerate()
        .filter(|(_, slot)| !slot.is_dummy)
        .map(|(index, _)| tx.public_inputs.nullifiers[index])
        .collect();
    let real_commitments: Vec<[u8; 32]> = tx.output_slots.iter()
        .enumerate()
        .filter(|(_, slot)| !slot.is_dummy)
        .map(|(index, _)| tx.public_inputs.output_commitments[index])
        .collect();

    // 7. Generate receipts bound to each recipient's canonical public action row.
    let mut receipts = Vec::with_capacity(receipts_data.len());
    for (index, (addr, val, blinding)) in receipts_data.into_iter().enumerate() {
        let action = WormholePublicInputs {
            anchor,
            nullifier: real_nullifiers.get(index).copied().unwrap_or([0u8; 32]),
            output_commitment: real_commitments.get(index).copied().unwrap_or([0u8; 32]),
            fee: if index == 0 { fee } else { 0 },
            flags: 0,
        };
        receipts.push(PaymentReceipt::create(
            action.signing_digest(),
            addr,
            val,
            blinding,
        ));
    }

    // 8. Reserve inputs locally without treating them as canonically spent.
    // The reservation prevents duplicate construction while this transaction is pending.
    let pending_hash = hex::encode(tx_hash);
    for note in &mut wallet_state.notes {
        if spent_leaf_indices.contains(&note.leaf_index) {
            note.pending_tx_hash_hex = pending_hash.clone();
        }
    }

    // Persist exact change note material; sync promotes it only after the same
    // commitment is found in canonical storage and its real leaf index is known.
    if let Some((value, blinding, spending_secret, commitment)) = pending_change_data {
        wallet_state.pending_changes.push(PendingChange {
            tx_hash_hex: pending_hash,
            value,
            blinding_hex: hex::encode(blinding),
            spending_secret_hex: hex::encode(spending_secret),
            commitment_hex: hex::encode(commitment),
        });
    }

    Ok((tx, receipts))
}

#[cfg(test)]
mod tests {
    use super::*;
    use mayo_core::MayoKeyPair;
    use onuros_node::{Block, BlockHeader};
    use onuros_protocol::{WormholePublicInputs, MINIMUM_TX_FEE};

    #[test]
    fn coin_selection_handles_sum_above_u64_when_target_is_funded() {
        let notes = vec![
            TrackedNote::new(u64::MAX - 10, [1; 32], [2; 32], 0),
            TrackedNote::new(20, [3; 32], [4; 32], 1),
        ];
        let (selected, change) = select_coins(&notes, u64::MAX, 0, 2).expect("funded selection");
        assert_eq!(selected.len(), 2);
        assert_eq!(change, 10);
    }

    #[test]
    fn coin_selection_rejects_duplicate_leaf_indices() {
        let notes = vec![
            TrackedNote::new(60, [1; 32], [2; 32], 7),
            TrackedNote::new(60, [3; 32], [4; 32], 7),
        ];
        assert_eq!(select_coins(&notes, 100, 0, 2).err().expect("duplicate must be rejected"), "Duplicate tracked note leaf index");
    }

    #[test]
    fn test_multi_transfer_with_coin_selection_and_change() {
        let mut rng = rand::rng();
        let store = WormholeStore::open_ephemeral().expect("store");

        let account = WalletAccount::from_seed(crate::vault::MasterSeed::from_bytes([0x88; 32])).expect("account");
        let my_addr = account.address();
        let recip1 = MayoKeyPair::generate(&mut rng).expect("recip 1");
        let recip2 = MayoKeyPair::generate(&mut rng).expect("recip 2");

        // Seed wallet with two notes: 100,000 each (total: 200,000)
        let note1 = Note::new(my_addr, 100_000, [0x01; 32]);
        let note2 = Note::new(my_addr, 100_000, [0x02; 32]);

        let mut block = Block {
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
        block.header.state_root = store.preview_state_root(&block.public_inputs, &block.header.coinbase_commitment).expect("preview post-block state root");
        store.commit_block(&block).expect("commit block");

        let mut wallet_state = WalletState::new();
        wallet_state.add_note(TrackedNote::new(100_000, [0x01; 32], [0x11; 32], 0));
        wallet_state.add_note(TrackedNote::new(100_000, [0x02; 32], [0x22; 32], 1));

        // Multi-recipient payout: 25,000 to Recip1, 20,000 to Recip2, 100,000 minimum fee (145,000 total from 200,000)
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

        // Inputs are reserved until canonical confirmation; change is not tracked
        // with a guessed leaf index before block inclusion.
        assert_eq!(wallet_state.notes.len(), 2);
        assert_eq!(wallet_state.pending_changes.len(), 1);
        assert_eq!(wallet_state.spendable_balance(), 0);
        assert!(wallet_state.notes.iter().all(|n| n.pending_tx_hash_hex == hex::encode(tx.public_inputs.signing_digest())));
    }
}

