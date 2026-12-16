//! Shielded Wormhole Transfer Construction & Signing

use crate::account::WalletAccount;
use crate::sync::WalletState;
use mayo_core::MayoAddress;
use rand::{CryptoRng, Rng, RngExt};
use onuros_protocol::{Note, WormholeTransaction};
use onuros_storage::WormholeStore;

/// Constructs, funds, and signs a shielded Wormhole transfer.
pub fn create_transfer<R: CryptoRng + Rng>(
    account: &WalletAccount,
    wallet_state: &mut WalletState,
    store: &WormholeStore,
    recipient: MayoAddress,
    amount: u64,
    fee: u64,
    rng: &mut R,
) -> Result<WormholeTransaction, &'static str> {
    // 1. Total cost check
    let required = amount.checked_add(fee).ok_or("Amount + fee overflow")?;

    // 2. Select funding note
    let tracked = wallet_state
        .notes
        .iter()
        .find(|n| n.is_confirmed && !n.is_spent && n.pending_tx_hash_hex.is_empty() && n.value >= required)
        .ok_or("No unspent note with sufficient balance found")?;

    let selected_leaf_index = tracked.leaf_index;
    let (input_note, spending_secret) = tracked.to_note(account.address())?;
    let nullifier = input_note.derive_nullifier(&spending_secret);
    if store
        .is_nullifier_spent(&nullifier)
        .map_err(|_| "Failed to check input note spend status")?
    {
        return Err("Selected input note is already spent in canonical storage");
    }

    // 3. Fetch state anchor and Merkle membership proof from persistent storage
    let anchor = store
        .get_state_root()
        .map_err(|_| "Failed to query state root from storage")?;
    let merkle_proof = store
        .get_merkle_proof(tracked.leaf_index)
        .map_err(|_| "Failed to fetch Merkle proof from storage")?;
    if !merkle_proof.verify(&input_note.commitment(), &anchor) {
        return Err("Input note Merkle proof does not match the selected note and anchor");
    }

    // 4. Form output note for recipient
    let mut out_blinding = [0u8; 32];
    rng.fill(&mut out_blinding);
    let output_note = Note::new(recipient, amount, out_blinding);

    // 5. Build and sign transaction with account's MAYO-3 keypair
    let tx = WormholeTransaction::create(
        &account.keypair,
        spending_secret,
        input_note,
        merkle_proof,
        anchor,
        output_note,
        fee,
        rng,
    )?;

    // 6. Preflight integrity verification
    tx.verify_integrity()?;

    // Reserve the selected input locally so a second transfer cannot be built
    // from the same note before canonical confirmation or explicit rejection.
    let pending_hash = hex::encode(tx.public_inputs.signing_digest());
    let mut matches = wallet_state.notes.iter_mut()
        .filter(|note| note.leaf_index == selected_leaf_index);
    let note = matches.next().ok_or("Selected wallet note disappeared during transfer construction")?;
    if matches.next().is_some() {
        return Err("Duplicate tracked note leaf index");
    }
    note.pending_tx_hash_hex = pending_hash;

    Ok(tx)
}
