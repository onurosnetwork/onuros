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
    wallet_state: &WalletState,
    store: &WormholeStore,
    recipient: MayoAddress,
    amount: u64,
    fee: u64,
    rng: &mut R,
) -> Result<WormholeTransaction, &'static str> {
    // 1. Total cost check
    let required = amount.checked_add(fee).ok_or("Amount + fee overflow")?;

    // 2. This transaction format has one output and no change output.
    // Select an exact-value input so the requested amount and fee conserve
    // value without relying on a later constructor error.
    let tracked = wallet_state
        .notes
        .iter()
        .find(|n| !n.is_spent && n.value == required)
        .ok_or("No unspent note exactly matching amount plus fee")?;

    let (input_note, spending_secret) = tracked.to_note(account.address())?;
    let nullifier = input_note.derive_nullifier(&spending_secret);
    if store
        .is_nullifier_spent(&nullifier)
        .map_err(|_| "Failed to check input note spend status")?
    {
        return Err("Selected input note is already spent");
    }

    // 3. Fetch state anchor and Merkle membership proof from persistent storage
    let anchor = store
        .get_state_root()
        .map_err(|_| "Failed to query state root from storage")?;
    let merkle_proof = store
        .get_merkle_proof(tracked.leaf_index)
        .map_err(|_| "Failed to fetch Merkle proof from storage")?;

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

    Ok(tx)
}

/// Constructs, funds, and signs a Zero-Token Hash-for-Gas shielded transfer.
/// Solves micro-PoW so network fee is paid with compute instead of token deductions.
pub fn create_gasless_transfer<R: CryptoRng + Rng>(
    account: &WalletAccount,
    wallet_state: &WalletState,
    store: &WormholeStore,
    recipient: MayoAddress,
    amount: u64,
    rng: &mut R,
) -> Result<WormholeTransaction, &'static str> {
    // 1. Select an exact-value funding note. This transaction format has
    // one output and no change output, so accepting a larger note would silently
    // transfer the entire remainder rather than the requested amount.
    let required_input = amount
        .checked_add(onuros_protocol::MINIMUM_TX_FEE)
        .ok_or("Amount + fee overflow")?;
    let tracked = wallet_state
        .notes
        .iter()
        .find(|n| !n.is_spent && n.value == required_input)
        .ok_or("No unspent note exactly matching amount plus minimum fee")?;

    let (input_note, spending_secret) = tracked.to_note(account.address())?
    let nullifier = input_note.derive_nullifier(&spending_secret);
    if store
        .is_nullifier_spent(&nullifier)
        .map_err(|_| "Failed to check input note spend status")?
    {
        return Err("Selected input note is already spent");
    };

    // 2. Fetch state anchor and Merkle membership proof from persistent storage
    let anchor = store
        .get_state_root()
        .map_err(|_| "Failed to query state root from storage")?;
    let merkle_proof = store
        .get_merkle_proof(tracked.leaf_index)
        .map_err(|_| "Failed to fetch Merkle proof from storage")?;

    // 3. Form output note for recipient, deducting mandatory network anti-spam fee (0.001 ONRS)
    let fee = onuros_protocol::MINIMUM_TX_FEE;
    if input_note.value <= fee {
        return Err("Insufficient balance: Note value must exceed minimum network fee (0.001 ONRS)");
    }
    let output_val = input_note.value - fee;
    let mut out_blinding = [0u8; 32];
    rng.fill(&mut out_blinding);
    let output_note = Note::new(recipient, output_val, out_blinding);

    // 4. Build and sign transaction with mandatory network fee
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

    // 5. Preflight integrity verification
    tx.verify_integrity()?;

    Ok(tx)
}



#[cfg(test)]
mod gasless_amount_tests {
    use super::*;
    use crate::{sync::TrackedNote, vault::MasterSeed};
    use mayo_core::MayoKeyPair;
    use onuros_storage::WormholeStore;

    #[test]
    fn gasless_transfer_rejects_larger_note_instead_of_sending_extra_value() {
        let mut rng = rand::rng();
        let account = WalletAccount::from_seed(MasterSeed::from_bytes([0x61; 32]))
            .expect("account");
        let recipient = MayoKeyPair::generate(&mut rng).expect("recipient");
        let mut state = WalletState::new();
        let amount = 400_000;
        let required = amount + onuros_protocol::MINIMUM_TX_FEE;
        state.add_note(TrackedNote::new(required + 1, [0x11; 32], [0x22; 32], 0));
        let store = WormholeStore::open_ephemeral().expect("store");

        let result = create_gasless_transfer(
            &account,
            &state,
            &store,
            recipient.public_key.address(),
            amount,
            &mut rng,
        );

        assert!(matches!(
            result,
            Err("No unspent note exactly matching amount plus minimum fee")
        ));
    }

    #[test]
    fn gasless_transfer_rejects_amount_and_fee_overflow() {
        let mut rng = rand::rng();
        let account = WalletAccount::from_seed(MasterSeed::from_bytes([0x62; 32]))
            .expect("account");
        let recipient = MayoKeyPair::generate(&mut rng).expect("recipient");
        let state = WalletState::new();
        let store = WormholeStore::open_ephemeral().expect("store");

        let result = create_gasless_transfer(
            &account,
            &state,
            &store,
            recipient.public_key.address(),
            u64::MAX,
            &mut rng,
        );

        assert!(matches!(result, Err("Amount + fee overflow")));
    }
}
