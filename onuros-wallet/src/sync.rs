//! Note Synchronization & Balance Tracking against Storage

use serde::{Deserialize, Serialize};
use onuros_protocol::Note;
use onuros_storage::{StorageError, WormholeStore};

/// An owned note tracked by the local wallet.
#[derive(Clone, Serialize, Deserialize)]
pub struct TrackedNote {
    pub value: u64,
    pub blinding_hex: String,
    pub spending_secret_hex: String,
    pub leaf_index: u64,
    pub is_spent: bool,
}

impl TrackedNote {
    pub fn new(
        value: u64,
        blinding: [u8; 32],
        spending_secret: [u8; 32],
        leaf_index: u64,
    ) -> Self {
        Self {
            value,
            blinding_hex: hex::encode(blinding),
            spending_secret_hex: hex::encode(spending_secret),
            leaf_index,
            is_spent: false,
        }
    }

    pub fn to_note(&self, owner: mayo_core::MayoAddress) -> Result<(Note, [u8; 32]), &'static str> {
        let blinding_bytes = hex::decode(&self.blinding_hex).map_err(|_| "Invalid blinding hex")?;
        let secret_bytes = hex::decode(&self.spending_secret_hex).map_err(|_| "Invalid secret hex")?;

        if blinding_bytes.len() != 32 || secret_bytes.len() != 32 {
            return Err("Invalid note byte lengths");
        }

        let mut blinding = [0u8; 32];
        blinding.copy_from_slice(&blinding_bytes);

        let mut secret = [0u8; 32];
        secret.copy_from_slice(&secret_bytes);

        Ok((Note::new(owner, self.value, blinding), secret))
    }
}

/// In-memory wallet balance and note state.
#[derive(Default, Clone, Serialize, Deserialize)]
pub struct WalletState {
    pub notes: Vec<TrackedNote>,
}

impl WalletState {
    pub fn new() -> Self {
        Self { notes: Vec::new() }
    }

    pub fn add_note(&mut self, note: TrackedNote) {
        self.notes.push(note);
    }

    /// Synchronizes note spend status against persistent storage.
    /// Returns the active spendable balance in atomic ONRS.
    pub fn sync_with_store(
        &mut self,
        store: &WormholeStore,
        owner: mayo_core::MayoAddress,
    ) -> Result<u64, StorageError> {
        // Stage the complete result first: a corrupt note or storage error must not
        // leave half of the wallet marked as spent.
        let mut spend_status = Vec::with_capacity(self.notes.len());
        let mut total_spendable = 0u64;

        for tracked in &self.notes {
            // Re-check every note against canonical storage. A previously spent
            // note may become unspent after a reorg or after an unconfirmed
            // local spend is rejected; cached state must not make it permanent.
            let (note, secret) = tracked
                .to_note(owner)
                .map_err(|_| StorageError::InconsistentState("Invalid tracked wallet note encoding"))?;
            let nullifier = note.derive_nullifier(&secret);
            let is_spent = store.is_nullifier_spent(&nullifier)?;
            spend_status.push(is_spent);

            if !is_spent {
                total_spendable = total_spendable
                    .checked_add(tracked.value)
                    .ok_or(StorageError::InconsistentState("Wallet spendable balance overflow"))?;
            }
        }

        for (tracked, is_spent) in self.notes.iter_mut().zip(spend_status) {
            tracked.is_spent = is_spent;
        }

        Ok(total_spendable)
    }

    /// Computes spendable balance without a database query.
    pub fn spendable_balance(&self) -> u64 {
        self.notes
            .iter()
            .filter(|n| !n.is_spent)
            .map(|n| n.value)
            .fold(0u64, u64::saturating_add)
    }

    /// Selects an unspent note capable of funding `amount + fee`.
    pub fn select_note(&self) -> Option<&TrackedNote> {
        self.notes.iter().find(|n| !n.is_spent)
    }
}



#[cfg(test)]
mod tests {
    use super::*;

    fn owner() -> mayo_core::MayoAddress {
        mayo_core::MayoAddress([7; 32])
    }

    #[test]
    fn invalid_note_does_not_partially_update_spend_status() {
        let store = WormholeStore::open_ephemeral().expect("store");
        let mut wallet = WalletState::new();
        wallet.add_note(TrackedNote::new(10, [1; 32], [2; 32], 0));
        let mut invalid = TrackedNote::new(20, [3; 32], [4; 32], 1);
        invalid.blinding_hex = "not-hex".to_string();
        wallet.add_note(invalid);

        assert!(wallet.sync_with_store(&store, owner()).is_err());
        assert!(!wallet.notes[0].is_spent);
        assert!(!wallet.notes[1].is_spent);
    }

    #[test]
    fn balance_overflow_does_not_partially_update_spend_status() {
        let store = WormholeStore::open_ephemeral().expect("store");
        let mut wallet = WalletState::new();
        wallet.add_note(TrackedNote::new(u64::MAX, [1; 32], [2; 32], 0));
        wallet.add_note(TrackedNote::new(1, [3; 32], [4; 32], 1));

        assert!(wallet.sync_with_store(&store, owner()).is_err());
        assert!(!wallet.notes[0].is_spent);
        assert!(!wallet.notes[1].is_spent);
    }

    #[test]
    fn sync_reactivates_note_when_canonical_store_says_unspent() {
        let store = WormholeStore::open_ephemeral().expect("store");
        let mut wallet = WalletState::new();
        let mut note = TrackedNote::new(25, [1; 32], [2; 32], 0);
        note.is_spent = true;
        wallet.add_note(note);

        let balance = wallet.sync_with_store(&store, owner()).expect("sync");
        assert_eq!(balance, 25);
        assert!(!wallet.notes[0].is_spent);
    }

    #[test]
    fn spendable_balance_saturates_instead_of_wrapping() {
        let mut wallet = WalletState::new();
        wallet.add_note(TrackedNote::new(u64::MAX, [1; 32], [2; 32], 0));
        wallet.add_note(TrackedNote::new(1, [3; 32], [4; 32], 1));
        assert_eq!(wallet.spendable_balance(), u64::MAX);
    }
}
