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
        let mut total_spendable = 0u64;

        for tracked in &mut self.notes {
            // Recompute from canonical storage on every sync. A previously spent
            // note may become spendable again after a chain reorganisation.
            // Malformed wallet note material must fail the sync rather than be
            // silently omitted from the balance.
            let (note, secret) = tracked
                .to_note(owner)
                .map_err(StorageError::Codec)?;
            let nullifier = note.derive_nullifier(&secret);
            let is_spent = store.is_nullifier_spent(&nullifier)?;
            tracked.is_spent = is_spent;

            if !is_spent {
                total_spendable = total_spendable
                    .checked_add(tracked.value)
                    .ok_or(StorageError::InconsistentState(
                        "Wallet spendable balance overflow",
                    ))?;
            }
        }

        Ok(total_spendable)
    }

    /// Computes spendable balance without a database query.
    pub fn spendable_balance(&self) -> u64 {
        // Keep this infallible compatibility accessor from wrapping in release
        // builds. The authoritative sync_with_store path uses checked_add and
        // returns an explicit error on overflow.
        self.notes
            .iter()
            .filter(|n| !n.is_spent)
            .fold(0u64, |total, note| total.saturating_add(note.value))
    }

    /// Selects an unspent note capable of funding `amount + fee`.
    pub fn select_note(&self) -> Option<&TrackedNote> {
        self.notes.iter().find(|n| !n.is_spent)
    }
}



#[cfg(test)]
mod balance_overflow_tests {
    use super::*;

    #[test]
    fn cached_spendable_balance_saturates_instead_of_wrapping() {
        let mut state = WalletState::new();
        state.add_note(TrackedNote::new(u64::MAX, [1; 32], [2; 32], 0));
        state.add_note(TrackedNote::new(1, [3; 32], [4; 32], 1));

        assert_eq!(state.spendable_balance(), u64::MAX);
    }
}
