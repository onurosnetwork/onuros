//! Note Synchronization & Balance Tracking against Storage

use serde::{Deserialize, Serialize};
use onuros_protocol::Note;
use onuros_storage::{StorageError, WormholeStore};
use zeroize::{Zeroize, Zeroizing};

/// An owned note tracked by the local wallet.
#[derive(Clone, Serialize, Deserialize)]
pub struct TrackedNote {
    pub value: u64,
    pub blinding_hex: String,
    pub spending_secret_hex: String,
    pub leaf_index: u64,
    pub is_spent: bool,
    /// Whether this note commitment is present in the current canonical state tree.
    #[serde(default = "default_confirmed")]
    pub is_confirmed: bool,
    /// Transaction digest reserving this note locally until confirmation or rejection.
    #[serde(default)]
    pub pending_tx_hash_hex: String,
}

fn default_confirmed() -> bool { true }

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
            is_confirmed: true,
            pending_tx_hash_hex: String::new(),
        }
    }

    pub fn to_note(&self, owner: mayo_core::MayoAddress) -> Result<(Note, [u8; 32]), &'static str> {
        // Decode directly into fixed-size buffers. Avoid heap-allocated Vec copies
        // of note openings and spending secrets that would otherwise be dropped
        // without being wiped.
        let mut blinding = [0u8; 32];
        if hex::decode_to_slice(&self.blinding_hex, &mut blinding).is_err() {
            blinding.zeroize();
            return Err("Invalid blinding encoding or length");
        }

        let mut secret = [0u8; 32];
        if hex::decode_to_slice(&self.spending_secret_hex, &mut secret).is_err() {
            blinding.zeroize();
            secret.zeroize();
            return Err("Invalid spending-secret encoding or length");
        }

        let note = Note::new(owner, self.value, blinding);
        blinding.zeroize();
        Ok((note, secret))
    }
}

/// A change output awaiting canonical block inclusion.
#[derive(Clone, Serialize, Deserialize)]
pub struct PendingChange {
    pub tx_hash_hex: String,
    pub value: u64,
    pub blinding_hex: String,
    pub spending_secret_hex: String,
    pub commitment_hex: String,
}

/// In-memory wallet balance and note state.
#[derive(Default, Clone, Serialize, Deserialize)]
pub struct WalletState {
    pub notes: Vec<TrackedNote>,
    #[serde(default)]
    pub pending_changes: Vec<PendingChange>,
}

impl WalletState {
    pub fn new() -> Self {
        Self { notes: Vec::new(), pending_changes: Vec::new() }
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
            let secret = Zeroizing::new(secret);
            let commitment = note.commitment();
            let indexed_commitment = store.get_note_commitment(tracked.leaf_index)?;
            let canonical_leaf_index = if indexed_commitment == Some(commitment) {
                Some(tracked.leaf_index)
            } else {
                store.get_leaf_index_by_commitment(&commitment)?
            };

            if let Some(leaf_index) = canonical_leaf_index {
                let nullifier = note.derive_nullifier(&*secret);
                let is_spent = store.is_nullifier_spent(&nullifier)?;
                spend_status.push((is_spent, true, leaf_index));
                if !is_spent && tracked.pending_tx_hash_hex.is_empty() {
                    total_spendable = total_spendable
                        .checked_add(tracked.value)
                        .ok_or(StorageError::InconsistentState("Wallet spendable balance overflow"))?;
                }
            } else {
                // A reorg may remove a previously tracked output. Keep the record
                // for possible recovery, but never expose it as spendable.
                spend_status.push((false, false, tracked.leaf_index));
            }
        }

        // Promote change outputs only after their exact commitment is present in
        // canonical storage. Never guess a leaf index from the current note count.
        let mut remaining_changes = Vec::new();
        let mut confirmed_changes = Vec::new();
        for pending in &self.pending_changes {
            let blinding_bytes = hex::decode(&pending.blinding_hex)
                .map_err(|_| StorageError::InconsistentState("Invalid pending change blinding"))?;
            let secret_bytes = hex::decode(&pending.spending_secret_hex)
                .map_err(|_| StorageError::InconsistentState("Invalid pending change secret"))?;
            if blinding_bytes.len() != 32 || secret_bytes.len() != 32 {
                return Err(StorageError::InconsistentState("Invalid pending change key length"));
            }
            let mut blinding = [0u8; 32];
            blinding.copy_from_slice(&blinding_bytes);
            let mut secret = [0u8; 32];
            secret.copy_from_slice(&secret_bytes);
            let secret = Zeroizing::new(secret);
            let note = Note::new(owner, pending.value, blinding);
            let commitment = note.commitment();
            if hex::encode(commitment) != pending.commitment_hex {
                return Err(StorageError::InconsistentState("Pending change commitment mismatch"));
            }

            if let Some(leaf_index) = store.get_leaf_index_by_commitment(&commitment)? {
                let nullifier = note.derive_nullifier(&*secret);
                let is_spent = store.is_nullifier_spent(&nullifier)?;
                if !is_spent {
                    total_spendable = total_spendable
                        .checked_add(pending.value)
                        .ok_or(StorageError::InconsistentState("Wallet spendable balance overflow"))?;
                }
                let mut tracked = TrackedNote::new(pending.value, blinding, *secret, leaf_index);
                tracked.is_spent = is_spent;
                confirmed_changes.push(tracked);
            } else {
                remaining_changes.push(pending.clone());
            }
        }

        for (tracked, (is_spent, is_confirmed, leaf_index)) in self.notes.iter_mut().zip(spend_status) {
            tracked.is_spent = is_spent;
            tracked.is_confirmed = is_confirmed;
            tracked.leaf_index = leaf_index;
            // Canonical confirmation supersedes the local pending reservation.
            if is_spent {
                tracked.pending_tx_hash_hex.clear();
            }
        }

        self.notes.extend(confirmed_changes);
        self.pending_changes = remaining_changes;
        Ok(total_spendable)
    }

    /// Computes spendable balance without a database query.
    pub fn spendable_balance(&self) -> u64 {
        self.notes
            .iter()
            .filter(|n| n.is_confirmed && !n.is_spent && n.pending_tx_hash_hex.is_empty())
            .map(|n| n.value)
            .fold(0u64, u64::saturating_add)
    }

    /// Selects an unspent note capable of funding `amount + fee`.
    pub fn select_note(&self) -> Option<&TrackedNote> {
        self.notes.iter().find(|n| n.is_confirmed && !n.is_spent && n.pending_tx_hash_hex.is_empty())
    }

    /// Releases local note reservations only when the caller has established that
    /// the corresponding transaction was rejected or permanently abandoned.
    pub fn clear_pending_transaction(&mut self, tx_hash: &[u8; 32]) {
        let expected = hex::encode(tx_hash);
        for note in &mut self.notes {
            if note.pending_tx_hash_hex == expected {
                note.pending_tx_hash_hex.clear();
            }
        }
        self.pending_changes.retain(|change| change.tx_hash_hex != expected);
    }
}



#[cfg(test)]
mod tests {
    use super::*;
    use onuros_node::{Block, BlockHeader};
    use onuros_protocol::WormholePublicInputs;

    fn owner() -> mayo_core::MayoAddress {
        mayo_core::MayoAddress([7; 32])
    }

    fn seed_notes(store: &WormholeStore, notes: &[(u64, [u8; 32])]) {
        let public_inputs = notes.iter().enumerate().map(|(index, (value, blinding))| {
            WormholePublicInputs {
                anchor: [0; 32],
                nullifier: [index as u8 + 1; 32],
                output_commitment: Note::new(owner(), *value, *blinding).commitment(),
                fee: 0,
                flags: 0,
            }
        }).collect::<Vec<_>>();
        let mut block = Block {
            header: BlockHeader {
                previous_hash: [0; 32],
                height: 1,
                timestamp: 1,
                state_root: [0; 32],
                transactions_count: public_inputs.len() as u32,
                aggregate_proof_hash: [0; 32],
                coinbase_commitment: [0; 32],
                target_bits: 0x1f07ffff,
                nonce: 0,
            },
            public_inputs,
            aggregate_proof: vec![0],
        };
        block.header.state_root = store.preview_state_root(&block.public_inputs, &block.header.coinbase_commitment).expect("preview post-block state root");
        store.commit_block(&block).expect("seed canonical notes");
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
        assert!(wallet.notes[0].is_confirmed);
        assert!(!wallet.notes[1].is_spent);
    }

    #[test]
    fn balance_overflow_does_not_partially_update_spend_status() {
        let store = WormholeStore::open_ephemeral().expect("store");
        seed_notes(&store, &[(u64::MAX, [1; 32]), (1, [3; 32])]);
        let mut wallet = WalletState::new();
        wallet.add_note(TrackedNote::new(u64::MAX, [1; 32], [2; 32], 0));
        wallet.add_note(TrackedNote::new(1, [3; 32], [4; 32], 1));

        assert!(wallet.sync_with_store(&store, owner()).is_err());
        assert!(!wallet.notes[0].is_spent);
        assert!(!wallet.notes[1].is_spent);
    }

    #[test]
    fn pending_note_is_not_spendable_until_confirmed_or_released() {
        let mut wallet = WalletState::new();
        let mut note = TrackedNote::new(25, [1; 32], [2; 32], 0);
        note.pending_tx_hash_hex = hex::encode([9; 32]);
        wallet.add_note(note);
        assert_eq!(wallet.spendable_balance(), 0);
        assert!(wallet.select_note().is_none());
        wallet.clear_pending_transaction(&[9; 32]);
        assert_eq!(wallet.spendable_balance(), 25);
        assert!(wallet.select_note().is_some());
    }

    #[test]
    fn sync_reactivates_note_when_canonical_store_says_unspent() {
        let store = WormholeStore::open_ephemeral().expect("store");
        seed_notes(&store, &[(25, [1; 32])]);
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
