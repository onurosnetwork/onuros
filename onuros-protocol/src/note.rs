//! Shielded Note Definition & Commitment Derivation

use mayo_core::MayoAddress;
use zeroize::{Zeroize, ZeroizeOnDrop};

/// A shielded note representing private balance in the Wormhole protocol.
#[derive(Clone, PartialEq, Eq, Zeroize, ZeroizeOnDrop)]
pub struct Note {
    pub owner: MayoAddress,
    pub value: u64,
    pub blinding: [u8; 32],
    pub unlock_timestamp: u64,
}

impl core::fmt::Debug for Note {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("Note")
            .field("owner", &self.owner)
            .field("value", &self.value)
            .field("unlock_timestamp", &self.unlock_timestamp)
            .finish()
    }
}

impl Note {
    pub fn new(owner: MayoAddress, value: u64, blinding: [u8; 32]) -> Self {
        Self {
            owner,
            value,
            blinding,
            unlock_timestamp: 0,
        }
    }

    pub fn with_timelock(owner: MayoAddress, value: u64, blinding: [u8; 32], unlock_timestamp: u64) -> Self {
        Self {
            owner,
            value,
            blinding,
            unlock_timestamp,
        }
    }

    /// Computes the 32-byte cryptographic note commitment:
    /// BLAKE3("ONRS_NOTE_COMMITMENT_V1" || owner || value_le || blinding || unlock_timestamp_le)
    pub fn commitment(&self) -> [u8; 32] {
        let mut hasher = blake3::Hasher::new();
        hasher.update(b"ONRS_NOTE_COMMITMENT_V1");
        hasher.update(self.owner.as_bytes());
        hasher.update(&self.value.to_le_bytes());
        hasher.update(&self.blinding);
        hasher.update(&self.unlock_timestamp.to_le_bytes());
        *hasher.finalize().as_bytes()
    }

    /// Derives a stable, note-bound spent nullifier.
    ///
    /// The legacy caller-supplied secret is intentionally ignored: it was not
    /// committed to the note, allowing one note to produce unlimited nullifiers
    /// by varying that argument. The note blinding is already a private,
    /// commitment-bound 256-bit value and therefore supplies the per-note secret.
    /// BLAKE3("ONRS_NOTE_NULLIFIER_V2" || note_blinding || note_commitment)
    pub fn derive_nullifier(&self, _legacy_spending_secret: &[u8; 32]) -> [u8; 32] {
        let commitment = self.commitment();
        let mut hasher = blake3::Hasher::new();
        hasher.update(b"ONRS_NOTE_NULLIFIER_V2");
        hasher.update(&self.blinding);
        hasher.update(&commitment);
        *hasher.finalize().as_bytes()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_note_commitment_and_nullifier() {
        let addr = MayoAddress([0x42; 32]);
        let note = Note::new(addr, 1_000_000, [0x01; 32]);

        let cm1 = note.commitment();
        let cm2 = note.commitment();
        assert_eq!(cm1, cm2);

        let secret = [0x99; 32];
        let nf1 = note.derive_nullifier(&secret);
        let nf2 = note.derive_nullifier(&secret);
        let different_unbound_secret = [0x55; 32];
        let nf3 = note.derive_nullifier(&different_unbound_secret);
        assert_eq!(nf1, nf2);
        assert_eq!(nf1, nf3, "caller-controlled secrets must not create alternate nullifiers");
        assert_ne!(cm1, nf1);
    }
}
