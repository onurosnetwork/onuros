//! Account Key Derivation & Key Separation (SK / IVK / OVK)

use crate::vault::MasterSeed;
use mayo_core::{MayoAddress, MayoKeyPair, MayoPublicKey, MayoSecretKey};
use zeroize::{Zeroize, ZeroizeOnDrop};

/// Incoming Viewing Key (IVK) for scanning unspent incoming notes without spending capability.
#[derive(Clone, Debug, PartialEq, Eq, Zeroize, ZeroizeOnDrop)]
pub struct IncomingViewingKey(pub [u8; 32]);

/// Outgoing Viewing Key (OVK) for auditing outgoing transactions without spending capability.
#[derive(Clone, Debug, PartialEq, Eq, Zeroize, ZeroizeOnDrop)]
pub struct OutgoingViewingKey(pub [u8; 32]);

/// A watch-only wallet account holding only viewing keys and address (zero spending keys in memory).
#[derive(Clone, Debug)]
pub struct WatchOnlyAccount {
    pub address: MayoAddress,
    pub ivk: IncomingViewingKey,
    pub ovk: OutgoingViewingKey,
}

impl WatchOnlyAccount {
    pub fn new(address: MayoAddress, ivk: IncomingViewingKey, ovk: OutgoingViewingKey) -> Self {
        Self { address, ivk, ovk }
    }
}

/// An active in-memory wallet account derived from a master seed with full spending capability.
pub struct WalletAccount {
    pub keypair: MayoKeyPair,
    seed: MasterSeed,
    pub ivk: IncomingViewingKey,
    pub ovk: OutgoingViewingKey,
}

impl WalletAccount {
    /// Derives account keys deterministically from the master seed with strict key separation.
    pub fn from_seed(seed: MasterSeed) -> Result<Self, &'static str> {
        let mut hasher = blake3::Hasher::new();
        hasher.update(b"ONRS_ACCOUNT_KEYPAIR_V1");
        hasher.update(seed.as_bytes());
        let mut derived_seed = *hasher.finalize().as_bytes();

        // The keypair retains its own protected key material; erase this
        // temporary derivation buffer on both success and key-construction failure.
        let keypair_result = MayoKeyPair::from_seed(&derived_seed);
        derived_seed.zeroize();
        let keypair = keypair_result?;

        // Derive Incoming Viewing Key (IVK)
        let mut ivk_hasher = blake3::Hasher::new();
        ivk_hasher.update(b"ONRS_IVK_V1");
        ivk_hasher.update(seed.as_bytes());
        let ivk = IncomingViewingKey(*ivk_hasher.finalize().as_bytes());

        // Derive Outgoing Viewing Key (OVK)
        let mut ovk_hasher = blake3::Hasher::new();
        ovk_hasher.update(b"ONRS_OVK_V1");
        ovk_hasher.update(seed.as_bytes());
        let ovk = OutgoingViewingKey(*ovk_hasher.finalize().as_bytes());

        Ok(Self {
            keypair,
            seed,
            ivk,
            ovk,
        })
    }

    /// Exports a watch-only account handle containing only viewing keys (safe for background scanning).
    pub fn to_watch_only(&self) -> WatchOnlyAccount {
        WatchOnlyAccount::new(self.address(), self.ivk.clone(), self.ovk.clone())
    }

    /// Returns the public MAYO-3 account address.
    pub fn address(&self) -> MayoAddress {
        self.keypair.public_key.address()
    }

    pub fn public_key(&self) -> &MayoPublicKey {
        &self.keypair.public_key
    }

    pub fn secret_key(&self) -> &MayoSecretKey {
        &self.keypair.secret_key
    }

    /// Deterministically derives a spending secret for an outgoing or owned note.
    pub fn derive_spending_secret(&self, note_nonce: u64) -> [u8; 32] {
        let mut hasher = blake3::Hasher::new();
        hasher.update(b"ONRS_NOTE_SECRET_V1");
        hasher.update(self.seed.as_bytes());
        hasher.update(&note_nonce.to_le_bytes());
        *hasher.finalize().as_bytes()
    }

    /// Deterministically derives a commitment blinding factor for an output note.
    pub fn derive_blinding(&self, note_nonce: u64) -> [u8; 32] {
        let mut hasher = blake3::Hasher::new();
        hasher.update(b"ONRS_NOTE_BLINDING_V1");
        hasher.update(self.seed.as_bytes());
        hasher.update(&note_nonce.to_le_bytes());
        *hasher.finalize().as_bytes()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_account_derivation_and_key_separation() {
        let seed = MasterSeed::from_bytes([0x77; 32]);
        let account = WalletAccount::from_seed(seed.clone()).expect("derive account");

        let addr1 = account.address();
        let addr2 = account.address();
        assert_eq!(addr1, addr2);

        // Key separation: IVK and OVK must be non-zero and distinct from spending secrets
        assert_ne!(account.ivk.0, account.ovk.0);
        assert_ne!(account.ivk.0, [0u8; 32]);

        let watch_only = account.to_watch_only();
        assert_eq!(watch_only.address, account.address());
        assert_eq!(watch_only.ivk, account.ivk);

        let secret1 = account.derive_spending_secret(0);
        let secret2 = account.derive_spending_secret(1);
        assert_ne!(secret1, secret2);
    }
}
