//! Wormhole Shielded Transaction Creation & Validation

use crate::merkle::MerkleProof;
use crate::note::Note;
use crate::public_inputs::WormholePublicInputs;
use mayo_core::{MayoAddress, MayoKeyPair, MayoPublicKey, MayoSignature};
use rand::CryptoRng;
use zeroize::{Zeroize, ZeroizeOnDrop};

/// Flag indicating an authorized on-chain Faucet Mint transaction.
pub const FLAG_FAUCET_MINT: u64 = 0x01;

/// Deterministic 32-byte seed for the canonical Wormhole Testnet Faucet Treasury Authority.
pub const FAUCET_TREASURY_SEED: [u8; 32] = *b"ONRS_WORMHOLE_TESTNET_FAUCET_V1_";

/// Full off-chain private transaction witness for a Wormhole transfer.
#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct WormholeTransaction {
    #[zeroize(skip)]
    pub public_inputs: WormholePublicInputs,
    pub input_note: Note,
    pub spending_secret: [u8; 32],
    #[zeroize(skip)]
    pub merkle_proof: MerkleProof,
    pub output_note: Note,
    #[zeroize(skip)]
    pub sender_public_key: MayoPublicKey,
    #[zeroize(skip)]
    pub signature: MayoSignature,
}

impl core::fmt::Debug for WormholeTransaction {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("WormholeTransaction")
            .field("public_inputs", &self.public_inputs)
            .field("input_value", &self.input_note.value)
            .field("output_value", &self.output_note.value)
            .finish()
    }
}

impl WormholeTransaction {
    /// Builds and signs a new Wormhole transaction.
    pub fn create<R: CryptoRng>(
        keypair: &MayoKeyPair,
        spending_secret: [u8; 32],
        input_note: Note,
        merkle_proof: MerkleProof,
        anchor: [u8; 32],
        output_note: Note,
        fee: u64,
        rng: &mut R,
    ) -> Result<Self, &'static str> {
        // 1. Balance check
        if input_note.value < output_note.value.checked_add(fee).ok_or("Overflow in balance check")? {
            return Err("Input note value insufficient to cover output plus fee");
        }

        // 2. Ownership check
        if input_note.owner != keypair.public_key.address() {
            return Err("Signer does not own the input note");
        }

        // 3. Nullifier derivation
        let nullifier = input_note.derive_nullifier(&spending_secret);

        // 4. Output commitment
        let output_commitment = output_note.commitment();

        // 5. Construct 112-byte public inputs
        let public_inputs = WormholePublicInputs {
            anchor,
            nullifier,
            output_commitment,
            fee,
            flags: 0,
        };

        // 6. Sign transaction digest with MAYO-3
        let signing_digest = public_inputs.signing_digest();
        let signature = keypair
            .secret_key
            .sign_with_rng(rng, &signing_digest)
            .map_err(|_| "Failed to sign Wormhole transaction")?;

        Ok(Self {
            public_inputs,
            input_note,
            spending_secret,
            merkle_proof,
            output_note,
            sender_public_key: keypair.public_key.clone(),
            signature,
        })
    }

    /// Constructs an authentic on-chain Faucet Mint transaction dispensing testnet funds to `recipient_address`.
    pub fn create_faucet_claim<R: CryptoRng>(
        recipient_address: MayoAddress,
        amount: u64,
        anchor: [u8; 32],
        rng: &mut R,
    ) -> Result<Self, &'static str> {
        let max_claim = 1_000 * 100_000_000; // Max 1,000 ONRS
        if amount == 0 || amount > max_claim {
            return Err("Faucet claim amount out of testnet bounds (1..1000 ONRS)");
        }

        let keypair = MayoKeyPair::from_seed(&FAUCET_TREASURY_SEED)?;
        let mut blinding = [0u8; 32];
        rand::fill(&mut blinding);

        let output_note = Note::new(recipient_address, amount, blinding);
        let output_commitment = output_note.commitment();

        // Unique nullifier derived from recipient commitment + random entropy to prevent replay
        let mut nullifier = [0u8; 32];
        let mut hasher = blake3::Hasher::new();
        hasher.update(b"ONRS_FAUCET_SPEND_NULLIFIER_V1");
        hasher.update(&output_commitment);
        hasher.update(&blinding);
        nullifier.copy_from_slice(hasher.finalize().as_bytes());

        let public_inputs = WormholePublicInputs {
            anchor,
            nullifier,
            output_commitment,
            fee: 0,
            flags: FLAG_FAUCET_MINT,
        };

        let signing_digest = public_inputs.signing_digest();
        let signature = keypair
            .secret_key
            .sign_with_rng(rng, &signing_digest)
            .map_err(|_| "Failed to sign faucet claim transaction")?;

        let dummy_note = Note::new(keypair.public_key.address(), amount, [0u8; 32]);
        let dummy_proof = MerkleProof {
            leaf_index: 0,
            siblings: [[0u8; 32]; 32],
        };

        Ok(Self {
            public_inputs,
            input_note: dummy_note,
            spending_secret: [0u8; 32],
            merkle_proof: dummy_proof,
            output_note,
            sender_public_key: keypair.public_key,
            signature,
        })
    }

    /// Verifies all semantic rules and the MAYO-3 signature of this transaction.
    pub fn verify_integrity(&self) -> Result<(), &'static str> {
        if (self.public_inputs.flags & FLAG_FAUCET_MINT) != 0 {
            // Rule F1: Must be signed by canonical Faucet Treasury Authority
            let expected_kp = MayoKeyPair::from_seed(&FAUCET_TREASURY_SEED)?;
            if self.sender_public_key.address() != expected_kp.public_key.address() {
                return Err("Unauthorized faucet mint sender address");
            }

            // Rule F2: Value bounded by testnet rules (1..1000 ONRS)
            let max_claim = 1_000 * 100_000_000;
            if self.output_note.value == 0 || self.output_note.value > max_claim {
                return Err("Faucet claim value exceeds maximum testnet allowance");
            }

            // Rule F3: Output commitment integrity
            if self.public_inputs.output_commitment != self.output_note.commitment() {
                return Err("Public output commitment does not match output note");
            }

            // Rule F4: Cryptographic MAYO-3 Signature verification
            let digest = self.public_inputs.signing_digest();
            if !self.sender_public_key.verify(&digest, &self.signature) {
                return Err("Invalid MAYO-3 signature for faucet mint");
            }

            return Ok(());
        }

        // Rule 1: Ownership of input note
        if self.input_note.owner != self.sender_public_key.address() {
            return Err("Input note owner does not match sender public key address");
        }

        // Rule 2: Merkle membership to anchor
        let input_cm = self.input_note.commitment();
        if !self.merkle_proof.verify(&input_cm, &self.public_inputs.anchor) {
            return Err("Invalid Merkle membership proof for input note commitment");
        }

        // Rule 3: Nullifier derivation
        let derived_nf = self.input_note.derive_nullifier(&self.spending_secret);
        if self.public_inputs.nullifier != derived_nf {
            return Err("Public nullifier does not match derived nullifier");
        }

        // Rule 4: Output commitment
        let derived_out_cm = self.output_note.commitment();
        if self.public_inputs.output_commitment != derived_out_cm {
            return Err("Public output commitment does not match output note");
        }

        // Rule 5: Balance conservation
        let expected_input = self
            .output_note
            .value
            .checked_add(self.public_inputs.fee)
            .ok_or("Fee overflow")?;
        if self.input_note.value != expected_input {
            return Err("Balance conservation violation: input != output + fee");
        }

        // Rule 6: MAYO-3 signature verification
        let digest = self.public_inputs.signing_digest();
        if !self.sender_public_key.verify(&digest, &self.signature) {
            return Err("Invalid MAYO-3 signature for transaction");
        }

        Ok(())
    }

    /// Verifies that the input note's consensus timelock has elapsed against the current Median-Time-Past (MTP).
    pub fn check_timelock(&self, median_time_past: u64) -> Result<(), &'static str> {
        if (self.public_inputs.flags & FLAG_FAUCET_MINT) != 0 {
            return Ok(());
        }
        if self.input_note.unlock_timestamp > 0 && median_time_past < self.input_note.unlock_timestamp {
            return Err("Consensus timelock violation: Input note cannot be spent before unlock_timestamp (MTP < unlock_timestamp)");
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::merkle::IncrementalMerkleTree;

    #[test]
    fn test_wormhole_tx_lifecycle() {
        let mut rng = rand::rng();

        // 1. Generate sender and recipient keypairs
        let sender_kp = MayoKeyPair::generate(&mut rng).expect("sender keygen");
        let recipient_kp = MayoKeyPair::generate(&mut rng).expect("recipient keygen");

        let sender_addr = sender_kp.public_key.address();
        let recipient_addr = recipient_kp.public_key.address();

        // 2. Setup state tree with sender's input note
        let mut tree = IncrementalMerkleTree::new();
        let spending_secret = [0x55; 32];
        let input_note = Note::new(sender_addr, 100_000, [0x11; 32]);
        let input_cm = input_note.commitment();
        let leaf_idx = tree.append(input_cm);

        let anchor = tree.root();
        let proof = tree.prove(leaf_idx).expect("merkle proof");

        // 3. Create output note (90,000 sent to recipient, 10,000 fee)
        let output_note = Note::new(recipient_addr, 90_000, [0x22; 32]);
        let fee = 10_000;

        // 4. Build and sign transaction
        let tx = WormholeTransaction::create(
            &sender_kp,
            spending_secret,
            input_note.clone(),
            proof,
            anchor,
            output_note.clone(),
            fee,
            &mut rng,
        )
        .expect("tx creation");

        // 5. Verify integrity
        assert!(tx.verify_integrity().is_ok());

        // 6. Hostile check: Tamper with output amount
        let mut hostile_tx = tx.clone();
        hostile_tx.output_note.value = 95_000; // balance cheat
        assert!(hostile_tx.verify_integrity().is_err());

        // 7. Hostile check: Tamper with fee
        let mut hostile_tx2 = tx.clone();
        hostile_tx2.public_inputs.fee = 5_000;
        assert!(hostile_tx2.verify_integrity().is_err());
    }
}
