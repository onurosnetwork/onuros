//! Wormhole Shielded Transaction Creation & Validation

use crate::merkle::MerkleProof;
use crate::note::Note;
use crate::public_inputs::WormholePublicInputs;
use mayo_core::{MayoAddress, MayoKeyPair, MayoPublicKey, MayoSignature};
use rand::CryptoRng;
use zeroize::{Zeroize, ZeroizeOnDrop};

/// Flag indicating an authorized on-chain Faucet Mint transaction.
pub const FLAG_FAUCET_MINT: u64 = 0x01;

/// Flag indicating an authorized micro-PoW rate-limited transaction.
pub const FLAG_HASH_FOR_GAS: u64 = 0x02;

/// Minimum mandatory transaction fee (0.001 ONRS = 100,000 atomic units) required to protect against spam & mempool DDoS attacks.
pub const MINIMUM_TX_FEE: u64 = 100_000;

/// Default difficulty target for Hash-for-Gas micro-PoW (~15,000 to 40,000 BLAKE3 iterations).
/// Solvable in ~10-25 milliseconds on consumer CPU/mobile devices without noticeable lag.
pub const HASH_FOR_GAS_TARGET_BITS: u32 = 0x1f0fffff;

/// Computes the 256-bit target threshold from compact bits.
pub fn bits_to_target_threshold(bits: u32) -> [u8; 32] {
    let mut target = [0u8; 32];
    let exponent = (bits >> 24) as usize;
    let mantissa = bits & 0x007f_ffff;

    if exponent <= 3 {
        let val = mantissa >> (8 * (3 - exponent));
        target[31] = (val & 0xFF) as u8;
        target[30] = ((val >> 8) & 0xFF) as u8;
        target[29] = ((val >> 16) & 0xFF) as u8;
    } else if exponent <= 32 {
        let offset = 32 - exponent;
        target[offset] = ((mantissa >> 16) & 0xFF) as u8;
        if offset + 1 < 32 {
            target[offset + 1] = ((mantissa >> 8) & 0xFF) as u8;
        }
        if offset + 2 < 32 {
            target[offset + 2] = (mantissa & 0xFF) as u8;
        }
    } else {
        target = [0xFF; 32];
    }
    target
}

/// Hash-for-Gas verification is disabled until the canonical transaction
/// statement carries a dedicated nonce that is included in both the solver's
/// and verifier's hash preimage. The legacy public inputs have no such field;
/// interpreting the fee as a nonce would create a consensus ambiguity.
pub fn verify_hash_for_gas(_public_inputs: &WormholePublicInputs) -> bool {
    false
}

/// Hash-for-Gas solving is disabled until the canonical transaction statement
/// includes a dedicated nonce that is bound into the transaction proof.
/// Returning an error prevents callers from spending unbounded CPU on a nonce
/// that the consensus verifier cannot currently accept.
pub fn solve_hash_for_gas(
    _anchor: &[u8; 32],
    _nullifier: &[u8; 32],
    _output_commitment: &[u8; 32],
) -> Result<u64, &'static str> {
    Err("Hash-for-Gas is disabled until a dedicated nonce is added to canonical transaction public inputs")
}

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
    // Retain the established constructor signature; grouping its eight inputs would break callers.
    #[allow(clippy::too_many_arguments)]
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
        // 1. Enforce the same fee and exact-conservation rules at construction
        // that verify_integrity applies at admission. Do not return a signed
        // transaction object that is guaranteed to fail protocol validation.
        if fee < MINIMUM_TX_FEE {
            return Err("Transaction fee below mandatory protocol minimum");
        }
        let expected_input = output_note.value
            .checked_add(fee)
            .ok_or("Overflow in balance check")?;
        if input_note.value != expected_input {
            return Err("Input value must equal output value plus fee");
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

    /// Faucet minting is disabled until a network-specific authority and consensus-enforced issuance policy exist.
    pub fn create_faucet_claim<R: CryptoRng>(
        _recipient_address: MayoAddress,
        _amount: u64,
        _anchor: [u8; 32],
        _rng: &mut R,
    ) -> Result<Self, &'static str> {
        Err("Faucet minting is disabled: no secure issuance authority is configured")
    }

    /// Hash-for-Gas transaction admission is disabled. The current public
    /// statement has no dedicated nonce field and the mempool interprets
    /// `fee` as an actual fee, so encoding the nonce there is not consensus-safe.
    pub fn create_hash_for_gas<R: CryptoRng>(
        _keypair: &MayoKeyPair,
        _spending_secret: [u8; 32],
        _input_note: Note,
        _merkle_proof: MerkleProof,
        _anchor: [u8; 32],
        _output_note: Note,
        _rng: &mut R,
    ) -> Result<Self, &'static str> {
        Err("Hash-for-Gas admission is disabled: the wire format lacks a dedicated nonce and mempool fee accounting cannot distinguish it from a fee")
    }

    /// Verifies all semantic rules and the MAYO-3 signature of this transaction.
    pub fn verify_integrity(&self) -> Result<(), &'static str> {
        if self.public_inputs.flags & !FLAG_FAUCET_MINT != 0 {
            return Err("Transaction contains unsupported flag bits");
        }
        if (self.public_inputs.flags & FLAG_FAUCET_MINT) != 0 {
            return Err("Faucet minting is disabled: no secure issuance authority is configured");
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

        // Rule 5: Balance conservation and mandatory anti-spam network fee
        if self.public_inputs.fee < MINIMUM_TX_FEE {
            return Err("Transaction fee below mandatory protocol minimum: at least 0.001 ONRS (100,000 atomic units) required to prevent spam attacks");
        }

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

    /// Performs semantic/signature validation and the consensus MTP timelock check.
    /// Consensus callers should use this combined entry point rather than
    /// accidentally omitting the separate timelock check.
    pub fn verify_integrity_at_mtp(&self, median_time_past: u64) -> Result<(), &'static str> {
        self.verify_integrity()?;
        self.check_timelock(median_time_past)
    }

    /// Verifies that the input note's consensus timelock has elapsed against the current Median-Time-Past (MTP).
    pub fn check_timelock(&self, median_time_past: u64) -> Result<(), &'static str> {
        // Do not let an issuance flag bypass an input-note timelock. Faucet
        // transactions are disabled, and this helper must remain safe even
        // when called before the full transaction verifier.
        if self.input_note.unlock_timestamp > 0 && median_time_past < self.input_note.unlock_timestamp {
            return Err("Consensus timelock violation: Input note cannot be spent before unlock_timestamp (MTP < unlock_timestamp)");
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hash_for_gas_verification_fails_closed_without_nonce_field() {
        let public_inputs = WormholePublicInputs {
            anchor: [0x11; 32],
            nullifier: [0x22; 32],
            output_commitment: [0x33; 32],
            fee: MINIMUM_TX_FEE,
            flags: FLAG_HASH_FOR_GAS,
        };
        assert!(!verify_hash_for_gas(&public_inputs));
    }

    #[test]
    fn hash_for_gas_solver_fails_immediately_while_verification_is_disabled() {
        assert!(solve_hash_for_gas(&[1; 32], &[2; 32], &[3; 32]).is_err());
    }
    use crate::merkle::IncrementalMerkleTree;

    #[test]
    fn test_hash_for_gas_creation_fails_closed_without_nonce_field() {
        let mut rng = rand::rng();
        let sender = MayoKeyPair::generate(&mut rng).expect("sender");
        let mut tree = IncrementalMerkleTree::new();
        let note = Note::new(sender.public_key.address(), 500_000, [0x31; 32]);
        let leaf = tree.append(note.commitment());
        let proof = tree.prove(leaf).expect("proof");

        let result = WormholeTransaction::create_hash_for_gas(
            &sender,
            [0x42; 32],
            note.clone(),
            proof,
            tree.root(),
            note,
            &mut rng,
        );
        assert!(result.is_err());
    }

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
        let input_note = Note::new(sender_addr, 1_000_000, [0x11; 32]);
        let input_cm = input_note.commitment();
        let leaf_idx = tree.append(input_cm);

        let anchor = tree.root();
        let proof = tree.prove(leaf_idx).expect("merkle proof");

        // 3. Create output note (900,000 sent to recipient, 100,000 fee = 0.001 ONRS)
        let output_note = Note::new(recipient_addr, 900_000, [0x22; 32]);
        let fee = MINIMUM_TX_FEE;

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

        let mut locked_tree = IncrementalMerkleTree::new();
        let mut locked_note = Note::new(sender_addr, 1_000_000, [0x12; 32]);
        locked_note.unlock_timestamp = 100;
        let locked_leaf = locked_tree.append(locked_note.commitment());
        let locked_anchor = locked_tree.root();
        let locked_proof = locked_tree.prove(locked_leaf).expect("locked proof");
        let locked_output = Note::new(recipient_addr, 900_000, [0x24; 32]);
        let locked_tx = WormholeTransaction::create(
            &sender_kp,
            spending_secret,
            locked_note,
            locked_proof,
            locked_anchor,
            locked_output,
            fee,
            &mut rng,
        ).expect("locked transaction creation");
        assert!(locked_tx.verify_integrity_at_mtp(99).is_err());
        assert!(locked_tx.verify_integrity_at_mtp(100).is_ok());

        // The disabled faucet flag must never bypass a note timelock,
        // even if this helper is invoked before full transaction validation.
        let mut flagged_timelock_tx = tx.clone();
        flagged_timelock_tx.input_note.unlock_timestamp = 100;
        flagged_timelock_tx.public_inputs.flags = FLAG_FAUCET_MINT;
        assert!(flagged_timelock_tx.check_timelock(99).is_err());
        assert!(flagged_timelock_tx.check_timelock(100).is_ok());

        // Construction must reject both underpayment and excess input value;
        // change must be represented by an explicit output note.
        let excess_output = Note::new(recipient_addr, 899_999, [0x23; 32]);
        assert!(WormholeTransaction::create(
            &sender_kp,
            spending_secret,
            input_note.clone(),
            tree.prove(leaf_idx).expect("merkle proof"),
            anchor,
            excess_output,
            fee,
            &mut rng,
        ).is_err());

        // 6. Hostile check: Tamper with output amount
        let mut hostile_tx = tx.clone();
        hostile_tx.output_note.value = 950_000; // balance cheat
        assert!(hostile_tx.verify_integrity().is_err());

        // 7. Hostile check: Tamper with fee below minimum
        let mut hostile_tx2 = tx.clone();
        hostile_tx2.public_inputs.fee = 50_000; // Below MINIMUM_TX_FEE
        assert!(hostile_tx2.verify_integrity().is_err());
    }

    #[test]
    fn test_mandatory_anti_spam_fee_rejection() {
        let mut rng = rand::rng();

        let sender_kp = MayoKeyPair::generate(&mut rng).expect("sender keygen");
        let recipient_kp = MayoKeyPair::generate(&mut rng).expect("recipient keygen");

        let mut tree = IncrementalMerkleTree::new();
        let spending_secret = [0x77; 32];
        let input_note = Note::new(sender_kp.public_key.address(), 500_000, [0x33; 32]);
        let leaf_idx = tree.append(input_note.commitment());

        let anchor = tree.root();
        let proof = tree.prove(leaf_idx).expect("merkle proof");

        // Hostile spam transaction attempting 0 fee must be rejected by
        // the constructor, not returned as an invalid signed transaction.
        let output_note = Note::new(recipient_kp.public_key.address(), 500_000, [0x44; 32]);
        assert!(WormholeTransaction::create(
            &sender_kp,
            spending_secret,
            input_note.clone(),
            proof.clone(),
            anchor,
            output_note.clone(),
            0,
            &mut rng,
        ).is_err());

        // Compliant transaction paying 0.001 ONRS minimum fee
        let compliant_out = Note::new(recipient_kp.public_key.address(), 400_000, [0x44; 32]);
        let compliant_tx = WormholeTransaction::create(
            &sender_kp,
            spending_secret,
            input_note,
            proof,
            anchor,
            compliant_out,
            MINIMUM_TX_FEE,
            &mut rng,
        )
        .expect("tx creation");

        assert!(compliant_tx.verify_integrity().is_ok());
    }
}
