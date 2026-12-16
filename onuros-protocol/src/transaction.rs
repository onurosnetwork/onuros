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

/// Verifies whether a transaction's micro-PoW gas_nonce satisfies the Hash-for-Gas difficulty threshold.
pub fn verify_hash_for_gas(public_inputs: &WormholePublicInputs) -> bool {
    if (public_inputs.flags & FLAG_HASH_FOR_GAS) == 0 {
        return false;
    }
    let mut hasher = blake3::Hasher::new();
    hasher.update(b"ONRS_HASH_FOR_GAS_V1");
    hasher.update(&public_inputs.anchor);
    hasher.update(&public_inputs.nullifier);
    hasher.update(&public_inputs.output_commitment);
    hasher.update(&public_inputs.fee.to_le_bytes());
    let hash = hasher.finalize();
    let target = bits_to_target_threshold(HASH_FOR_GAS_TARGET_BITS);
    hash.as_bytes() <= &target
}

/// Solves the micro-PoW gas_nonce for a zero-token Hash-for-Gas transaction.
pub fn solve_hash_for_gas(
    anchor: &[u8; 32],
    nullifier: &[u8; 32],
    output_commitment: &[u8; 32],
) -> u64 {
    let target = bits_to_target_threshold(HASH_FOR_GAS_TARGET_BITS);
    let mut nonce = 0u64;
    loop {
        let mut hasher = blake3::Hasher::new();
        hasher.update(b"ONRS_HASH_FOR_GAS_V1");
        hasher.update(anchor);
        hasher.update(nullifier);
        hasher.update(output_commitment);
        hasher.update(&nonce.to_le_bytes());
        if hasher.finalize().as_bytes() <= &target {
            return nonce;
        }
        nonce += 1;
    }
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

    /// Faucet minting is disabled until a network-specific authority and consensus-enforced issuance policy exist.
    pub fn create_faucet_claim<R: CryptoRng>(
        _recipient_address: MayoAddress,
        _amount: u64,
        _anchor: [u8; 32],
        _rng: &mut R,
    ) -> Result<Self, &'static str> {
        Err("Faucet minting is disabled: no secure issuance authority is configured")
    }

    /// Constructs a Zero-Token Hash-for-Gas transaction where network admission is paid
    /// via micro-PoW instead of token fees. Deducts 0 ONRS from the sender's balance (input == output).
    pub fn create_hash_for_gas<R: CryptoRng>(
        keypair: &MayoKeyPair,
        spending_secret: [u8; 32],
        input_note: Note,
        merkle_proof: MerkleProof,
        anchor: [u8; 32],
        output_note: Note,
        rng: &mut R,
    ) -> Result<Self, &'static str> {
        if input_note.value != output_note.value {
            return Err("Hash-for-Gas requires input note value to equal output note value (0 token fee)");
        }
        if input_note.owner != keypair.public_key.address() {
            return Err("Signer does not own the input note");
        }

        let nullifier = input_note.derive_nullifier(&spending_secret);
        let output_commitment = output_note.commitment();

        // Solve micro-PoW gas nonce over public inputs (takes ~15ms)
        let gas_nonce = solve_hash_for_gas(&anchor, &nullifier, &output_commitment);

        let public_inputs = WormholePublicInputs {
            anchor,
            nullifier,
            output_commitment,
            fee: gas_nonce,
            flags: FLAG_HASH_FOR_GAS,
        };

        let signing_digest = public_inputs.signing_digest();
        let signature = keypair
            .secret_key
            .sign_with_rng(rng, &signing_digest)
            .map_err(|_| "Failed to sign Hash-for-Gas transaction")?;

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

    /// Verifies all semantic rules and the MAYO-3 signature of this transaction.
    pub fn verify_integrity(&self) -> Result<(), &'static str> {
        if self.public_inputs.flags & !(FLAG_FAUCET_MINT | FLAG_HASH_FOR_GAS) != 0 {
            return Err("Transaction contains unsupported flag bits");
        }
        if (self.public_inputs.flags & FLAG_FAUCET_MINT) != 0 {
            if self.public_inputs.flags != FLAG_FAUCET_MINT {
                return Err("Faucet mint cannot be combined with other transaction flags");
            }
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

        // Hash-for-Gas stores its proof-of-work nonce in the fee ABI field.
        // It is not a token fee and must conserve the full input note value.
        if (self.public_inputs.flags & FLAG_HASH_FOR_GAS) != 0 {
            if self.input_note.value != self.output_note.value {
                return Err("Hash-for-Gas transaction must preserve the input note value");
            }
            if !verify_hash_for_gas(&self.public_inputs) {
                return Err("Invalid Hash-for-Gas proof of work");
            }
            let digest = self.public_inputs.signing_digest();
            if !self.sender_public_key.verify(&digest, &self.signature) {
                return Err("Invalid MAYO-3 signature for Hash-for-Gas transaction");
            }
            return Ok(());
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
    fn test_hash_for_gas_transaction_integrity() {
        let mut rng = rand::rng();
        let sender = MayoKeyPair::generate(&mut rng).expect("sender keygen");
        let mut tree = IncrementalMerkleTree::new();
        let input = Note::new(sender.public_key.address(), 1_000_000, [0x41; 32]);
        let index = tree.append(input.commitment());
        let anchor = tree.root();
        let proof = tree.prove(index).expect("membership proof");
        let output = Note::new(sender.public_key.address(), input.value, [0x42; 32]);

        let tx = WormholeTransaction::create_hash_for_gas(
            &sender, [0x43; 32], input, proof, anchor, output, &mut rng,
        ).expect("Hash-for-Gas transaction");

        assert!(verify_hash_for_gas(&tx.public_inputs));
        assert!(tx.verify_integrity().is_ok());

        let mut tampered = tx.clone();
        tampered.public_inputs.fee = tampered.public_inputs.fee.wrapping_add(1);
        assert!(tampered.verify_integrity().is_err());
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

        // Hostile spam transaction attempting 0 fee
        let output_note = Note::new(recipient_kp.public_key.address(), 500_000, [0x44; 32]);

        let zero_fee_tx = WormholeTransaction::create(
            &sender_kp,
            spending_secret,
            input_note.clone(),
            proof.clone(),
            anchor,
            output_note.clone(),
            0, // 0 fee!
            &mut rng,
        )
        .expect("tx creation");

        // Must be rejected by consensus rules
        assert!(zero_fee_tx.verify_integrity().is_err());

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
