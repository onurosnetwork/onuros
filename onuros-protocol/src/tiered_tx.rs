//! Tiered Constant-Shape Multi-Input / Multi-Output (M-in / N-out) Shielded Transactions
//!
//! Provides two uniform action-slot tiers:
//! - Standard: 2 Inputs, 2 Outputs (Everyday payments + change)
//! - Batch:    4 Inputs, 8 Outputs (Multi-recipient payouts / consolidation)
//!
//! Padded with zero-value dummy slots and domain-separated nullifiers
//! to prevent byte-length and note-count fingerprinting.

use crate::merkle::MerkleProof;
use crate::note::Note;
use crate::transaction::MINIMUM_TX_FEE;
use mayo_core::{MayoKeyPair, MayoPublicKey, MayoSignature};
use rand::{CryptoRng, Rng, RngExt};
use serde::{Deserialize, Serialize};
use zeroize::{Zeroize, ZeroizeOnDrop};

pub const TIERED_TX_MAGIC: [u8; 4] = [0x57, 0x4D, 0x49, 0x32]; // "WMI2" (versioned tiered statement)

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[repr(u8)]
pub enum TransactionTier {
    Standard2x2 = 1,
    Batch4x8 = 2,
}

impl TransactionTier {
    pub fn input_slots(&self) -> usize {
        match self {
            Self::Standard2x2 => 2,
            Self::Batch4x8 => 4,
        }
    }

    pub fn output_slots(&self) -> usize {
        match self {
            Self::Standard2x2 => 2,
            Self::Batch4x8 => 8,
        }
    }
}

/// Computes a domain-separated dummy nullifier for an unused input slot.
pub fn derive_dummy_nullifier(tx_nonce: &[u8; 32], slot: usize) -> [u8; 32] {
    let mut hasher = blake3::Hasher::new();
    hasher.update(b"ONRS_DUMMY_NULLIFIER_V1");
    hasher.update(tx_nonce);
    hasher.update(&(slot as u64).to_le_bytes());
    *hasher.finalize().as_bytes()
}

/// Computes a domain-separated dummy commitment for an unused output slot.
pub fn derive_dummy_commitment(tx_nonce: &[u8; 32], slot: usize) -> [u8; 32] {
    let mut hasher = blake3::Hasher::new();
    hasher.update(b"ONRS_DUMMY_COMMITMENT_V1");
    hasher.update(tx_nonce);
    hasher.update(&(slot as u64).to_le_bytes());
    *hasher.finalize().as_bytes()
}

/// Constant-shape public statement for a tiered transaction.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct TieredPublicInputs {
    pub tier: TransactionTier,
    pub anchor: [u8; 32],
    /// Public transaction salt binding all padded dummy slots to this statement.
    pub tx_nonce: [u8; 32],
    pub nullifiers: Vec<[u8; 32]>,
    pub output_commitments: Vec<[u8; 32]>,
    pub fee: u64,
    pub flags: u64,
}

impl TieredPublicInputs {
    /// Computes the unique digest of this tiered transition for MAYO-3 signing.
    pub fn signing_digest(&self) -> [u8; 32] {
        let mut hasher = blake3::Hasher::new();
        hasher.update(b"ONRS_TIERED_TX_STATEMENT_V1");
        hasher.update(&[self.tier as u8]);
        hasher.update(&self.anchor);
        hasher.update(&self.tx_nonce);
        for nf in &self.nullifiers {
            hasher.update(nf);
        }
        for cm in &self.output_commitments {
            hasher.update(cm);
        }
        hasher.update(&self.fee.to_le_bytes());
        hasher.update(&self.flags.to_le_bytes());
        *hasher.finalize().as_bytes()
    }

    /// Serializes tiered public inputs into canonical binary format.
    pub fn encode(&self) -> Vec<u8> {
        let mut buf = Vec::new();
        buf.extend_from_slice(&TIERED_TX_MAGIC);
        buf.push(self.tier as u8);
        buf.extend_from_slice(&self.anchor);
        buf.extend_from_slice(&self.tx_nonce);

        buf.push(self.nullifiers.len() as u8);
        for nf in &self.nullifiers {
            buf.extend_from_slice(nf);
        }

        buf.push(self.output_commitments.len() as u8);
        for cm in &self.output_commitments {
            buf.extend_from_slice(cm);
        }

        buf.extend_from_slice(&self.fee.to_le_bytes());
        buf.extend_from_slice(&self.flags.to_le_bytes());
        buf
    }

    /// Deserializes tiered public inputs from canonical binary format.
    pub fn decode(bytes: &[u8]) -> Result<Self, &'static str> {
        if bytes.len() < 4 + 1 + 32 + 32 + 1 + 1 + 16 {
            return Err("Buffer too short for tiered public inputs");
        }
        if &bytes[0..4] != TIERED_TX_MAGIC {
            return Err("Invalid tiered magic header");
        }

        let tier = match bytes[4] {
            1 => TransactionTier::Standard2x2,
            2 => TransactionTier::Batch4x8,
            _ => return Err("Unknown transaction tier"),
        };

        let mut anchor = [0u8; 32];
        anchor.copy_from_slice(&bytes[5..37]);
        let mut tx_nonce = [0u8; 32];
        tx_nonce.copy_from_slice(&bytes[37..69]);
        let mut cursor = 69;

        let nf_count = bytes[cursor] as usize;
        cursor += 1;
        if nf_count != tier.input_slots() {
            return Err("Nullifier count does not match tier slot count");
        }
        let mut nullifiers = Vec::with_capacity(nf_count);
        for _ in 0..nf_count {
            if cursor + 32 > bytes.len() {
                return Err("EOF reading nullifiers");
            }
            let mut nf = [0u8; 32];
            nf.copy_from_slice(&bytes[cursor..cursor + 32]);
            nullifiers.push(nf);
            cursor += 32;
        }

        let cm_count = bytes[cursor] as usize;
        cursor += 1;
        if cm_count != tier.output_slots() {
            return Err("Commitment count does not match tier slot count");
        }
        let mut output_commitments = Vec::with_capacity(cm_count);
        for _ in 0..cm_count {
            if cursor + 32 > bytes.len() {
                return Err("EOF reading commitments");
            }
            let mut cm = [0u8; 32];
            cm.copy_from_slice(&bytes[cursor..cursor + 32]);
            output_commitments.push(cm);
            cursor += 32;
        }

        if cursor + 16 > bytes.len() {
            return Err("Missing fee or flags");
        }
        let mut fee_b = [0u8; 8];
        fee_b.copy_from_slice(&bytes[cursor..cursor + 8]);
        let fee = u64::from_le_bytes(fee_b);
        cursor += 8;

        let mut flags_b = [0u8; 8];
        flags_b.copy_from_slice(&bytes[cursor..cursor + 8]);
        let flags = u64::from_le_bytes(flags_b);
        cursor += 8;

        // Reject trailing bytes so each public statement has exactly one
        // canonical wire encoding. Ignoring suffixes permits malleable payloads.
        if cursor != bytes.len() {
            return Err("Trailing bytes in tiered public inputs");
        }

        Ok(Self {
            tier,
            anchor,
            tx_nonce,
            nullifiers,
            output_commitments,
            fee,
            flags,
        })
    }
}

/// Witness for a spent input note slot.
#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct InputSlotWitness {
    pub note: Note,
    pub spending_secret: [u8; 32],
    #[zeroize(skip)]
    pub merkle_proof: MerkleProof,
    #[zeroize(skip)]
    pub is_dummy: bool,
}

/// Witness for an output note slot.
#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct OutputSlotWitness {
    pub note: Note,
    #[zeroize(skip)]
    pub is_dummy: bool,
    #[zeroize(skip)]
    pub encrypted_memo: [u8; 64],
}

/// A complete Multi-Input / Multi-Output Shielded Transaction.
#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct TieredTransaction {
    #[zeroize(skip)]
    pub public_inputs: TieredPublicInputs,
    pub input_slots: Vec<InputSlotWitness>,
    pub output_slots: Vec<OutputSlotWitness>,
    #[zeroize(skip)]
    pub sender_public_key: MayoPublicKey,
    #[zeroize(skip)]
    pub signature: MayoSignature,
}

impl TieredTransaction {
    /// Builds and signs a tiered constant-shape shielded transaction.
    pub fn create<R: CryptoRng + Rng>(
        tier: TransactionTier,
        sender_kp: &MayoKeyPair,
        mut real_inputs: Vec<(Note, [u8; 32], MerkleProof)>,
        mut real_outputs: Vec<(Note, [u8; 64])>,
        anchor: [u8; 32],
        fee: u64,
        rng: &mut R,
    ) -> Result<Self, &'static str> {
        let max_in = tier.input_slots();
        let max_out = tier.output_slots();

        if fee < MINIMUM_TX_FEE {
            return Err("Tiered transaction fee below mandatory protocol minimum");
        }
        if real_inputs.is_empty() {
            return Err("Tiered transaction must spend at least one real input note");
        }
        if real_outputs.is_empty() {
            return Err("Tiered transaction must create at least one real output note");
        }

        if real_inputs.len() > max_in {
            return Err("Too many inputs for selected tier");
        }
        if real_outputs.len() > max_out {
            return Err("Too many outputs for selected tier");
        }

        // Generate transaction salt for domain-separated dummy padding
        let mut tx_nonce = [0u8; 32];
        rng.fill(&mut tx_nonce);

        // 1. Build and pad input slots
        let mut input_slots = Vec::with_capacity(max_in);
        let mut nullifiers = Vec::with_capacity(max_in);

        for (note, secret, proof) in real_inputs.drain(..) {
            if note.owner != sender_kp.public_key.address() {
                return Err("Sender does not own input note");
            }
            let nf = note.derive_nullifier(&secret);
            nullifiers.push(nf);
            input_slots.push(InputSlotWitness {
                note,
                spending_secret: secret,
                merkle_proof: proof,
                is_dummy: false,
            });
        }

        // Pad unused input slots with zero-value dummy notes
        while input_slots.len() < max_in {
            let slot = input_slots.len();
            let dummy_nf = derive_dummy_nullifier(&tx_nonce, slot);
            nullifiers.push(dummy_nf);

            let dummy_note = Note::new(sender_kp.public_key.address(), 0, [0u8; 32]);
            let dummy_proof = MerkleProof {
                leaf_index: 0,
                siblings: [[0u8; 32]; crate::merkle::MERKLE_DEPTH],
            };

            input_slots.push(InputSlotWitness {
                note: dummy_note,
                spending_secret: [0u8; 32],
                merkle_proof: dummy_proof,
                is_dummy: true,
            });
        }

        // 2. Build and pad output slots
        let mut output_slots = Vec::with_capacity(max_out);
        let mut commitments = Vec::with_capacity(max_out);

        for (note, memo) in real_outputs.drain(..) {
            commitments.push(note.commitment());
            output_slots.push(OutputSlotWitness {
                note,
                is_dummy: false,
                encrypted_memo: memo,
            });
        }

        // Pad unused output slots with zero-value dummy notes
        while output_slots.len() < max_out {
            let slot = output_slots.len();
            let dummy_cm = derive_dummy_commitment(&tx_nonce, slot);
            commitments.push(dummy_cm);

            let dummy_note = Note::new(mayo_core::MayoAddress([0u8; 32]), 0, [0u8; 32]);
            output_slots.push(OutputSlotWitness {
                note: dummy_note,
                is_dummy: true,
                encrypted_memo: [0u8; 64],
            });
        }

        // 3. Balance conservation check across all slots, with checked arithmetic.
        let total_in = input_slots.iter().try_fold(0u64, |sum, slot| sum.checked_add(slot.note.value))
            .ok_or("Input value sum overflow")?;
        let total_out = output_slots.iter().try_fold(0u64, |sum, slot| sum.checked_add(slot.note.value))
            .ok_or("Output value sum overflow")?;
        let expected_in = total_out.checked_add(fee).ok_or("Balance overflow")?;

        if total_in != expected_in {
            return Err("Balance conservation violation: sum(inputs) != sum(outputs) + fee");
        }

        // 4. Construct statement and sign with MAYO-3
        let public_inputs = TieredPublicInputs {
            tier,
            anchor,
            tx_nonce,
            nullifiers,
            output_commitments: commitments,
            fee,
            flags: 0,
        };

        let digest = public_inputs.signing_digest();
        let signature = sender_kp
            .secret_key
            .sign_with_rng(rng, &digest)
            .map_err(|_| "Failed to sign tiered transaction")?;

        Ok(Self {
            public_inputs,
            input_slots,
            output_slots,
            sender_public_key: sender_kp.public_key.clone(),
            signature,
        })
    }

    /// Verifies all semantic rules, balance conservation, and MAYO-3 signature.
    pub fn verify_integrity(&self) -> Result<(), &'static str> {
        if self.public_inputs.fee < MINIMUM_TX_FEE {
            return Err("Tiered transaction fee below mandatory protocol minimum");
        }
        if !self.input_slots.iter().any(|slot| !slot.is_dummy) {
            return Err("Tiered transaction must spend at least one real input note");
        }
        if !self.output_slots.iter().any(|slot| !slot.is_dummy) {
            return Err("Tiered transaction must create at least one real output note");
        }

        // Rule 1: Slot and public-statement vector lengths must match the tier.
        if self.input_slots.len() != self.public_inputs.tier.input_slots() {
            return Err("Input slot count mismatch");
        }
        if self.output_slots.len() != self.public_inputs.tier.output_slots() {
            return Err("Output slot count mismatch");
        }
        if self.public_inputs.nullifiers.len() != self.public_inputs.tier.input_slots() {
            return Err("Nullifier count does not match tier slot count");
        }
        if self.public_inputs.output_commitments.len() != self.public_inputs.tier.output_slots() {
            return Err("Output commitment count does not match tier slot count");
        }
        if self.public_inputs.flags != 0 {
            return Err("Unsupported tiered transaction flags");
        }

        // Rule 2: Balance conservation with checked arithmetic.
        let total_in = self.input_slots.iter().try_fold(0u64, |sum, slot| sum.checked_add(slot.note.value))
            .ok_or("Input value sum overflow")?;
        let total_out = self.output_slots.iter().try_fold(0u64, |sum, slot| sum.checked_add(slot.note.value))
            .ok_or("Output value sum overflow")?;
        let expected_in = total_out.checked_add(self.public_inputs.fee).ok_or("Fee overflow")?;

        if total_in != expected_in {
            return Err("Multi-slot balance conservation violation");
        }

        // Rule 3: Distinct nullifiers across slots
        let mut seen_nf = std::collections::HashSet::new();
        for nf in &self.public_inputs.nullifiers {
            if !seen_nf.insert(*nf) {
                return Err("Duplicate nullifier inside transaction slots");
            }
        }

        // Rule 4: Verify non-dummy input ownership & Merkle inclusion
        for (i, slot) in self.input_slots.iter().enumerate() {
            if !slot.is_dummy {
                if slot.note.owner != self.sender_public_key.address() {
                    return Err("Input note not owned by sender address");
                }
                let derived_nf = slot.note.derive_nullifier(&slot.spending_secret);
                if self.public_inputs.nullifiers[i] != derived_nf {
                    return Err("Nullifier derivation mismatch");
                }
                let cm = slot.note.commitment();
                if !slot.merkle_proof.verify(&cm, &self.public_inputs.anchor) {
                    return Err("Invalid Merkle membership proof for input note");
                }
            } else {
                if slot.note.value != 0 {
                    return Err("Dummy input slot must have zero value");
                }
                let expected_dummy_nf = derive_dummy_nullifier(&self.public_inputs.tx_nonce, i);
                if self.public_inputs.nullifiers[i] != expected_dummy_nf {
                    return Err("Dummy input nullifier does not match transaction nonce and slot");
                }
            }
        }

        // Rule 5: Verify non-dummy output commitments
        for (j, slot) in self.output_slots.iter().enumerate() {
            if !slot.is_dummy {
                let cm = slot.note.commitment();
                if self.public_inputs.output_commitments[j] != cm {
                    return Err("Output commitment mismatch");
                }
            } else {
                if slot.note.value != 0 {
                    return Err("Dummy output slot must have zero value");
                }
                let expected_dummy_cm = derive_dummy_commitment(&self.public_inputs.tx_nonce, j);
                if self.public_inputs.output_commitments[j] != expected_dummy_cm {
                    return Err("Dummy output commitment does not match transaction nonce and slot");
                }
            }
        }

        // Rule 6: MAYO-3 signature verification
        let digest = self.public_inputs.signing_digest();
        if !self.sender_public_key.verify(&digest, &self.signature) {
            return Err("Invalid MAYO-3 signature for tiered transaction");
        }

        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::merkle::IncrementalMerkleTree;

    #[test]
    fn test_tiered_transaction_rejects_subminimum_fee() {
        let mut rng = rand::rng();
        let sender = MayoKeyPair::generate(&mut rng).expect("sender keypair");
        let recipient = MayoKeyPair::generate(&mut rng).expect("recipient keypair");
        let mut tree = IncrementalMerkleTree::new();
        let input = Note::new(sender.public_key.address(), 1_000_000, [0x61; 32]);
        let leaf = tree.append(input.commitment());
        let proof = tree.prove(leaf).expect("membership proof");
        let output = Note::new(recipient.public_key.address(), 999_999, [0x62; 32]);

        assert!(TieredTransaction::create(
            TransactionTier::Standard2x2,
            &sender,
            vec![(input, [0x63; 32], proof)],
            vec![(output, [0; 64])],
            tree.root(),
            1,
            &mut rng,
        ).is_err());
    }

    #[test]
    fn test_tiered_transaction_rejects_empty_spend_or_output() {
        let mut rng = rand::rng();
        let sender = MayoKeyPair::generate(&mut rng).expect("sender keypair");
        assert!(TieredTransaction::create(
            TransactionTier::Standard2x2,
            &sender,
            Vec::new(),
            Vec::new(),
            [0; 32],
            MINIMUM_TX_FEE,
            &mut rng,
        ).is_err());
    }

    #[test]
    fn test_standard_tier_2x2_lifecycle() {
        let mut rng = rand::rng();
        let mut tree = IncrementalMerkleTree::new();

        let sender = MayoKeyPair::generate(&mut rng).expect("sender");
        let recip = MayoKeyPair::generate(&mut rng).expect("recip");

        // Input note: 1,000,000 atomic units
        let in_note = Note::new(sender.public_key.address(), 1_000_000, [0x01; 32]);
        let leaf = tree.append(in_note.commitment());
        let anchor = tree.root();
        let proof = tree.prove(leaf).expect("proof");

        // Outputs: 700,000 to recipient, 200,000 change to sender, 100,000 fee
        let out_note = Note::new(recip.public_key.address(), 700_000, [0x02; 32]);
        let change_note = Note::new(sender.public_key.address(), 200_000, [0x03; 32]);

        // Real inputs: 1 note (1 slot padded with dummy)
        let inputs = vec![(in_note, [0x77; 32], proof)];
        // Real outputs: 2 notes (0 slots padded)
        let outputs = vec![(out_note, [0u8; 64]), (change_note, [0u8; 64])];

        let tx = TieredTransaction::create(
            TransactionTier::Standard2x2,
            &sender,
            inputs,
            outputs,
            anchor,
            MINIMUM_TX_FEE,
            &mut rng,
        )
        .expect("create tx");

        assert_eq!(tx.input_slots.len(), 2);
        assert_eq!(tx.output_slots.len(), 2);
        assert!(tx.input_slots[1].is_dummy, "Unused input slot 1 must be padded with dummy");
        assert!(tx.verify_integrity().is_ok());

        // Test wire encoding/decoding roundtrip
        let bytes = tx.public_inputs.encode();
        let decoded_pi = TieredPublicInputs::decode(&bytes).expect("decode pi");
        assert_eq!(tx.public_inputs, decoded_pi);
    }

    #[test]
    fn test_decode_rejects_trailing_bytes() {
        let statement = TieredPublicInputs {
            tier: TransactionTier::Standard2x2,
            anchor: [0xA1; 32],
            tx_nonce: [0xA2; 32],
            nullifiers: vec![[0xB1; 32]; 2],
            output_commitments: vec![[0xC1; 32]; 2],
            fee: MINIMUM_TX_FEE,
            flags: 0,
        };
        let mut encoded = statement.encode();
        encoded.push(0);

        assert_eq!(
            TieredPublicInputs::decode(&encoded),
            Err("Trailing bytes in tiered public inputs")
        );
    }

    #[test]
    fn test_dummy_slot_nullifier_and_commitment_are_nonce_bound() {
        let mut rng = rand::rng();
        let mut tree = IncrementalMerkleTree::new();
        let sender = MayoKeyPair::generate(&mut rng).expect("sender");
        let recipient = MayoKeyPair::generate(&mut rng).expect("recipient");
        let input = Note::new(sender.public_key.address(), 1_000_000, [0x71; 32]);
        let leaf = tree.append(input.commitment());
        let proof = tree.prove(leaf).expect("proof");
        let output = Note::new(recipient.public_key.address(), 900_000, [0x72; 32]);
        let base = TieredTransaction::create(
            TransactionTier::Standard2x2, &sender,
            vec![(input, [0x73; 32], proof)], vec![(output, [0u8; 64])],
            tree.root(), MINIMUM_TX_FEE, &mut rng,
        ).expect("transaction");

        let mut tampered_nullifier = base.clone();
        tampered_nullifier.public_inputs.nullifiers[1][0] ^= 1;
        assert!(tampered_nullifier.verify_integrity().is_err());

        let mut tampered_dummy_commitment = base.clone();
        tampered_dummy_commitment.public_inputs.output_commitments[1][0] ^= 1;
        assert!(tampered_dummy_commitment.verify_integrity().is_err());

        let mut tampered_nonce = base;
        tampered_nonce.public_inputs.tx_nonce[0] ^= 1;
        assert!(tampered_nonce.verify_integrity().is_err());
    }

    #[test]
    fn test_integrity_rejects_malformed_public_statement_lengths_without_panicking() {
        let mut rng = rand::rng();
        let mut tree = IncrementalMerkleTree::new();
        let sender = MayoKeyPair::generate(&mut rng).expect("sender");
        let recipient = MayoKeyPair::generate(&mut rng).expect("recipient");
        let input = Note::new(sender.public_key.address(), 1_000_000, [0x61; 32]);
        let leaf = tree.append(input.commitment());
        let proof = tree.prove(leaf).expect("proof");
        let output = Note::new(recipient.public_key.address(), 900_000, [0x62; 32]);
        let base = TieredTransaction::create(
            TransactionTier::Standard2x2, &sender,
            vec![(input, [0x63; 32], proof)], vec![(output, [0u8; 64])],
            tree.root(), MINIMUM_TX_FEE, &mut rng,
        ).expect("transaction");

        let mut missing_nullifier = base.clone();
        missing_nullifier.public_inputs.nullifiers.pop();
        assert_eq!(
            missing_nullifier.verify_integrity(),
            Err("Nullifier count does not match tier slot count")
        );

        let mut missing_commitment = base.clone();
        missing_commitment.public_inputs.output_commitments.pop();
        assert_eq!(
            missing_commitment.verify_integrity(),
            Err("Output commitment count does not match tier slot count")
        );

        let mut overflowing_values = base.clone();
        overflowing_values.input_slots[0].note.value = u64::MAX;
        overflowing_values.input_slots[1].note.value = 1;
        assert_eq!(
            overflowing_values.verify_integrity(),
            Err("Input value sum overflow")
        );

        let mut unsupported_flags = base;
        unsupported_flags.public_inputs.flags = 1;
        assert_eq!(
            unsupported_flags.verify_integrity(),
            Err("Unsupported tiered transaction flags")
        );
    }

}
