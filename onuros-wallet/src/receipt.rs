//! Verifiable Selective Payment Receipts & Outgoing Audit Disclosures
//!
//! Enables a sender to prove a specific payment to a recipient or auditor
//! without exposing their private spending key, entire balance, or transaction history.

use mayo_core::MayoAddress;
use serde::{Deserialize, Serialize};
use onuros_protocol::Note;
use onuros_storage::WormholeStore;

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct PaymentReceipt {
    pub tx_hash_hex: String,
    pub recipient: String,
    pub amount: u64,
    pub blinding_hex: String,
    pub output_commitment_hex: String,
    pub memo_hex: String,
}

impl PaymentReceipt {
    /// Creates a verifiable payment receipt for a specific output note.
    pub fn create(
        tx_hash: [u8; 32],
        recipient: MayoAddress,
        amount: u64,
        blinding: [u8; 32],
        memo: [u8; 64],
    ) -> Self {
        let note = Note::new(recipient, amount, blinding);
        let cm = note.commitment();

        Self {
            tx_hash_hex: hex::encode(tx_hash),
            recipient: recipient.to_string(),
            amount,
            blinding_hex: hex::encode(blinding),
            output_commitment_hex: hex::encode(cm),
            memo_hex: hex::encode(memo),
        }
    }

    /// Cryptographically verifies this receipt against blockchain state:
    /// 1. Re-computes note commitment: `BLAKE3(recipient || amount || blinding)`
    /// 2. Verifies commitment matches `output_commitment_hex`
    /// 3. Confirms commitment exists in the blockchain's state tree.
    pub fn verify_against_store(
        &self,
        recipient_addr: MayoAddress,
        store: &WormholeStore,
    ) -> Result<bool, &'static str> {
        let blinding_b = hex::decode(&self.blinding_hex).map_err(|_| "Invalid blinding hex")?;
        if blinding_b.len() != 32 {
            return Err("Invalid blinding length");
        }
        let mut blinding = [0u8; 32];
        blinding.copy_from_slice(&blinding_b);

        // 1. Recompute note commitment
        let note = Note::new(recipient_addr, self.amount, blinding);
        let expected_cm = note.commitment();

        let cm_b = hex::decode(&self.output_commitment_hex).map_err(|_| "Invalid commitment hex")?;
        if cm_b.len() != 32 || &expected_cm != cm_b.as_slice() {
            return Ok(false);
        }

        // 2. Verify state tree presence
        let total_notes = store.get_note_count().map_err(|_| "Failed to query note count")?;
        let state_root = store.get_state_root().map_err(|_| "Failed to query state root")?;

        for idx in 0..total_notes {
            if let Ok(proof) = store.get_merkle_proof(idx) {
                if proof.verify(&expected_cm, &state_root) {
                    return Ok(true);
                }
            }
        }

        Ok(false)
    }

    pub fn to_json(&self) -> Result<String, serde_json::Error> {
        serde_json::to_string_pretty(self)
    }

    pub fn from_json(json: &str) -> Result<Self, serde_json::Error> {
        serde_json::from_str(json)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use mayo_core::MayoKeyPair;
    use onuros_node::{Block, BlockHeader};
    use onuros_protocol::WormholePublicInputs;

    #[test]
    fn test_selective_payment_receipt_verification() {
        let mut rng = rand::rng();
        let store = WormholeStore::open_ephemeral().expect("store");

        let _sender_kp = MayoKeyPair::generate(&mut rng).expect("sender");
        let recip_kp = MayoKeyPair::generate(&mut rng).expect("recip");
        let recip_addr = recip_kp.public_key.address();

        let amount = 250_000;
        let blinding = [0x55; 32];
        let note = Note::new(recip_addr, amount, blinding);
        let cm = note.commitment();

        // Commit note in Block 1
        let pi = WormholePublicInputs {
            anchor: store.get_state_root().unwrap(),
            nullifier: [0x88; 32],
            output_commitment: cm,
            fee: 10_000,
            flags: 0,
        };
        let mut block = Block {
            header: BlockHeader {
                previous_hash: [0; 32],
                height: 1,
                timestamp: 1000,
                state_root: [0; 32],
                transactions_count: 1,
                aggregate_proof_hash: [0; 32],
                coinbase_commitment: [0; 32],
                target_bits: 0x1f07ffff,
                nonce: 0,
            },
            public_inputs: vec![pi],
            aggregate_proof: vec![0],
        };
        block.header.state_root = store.preview_state_root(&block.public_inputs, &block.header.coinbase_commitment).expect("preview post-block state root");
        store.commit_block(&block).expect("commit");

        // Alice exports receipt
        let receipt = PaymentReceipt::create([0x99; 32], recip_addr, amount, blinding, [0; 64]);

        // Bob verifies receipt against store
        let valid = receipt.verify_against_store(recip_addr, &store).expect("verify");
        assert!(valid, "Valid payment receipt must verify successfully against chain state");

        // Counterparty verification fails if amount is tampered
        let mut tampered_receipt = receipt;
        tampered_receipt.amount = 500_000;
        let invalid = tampered_receipt.verify_against_store(recip_addr, &store).expect("verify tampered");
        assert!(!invalid, "Tampered payment receipt amount must fail verification");
    }
}

