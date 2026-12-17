//! Verifiable Selective Payment Receipts & Outgoing Audit Disclosures
//!
//! Enables a sender to prove a specific payment to a recipient or auditor
//! without exposing their private spending key, entire balance, or transaction history.

use mayo_core::MayoAddress;
use serde::{Deserialize, Serialize};
use onuros_protocol::Note;
use onuros_storage::WormholeStore;
use zeroize::{Zeroize, ZeroizeOnDrop};

#[derive(Clone, Zeroize, ZeroizeOnDrop, Serialize, Deserialize, PartialEq, Eq)]
pub struct PaymentReceipt {
    pub tx_hash_hex: String,
    pub recipient: String,
    pub amount: u64,
    pub blinding_hex: String,
    pub output_commitment_hex: String,
    pub memo_hex: String,
}

impl core::fmt::Debug for PaymentReceipt {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("PaymentReceipt")
            .field("tx_hash_hex", &self.tx_hash_hex)
            .field("recipient", &self.recipient)
            .field("amount", &self.amount)
            .field("blinding_hex", &"[REDACTED]")
            .field("output_commitment_hex", &self.output_commitment_hex)
            .field("memo_hex", &"[REDACTED]")
            .finish()
    }
}

impl PaymentReceipt {
    /// Creates a verifiable payment receipt for a specific output note.
    pub fn create(
        tx_hash: [u8; 32],
        recipient: MayoAddress,
        amount: u64,
        mut blinding: [u8; 32],
        mut memo: [u8; 64],
    ) -> Self {
        let note = Note::new(recipient, amount, blinding);
        let cm = note.commitment();
        let blinding_hex = hex::encode(blinding);
        let memo_hex = hex::encode(memo);
        blinding.zeroize();
        memo.zeroize();

        Self {
            tx_hash_hex: hex::encode(tx_hash),
            recipient: recipient.to_string(),
            amount,
            blinding_hex,
            output_commitment_hex: hex::encode(cm),
            memo_hex,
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
        if self.recipient != recipient_addr.to_string() {
            return Ok(false);
        }

        let mut blinding_b = hex::decode(&self.blinding_hex).map_err(|_| "Invalid blinding hex")?;
        if blinding_b.len() != 32 {
            blinding_b.zeroize();
            return Err("Invalid blinding length");
        }
        let mut blinding = [0u8; 32];
        blinding.copy_from_slice(&blinding_b);
        blinding_b.zeroize();

        // 1. Recompute note commitment from the recipient, amount and secret blinding.
        let note = Note::new(recipient_addr, self.amount, blinding);
        blinding.zeroize();
        let expected_cm = note.commitment();

        let cm_b = hex::decode(&self.output_commitment_hex).map_err(|_| "Invalid commitment hex")?;
        if cm_b.len() != 32 || &expected_cm != cm_b.as_slice() {
            return Ok(false);
        }

        // 2. Bind the receipt digest to a canonical public-input row that creates
        // this exact output commitment.
        let tx_hash_b = hex::decode(&self.tx_hash_hex).map_err(|_| "Invalid transaction hash hex")?;
        if tx_hash_b.len() != 32 {
            return Err("Invalid transaction hash length");
        }
        let mut tx_hash = [0u8; 32];
        tx_hash.copy_from_slice(&tx_hash_b);

        let tip_height = match store.get_chain_tip().map_err(|_| "Failed to query chain tip")? {
            Some((height, _)) => height,
            None => return Ok(false),
        };
        let mut matching_transaction_found = false;
        for height in 1..=tip_height {
            let block = store
                .get_block_by_height(height)
                .map_err(|_| "Failed to query canonical block")?;
            if let Some(block) = block {
                if block.public_inputs.iter().any(|inputs| {
                    inputs.output_commitment == expected_cm && inputs.signing_digest() == tx_hash
                }) {
                    matching_transaction_found = true;
                    break;
                }
            }
        }
        if !matching_transaction_found {
            return Ok(false);
        }

        // 3. Verify canonical Merkle inclusion using the indexed leaf location.
        let leaf_index = store
            .get_leaf_index_by_commitment(&expected_cm)
            .map_err(|_| "Failed to query commitment index")?;
        let Some(leaf_index) = leaf_index else {
            return Ok(false);
        };
        let proof = store
            .get_merkle_proof(leaf_index)
            .map_err(|_| "Failed to query Merkle proof")?;
        let state_root = store.get_state_root().map_err(|_| "Failed to query state root")?;

        Ok(proof.verify(&expected_cm, &state_root))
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
        let tx_hash = pi.signing_digest();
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
        let receipt = PaymentReceipt::create(tx_hash, recip_addr, amount, blinding, [0; 64]);

        // Bob verifies receipt against store
        let valid = receipt.verify_against_store(recip_addr, &store).expect("verify");
        assert!(valid, "Valid payment receipt must verify successfully against chain state");

        // The receipt must bind the exact transaction digest and amount.
        let mut tampered_hash = receipt.clone();
        tampered_hash.tx_hash_hex = hex::encode([0xAA; 32]);
        assert!(!tampered_hash.verify_against_store(recip_addr, &store).expect("verify hash"));

        let mut tampered_recipient = receipt.clone();
        tampered_recipient.recipient = "ONRS_wrong_recipient".to_string();
        assert!(!tampered_recipient.verify_against_store(recip_addr, &store).expect("verify recipient"));

        let debug_output = format!("{:?}", receipt);
        assert!(!debug_output.contains(&receipt.blinding_hex));
        assert!(!debug_output.contains(&receipt.memo_hex));

        let mut tampered_receipt = receipt;
        tampered_receipt.amount = 500_000;
        let invalid = tampered_receipt.verify_against_store(recip_addr, &store).expect("verify tampered");
        assert!(!invalid, "Tampered payment receipt amount must fail verification");
    }
}

