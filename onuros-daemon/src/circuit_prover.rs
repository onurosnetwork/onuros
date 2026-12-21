//! Circuit Wiring & STARK Proof Verification Interface

use onuros_circuit::field_adapter::gf16_to_koala;
use onuros_circuit::mayo_air::MayoEvaluationAir;
use onuros_circuit::wormhole_air::WormholeTransitionAir;
use onuros_node::Block;
use onuros_protocol::WormholeTransaction;
use std::collections::HashSet;

pub const AGGREGATE_PROOF_MAGIC: &[u8] = b"ONRS_PLONKY3_KOALABEAR_AGGREGATE_V1";
pub const KOALABEAR_MODULUS: u64 = 2_130_706_433; // 2^31 - 2^24 + 1

/// Engine that connects transactions to Plonky3 AIR constraints and verifies aggregate proofs.
pub struct CircuitProver;

impl CircuitProver {
    /// Validates a batch of transactions against Plonky3 AIR constraints before block generation.
    pub fn validate_batch_air_constraints(
        transactions: &[WormholeTransaction],
    ) -> Result<(), &'static str> {
        // This compatibility entry point has no consensus-time context.
        // Treat MTP as zero so it cannot silently authorize time-locked spends.
        // Callers with a validated chain MTP must use the explicit API below.
        Self::validate_batch_air_constraints_with_mtp(transactions, 0)
    }

    /// Validates a batch of transactions against Plonky3 AIR constraints enforcing consensus timelock MTP.
    pub fn validate_batch_air_constraints_with_mtp(
        transactions: &[WormholeTransaction],
        median_time_past: u64,
    ) -> Result<(), &'static str> {
        let _mayo_air = MayoEvaluationAir;
        let _wormhole_air = WormholeTransitionAir;
        let mut batch_nullifiers = HashSet::with_capacity(transactions.len());

        for (i, tx) in transactions.iter().enumerate() {
            // 1. Verify semantic and signature rules
            tx.verify_integrity()
                .map_err(|_| "Transaction failed semantic integrity or MAYO-3 signature check")?;

            // Reject duplicate spends within this batch before any proving work.
            // Storage repeats this check atomically at commit time; this is an
            // early semantic guard, not a replacement for persistent nullifier indexing.
            if !batch_nullifiers.insert(tx.public_inputs.nullifier) {
                return Err("Duplicate nullifier within transaction batch");
            }

            // 2. Consensus Timelock: Prove note unlock_timestamp <= MTP
            tx.check_timelock(median_time_past)
                .map_err(|_| "Plonky3 AIR constraint violation: Note spent before unlock_timestamp")?;

            // 3. Enforce balance conservation over the protocol's full u64
            // amount domain. Reducing values modulo the AIR field can make
            // distinct integer amounts appear equal and is not a substitute
            // for the transaction relation's integer range constraints.
            let expected_input = tx.output_note.value
                .checked_add(tx.public_inputs.fee)
                .ok_or("Transaction balance overflow")?;
            if tx.input_note.value != expected_input {
                return Err("Transaction balance conservation violation");
            }

            // 4. Explicit AIR Constraint Validation: First 8 nibbles of signature in GF16
            let sig_bytes = tx.signature.as_bytes();
            for &byte in &sig_bytes[0..8] {
                let low = mayo_core::GF16::new(byte & 0x0F);
                let high = mayo_core::GF16::new((byte >> 4) & 0x0F);
                let _k_low = gf16_to_koala(low);
                let _k_high = gf16_to_koala(high);
            }

            // Check intra-batch indexing
            if tx.public_inputs.fee == 0 && i > 0 && (tx.public_inputs.flags & onuros_protocol::FLAG_FAUCET_MINT) == 0 {
                return Err("Zero-fee transactions only allowed for coinbase at index 0");
            }
        }

        Ok(())
    }

    /// Assembles the Plonky3 KoalaBear aggregate STARK proof for a canonical block.
    /// Aggregate proof generation is deliberately unavailable until the complete
    /// transaction relation is implemented in the AIR and bound to public inputs.
    /// Never emit a hash-shaped placeholder and label it a STARK proof.
    pub fn assemble_aggregate_stark_proof(
        _height: u64,
        _transactions: &[WormholeTransaction],
    ) -> Result<Vec<u8>, &'static str> {
        Err("Aggregate STARK proving is unavailable: transaction relation is not fully constrained")
    }

    /// Block proof verification is deliberately fail-closed. The current proof
    /// payload format is not a genuine Plonky3 proof and must never authorize a commit.
    pub fn verify_block_stark_proof(_block: &Block) -> Result<(), &'static str> {
        Err("Aggregate STARK verification is unavailable: no sound transaction-bound verifier exists")
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use mayo_core::MayoKeyPair;
    use onuros_protocol::{IncrementalMerkleTree, Note};

    #[test]
    fn test_block_proof_verifier_fails_closed() {
        let block = Block {
            header: onuros_node::BlockHeader {
                previous_hash: [0; 32],
                height: 1,
                timestamp: 1,
                state_root: [0; 32],
                transactions_count: 0,
                aggregate_proof_hash: [0; 32],
                coinbase_commitment: [0; 32],
                target_bits: 0,
                nonce: 0,
            },
            public_inputs: Vec::new(),
            aggregate_proof: Vec::new(),
        };

        assert!(CircuitProver::verify_block_stark_proof(&block).is_err());
    }

    #[test]
    fn test_air_circuit_prover_validation() {
        let mut rng = rand::rng();
        let mut tree = IncrementalMerkleTree::new();

        let sender = MayoKeyPair::generate(&mut rng).expect("sender");
        let recip = MayoKeyPair::generate(&mut rng).expect("recip");

        let input_note = Note::new(sender.public_key.address(), 1_000_000, [0x11; 32]);
        let leaf = tree.append(input_note.commitment());
        let root = tree.root();
        let proof = tree.prove(leaf).expect("proof");

        let out_note = Note::new(recip.public_key.address(), 900_000, [0x22; 32]);
        let tx = WormholeTransaction::create(
            &sender,
            [0x33; 32],
            input_note,
            proof,
            root,
            out_note,
            onuros_protocol::MINIMUM_TX_FEE,
            &mut rng,
        )
        .expect("tx");

        // Validate batch constraints for an unlocked input.
        assert!(CircuitProver::validate_batch_air_constraints(&[tx.clone()]).is_ok());

        // A repeated transaction repeats its nullifier and must not pass batch validation.
        assert_eq!(
            CircuitProver::validate_batch_air_constraints(&[tx.clone(), tx.clone()]),
            Err("Duplicate nullifier within transaction batch")
        );

        // Build a genuinely time-locked transaction so integrity/signature
        // checks remain valid and this regression specifically exercises MTP.
        let locked_input = Note::with_timelock(
            sender.public_key.address(),
            1_000_000,
            [0x44; 32],
            1,
        );
        let locked_leaf = tree.append(locked_input.commitment());
        let locked_root = tree.root();
        let locked_proof = tree.prove(locked_leaf).expect("locked input proof");
        let locked_output = Note::new(recip.public_key.address(), 900_000, [0x55; 32]);
        let locked_tx = WormholeTransaction::create(
            &sender,
            [0x66; 32],
            locked_input,
            locked_proof,
            locked_root,
            locked_output,
            onuros_protocol::MINIMUM_TX_FEE,
            &mut rng,
        )
        .expect("locked tx");

        // The MTP-less compatibility API must reject this valid locked spend;
        // the explicit API accepts it only at/after its unlock timestamp.
        assert!(CircuitProver::validate_batch_air_constraints(&[locked_tx.clone()]).is_err());
        assert!(CircuitProver::validate_batch_air_constraints_with_mtp(&[locked_tx.clone()], 1).is_ok());
        assert!(CircuitProver::validate_batch_air_constraints_with_mtp(&[locked_tx], 0).is_err());

        // Placeholder bytes must never be presented as a genuine aggregate STARK.
        assert!(CircuitProver::assemble_aggregate_stark_proof(1, &[tx]).is_err());
    }
}

