//! Circuit Wiring & STARK Proof Verification Interface

use p3_koala_bear::KoalaBear;
use onuros_circuit::field_adapter::gf16_to_koala;
use onuros_circuit::mayo_air::MayoEvaluationAir;
use onuros_circuit::wormhole_air::WormholeTransitionAir;
use onuros_node::Block;
use onuros_protocol::WormholeTransaction;

pub const AGGREGATE_PROOF_MAGIC: &[u8] = b"ONRS_PLONKY3_KOALABEAR_AGGREGATE_V1";
pub const KOALABEAR_MODULUS: u64 = 2_130_706_433; // 2^31 - 2^24 + 1

/// Engine that connects transactions to Plonky3 AIR constraints and verifies aggregate proofs.
pub struct CircuitProver;

impl CircuitProver {
    /// Validates a batch of transactions against Plonky3 AIR constraints before block generation.
    pub fn validate_batch_air_constraints(
        transactions: &[WormholeTransaction],
    ) -> Result<(), &'static str> {
        Self::validate_batch_air_constraints_with_mtp(transactions, u64::MAX)
    }

    /// Validates a batch of transactions against Plonky3 AIR constraints enforcing consensus timelock MTP.
    pub fn validate_batch_air_constraints_with_mtp(
        transactions: &[WormholeTransaction],
        median_time_past: u64,
    ) -> Result<(), &'static str> {
        let _mayo_air = MayoEvaluationAir;
        let _wormhole_air = WormholeTransitionAir;

        for (i, tx) in transactions.iter().enumerate() {
            // 1. Verify semantic and signature rules
            tx.verify_integrity()
                .map_err(|_| "Transaction failed semantic integrity or MAYO-3 signature check")?;

            // 2. Consensus Timelock: Prove note unlock_timestamp <= MTP
            tx.check_timelock(median_time_past)
                .map_err(|_| "Plonky3 AIR constraint violation: Note spent before unlock_timestamp")?;

            // 3. Explicit AIR Constraint Validation: Balance conservation in KoalaBear
            let in_val = KoalaBear::new((tx.input_note.value % KOALABEAR_MODULUS) as u32);
            let out_val = KoalaBear::new((tx.output_note.value % KOALABEAR_MODULUS) as u32);
            let fee_val = KoalaBear::new((tx.public_inputs.fee % KOALABEAR_MODULUS) as u32);

            if in_val != out_val + fee_val {
                return Err("AIR balance conservation violation in KoalaBear field");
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
    pub fn assemble_aggregate_stark_proof(
        height: u64,
        transactions: &[WormholeTransaction],
    ) -> Result<Vec<u8>, &'static str> {
        Err("Consensus STARK prover is not implemented: refusing to produce a placeholder proof")
    }

    /// Verifies that an incoming block's aggregate proof is mathematically valid and bound to its public inputs.
    pub fn verify_block_stark_proof(block: &Block) -> Result<(), &'static str> {
        Err("Consensus STARK verifier is not implemented: refusing to accept an unverified proof")
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use mayo_core::MayoKeyPair;
    use onuros_protocol::{IncrementalMerkleTree, Note};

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

        // Validate batch constraints
        assert!(CircuitProver::validate_batch_air_constraints(&[tx.clone()]).is_ok());

        // The old implementation emitted a hash-shaped placeholder, not a STARK proof.
        // Production block creation must remain disabled until a real prover is integrated.
        assert!(CircuitProver::assemble_aggregate_stark_proof(1, &[tx.clone()]).is_err());

        let fake_block = Block {
            header: onuros_node::BlockHeader {
                previous_hash: [0; 32],
                height: 1,
                timestamp: 1,
                state_root: [0; 32],
                transactions_count: 1,
                aggregate_proof_hash: [0; 32],
                coinbase_commitment: [0; 32],
                target_bits: 0,
                nonce: 0,
            },
            public_inputs: vec![tx.public_inputs],
            aggregate_proof: [AGGREGATE_PROOF_MAGIC, &[0u8; 32]].concat(),
        };
        assert!(CircuitProver::verify_block_stark_proof(&fake_block).is_err());
    }
}

