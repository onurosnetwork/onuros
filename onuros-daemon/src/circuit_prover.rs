//! Fail-closed transaction proof interface.
//!
//! The previous implementation generated fixed 0xAB-filled buffers and
//! accepted proof magic/length checks as verification. Those operations are
//! not cryptographic proving or verification and must not be used by consensus.

use onuros_node::block::Block;
use onuros_protocol::WormholeTransaction;

/// Reserved legacy identifier. It must never be treated as proof authenticity.
pub const AGGREGATE_PROOF_MAGIC: &[u8] = b"ONRS_PLONKY3_KOALABEAR_AGGREGATE_V1";

pub struct CircuitProver;

impl CircuitProver {
    /// Host-side preflight only. This is not an AIR proof or consensus verifier.
    pub fn validate_batch_air_constraints(
        transactions: &[WormholeTransaction],
    ) -> Result<(), &'static str> {
        Self::validate_batch_air_constraints_with_mtp(transactions, u64::MAX)
    }

    /// Host-side semantic checks only; no cryptographic circuit is executed.
    pub fn validate_batch_air_constraints_with_mtp(
        transactions: &[WormholeTransaction],
        median_time_past: u64,
    ) -> Result<(), &'static str> {
        for tx in transactions {
            tx.verify_integrity().map_err(|_| {
                "Transaction failed host-side semantic integrity or MAYO signature checks"
            })?;
            tx.check_timelock(median_time_past)
                .map_err(|_| "Transaction violates the consensus median-time-past timelock")?;
        }
        Ok(())
    }

    /// No sound aggregate prover is implemented. Never fabricate proof bytes.
    pub fn assemble_aggregate_stark_proof(
        _height: u64,
        _transactions: &[WormholeTransaction],
    ) -> Result<Vec<u8>, &'static str> {
        Err("aggregate STARK proving is disabled: no complete transaction AIR and prover are implemented")
    }

    /// No independent production verifier is implemented.
    pub fn verify_block_stark_proof(_block: &Block) -> Result<(), &'static str> {
        Err("aggregate STARK verification is disabled: no production proof verifier is implemented")
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use onuros_node::block::BlockHeader;
    use onuros_node::mining::INITIAL_TARGET_BITS;

    #[test]
    fn proof_generation_and_verification_fail_closed() {
        assert!(CircuitProver::assemble_aggregate_stark_proof(1, &[]).is_err());

        let block = Block {
            header: BlockHeader {
                previous_hash: [0; 32],
                height: 0,
                timestamp: 0,
                state_root: [0; 32],
                transactions_count: 0,
                aggregate_proof_hash: [0; 32],
                coinbase_commitment: [0; 32],
                target_bits: INITIAL_TARGET_BITS,
                nonce: 0,
            },
            public_inputs: Vec::new(),
            aggregate_proof: vec![0xAB; 150_000],
        };
        assert!(CircuitProver::verify_block_stark_proof(&block).is_err());
    }
}
