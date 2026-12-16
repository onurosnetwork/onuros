//! Fail-closed transaction proof interface.
//!
//! Host-side semantic checks are not a STARK proof. No sound aggregate prover
//! or independent production verifier is implemented in this repository yet.
//! Consensus must reject blocks until those components are complete.

use onuros_node::Block;
use onuros_protocol::WormholeTransaction;

/// Reserved legacy identifier. It must never be treated as proof authenticity.
pub const AGGREGATE_PROOF_MAGIC: &[u8] = b"ONRS_PLONKY3_KOALABEAR_AGGREGATE_V1";

pub struct CircuitProver;

impl CircuitProver {
    /// Host-side semantic preflight only; this does not execute an AIR circuit.
    pub fn validate_batch_air_constraints(
        transactions: &[WormholeTransaction],
    ) -> Result<(), &'static str> {
        Self::validate_batch_air_constraints_with_mtp(transactions, u64::MAX)
    }

    /// Host-side transaction checks only; no cryptographic proof is generated.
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

    #[test]
    fn proof_generation_fails_closed() {
        assert!(CircuitProver::assemble_aggregate_stark_proof(1, &[]).is_err());
    }
}
