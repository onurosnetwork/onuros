//! Disabled capacity benchmark placeholder.
//!
//! The former test reported sustained TPS and block-size figures using
//! fabricated aggregate proof bytes and a verifier that only checked a
//! payload marker/hash. Those figures are not valid consensus performance
//! measurements. Re-enable a real benchmark only after a sound aggregate
//! prover and independent verifier are implemented and integrated.

use onuros_daemon::CircuitProver;

#[test]
fn aggregate_proof_generation_and_verification_fail_closed() {
    assert!(
        CircuitProver::assemble_aggregate_stark_proof(1, &[]).is_err(),
        "proof generation must remain disabled without a complete transaction AIR"
    );
}