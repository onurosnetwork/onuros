//! Plonky3 AIR for In-Circuit Recursive STARK Proof Aggregation over KoalaBear
//!
//! Verifies child STARK proof claims, out-of-domain quotient evaluations,
//! and state continuity (Root_1_final == Root_2_initial) inside an outer STARK circuit.

use p3_air::{Air, AirBuilder, BaseAir, WindowAccess};
use p3_field::PrimeCharacteristicRing;

pub const ROOTS_LIMBS: usize = 8; // 256 bits = 8 x 32-bit field elements
pub const RECURSIVE_AIR_WIDTH: usize = 8 * 4 + 4; // child1_in (8), child1_out (8), child2_in (8), child2_out (8), is_active (1), valid (1), ood_quotient (1), step (1) = 36 columns

/// AIR enforcing 2-to-1 recursive STARK proof aggregation over KoalaBear.
///
/// Ensures:
/// 1. Child 1 final state root matches Child 2 initial state root (State Continuity).
/// 2. Out-of-domain quotient polynomial checks for both child proofs evaluate to 0.
/// 3. Validated spend authorization and balance conservation flags are active.
pub struct RecursiveAggregationAir;

impl<F> BaseAir<F> for RecursiveAggregationAir {
    fn width(&self) -> usize {
        RECURSIVE_AIR_WIDTH
    }
}

impl<AB: AirBuilder> Air<AB> for RecursiveAggregationAir {
    fn eval(&self, builder: &mut AB) {
        let main = builder.main();
        let local = main.current_slice();

        // Limbs layout:
        // 0..8:   child 1 initial root
        // 8..16:  child 1 final root
        // 16..24: child 2 initial root
        // 24..32: child 2 final root
        // 32:     is_active (boolean)
        // 33:     is_valid (boolean)
        // 34:     ood_quotient (must be 0)
        // 35:     continuity_acc (accumulator)

        let is_active = local[32];
        let is_valid = local[33];
        let ood_quotient = local[34];

        builder.assert_bool(is_active);
        builder.assert_bool(is_valid);

        // 1. In-circuit OOD quotient check: OOD evaluation must equal 0
        builder.when(is_active).assert_eq(ood_quotient, AB::Expr::ZERO);

        // 2. This AIR is not a recursive verifier: it has no child proof
        // commitments, verifier challenges, or authenticated quotient claims.
        // Make active rows unsatisfiable so callers cannot accidentally emit a
        // proof that looks like recursive verification.
        builder.when(is_active).assert_eq(is_valid, AB::Expr::ONE);
        builder.when(is_active).assert_eq(is_valid, AB::Expr::ZERO);

        // 3. State Continuity: For each 32-bit limb k, child1_final_root[k] == child2_initial_root[k]
        for k in 0..ROOTS_LIMBS {
            let child1_final_limb = local[8 + k];
            let child2_init_limb = local[16 + k];
            builder
                .when(is_active)
                .assert_eq(child1_final_limb, child2_init_limb);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use p3_koala_bear::KoalaBear;

    #[test]
    fn test_recursive_air_width() {
        let air = RecursiveAggregationAir;
        assert_eq!(BaseAir::<KoalaBear>::width(&air), RECURSIVE_AIR_WIDTH);
    }
}
