//! Experimental continuity-only AIR over KoalaBear.
//!
//! SECURITY LIMITATION: this module is NOT a recursive STARK verifier. Its trace
//! contains no child proof bytes, commitments, transcript state, FRI queries,
//! Merkle authentication paths, or authenticated OOD evaluations. The is_valid
//! and ood_quotient columns are witness-supplied values, not cryptographic
//! verification results. The constraints below only check that those witness
//! flags have chosen values and that two supplied state-root limb arrays match.
//! Production recursive proving and verification must remain disabled.

use p3_air::{Air, AirBuilder, BaseAir, WindowAccess};
use p3_field::PrimeCharacteristicRing;

pub const ROOTS_LIMBS: usize = 8; // 256 bits = 8 x 32-bit field elements
pub const RECURSIVE_AIR_WIDTH: usize = 8 * 4 + 4; // child1_in (8), child1_out (8), child2_in (8), child2_out (8), is_active (1), valid (1), ood_quotient (1), step (1) = 36 columns

/// Experimental AIR for checking continuity between two supplied state roots.
///
/// This does not verify either child STARK proof. In particular, is_valid and
/// ood_quotient are witness claims apart from being required to equal one and
/// zero respectively on active rows. Do not use this AIR to accept blocks,
/// checkpoints, spends, or any consensus statement.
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

        // This constrains a witness column; it does NOT evaluate a child OOD quotient.
        builder.when(is_active).assert_eq(ood_quotient, AB::Expr::ZERO);

        // This constrains a witness-supplied flag; it does NOT verify a child proof.
        builder.when(is_active).assert_eq(is_valid, AB::Expr::ONE);

        // Continuity only: for each limb, the two supplied root values must match.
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
