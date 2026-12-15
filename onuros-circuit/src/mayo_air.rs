//! Experimental nibble/arithmetic AIR. This is NOT a MAYO-3 signature-verification circuit.
//! It does not load the MAYO public-key matrices, reconstruct the signed message relation,
//! or prove that the supplied terms came from a valid MAYO signature.

use p3_air::{Air, AirBuilder, BaseAir, WindowAccess};
use p3_field::PrimeCharacteristicRing;

pub const MAYO_BASE_COLS: usize = 6; // s_i, s_j, p_val, e_coeff, acc, is_final
pub const MAYO_NIBBLE_BITS: usize = 8; // 4 bits for s_i, 4 bits for s_j
pub const MAYO_AIR_WIDTH: usize = MAYO_BASE_COLS + MAYO_NIBBLE_BITS; // 14 columns

/// Reconstructs a field expression from an array of boolean bit variables.
pub fn reconstruct_bits<AB: AirBuilder>(bits: &[AB::Var]) -> AB::Expr {
    bits.iter()
        .enumerate()
        .fold(AB::Expr::ZERO, |sum, (i, &bit)| {
            sum + bit * AB::Expr::from_u32(1 << i)
        })
}

/// AIR for evaluating the whipped quadratic forms of MAYO-3 over KoalaBear.
///
/// Trace columns layout:
/// - col 0: `s_i` (Signature limb i in KoalaBear)
/// - col 1: `s_j` (Signature limb j in KoalaBear)
/// - col 2: `p_val` (Public form coefficient P_l[i,j])
/// - col 3: `e_coeff` (Whipping coefficient E[i,j])
/// - col 4: `acc` (Running accumulator for this equation)
/// - col 5: `is_final` (Flag: 1 if this row completes an equation evaluation, else 0)
/// - col 6..10: `s_i_bits` (4 boolean bits proving s_i in 0..15)
/// - col 10..14: `s_j_bits` (4 boolean bits proving s_j in 0..15)
pub struct MayoEvaluationAir;

impl<F> BaseAir<F> for MayoEvaluationAir {
    fn width(&self) -> usize {
        MAYO_AIR_WIDTH
    }
}

impl<AB: AirBuilder> Air<AB> for MayoEvaluationAir {
    fn eval(&self, builder: &mut AB) {
        let main = builder.main();
        let local = main.current_slice();
        let next = main.next_slice();

        let s_i = local[0];
        let s_j = local[1];
        let p_val = local[2];
        let e_coeff = local[3];
        let acc = local[4];
        let is_final = local[5];

        let next_acc = next[4];

        // 1. Constrain is_final to be Boolean: is_final * (1 - is_final) = 0
        builder.assert_bool(is_final);

        // 2. Strict 4-bit nibble decomposition for s_i and s_j (proves s_i, s_j in GF(16))
        let si_bits = &local[6..10];
        let sj_bits = &local[10..14];

        for &bit in si_bits {
            builder.assert_bool(bit);
        }
        for &bit in sj_bits {
            builder.assert_bool(bit);
        }

        let recon_si = reconstruct_bits::<AB>(si_bits);
        let recon_sj = reconstruct_bits::<AB>(sj_bits);
        builder.assert_eq(s_i, recon_si);
        builder.assert_eq(s_j, recon_sj);

        // 3. Quadratic term product: term = e_coeff * (s_i * p_val * s_j)
        let term = e_coeff * s_i * p_val * s_j;

        // 4. Accumulator transition:
        // When not final (is_final == 0): next_acc = acc + term
        let not_final = AB::Expr::ONE - is_final.into();
        builder
            .when_transition()
            .when(not_final)
            .assert_eq(next_acc, acc + term);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use p3_koala_bear::KoalaBear;

    #[test]
    fn test_air_width() {
        let air = MayoEvaluationAir;
        assert_eq!(BaseAir::<KoalaBear>::width(&air), MAYO_AIR_WIDTH);
    }
}
