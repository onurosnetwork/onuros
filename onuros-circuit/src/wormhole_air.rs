//! Plonky3 AIR for Wormhole State Transitions with Strict 29-bit Range Checks
//!
//! Enforces exact balance conservation and proves each value < 2^29 < p/2,
//! preventing finite-field wrap-around inflation attacks modulo KoalaBear prime p.

use p3_air::{Air, AirBuilder, BaseAir, WindowAccess};
use p3_field::PrimeCharacteristicRing;

pub const WORMHOLE_AIR_BASE_COLS: usize = 11;
pub const BITS_LO: usize = 15;
pub const BITS_HI: usize = 14;
pub const BITS_PER_VAL: usize = BITS_LO + BITS_HI; // 29 bits total (< 2^29 = 536,870,912 < p/2 = 1,065,353,216)
pub const TOTAL_RANGE_BITS: usize = BITS_PER_VAL * 3; // 29 * 3 = 87 bits
pub const WORMHOLE_AIR_WIDTH: usize = WORMHOLE_AIR_BASE_COLS + TOTAL_RANGE_BITS; // 11 + 87 = 98 columns

pub const MULTI_SLOT_BASE_COLS: usize = 8;
pub const MULTI_SLOT_RANGE_BITS: usize = BITS_PER_VAL * 2; // 29 in + 29 out = 58 bits
pub const MULTI_SLOT_AIR_WIDTH: usize = MULTI_SLOT_BASE_COLS + MULTI_SLOT_RANGE_BITS; // 8 + 58 = 66 columns

/// Reconstructs a field expression from an array of boolean bit variables.
pub fn reconstruct_bits<AB: AirBuilder>(bits: &[AB::Var]) -> AB::Expr {
    bits.iter()
        .enumerate()
        .fold(AB::Expr::ZERO, |sum, (i, &bit)| {
            sum + bit * AB::Expr::from_u32(1 << i)
        })
}

/// AIR for Wormhole State Transitions (Balance & Range Proofs)
pub struct WormholeTransitionAir;

impl<F> BaseAir<F> for WormholeTransitionAir {
    fn width(&self) -> usize {
        WORMHOLE_AIR_WIDTH
    }
}

impl<AB: AirBuilder> Air<AB> for WormholeTransitionAir {
    fn eval(&self, builder: &mut AB) {
        let main = builder.main();
        let local = main.current_slice();

        let input_value = local[0];
        let output_value = local[1];
        let fee = local[2];
        let is_active = local[4];

        let in_lo = local[5];
        let in_hi = local[6];
        let out_lo = local[7];
        let out_hi = local[8];
        let fee_lo = local[9];
        let fee_hi = local[10];

        // 1. Constrain is_active to be boolean
        builder.assert_bool(is_active);

        // 2. Range decomposition: 87 boolean bits
        let bit_cols = &local[WORMHOLE_AIR_BASE_COLS..WORMHOLE_AIR_WIDTH];
        for &bit in bit_cols {
            builder.assert_bool(bit);
        }

        // 3. Reconstruct input_value from 29 bits (15 bits lo, 14 bits hi)
        let recon_in_lo = reconstruct_bits::<AB>(&bit_cols[0..15]);
        let recon_in_hi = reconstruct_bits::<AB>(&bit_cols[15..29]);
        builder.assert_eq(in_lo, recon_in_lo);
        builder.assert_eq(in_hi, recon_in_hi);
        builder.assert_eq(input_value, in_lo + in_hi * AB::Expr::from_u32(1 << 15));

        // 4. Reconstruct output_value from 29 bits
        let recon_out_lo = reconstruct_bits::<AB>(&bit_cols[29..44]);
        let recon_out_hi = reconstruct_bits::<AB>(&bit_cols[44..58]);
        builder.assert_eq(out_lo, recon_out_lo);
        builder.assert_eq(out_hi, recon_out_hi);
        builder.assert_eq(output_value, out_lo + out_hi * AB::Expr::from_u32(1 << 15));

        // 5. Reconstruct fee from 29 bits
        let recon_fee_lo = reconstruct_bits::<AB>(&bit_cols[58..73]);
        let recon_fee_hi = reconstruct_bits::<AB>(&bit_cols[73..87]);
        builder.assert_eq(fee_lo, recon_fee_lo);
        builder.assert_eq(fee_hi, recon_fee_hi);
        builder.assert_eq(fee, fee_lo + fee_hi * AB::Expr::from_u32(1 << 15));

        // 6. Constrain balance conservation: input_value == output_value + fee when active
        builder
            .when(is_active)
            .assert_eq(input_value, output_value + fee);
    }
}

/// AIR for Multi-Input / Multi-Output (M-in / N-out) Tiered Shielded Transactions.
///
/// Features:
/// - Supports 2x2, 4x8, and arbitrary multi-slot transactions via linked row accumulation.
/// - Enforces 29-bit range checks on every input and output note.
/// - Proves dummy slots have zero value.
/// - Proves overall balance conservation: sum(inputs) == sum(outputs) + fee.
pub struct MultiSlotTransitionAir;

impl<F> BaseAir<F> for MultiSlotTransitionAir {
    fn width(&self) -> usize {
        MULTI_SLOT_AIR_WIDTH
    }
}

impl<AB: AirBuilder> Air<AB> for MultiSlotTransitionAir {
    fn eval(&self, builder: &mut AB) {
        let main = builder.main();
        let local = main.current_slice();
        let next = main.next_slice();

        let in_val = local[0];
        let out_val = local[1];
        let fee = local[2];
        let acc = local[3];
        let is_active = local[4];
        let is_final = local[5];
        let in_is_dummy = local[6];
        let out_is_dummy = local[7];

        let next_acc = next[3];

        // The accumulator is part of the statement: pin its initial value to
        // zero so a prover cannot offset the final balance equation.
        builder.when_first_row().assert_eq(is_active, AB::Expr::ONE);
        builder.when_first_row().assert_eq(acc, AB::Expr::ZERO);

        // 1. Boolean flags
        builder.assert_bool(is_active);
        builder.assert_bool(is_final);
        builder.assert_bool(in_is_dummy);
        builder.assert_bool(out_is_dummy);

        // 2. Range decomposition: 58 boolean bits (29 in + 29 out)
        let bit_cols = &local[MULTI_SLOT_BASE_COLS..MULTI_SLOT_AIR_WIDTH];
        for &bit in bit_cols {
            builder.assert_bool(bit);
        }

        let recon_in_lo = reconstruct_bits::<AB>(&bit_cols[0..15]);
        let recon_in_hi = reconstruct_bits::<AB>(&bit_cols[15..29]);
        let recon_in = recon_in_lo + recon_in_hi * AB::Expr::from_u32(1 << 15);
        builder.assert_eq(in_val, recon_in);

        let recon_out_lo = reconstruct_bits::<AB>(&bit_cols[29..44]);
        let recon_out_hi = reconstruct_bits::<AB>(&bit_cols[44..58]);
        let recon_out = recon_out_lo + recon_out_hi * AB::Expr::from_u32(1 << 15);
        builder.assert_eq(out_val, recon_out);

        // 3. Dummy slot value checks: Dummy slots MUST have 0 value
        builder.when(in_is_dummy).assert_eq(in_val, AB::Expr::ZERO);
        builder.when(out_is_dummy).assert_eq(out_val, AB::Expr::ZERO);

        // 4. Accumulator transitions:
        // When not final: next_acc == acc + in_val - out_val
        let not_final = AB::Expr::ONE - is_final.into();
        builder
            .when_transition()
            .when(is_active)
            .when(not_final.clone())
            .assert_eq(next_acc, acc + in_val - out_val);

        // Active rows must form one contiguous prefix. The final active row
        // must carry the terminal marker, and a terminal marker cannot appear
        // before another active row.
        builder
            .when_transition()
            .when(is_active)
            .when(not_final)
            .assert_eq(next[4], AB::Expr::ONE);
        builder
            .when_transition()
            .when(is_active)
            .when(is_final)
            .assert_eq(next[4], AB::Expr::ZERO);
        builder
            .when_transition()
            .when(is_active)
            .when(AB::Expr::ONE - next[4])
            .assert_eq(is_final, AB::Expr::ONE);
        builder
            .when_transition()
            .when(is_final)
            .assert_eq(next[4], AB::Expr::ZERO);

        // When final: current balance must equal fee
        builder
            .when(is_active)
            .when(is_final)
            .assert_eq(acc + in_val - out_val, fee);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use p3_koala_bear::KoalaBear;

    #[test]
    fn test_air_widths() {
        assert_eq!(BaseAir::<KoalaBear>::width(&WormholeTransitionAir), WORMHOLE_AIR_WIDTH);
        assert_eq!(BaseAir::<KoalaBear>::width(&MultiSlotTransitionAir), MULTI_SLOT_AIR_WIDTH);
    }
}
