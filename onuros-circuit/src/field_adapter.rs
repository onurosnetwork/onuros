//! Integer encoding helpers between GF(16) nibble values and KoalaBear.
//!
//! These functions are NOT a field homomorphism: mapping nibble integers into KoalaBear
//! does not preserve GF(16) multiplication. Do not use this adapter to claim or prove
//! MAYO-3 field arithmetic inside a KoalaBear AIR.

use mayo_core::GF16;
use p3_field::PrimeField32;
use p3_koala_bear::KoalaBear;

/// Embeds an F_16 element into KoalaBear field
#[inline(always)]
pub fn gf16_to_koala(elem: GF16) -> KoalaBear {
    KoalaBear::new(elem.value() as u32)
}

/// Converts a 4-bit nibble from KoalaBear back to GF16
#[inline(always)]
pub fn koala_to_gf16(val: KoalaBear) -> GF16 {
    let u = val.as_canonical_u32() as u8;
    GF16::new(u)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_field_embedding() {
        for i in 0..16 {
            let g = GF16::new(i);
            let k = gf16_to_koala(g);
            let g2 = koala_to_gf16(k);
            assert_eq!(g, g2);
        }
    }
}
