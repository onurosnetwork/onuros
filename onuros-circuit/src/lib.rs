#![cfg_attr(not(feature = "std"), no_std)]

#[cfg(feature = "std")]
extern crate std;

pub mod field_adapter;
pub mod mayo_air;
pub mod recursive_air;
pub mod stark_engine;
pub mod wormhole_air;
pub mod privacy_pools;

pub use p3_koala_bear::KoalaBear;
pub use recursive_air::{RecursiveAggregationAir, RECURSIVE_AIR_WIDTH};
pub use wormhole_air::{MultiSlotTransitionAir, WormholeTransitionAir, MULTI_SLOT_AIR_WIDTH, WORMHOLE_AIR_WIDTH};
pub use privacy_pools::{InnocenceAir, generate_innocence_trace};

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_koalabear_initialization() {
        let one = KoalaBear::new(1);
        let zero = KoalaBear::new(0);
        assert_ne!(one, zero);
        assert_eq!(one + zero, one);
    }
}
