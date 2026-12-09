//! Difficulty Adjustment Algorithm (DAA) & Timestamp Guards

use crate::block::BlockHeader;
use crate::mining::{bits_to_target, target_to_bits, INITIAL_TARGET_BITS};

/// Desired target time between blocks in seconds (e.g. 10s for high throughput)
pub const TARGET_BLOCK_INTERVAL_SECS: u64 = 10;

/// Number of blocks in difficulty calculation window
pub const DAA_WINDOW: usize = 10;

/// Maximum allowable future drift for a block timestamp (2 hours)
pub const MAX_FUTURE_TIME_DRIFT_SECS: u64 = 7200;

/// Number of blocks used to compute Median-Time-Past (MTP)
pub const MTP_WINDOW: usize = 11;

/// Computes the Median-Time-Past (MTP) of the most recent blocks.
pub fn calculate_median_time_past(recent_headers: &[BlockHeader]) -> u64 {
    if recent_headers.is_empty() {
        return 0;
    }
    let take_count = recent_headers.len().min(MTP_WINDOW);
    let mut timestamps: Vec<u64> = recent_headers
        .iter()
        .rev()
        .take(take_count)
        .map(|h| h.timestamp)
        .collect();
    timestamps.sort_unstable();
    timestamps[timestamps.len() / 2]
}

/// Verifies that a block's timestamp obeys MTP and future drift guards.
pub fn verify_timestamp_guards(
    header: &BlockHeader,
    recent_headers: &[BlockHeader],
    current_time: u64,
) -> Result<(), &'static str> {
    let mtp = calculate_median_time_past(recent_headers);
    if header.timestamp <= mtp && !recent_headers.is_empty() {
        return Err("Block timestamp must be strictly greater than Median-Time-Past");
    }

    if header.timestamp > current_time + MAX_FUTURE_TIME_DRIFT_SECS {
        return Err("Block timestamp exceeds maximum allowable future drift");
    }

    Ok(())
}

/// Computes the next target bits using a damped proportional adjustment algorithm.
pub fn calculate_next_target_bits(window_headers: &[BlockHeader]) -> u32 {
    if window_headers.len() < DAA_WINDOW {
        return window_headers.last().map(|h| h.target_bits).unwrap_or(INITIAL_TARGET_BITS);
    }

    let start_block = &window_headers[window_headers.len() - DAA_WINDOW];
    let end_block = window_headers.last().unwrap();

    let actual_time = if end_block.timestamp > start_block.timestamp {
        end_block.timestamp - start_block.timestamp
    } else {
        1
    };

    let target_time = (DAA_WINDOW as u64 - 1) * TARGET_BLOCK_INTERVAL_SECS;

    // Dampen adjustment factor: clamp between 1/4 and 4x
    let clamped_time = actual_time.clamp(target_time / 4, target_time * 4);

    let current_target = bits_to_target(end_block.target_bits);

    // Scale target: new_target = current_target * (clamped_time / target_time)
    let mut new_target = current_target;
    let factor = clamped_time as f64 / target_time as f64;

    // Approximate scaling on 256-bit target
    let mut carry = 0u64;
    for i in (0..32).rev() {
        let val = (new_target[i] as u64 as f64 * factor) as u64 + carry;
        new_target[i] = (val & 0xFF) as u8;
        carry = val >> 8;
    }

    let bits = target_to_bits(&new_target);
    if bits == 0 {
        INITIAL_TARGET_BITS
    } else {
        bits
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_mtp_calculation() {
        let mut headers = Vec::new();
        for i in 0..11 {
            headers.push(BlockHeader {
                previous_hash: [0; 32],
                height: i,
                timestamp: 1000 + i * 10,
                state_root: [0; 32],
                transactions_count: 0,
                aggregate_proof_hash: [0; 32],
                target_bits: INITIAL_TARGET_BITS,
                nonce: 0,
            });
        }

        let mtp = calculate_median_time_past(&headers);
        assert_eq!(mtp, 1050); // Median of 1000, 1010, ... 1100 is 1050
    }
}
