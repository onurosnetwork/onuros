//! Difficulty Adjustment Algorithm (DAA) & Timestamp Guards

use crate::block::BlockHeader;
use crate::mining::{bits_to_target, is_valid_compact_target, target_to_bits, INITIAL_TARGET_BITS};

/// Desired target time between blocks in seconds (5s for high-throughput consensus)
pub const TARGET_BLOCK_INTERVAL_SECS: u64 = 5;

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

    // Saturation prevents u64 overflow near the timestamp limit.
    let latest_allowed = current_time.saturating_add(MAX_FUTURE_TIME_DRIFT_SECS);
    if header.timestamp > latest_allowed {
        return Err("Block timestamp exceeds maximum allowable future drift");
    }

    Ok(())
}

/// Computes the next target bits using a damped proportional adjustment algorithm.
pub fn calculate_next_target_bits(window_headers: &[BlockHeader]) -> u32 {
    if window_headers.iter().any(|header| !is_valid_compact_target(header.target_bits))
        || window_headers.windows(2).any(|pair| {
            pair[1].height != pair[0].height.saturating_add(1)
                || pair[1].previous_hash != pair[0].hash()
        })
    {
        return 0;
    }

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
    if current_target == [0; 32] {
        // Invalid historical difficulty must not silently reset to an easier
        // default target. Zero is invalid and fails closed.
        return 0;
    }

    // Consensus difficulty uses integer arithmetic only; floating-point
    // rounding must not vary across architectures.
    let numerator = clamped_time as u16;
    let denominator = target_time as u16;
    let mut product = [0u8; 33];
    let mut carry = 0u16;
    for i in (0..32).rev() {
        let value = current_target[i] as u16 * numerator + carry;
        product[i + 1] = (value & 0xff) as u8;
        carry = value >> 8;
    }
    product[0] = carry as u8;

    let mut scaled = [0u8; 32];
    let mut remainder = 0u16;
    let mut overflow = false;
    for i in 0..33 {
        let value = remainder * 256 + product[i] as u16;
        let quotient = value / denominator;
        remainder = value % denominator;
        if i == 0 {
            overflow |= quotient != 0;
        } else {
            scaled[i - 1] = quotient as u8;
        }
    }

    // Do not let the DAA make mining easier than the configured pow limit.
    let pow_limit = bits_to_target(INITIAL_TARGET_BITS);
    if overflow || scaled > pow_limit {
        scaled = pow_limit;
    }

    target_to_bits(&scaled)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_mtp_calculation() {
        let mut headers = Vec::new();
        for i in 0..11 {
            let previous_hash = headers.last().map(BlockHeader::hash).unwrap_or([0; 32]);
            headers.push(BlockHeader {
                previous_hash,
                height: i,
                timestamp: 1000 + i * 10,
                state_root: [0; 32],
                transactions_count: 0,
                aggregate_proof_hash: [0; 32],
            coinbase_commitment: [0u8; 32],
                target_bits: INITIAL_TARGET_BITS,
                nonce: 0,
            });
        }

        let mtp = calculate_median_time_past(&headers);
        assert_eq!(mtp, 1050); // Median of 1000, 1010, ... 1100 is 1050
    }
    #[test]
    fn future_time_guard_saturates_without_overflow() {
        let header = BlockHeader {
            previous_hash: [0; 32],
            height: 1,
            timestamp: u64::MAX,
            state_root: [0; 32],
            transactions_count: 0,
            aggregate_proof_hash: [0; 32],
            coinbase_commitment: [0; 32],
            target_bits: INITIAL_TARGET_BITS,
            nonce: 0,
        };
        assert!(verify_timestamp_guards(&header, &[], u64::MAX).is_ok());
        assert!(verify_timestamp_guards(&header, &[], 0).is_err());
    }

    #[test]
    fn difficulty_adjustment_is_bounded_and_rejects_invalid_history() {
        let mut headers = Vec::new();
        for i in 0..DAA_WINDOW {
            let previous_hash = headers.last().map(BlockHeader::hash).unwrap_or([0; 32]);
            headers.push(BlockHeader {
                previous_hash,
                height: i as u64,
                timestamp: 1_000 + i as u64,
                state_root: [0; 32],
                transactions_count: 0,
                aggregate_proof_hash: [0; 32],
                coinbase_commitment: [0; 32],
                target_bits: INITIAL_TARGET_BITS,
                nonce: i as u64,
            });
        }
        let bits = calculate_next_target_bits(&headers);
        assert!(crate::mining::is_valid_compact_target(bits));
        assert!(bits_to_target(bits) <= bits_to_target(INITIAL_TARGET_BITS));

        headers.last_mut().unwrap().target_bits = 0x2100ffff;
        assert_eq!(calculate_next_target_bits(&headers), 0);
    }

}
