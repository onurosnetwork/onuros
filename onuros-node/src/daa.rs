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

/// Validates a candidate header against its canonical predecessor context.
///
/// `recent_headers` must be ordered oldest-to-newest and include the current
/// canonical tip. This checks chain extension, expected DAA target, MTP,
/// future-time drift, and proof of work. It is a header-context check only:
/// callers must still validate transaction proofs, rewards, network identity,
/// and the state transition before committing a block.
pub fn validate_header_context(
    header: &BlockHeader,
    recent_headers: &[BlockHeader],
    current_time: u64,
) -> Result<(), &'static str> {
    let tip = recent_headers.last().ok_or("Missing canonical predecessor context")?;
    if recent_headers.len() > MTP_WINDOW {
        return Err("Predecessor context exceeds the canonical MTP window");
    }
    if recent_headers.windows(2).any(|pair| {
        pair[0].height.checked_add(1) != Some(pair[1].height)
            || pair[1].previous_hash != pair[0].hash()
    }) {
        return Err("Canonical predecessor context is not contiguous");
    }
    if recent_headers.iter().any(|historical| {
        !is_valid_compact_target(historical.target_bits)
            || !crate::mining::check_pow(historical)
    }) {
        return Err("Canonical predecessor context contains an invalid header");
    }

    let expected_height = tip.height.checked_add(1)
        .ok_or("Canonical chain height overflow")?;
    if header.height != expected_height {
        return Err("Candidate block height does not extend canonical tip");
    }
    if header.previous_hash != tip.hash() {
        return Err("Candidate block does not reference canonical tip");
    }

    let daa_start = recent_headers.len().saturating_sub(DAA_WINDOW);
    let daa_headers = &recent_headers[daa_start..];
    let expected_bits = calculate_next_target_bits(daa_headers);
    if expected_bits == 0 || header.target_bits != expected_bits {
        return Err("Candidate block target does not match canonical difficulty adjustment");
    }

    verify_timestamp_guards(header, recent_headers, current_time)?;
    if !crate::mining::check_pow(header) {
        return Err("Candidate block does not satisfy proof of work");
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
    fn header_context_enforces_parent_height_daa_timestamp_and_pow() {
        fn mine(mut header: BlockHeader) -> BlockHeader {
            for _ in 0..1_000_000 {
                if crate::mining::check_pow(&header) { return header; }
                header.nonce = header.nonce.wrapping_add(1);
            }
            panic!("test header did not meet proof-of-work target");
        }
        let previous = mine(BlockHeader {
            previous_hash: [0; 32], height: 0, timestamp: 1_000,
            state_root: [0; 32], transactions_count: 0,
            aggregate_proof_hash: [0; 32], coinbase_commitment: [0; 32],
            target_bits: INITIAL_TARGET_BITS, nonce: 0,
        });
        let candidate = mine(BlockHeader {
            previous_hash: previous.hash(), height: 1, timestamp: 1_001,
            state_root: [0; 32], transactions_count: 0,
            aggregate_proof_hash: [0; 32], coinbase_commitment: [0; 32],
            target_bits: INITIAL_TARGET_BITS, nonce: 0,
        });
        assert!(validate_header_context(&candidate, &[previous.clone()], 1_001).is_ok());

        let mut bad_height = candidate.clone();
        bad_height.height = 2;
        assert!(validate_header_context(&bad_height, &[previous.clone()], 1_001).is_err());

        let mut bad_parent = candidate.clone();
        bad_parent.previous_hash = [0xA5; 32];
        assert!(validate_header_context(&bad_parent, &[previous.clone()], 1_001).is_err());

        let wrong_target = mine(BlockHeader {
            previous_hash: previous.hash(), height: 1, timestamp: 1_001,
            state_root: [0; 32], transactions_count: 0,
            aggregate_proof_hash: [0; 32], coinbase_commitment: [0; 32],
            target_bits: 0x207fffff, nonce: 0,
        });
        assert_eq!(
            validate_header_context(&wrong_target, &[previous.clone()], 1_001),
            Err("Candidate block target does not match canonical difficulty adjustment")
        );

        let too_early = mine(BlockHeader {
            previous_hash: previous.hash(), height: 1, timestamp: 999,
            state_root: [0; 32], transactions_count: 0,
            aggregate_proof_hash: [0; 32], coinbase_commitment: [0; 32],
            target_bits: INITIAL_TARGET_BITS, nonce: 0,
        });
        assert_eq!(
            validate_header_context(&too_early, &[previous.clone()], 1_001),
            Err("Block timestamp must be strictly greater than Median-Time-Past")
        );

        let too_far_future = mine(BlockHeader {
            previous_hash: previous.hash(), height: 1, timestamp: 8_202,
            state_root: [0; 32], transactions_count: 0,
            aggregate_proof_hash: [0; 32], coinbase_commitment: [0; 32],
            target_bits: INITIAL_TARGET_BITS, nonce: 0,
        });
        assert_eq!(
            validate_header_context(&too_far_future, &[previous], 1_001),
            Err("Block timestamp exceeds maximum allowable future drift")
        );
    }

    #[test]
    fn header_context_rejects_disconnected_or_oversized_history() {
        let mut first = BlockHeader {
            previous_hash: [0; 32], height: 0, timestamp: 1_000,
            state_root: [0; 32], transactions_count: 0,
            aggregate_proof_hash: [0; 32], coinbase_commitment: [0; 32],
            target_bits: INITIAL_TARGET_BITS, nonce: 0,
        };
        for _ in 0..1_000_000 {
            if crate::mining::check_pow(&first) { break; }
            first.nonce = first.nonce.wrapping_add(1);
        }
        assert!(crate::mining::check_pow(&first));
        let mut second = first.clone();
        second.height = 1;
        second.previous_hash = first.hash();
        second.timestamp = 1_001;
        second.nonce = 0;
        for _ in 0..1_000_000 {
            if crate::mining::check_pow(&second) { break; }
            second.nonce = second.nonce.wrapping_add(1);
        }
        assert!(crate::mining::check_pow(&second));
        let candidate = BlockHeader {
            previous_hash: second.hash(), height: 2, timestamp: 1_002,
            state_root: [0; 32], transactions_count: 0,
            aggregate_proof_hash: [0; 32], coinbase_commitment: [0; 32],
            target_bits: INITIAL_TARGET_BITS, nonce: 0,
        };
        let mut disconnected = second.clone();
        disconnected.previous_hash = [0xCC; 32];
        assert_eq!(
            validate_header_context(&candidate, &[first.clone(), disconnected], 1_002),
            Err("Canonical predecessor context is not contiguous")
        );

        let mut long_history = vec![first; MTP_WINDOW + 1];
        assert_eq!(
            validate_header_context(&candidate, &long_history, 1_002),
            Err("Predecessor context exceeds the canonical MTP window")
        );
        long_history.clear();
    }

    #[test]
    fn header_context_rejects_missing_predecessor_context() {
        let candidate = BlockHeader {
            previous_hash: [0; 32], height: 1, timestamp: 1_001,
            state_root: [0; 32], transactions_count: 0,
            aggregate_proof_hash: [0; 32], coinbase_commitment: [0; 32],
            target_bits: INITIAL_TARGET_BITS, nonce: 0,
        };
        assert_eq!(
            validate_header_context(&candidate, &[], 1_001),
            Err("Missing canonical predecessor context")
        );
    }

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
