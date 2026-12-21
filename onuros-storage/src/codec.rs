//! Canonical Binary Codec for Blocks and Storage Structures

use onuros_node::{Block, BlockHeader};
use onuros_protocol::{WormholePublicInputs, WORMHOLE_PUBLIC_INPUT_BYTES};

pub const LEGACY_HEADER_SERIALIZED_BYTES: usize = 32 + 8 + 8 + 32 + 4 + 32 + 4 + 8; // Exactly 128 bytes
pub const HEADER_SERIALIZED_BYTES: usize = 32 + 8 + 8 + 32 + 4 + 32 + 32 + 4 + 8; // Exactly 160 bytes

/// Encodes a BlockHeader into 160 canonical bytes.
pub fn encode_header(header: &BlockHeader) -> [u8; HEADER_SERIALIZED_BYTES] {
    let mut buf = [0u8; HEADER_SERIALIZED_BYTES];
    buf[0..32].copy_from_slice(&header.previous_hash);
    buf[32..40].copy_from_slice(&header.height.to_le_bytes());
    buf[40..48].copy_from_slice(&header.timestamp.to_le_bytes());
    buf[48..80].copy_from_slice(&header.state_root);
    buf[80..84].copy_from_slice(&header.transactions_count.to_le_bytes());
    buf[84..116].copy_from_slice(&header.aggregate_proof_hash);
    buf[116..148].copy_from_slice(&header.coinbase_commitment);
    buf[148..152].copy_from_slice(&header.target_bits.to_le_bytes());
    buf[152..160].copy_from_slice(&header.nonce.to_le_bytes());
    buf
}

/// Decodes a BlockHeader from canonical bytes (supports both 160-byte v2 and legacy 128-byte v1 headers).
pub fn decode_header(buf: &[u8]) -> Result<BlockHeader, &'static str> {
    // Header decoding is a canonical boundary: accepting a valid prefix with
    // trailing bytes makes format detection ambiguous and can cause callers
    // to validate bytes different from those they actually received.
    if buf.len() == HEADER_SERIALIZED_BYTES {
        let mut previous_hash = [0u8; 32];
        let mut state_root = [0u8; 32];
        let mut aggregate_proof_hash = [0u8; 32];
        let mut coinbase_commitment = [0u8; 32];
        let mut h_bytes = [0u8; 8];
        let mut t_bytes = [0u8; 8];
        let mut c_bytes = [0u8; 4];
        let mut tb_bytes = [0u8; 4];
        let mut n_bytes = [0u8; 8];

        previous_hash.copy_from_slice(&buf[0..32]);
        h_bytes.copy_from_slice(&buf[32..40]);
        t_bytes.copy_from_slice(&buf[40..48]);
        state_root.copy_from_slice(&buf[48..80]);
        c_bytes.copy_from_slice(&buf[80..84]);
        aggregate_proof_hash.copy_from_slice(&buf[84..116]);
        coinbase_commitment.copy_from_slice(&buf[116..148]);
        tb_bytes.copy_from_slice(&buf[148..152]);
        n_bytes.copy_from_slice(&buf[152..160]);

        Ok(BlockHeader {
            previous_hash,
            height: u64::from_le_bytes(h_bytes),
            timestamp: u64::from_le_bytes(t_bytes),
            state_root,
            transactions_count: u32::from_le_bytes(c_bytes),
            aggregate_proof_hash,
            coinbase_commitment,
            target_bits: u32::from_le_bytes(tb_bytes),
            nonce: u64::from_le_bytes(n_bytes),
        })
    } else if buf.len() == LEGACY_HEADER_SERIALIZED_BYTES {
        let mut previous_hash = [0u8; 32];
        let mut state_root = [0u8; 32];
        let mut aggregate_proof_hash = [0u8; 32];
        let mut h_bytes = [0u8; 8];
        let mut t_bytes = [0u8; 8];
        let mut c_bytes = [0u8; 4];
        let mut tb_bytes = [0u8; 4];
        let mut n_bytes = [0u8; 8];

        previous_hash.copy_from_slice(&buf[0..32]);
        h_bytes.copy_from_slice(&buf[32..40]);
        t_bytes.copy_from_slice(&buf[40..48]);
        state_root.copy_from_slice(&buf[48..80]);
        c_bytes.copy_from_slice(&buf[80..84]);
        aggregate_proof_hash.copy_from_slice(&buf[84..116]);
        tb_bytes.copy_from_slice(&buf[116..120]);
        n_bytes.copy_from_slice(&buf[120..128]);

        Ok(BlockHeader {
            previous_hash,
            height: u64::from_le_bytes(h_bytes),
            timestamp: u64::from_le_bytes(t_bytes),
            state_root,
            transactions_count: u32::from_le_bytes(c_bytes),
            aggregate_proof_hash,
            coinbase_commitment: [0u8; 32],
            target_bits: u32::from_le_bytes(tb_bytes),
            nonce: u64::from_le_bytes(n_bytes),
        })
    } else {
        Err("Header buffer must be exactly 128 legacy bytes or 160 v2 bytes")
    }
}

/// Encodes a full Block into canonical binary format, rejecting values that
/// cannot be represented by the wire format or exceed decoder resource limits.
pub fn try_encode_block(block: &Block) -> Result<Vec<u8>, &'static str> {
    if block.public_inputs.len() > 50_000 {
        return Err("Block transaction count exceeds maximum capacity");
    }
    if block.header.transactions_count as usize != block.public_inputs.len() {
        return Err("Header transaction count does not match block inputs");
    }
    if block.aggregate_proof.len() > 10_000_000 {
        return Err("Aggregate proof exceeds 10 MB sanity limit");
    }

    let tx_bytes = block.public_inputs.len()
        .checked_mul(WORMHOLE_PUBLIC_INPUT_BYTES)
        .ok_or("Transaction payload length overflow")?;
    let total_len = HEADER_SERIALIZED_BYTES
        .checked_add(4)
        .and_then(|n| n.checked_add(tx_bytes))
        .and_then(|n| n.checked_add(4))
        .and_then(|n| n.checked_add(block.aggregate_proof.len()))
        .ok_or("Block payload length overflow")?;

    let tx_count = u32::try_from(block.public_inputs.len())
        .map_err(|_| "Transaction count cannot be represented on wire")?;
    let proof_len = u32::try_from(block.aggregate_proof.len())
        .map_err(|_| "Proof length cannot be represented on wire")?;

    let mut out = Vec::new();
    out.try_reserve_exact(total_len)
        .map_err(|_| "Unable to reserve block encoding buffer")?;
    out.extend_from_slice(&encode_header(&block.header));
    out.extend_from_slice(&tx_count.to_le_bytes());
    for pi in &block.public_inputs {
        out.extend_from_slice(&pi.to_bytes());
    }
    out.extend_from_slice(&proof_len.to_le_bytes());
    out.extend_from_slice(&block.aggregate_proof);
    debug_assert_eq!(out.len(), total_len);
    Ok(out)
}

/// Compatibility wrapper for trusted callers. Untrusted or production paths
/// should use the fallible encoder and handle its validation error explicitly.
pub fn encode_block(block: &Block) -> Vec<u8> {
    try_encode_block(block).expect("block exceeds canonical encoding limits")
}

/// Decodes a full Block from canonical binary format (supports v2 160-byte and legacy v1 128-byte headers).
fn decode_block_with_header_size(
    bytes: &[u8],
    header_size: usize,
) -> Result<Block, &'static str> {
    if bytes.len() < header_size + 8 {
        return Err("Block payload too short");
    }

    let header = decode_header(&bytes[..header_size])?;
    let mut cursor = header_size;

    let tx_count = u32::from_le_bytes(
        bytes[cursor..cursor + 4]
            .try_into()
            .map_err(|_| "Missing transaction count")?,
    ) as usize;
    cursor += 4;

    if tx_count > 50_000 {
        return Err("Invalid block: tx_count exceeds maximum block capacity");
    }
    if header.transactions_count as usize != tx_count {
        return Err("Header transaction count does not match serialized transaction count");
    }

    let tx_bytes = tx_count
        .checked_mul(WORMHOLE_PUBLIC_INPUT_BYTES)
        .ok_or("Transaction payload length overflow")?;
    let tx_end = cursor
        .checked_add(tx_bytes)
        .ok_or("Transaction payload length overflow")?;
    if tx_end > bytes.len() {
        return Err("Unexpected EOF while parsing public inputs");
    }

    let mut public_inputs = Vec::with_capacity(tx_count);
    while cursor < tx_end {
        let mut pi_buf = [0u8; WORMHOLE_PUBLIC_INPUT_BYTES];
        pi_buf.copy_from_slice(&bytes[cursor..cursor + WORMHOLE_PUBLIC_INPUT_BYTES]);
        public_inputs.push(WormholePublicInputs::from_bytes(&pi_buf));
        cursor += WORMHOLE_PUBLIC_INPUT_BYTES;
    }

    let proof_len_end = cursor.checked_add(4).ok_or("Proof length offset overflow")?;
    if proof_len_end > bytes.len() {
        return Err("Missing proof length");
    }
    let proof_len = u32::from_le_bytes(
        bytes[cursor..proof_len_end]
            .try_into()
            .map_err(|_| "Missing proof length")?,
    ) as usize;
    cursor = proof_len_end;

    if proof_len > 10_000_000 {
        return Err("Invalid block: aggregate_proof exceeds 10 MB sanity limit");
    }
    let proof_end = cursor
        .checked_add(proof_len)
        .ok_or("Proof payload length overflow")?;
    if proof_end != bytes.len() {
        return Err("Block payload has truncated proof or non-canonical trailing bytes");
    }

    Ok(Block {
        header,
        public_inputs,
        aggregate_proof: bytes[cursor..proof_end].to_vec(),
    })
}

/// Decodes only the header from a canonical stored block without allocating
/// transaction inputs or copying the aggregate proof. Both legacy and v2
/// layouts are checked against the complete payload length; ambiguous layouts
/// are rejected exactly as in the full block decoder.
pub fn decode_block_header(bytes: &[u8]) -> Result<BlockHeader, &'static str> {
    fn candidate(bytes: &[u8], header_size: usize) -> Result<BlockHeader, &'static str> {
        if bytes.len() < header_size + 8 {
            return Err("Block payload too short");
        }
        let header = decode_header(&bytes[..header_size])?;
        let mut cursor = header_size;
        let tx_count = u32::from_le_bytes(
            bytes[cursor..cursor + 4].try_into().map_err(|_| "Missing transaction count")?,
        ) as usize;
        cursor += 4;
        if tx_count > 50_000 || header.transactions_count as usize != tx_count {
            return Err("Invalid block transaction count");
        }
        let tx_bytes = tx_count.checked_mul(WORMHOLE_PUBLIC_INPUT_BYTES)
            .ok_or("Transaction payload length overflow")?;
        cursor = cursor.checked_add(tx_bytes).ok_or("Transaction payload length overflow")?;
        let proof_len_end = cursor.checked_add(4).ok_or("Proof length offset overflow")?;
        if proof_len_end > bytes.len() {
            return Err("Missing proof length");
        }
        let proof_len = u32::from_le_bytes(
            bytes[cursor..proof_len_end].try_into().map_err(|_| "Missing proof length")?,
        ) as usize;
        if proof_len > 10_000_000 {
            return Err("Aggregate proof exceeds maximum size");
        }
        let expected_len = proof_len_end.checked_add(proof_len)
            .ok_or("Proof payload length overflow")?;
        if expected_len != bytes.len() {
            return Err("Block payload has truncated proof or non-canonical trailing bytes");
        }
        Ok(header)
    }

    match (
        candidate(bytes, HEADER_SERIALIZED_BYTES),
        candidate(bytes, LEGACY_HEADER_SERIALIZED_BYTES),
    ) {
        (Ok(header), Err(_)) | (Err(_), Ok(header)) => Ok(header),
        (Ok(_), Ok(_)) => Err("Ambiguous block header encoding; explicit format version required"),
        (Err(_), Err(_)) => Err("Block payload is not a valid canonical v1 or v2 encoding"),
    }
}

/// Decodes a full Block from canonical binary format. Legacy and v2 layouts are
/// attempted independently; ambiguous payloads are rejected rather than guessed.
pub fn decode_block(bytes: &[u8]) -> Result<Block, &'static str> {
    let v2 = decode_block_with_header_size(bytes, HEADER_SERIALIZED_BYTES);
    let legacy = decode_block_with_header_size(bytes, LEGACY_HEADER_SERIALIZED_BYTES);

    match (v2, legacy) {
        (Ok(block), Err(_)) | (Err(_), Ok(block)) => Ok(block),
        (Ok(_), Ok(_)) => Err("Ambiguous block header encoding; explicit format version required"),
        (Err(_), Err(_)) => Err("Block payload is not a valid canonical v1 or v2 encoding"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn header_decoder_rejects_trailing_and_noncanonical_lengths() {
        let header = BlockHeader {
            previous_hash: [0x11; 32],
            height: 7,
            timestamp: 1_700_000_000,
            state_root: [0x22; 32],
            transactions_count: 0,
            aggregate_proof_hash: [0x33; 32],
            coinbase_commitment: [0x44; 32],
            target_bits: 0x1f07ffff,
            nonce: 9,
        };
        let encoded = encode_header(&header);
        assert_eq!(decode_header(&encoded).unwrap(), header);

        let mut with_trailing = encoded.to_vec();
        with_trailing.push(0);
        assert!(decode_header(&with_trailing).is_err());

        assert!(decode_header(&encoded[..HEADER_SERIALIZED_BYTES - 1]).is_err());
        assert!(decode_header(&encoded[..LEGACY_HEADER_SERIALIZED_BYTES]).is_ok());

        let mut unsupported = vec![0u8; LEGACY_HEADER_SERIALIZED_BYTES + 1];
        assert!(decode_header(&unsupported).is_err());
        unsupported.resize(HEADER_SERIALIZED_BYTES + 1, 0);
        assert!(decode_header(&unsupported).is_err());
    }

    #[test]
    fn fallible_block_encoder_rejects_noncanonical_or_oversized_blocks() {
        let header = BlockHeader {
            previous_hash: [0x11; 32],
            height: 1,
            timestamp: 1,
            state_root: [0x22; 32],
            transactions_count: 0,
            aggregate_proof_hash: [0x33; 32],
            coinbase_commitment: [0x44; 32],
            target_bits: 0x1f07ffff,
            nonce: 0,
        };
        let mut block = Block {
            header,
            public_inputs: Vec::new(),
            aggregate_proof: Vec::new(),
        };
        assert!(try_encode_block(&block).is_ok());

        block.header.transactions_count = 1;
        assert_eq!(
            try_encode_block(&block).unwrap_err(),
            "Header transaction count does not match block inputs"
        );
        block.header.transactions_count = 0;
        block.aggregate_proof = vec![0; 10_000_001];
        assert_eq!(
            try_encode_block(&block).unwrap_err(),
            "Aggregate proof exceeds 10 MB sanity limit"
        );
    }

    #[test]
    fn test_block_encoding_roundtrip() {
        let header = BlockHeader {
            previous_hash: [0x11; 32],
            height: 42,
            timestamp: 1700000000,
            state_root: [0x22; 32],
            transactions_count: 1,
            aggregate_proof_hash: [0x33; 32],
            coinbase_commitment: [0x44; 32],
            target_bits: 0x1f07ffff,
            nonce: 12345678,
        };

        let pi = WormholePublicInputs {
            anchor: [0xAA; 32],
            nullifier: [0xBB; 32],
            output_commitment: [0xCC; 32],
            fee: 5_000,
            flags: 0,
        };

        let original_block = Block {
            header,
            public_inputs: vec![pi],
            aggregate_proof: vec![0xDE, 0xAD, 0xBE, 0xEF],
        };

        let encoded = encode_block(&original_block);
        let decoded = decode_block(&encoded).expect("decode failed");
        assert_eq!(decode_block_header(&encoded).unwrap(), original_block.header);

        // Header-only decoding must still validate the complete framing and
        // reject malformed lengths without allocating transaction/proof data.
        let mut truncated = encoded.clone();
        truncated.pop();
        assert!(decode_block_header(&truncated).is_err());
        let mut trailing = encoded.clone();
        trailing.push(0);
        assert!(decode_block_header(&trailing).is_err());

        assert_eq!(original_block.header, decoded.header);
        assert_eq!(original_block.public_inputs, decoded.public_inputs);
        assert_eq!(original_block.aggregate_proof, decoded.aggregate_proof);

        let mut mismatched_count = encoded.clone();
        mismatched_count[HEADER_SERIALIZED_BYTES..HEADER_SERIALIZED_BYTES + 4]
            .copy_from_slice(&0u32.to_le_bytes());
        assert!(decode_block_with_header_size(&mismatched_count, HEADER_SERIALIZED_BYTES).is_err());

        let mut trailing_data = encoded.clone();
        trailing_data.push(0x99);
        assert!(decode_block_with_header_size(&trailing_data, HEADER_SERIALIZED_BYTES).is_err());
        assert!(decode_block(&trailing_data).is_err());
    }
}

