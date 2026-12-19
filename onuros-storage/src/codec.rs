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
    if buf.len() >= HEADER_SERIALIZED_BYTES {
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
    } else if buf.len() >= LEGACY_HEADER_SERIALIZED_BYTES {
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
        Err("Header buffer too short")
    }
}

/// Encodes a full Block into canonical binary format.
pub fn encode_block(block: &Block) -> Vec<u8> {
    let mut out = Vec::with_capacity(block.size_bytes());

    // 1. Header (160 bytes)
    out.extend_from_slice(&encode_header(&block.header));

    // 2. Transactions count (4 bytes)
    let tx_count = block.public_inputs.len() as u32;
    out.extend_from_slice(&tx_count.to_le_bytes());

    // 3. 112-byte public inputs
    for pi in &block.public_inputs {
        out.extend_from_slice(&pi.to_bytes());
    }

    // 4. Proof length (4 bytes) and payload
    let proof_len = block.aggregate_proof.len() as u32;
    out.extend_from_slice(&proof_len.to_le_bytes());
    out.extend_from_slice(&block.aggregate_proof);

    out
}

/// Decodes a full Block from canonical binary format (supports v2 160-byte and legacy v1 128-byte headers).
pub fn decode_block(bytes: &[u8]) -> Result<Block, &'static str> {
    if bytes.len() < LEGACY_HEADER_SERIALIZED_BYTES + 8 {
        return Err("Block payload too short");
    }

    // Intelligently detect header layout:
    let is_v2 = if bytes.len() >= HEADER_SERIALIZED_BYTES + 8 {
        let count = u32::from_le_bytes(
            bytes[HEADER_SERIALIZED_BYTES..HEADER_SERIALIZED_BYTES + 4]
                .try_into()
                .map_err(|_| "Missing v2 transaction count")?,
        ) as usize;
        count <= 50_000
            && count
                .checked_mul(WORMHOLE_PUBLIC_INPUT_BYTES)
                .and_then(|tx_bytes| HEADER_SERIALIZED_BYTES.checked_add(8)?.checked_add(tx_bytes))
                .map(|expected_min| expected_min <= bytes.len())
                .unwrap_or(false)
    } else {
        false
    };

    let header_size = if is_v2 { HEADER_SERIALIZED_BYTES } else { LEGACY_HEADER_SERIALIZED_BYTES };
    let header = decode_header(&bytes[0..header_size])?;
    let mut cursor = header_size;

    let mut count_bytes = [0u8; 4];
    count_bytes.copy_from_slice(&bytes[cursor..cursor + 4]);
    cursor += 4;
    let tx_count = u32::from_le_bytes(count_bytes) as usize;

    if tx_count > 50_000 {
        return Err("Invalid block: tx_count exceeds maximum block capacity");
    }
    if tx_count != header.transactions_count as usize {
        return Err("Invalid block: header transaction count does not match payload");
    }

    let mut public_inputs = Vec::with_capacity(tx_count);
    for _ in 0..tx_count {
        if cursor + WORMHOLE_PUBLIC_INPUT_BYTES > bytes.len() {
            return Err("Unexpected EOF while parsing public inputs");
        }
        let mut pi_buf = [0u8; WORMHOLE_PUBLIC_INPUT_BYTES];
        pi_buf.copy_from_slice(&bytes[cursor..cursor + WORMHOLE_PUBLIC_INPUT_BYTES]);
        public_inputs.push(WormholePublicInputs::from_bytes(&pi_buf));
        cursor += WORMHOLE_PUBLIC_INPUT_BYTES;
    }

    if cursor + 4 > bytes.len() {
        return Err("Missing proof length");
    }
    let mut proof_len_bytes = [0u8; 4];
    proof_len_bytes.copy_from_slice(&bytes[cursor..cursor + 4]);
    cursor += 4;
    let proof_len = u32::from_le_bytes(proof_len_bytes) as usize;

    if proof_len > 10_000_000 {
        return Err("Invalid block: aggregate_proof exceeds 10 MB sanity limit");
    }

    let proof_end = cursor
        .checked_add(proof_len)
        .ok_or("Aggregate proof length overflow")?;
    if proof_end > bytes.len() {
        return Err("Unexpected EOF while reading aggregate proof");
    }
    if proof_end != bytes.len() {
        return Err("Trailing bytes after aggregate proof");
    }
    let aggregate_proof = bytes[cursor..proof_end].to_vec();

    Ok(Block {
        header,
        public_inputs,
        aggregate_proof,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn decoder_rejects_trailing_bytes_and_header_count_mismatch() {
        let block = Block {
            header: BlockHeader {
                previous_hash: [0; 32],
                height: 1,
                timestamp: 1,
                state_root: [1; 32],
                transactions_count: 1,
                aggregate_proof_hash: [2; 32],
                coinbase_commitment: [3; 32],
                target_bits: 0x1f07ffff,
                nonce: 0,
            },
            public_inputs: vec![WormholePublicInputs {
                anchor: [4; 32],
                nullifier: [5; 32],
                output_commitment: [6; 32],
                fee: 100_000,
                flags: 0,
            }],
            aggregate_proof: vec![7, 8, 9],
        };

        let mut trailing = encode_block(&block);
        trailing.push(0xAA);
        assert!(matches!(decode_block(&trailing), Err("Trailing bytes after aggregate proof")));

        let mut mismatched_count = encode_block(&block);
        mismatched_count[80..84].copy_from_slice(&2u32.to_le_bytes());
        assert!(matches!(
            decode_block(&mismatched_count),
            Err("Invalid block: header transaction count does not match payload")
        ));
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
        assert_eq!(original_block.size_bytes(), encoded.len(), "size_bytes must match canonical encoded length");
        let decoded = decode_block(&encoded).expect("decode failed");

        assert_eq!(original_block.header, decoded.header);
        assert_eq!(original_block.public_inputs, decoded.public_inputs);
        assert_eq!(original_block.aggregate_proof, decoded.aggregate_proof);
    }
}

