//! Rollback Undo Journal Definitions and Binary Codec

pub const UNDO_MAGIC: [u8; 4] = [0x57, 0x52, 0x55, 0x4E]; // "WRUN" (Wormhole Rollback Undo)

/// Per-block undo record capturing prior state and exact deltas needed for atomic rollback.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BlockUndo {
    pub height: u64,
    pub block_hash: [u8; 32],
    pub prior_tip_height: u64,
    pub prior_tip_hash: [u8; 32],
    pub prior_state_root: [u8; 32],
    pub prior_note_count: u64,
    pub spent_nullifiers: Vec<[u8; 32]>,
    pub start_leaf_index: u64,
    pub note_count_added: u64,
    /// Merkle node modifications: `(packed_node_key, original_hash_before_block)`
    pub node_deltas: Vec<(u64, Option<[u8; 32]>)>,
}

impl BlockUndo {
    /// Serializes undo record into compact binary format.
    pub fn encode(&self) -> Vec<u8> {
        let mut buf = Vec::new();
        buf.extend_from_slice(&UNDO_MAGIC);
        buf.extend_from_slice(&self.height.to_le_bytes());
        buf.extend_from_slice(&self.block_hash);
        buf.extend_from_slice(&self.prior_tip_height.to_le_bytes());
        buf.extend_from_slice(&self.prior_tip_hash);
        buf.extend_from_slice(&self.prior_state_root);
        buf.extend_from_slice(&self.prior_note_count.to_le_bytes());

        // Nullifiers
        let nf_count = self.spent_nullifiers.len() as u32;
        buf.extend_from_slice(&nf_count.to_le_bytes());
        for nf in &self.spent_nullifiers {
            buf.extend_from_slice(nf);
        }

        // Leaves added
        buf.extend_from_slice(&self.start_leaf_index.to_le_bytes());
        buf.extend_from_slice(&self.note_count_added.to_le_bytes());

        // Node deltas
        let delta_count = self.node_deltas.len() as u32;
        buf.extend_from_slice(&delta_count.to_le_bytes());
        for (key, orig) in &self.node_deltas {
            buf.extend_from_slice(&key.to_le_bytes());
            match orig {
                Some(h) => {
                    buf.push(1);
                    buf.extend_from_slice(h);
                }
                None => {
                    buf.push(0);
                }
            }
        }

        buf
    }

    /// Deserializes undo record from binary format.
    pub fn decode(bytes: &[u8]) -> Result<Self, &'static str> {
        if bytes.len() < 4 + 8 + 32 + 8 + 32 + 32 + 8 + 4 + 8 + 8 + 4 {
            return Err("Undo record too short");
        }
        if bytes[0..4] != UNDO_MAGIC {
            return Err("Invalid undo magic header");
        }

        let mut cursor = 4;

        let mut h_b = [0u8; 8];
        h_b.copy_from_slice(&bytes[cursor..cursor + 8]);
        let height = u64::from_le_bytes(h_b);
        cursor += 8;

        let mut block_hash = [0u8; 32];
        block_hash.copy_from_slice(&bytes[cursor..cursor + 32]);
        cursor += 32;

        let mut pth_b = [0u8; 8];
        pth_b.copy_from_slice(&bytes[cursor..cursor + 8]);
        let prior_tip_height = u64::from_le_bytes(pth_b);
        cursor += 8;

        let mut prior_tip_hash = [0u8; 32];
        prior_tip_hash.copy_from_slice(&bytes[cursor..cursor + 32]);
        cursor += 32;

        let mut prior_state_root = [0u8; 32];
        prior_state_root.copy_from_slice(&bytes[cursor..cursor + 32]);
        cursor += 32;

        let mut pnc_b = [0u8; 8];
        pnc_b.copy_from_slice(&bytes[cursor..cursor + 8]);
        let prior_note_count = u64::from_le_bytes(pnc_b);
        cursor += 8;

        // Nullifiers
        let mut nf_c_b = [0u8; 4];
        nf_c_b.copy_from_slice(&bytes[cursor..cursor + 4]);
        let nf_count = u32::from_le_bytes(nf_c_b) as usize;
        cursor += 4;

        // Bound attacker-controlled counts by the bytes actually available before
        // allocating. Each nullifier occupies exactly 32 bytes.
        if nf_count > bytes.len().saturating_sub(cursor) / 32 {
            return Err("Nullifier count exceeds undo record length");
        }
        let mut spent_nullifiers = Vec::with_capacity(nf_count);
        for _ in 0..nf_count {
            if cursor + 32 > bytes.len() {
                return Err("EOF reading nullifiers in undo record");
            }
            let mut nf = [0u8; 32];
            nf.copy_from_slice(&bytes[cursor..cursor + 32]);
            spent_nullifiers.push(nf);
            cursor += 32;
        }

        // Leaves added
        if cursor + 16 > bytes.len() {
            return Err("EOF reading leaf counts");
        }
        let mut sli_b = [0u8; 8];
        sli_b.copy_from_slice(&bytes[cursor..cursor + 8]);
        let start_leaf_index = u64::from_le_bytes(sli_b);
        cursor += 8;

        let mut nca_b = [0u8; 8];
        nca_b.copy_from_slice(&bytes[cursor..cursor + 8]);
        let note_count_added = u64::from_le_bytes(nca_b);
        cursor += 8;

        // Node deltas
        if cursor + 4 > bytes.len() {
            return Err("EOF reading node delta count");
        }
        let mut dc_b = [0u8; 4];
        dc_b.copy_from_slice(&bytes[cursor..cursor + 4]);
        let delta_count = u32::from_le_bytes(dc_b) as usize;
        cursor += 4;

        // Every delta needs at least an 8-byte key and 1-byte tag. Validate
        // the count before allocating so malformed records cannot request huge
        // capacities.
        if delta_count > bytes.len().saturating_sub(cursor) / 9 {
            return Err("Node delta count exceeds undo record length");
        }
        let mut node_deltas = Vec::with_capacity(delta_count);
        for _ in 0..delta_count {
            if cursor + 9 > bytes.len() {
                return Err("EOF reading node delta key");
            }
            let mut key_b = [0u8; 8];
            key_b.copy_from_slice(&bytes[cursor..cursor + 8]);
            let key = u64::from_le_bytes(key_b);
            cursor += 8;

            let tag = bytes[cursor];
            cursor += 1;

            if tag == 1 {
                if cursor + 32 > bytes.len() {
                    return Err("EOF reading node delta hash");
                }
                let mut h = [0u8; 32];
                h.copy_from_slice(&bytes[cursor..cursor + 32]);
                cursor += 32;
                node_deltas.push((key, Some(h)));
            } else if tag == 0 {
                node_deltas.push((key, None));
            } else {
                return Err("Invalid node delta tag");
            }
        }

        if cursor != bytes.len() {
            return Err("Trailing bytes in undo record");
        }

        Ok(Self {
            height,
            block_hash,
            prior_tip_height,
            prior_tip_hash,
            prior_state_root,
            prior_note_count,
            spent_nullifiers,
            start_leaf_index,
            note_count_added,
            node_deltas,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;


    #[test]
    fn decode_rejects_invalid_node_delta_tag() {
        let undo = BlockUndo {
            height: 1, block_hash: [1; 32], prior_tip_height: 0,
            prior_tip_hash: [0; 32], prior_state_root: [2; 32],
            prior_note_count: 0, spent_nullifiers: Vec::new(),
            start_leaf_index: 0, note_count_added: 0, node_deltas: vec![(7, None)],
        };
        let mut encoded = undo.encode();
        *encoded.last_mut().expect("tag byte") = 2;
        assert_eq!(BlockUndo::decode(&encoded), Err("Invalid node delta tag"));
    }

    #[test]
    fn decode_rejects_trailing_bytes() {
        let undo = BlockUndo {
            height: 1, block_hash: [1; 32], prior_tip_height: 0,
            prior_tip_hash: [0; 32], prior_state_root: [2; 32],
            prior_note_count: 0, spent_nullifiers: Vec::new(),
            start_leaf_index: 0, note_count_added: 0, node_deltas: Vec::new(),
        };
        let mut encoded = undo.encode();
        encoded.push(0);
        assert_eq!(BlockUndo::decode(&encoded), Err("Trailing bytes in undo record"));
    }

    #[test]
    fn decode_rejects_impossible_nullifier_count_before_allocation() {
        let undo = BlockUndo {
            height: 1, block_hash: [1; 32], prior_tip_height: 0,
            prior_tip_hash: [0; 32], prior_state_root: [2; 32],
            prior_note_count: 0, spent_nullifiers: Vec::new(),
            start_leaf_index: 0, note_count_added: 0, node_deltas: Vec::new(),
        };
        let mut encoded = undo.encode();
        let count_offset = 4 + 8 + 32 + 8 + 32 + 32 + 8;
        encoded[count_offset..count_offset + 4].copy_from_slice(&u32::MAX.to_le_bytes());
        assert_eq!(BlockUndo::decode(&encoded), Err("Nullifier count exceeds undo record length"));
    }

    #[test]
    fn test_undo_encoding_roundtrip() {
        let undo = BlockUndo {
            height: 5,
            block_hash: [0xAA; 32],
            prior_tip_height: 4,
            prior_tip_hash: [0xBB; 32],
            prior_state_root: [0xCC; 32],
            prior_note_count: 100,
            spent_nullifiers: vec![[0x11; 32], [0x22; 32]],
            start_leaf_index: 100,
            note_count_added: 2,
            node_deltas: vec![(10, Some([0x99; 32])), (20, None)],
        };

        let encoded = undo.encode();
        let decoded = BlockUndo::decode(&encoded).expect("decode undo");

        assert_eq!(undo, decoded);
    }
}
