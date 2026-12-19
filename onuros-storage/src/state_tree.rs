//! Persistent 32-Level Merkle Tree on Disk

use crate::schema::encode_node_key;
use redb::{ReadableTable, Table};
use std::collections::HashMap;
use onuros_protocol::{hash_nodes, MerkleProof, MERKLE_DEPTH};

/// Persistent Merkle tree engine that operates directly against a redb transaction.
pub struct PersistentMerkleTree {
    zero_hashes: [[u8; 32]; MERKLE_DEPTH + 1],
}

impl Default for PersistentMerkleTree {
    fn default() -> Self {
        Self::new()
    }
}

impl PersistentMerkleTree {
    pub fn new() -> Self {
        let mut zero_hashes = [[0u8; 32]; MERKLE_DEPTH + 1];
        let mut current_zero = [0u8; 32];
        zero_hashes[0] = current_zero;
        for i in 0..MERKLE_DEPTH {
            current_zero = hash_nodes(&current_zero, &current_zero);
            zero_hashes[i + 1] = current_zero;
        }
        Self { zero_hashes }
    }

    pub fn zero_root(&self) -> [u8; 32] {
        self.zero_hashes[MERKLE_DEPTH]
    }

    /// Appends a new note commitment to disk and updates the 32 ancestor nodes.
    /// Returns the new Merkle root.
    pub fn append(
        &self,
        leaves_table: &mut Table<u64, &[u8; 32]>,
        nodes_table: &mut Table<u64, &[u8; 32]>,
        leaf_index: u64,
        commitment: [u8; 32],
    ) -> Result<[u8; 32], redb::StorageError> {
        let mut dummy_deltas = HashMap::new();
        self.append_with_deltas(leaves_table, nodes_table, &mut dummy_deltas, leaf_index, commitment)
    }

    /// Appends a note commitment, updating ancestor nodes while tracking original state in `deltas` for rollback.
    pub fn append_with_deltas(
        &self,
        leaves_table: &mut Table<u64, &[u8; 32]>,
        nodes_table: &mut Table<u64, &[u8; 32]>,
        deltas: &mut HashMap<u64, Option<[u8; 32]>>,
        leaf_index: u64,
        commitment: [u8; 32],
    ) -> Result<[u8; 32], redb::StorageError> {
        // 1. Store leaf
        leaves_table.insert(leaf_index, &commitment)?;

        // Store level 0 node
        let key_0 = encode_node_key(0, leaf_index);
        if let std::collections::hash_map::Entry::Vacant(entry) = deltas.entry(key_0) {
            let old_0 = nodes_table.get(key_0)?.map(|e| *e.value());
            entry.insert(old_0);
        }
        nodes_table.insert(key_0, &commitment)?;

        // 2. Climb up 32 levels and update parent hashes
        let mut current_hash = commitment;
        let mut current_idx = leaf_index;

        for (level, zero_hash) in self.zero_hashes.iter().take(MERKLE_DEPTH).enumerate() {
            let sibling_idx = current_idx ^ 1;
            let is_right = (current_idx & 1) == 1;

            // Fetch sibling from disk or fallback to the precomputed zero hash.
            let sibling_key = encode_node_key(level as u8, sibling_idx);
            let sibling_hash = if let Some(entry) = nodes_table.get(sibling_key)? {
                *entry.value()
            } else {
                *zero_hash
            };

            let parent_hash = if is_right {
                hash_nodes(&sibling_hash, &current_hash)
            } else {
                hash_nodes(&current_hash, &sibling_hash)
            };

            let parent_idx = current_idx >> 1;
            let parent_key = encode_node_key((level + 1) as u8, parent_idx);

            if let std::collections::hash_map::Entry::Vacant(entry) = deltas.entry(parent_key) {
                let old_parent = nodes_table.get(parent_key)?.map(|e| *e.value());
                entry.insert(old_parent);
            }
            nodes_table.insert(parent_key, &parent_hash)?;

            current_hash = parent_hash;
            current_idx = parent_idx;
        }

        Ok(current_hash)
    }

    /// Generates a 32-level membership proof for a given leaf index from disk.
    pub fn prove<T: ReadableTable<u64, &'static [u8; 32]>>(
        &self,
        nodes_table: &T,
        leaf_index: u64,
    ) -> Result<MerkleProof, redb::StorageError> {
        let mut siblings = [[0u8; 32]; MERKLE_DEPTH];
        let mut current_idx = leaf_index;

        for level in 0..MERKLE_DEPTH {
            let sibling_idx = current_idx ^ 1;
            let sibling_key = encode_node_key(level as u8, sibling_idx);

            siblings[level] = if let Some(entry) = nodes_table.get(sibling_key)? {
                *entry.value()
            } else {
                self.zero_hashes[level]
            };

            current_idx >>= 1;
        }

        Ok(MerkleProof {
            leaf_index,
            siblings,
        })
    }
}

