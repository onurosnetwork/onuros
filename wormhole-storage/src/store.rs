//! High-Level ACID Persistent Storage Engine for Wormhole Chain

use crate::codec::{decode_block, encode_block};
use crate::schema::*;
use crate::state_tree::PersistentMerkleTree;
use crate::undo::BlockUndo;
use redb::{Database, ReadableDatabase, ReadableTable};
use std::collections::HashMap;
use std::path::Path;
use std::sync::Arc;
use thiserror::Error;
use wormhole_node::{Block, BlockHeader};
use wormhole_protocol::MerkleProof;

#[derive(Error, Debug)]
pub enum StorageError {
    #[error("Database error: {0}")]
    Db(#[from] redb::DatabaseError),
    #[error("Storage error: {0}")]
    Storage(#[from] redb::StorageError),
    #[error("Database transaction error: {0}")]
    Tx(#[from] redb::TransactionError),
    #[error("Database table error: {0}")]
    Table(#[from] redb::TableError),
    #[error("Database commit error: {0}")]
    Commit(#[from] redb::CommitError),
    #[error("Storage codec error: {0}")]
    Codec(&'static str),
    #[error("Double spend detected: Nullifier already spent at height {0}")]
    DoubleSpend(u64),
    #[error("State inconsistency: {0}")]
    InconsistentState(&'static str),
    #[error("Rollback error: {0}")]
    Rollback(&'static str),
}

/// Thread-safe handle to the persistent Wormhole blockchain database.
#[derive(Clone)]
pub struct WormholeStore {
    db: Arc<Database>,
    state_tree: Arc<PersistentMerkleTree>,
}

impl WormholeStore {
    /// Opens or creates an ACID database at the specified directory path.
    pub fn open(path: impl AsRef<Path>) -> Result<Self, StorageError> {
        let db = Database::create(path)?;
        Self::init_with_db(db)
    }

    /// Creates an ephemeral database backed by temporary memory / storage.
    pub fn open_ephemeral() -> Result<Self, StorageError> {
        let file = tempfile::NamedTempFile::new().map_err(|_| StorageError::Codec("Failed tempfile"))?;
        let db = Database::create(file.path())?;
        Self::init_with_db(db)
    }

    fn init_with_db(db: Database) -> Result<Self, StorageError> {
        // Initialize tables if they do not exist
        let write_tx = db.begin_write()?;
        {
            let _ = write_tx.open_table(BLOCKS_TABLE)?;
            let _ = write_tx.open_table(BLOCK_HASH_INDEX)?;
            let _ = write_tx.open_table(NULLIFIERS_TABLE)?;
            let _ = write_tx.open_table(NOTE_LEAVES_TABLE)?;
            let _ = write_tx.open_table(MERKLE_NODES_TABLE)?;
            let _ = write_tx.open_table(UNDO_TABLE)?;
            let mut meta = write_tx.open_table(METADATA_TABLE)?;

            // Initialize default state root if empty
            if meta.get(META_STATE_ROOT)?.is_none() {
                let tree = PersistentMerkleTree::new();
                let zero_root = tree.zero_root();
                meta.insert(META_STATE_ROOT, &zero_root as &[u8])?;
                meta.insert(META_NOTE_COUNT, &0u64.to_le_bytes() as &[u8])?;
            }
        }
        write_tx.commit()?;

        Ok(Self {
            db: Arc::new(db),
            state_tree: Arc::new(PersistentMerkleTree::new()),
        })
    }

    /// Atomically commits a new canonical block and updates all state indices in a single ACID transaction.
    pub fn commit_block(&self, block: &Block) -> Result<(), StorageError> {
        let write_tx = self.db.begin_write()?;
        {
            let mut blocks_tab = write_tx.open_table(BLOCKS_TABLE)?;
            let mut hash_tab = write_tx.open_table(BLOCK_HASH_INDEX)?;
            let mut nullifiers_tab = write_tx.open_table(NULLIFIERS_TABLE)?;
            let mut leaves_tab = write_tx.open_table(NOTE_LEAVES_TABLE)?;
            let mut coinbase_tab = write_tx.open_table(COINBASE_TABLE)?;
            let mut nodes_tab = write_tx.open_table(MERKLE_NODES_TABLE)?;
            let mut undo_tab = write_tx.open_table(UNDO_TABLE)?;
            let mut meta_tab = write_tx.open_table(METADATA_TABLE)?;

            // 1. Capture prior state metadata for undo journal
            let prior_tip_height = match meta_tab.get(META_TIP_HEIGHT)? {
                Some(entry) => {
                    let mut b = [0u8; 8];
                    b.copy_from_slice(entry.value());
                    u64::from_le_bytes(b)
                }
                None => 0u64,
            };

            let prior_tip_hash = match meta_tab.get(META_TIP_HASH)? {
                Some(entry) => {
                    let mut b = [0u8; 32];
                    b.copy_from_slice(entry.value());
                    b
                }
                None => [0u8; 32],
            };

            let prior_state_root = match meta_tab.get(META_STATE_ROOT)? {
                Some(entry) => {
                    let mut b = [0u8; 32];
                    b.copy_from_slice(entry.value());
                    b
                }
                None => self.state_tree.zero_root(),
            };

            let prior_note_count = match meta_tab.get(META_NOTE_COUNT)? {
                Some(entry) => {
                    let mut b = [0u8; 8];
                    b.copy_from_slice(entry.value());
                    u64::from_le_bytes(b)
                }
                None => 0u64,
            };

            // 2. Verify no nullifiers were already spent (double-spend protection)
            let mut spent_nullifiers = Vec::with_capacity(block.public_inputs.len());
            for pi in &block.public_inputs {
                if let Some(entry) = nullifiers_tab.get(&pi.nullifier)? {
                    return Err(StorageError::DoubleSpend(entry.value()));
                }
                spent_nullifiers.push(pi.nullifier);
            }

            // 3. Mark nullifiers as spent at this block height
            for pi in &block.public_inputs {
                nullifiers_tab.insert(&pi.nullifier, block.header.height)?;
            }

            // 4. Append output note commitments to persistent state tree and track deltas
            let mut note_count = prior_note_count;
            let mut node_deltas_map = HashMap::new();
            let mut new_root = prior_state_root;

            for pi in &block.public_inputs {
                new_root = self.state_tree.append_with_deltas(
                    &mut leaves_tab,
                    &mut nodes_tab,
                    &mut node_deltas_map,
                    note_count,
                    pi.output_commitment,
                )?;
                note_count += 1;
            }

            // Append coinbase note commitment if non-zero
            if block.header.coinbase_commitment != [0u8; 32] {
                coinbase_tab.insert(&block.header.coinbase_commitment, block.header.height)?;
                new_root = self.state_tree.append_with_deltas(
                    &mut leaves_tab,
                    &mut nodes_tab,
                    &mut node_deltas_map,
                    note_count,
                    block.header.coinbase_commitment,
                )?;
                note_count += 1;
            }

            // 5. Store serialized block payload
            let serialized_block = encode_block(block);
            blocks_tab.insert(block.header.height, serialized_block.as_slice())?;

            // 6. Compute block hash and index
            let block_hash = block.header.hash();

            hash_tab.insert(&block_hash, block.header.height)?;

            // 7. Store atomic undo record in journal
            let undo = BlockUndo {
                height: block.header.height,
                block_hash,
                prior_tip_height,
                prior_tip_hash,
                prior_state_root,
                prior_note_count,
                spent_nullifiers,
                start_leaf_index: prior_note_count,
                note_count_added: (note_count - prior_note_count),
                node_deltas: node_deltas_map.into_iter().collect(),
            };
            let undo_encoded = undo.encode();
            undo_tab.insert(block.header.height, undo_encoded.as_slice())?;

            // 8. Update chain metadata
            meta_tab.insert(META_TIP_HEIGHT, &block.header.height.to_le_bytes() as &[u8])?;
            meta_tab.insert(META_TIP_HASH, &block_hash as &[u8])?;
            meta_tab.insert(META_STATE_ROOT, &new_root as &[u8])?;
            meta_tab.insert(META_NOTE_COUNT, &note_count.to_le_bytes() as &[u8])?;
        }
        write_tx.commit()?;

        Ok(())
    }

    /// Atomically rolls back chain state to `target_height` in a single ACID transaction.
    /// Safely reverts Merkle nodes, spent nullifiers, note commitments, and block indices.
    /// Returns the number of blocks rolled back.
    pub fn rollback_to_height(&self, target_height: u64) -> Result<u64, StorageError> {
        let write_tx = self.db.begin_write()?;
        let blocks_reverted = {
            let mut blocks_tab = write_tx.open_table(BLOCKS_TABLE)?;
            let mut hash_tab = write_tx.open_table(BLOCK_HASH_INDEX)?;
            let mut nullifiers_tab = write_tx.open_table(NULLIFIERS_TABLE)?;
            let mut leaves_tab = write_tx.open_table(NOTE_LEAVES_TABLE)?;
            let mut nodes_tab = write_tx.open_table(MERKLE_NODES_TABLE)?;
            let mut undo_tab = write_tx.open_table(UNDO_TABLE)?;
            let mut meta_tab = write_tx.open_table(METADATA_TABLE)?;

            // Read current tip height
            let current_height = match meta_tab.get(META_TIP_HEIGHT)? {
                Some(entry) => {
                    let mut b = [0u8; 8];
                    b.copy_from_slice(entry.value());
                    u64::from_le_bytes(b)
                }
                None => 0u64,
            };

            if target_height >= current_height {
                return Ok(0);
            }

            let count_to_revert = current_height - target_height;

            // Roll back blocks in reverse order: from tip down to target_height + 1
            for h in (target_height + 1..=current_height).rev() {
                let undo_bytes = match undo_tab.get(h)? {
                    Some(entry) => entry.value().to_vec(),
                    None => return Err(StorageError::Rollback("Missing undo journal record for block")),
                };
                let undo = BlockUndo::decode(&undo_bytes).map_err(StorageError::Codec)?;

                // 1. Remove spent nullifiers from this block
                for nf in &undo.spent_nullifiers {
                    nullifiers_tab.remove(nf)?;
                }

                // 2. Remove appended note commitments
                for leaf_idx in undo.start_leaf_index..(undo.start_leaf_index + undo.note_count_added) {
                    leaves_tab.remove(leaf_idx)?;
                }

                // 3. Revert Merkle tree nodes to prior hashes
                for (key, orig_hash) in &undo.node_deltas {
                    match orig_hash {
                        Some(h_val) => {
                            nodes_tab.insert(key, h_val)?;
                        }
                        None => {
                            nodes_tab.remove(key)?;
                        }
                    }
                }

                // 4. Remove block from blocks table and hash index
                blocks_tab.remove(h)?;
                hash_tab.remove(&undo.block_hash)?;

                // 5. Remove undo record
                undo_tab.remove(h)?;

                // 6. Restore metadata to prior state of this block
                meta_tab.insert(META_TIP_HEIGHT, &undo.prior_tip_height.to_le_bytes() as &[u8])?;
                meta_tab.insert(META_TIP_HASH, &undo.prior_tip_hash as &[u8])?;
                meta_tab.insert(META_STATE_ROOT, &undo.prior_state_root as &[u8])?;
                meta_tab.insert(META_NOTE_COUNT, &undo.prior_note_count.to_le_bytes() as &[u8])?;
            }

            count_to_revert
        };

        write_tx.commit()?;
        Ok(blocks_reverted)
    }

    /// Fetches a block by its canonical height.
    pub fn get_block_by_height(&self, height: u64) -> Result<Option<Block>, StorageError> {
        let read_tx = self.db.begin_read()?;
        let blocks_tab = read_tx.open_table(BLOCKS_TABLE)?;
        let result = if let Some(entry) = blocks_tab.get(height)? {
            let slice: &[u8] = entry.value();
            let block = decode_block(slice).map_err(StorageError::Codec)?;
            Some(block)
        } else {
            None
        };
        Ok(result)
    }

    /// Fetches the last `count` block headers in ascending order for DAA difficulty computation.
    pub fn get_recent_headers(&self, count: usize) -> Result<Vec<BlockHeader>, StorageError> {
        let tip = self.get_chain_tip()?;
        let (current_height, _) = match tip {
            Some(t) => t,
            None => return Ok(Vec::new()),
        };

        if current_height == 0 {
            return Ok(Vec::new());
        }

        let start_height = current_height.saturating_sub(count as u64 - 1).max(1);
        let mut headers = Vec::with_capacity(count);

        for h in start_height..=current_height {
            if let Some(block) = self.get_block_by_height(h)? {
                headers.push(block.header);
            }
        }

        Ok(headers)
    }

    /// Checks in O(1) time whether a 32-byte nullifier has already been spent.
    pub fn is_nullifier_spent(&self, nullifier: &[u8; 32]) -> Result<bool, StorageError> {
        let read_tx = self.db.begin_read()?;
        let nullifiers_tab = read_tx.open_table(NULLIFIERS_TABLE)?;
        let is_spent = nullifiers_tab.get(nullifier)?.is_some();
        Ok(is_spent)
    }

    /// Checks whether an input note commitment originated from a block coinbase reward
    /// and has not yet matured (enforces the 60-block coinbase maturity consensus window).
    pub fn is_coinbase_immature(
        &self,
        commitment: &[u8; 32],
        current_height: u64,
        maturity_window: u64,
    ) -> Result<Option<u64>, StorageError> {
        let read_tx = self.db.begin_read()?;
        let coinbase_tab = read_tx.open_table(COINBASE_TABLE)?;
        if let Some(entry) = coinbase_tab.get(commitment)? {
            let mined_height = entry.value();
            let mature_at = mined_height + maturity_window;
            if current_height < mature_at {
                return Ok(Some(mature_at));
            }
        }
        Ok(None)
    }

    /// Fetches the latest chain tip: `(height, block_hash)`.
    pub fn get_chain_tip(&self) -> Result<Option<(u64, [u8; 32])>, StorageError> {
        let read_tx = self.db.begin_read()?;
        let meta_tab = read_tx.open_table(METADATA_TABLE)?;
        let tip = if let (Some(h_entry), Some(hash_entry)) = (meta_tab.get(META_TIP_HEIGHT)?, meta_tab.get(META_TIP_HASH)?) {
            let h_slice: &[u8] = h_entry.value();
            let mut h_bytes = [0u8; 8];
            h_bytes.copy_from_slice(h_slice);

            let hash_slice: &[u8] = hash_entry.value();
            let mut hash = [0u8; 32];
            hash.copy_from_slice(hash_slice);

            let height = u64::from_le_bytes(h_bytes);
            if height == 0 && hash == [0u8; 32] {
                None
            } else {
                Some((height, hash))
            }
        } else {
            None
        };
        Ok(tip)
    }

    /// Reads current state root from database.
    pub fn get_state_root(&self) -> Result<[u8; 32], StorageError> {
        let read_tx = self.db.begin_read()?;
        let meta_tab = read_tx.open_table(METADATA_TABLE)?;
        let root = if let Some(entry) = meta_tab.get(META_STATE_ROOT)? {
            let slice: &[u8] = entry.value();
            let mut root = [0u8; 32];
            root.copy_from_slice(slice);
            root
        } else {
            self.state_tree.zero_root()
        };
        Ok(root)
    }

    /// Reads total number of committed notes in the state tree.
    pub fn get_note_count(&self) -> Result<u64, StorageError> {
        let read_tx = self.db.begin_read()?;
        let meta_tab = read_tx.open_table(METADATA_TABLE)?;
        let count = if let Some(entry) = meta_tab.get(META_NOTE_COUNT)? {
            let slice: &[u8] = entry.value();
            let mut b = [0u8; 8];
            b.copy_from_slice(slice);
            u64::from_le_bytes(b)
        } else {
            0
        };
        Ok(count)
    }

    /// Generates a 32-level membership proof directly from disk for the given leaf index.
    pub fn get_merkle_proof(&self, leaf_index: u64) -> Result<MerkleProof, StorageError> {
        let read_tx = self.db.begin_read()?;
        let nodes_tab = read_tx.open_table(MERKLE_NODES_TABLE)?;
        let proof = self.state_tree.prove(&nodes_tab, leaf_index)?;
        Ok(proof)
    }

    /// Looks up the Merkle leaf index of an existing note commitment.
    pub fn get_leaf_index_by_commitment(&self, commitment: &[u8; 32]) -> Result<Option<u64>, StorageError> {
        let read_tx = self.db.begin_read()?;
        let leaves_tab = read_tx.open_table(NOTE_LEAVES_TABLE)?;
        for entry in leaves_tab.iter()? {
            let (idx, cm) = entry?;
            if cm.value() == commitment {
                return Ok(Some(idx.value()));
            }
        }
        Ok(None)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use wormhole_node::BlockHeader;
    use wormhole_protocol::WormholePublicInputs;

    #[test]
    fn test_store_lifecycle() {
        let store = WormholeStore::open_ephemeral().expect("open store");

        assert_eq!(store.get_note_count().unwrap(), 0);
        assert_eq!(store.get_chain_tip().unwrap(), None);

        let initial_root = store.get_state_root().unwrap();
        assert_ne!(initial_root, [0u8; 32]);

        // Commit Block 1 with 2 transactions
        let pi1 = WormholePublicInputs {
            anchor: initial_root,
            nullifier: [0x11; 32],
            output_commitment: [0xAA; 32],
            fee: 10_000,
            flags: 0,
        };

        let pi2 = WormholePublicInputs {
            anchor: initial_root,
            nullifier: [0x22; 32],
            output_commitment: [0xBB; 32],
            fee: 10_000,
            flags: 0,
        };

        let header = BlockHeader {
            previous_hash: [0u8; 32],
            height: 1,
            timestamp: 1700000000,
            state_root: [0u8; 32],
            transactions_count: 2,
            aggregate_proof_hash: [0x99; 32],
            coinbase_commitment: [0u8; 32],
            target_bits: 0x1f07ffff,
            nonce: 0,
        };

        let block = Block {
            header,
            public_inputs: vec![pi1, pi2],
            aggregate_proof: vec![0xCA, 0xFE],
        };

        store.commit_block(&block).expect("commit block");

        // Verify state after commit
        assert_eq!(store.get_note_count().unwrap(), 2);
        let tip = store.get_chain_tip().unwrap().expect("tip");
        assert_eq!(tip.0, 1);

        assert!(store.is_nullifier_spent(&[0x11; 32]).unwrap());
        assert!(store.is_nullifier_spent(&[0x22; 32]).unwrap());
        assert!(!store.is_nullifier_spent(&[0x33; 32]).unwrap());

        // Verify block retrieval
        let fetched_block = store.get_block_by_height(1).unwrap().expect("fetched");
        assert_eq!(fetched_block.header.height, 1);
        assert_eq!(fetched_block.public_inputs.len(), 2);

        // Verify Merkle Proof generation from disk
        let proof0 = store.get_merkle_proof(0).expect("proof 0");
        let new_root = store.get_state_root().unwrap();
        assert!(proof0.verify(&[0xAA; 32], &new_root));

        let proof1 = store.get_merkle_proof(1).expect("proof 1");
        assert!(proof1.verify(&[0xBB; 32], &new_root));

        // Double spend attempt on disk must be rejected
        let hostile_pi = WormholePublicInputs {
            anchor: new_root,
            nullifier: [0x11; 32], // Already spent in block 1!
            output_commitment: [0xCC; 32],
            fee: 5_000,
            flags: 0,
        };

        let hostile_header = BlockHeader {
            previous_hash: tip.1,
            height: 2,
            timestamp: 1700000010,
            state_root: [0u8; 32],
            transactions_count: 1,
            aggregate_proof_hash: [0x88; 32],
            coinbase_commitment: [0u8; 32],
            target_bits: 0x1f07ffff,
            nonce: 0,
        };

        let hostile_block = Block {
            header: hostile_header,
            public_inputs: vec![hostile_pi],
            aggregate_proof: vec![0xBA, 0xBE],
        };

        let err = store.commit_block(&hostile_block);
        assert!(matches!(err, Err(StorageError::DoubleSpend(1))));
    }
}
