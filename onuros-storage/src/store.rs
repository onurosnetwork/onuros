//! High-Level ACID Persistent Storage Engine for Wormhole Chain

use crate::codec::{decode_block, decode_header, encode_block, HEADER_SERIALIZED_BYTES};
use crate::schema::*;
use crate::state_tree::PersistentMerkleTree;
use crate::undo::BlockUndo;
use redb::{Database, ReadableDatabase, ReadableTable};
use std::collections::{HashMap, HashSet};
use std::path::Path;
use std::sync::Arc;
use thiserror::Error;
use onuros_node::{Block, BlockHeader};
use onuros_protocol::MerkleProof;

/// Maximum local rollback depth (100 blocks, approximately 8.3 minutes at target cadence).
/// This is an operational storage limit, not consensus finality: it does not prove that
/// blocks older than this depth are globally irreversible or cryptographically finalized.
pub const MAX_REORG_DEPTH: u64 = 100;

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
    #[error("Block contains duplicate nullifiers within the same block")]
    DuplicateNullifierInBlock,
    #[error("Block reuses a coinbase note commitment already recorded on the canonical chain")]
    DuplicateCoinbaseCommitment,
    #[error("Block contains an empty transition with neither a nullifier nor an output commitment")]
    EmptyTransition,
    #[error("State inconsistency: {0}")]
    InconsistentState(&'static str),
    #[error("Rollback error: {0}")]
    Rollback(&'static str),
    #[error("Epoch proof aggregation is disabled until a genuine cryptographic verifier is available")]
    ProofVerificationUnavailable,
}

/// Thread-safe handle to the persistent Wormhole blockchain database.
#[derive(Clone)]
pub struct WormholeStore {
    db: Arc<Database>,
    state_tree: Arc<PersistentMerkleTree>,
}

/// Detailed summary report of a storage pruning operation.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PruneReport {
    pub cutoff_height: u64,
    pub pruned_blocks_count: u64,
    pub reclaimed_payloads: u64,
    pub current_tip: u64,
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
            // Read paths must work on a newly initialized database, before the
            // first block commit creates these tables.
            let _ = write_tx.open_table(COINBASE_TABLE)?;
            let _ = write_tx.open_table(COMPACT_FILTERS_TABLE)?;
            let _ = write_tx.open_table(EPOCH_PROOFS_TABLE)?;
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

    /// Computes the post-block note-tree root without committing any state.
    /// The temporary write transaction is dropped, so this preview cannot mutate canonical storage.
    pub fn preview_state_root(
        &self,
        public_inputs: &[onuros_protocol::WormholePublicInputs],
        coinbase_commitment: &[u8; 32],
    ) -> Result<[u8; 32], StorageError> {
        let write_tx = self.db.begin_write()?;
        let result = {
            let mut leaves_tab = write_tx.open_table(NOTE_LEAVES_TABLE)?;
            let mut nodes_tab = write_tx.open_table(MERKLE_NODES_TABLE)?;
            let meta_tab = write_tx.open_table(METADATA_TABLE)?;
            let mut note_count = match meta_tab.get(META_NOTE_COUNT)? {
                Some(entry) => {
                    let mut bytes = [0u8; 8];
                    bytes.copy_from_slice(entry.value());
                    u64::from_le_bytes(bytes)
                }
                None => 0,
            };
            let mut root = match meta_tab.get(META_STATE_ROOT)? {
                Some(entry) => {
                    let mut bytes = [0u8; 32];
                    bytes.copy_from_slice(entry.value());
                    bytes
                }
                None => self.state_tree.zero_root(),
            };
            let mut deltas = HashMap::new();
            for inputs in public_inputs {
                if inputs.output_commitment == [0u8; 32] {
                    continue;
                }
                root = self.state_tree.append_with_deltas(
                    &mut leaves_tab,
                    &mut nodes_tab,
                    &mut deltas,
                    note_count,
                    inputs.output_commitment,
                )?;
                note_count = note_count.checked_add(1)
                    .ok_or(StorageError::InconsistentState("Note count overflow"))?;
            }
            if *coinbase_commitment != [0u8; 32] {
                root = self.state_tree.append_with_deltas(
                    &mut leaves_tab,
                    &mut nodes_tab,
                    &mut deltas,
                    note_count,
                    *coinbase_commitment,
                )?;
                note_count.checked_add(1)
                    .ok_or(StorageError::InconsistentState("Note count overflow"))?;
            }
            root
        };
        // Explicitly drop the uncommitted transaction; all preview writes roll back.
        drop(write_tx);
        Ok(result)
    }

    /// Low-level atomic storage commit only. This enforces database consistency and state-root invariants; it does NOT validate proof of work, difficulty adjustment, timestamps, transaction proofs/signatures, reward rules, or any other consensus rule. Callers MUST complete canonical consensus validation before invoking this method. Never use this method as a peer/block-import admission check.
    pub fn commit_block(&self, block: &Block) -> Result<(), StorageError> {
        let write_tx = self.db.begin_write()?;
        {
            let mut blocks_tab = write_tx.open_table(BLOCKS_TABLE)?;
            let mut hash_tab = write_tx.open_table(BLOCK_HASH_INDEX)?;
            let mut nullifiers_tab = write_tx.open_table(NULLIFIERS_TABLE)?;
            let mut coinbase_tab = write_tx.open_table(COINBASE_TABLE)?;
            let mut leaves_tab = write_tx.open_table(NOTE_LEAVES_TABLE)?;
            let mut filters_tab = write_tx.open_table(COMPACT_FILTERS_TABLE)?;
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

            // Enforce append-only chain continuity at the storage boundary.
            // This is structural validation only; it does not validate PoW,
            // transaction semantics, or aggregate proofs.
            let expected_height = prior_tip_height
                .checked_add(1)
                .ok_or(StorageError::InconsistentState("Block height overflow"))?;
            if block.header.height != expected_height {
                return Err(StorageError::InconsistentState("Block height is not the next canonical height"));
            }
            if block.header.previous_hash != prior_tip_hash {
                return Err(StorageError::InconsistentState("Block previous hash does not match canonical tip"));
            }
            let expected_tx_count = u32::try_from(block.public_inputs.len())
                .map_err(|_| StorageError::InconsistentState("Block transaction count exceeds u32"))?;
            if block.header.transactions_count != expected_tx_count {
                return Err(StorageError::InconsistentState("Block transaction count does not match public inputs"));
            }

            // 2. Verify no nullifiers were already spent and no nullifier
            // appears twice within this block. Checking only the persistent
            // table misses duplicates in the same not-yet-committed batch.
            let mut spent_nullifiers = Vec::with_capacity(block.public_inputs.len());
            let mut block_nullifiers = HashSet::with_capacity(block.public_inputs.len());
            for pi in &block.public_inputs {
                let has_nullifier = pi.nullifier != [0u8; 32];
                let has_output = pi.output_commitment != [0u8; 32];
                if !has_nullifier && !has_output {
                    return Err(StorageError::EmptyTransition);
                }
                // An all-zero nullifier is the canonical "no input in this
                // slot" marker used when a transaction has more outputs than
                // inputs. It is never inserted into the spent-nullifier set.
                if has_nullifier {
                    if !block_nullifiers.insert(pi.nullifier) {
                        return Err(StorageError::DuplicateNullifierInBlock);
                    }
                    if let Some(entry) = nullifiers_tab.get(&pi.nullifier)? {
                        return Err(StorageError::DoubleSpend(entry.value()));
                    }
                    spent_nullifiers.push(pi.nullifier);
                }
            }

            // 3. Mark only real (non-zero) nullifiers as spent at this block height.
            for nullifier in &spent_nullifiers {
                nullifiers_tab.insert(nullifier, block.header.height)?;
            }

            // 4. Append output note commitments to persistent state tree and track deltas
            let mut note_count = prior_note_count;
            let mut node_deltas_map = HashMap::new();
            let mut new_root = prior_state_root;

            for pi in &block.public_inputs {
                // An all-zero commitment is the canonical "no output in this
                // slot" marker used when a transaction has more inputs than
                // outputs. It is not a note and must not enter the Merkle tree.
                if pi.output_commitment == [0u8; 32] {
                    continue;
                }
                new_root = self.state_tree.append_with_deltas(
                    &mut leaves_tab,
                    &mut nodes_tab,
                    &mut node_deltas_map,
                    note_count,
                    pi.output_commitment,
                )?;
                note_count = note_count.checked_add(1)
                    .ok_or(StorageError::InconsistentState("Note count overflow"))?;
            }

            // Append coinbase note commitment if non-zero. A commitment
            // must identify exactly one mined reward on the canonical chain.
            if block.header.coinbase_commitment != [0u8; 32] {
                if coinbase_tab.get(&block.header.coinbase_commitment)?.is_some() {
                    return Err(StorageError::DuplicateCoinbaseCommitment);
                }
                coinbase_tab.insert(&block.header.coinbase_commitment, block.header.height)?;
                new_root = self.state_tree.append_with_deltas(
                    &mut leaves_tab,
                    &mut nodes_tab,
                    &mut node_deltas_map,
                    note_count,
                    block.header.coinbase_commitment,
                )?;
                note_count = note_count.checked_add(1)
                    .ok_or(StorageError::InconsistentState("Note count overflow"))?;
            }

            // The header commits the resulting (post-block) state, including all
            // transaction outputs and the miner-specific coinbase commitment.
            if block.header.state_root != new_root {
                return Err(StorageError::InconsistentState(
                    "Block header state root does not match the resulting note tree",
                ));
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

            // 8. Store 32-byte compact block filter for Zero-Scan oblivious wallet sync
            let commitments: Vec<[u8; 32]> = block.public_inputs.iter()
                .map(|pi| pi.output_commitment)
                .filter(|commitment| *commitment != [0u8; 32])
                .collect();
            let filter = onuros_protocol::CompactBlockFilter::build(&commitments, &block.header.coinbase_commitment);
            filters_tab.insert(block.header.height, &filter.bytes)?;

            // 9. Update chain metadata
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
            let mut coinbase_tab = write_tx.open_table(COINBASE_TABLE)?;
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

            // Enforce the local rollback policy. This is not network-wide or cryptographic finality.
            if count_to_revert > MAX_REORG_DEPTH {
                return Err(StorageError::Rollback(
                    "Deep reorganization rejected: local rollback policy limit exceeded (MAX_REORG_DEPTH = 100 blocks)",
                ));
            }

            // Enforce stateless pruning horizon limit
            let last_pruned = match meta_tab.get(META_PRUNED_HEIGHT)? {
                Some(entry) => {
                    let mut b = [0u8; 8];
                    b.copy_from_slice(entry.value());
                    u64::from_le_bytes(b)
                }
                None => 0u64,
            };

            if target_height <= last_pruned && last_pruned > 0 {
                return Err(StorageError::Rollback(
                    "Deep reorganization rejected: Target height is below stateless pruning horizon",
                ));
            }

            // Roll back blocks in reverse order: from tip down to target_height + 1
            for h in (target_height + 1..=current_height).rev() {
                let undo_bytes = match undo_tab.get(h)? {
                    Some(entry) => entry.value().to_vec(),
                    None => return Err(StorageError::Rollback("Missing undo journal record for block")),
                };
                let undo = BlockUndo::decode(&undo_bytes).map_err(StorageError::Codec)?;

                // Treat the undo journal as untrusted persisted input. Bind every
                // rollback delta to the canonical block being reverted before
                // mutating any index or Merkle state.
                if undo.height != h
                    || undo.prior_tip_height.checked_add(1) != Some(h)
                    || undo.start_leaf_index != undo.prior_note_count
                {
                    return Err(StorageError::Rollback("Undo journal height or prior-state metadata mismatch"));
                }
                let rollback_block = {
                    let entry = blocks_tab.get(h)?
                        .ok_or(StorageError::Rollback("Missing block payload for undo journal"))?;
                    decode_block(entry.value()).map_err(StorageError::Codec)?
                };
                if rollback_block.header.height != h
                    || rollback_block.header.hash() != undo.block_hash
                    || rollback_block.header.previous_hash != undo.prior_tip_hash
                {
                    return Err(StorageError::Rollback("Undo journal does not match canonical block header"));
                }
                let expected_nullifiers: Vec<[u8; 32]> = rollback_block.public_inputs.iter()
                    .map(|pi| pi.nullifier)
                    .filter(|nullifier| *nullifier != [0u8; 32])
                    .collect();
                if expected_nullifiers != undo.spent_nullifiers {
                    return Err(StorageError::Rollback("Undo journal nullifiers do not match canonical block"));
                }
                let expected_notes = rollback_block.public_inputs.iter()
                    .filter(|pi| pi.output_commitment != [0u8; 32])
                    .count()
                    .checked_add(if rollback_block.header.coinbase_commitment != [0u8; 32] { 1usize } else { 0usize })
                    .ok_or(StorageError::Rollback("Undo note count overflow"))?;
                if u64::try_from(expected_notes).ok() != Some(undo.note_count_added) {
                    return Err(StorageError::Rollback("Undo journal note count does not match canonical block"));
                }
                let leaf_end = undo.start_leaf_index.checked_add(undo.note_count_added)
                    .ok_or(StorageError::Rollback("Undo leaf range overflow"))?;

                // 1. Remove spent nullifiers from this block
                for nf in &undo.spent_nullifiers {
                    nullifiers_tab.remove(nf)?;
                }

                // 2. Remove appended note commitments
                for leaf_idx in undo.start_leaf_index..leaf_end {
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

                // 4. Remove coinbase maturity metadata before deleting the
                // block. Leaving this index behind makes a rolled-back reward
                // appear to remain immature (or later mature) on the new chain.
                let commitment = rollback_block.header.coinbase_commitment;
                if commitment != [0u8; 32] {
                    coinbase_tab.remove(&commitment)?;
                }

                // 5. Remove block from blocks table and hash index
                blocks_tab.remove(h)?;
                hash_tab.remove(&undo.block_hash)?;

                // 6. Remove undo record
                undo_tab.remove(h)?;

                // 7. Restore metadata to prior state of this block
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
    ///
    /// Historical blocks below the pruning horizon retain their canonical header,
    /// but intentionally no longer contain transaction inputs or proof bytes.
    /// Decode those records as header-only views instead of passing them through
    /// the full-block codec, which correctly rejects a payload/count mismatch.
    pub fn get_block_by_height(&self, height: u64) -> Result<Option<Block>, StorageError> {
        let read_tx = self.db.begin_read()?;
        let blocks_tab = read_tx.open_table(BLOCKS_TABLE)?;
        let meta_tab = read_tx.open_table(METADATA_TABLE)?;
        let pruned_height = if let Some(entry) = meta_tab.get(META_PRUNED_HEIGHT)? {
            let mut bytes = [0u8; 8];
            bytes.copy_from_slice(entry.value());
            u64::from_le_bytes(bytes)
        } else {
            0
        };

        let result = if let Some(entry) = blocks_tab.get(height)? {
            let slice: &[u8] = entry.value();
            let block = if height <= pruned_height && pruned_height > 0 {
                let header_bytes = slice
                    .get(..HEADER_SERIALIZED_BYTES)
                    .ok_or(StorageError::Codec("Pruned block header is truncated"))?;
                Block {
                    header: decode_header(header_bytes).map_err(StorageError::Codec)?,
                    public_inputs: Vec::new(),
                    aggregate_proof: Vec::new(),
                }
            } else {
                decode_block(slice).map_err(StorageError::Codec)?
            };
            Some(block)
        } else {
            None
        };
        Ok(result)
    }

    /// Fetches the last `count` block headers in ascending order for DAA difficulty computation.
    pub fn get_recent_headers(&self, count: usize) -> Result<Vec<BlockHeader>, StorageError> {
        if count == 0 {
            return Ok(Vec::new());
        }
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
            let mature_at = mined_height
                .checked_add(maturity_window)
                .ok_or(StorageError::InconsistentState("Coinbase maturity height overflow"))?;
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

    /// Returns the highest block height that has been pruned (or 0 if unpruned).
    pub fn get_pruned_height(&self) -> Result<u64, StorageError> {
        let read_tx = self.db.begin_read()?;
        let meta_tab = read_tx.open_table(METADATA_TABLE)?;
        let height = if let Some(entry) = meta_tab.get(META_PRUNED_HEIGHT)? {
            let mut b = [0u8; 8];
            b.copy_from_slice(entry.value());
            u64::from_le_bytes(b)
        } else {
            0
        };
        Ok(height)
    }

    /// Prunes historical block transaction payloads, aggregate proofs, and undo journals
    /// for blocks older than `tip - keep_blocks`.
    ///
    /// Preserves 100% of:
    /// - Canonical 160-byte BlockHeaders
    /// - Block hash index (height_by_hash)
    /// - Unspent note commitments & Merkle tree nodes
    /// - Historical state roots
    /// - Nullifier spent set
    pub fn prune_historical_data(&self, keep_blocks: u64) -> Result<PruneReport, StorageError> {
        if keep_blocks == 0 {
            return Ok(PruneReport {
                cutoff_height: 0,
                pruned_blocks_count: 0,
                reclaimed_payloads: 0,
                current_tip: 0,
            });
        }

        let current_tip = match self.get_chain_tip()? {
            Some((h, _)) => h,
            None => return Ok(PruneReport {
                cutoff_height: 0,
                pruned_blocks_count: 0,
                reclaimed_payloads: 0,
                current_tip: 0,
            }),
        };

        if current_tip <= keep_blocks {
            return Ok(PruneReport {
                cutoff_height: 0,
                pruned_blocks_count: 0,
                reclaimed_payloads: 0,
                current_tip,
            });
        }

        let cutoff_height = current_tip - keep_blocks;
        let last_pruned = self.get_pruned_height()?;

        if cutoff_height <= last_pruned {
            return Ok(PruneReport {
                cutoff_height,
                pruned_blocks_count: 0,
                reclaimed_payloads: 0,
                current_tip,
            });
        }

        let mut pruned_count = 0u64;
        let mut reclaimed_payloads = 0u64;

        let write_tx = self.db.begin_write()?;
        {
            let mut blocks_tab = write_tx.open_table(BLOCKS_TABLE)?;
            let mut undo_tab = write_tx.open_table(UNDO_TABLE)?;
            let mut meta_tab = write_tx.open_table(METADATA_TABLE)?;

            for h in (last_pruned + 1)..=cutoff_height {
                // 1. Read block into memory and drop read guard before mutating
                let block_to_prune = if let Some(entry) = blocks_tab.get(h)? {
                    decode_block(entry.value()).ok()
                } else {
                    None
                };

                if let Some(full_block) = block_to_prune {
                    if !full_block.public_inputs.is_empty() || !full_block.aggregate_proof.is_empty() {
                        reclaimed_payloads += full_block.public_inputs.len() as u64;
                        let pruned_block = Block {
                            header: full_block.header,
                            public_inputs: Vec::new(),
                            aggregate_proof: Vec::new(),
                        };
                        let encoded_pruned = encode_block(&pruned_block);
                        blocks_tab.insert(h, encoded_pruned.as_slice())?;
                    }
                    pruned_count += 1;
                }

                // 2. Remove undo record; the local rollback policy prevents reorgs beyond this cutoff.
                let _ = undo_tab.remove(h)?;
            }

            meta_tab.insert(META_PRUNED_HEIGHT, &cutoff_height.to_le_bytes() as &[u8])?;
        }
        write_tx.commit()?;

        Ok(PruneReport {
            cutoff_height,
            pruned_blocks_count: pruned_count,
            reclaimed_payloads,
            current_tip,
        })
    }

    /// Stores an epoch proof only after a genuine cryptographic verifier is integrated.
    /// Disabled for now: accepting arbitrary bytes would let callers authorize destructive
    /// removal of the per-block proofs that are currently the only retained proof material.
    pub fn commit_epoch_proof(&self, _epoch_index: u64, _proof_bytes: &[u8]) -> Result<(), StorageError> {
        Err(StorageError::ProofVerificationUnavailable)
    }

    /// Retrieves a recursive Epoch STARK Proof by its epoch index.
    pub fn get_epoch_proof(&self, epoch_index: u64) -> Result<Option<Vec<u8>>, StorageError> {
        let read_tx = self.db.begin_read()?;
        let epoch_tab = read_tx.open_table(EPOCH_PROOFS_TABLE)?;
        let val = epoch_tab.get(epoch_index)?.map(|entry| entry.value().to_vec());
        Ok(val)
    }

    /// Returns the highest rolled up epoch index.
    pub fn get_last_epoch(&self) -> Result<u64, StorageError> {
        let read_tx = self.db.begin_read()?;
        let meta_tab = read_tx.open_table(METADATA_TABLE)?;
        let val = match meta_tab.get(META_LAST_EPOCH)? {
            Some(entry) => {
                let mut b = [0u8; 8];
                b.copy_from_slice(entry.value());
                u64::from_le_bytes(b)
            }
            None => 0,
        };
        Ok(val)
    }

    /// Disables deletion of per-block proofs until a genuine epoch-proof verifier
    /// can authenticate complete coverage of the requested canonical range.
    pub fn compress_epoch_intermediate_proofs(
        &self,
        _start_height: u64,
        _end_height: u64,
    ) -> Result<usize, StorageError> {
        Err(StorageError::ProofVerificationUnavailable)
    }

    /// Generates a 32-level membership proof directly from disk for the given leaf index.
    pub fn get_merkle_proof(&self, leaf_index: u64) -> Result<MerkleProof, StorageError> {
        let read_tx = self.db.begin_read()?;
        let nodes_tab = read_tx.open_table(MERKLE_NODES_TABLE)?;
        let proof = self.state_tree.prove(&nodes_tab, leaf_index)?;
        Ok(proof)
    }

    /// Reads the commitment currently stored at a canonical Merkle leaf index.
    pub fn get_note_commitment(&self, leaf_index: u64) -> Result<Option<[u8; 32]>, StorageError> {
        let read_tx = self.db.begin_read()?;
        let leaves_tab = read_tx.open_table(NOTE_LEAVES_TABLE)?;
        let commitment = leaves_tab.get(leaf_index)?.map(|entry| *entry.value());
        Ok(commitment)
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

    /// Fetches a batch of 32-byte compact block filters starting at `start_height`.
    /// Enables oblivious sub-second wallet synchronization without leaking addresses to the node.
    pub fn get_block_filters(&self, start_height: u64, count: u64) -> Result<Vec<(u64, [u8; 32])>, StorageError> {
        let read_tx = self.db.begin_read()?;
        let filters_tab = read_tx.open_table(COMPACT_FILTERS_TABLE)?;
        if count == 0 {
            return Ok(Vec::new());
        }
        let capacity = usize::try_from(count)
            .map_err(|_| StorageError::InconsistentState("Filter count exceeds addressable memory"))?;
        let end_height = start_height
            .checked_add(count)
            .ok_or(StorageError::InconsistentState("Filter range height overflow"))?;
        let mut result = Vec::with_capacity(capacity);

        for h in start_height..end_height {
            if let Some(entry) = filters_tab.get(h)? {
                let mut filter_bytes = [0u8; 32];
                filter_bytes.copy_from_slice(entry.value());
                result.push((h, filter_bytes));
            } else {
                break;
            }
        }

        Ok(result)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use onuros_node::BlockHeader;
    use onuros_protocol::WormholePublicInputs;

    #[test]
    fn preview_root_matches_committed_post_block_tree_and_rejects_mismatch() {
        let store = WormholeStore::open_ephemeral().expect("open store");
        let initial_root = store.get_state_root().expect("initial root");
        let inputs = vec![WormholePublicInputs {
            anchor: initial_root,
            nullifier: [0x41; 32],
            output_commitment: [0x42; 32],
            fee: 1,
            flags: 0,
        }];
        let coinbase = [0x43; 32];
        let expected_root = store
            .preview_state_root(&inputs, &coinbase)
            .expect("preview post-block root");

        // Preview must not mutate any canonical state.
        assert_eq!(store.get_note_count().expect("note count"), 0);
        assert_eq!(store.get_state_root().expect("state root"), initial_root);

        let mut invalid = Block {
            header: BlockHeader {
                previous_hash: [0; 32],
                height: 1,
                timestamp: 1_700_000_000,
                state_root: initial_root,
                transactions_count: 1,
                aggregate_proof_hash: [0; 32],
                coinbase_commitment: coinbase,
                target_bits: 0x1f07ffff,
                nonce: 0,
            },
            public_inputs: inputs.clone(),
            aggregate_proof: Vec::new(),
        };
        assert!(matches!(
            store.commit_block(&invalid),
            Err(StorageError::InconsistentState(
                "Block header state root does not match the resulting note tree"
            ))
        ));
        assert_eq!(store.get_note_count().expect("unchanged count"), 0);
        assert_eq!(store.get_state_root().expect("unchanged root"), initial_root);

        invalid.header.state_root = expected_root;
        store.commit_block(&invalid).expect("commit matching post-state root");
        assert_eq!(store.get_note_count().expect("committed notes"), 2);
        assert_eq!(store.get_state_root().expect("committed root"), expected_root);

        let output_proof = store.get_merkle_proof(0).expect("output proof");
        assert!(output_proof.verify(&[0x42; 32], &expected_root));
        let coinbase_proof = store.get_merkle_proof(1).expect("coinbase proof");
        assert!(coinbase_proof.verify(&coinbase, &expected_root));
    }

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

        let mut block = Block {
            header,
            public_inputs: vec![pi1, pi2],
            aggregate_proof: vec![0xCA, 0xFE],
        };
        block.header.state_root = store.preview_state_root(&block.public_inputs, &block.header.coinbase_commitment).expect("preview post-block state root");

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

        let mut hostile_block = Block {
            header: hostile_header,
            public_inputs: vec![hostile_pi],
            aggregate_proof: vec![0xBA, 0xBE],
        };
        hostile_block.header.state_root = store.preview_state_root(&hostile_block.public_inputs, &hostile_block.header.coinbase_commitment).expect("preview post-block state root");

        let err = store.commit_block(&hostile_block);
        assert!(matches!(err, Err(StorageError::DoubleSpend(1))));
    }

    #[test]
    fn test_block_commit_rejects_nonsequential_height_and_wrong_parent() {
        let store = WormholeStore::open_ephemeral().expect("open store");
        let initial_root = store.get_state_root().expect("initial root");
        let mut block = Block {
            header: BlockHeader {
                previous_hash: [0xFF; 32],
                height: 2,
                timestamp: 1_700_000_000,
                state_root: [0; 32],
                transactions_count: 0,
                aggregate_proof_hash: [0; 32],
                coinbase_commitment: [0; 32],
                target_bits: 0x207fffff,
                nonce: 0,
            },
            public_inputs: Vec::new(),
            aggregate_proof: Vec::new(),
        };
        block.header.state_root = store.preview_state_root(&block.public_inputs, &block.header.coinbase_commitment).expect("preview post-block state root");

        assert!(matches!(
            store.commit_block(&block),
            Err(StorageError::InconsistentState(_))
        ));
        assert_eq!(store.get_chain_tip().expect("tip read"), None);
        assert_eq!(store.get_state_root().expect("root read"), initial_root);
    }

    #[test]
    fn test_block_commit_rejects_duplicate_nullifiers_atomically() {
        let store = WormholeStore::open_ephemeral().expect("open store");
        let initial_root = store.get_state_root().expect("initial root");
        let duplicated = WormholePublicInputs {
            anchor: initial_root,
            nullifier: [0xD1; 32],
            output_commitment: [0xD2; 32],
            fee: 100_000,
            flags: 0,
        };
        let mut block = Block {
            header: BlockHeader {
                previous_hash: [0; 32],
                height: 1,
                timestamp: 1_700_000_000,
                state_root: [0; 32],
                transactions_count: 2,
                aggregate_proof_hash: [0; 32],
                coinbase_commitment: [0; 32],
                target_bits: 0x207fffff,
                nonce: 0,
            },
            public_inputs: vec![duplicated, duplicated],
            aggregate_proof: Vec::new(),
        };
        block.header.state_root = store.preview_state_root(&block.public_inputs, &block.header.coinbase_commitment).expect("preview post-block state root");

        assert!(matches!(
            store.commit_block(&block),
            Err(StorageError::DuplicateNullifierInBlock)
        ));
        assert_eq!(store.get_chain_tip().expect("tip read"), None);
        assert_eq!(store.get_note_count().expect("note count"), 0);
        assert_eq!(store.get_state_root().expect("root read"), initial_root);
        assert!(!store.is_nullifier_spent(&[0xD1; 32]).expect("nullifier read"));
    }

    #[test]
    fn test_block_supports_output_only_and_input_only_slots() {
        let store = WormholeStore::open_ephemeral().expect("open store");
        let initial_root = store.get_state_root().expect("initial root");
        let mut block = Block {
            header: BlockHeader {
                previous_hash: [0; 32],
                height: 1,
                timestamp: 1_700_000_000,
                state_root: [0; 32],
                transactions_count: 4,
                aggregate_proof_hash: [0; 32],
                coinbase_commitment: [0; 32],
                target_bits: 0x207fffff,
                nonce: 0,
            },
            public_inputs: vec![
                WormholePublicInputs {
                    anchor: initial_root,
                    nullifier: [0xA1; 32],
                    output_commitment: [0xB1; 32],
                    fee: 100_000,
                    flags: 0,
                },
                WormholePublicInputs {
                    anchor: initial_root,
                    nullifier: [0xA2; 32],
                    output_commitment: [0xB2; 32],
                    fee: 0,
                    flags: 0,
                },
                WormholePublicInputs {
                    anchor: initial_root,
                    nullifier: [0; 32],
                    output_commitment: [0xB3; 32],
                    fee: 0,
                    flags: 0,
                },
                WormholePublicInputs {
                    anchor: initial_root,
                    nullifier: [0xA3; 32],
                    output_commitment: [0; 32],
                    fee: 0,
                    flags: 0,
                },
            ],
            aggregate_proof: Vec::new(),
        };
        block.header.state_root = store.preview_state_root(&block.public_inputs, &block.header.coinbase_commitment).expect("preview post-block state root");

        store.commit_block(&block).expect("commit multi-output actions");
        assert_eq!(store.get_note_count().expect("note count"), 3);
        assert!(store.is_nullifier_spent(&[0xA1; 32]).expect("nf A1"));
        assert!(store.is_nullifier_spent(&[0xA2; 32]).expect("nf A2"));
        assert!(store.is_nullifier_spent(&[0xA3; 32]).expect("nf A3"));
        assert!(!store.is_nullifier_spent(&[0; 32]).expect("zero sentinel"));
        for (index, commitment) in [[0xB1; 32], [0xB2; 32], [0xB3; 32]].iter().enumerate() {
            let proof = store.get_merkle_proof(index as u64).expect("output proof");
            let root = store.get_state_root().expect("state root");
            assert!(proof.verify(commitment, &root));
        }
    }

    #[test]
    fn test_block_rejects_empty_action_slot_atomically() {
        let store = WormholeStore::open_ephemeral().expect("open store");
        let initial_root = store.get_state_root().expect("initial root");
        let mut block = Block {
            header: BlockHeader {
                previous_hash: [0; 32],
                height: 1,
                timestamp: 1_700_000_000,
                state_root: [0; 32],
                transactions_count: 1,
                aggregate_proof_hash: [0; 32],
                coinbase_commitment: [0; 32],
                target_bits: 0x207fffff,
                nonce: 0,
            },
            public_inputs: vec![WormholePublicInputs {
                anchor: initial_root,
                nullifier: [0; 32],
                output_commitment: [0; 32],
                fee: 0,
                flags: 0,
            }],
            aggregate_proof: Vec::new(),
        };
        block.header.state_root = store.preview_state_root(&block.public_inputs, &block.header.coinbase_commitment).expect("preview post-block state root");

        assert!(matches!(store.commit_block(&block), Err(StorageError::EmptyTransition)));
        assert_eq!(store.get_chain_tip().expect("tip"), None);
        assert_eq!(store.get_note_count().expect("note count"), 0);
        assert!(!store.is_nullifier_spent(&[0; 32]).expect("zero nullifier"));
    }

    #[test]
    fn test_stateless_storage_pruning_lifecycle() {
        let store = WormholeStore::open_ephemeral().expect("open ephemeral");
        let initial_root = store.get_state_root().unwrap();

        // 1. Commit 10 blocks with transaction payloads and proofs
        let mut prev_hash = [0u8; 32];
        let mut current_root = initial_root;
        for h in 1..=10 {
            let pi = WormholePublicInputs {
                anchor: current_root,
                nullifier: [h as u8; 32],
                output_commitment: [(h + 100) as u8; 32],
                fee: 1_000,
                flags: 0,
            };
            let header = BlockHeader {
                previous_hash: prev_hash,
                height: h,
                timestamp: 1700000000 + h * 5,
                state_root: [0u8; 32],
                transactions_count: 1,
                aggregate_proof_hash: [h as u8; 32],
                coinbase_commitment: [0u8; 32],
                target_bits: 0x1f07ffff,
                nonce: h,
            };
            let mut block = Block {
                header: header.clone(),
                public_inputs: vec![pi],
                aggregate_proof: vec![0xEE; 1000],
            };
        block.header.state_root = store.preview_state_root(&block.public_inputs, &block.header.coinbase_commitment).expect("preview post-block state root");
            store.commit_block(&block).expect("commit block");
            // Hash the header after the post-state root has been populated.
            prev_hash = block.header.hash();
            current_root = store.get_state_root().unwrap();
        }

        assert_eq!(store.get_chain_tip().unwrap().unwrap().0, 10);
        assert_eq!(store.get_pruned_height().unwrap(), 0);

        // 2. Run pruning with keep_blocks = 3 (prunes blocks 1..=7)
        let report = store.prune_historical_data(3).expect("prune");
        assert_eq!(report.cutoff_height, 7);
        assert_eq!(report.pruned_blocks_count, 7);
        assert_eq!(report.reclaimed_payloads, 7);
        assert_eq!(store.get_pruned_height().unwrap(), 7);

        // 3. Verify pruned block #3: Canonical header preserved, heavy payload stripped
        let b3 = store.get_block_by_height(3).unwrap().expect("b3");
        assert_eq!(b3.header.height, 3);
        assert_eq!(b3.header.nonce, 3);
        assert_eq!(b3.public_inputs.len(), 0);
        assert_eq!(b3.aggregate_proof.len(), 0);

        // 4. Verify unpruned block #9: Full payload retained
        let b9 = store.get_block_by_height(9).unwrap().expect("b9");
        assert_eq!(b9.header.height, 9);
        assert_eq!(b9.public_inputs.len(), 1);
        assert_eq!(b9.aggregate_proof.len(), 1000);

        // 5. Critical Invariant: Merkle membership proof for note from pruned block #3 is STILL 100% VALID!
        let proof2 = store.get_merkle_proof(2).expect("proof 2");
        assert!(proof2.verify(&[103u8; 32], &current_root));
    }

    #[test]
    fn test_epoch_level_recursive_rollup_proof_compression() {
        let temp_dir = tempfile::tempdir().unwrap();
        let db_path = temp_dir.path().join("epoch_test.redb");
        let store = WormholeStore::open(&db_path).expect("open store");

        let mut prev_hash = [0u8; 32];
        let mut current_root = store.get_state_root().unwrap();

        // Commit 10 blocks with 44.8 KB (simulate 44,800 bytes) STARK proofs each
        for h in 1..=10 {
            let pi = WormholePublicInputs {
                anchor: current_root,
                nullifier: [h as u8; 32],
                output_commitment: [(h + 100) as u8; 32],
                fee: 100_000,
                flags: 0,
            };
            let header = BlockHeader {
                previous_hash: prev_hash,
                height: h,
                timestamp: 1700000000 + h * 5,
                state_root: [0u8; 32],
                transactions_count: 1,
                aggregate_proof_hash: [h as u8; 32],
                coinbase_commitment: [0u8; 32],
                target_bits: 0x1f07ffff,
                nonce: h,
            };
            let mut block = Block {
                header: header.clone(),
                public_inputs: vec![pi],
                aggregate_proof: vec![0xFE; 44_800], // 44.8 KB proof per block
            };
        block.header.state_root = store.preview_state_root(&block.public_inputs, &block.header.coinbase_commitment).expect("preview post-block state root");
            store.commit_block(&block).expect("commit block");
            // Hash the header after the post-state root has been populated.
            prev_hash = block.header.hash();
            current_root = store.get_state_root().unwrap();
        }

        // Verify uncompressed block #5 has full 44.8 KB proof
        let b5_before = store.get_block_by_height(5).unwrap().expect("b5");
        assert_eq!(b5_before.aggregate_proof.len(), 44_800);

        // Placeholder bytes must never be accepted as a recursive epoch proof.
        let recursive_epoch_proof = vec![0xAA; 44_800];
        assert!(matches!(
            store.commit_epoch_proof(1, &recursive_epoch_proof),
            Err(StorageError::ProofVerificationUnavailable)
        ));
        assert!(store.get_epoch_proof(1).unwrap().is_none());
        assert_eq!(store.get_last_epoch().unwrap(), 0);

        // Without a verified aggregate proof, individual block proofs must be retained.
        assert!(matches!(
            store.compress_epoch_intermediate_proofs(1, 10),
            Err(StorageError::ProofVerificationUnavailable)
        ));
        let b5_after = store.get_block_by_height(5).unwrap().expect("b5 after");
        assert_eq!(b5_after.aggregate_proof.len(), 44_800, "Unverified rollup must not delete block proof material");
        assert_eq!(b5_after.header.height, 5, "Canonical header must remain intact");

        // Block #10 at the epoch boundary still retains its proof or can be retrieved via get_epoch_proof(1)
        let b10 = store.get_block_by_height(10).unwrap().expect("b10");
        assert_eq!(b10.header.height, 10);
    }
    #[test]
    fn rollback_removes_coinbase_maturity_index_entries() {
        let store = WormholeStore::open_ephemeral().expect("open store");
        let commitment = [0xC7; 32];
        let mut block = Block {
            header: BlockHeader {
                previous_hash: [0; 32],
                height: 1,
                timestamp: 1_700_000_000,
                state_root: [0; 32],
                transactions_count: 0,
                aggregate_proof_hash: [0; 32],
                coinbase_commitment: commitment,
                target_bits: 0x1f07ffff,
                nonce: 0,
            },
            public_inputs: Vec::new(),
            aggregate_proof: Vec::new(),
        };
        block.header.state_root = store.preview_state_root(&block.public_inputs, &block.header.coinbase_commitment).expect("preview post-block state root");

        store.commit_block(&block).expect("commit coinbase block");
        assert_eq!(store.is_coinbase_immature(&commitment, 1, 60).unwrap(), Some(61));

        assert_eq!(store.rollback_to_height(0).unwrap(), 1);
        assert_eq!(store.is_coinbase_immature(&commitment, 100, 60).unwrap(), None);
    }

    #[test]
    fn zero_length_header_and_filter_queries_are_empty() {
        let store = WormholeStore::open_ephemeral().expect("open store");
        assert!(store.get_recent_headers(0).unwrap().is_empty());
        assert!(store.get_block_filters(0, 0).unwrap().is_empty());
    }

    #[test]
    fn block_filter_range_rejects_height_overflow() {
        let store = WormholeStore::open_ephemeral().expect("open store");
        assert!(matches!(
            store.get_block_filters(u64::MAX, 1),
            Err(StorageError::InconsistentState("Filter range height overflow"))
        ));
    }

    #[test]
    fn block_commit_rejects_reused_coinbase_commitment_atomically() {
        let store = WormholeStore::open_ephemeral().expect("open store");
        let commitment = [0xC8; 32];
        let mut first = Block {
            header: BlockHeader {
                previous_hash: [0; 32],
                height: 1,
                timestamp: 1_700_000_000,
                state_root: [0; 32],
                transactions_count: 0,
                aggregate_proof_hash: [0; 32],
                coinbase_commitment: commitment,
                target_bits: 0x1f07ffff,
                nonce: 0,
            },
            public_inputs: Vec::new(),
            aggregate_proof: Vec::new(),
        };
        first.header.state_root = store.preview_state_root(&first.public_inputs, &first.header.coinbase_commitment).expect("preview post-block state root");
        store.commit_block(&first).expect("first coinbase");
        let tip = store.get_chain_tip().unwrap().unwrap();
        let mut second = Block {
            header: BlockHeader {
                previous_hash: tip.1,
                height: 2,
                timestamp: 1_700_000_005,
                state_root: [0; 32],
                transactions_count: 0,
                aggregate_proof_hash: [0; 32],
                coinbase_commitment: commitment,
                target_bits: 0x1f07ffff,
                nonce: 0,
            },
            public_inputs: Vec::new(),
            aggregate_proof: Vec::new(),
        };
        second.header.state_root = store.preview_state_root(&second.public_inputs, &second.header.coinbase_commitment).expect("preview post-block state root");
        assert!(matches!(
            store.commit_block(&second),
            Err(StorageError::DuplicateCoinbaseCommitment)
        ));
        assert_eq!(store.get_chain_tip().unwrap().unwrap().0, 1);
        assert_eq!(store.is_coinbase_immature(&commitment, 1, 60).unwrap(), Some(61));
    }

    #[test]
    fn rollback_rejects_undo_record_not_bound_to_canonical_block_atomically() {
        let store = WormholeStore::open_ephemeral().expect("open store");
        let initial_root = store.get_state_root().expect("initial root");
        let inputs = vec![WormholePublicInputs {
            anchor: initial_root,
            nullifier: [0x51; 32],
            output_commitment: [0x52; 32],
            fee: 1,
            flags: 0,
        }];
        let coinbase = [0x53; 32];
        let mut block = Block {
            header: BlockHeader {
                previous_hash: [0; 32],
                height: 1,
                timestamp: 1_700_000_000,
                state_root: [0; 32],
                transactions_count: 1,
                aggregate_proof_hash: [0; 32],
                coinbase_commitment: coinbase,
                target_bits: 0x1f07ffff,
                nonce: 0,
            },
            public_inputs: inputs,
            aggregate_proof: Vec::new(),
        };
        block.header.state_root = store.preview_state_root(
            &block.public_inputs, &block.header.coinbase_commitment,
        ).expect("preview root");
        store.commit_block(&block).expect("commit block");

        // Simulate a corrupted/tampered persisted journal entry.
        let write_tx = store.db.begin_write().expect("begin journal mutation");
        {
            let mut undo_tab = write_tx.open_table(UNDO_TABLE).expect("open undo table");
            let bytes = undo_tab.get(1).expect("read undo").expect("undo entry").value().to_vec();
            let mut undo = BlockUndo::decode(&bytes).expect("decode undo");
            undo.block_hash = [0xFF; 32];
            let encoded = undo.encode();
            undo_tab.insert(1, encoded.as_slice()).expect("replace undo");
        }
        write_tx.commit().expect("commit journal mutation");

        assert!(matches!(
            store.rollback_to_height(0),
            Err(StorageError::Rollback("Undo journal does not match canonical block header"))
        ));
        assert_eq!(store.get_chain_tip().expect("tip"), Some((1, block.header.hash())));
        assert!(store.is_nullifier_spent(&[0x51; 32]).expect("nullifier"));
        assert_eq!(store.get_note_count().expect("note count"), 2);
    }

}

