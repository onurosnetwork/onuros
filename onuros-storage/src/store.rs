//! High-Level ACID Persistent Storage Engine for Wormhole Chain

use crate::codec::{decode_block, decode_block_header, try_encode_block};
use crate::schema::*;
use crate::state_tree::PersistentMerkleTree;
use crate::undo::BlockUndo;
use redb::{Database, ReadableDatabase, ReadableTable};
use std::collections::{HashMap, HashSet};
use std::path::Path;
use std::sync::Arc;
use thiserror::Error;
use onuros_node::{Block, BlockHeader};
use onuros_protocol::{hash_nodes, MerkleProof, MERKLE_DEPTH};

fn encode_commitment_index_key(commitment: &[u8; 32], leaf_index: u64) -> [u8; 40] {
    let mut key = [0u8; 40];
    key[..32].copy_from_slice(commitment);
    key[32..].copy_from_slice(&leaf_index.to_be_bytes());
    key
}

/// Maximum consensus reorganization depth (100 blocks = ~8.3 minutes).
/// Blocks older than 100 blocks are considered finalized and cannot be rolled back.
pub const MAX_REORG_DEPTH: u64 = 100;
/// Maximum number of compact filters returned by one storage query.
pub const MAX_FILTER_BATCH: u64 = 10_000;
pub const MAX_HEADER_BATCH: usize = 10_000;
/// The persistent Merkle tree has exactly 32 addressable leaf-index bits.
pub const MAX_NOTE_COUNT: u64 = 1u64 << 32;
pub const MAX_BLOCK_TRANSACTIONS: usize = 50_000;
pub const MAX_AGGREGATE_PROOF_BYTES: usize = 10_000_000;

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
    #[error("Invalid chain extension: {0}")]
    InvalidChainExtension(&'static str),
    #[error("Invalid storage range: {0}")]
    InvalidRange(&'static str),
    #[error("Rollback error: {0}")]
    Rollback(&'static str),
    #[error("Proof lifecycle disabled: {0}")]
    ProofLifecycleDisabled(&'static str),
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
            let leaves = write_tx.open_table(NOTE_LEAVES_TABLE)?;
            let mut commitment_index = write_tx.open_table(NOTE_COMMITMENT_INDEX)?;
            let _ = write_tx.open_table(MERKLE_NODES_TABLE)?;
            let _ = write_tx.open_table(UNDO_TABLE)?;
            let _ = write_tx.open_table(EPOCH_PROOFS_TABLE)?;
            let mut meta = write_tx.open_table(METADATA_TABLE)?;

            // Initialize default state root if empty
            if meta.get(META_STATE_ROOT)?.is_none() {
                let tree = PersistentMerkleTree::new();
                let zero_root = tree.zero_root();
                meta.insert(META_STATE_ROOT, &zero_root as &[u8])?;
                meta.insert(META_NOTE_COUNT, &0u64.to_le_bytes() as &[u8])?;
            }

            // One-time atomic backfill for databases predating the secondary index.
            let index_version = meta.get(META_NOTE_COMMITMENT_INDEX_VERSION)?.map(|entry| entry.value().to_vec());
            if index_version.as_deref() != Some(&[1u8]) {
                for entry in leaves.iter()? {
                    let (leaf_index, commitment) = entry?;
                    let key = encode_commitment_index_key(commitment.value(), leaf_index.value());
                    commitment_index.insert(&key, leaf_index.value())?;
                }
                meta.insert(META_NOTE_COMMITMENT_INDEX_VERSION, &[1u8][..])?;
            }
        }
        write_tx.commit()?;

        Ok(Self {
            db: Arc::new(db),
            state_tree: Arc::new(PersistentMerkleTree::new()),
        })
    }

    /// Low-level atomic storage commit for trusted internal fixtures and maintenance.
    /// This does not validate consensus or compare the resulting state root with the header.
    /// Never use this method as a peer/block-import admission check.
    pub fn commit_block(&self, block: &Block) -> Result<(), StorageError> {
        self.commit_block_inner(block, false)
    }

    /// Performs storage-level checks and atomically commits a block only if its
    /// claimed post-state root matches the root computed from the current persisted
    /// state and this block's outputs. This closes the state-root validation/commit
    /// race only; it is NOT a canonical consensus-admission function. It does not
    /// validate PoW, DAA, timestamps, transaction semantics/proofs, rewards, or
    /// network/genesis identity. Keep all production import paths disabled until a
    /// complete fail-closed consensus validator exists.
    pub fn commit_block_validated(&self, block: &Block) -> Result<(), StorageError> {
        // Existing protocol semantics define this field as a commitment to
        // the block height and ordered public inputs, not a raw digest of the
        // proof byte vector. Keep the storage check byte-for-byte compatible
        // with the aggregator's ONRS_AGGREGATE_STARK_KOALABEAR_V1 transcript.
        let mut commitment_hasher = blake3::Hasher::new();
        commitment_hasher.update(b"ONRS_AGGREGATE_STARK_KOALABEAR_V1");
        commitment_hasher.update(&block.header.height.to_le_bytes());
        for public_input in &block.public_inputs {
            commitment_hasher.update(&public_input.to_bytes());
        }
        if commitment_hasher.finalize().as_bytes() != &block.header.aggregate_proof_hash {
            return Err(StorageError::InvalidChainExtension(
                "aggregate public-input commitment does not match block contents",
            ));
        }
        self.commit_block_inner(block, true)
    }

    fn commit_block_inner(&self, block: &Block, validate_state_root: bool) -> Result<(), StorageError> {
        // Keep direct in-process callers under the same canonical payload limits as
        // the decoder. encode_block uses u32 lengths, so reject before any casts/writes.
        if block.public_inputs.len() > MAX_BLOCK_TRANSACTIONS {
            return Err(StorageError::InvalidRange("block transaction count exceeds maximum"));
        }
        if block.header.transactions_count as usize != block.public_inputs.len() {
            return Err(StorageError::InvalidRange("header transaction count does not match block inputs"));
        }
        if block.aggregate_proof.len() > MAX_AGGREGATE_PROOF_BYTES {
            return Err(StorageError::InvalidRange("aggregate proof exceeds maximum size"));
        }

        let write_tx = self.db.begin_write()?;
        {
            let mut blocks_tab = write_tx.open_table(BLOCKS_TABLE)?;
            let mut hash_tab = write_tx.open_table(BLOCK_HASH_INDEX)?;
            let mut nullifiers_tab = write_tx.open_table(NULLIFIERS_TABLE)?;
            let mut leaves_tab = write_tx.open_table(NOTE_LEAVES_TABLE)?;
            let mut commitment_index = write_tx.open_table(NOTE_COMMITMENT_INDEX)?;
            let mut coinbase_tab = write_tx.open_table(COINBASE_TABLE)?;
            let mut filters_tab = write_tx.open_table(COMPACT_FILTERS_TABLE)?;
            let mut nodes_tab = write_tx.open_table(MERKLE_NODES_TABLE)?;
            let mut undo_tab = write_tx.open_table(UNDO_TABLE)?;
            let mut meta_tab = write_tx.open_table(METADATA_TABLE)?;

            // 1. Capture prior state metadata for undo journal
            let tip_height_entry = meta_tab.get(META_TIP_HEIGHT)?;
            let tip_hash_entry = meta_tab.get(META_TIP_HASH)?;
            let (prior_tip_height, prior_tip_hash) = match (tip_height_entry, tip_hash_entry) {
                (Some(height_entry), Some(hash_entry)) => {
                    let height_bytes: [u8; 8] = height_entry.value().try_into()
                        .map_err(|_| StorageError::InconsistentState("invalid tip height metadata"))?;
                    let hash: [u8; 32] = hash_entry.value().try_into()
                        .map_err(|_| StorageError::InconsistentState("invalid tip hash metadata"))?;
                    (u64::from_le_bytes(height_bytes), hash)
                }
                (None, None) => (0u64, [0u8; 32]),
                _ => return Err(StorageError::InconsistentState("tip height/hash metadata is incomplete")),
            };

            // Storage must never overwrite a height or append onto a different parent.
            // This is a database continuity invariant, not a substitute for consensus validation.
            let expected_height = prior_tip_height
                .checked_add(1)
                .ok_or(StorageError::InvalidChainExtension("chain height overflow"))?;
            if block.header.height != expected_height {
                return Err(StorageError::InvalidChainExtension(
                    "block height must extend the current tip by exactly one",
                ));
            }
            if block.header.previous_hash != prior_tip_hash {
                return Err(StorageError::InvalidChainExtension(
                    "previous hash does not match the current tip",
                ));
            }

            let prior_state_root: [u8; 32] = meta_tab.get(META_STATE_ROOT)?
                .ok_or(StorageError::InconsistentState("missing state root metadata"))?
                .value().try_into()
                .map_err(|_| StorageError::InconsistentState("invalid state root metadata"))?;

            // Never extend a persisted tree whose root node disagrees with the
            // committed root metadata. Otherwise an append could build on corrupted
            // sibling nodes and bless the resulting inconsistent state with a new root.
            let stored_tree_root = nodes_tab
                .get(encode_node_key(MERKLE_DEPTH as u8, 0))?
                .map(|entry| *entry.value())
                .unwrap_or_else(|| self.state_tree.zero_root());
            if stored_tree_root != prior_state_root {
                return Err(StorageError::InconsistentState(
                    "Merkle root node does not match state root metadata",
                ));
            }

            let prior_note_count_bytes: [u8; 8] = meta_tab.get(META_NOTE_COUNT)?
                .ok_or(StorageError::InconsistentState("missing note count metadata"))?
                .value().try_into()
                .map_err(|_| StorageError::InconsistentState("invalid note count metadata"))?;
            let prior_note_count = u64::from_le_bytes(prior_note_count_bytes);

            // The tree has 2^32 leaves. Reject overflow/capacity exhaustion before
            // writing nullifiers or any other index into the transaction.
            let transaction_note_count = u64::try_from(block.public_inputs.len())
                .map_err(|_| StorageError::InvalidRange("block note count does not fit u64"))?
                .checked_add(u64::from(block.header.coinbase_commitment != [0u8; 32]))
                .ok_or(StorageError::InvalidRange("block note count overflow"))?;
            let resulting_note_count = prior_note_count
                .checked_add(transaction_note_count)
                .ok_or(StorageError::InvalidRange("Merkle note count overflow"))?;
            if resulting_note_count > MAX_NOTE_COUNT {
                return Err(StorageError::InvalidRange("32-level Merkle tree capacity exceeded"));
            }

            // Bind the append cursor to the persisted leaf table. A stray leaf at
            // the next index must never be silently overwritten, and a missing last
            // committed leaf means the metadata and leaf set have diverged.
            if prior_note_count > 0 && leaves_tab.get(prior_note_count - 1)?.is_none() {
                return Err(StorageError::InconsistentState(
                    "last committed Merkle leaf is missing from storage",
                ));
            }
            if transaction_note_count == 0 {
                if leaves_tab.get(prior_note_count)?.is_some() {
                    return Err(StorageError::InconsistentState(
                        "uncommitted Merkle leaf already occupies append index",
                    ));
                }
            } else {
                for leaf_index in prior_note_count..resulting_note_count {
                    if leaves_tab.get(leaf_index)?.is_some() {
                        return Err(StorageError::InconsistentState(
                            "uncommitted Merkle leaf already occupies append index",
                        ));
                    }
                }
            }

            // A consensus-facing state transition must spend notes against the exact
            // pre-state committed by this store. Otherwise a block could carry stale or
            // fabricated anchors while still producing the expected post-state root.
            if validate_state_root && block.public_inputs.iter().any(|pi| pi.anchor != prior_state_root) {
                return Err(StorageError::InvalidChainExtension(
                    "transaction anchor does not match pre-state root",
                ));
            }

            // 2. Verify no nullifiers were already spent (double-spend protection)
            let mut spent_nullifiers = Vec::with_capacity(block.public_inputs.len());
            let mut block_nullifiers = HashSet::with_capacity(block.public_inputs.len());
            for pi in &block.public_inputs {
                if !block_nullifiers.insert(pi.nullifier) {
                    return Err(StorageError::DoubleSpend(block.header.height));
                }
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
                let leaf_index = note_count;
                new_root = self.state_tree.append_with_deltas(
                    &mut leaves_tab,
                    &mut nodes_tab,
                    &mut node_deltas_map,
                    leaf_index,
                    pi.output_commitment,
                )?;
                let index_key = encode_commitment_index_key(&pi.output_commitment, leaf_index);
                commitment_index.insert(&index_key, leaf_index)?;
                note_count += 1;
            }

            // A coinbase commitment is a unique note identity. Never overwrite an
            // existing maturity-index entry with a later height.
            if block.header.coinbase_commitment != [0u8; 32] {
                if coinbase_tab.get(&block.header.coinbase_commitment)?.is_some() {
                    return Err(StorageError::InvalidChainExtension(
                        "coinbase commitment already exists",
                    ));
                }
            }

            // Append coinbase note commitment if non-zero
            if block.header.coinbase_commitment != [0u8; 32] {
                coinbase_tab.insert(&block.header.coinbase_commitment, block.header.height)?;
                let leaf_index = note_count;
                new_root = self.state_tree.append_with_deltas(
                    &mut leaves_tab,
                    &mut nodes_tab,
                    &mut node_deltas_map,
                    leaf_index,
                    block.header.coinbase_commitment,
                )?;
                let index_key = encode_commitment_index_key(&block.header.coinbase_commitment, leaf_index);
                commitment_index.insert(&index_key, leaf_index)?;
                note_count += 1;
            }

            // Consensus-facing commits must bind the header to the exact post-state
            // root computed above. Returning before the redb transaction commits makes
            // this rejection atomic: no block, index, nullifier, or Merkle write escapes.
            if validate_state_root && block.header.state_root != new_root {
                return Err(StorageError::InvalidChainExtension(
                    "claimed state root does not match computed post-state root",
                ));
            }

            // 5. Store serialized block payload
            let serialized_block = try_encode_block(block).map_err(StorageError::Codec)?;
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
            let commitments: Vec<[u8; 32]> = block.public_inputs.iter().map(|pi| pi.output_commitment).collect();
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
            let mut leaves_tab = write_tx.open_table(NOTE_LEAVES_TABLE)?;
            let mut commitment_index = write_tx.open_table(NOTE_COMMITMENT_INDEX)?;
            let mut coinbase_tab = write_tx.open_table(COINBASE_TABLE)?;
            let mut filters_tab = write_tx.open_table(COMPACT_FILTERS_TABLE)?;
            let mut nodes_tab = write_tx.open_table(MERKLE_NODES_TABLE)?;
            let mut undo_tab = write_tx.open_table(UNDO_TABLE)?;
            let mut meta_tab = write_tx.open_table(METADATA_TABLE)?;

            // Read current tip height
            let current_height = match meta_tab.get(META_TIP_HEIGHT)? {
                Some(entry) => {
                    let bytes: [u8; 8] = entry
                        .value()
                        .try_into()
                        .map_err(|_| StorageError::Rollback("Invalid current tip height metadata"))?;
                    u64::from_le_bytes(bytes)
                }
                None => 0u64,
            };

            if target_height >= current_height {
                return Ok(0);
            }

            if current_height > 0 {
                let current_tip_hash = meta_tab
                    .get(META_TIP_HASH)?
                    .ok_or(StorageError::Rollback("Missing current tip hash metadata"))?;
                let expected_tip_hash: [u8; 32] = current_tip_hash
                    .value()
                    .try_into()
                    .map_err(|_| StorageError::Rollback("Invalid current tip hash metadata"))?;
                let tip_bytes = blocks_tab
                    .get(current_height)?
                    .ok_or(StorageError::Rollback("Missing block payload at current tip"))?
                    .value()
                    .to_vec();
                let tip_block = decode_block(&tip_bytes).map_err(StorageError::Codec)?;
                if tip_block.header.height != current_height
                    || tip_block.header.hash() != expected_tip_hash
                {
                    return Err(StorageError::Rollback(
                        "Current tip metadata does not match stored tip block",
                    ));
                }

                let metadata_root = meta_tab
                    .get(META_STATE_ROOT)?
                    .ok_or(StorageError::Rollback("Missing current state root metadata"))?;
                let expected_root: [u8; 32] = metadata_root
                    .value()
                    .try_into()
                    .map_err(|_| StorageError::Rollback("Invalid current state root metadata"))?;
                let stored_tree_root = nodes_tab
                    .get(encode_node_key(MERKLE_DEPTH as u8, 0))?
                    .map(|entry| *entry.value())
                    .unwrap_or_else(|| self.state_tree.zero_root());
                if expected_root != stored_tree_root {
                    return Err(StorageError::Rollback(
                        "Current state root metadata does not match Merkle tree",
                    ));
                }

                let note_count = meta_tab
                    .get(META_NOTE_COUNT)?
                    .ok_or(StorageError::Rollback("Missing current note count metadata"))?;
                let note_count = u64::from_le_bytes(
                    note_count.value().try_into().map_err(|_| {
                        StorageError::Rollback("Invalid current note count metadata")
                    })?,
                );
                if note_count > MAX_NOTE_COUNT {
                    return Err(StorageError::Rollback("Current note count exceeds Merkle capacity"));
                }
                if note_count > 0 && leaves_tab.get(note_count - 1)?.is_none() {
                    return Err(StorageError::Rollback("Missing final note leaf at current tip"));
                }
            }

            let count_to_revert = current_height - target_height;

            // Enforce finality depth limit (prevent deep reorg / 51% history rewrite attacks)
            if count_to_revert > MAX_REORG_DEPTH {
                return Err(StorageError::Rollback(
                    "Deep reorganization rejected: Reorg depth exceeds consensus finality limit (MAX_REORG_DEPTH = 100 blocks)",
                ));
            }

            // Enforce stateless pruning horizon limit
            let last_pruned = match meta_tab.get(META_PRUNED_HEIGHT)? {
                Some(entry) => {
                    let b: [u8; 8] = entry.value().try_into()
                        .map_err(|_| StorageError::Rollback("Invalid pruned height metadata"))?;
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
                if undo.height != h || undo.prior_tip_height.checked_add(1) != Some(h) {
                    return Err(StorageError::Rollback("Undo journal height continuity mismatch"));
                }

                // Verify the stored block against the undo journal before mutating any index.
                let block_bytes = blocks_tab
                    .get(h)?
                    .ok_or(StorageError::Rollback("Missing block payload for undo record"))?
                    .value()
                    .to_vec();
                let reverted_block = decode_block(&block_bytes).map_err(StorageError::Codec)?;
                if reverted_block.header.height != h
                    || reverted_block.header.hash() != undo.block_hash
                    || reverted_block.header.previous_hash != undo.prior_tip_hash
                {
                    return Err(StorageError::Rollback("Stored block does not match undo journal"));
                }

                // The undo record must describe the exact state transition represented by
                // the stored block. Never let a corrupt journal delete unrelated nullifiers
                // or truncate a different range of Merkle leaves.
                let expected_nullifiers: Vec<[u8; 32]> = reverted_block
                    .public_inputs
                    .iter()
                    .map(|input| input.nullifier)
                    .collect();
                let coinbase_note_count = if reverted_block.header.coinbase_commitment != [0u8; 32] {
                    1u64
                } else {
                    0u64
                };
                let expected_notes_added = (reverted_block.public_inputs.len() as u64)
                    .checked_add(coinbase_note_count)
                    .ok_or(StorageError::Rollback("Undo note count overflow"))?;
                let leaf_range_end = undo
                    .start_leaf_index
                    .checked_add(undo.note_count_added)
                    .ok_or(StorageError::Rollback("Undo leaf range overflow"))?;

                // Link this journal entry to the live state at the point it is
                // reverted. This check is repeated for every block, so after the
                // newest block is undone the next older journal must match the
                // note count restored by the previous iteration.
                let live_note_count = {
                    let entry = meta_tab
                        .get(META_NOTE_COUNT)?
                        .ok_or(StorageError::Rollback("Missing note count metadata during rollback"))?;
                    u64::from_le_bytes(
                        entry.value().try_into().map_err(|_| {
                            StorageError::Rollback("Invalid note count metadata during rollback")
                        })?,
                    )
                };
                if live_note_count != leaf_range_end || leaf_range_end > MAX_NOTE_COUNT {
                    return Err(StorageError::Rollback(
                        "Undo leaf range does not end at the current committed note count",
                    ));
                }

                // The journal's prior parent must be the actual preceding block,
                // not merely a hash copied into both the block and journal.
                if h == 1 {
                    if undo.prior_tip_hash != [0u8; 32] || undo.prior_note_count != 0 {
                        return Err(StorageError::Rollback(
                            "Genesis undo record has a non-empty prior chain state",
                        ));
                    }
                } else {
                    let prior_bytes = blocks_tab
                        .get(h - 1)?
                        .ok_or(StorageError::Rollback("Missing preceding block for undo continuity"))?
                        .value()
                        .to_vec();
                    let prior_block = decode_block(&prior_bytes).map_err(StorageError::Codec)?;
                    if prior_block.header.height != h - 1
                        || prior_block.header.hash() != undo.prior_tip_hash
                    {
                        return Err(StorageError::Rollback(
                            "Undo prior tip hash does not match preceding stored block",
                        ));
                    }
                }

                if undo.spent_nullifiers != expected_nullifiers
                    || undo.prior_note_count != undo.start_leaf_index
                    || undo.note_count_added != expected_notes_added
                    || leaf_range_end < undo.start_leaf_index
                {
                    return Err(StorageError::Rollback(
                        "Undo journal deltas do not match stored block contents",
                    ));
                }

                // Verify every spent-nullifier index still points to this exact block.
                // Without this preflight, a corrupt index could make rollback erase a
                // spend record belonging to another height.
                for nullifier in &expected_nullifiers {
                    match nullifiers_tab.get(nullifier)? {
                        Some(entry) if entry.value() == h => {}
                        _ => {
                            return Err(StorageError::Rollback(
                                "Nullifier index does not match stored block",
                            ));
                        }
                    }
                }

                // Validate the compact filter before deleting it. A missing or
                // corrupted filter is evidence that the block's derived index is inconsistent.
                let expected_filter_commitments: Vec<[u8; 32]> = reverted_block
                    .public_inputs
                    .iter()
                    .map(|input| input.output_commitment)
                    .collect();
                let expected_filter = onuros_protocol::CompactBlockFilter::build(
                    &expected_filter_commitments,
                    &reverted_block.header.coinbase_commitment,
                );
                match filters_tab.get(h)? {
                    Some(entry) if *entry.value() == expected_filter.bytes => {}
                    _ => {
                        return Err(StorageError::Rollback(
                            "Compact filter does not match stored block",
                        ));
                    }
                }

                // Validate secondary indices before deleting anything. A corrupted
                // coinbase/hash index must never make rollback erase another entry.
                match hash_tab.get(&undo.block_hash)? {
                    Some(entry) if entry.value() == h => {}
                    _ => return Err(StorageError::Rollback("Block hash index does not match stored block")),
                }
                if reverted_block.header.coinbase_commitment != [0u8; 32] {
                    match coinbase_tab.get(&reverted_block.header.coinbase_commitment)? {
                        Some(entry) if entry.value() == h => {}
                        _ => return Err(StorageError::Rollback("Coinbase maturity index does not match stored block")),
                    }
                }

                // Validate the exact leaf range against the stored block before deleting it.
                // This prevents a corrupted leaf table from being silently rolled back.
                let expected_notes_added_usize = usize::try_from(expected_notes_added)
                    .map_err(|_| StorageError::Rollback("Undo note count does not fit platform size"))?;
                let mut expected_commitments = Vec::with_capacity(expected_notes_added_usize);
                expected_commitments.extend(
                    reverted_block
                        .public_inputs
                        .iter()
                        .map(|input| input.output_commitment),
                );
                if reverted_block.header.coinbase_commitment != [0u8; 32] {
                    expected_commitments.push(reverted_block.header.coinbase_commitment);
                }
                for (offset, expected_commitment) in expected_commitments.iter().enumerate() {
                    let offset = u64::try_from(offset)
                        .map_err(|_| StorageError::Rollback("Undo leaf offset overflow"))?;
                    let leaf_index = undo
                        .start_leaf_index
                        .checked_add(offset)
                        .ok_or(StorageError::Rollback("Undo leaf index overflow"))?;
                    match leaves_tab.get(leaf_index)? {
                        Some(entry) if entry.value() == expected_commitment => {}
                        _ => {
                            return Err(StorageError::Rollback(
                                "Stored note leaf does not match block commitment",
                            ));
                        }
                    }
                }

                // The journal must contain exactly one original-value entry for
                // every Merkle node touched by these appended leaves. Reject malformed,
                // duplicate, missing, or unrelated node keys before restoring any state.
                let mut expected_node_keys = HashSet::new();
                for leaf_index in undo.start_leaf_index..leaf_range_end {
                    for level in 0..=MERKLE_DEPTH {
                        expected_node_keys.insert(encode_node_key(
                            level as u8,
                            leaf_index >> level,
                        ));
                    }
                }
                let mut journal_node_keys = HashSet::with_capacity(undo.node_deltas.len());
                for (key, _) in &undo.node_deltas {
                    let (level, index) = decode_node_key(*key);
                    if level as usize > MERKLE_DEPTH
                        || index >= (1u64 << (MERKLE_DEPTH - level as usize))
                        || !journal_node_keys.insert(*key)
                    {
                        return Err(StorageError::Rollback(
                            "Undo journal contains invalid or duplicate Merkle node key",
                        ));
                    }
                }
                if journal_node_keys != expected_node_keys {
                    return Err(StorageError::Rollback(
                        "Undo journal Merkle node keys do not match appended leaf range",
                    ));
                }

                // 1. Remove spent nullifiers from this block
                for nf in &undo.spent_nullifiers {
                    nullifiers_tab.remove(nf)?;
                }

                // 2. Remove appended note commitments and exact secondary-index keys.
                for leaf_idx in undo.start_leaf_index..leaf_range_end {
                    let commitment = leaves_tab.get(leaf_idx)?
                        .map(|entry| *entry.value())
                        .ok_or(StorageError::Rollback("Committed note leaf disappeared during rollback"))?;
                    let index_key = encode_commitment_index_key(&commitment, leaf_idx);
                    match commitment_index.remove(&index_key)? {
                        Some(entry) if entry.value() == leaf_idx => {}
                        _ => return Err(StorageError::Rollback(
                            "Note commitment secondary index does not match stored leaf",
                        )),
                    }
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

                // The undo journal is untrusted persisted data. After restoring
                // its prior node values, verify that the reconstructed Merkle root is
                // exactly the root recorded before this block was committed. A corrupt
                // delta must abort the enclosing ACID transaction before any rollback
                // becomes durable.
                let restored_root = nodes_tab
                    .get(encode_node_key(MERKLE_DEPTH as u8, 0))?
                    .map(|entry| *entry.value())
                    .unwrap_or_else(|| self.state_tree.zero_root());
                if restored_root != undo.prior_state_root {
                    return Err(StorageError::Rollback(
                        "Restored Merkle root does not match undo journal prior root",
                    ));
                }

                // Validate every restored node, not only the root. A corrupt
                // internal node can be hidden by a correct root entry in a tampered journal.
                for (key, _) in &undo.node_deltas {
                    let (level, index) = decode_node_key(*key);
                    let level = level as usize;
                    let stored = nodes_tab.get(*key)?.map(|entry| *entry.value());
                    let expected = if level == 0 {
                        leaves_tab.get(index)?.map(|entry| *entry.value())
                            .unwrap_or(self.state_tree.zero_hash(0)
                                .ok_or(StorageError::Rollback("Invalid Merkle node level"))?)
                    } else {
                        let left_key = encode_node_key((level - 1) as u8, index * 2);
                        let right_key = encode_node_key((level - 1) as u8, index * 2 + 1);
                        let empty = self.state_tree.zero_hash(level - 1)
                            .ok_or(StorageError::Rollback("Invalid Merkle node level"))?;
                        let left = nodes_tab.get(left_key)?.map(|entry| *entry.value()).unwrap_or(empty);
                        let right = nodes_tab.get(right_key)?.map(|entry| *entry.value()).unwrap_or(empty);
                        hash_nodes(&left, &right)
                    };
                    let actual = stored.unwrap_or(
                        self.state_tree.zero_hash(level)
                            .ok_or(StorageError::Rollback("Invalid Merkle node level"))?
                    );
                    if actual != expected {
                        return Err(StorageError::Rollback(
                            "Restored Merkle node does not match its children",
                        ));
                    }
                }

                // 4. Remove block and all height-/coinbase-derived indices.
                blocks_tab.remove(h)?;
                hash_tab.remove(&undo.block_hash)?;
                if reverted_block.header.coinbase_commitment != [0u8; 32] {
                    coinbase_tab.remove(&reverted_block.header.coinbase_commitment)?;
                }
                filters_tab.remove(h)?;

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

    /// Fetches a block only when its fixed header declares no more than
    /// `max_transactions`. The cheap header/framing pass runs before full
    /// transaction decoding and proof allocation, preventing oversized RPC
    /// requests from triggering the expensive decode path.
    pub fn get_block_by_height_bounded(
        &self,
        height: u64,
        max_transactions: u32,
    ) -> Result<Option<Block>, StorageError> {
        let read_tx = self.db.begin_read()?;
        let blocks_tab = read_tx.open_table(BLOCKS_TABLE)?;
        let result = if let Some(entry) = blocks_tab.get(height)? {
            let slice: &[u8] = entry.value();
            let header = decode_block_header(slice).map_err(StorageError::Codec)?;
            if header.transactions_count > max_transactions {
                return Err(StorageError::InvalidRange(
                    "block transaction count exceeds RPC response limit",
                ));
            }
            Some(decode_block(slice).map_err(StorageError::Codec)?)
        } else {
            None
        };
        Ok(result)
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
        if count == 0 {
            return Ok(Vec::new());
        }
        if count > MAX_HEADER_BATCH {
            return Err(StorageError::InvalidRange("header batch exceeds maximum"));
        }

        // Read the tip and requested headers from one database snapshot. Decode
        // only each fixed-size header: full block decoding would allocate every
        // transaction input and copy up to 10 MB of proof data per block.
        let read_tx = self.db.begin_read()?;
        let meta_tab = read_tx.open_table(METADATA_TABLE)?;
        let current_height = match meta_tab.get(META_TIP_HEIGHT)? {
            Some(entry) => {
                let bytes: [u8; 8] = entry.value().try_into()
                    .map_err(|_| StorageError::InconsistentState("invalid tip height metadata"))?;
                u64::from_le_bytes(bytes)
            }
            None => return Ok(Vec::new()),
        };
        if current_height == 0 {
            return Ok(Vec::new());
        }

        let count_u64 = u64::try_from(count)
            .map_err(|_| StorageError::InvalidRange("header count does not fit u64"))?;
        let start_height = current_height.saturating_sub(count_u64 - 1).max(1);
        let blocks_tab = read_tx.open_table(BLOCKS_TABLE)?;
        let mut headers = Vec::with_capacity(count.min(current_height as usize));

        for height in start_height..=current_height {
            if let Some(entry) = blocks_tab.get(height)? {
                headers.push(
                    decode_block_header(entry.value())
                        .map_err(StorageError::Codec)?,
                );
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
                .ok_or(StorageError::InvalidRange("coinbase maturity height overflow"))?;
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
        let tip_height = meta_tab.get(META_TIP_HEIGHT)?;
        let tip_hash = meta_tab.get(META_TIP_HASH)?;
        let tip = match (tip_height, tip_hash) {
            (Some(height_entry), Some(hash_entry)) => {
                let height_bytes: [u8; 8] = height_entry.value().try_into()
                    .map_err(|_| StorageError::InconsistentState("invalid tip height metadata"))?;
                let hash: [u8; 32] = hash_entry.value().try_into()
                    .map_err(|_| StorageError::InconsistentState("invalid tip hash metadata"))?;
                let height = u64::from_le_bytes(height_bytes);
                if height == 0 && hash == [0u8; 32] {
                    None
                } else {
                    Some((height, hash))
                }
            }
            (None, None) => None,
            _ => return Err(StorageError::InconsistentState("tip height/hash metadata is incomplete")),
        };
        Ok(tip)
    }

    /// Reads current state root from database.
    pub fn get_state_root(&self) -> Result<[u8; 32], StorageError> {
        let read_tx = self.db.begin_read()?;
        let meta_tab = read_tx.open_table(METADATA_TABLE)?;
        let root = if let Some(entry) = meta_tab.get(META_STATE_ROOT)? {
            entry.value().try_into()
                .map_err(|_| StorageError::InconsistentState("invalid state root metadata"))?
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
            let bytes: [u8; 8] = entry.value().try_into()
                .map_err(|_| StorageError::InconsistentState("invalid note count metadata"))?;
            u64::from_le_bytes(bytes)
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
            let bytes: [u8; 8] = entry.value().try_into()
                .map_err(|_| StorageError::InconsistentState("invalid pruned height metadata"))?;
            u64::from_le_bytes(bytes)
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
    pub fn prune_historical_data(&self, _keep_blocks: u64) -> Result<PruneReport, StorageError> {
        // Historical block payloads contain transaction and aggregate-proof evidence.
        // Until a sound, authenticated epoch/checkpoint verifier exists, deleting those
        // bytes would make the database unable to independently validate its history.
        Err(StorageError::ProofLifecycleDisabled(
            "historical payload pruning requires an authenticated verified checkpoint",
        ))
    }

    /// Commits a recursive Epoch STARK Proof covering a 100-block boundary.
    pub fn commit_epoch_proof(&self, _epoch_index: u64, _proof_bytes: &[u8]) -> Result<(), StorageError> {
        // The recursive epoch verifier is not sound/available. Never persist arbitrary
        // bytes as a verified epoch proof or advance the finalized-epoch metadata.
        Err(StorageError::ProofLifecycleDisabled(
            "epoch proof verification is unavailable; no proof may be committed",
        ))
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
                let bytes: [u8; 8] = entry.value().try_into()
                    .map_err(|_| StorageError::InconsistentState("invalid epoch metadata"))?;
                u64::from_le_bytes(bytes)
            }
            None => 0,
        };
        Ok(val)
    }

    /// Proof deletion is disabled until a sound verifier authenticates the covering
    /// epoch proof and its exact block range. No intermediate block proof is removed.
    pub fn compress_epoch_intermediate_proofs(
        &self,
        _start_height: u64,
        _end_height: u64,
    ) -> Result<usize, StorageError> {
        Err(StorageError::ProofLifecycleDisabled(
            "proof compression requires an authenticated epoch proof covering the exact range",
        ))
    }

    /// Generates a membership proof and the exact root from one database snapshot.
    /// Only committed leaves are eligible for proof retrieval.
    pub fn get_merkle_proof_with_root(
        &self,
        leaf_index: u64,
    ) -> Result<(MerkleProof, [u8; 32]), StorageError> {
        if leaf_index >= MAX_NOTE_COUNT {
            return Err(StorageError::InvalidRange("Merkle leaf index exceeds 32-level tree capacity"));
        }

        let read_tx = self.db.begin_read()?;
        let meta_tab = read_tx.open_table(METADATA_TABLE)?;
        let note_count_bytes: [u8; 8] = meta_tab
            .get(META_NOTE_COUNT)?
            .ok_or(StorageError::InconsistentState("missing note count metadata"))?
            .value()
            .try_into()
            .map_err(|_| StorageError::InconsistentState("invalid note count metadata"))?;
        let note_count = u64::from_le_bytes(note_count_bytes);
        if note_count > MAX_NOTE_COUNT {
            return Err(StorageError::InconsistentState("note count exceeds 32-level Merkle capacity"));
        }
        if leaf_index >= note_count {
            return Err(StorageError::InvalidRange("Merkle leaf index is outside committed note range"));
        }

        let root: [u8; 32] = meta_tab
            .get(META_STATE_ROOT)?
            .ok_or(StorageError::InconsistentState("missing state root metadata"))?
            .value()
            .try_into()
            .map_err(|_| StorageError::InconsistentState("invalid state root metadata"))?;

        let leaves_tab = read_tx.open_table(NOTE_LEAVES_TABLE)?;
        let commitment = leaves_tab
            .get(leaf_index)?
            .map(|entry| *entry.value())
            .ok_or(StorageError::InconsistentState("committed Merkle leaf is missing from storage"))?;

        let nodes_tab = read_tx.open_table(MERKLE_NODES_TABLE)?;
        let proof = self.state_tree.prove(&nodes_tab, leaf_index)?;
        if !proof.verify(&commitment, &root) {
            return Err(StorageError::InconsistentState(
                "persisted Merkle proof does not verify against committed state root",
            ));
        }
        Ok((proof, root))
    }

    /// Generates a 32-level membership proof for a committed leaf.
    pub fn get_merkle_proof(&self, leaf_index: u64) -> Result<MerkleProof, StorageError> {
        self.get_merkle_proof_with_root(leaf_index).map(|(proof, _)| proof)
    }

    /// Looks up the Merkle leaf index of an existing note commitment.
    pub fn get_leaf_index_by_commitment(&self, commitment: &[u8; 32]) -> Result<Option<u64>, StorageError> {
        let read_tx = self.db.begin_read()?;
        let index = read_tx.open_table(NOTE_COMMITMENT_INDEX)?;
        let start = encode_commitment_index_key(commitment, 0);
        let end = encode_commitment_index_key(commitment, u64::MAX);
        let mut matches = index.range(&start..=&end)?;
        let leaf_index = match matches.next() {
            Some(entry) => {
                let (_key, value) = entry?;
                value.value()
            }
            None => return Ok(None),
        };
        let leaves = read_tx.open_table(NOTE_LEAVES_TABLE)?;
        match leaves.get(leaf_index)? {
            Some(entry) if entry.value() == commitment => Ok(Some(leaf_index)),
            _ => Err(StorageError::InconsistentState(
                "note commitment secondary index does not match stored leaf",
            )),
        }
    }

    /// Fetches a batch of 32-byte compact block filters starting at `start_height`.
    /// Enables oblivious sub-second wallet synchronization without leaking addresses to the node.
    pub fn get_block_filters(&self, start_height: u64, count: u64) -> Result<Vec<(u64, [u8; 32])>, StorageError> {
        if count == 0 {
            return Ok(Vec::new());
        }
        if count > MAX_FILTER_BATCH {
            return Err(StorageError::InvalidRange("compact filter batch exceeds maximum"));
        }
        let end_height = start_height
            .checked_add(count)
            .ok_or(StorageError::InvalidRange("compact filter height range overflow"))?;
        let capacity = usize::try_from(count)
            .map_err(|_| StorageError::InvalidRange("compact filter count does not fit usize"))?;

        let read_tx = self.db.begin_read()?;
        let filters_tab = read_tx.open_table(COMPACT_FILTERS_TABLE)?;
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
    fn validated_commit_rejects_wrong_post_state_root_atomically() {
        let store = WormholeStore::open_ephemeral().expect("open store");
        let correct_root = store.get_state_root().expect("initial root");
        let make_block = |state_root| Block {
            header: BlockHeader {
                previous_hash: [0; 32],
                height: 1,
                timestamp: 1_700_000_000,
                state_root,
                transactions_count: 0,
                aggregate_proof_hash: { let mut h = blake3::Hasher::new(); h.update(b"ONRS_AGGREGATE_STARK_KOALABEAR_V1"); h.update(&1u64.to_le_bytes()); *h.finalize().as_bytes() },
                coinbase_commitment: [0; 32],
                target_bits: 0x1f07ffff,
                nonce: 1,
            },
            public_inputs: vec![],
            aggregate_proof: vec![],
        };

        let invalid = make_block([0xA5; 32]);
        assert!(matches!(
            store.commit_block_validated(&invalid),
            Err(StorageError::InvalidChainExtension(
                "claimed state root does not match computed post-state root"
            ))
        ));
        assert_eq!(store.get_chain_tip().unwrap(), None);
        assert_eq!(store.get_state_root().unwrap(), correct_root);
        assert_eq!(store.get_note_count().unwrap(), 0);
        assert!(store.get_block_by_height(1).unwrap().is_none());

        let valid = make_block(correct_root);
        store.commit_block_validated(&valid).expect("valid post-state root");
        assert_eq!(store.get_chain_tip().unwrap().unwrap().0, 1);
        assert_eq!(store.get_state_root().unwrap(), correct_root);
    }

    #[test]
    fn validated_commit_rejects_public_input_commitment_mismatch_atomically() {
        let store = WormholeStore::open_ephemeral().expect("open store");
        let prior_root = store.get_state_root().expect("initial root");
        let block = Block {
            header: BlockHeader {
                previous_hash: [0; 32],
                height: 1,
                timestamp: 1_700_000_000,
                state_root: prior_root,
                transactions_count: 0,
                aggregate_proof_hash: [0xA5; 32],
                coinbase_commitment: [0; 32],
                target_bits: 0x1f07ffff,
                nonce: 1,
            },
            public_inputs: vec![],
            aggregate_proof: vec![0x01, 0x02, 0x03],
        };

        assert!(matches!(
            store.commit_block_validated(&block),
            Err(StorageError::InvalidChainExtension(
                "aggregate public-input commitment does not match block contents"
            ))
        ));
        assert_eq!(store.get_chain_tip().unwrap(), None);
        assert_eq!(store.get_state_root().unwrap(), prior_root);
        assert!(store.get_block_by_height(1).unwrap().is_none());
    }

    #[test]
    fn validated_commit_rejects_wrong_transaction_anchor_atomically() {
        let store = WormholeStore::open_ephemeral().expect("open store");
        let prior_root = store.get_state_root().expect("initial root");
        let pi = WormholePublicInputs {
            anchor: [0xA5; 32],
            nullifier: [0x11; 32],
            output_commitment: [0x22; 32],
            fee: 1,
            flags: 0,
        };
        let block = Block {
            header: BlockHeader {
                previous_hash: [0; 32],
                height: 1,
                timestamp: 1_700_000_000,
                state_root: [0; 32],
                transactions_count: 1,
                aggregate_proof_hash: {
                    let mut h = blake3::Hasher::new();
                    h.update(b"ONRS_AGGREGATE_STARK_KOALABEAR_V1");
                    h.update(&1u64.to_le_bytes());
                    h.update(&pi.to_bytes());
                    *h.finalize().as_bytes()
                },
                coinbase_commitment: [0; 32],
                target_bits: 0x1f07ffff,
                nonce: 1,
            },
            public_inputs: vec![pi],
            aggregate_proof: vec![],
        };

        assert!(matches!(
            store.commit_block_validated(&block),
            Err(StorageError::InvalidChainExtension(
                "transaction anchor does not match pre-state root"
            ))
        ));
        assert_eq!(store.get_chain_tip().unwrap(), None);
        assert_eq!(store.get_state_root().unwrap(), prior_root);
        assert_eq!(store.get_note_count().unwrap(), 0);
        assert!(!store.is_nullifier_spent(&[0x11; 32]).unwrap());
        assert!(store.get_block_by_height(1).unwrap().is_none());
    }

    #[test]
    fn commit_rejects_malformed_chain_metadata_without_panicking() {
        let malformed_keys = [
            META_TIP_HEIGHT,
            META_TIP_HASH,
            META_STATE_ROOT,
            META_NOTE_COUNT,
        ];

        for key in malformed_keys {
            let store = WormholeStore::open_ephemeral().expect("open store");
            let write_tx = store.db.begin_write().unwrap();
            {
                let mut meta = write_tx.open_table(METADATA_TABLE).unwrap();
                meta.insert(key, &[0xFF, 0xEE][..]).unwrap();
            }
            write_tx.commit().unwrap();

            let block = Block {
                header: BlockHeader {
                    previous_hash: [0; 32],
                    height: 1,
                    timestamp: 1_700_000_000,
                    state_root: [0; 32],
                    transactions_count: 0,
                    aggregate_proof_hash: [0; 32],
                    coinbase_commitment: [0; 32],
                    target_bits: 0x1f07ffff,
                    nonce: 1,
                },
                public_inputs: vec![],
                aggregate_proof: vec![],
            };

            assert!(matches!(
                store.commit_block(&block),
                Err(StorageError::InconsistentState(_))
            ), "malformed metadata key should be rejected: {key}");
            if key == META_TIP_HEIGHT || key == META_TIP_HASH {
                assert!(store.get_chain_tip().is_err());
            } else {
                assert_eq!(store.get_chain_tip().unwrap(), None);
            }
            if key == META_NOTE_COUNT {
                assert!(store.get_note_count().is_err());
            } else {
                assert_eq!(store.get_note_count().unwrap(), 0);
            }
        }
    }

    #[test]
    fn rollback_rejects_malformed_pruned_height_metadata_without_panicking() {
        let store = WormholeStore::open_ephemeral().expect("open store");
        let block = Block {
            header: BlockHeader {
                previous_hash: [0; 32],
                height: 1,
                timestamp: 1_700_000_000,
                state_root: [0; 32],
                transactions_count: 0,
                aggregate_proof_hash: [0; 32],
                coinbase_commitment: [0; 32],
                target_bits: 0x1f07ffff,
                nonce: 1,
            },
            public_inputs: vec![],
            aggregate_proof: vec![],
        };
        store.commit_block(&block).unwrap();

        let write_tx = store.db.begin_write().unwrap();
        {
            let mut meta = write_tx.open_table(METADATA_TABLE).unwrap();
            meta.insert(META_PRUNED_HEIGHT, &[0xFF, 0xEE][..]).unwrap();
        }
        write_tx.commit().unwrap();

        let original_tip = store.get_chain_tip().unwrap();
        assert!(matches!(
            store.rollback_to_height(0),
            Err(StorageError::Rollback("Invalid pruned height metadata"))
        ));
        assert_eq!(store.get_chain_tip().unwrap(), original_tip);
        assert!(store.get_block_by_height(1).unwrap().is_some());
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

    #[test]
    fn rejects_duplicate_nullifiers_within_same_block() {
        let store = WormholeStore::open_ephemeral().expect("open ephemeral");
        let pi = WormholePublicInputs {
            anchor: store.get_state_root().unwrap(),
            nullifier: [0xD1; 32],
            output_commitment: [0xD2; 32],
            fee: 1,
            flags: 0,
        };
        let block = Block {
            header: BlockHeader {
                previous_hash: [0; 32],
                height: 1,
                timestamp: 1_700_000_005,
                state_root: [0; 32],
                transactions_count: 2,
                aggregate_proof_hash: [0; 32],
                coinbase_commitment: [0; 32],
                target_bits: 0x1f07ffff,
                nonce: 0,
            },
            public_inputs: vec![pi.clone(), pi],
            aggregate_proof: vec![],
        };

        assert!(matches!(
            store.commit_block(&block),
            Err(StorageError::DoubleSpend(1))
        ));
        assert_eq!(store.get_chain_tip().unwrap(), None);
        assert!(!store.is_nullifier_spent(&[0xD1; 32]).unwrap());
    }

    #[test]
    fn rejects_nonsequential_height_and_wrong_parent_without_mutating_state() {
        let store = WormholeStore::open_ephemeral().expect("open ephemeral");
        let make_block = |height: u64, previous_hash: [u8; 32]| Block {
            header: BlockHeader {
                previous_hash,
                height,
                timestamp: 1_700_000_000 + height,
                state_root: [0; 32],
                transactions_count: 0,
                aggregate_proof_hash: [0; 32],
                coinbase_commitment: [0; 32],
                target_bits: 0x1f07ffff,
                nonce: height,
            },
            public_inputs: vec![],
            aggregate_proof: vec![],
        };

        let first = make_block(1, [0; 32]);
        store.commit_block(&first).expect("commit first block");
        let original_tip = store.get_chain_tip().unwrap();
        let original_root = store.get_state_root().unwrap();
        let original_count = store.get_note_count().unwrap();

        let duplicate_height = make_block(1, first.header.hash());
        assert!(matches!(
            store.commit_block(&duplicate_height),
            Err(StorageError::InvalidChainExtension(_))
        ));

        let skipped_height = make_block(3, first.header.hash());
        assert!(matches!(
            store.commit_block(&skipped_height),
            Err(StorageError::InvalidChainExtension(_))
        ));

        let wrong_parent = make_block(2, [0xA5; 32]);
        assert!(matches!(
            store.commit_block(&wrong_parent),
            Err(StorageError::InvalidChainExtension(_))
        ));

        assert_eq!(store.get_chain_tip().unwrap(), original_tip);
        assert_eq!(store.get_state_root().unwrap(), original_root);
        assert_eq!(store.get_note_count().unwrap(), original_count);
        assert!(store.get_block_by_height(2).unwrap().is_none());

        let valid_second = make_block(2, first.header.hash());
        store.commit_block(&valid_second).expect("valid extension");
        assert_eq!(store.get_chain_tip().unwrap().unwrap().0, 2);
    }

    #[test]
    fn rejects_duplicate_coinbase_commitment_without_overwriting_maturity_index() {
        let store = WormholeStore::open_ephemeral().expect("open store");
        let commitment = [0xC7; 32];
        let first = Block {
            header: BlockHeader {
                previous_hash: [0; 32],
                height: 1,
                timestamp: 1_700_000_001,
                state_root: [0; 32],
                transactions_count: 0,
                aggregate_proof_hash: [0; 32],
                coinbase_commitment: commitment,
                target_bits: 0x1f07ffff,
                nonce: 1,
            },
            public_inputs: vec![],
            aggregate_proof: vec![],
        };
        store.commit_block(&first).expect("commit first coinbase");

        let second = Block {
            header: BlockHeader {
                previous_hash: first.header.hash(),
                height: 2,
                timestamp: 1_700_000_002,
                state_root: [0; 32],
                transactions_count: 0,
                aggregate_proof_hash: [0; 32],
                coinbase_commitment: commitment,
                target_bits: 0x1f07ffff,
                nonce: 2,
            },
            public_inputs: vec![],
            aggregate_proof: vec![],
        };
        assert!(matches!(
            store.commit_block(&second),
            Err(StorageError::InvalidChainExtension("coinbase commitment already exists"))
        ));
        assert_eq!(store.get_chain_tip().unwrap().unwrap().0, 1);
        assert_eq!(store.get_note_count().unwrap(), 1);
        assert!(store.get_block_by_height(2).unwrap().is_none());
        assert_eq!(store.is_coinbase_immature(&commitment, 1, 60).unwrap(), Some(61));
    }

    #[test]
    fn storage_range_queries_reject_overflow_and_zero_count_safely() {
        let store = WormholeStore::open_ephemeral().expect("open store");
        let block = Block {
            header: BlockHeader {
                previous_hash: [0; 32],
                height: 1,
                timestamp: 1_700_000_005,
                state_root: [0; 32],
                transactions_count: 0,
                aggregate_proof_hash: [0; 32],
                coinbase_commitment: [0; 32],
                target_bits: 0x1f07ffff,
                nonce: 1,
            },
            public_inputs: vec![],
            aggregate_proof: vec![],
        };
        store.commit_block(&block).unwrap();

        assert!(store.get_recent_headers(0).unwrap().is_empty());
        assert!(store.get_block_filters(1, 0).unwrap().is_empty());
        assert!(matches!(
            store.get_block_filters(u64::MAX - 1, 4),
            Err(StorageError::InvalidRange(_))
        ));
        assert!(matches!(
            store.get_block_filters(1, MAX_FILTER_BATCH + 1),
            Err(StorageError::InvalidRange(_))
        ));
    }

    #[test]
    fn rejects_noncanonical_block_payload_sizes_before_storage_writes() {
        let store = WormholeStore::open_ephemeral().expect("open store");
        let mismatched_count = Block {
            header: BlockHeader {
                previous_hash: [0; 32],
                height: 1,
                timestamp: 1_700_000_005,
                state_root: [0; 32],
                transactions_count: 1,
                aggregate_proof_hash: [0; 32],
                coinbase_commitment: [0; 32],
                target_bits: 0x1f07ffff,
                nonce: 1,
            },
            public_inputs: vec![],
            aggregate_proof: vec![],
        };
        assert!(matches!(
            store.commit_block(&mismatched_count),
            Err(StorageError::InvalidRange("header transaction count does not match block inputs"))
        ));

        let oversized_proof = Block {
            header: BlockHeader {
                previous_hash: [0; 32],
                height: 1,
                timestamp: 1_700_000_005,
                state_root: [0; 32],
                transactions_count: 0,
                aggregate_proof_hash: [0; 32],
                coinbase_commitment: [0; 32],
                target_bits: 0x1f07ffff,
                nonce: 1,
            },
            public_inputs: vec![],
            aggregate_proof: vec![0; MAX_AGGREGATE_PROOF_BYTES + 1],
        };
        assert!(matches!(
            store.commit_block(&oversized_proof),
            Err(StorageError::InvalidRange("aggregate proof exceeds maximum size"))
        ));
        assert_eq!(store.get_chain_tip().unwrap(), None);
        assert!(store.get_block_by_height(1).unwrap().is_none());
    }

    #[test]
    fn rejects_merkle_tree_capacity_exhaustion_before_any_block_writes() {
        let store = WormholeStore::open_ephemeral().expect("open store");
        let write_tx = store.db.begin_write().unwrap();
        {
            let mut meta = write_tx.open_table(METADATA_TABLE).unwrap();
            meta.insert(META_NOTE_COUNT, &MAX_NOTE_COUNT.to_le_bytes() as &[u8]).unwrap();
        }
        write_tx.commit().unwrap();

        let nullifier = [0xE1; 32];
        let block = Block {
            header: BlockHeader {
                previous_hash: [0; 32],
                height: 1,
                timestamp: 1_700_000_005,
                state_root: [0; 32],
                transactions_count: 1,
                aggregate_proof_hash: [0; 32],
                coinbase_commitment: [0; 32],
                target_bits: 0x1f07ffff,
                nonce: 1,
            },
            public_inputs: vec![WormholePublicInputs {
                anchor: [0; 32],
                nullifier,
                output_commitment: [0xE2; 32],
                fee: 1,
                flags: 0,
            }],
            aggregate_proof: vec![],
        };
        assert!(matches!(
            store.commit_block(&block),
            Err(StorageError::InvalidRange("32-level Merkle tree capacity exceeded"))
        ));
        assert_eq!(store.get_chain_tip().unwrap(), None);
        assert!(!store.is_nullifier_spent(&nullifier).unwrap());
        assert!(store.get_block_by_height(1).unwrap().is_none());
    }

    #[test]
    fn header_batch_query_rejects_unbounded_allocation() {
        let store = WormholeStore::open_ephemeral().expect("open store");
        let block = Block {
            header: BlockHeader {
                previous_hash: [0; 32],
                height: 1,
                timestamp: 1_700_000_005,
                state_root: [0; 32],
                transactions_count: 0,
                aggregate_proof_hash: [0; 32],
                coinbase_commitment: [0; 32],
                target_bits: 0x1f07ffff,
                nonce: 1,
            },
            public_inputs: vec![],
            aggregate_proof: vec![],
        };
        store.commit_block(&block).unwrap();
        assert!(matches!(
            store.get_recent_headers(MAX_HEADER_BATCH + 1),
            Err(StorageError::InvalidRange(_))
        ));
    }

    #[test]
    fn coinbase_maturity_height_overflow_is_rejected() {
        let store = WormholeStore::open_ephemeral().expect("open store");
        let coinbase = [0xB7; 32];
        let block = Block {
            header: BlockHeader {
                previous_hash: [0; 32],
                height: 1,
                timestamp: 1_700_000_005,
                state_root: [0; 32],
                transactions_count: 0,
                aggregate_proof_hash: [0; 32],
                coinbase_commitment: coinbase,
                target_bits: 0x1f07ffff,
                nonce: 1,
            },
            public_inputs: vec![],
            aggregate_proof: vec![],
        };
        store.commit_block(&block).unwrap();
        assert!(matches!(
            store.is_coinbase_immature(&coinbase, 1, u64::MAX),
            Err(StorageError::InvalidRange(_))
        ));
    }

    #[test]
    fn rollback_rejects_corrupted_coinbase_maturity_index_atomically() {
        let store = WormholeStore::open_ephemeral().expect("open store");
        let commitment = [0xD3; 32];
        let block = Block {
            header: BlockHeader {
                previous_hash: [0; 32],
                height: 1,
                timestamp: 1_700_000_006,
                state_root: [0; 32],
                transactions_count: 0,
                aggregate_proof_hash: [0; 32],
                coinbase_commitment: commitment,
                target_bits: 0x1f07ffff,
                nonce: 1,
            },
            public_inputs: vec![],
            aggregate_proof: vec![],
        };
        store.commit_block(&block).unwrap();
        let original_tip = store.get_chain_tip().unwrap();
        let original_root = store.get_state_root().unwrap();
        let write_tx = store.db.begin_write().unwrap();
        {
            let mut coinbase = write_tx.open_table(COINBASE_TABLE).unwrap();
            coinbase.insert(&commitment, 999u64).unwrap();
        }
        write_tx.commit().unwrap();

        assert!(matches!(
            store.rollback_to_height(0),
            Err(StorageError::Rollback("Coinbase maturity index does not match stored block"))
        ));
        assert_eq!(store.get_chain_tip().unwrap(), original_tip);
        assert_eq!(store.get_state_root().unwrap(), original_root);
        assert_eq!(store.get_block_by_height(1).unwrap().unwrap().header.hash(), block.header.hash());
        assert_eq!(store.is_coinbase_immature(&commitment, 1, 60).unwrap(), Some(999 + 60));
    }

    #[test]
    fn rollback_rejects_malformed_tip_height_metadata_without_panicking() {
        let store = WormholeStore::open_ephemeral().expect("open store");
        let block = Block {
            header: BlockHeader {
                previous_hash: [0; 32],
                height: 1,
                timestamp: 1_700_000_006,
                state_root: [0; 32],
                transactions_count: 0,
                aggregate_proof_hash: [0; 32],
                coinbase_commitment: [0; 32],
                target_bits: 0x1f07ffff,
                nonce: 1,
            },
            public_inputs: vec![],
            aggregate_proof: vec![],
        };
        store.commit_block(&block).unwrap();
        let original_hash = store.get_block_by_height(1).unwrap().unwrap().header.hash();

        let write_tx = store.db.begin_write().unwrap();
        {
            let mut meta = write_tx.open_table(METADATA_TABLE).unwrap();
            meta.insert(META_TIP_HEIGHT, &[1u8] as &[u8]).unwrap();
        }
        write_tx.commit().unwrap();

        assert!(matches!(
            store.rollback_to_height(0),
            Err(StorageError::Rollback("Invalid current tip height metadata"))
        ));
        assert_eq!(store.get_block_by_height(1).unwrap().unwrap().header.hash(), original_hash);
    }

    #[test]
    fn rollback_rejects_corrupted_tip_hash_metadata_atomically() {
        let store = WormholeStore::open_ephemeral().expect("open store");
        let block = Block {
            header: BlockHeader {
                previous_hash: [0; 32],
                height: 1,
                timestamp: 1_700_000_006,
                state_root: [0; 32],
                transactions_count: 0,
                aggregate_proof_hash: [0; 32],
                coinbase_commitment: [0; 32],
                target_bits: 0x1f07ffff,
                nonce: 1,
            },
            public_inputs: vec![],
            aggregate_proof: vec![],
        };
        store.commit_block(&block).unwrap();
        let original_tip = store.get_chain_tip().unwrap();
        let original_root = store.get_state_root().unwrap();

        let write_tx = store.db.begin_write().unwrap();
        {
            let mut meta = write_tx.open_table(METADATA_TABLE).unwrap();
            meta.insert(META_TIP_HASH, &[0xFFu8; 32] as &[u8]).unwrap();
        }
        write_tx.commit().unwrap();

        assert!(matches!(
            store.rollback_to_height(0),
            Err(StorageError::Rollback("Current tip metadata does not match stored tip block"))
        ));
        assert_eq!(store.get_chain_tip().unwrap().unwrap().0, original_tip.unwrap().0);
        assert_eq!(store.get_state_root().unwrap(), original_root);
        assert!(store.get_block_by_height(1).unwrap().is_some());
    }

    #[test]
    fn rollback_rejects_corrupted_state_root_metadata_atomically() {
        let store = WormholeStore::open_ephemeral().expect("open store");
        let block = Block {
            header: BlockHeader {
                previous_hash: [0; 32],
                height: 1,
                timestamp: 1_700_000_006,
                state_root: [0; 32],
                transactions_count: 0,
                aggregate_proof_hash: [0; 32],
                coinbase_commitment: [0; 32],
                target_bits: 0x1f07ffff,
                nonce: 1,
            },
            public_inputs: vec![],
            aggregate_proof: vec![],
        };
        store.commit_block(&block).unwrap();
        let original_tip = store.get_chain_tip().unwrap();
        let write_tx = store.db.begin_write().unwrap();
        {
            let mut meta = write_tx.open_table(METADATA_TABLE).unwrap();
            meta.insert(META_STATE_ROOT, &[0xFFu8; 32] as &[u8]).unwrap();
        }
        write_tx.commit().unwrap();

        assert!(matches!(
            store.rollback_to_height(0),
            Err(StorageError::Rollback("Current state root metadata does not match Merkle tree"))
        ));
        assert_eq!(store.get_chain_tip().unwrap(), original_tip);
        assert_eq!(store.get_state_root().unwrap(), [0xFF; 32]);
        assert!(store.get_block_by_height(1).unwrap().is_some());
    }

    #[test]
    fn rollback_rejects_corrupted_compact_filter_atomically() {
        let store = WormholeStore::open_ephemeral().expect("open store");
        let block = Block {
            header: BlockHeader {
                previous_hash: [0; 32],
                height: 1,
                timestamp: 1_700_000_006,
                state_root: [0; 32],
                transactions_count: 0,
                aggregate_proof_hash: [0; 32],
                coinbase_commitment: [0; 32],
                target_bits: 0x1f07ffff,
                nonce: 1,
            },
            public_inputs: vec![],
            aggregate_proof: vec![],
        };
        store.commit_block(&block).unwrap();
        let original_tip = store.get_chain_tip().unwrap();
        let original_root = store.get_state_root().unwrap();

        let write_tx = store.db.begin_write().unwrap();
        {
            let mut filters = write_tx.open_table(COMPACT_FILTERS_TABLE).unwrap();
            filters.insert(1, &[0xFF; 32]).unwrap();
        }
        write_tx.commit().unwrap();

        assert!(matches!(
            store.rollback_to_height(0),
            Err(StorageError::Rollback("Compact filter does not match stored block"))
        ));
        assert_eq!(store.get_chain_tip().unwrap(), original_tip);
        assert_eq!(store.get_state_root().unwrap(), original_root);
        assert!(store.get_block_by_height(1).unwrap().is_some());

        let read_tx = store.db.begin_read().unwrap();
        let filters = read_tx.open_table(COMPACT_FILTERS_TABLE).unwrap();
        assert_eq!(*filters.get(1).unwrap().unwrap().value(), [0xFF; 32]);
    }

    #[test]
    fn rollback_rejects_corrupted_internal_merkle_delta_atomically() {
        let store = WormholeStore::open_ephemeral().expect("open store");
        let pi = WormholePublicInputs {
            anchor: store.get_state_root().unwrap(),
            nullifier: [0xD4; 32],
            output_commitment: [0xD5; 32],
            fee: 1,
            flags: 0,
        };
        let block = Block {
            header: BlockHeader {
                previous_hash: [0; 32],
                height: 1,
                timestamp: 1_700_000_007,
                state_root: [0; 32],
                transactions_count: 1,
                aggregate_proof_hash: [0; 32],
                coinbase_commitment: [0; 32],
                target_bits: 0x1f07ffff,
                nonce: 1,
            },
            public_inputs: vec![pi],
            aggregate_proof: vec![],
        };
        store.commit_block(&block).unwrap();
        let original_tip = store.get_chain_tip().unwrap();
        let original_root = store.get_state_root().unwrap();

        let write_tx = store.db.begin_write().unwrap();
        {
            let mut undo_table = write_tx.open_table(UNDO_TABLE).unwrap();
            let bytes = undo_table.get(1).unwrap().unwrap().value().to_vec();
            let mut undo = BlockUndo::decode(&bytes).unwrap();
            let internal_key = encode_node_key(1, 0);
            let delta = undo.node_deltas.iter_mut()
                .find(|(key, _)| *key == internal_key)
                .expect("internal node delta");
            delta.1 = Some([0xD6; 32]);
            let tampered = undo.encode();
            undo_table.insert(1, tampered.as_slice()).unwrap();
        }
        write_tx.commit().unwrap();

        assert!(matches!(
            store.rollback_to_height(0),
            Err(StorageError::Rollback(
                "Restored Merkle node does not match its children"
            ))
        ));
        assert_eq!(store.get_chain_tip().unwrap(), original_tip);
        assert_eq!(store.get_state_root().unwrap(), original_root);
        assert!(store.is_nullifier_spent(&[0xD4; 32]).unwrap());
        assert!(store.get_block_by_height(1).unwrap().is_some());
    }

    #[test]
    fn rollback_rejects_corrupted_merkle_node_delta_value_atomically() {
        let store = WormholeStore::open_ephemeral().expect("open store");
        let pi = WormholePublicInputs {
            anchor: store.get_state_root().unwrap(),
            nullifier: [0xD1; 32],
            output_commitment: [0xD2; 32],
            fee: 1,
            flags: 0,
        };
        let block = Block {
            header: BlockHeader {
                previous_hash: [0; 32],
                height: 1,
                timestamp: 1_700_000_006,
                state_root: [0; 32],
                transactions_count: 1,
                aggregate_proof_hash: [0; 32],
                coinbase_commitment: [0; 32],
                target_bits: 0x1f07ffff,
                nonce: 1,
            },
            public_inputs: vec![pi],
            aggregate_proof: vec![],
        };
        store.commit_block(&block).unwrap();
        let original_tip = store.get_chain_tip().unwrap();
        let original_root = store.get_state_root().unwrap();

        let write_tx = store.db.begin_write().unwrap();
        {
            let mut undo_table = write_tx.open_table(UNDO_TABLE).unwrap();
            let bytes = undo_table.get(1).unwrap().unwrap().value().to_vec();
            let mut undo = BlockUndo::decode(&bytes).unwrap();
            let root_key = encode_node_key(MERKLE_DEPTH as u8, 0);
            let root_delta = undo.node_deltas.iter_mut()
                .find(|(key, _)| *key == root_key)
                .expect("root node delta");
            root_delta.1 = Some([0xD3; 32]);
            let tampered = undo.encode();
            undo_table.insert(1, tampered.as_slice()).unwrap();
        }
        write_tx.commit().unwrap();

        assert!(matches!(
            store.rollback_to_height(0),
            Err(StorageError::Rollback(
                "Restored Merkle root does not match undo journal prior root"
            ))
        ));
        assert_eq!(store.get_chain_tip().unwrap(), original_tip);
        assert_eq!(store.get_state_root().unwrap(), original_root);
        assert!(store.is_nullifier_spent(&[0xD1; 32]).unwrap());
        assert!(store.get_block_by_height(1).unwrap().is_some());
    }

    #[test]
    fn rollback_rejects_incomplete_merkle_node_delta_journal_atomically() {
        let store = WormholeStore::open_ephemeral().expect("open store");
        let pi = WormholePublicInputs {
            anchor: store.get_state_root().unwrap(),
            nullifier: [0xC1; 32],
            output_commitment: [0xC2; 32],
            fee: 1,
            flags: 0,
        };
        let block = Block {
            header: BlockHeader {
                previous_hash: [0; 32],
                height: 1,
                timestamp: 1_700_000_006,
                state_root: [0; 32],
                transactions_count: 1,
                aggregate_proof_hash: [0; 32],
                coinbase_commitment: [0; 32],
                target_bits: 0x1f07ffff,
                nonce: 1,
            },
            public_inputs: vec![pi],
            aggregate_proof: vec![],
        };
        store.commit_block(&block).unwrap();
        let original_tip = store.get_chain_tip().unwrap();
        let original_root = store.get_state_root().unwrap();

        let write_tx = store.db.begin_write().unwrap();
        {
            let mut undo_table = write_tx.open_table(UNDO_TABLE).unwrap();
            let bytes = undo_table.get(1).unwrap().unwrap().value().to_vec();
            let mut undo = BlockUndo::decode(&bytes).unwrap();
            undo.node_deltas.pop();
            let tampered = undo.encode();
            undo_table.insert(1, tampered.as_slice()).unwrap();
        }
        write_tx.commit().unwrap();

        assert!(matches!(
            store.rollback_to_height(0),
            Err(StorageError::Rollback(
                "Undo journal Merkle node keys do not match appended leaf range"
            ))
        ));
        assert_eq!(store.get_chain_tip().unwrap(), original_tip);
        assert_eq!(store.get_state_root().unwrap(), original_root);
        assert!(store.is_nullifier_spent(&[0xC1; 32]).unwrap());
        assert!(store.get_block_by_height(1).unwrap().is_some());
    }

    #[test]
    fn rollback_rejects_corrupted_nullifier_index_atomically() {
        let store = WormholeStore::open_ephemeral().expect("open store");
        let root = store.get_state_root().unwrap();
        let nullifier = [0xB1; 32];
        let pi = WormholePublicInputs {
            anchor: root,
            nullifier,
            output_commitment: [0xB2; 32],
            fee: 1,
            flags: 0,
        };
        let block = Block {
            header: BlockHeader {
                previous_hash: [0; 32],
                height: 1,
                timestamp: 1_700_000_006,
                state_root: [0; 32],
                transactions_count: 1,
                aggregate_proof_hash: [0; 32],
                coinbase_commitment: [0; 32],
                target_bits: 0x1f07ffff,
                nonce: 1,
            },
            public_inputs: vec![pi],
            aggregate_proof: vec![],
        };
        store.commit_block(&block).unwrap();
        let original_tip = store.get_chain_tip().unwrap();
        let original_root = store.get_state_root().unwrap();

        let write_tx = store.db.begin_write().unwrap();
        {
            let mut nullifiers = write_tx.open_table(NULLIFIERS_TABLE).unwrap();
            nullifiers.insert(&nullifier, 99u64).unwrap();
        }
        write_tx.commit().unwrap();

        assert!(matches!(
            store.rollback_to_height(0),
            Err(StorageError::Rollback("Nullifier index does not match stored block"))
        ));
        assert_eq!(store.get_chain_tip().unwrap(), original_tip);
        assert_eq!(store.get_state_root().unwrap(), original_root);
        assert!(store.is_nullifier_spent(&nullifier).unwrap());
        assert!(store.get_block_by_height(1).unwrap().is_some());

        let read_tx = store.db.begin_read().unwrap();
        let nullifiers = read_tx.open_table(NULLIFIERS_TABLE).unwrap();
        assert_eq!(nullifiers.get(&nullifier).unwrap().unwrap().value(), 99);
    }

    #[test]
    fn rollback_rejects_corrupted_block_hash_index_atomically() {
        let store = WormholeStore::open_ephemeral().expect("open store");
        let block = Block {
            header: BlockHeader {
                previous_hash: [0; 32],
                height: 1,
                timestamp: 1_700_000_006,
                state_root: [0; 32],
                transactions_count: 0,
                aggregate_proof_hash: [0; 32],
                coinbase_commitment: [0; 32],
                target_bits: 0x1f07ffff,
                nonce: 1,
            },
            public_inputs: vec![],
            aggregate_proof: vec![],
        };
        store.commit_block(&block).unwrap();
        let original_tip = store.get_chain_tip().unwrap();
        let write_tx = store.db.begin_write().unwrap();
        {
            let mut hashes = write_tx.open_table(BLOCK_HASH_INDEX).unwrap();
            hashes.insert(&block.header.hash(), 77u64).unwrap();
        }
        write_tx.commit().unwrap();

        assert!(matches!(
            store.rollback_to_height(0),
            Err(StorageError::Rollback("Block hash index does not match stored block"))
        ));
        assert_eq!(store.get_chain_tip().unwrap(), original_tip);
        assert!(store.get_block_by_height(1).unwrap().is_some());
    }

    #[test]
    fn rollback_rejects_corrupted_note_leaf_atomically() {
        let store = WormholeStore::open_ephemeral().expect("open store");
        let pi = WormholePublicInputs {
            anchor: store.get_state_root().unwrap(),
            nullifier: [0xA1; 32],
            output_commitment: [0xA2; 32],
            fee: 1,
            flags: 0,
        };
        let block = Block {
            header: BlockHeader {
                previous_hash: [0; 32],
                height: 1,
                timestamp: 1_700_000_005,
                state_root: [0; 32],
                transactions_count: 1,
                aggregate_proof_hash: [0; 32],
                coinbase_commitment: [0; 32],
                target_bits: 0x1f07ffff,
                nonce: 1,
            },
            public_inputs: vec![pi],
            aggregate_proof: vec![],
        };
        store.commit_block(&block).expect("commit block");
        let original_tip = store.get_chain_tip().unwrap();
        let original_root = store.get_state_root().unwrap();

        let write_tx = store.db.begin_write().unwrap();
        {
            let mut leaves = write_tx.open_table(NOTE_LEAVES_TABLE).unwrap();
            leaves.insert(0, &[0xFF; 32]).unwrap();
        }
        write_tx.commit().unwrap();

        assert!(matches!(
            store.rollback_to_height(0),
            Err(StorageError::Rollback("Stored note leaf does not match block commitment"))
        ));
        assert_eq!(store.get_chain_tip().unwrap(), original_tip);
        assert_eq!(store.get_state_root().unwrap(), original_root);
        assert!(store.is_nullifier_spent(&[0xA1; 32]).unwrap());
        assert!(store.get_block_by_height(1).unwrap().is_some());

        let read_tx = store.db.begin_read().unwrap();
        let leaves = read_tx.open_table(NOTE_LEAVES_TABLE).unwrap();
        assert_eq!(*leaves.get(0).unwrap().unwrap().value(), [0xFF; 32]);
    }

    #[test]
    fn rollback_rejects_undo_journal_that_does_not_match_block() {
        let store = WormholeStore::open_ephemeral().expect("open store");
        let root = store.get_state_root().unwrap();
        let pi = WormholePublicInputs {
            anchor: root,
            nullifier: [0x71; 32],
            output_commitment: [0x72; 32],
            fee: 1,
            flags: 0,
        };
        let block = Block {
            header: BlockHeader {
                previous_hash: [0; 32],
                height: 1,
                timestamp: 1_700_000_005,
                state_root: [0; 32],
                transactions_count: 1,
                aggregate_proof_hash: [0; 32],
                coinbase_commitment: [0; 32],
                target_bits: 0x1f07ffff,
                nonce: 1,
            },
            public_inputs: vec![pi],
            aggregate_proof: vec![0xAA],
        };
        store.commit_block(&block).expect("commit block");
        let original_tip = store.get_chain_tip().unwrap();
        let original_root = store.get_state_root().unwrap();

        let write_tx = store.db.begin_write().unwrap();
        {
            let mut undo_table = write_tx.open_table(UNDO_TABLE).unwrap();
            let bytes = undo_table.get(1).unwrap().unwrap().value().to_vec();
            let mut undo = BlockUndo::decode(&bytes).unwrap();
            undo.spent_nullifiers[0] = [0x99; 32];
            let tampered = undo.encode();
            undo_table.insert(1, tampered.as_slice()).unwrap();
        }
        write_tx.commit().unwrap();

        assert!(matches!(
            store.rollback_to_height(0),
            Err(StorageError::Rollback(_))
        ));
        assert_eq!(store.get_chain_tip().unwrap(), original_tip);
        assert_eq!(store.get_state_root().unwrap(), original_root);
        assert!(store.is_nullifier_spent(&[0x71; 32]).unwrap());
        assert!(!store.is_nullifier_spent(&[0x99; 32]).unwrap());
        assert!(store.get_block_by_height(1).unwrap().is_some());
    }

    #[test]
    fn merkle_proof_retrieval_rejects_corrupt_sibling_nodes() {
        let store = WormholeStore::open_ephemeral().expect("open store");
        let commitment = [0x52; 32];
        let root = store.get_state_root().expect("initial root");
        let block = Block {
            header: BlockHeader {
                previous_hash: [0; 32],
                height: 1,
                timestamp: 1_700_000_005,
                state_root: [0; 32],
                transactions_count: 1,
                aggregate_proof_hash: [0; 32],
                coinbase_commitment: [0; 32],
                target_bits: 0x1f07ffff,
                nonce: 1,
            },
            public_inputs: vec![WormholePublicInputs {
                anchor: root,
                nullifier: [0x51; 32],
                output_commitment: commitment,
                fee: 1,
                flags: 0,
            }],
            aggregate_proof: vec![],
        };
        store.commit_block(&block).expect("commit fixture block");

        {
            let write_tx = store.db.begin_write().expect("begin corruption transaction");
            {
                let mut nodes = write_tx.open_table(MERKLE_NODES_TABLE).expect("nodes table");
                nodes
                    .insert(encode_node_key(0, 1), &[0xA5; 32])
                    .expect("corrupt sibling node");
            }
            write_tx.commit().expect("commit corruption fixture");
        }

        assert!(matches!(
            store.get_merkle_proof_with_root(0),
            Err(StorageError::InconsistentState(
                "persisted Merkle proof does not verify against committed state root"
            ))
        ));
    }

    #[test]
    fn refuses_to_overwrite_orphaned_leaf_at_append_cursor_atomically() {
        let store = WormholeStore::open_ephemeral().expect("open store");
        let orphan = [0xB7; 32];
        {
            let write_tx = store.db.begin_write().expect("begin corruption transaction");
            {
                let mut leaves = write_tx.open_table(NOTE_LEAVES_TABLE).expect("leaves table");
                leaves.insert(0, &orphan).expect("insert orphan leaf");
            }
            write_tx.commit().expect("commit corruption fixture");
        }

        let root = store.get_state_root().expect("state root");
        let block = Block {
            header: BlockHeader {
                previous_hash: [0; 32],
                height: 1,
                timestamp: 1_700_000_005,
                state_root: root,
                transactions_count: 0,
                aggregate_proof_hash: [0; 32],
                coinbase_commitment: [0; 32],
                target_bits: 0x1f07ffff,
                nonce: 1,
            },
            public_inputs: vec![],
            aggregate_proof: vec![],
        };

        assert!(matches!(
            store.commit_block(&block),
            Err(StorageError::InconsistentState(
                "uncommitted Merkle leaf already occupies append index"
            ))
        ));
        assert_eq!(store.get_chain_tip().expect("tip"), None);
        let read_tx = store.db.begin_read().expect("read corruption fixture");
        let leaves = read_tx.open_table(NOTE_LEAVES_TABLE).expect("leaves table");
        assert_eq!(leaves.get(0).expect("leaf lookup").map(|e| *e.value()), Some(orphan));
    }

    #[test]
    fn refuses_to_extend_state_when_persisted_merkle_root_is_corrupt() {
        let store = WormholeStore::open_ephemeral().expect("open store");
        let original_root = store.get_state_root().expect("state root");

        {
            let write_tx = store.db.begin_write().expect("begin corruption transaction");
            {
                let mut nodes = write_tx.open_table(MERKLE_NODES_TABLE).expect("nodes table");
                nodes
                    .insert(encode_node_key(MERKLE_DEPTH as u8, 0), &[0xAA; 32])
                    .expect("corrupt stored root");
            }
            write_tx.commit().expect("commit corruption fixture");
        }

        let block = Block {
            header: BlockHeader {
                previous_hash: [0; 32],
                height: 1,
                timestamp: 1_700_000_005,
                state_root: original_root,
                transactions_count: 0,
                aggregate_proof_hash: [0; 32],
                coinbase_commitment: [0; 32],
                target_bits: 0x1f07ffff,
                nonce: 1,
            },
            public_inputs: vec![],
            aggregate_proof: vec![],
        };

        assert!(matches!(
            store.commit_block(&block),
            Err(StorageError::InconsistentState(
                "Merkle root node does not match state root metadata"
            ))
        ));
        assert_eq!(store.get_chain_tip().expect("tip"), None);
        assert_eq!(store.get_state_root().expect("metadata root"), original_root);
        assert!(store.get_block_by_height(1).expect("block lookup").is_none());
    }

    #[test]
    fn merkle_proof_requires_an_existing_committed_leaf() {
        let store = WormholeStore::open_ephemeral().expect("open store");
        assert!(matches!(
            store.get_merkle_proof(0),
            Err(StorageError::InvalidRange("Merkle leaf index is outside committed note range"))
        ));
        assert!(matches!(
            store.get_merkle_proof(MAX_NOTE_COUNT),
            Err(StorageError::InvalidRange("Merkle leaf index exceeds 32-level tree capacity"))
        ));

        let commitment = [0x42; 32];
        let root = store.get_state_root().expect("initial root");
        let block = Block {
            header: BlockHeader {
                previous_hash: [0; 32],
                height: 1,
                timestamp: 1_700_000_005,
                state_root: [0; 32],
                transactions_count: 1,
                aggregate_proof_hash: [0; 32],
                coinbase_commitment: [0; 32],
                target_bits: 0x1f07ffff,
                nonce: 1,
            },
            public_inputs: vec![WormholePublicInputs {
                anchor: root,
                nullifier: [0x41; 32],
                output_commitment: commitment,
                fee: 1,
                flags: 0,
            }],
            aggregate_proof: vec![],
        };
        store.commit_block(&block).expect("commit fixture block");

        let proof = store.get_merkle_proof(0).expect("proof for committed leaf");
        let current_root = store.get_state_root().expect("current root");
        assert!(proof.verify(&commitment, &current_root));
        assert!(matches!(
            store.get_merkle_proof(1),
            Err(StorageError::InvalidRange("Merkle leaf index is outside committed note range"))
        ));
    }

    #[test]
    fn refuses_to_prune_historical_payloads_without_verified_checkpoint() {
        let store = WormholeStore::open_ephemeral().expect("open store");
        let root = store.get_state_root().unwrap();
        let pi = WormholePublicInputs {
            anchor: root,
            nullifier: [0x41; 32],
            output_commitment: [0x42; 32],
            fee: 1,
            flags: 0,
        };
        let block = Block {
            header: BlockHeader {
                previous_hash: [0; 32],
                height: 1,
                timestamp: 1_700_000_005,
                state_root: [0; 32],
                transactions_count: 1,
                aggregate_proof_hash: [0x43; 32],
                coinbase_commitment: [0; 32],
                target_bits: 0x1f07ffff,
                nonce: 1,
            },
            public_inputs: vec![pi],
            aggregate_proof: vec![0x44; 128],
        };
        store.commit_block(&block).unwrap();

        assert!(matches!(
            store.prune_historical_data(0),
            Err(StorageError::ProofLifecycleDisabled(_))
        ));
        assert!(matches!(
            store.prune_historical_data(1),
            Err(StorageError::ProofLifecycleDisabled(_))
        ));
        let retained = store.get_block_by_height(1).unwrap().unwrap();
        assert_eq!(retained.public_inputs.len(), 1);
        assert_eq!(retained.aggregate_proof, vec![0x44; 128]);
        assert_eq!(store.get_pruned_height().unwrap(), 0);
    }

    #[test]
    fn refuses_unverified_epoch_proof_and_proof_compression() {
        let store = WormholeStore::open_ephemeral().expect("open store");
        let fake_proof = vec![0xAA; 64];

        assert!(matches!(
            store.commit_epoch_proof(1, &fake_proof),
            Err(StorageError::ProofLifecycleDisabled(_))
        ));
        assert_eq!(store.get_epoch_proof(1).unwrap(), None);
        assert_eq!(store.get_last_epoch().unwrap(), 0);

        assert!(matches!(
            store.compress_epoch_intermediate_proofs(1, 10),
            Err(StorageError::ProofLifecycleDisabled(_))
        ));
    }

    #[test]
    fn commitment_index_preserves_duplicate_order_and_uses_lowest_leaf() {
        let store = WormholeStore::open_ephemeral().expect("open store");
        let commitment = [0xA7; 32];
        let write_tx = store.db.begin_write().expect("begin index fixture");
        {
            let mut index = write_tx.open_table(NOTE_COMMITMENT_INDEX).expect("index table");
            let mut leaves = write_tx.open_table(NOTE_LEAVES_TABLE).expect("leaves table");
            let later = encode_commitment_index_key(&commitment, 9);
            let earlier = encode_commitment_index_key(&commitment, 3);
            index.insert(&later, 9).expect("insert later duplicate");
            index.insert(&earlier, 3).expect("insert earlier duplicate");
            leaves.insert(9, &commitment).expect("insert later leaf");
            leaves.insert(3, &commitment).expect("insert earlier leaf");
        }
        write_tx.commit().expect("commit index fixture");
        assert_eq!(store.get_leaf_index_by_commitment(&commitment).expect("indexed lookup"), Some(3));
    }

    #[test]
    fn commitment_index_tracks_coinbase_append_and_rollback() {
        let store = WormholeStore::open_ephemeral().expect("open store");
        let commitment = [0xB8; 32];
        let block = Block {
            header: BlockHeader {
                previous_hash: [0; 32],
                height: 1,
                timestamp: 1_700_000_099,
                state_root: [0; 32],
                transactions_count: 0,
                aggregate_proof_hash: [0; 32],
                coinbase_commitment: commitment,
                target_bits: 0x1f07ffff,
                nonce: 99,
            },
            public_inputs: vec![],
            aggregate_proof: vec![],
        };
        store.commit_block(&block).expect("commit coinbase");
        assert_eq!(store.get_leaf_index_by_commitment(&commitment).expect("lookup committed coinbase"), Some(0));
        assert_eq!(store.rollback_to_height(0).expect("rollback block"), 1);
        assert_eq!(store.get_leaf_index_by_commitment(&commitment).expect("lookup rolled-back coinbase"), None);
    }

}

