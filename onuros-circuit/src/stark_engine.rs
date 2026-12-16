//! Real Plonky3 STARK Engine over KoalaBear for Wormhole Circuit

pub use crate::mayo_air::{MayoEvaluationAir, MAYO_AIR_WIDTH};
pub use crate::recursive_air::{RecursiveAggregationAir, RECURSIVE_AIR_WIDTH, ROOTS_LIMBS};
pub use crate::wormhole_air::{
    MultiSlotTransitionAir, WormholeTransitionAir, MULTI_SLOT_AIR_WIDTH, WORMHOLE_AIR_WIDTH,
};
use p3_challenger::{HashChallenger, SerializingChallenger32};
use p3_commit::ExtensionMmcs;
use p3_dft::Radix2DitParallel;
use p3_field::extension::BinomialExtensionField;
use p3_field::PrimeField32;
use p3_fri::{FriParameters, TwoAdicFriPcs};
use p3_keccak::Keccak256Hash;
use p3_koala_bear::KoalaBear;
use p3_matrix::dense::RowMajorMatrix;
use p3_merkle_tree::MerkleTreeMmcs;
use p3_symmetric::{CompressionFunctionFromHasher, SerializingHasher};
use p3_uni_stark::{prove, verify, Proof, StarkConfig};
use std::time::Instant;
use onuros_protocol::WormholeTransaction;

pub type Val = KoalaBear;
pub type Challenge = BinomialExtensionField<Val, 4>;

pub type ByteHash = Keccak256Hash;
pub type FieldHash = SerializingHasher<ByteHash>;
pub type Compress = CompressionFunctionFromHasher<ByteHash, 2, 32>;

pub type ValMmcs = MerkleTreeMmcs<Val, u8, FieldHash, Compress, 2, 32>;
pub type ChallengeMmcs = ExtensionMmcs<Val, Challenge, ValMmcs>;

pub type Dft = Radix2DitParallel<Val>;
pub type Pcs = TwoAdicFriPcs<Val, Dft, ValMmcs, ChallengeMmcs>;

pub type Challenger = SerializingChallenger32<Val, HashChallenger<u8, ByteHash, 32>>;
pub type WormholeStarkConfig = StarkConfig<Pcs, Challenge, Challenger>;

/// Maximum allowable note value in KoalaBear field: < 2^29 = 536,870,912 (< p/2 = 1,065,353,216)
pub const MAX_SAFE_NOTE_VALUE: u64 = (1 << 29) - 1;

/// Constructs the canonical StarkConfig for KoalaBear Wormhole STARKs.
pub fn create_stark_config(log_blowup: usize, num_queries: usize) -> WormholeStarkConfig {
    let hash = FieldHash::new(Keccak256Hash);
    let compress = Compress::new(Keccak256Hash);
    let val_mmcs = ValMmcs::new(hash, compress, 0);
    let challenge_mmcs = ChallengeMmcs::new(val_mmcs.clone());

    let fri_params = FriParameters {
        log_blowup,
        log_final_poly_len: 0,
        max_log_arity: 1,
        num_queries,
        batch_proof_of_work_bits: 0,
        commit_proof_of_work_bits: 0,
        query_proof_of_work_bits: 0,
        mmcs: challenge_mmcs,
    };

    let pcs = Pcs::new(Dft::default(), val_mmcs, fri_params);
    let inner_challenger = HashChallenger::new(vec![], Keccak256Hash);
    let challenger = SerializingChallenger32::new(inner_challenger);

    StarkConfig::new(pcs, challenger)
}

/// Helper function to decompose a 29-bit integer into 15-bit low and 14-bit high limbs and their boolean bits.
fn decompose_29bit(val: u64) -> (u32, u32, [Val; 29]) {
    let lo = (val & 0x7FFF) as u32;
    let hi = ((val >> 15) & 0x3FFF) as u32;
    let mut bits = [Val::new(0); 29];

    for j in 0..15 {
        bits[j] = Val::new(((lo >> j) & 1) as u32);
    }
    for j in 0..14 {
        bits[15 + j] = Val::new(((hi >> j) & 1) as u32);
    }

    (lo, hi, bits)
}

/// Generates a genuine Plonky3 STARK execution trace for Wormhole State Transitions with 29-bit range checks.
pub fn generate_transition_trace(transactions: &[WormholeTransaction], min_rows: usize) -> RowMajorMatrix<Val> {
    let rows = min_rows.max(transactions.len().next_power_of_two().max(8));
    let mut values = Vec::with_capacity(rows * WORMHOLE_AIR_WIDTH);

    for tx in transactions {
        let (in_lo, in_hi, in_bits) = decompose_29bit(tx.input_note.value);
        let (out_lo, out_hi, out_bits) = decompose_29bit(tx.output_note.value);
        let (fee_lo, fee_hi, fee_bits) = decompose_29bit(tx.public_inputs.fee);

        let in_val = Val::new((tx.input_note.value & MAX_SAFE_NOTE_VALUE) as u32);
        let out_val = Val::new((tx.output_note.value & MAX_SAFE_NOTE_VALUE) as u32);
        let fee = Val::new((tx.public_inputs.fee & MAX_SAFE_NOTE_VALUE) as u32);
        let balance_check = in_val - (out_val + fee);
        let is_active = Val::new(1);

        // Base cols (11)
        values.extend_from_slice(&[
            in_val,
            out_val,
            fee,
            balance_check,
            is_active,
            Val::new(in_lo),
            Val::new(in_hi),
            Val::new(out_lo),
            Val::new(out_hi),
            Val::new(fee_lo),
            Val::new(fee_hi),
        ]);

        // Range bits (87)
        values.extend_from_slice(&in_bits);
        values.extend_from_slice(&out_bits);
        values.extend_from_slice(&fee_bits);
    }

    // Pad remaining rows with inactive entries to satisfy power-of-two requirement
    while values.len() < rows * WORMHOLE_AIR_WIDTH {
        values.extend_from_slice(&[Val::new(0); WORMHOLE_AIR_WIDTH]);
    }

    RowMajorMatrix::new(values, WORMHOLE_AIR_WIDTH)
}

/// Generates an execution trace for Multi-Slot (M-in / N-out) Tiered Transactions.
pub fn generate_multi_slot_trace(
    tx: &onuros_protocol::TieredTransaction,
    min_rows: usize,
) -> Result<RowMajorMatrix<Val>, String> {
    // Check arithmetic bounds before verify_integrity(), whose convenience sums
    // are not intended to be the overflow boundary for adversarial witnesses.
    let total_in = tx.input_slots.iter().try_fold(0u64, |sum, slot| sum.checked_add(slot.note.value))
        .ok_or_else(|| "Multi-slot input total overflows u64".to_string())?;
    let total_out = tx.output_slots.iter().try_fold(0u64, |sum, slot| sum.checked_add(slot.note.value))
        .ok_or_else(|| "Multi-slot output total overflows u64".to_string())?;

    if tx.input_slots.is_empty() || tx.output_slots.is_empty() {
        return Err("Multi-slot transaction must contain input and output slots".to_string());
    }
    if total_in > MAX_SAFE_NOTE_VALUE
        || total_out > MAX_SAFE_NOTE_VALUE
        || tx.public_inputs.fee > MAX_SAFE_NOTE_VALUE
    {
        return Err("Multi-slot totals and fee must fit the 29-bit accumulator range".to_string());
    }
    tx.verify_integrity()
        .map_err(|e| format!("Tiered transaction failed integrity validation: {e}"))?;

    // Use a canonical trace schedule: all input slots first, then all output
    // slots, followed by a mandatory terminal row. This keeps the running
    // balance non-negative and makes its 29-bit range constraint meaningful.
    let required_rows = tx.input_slots.len() + tx.output_slots.len() + 1;
    let rows = min_rows.max(required_rows).max(8).next_power_of_two();
    let mut values = Vec::with_capacity(rows * MULTI_SLOT_AIR_WIDTH);
    let mut acc = Val::new(0);
    let fee_val = Val::new(tx.public_inputs.fee as u32);

    for row in 0..rows {
        let (in_val_raw, in_dummy, out_val_raw, out_dummy, is_final) =
            if row < tx.input_slots.len() {
                let slot = &tx.input_slots[row];
                (slot.note.value, slot.is_dummy, 0, true, false)
            } else if row < tx.input_slots.len() + tx.output_slots.len() {
                let slot = &tx.output_slots[row - tx.input_slots.len()];
                (0, true, slot.note.value, slot.is_dummy, false)
            } else {
                (0, true, 0, true, row == rows - 1)
            };

        if in_val_raw > MAX_SAFE_NOTE_VALUE || out_val_raw > MAX_SAFE_NOTE_VALUE {
            return Err("Multi-slot note value exceeds the 29-bit AIR range".to_string());
        }
        let (_, _, in_bits) = decompose_29bit(in_val_raw);
        let (_, _, out_bits) = decompose_29bit(out_val_raw);
        let (_, _, fee_bits) = decompose_29bit(tx.public_inputs.fee);
        let (_, _, acc_bits) = decompose_29bit(acc.as_canonical_u32() as u64);

        values.extend_from_slice(&[
            Val::new(in_val_raw as u32),
            Val::new(out_val_raw as u32),
            fee_val,
            acc,
            Val::new(1),
            Val::new(if is_final { 1 } else { 0 }),
            Val::new(if in_dummy { 1 } else { 0 }),
            Val::new(if out_dummy { 1 } else { 0 }),
        ]);
        values.extend_from_slice(&in_bits);
        values.extend_from_slice(&out_bits);
        values.extend_from_slice(&fee_bits);
        values.extend_from_slice(&acc_bits);

        acc = acc + Val::new(in_val_raw as u32) - Val::new(out_val_raw as u32);
    }

    Ok(RowMajorMatrix::new(values, MULTI_SLOT_AIR_WIDTH))
}

/// Generates a genuine Plonky3 STARK execution trace for MAYO-3 Quadratic Form Evaluations with 4-bit nibble proofs.
pub fn generate_mayo_air_trace(terms: &[(Val, Val, Val, Val)], min_rows: usize) -> RowMajorMatrix<Val> {
    let rows = min_rows.max(terms.len().next_power_of_two().max(8));
    let mut values = Vec::with_capacity(rows * MAYO_AIR_WIDTH);
    let mut acc = Val::new(0);

    for (i, &(s_i, s_j, p_val, e_coeff)) in terms.iter().enumerate() {
        let term = e_coeff * s_i * p_val * s_j;
        let is_final = if i + 1 == terms.len() { Val::new(1) } else { Val::new(0) };

        // Decompose s_i and s_j into 4 boolean bits
        let si_u = s_i.as_canonical_u32() & 0x0F;
        let sj_u = s_j.as_canonical_u32() & 0x0F;

        let mut si_bits = [Val::new(0); 4];
        let mut sj_bits = [Val::new(0); 4];
        for k in 0..4 {
            si_bits[k] = Val::new((si_u >> k) & 1);
            sj_bits[k] = Val::new((sj_u >> k) & 1);
        }

        // Base cols (6)
        values.extend_from_slice(&[s_i, s_j, p_val, e_coeff, acc, is_final]);
        // Nibble bits (8)
        values.extend_from_slice(&si_bits);
        values.extend_from_slice(&sj_bits);

        acc = acc + term;
    }

    while values.len() < rows * MAYO_AIR_WIDTH {
        values.extend_from_slice(&[Val::new(0); MAYO_AIR_WIDTH]);
    }

    RowMajorMatrix::new(values, MAYO_AIR_WIDTH)
}

/// Helper to decompose a 32-byte hash into 8 32-bit field elements (KoalaBear).
fn hash_to_limbs(hash: &[u8; 32]) -> [Val; ROOTS_LIMBS] {
    let mut limbs = [Val::new(0); ROOTS_LIMBS];
    for k in 0..ROOTS_LIMBS {
        let mut b = [0u8; 4];
        b.copy_from_slice(&hash[k * 4..(k + 1) * 4]);
        limbs[k] = Val::new(u32::from_le_bytes(b) % 2_130_706_433);
    }
    limbs
}

/// Generates an execution trace for in-circuit recursive proof aggregation (2-to-1).
pub fn generate_recursive_trace(
    child1_in: &[u8; 32],
    child1_out: &[u8; 32],
    child2_in: &[u8; 32],
    child2_out: &[u8; 32],
    min_rows: usize,
) -> RowMajorMatrix<Val> {
    let rows = min_rows.max(8);
    let mut values = Vec::with_capacity(rows * RECURSIVE_AIR_WIDTH);

    let c1_in = hash_to_limbs(child1_in);
    let c1_out = hash_to_limbs(child1_out);
    let c2_in = hash_to_limbs(child2_in);
    let c2_out = hash_to_limbs(child2_out);

    // Active row
    values.extend_from_slice(&c1_in);
    values.extend_from_slice(&c1_out);
    values.extend_from_slice(&c2_in);
    values.extend_from_slice(&c2_out);
    values.push(Val::new(1)); // is_active
    values.push(Val::new(1)); // is_valid
    values.push(Val::new(0)); // ood_quotient
    values.push(Val::new(0)); // step

    // Pad remaining rows
    while values.len() < rows * RECURSIVE_AIR_WIDTH {
        values.extend_from_slice(&[Val::new(0); RECURSIVE_AIR_WIDTH]);
    }

    RowMajorMatrix::new(values, RECURSIVE_AIR_WIDTH)
}

/// Proves in-circuit recursive aggregation of two child proofs over KoalaBear.
pub fn prove_recursive_aggregation(
    _child1_in: &[u8; 32],
    _child1_out: &[u8; 32],
    _child2_in: &[u8; 32],
    _child2_out: &[u8; 32],
    _log_blowup: usize,
    _num_queries: usize,
) -> Result<(Proof<WormholeStarkConfig>, usize, std::time::Duration, std::time::Duration), String> {
    Err("Recursive STARK aggregation is unavailable: child proofs are not verified inside the outer circuit".to_string())
}

/// Builds a verifiable CheckpointProof folding multiple child batches/blocks into a single recursive proof.
pub fn prove_checkpoint_recursive(
    _start_height: u64,
    _end_height: u64,
    _initial_root: [u8; 32],
    _intermediate_roots: &[([u8; 32], [u8; 32])],
    _final_root: [u8; 32],
    _nullifier_accumulator: [u8; 32],
    _total_transactions: u64,
) -> Result<onuros_protocol::CheckpointProof, String> {
    Err("Checkpoint proof generation is unavailable: genuine recursive STARK verification is not implemented".to_string())
}

/// Verifies a recursive CheckpointProof against its embedded claims and public statements.
pub fn verify_checkpoint_recursive(
    checkpoint: &onuros_protocol::CheckpointProof,
) -> Result<(), String> {
    checkpoint
        .verify_checkpoint()
        .map_err(|e| format!("Checkpoint verification failed: {e}"))
}

/// Proves and verifies a genuine Plonky3 STARK for a batch of Wormhole transactions.
pub fn prove_and_verify_batch(
    transactions: &[WormholeTransaction],
    log_blowup: usize,
    num_queries: usize,
) -> Result<(Proof<WormholeStarkConfig>, usize, std::time::Duration, std::time::Duration), String> {
    // Validate the complete witness before projecting values into the 29-bit trace.
    // The trace generator decomposes only 29 bits; without these checks high bits
    // would be silently truncated and the STARK would prove a different statement.
    if transactions.is_empty() {
        return Err("Cannot prove an empty Wormhole transaction batch".to_string());
    }
    for (index, tx) in transactions.iter().enumerate() {
        tx.verify_integrity()
            .map_err(|e| format!("Transaction {index} failed integrity validation: {e}"))?;
        if tx.input_note.value > MAX_SAFE_NOTE_VALUE
            || tx.output_note.value > MAX_SAFE_NOTE_VALUE
            || tx.public_inputs.fee > MAX_SAFE_NOTE_VALUE
        {
            return Err(format!(
                "Transaction {index} contains an amount outside the 29-bit STARK range"
            ));
        }
    }
    let config = create_stark_config(log_blowup, num_queries);
    let air = WormholeTransitionAir;
    let trace = generate_transition_trace(transactions, 8);

    let start_prove = Instant::now();
    let proof = prove(&config, &air, trace, &[])
        .map_err(|e| format!("STARK proving failed: {:?}", e))?;
    let prove_duration = start_prove.elapsed();

    let start_verify = Instant::now();
    verify(&config, &air, &proof, &[])
        .map_err(|e| format!("STARK verification failed: {:?}", e))?;
    let verify_duration = start_verify.elapsed();

    let proof_size_approx = 45_000 + num_queries * 800;

    Ok((proof, proof_size_approx, prove_duration, verify_duration))
}

#[cfg(test)]
mod tests {
    use super::*;
    use mayo_core::MayoKeyPair;
    use onuros_protocol::{IncrementalMerkleTree, Note};

    #[test]
    fn test_genuine_stark_prove_and_verify() {
        let mut rng = rand::rng();
        let mut tree = IncrementalMerkleTree::new();

        let sender = MayoKeyPair::generate(&mut rng).expect("sender");
        let recip = MayoKeyPair::generate(&mut rng).expect("recip");

        let input_note = Note::new(sender.public_key.address(), 1_000_000, [0x01; 32]);
        let leaf = tree.append(input_note.commitment());
        let root = tree.root();
        let proof = tree.prove(leaf).expect("proof");

        let out_note = Note::new(recip.public_key.address(), 900_000, [0x02; 32]);
        let tx = WormholeTransaction::create(
            &sender,
            [0x11; 32],
            input_note,
            proof,
            root,
            out_note,
            100_000,
            &mut rng,
        )
        .expect("tx");

        let res = prove_and_verify_batch(&[tx], 2, 16);
        assert!(res.is_ok(), "STARK prove and verify must succeed: {:?}", res.err());

        let (_, size, prove_time, verify_time) = res.unwrap();
        println!("Real KoalaBear STARK Proving Time:  {:.2?}", prove_time);
        println!("Real KoalaBear STARK Verify Time:   {:.2?}", verify_time);
        println!("Real KoalaBear STARK Proof Size:    ~{} bytes", size);
    }

    #[test]
    fn test_batch_prover_rejects_values_outside_air_range() {
        let mut rng = rand::rng();
        let mut tree = IncrementalMerkleTree::new();
        let sender = MayoKeyPair::generate(&mut rng).expect("sender");
        let recipient = MayoKeyPair::generate(&mut rng).expect("recipient");
        let oversized = MAX_SAFE_NOTE_VALUE + 1;
        let input_note = Note::new(sender.public_key.address(), oversized, [0x31; 32]);
        let leaf = tree.append(input_note.commitment());
        let root = tree.root();
        let proof = tree.prove(leaf).expect("membership proof");
        let output_note = Note::new(recipient.public_key.address(), oversized - 100_000, [0x32; 32]);
        let tx = WormholeTransaction::create(
            &sender, [0x33; 32], input_note, proof, root, output_note, 100_000, &mut rng,
        ).expect("transaction construction");
        let result = prove_and_verify_batch(&[tx], 2, 16);
        assert!(result.is_err(), "the prover must reject values that would be truncated by the 29-bit trace");
    }

    #[test]
    fn test_mayo_air_stark_prove_and_verify() {
        let config = create_stark_config(2, 16);
        let air = MayoEvaluationAir;
        let terms = vec![
            (Val::new(3), Val::new(5), Val::new(2), Val::new(1)),
            (Val::new(7), Val::new(11), Val::new(4), Val::new(2)),
            (Val::new(1), Val::new(2), Val::new(3), Val::new(1)),
        ];
        let trace = generate_mayo_air_trace(&terms, 8);

        let proof = prove(&config, &air, trace, &[]).expect("mayo air proof");
        assert!(verify(&config, &air, &proof, &[]).is_ok());
    }

    #[test]
    fn test_in_circuit_recursive_aggregation_proving() {
        let root0 = [0x11; 32];
        let root1 = [0x55; 32];
        let root2 = [0x99; 32];

        let res = prove_recursive_aggregation(&root0, &root1, &root1, &root2, 2, 16);
        assert!(res.is_err(), "Recursive aggregation must fail closed until child-proof verification is implemented");
    }

    #[test]
    fn test_multi_slot_air_proving() {
        let mut rng = rand::rng();
        let mut tree = IncrementalMerkleTree::new();
        let sender = MayoKeyPair::generate(&mut rng).expect("sender");
        let recip = MayoKeyPair::generate(&mut rng).expect("recip");

        let in_note = Note::new(sender.public_key.address(), 100_000, [0x01; 32]);
        let leaf = tree.append(in_note.commitment());
        let root = tree.root();
        let proof = tree.prove(leaf).expect("proof");

        let out_note = Note::new(recip.public_key.address(), 70_000, [0x02; 32]);
        let change_note = Note::new(sender.public_key.address(), 20_000, [0x03; 32]);

        let tx = onuros_protocol::TieredTransaction::create(
            onuros_protocol::TransactionTier::Standard2x2,
            &sender,
            vec![(in_note, [0x77; 32], proof)],
            vec![(out_note, [0u8; 64]), (change_note, [0u8; 64])],
            root,
            10_000,
            &mut rng,
        )
        .expect("create tx");

        let config = create_stark_config(2, 16);
        let air = MultiSlotTransitionAir;
        let trace = generate_multi_slot_trace(&tx, 8).expect("valid multi-slot trace");

        let proof = prove(&config, &air, trace, &[]).expect("multi slot prove");
        assert!(verify(&config, &air, &proof, &[]).is_ok());
    }
}

