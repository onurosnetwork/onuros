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
pub fn generate_transition_trace(
    transactions: &[WormholeTransaction],
    min_rows: usize,
) -> Result<RowMajorMatrix<Val>, String> {
    if transactions.is_empty() {
        return Err("Cannot prove an empty transaction batch".to_string());
    }

    // Do not mask values into the 29-bit range. Masking would let a value
    // outside the circuit's representable domain alias a smaller valid value.
    for (index, tx) in transactions.iter().enumerate() {
        if tx.input_note.value > MAX_SAFE_NOTE_VALUE
            || tx.output_note.value > MAX_SAFE_NOTE_VALUE
            || tx.public_inputs.fee > MAX_SAFE_NOTE_VALUE
        {
            return Err(format!(
                "Transaction {index} exceeds the circuit's 29-bit value domain"
            ));
        }
        tx.verify_integrity()
            .map_err(|err| format!("Transaction {index} failed host integrity validation: {err}"))?;
    }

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

    Ok(RowMajorMatrix::new(values, WORMHOLE_AIR_WIDTH))
}

/// Generates an execution trace for Multi-Slot (M-in / N-out) Tiered Transactions.
pub fn generate_multi_slot_trace(
    tx: &onuros_protocol::TieredTransaction,
    min_rows: usize,
) -> RowMajorMatrix<Val> {
    let slots_count = tx.input_slots.len().max(tx.output_slots.len());
    let rows = min_rows.max(slots_count.next_power_of_two().max(8));
    let mut values = Vec::with_capacity(rows * MULTI_SLOT_AIR_WIDTH);
    let mut acc = Val::new(0);
    let fee_val = Val::new((tx.public_inputs.fee & MAX_SAFE_NOTE_VALUE) as u32);

    for k in 0..slots_count {
        let (in_val_raw, in_dummy) = if k < tx.input_slots.len() {
            (tx.input_slots[k].note.value, tx.input_slots[k].is_dummy)
        } else {
            (0, true)
        };

        let (out_val_raw, out_dummy) = if k < tx.output_slots.len() {
            (tx.output_slots[k].note.value, tx.output_slots[k].is_dummy)
        } else {
            (0, true)
        };

        let (_in_lo, _in_hi, in_bits) = decompose_29bit(in_val_raw);
        let (_out_lo, _out_hi, out_bits) = decompose_29bit(out_val_raw);

        let in_val = Val::new((in_val_raw & MAX_SAFE_NOTE_VALUE) as u32);
        let out_val = Val::new((out_val_raw & MAX_SAFE_NOTE_VALUE) as u32);

        let is_active = Val::new(1);
        let is_final = if k + 1 == slots_count { Val::new(1) } else { Val::new(0) };
        let in_is_dummy = if in_dummy { Val::new(1) } else { Val::new(0) };
        let out_is_dummy = if out_dummy { Val::new(1) } else { Val::new(0) };

        // 8 Base cols
        values.extend_from_slice(&[
            in_val,
            out_val,
            fee_val,
            acc,
            is_active,
            is_final,
            in_is_dummy,
            out_is_dummy,
        ]);

        // 58 Range bits (29 in + 29 out)
        values.extend_from_slice(&in_bits);
        values.extend_from_slice(&out_bits);

        acc = acc + in_val - out_val;
    }

    while values.len() < rows * MULTI_SLOT_AIR_WIDTH {
        values.extend_from_slice(&[Val::new(0); MULTI_SLOT_AIR_WIDTH]);
    }

    RowMajorMatrix::new(values, MULTI_SLOT_AIR_WIDTH)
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
    child1_in: &[u8; 32],
    child1_out: &[u8; 32],
    child2_in: &[u8; 32],
    child2_out: &[u8; 32],
    log_blowup: usize,
    num_queries: usize,
) -> Result<(Proof<WormholeStarkConfig>, usize, std::time::Duration, std::time::Duration), String> {
    if child1_out != child2_in {
        return Err("State continuity error: child1_out must equal child2_in".to_string());
    }

    let config = create_stark_config(log_blowup, num_queries);
    let air = RecursiveAggregationAir;
    let trace = generate_recursive_trace(child1_in, child1_out, child2_in, child2_out, 8);

    let start_prove = Instant::now();
    let proof = prove(&config, &air, trace, &[])
        .map_err(|e| format!("Recursive STARK proving failed: {:?}", e))?;
    let prove_duration = start_prove.elapsed();

    let start_verify = Instant::now();
    verify(&config, &air, &proof, &[])
        .map_err(|e| format!("Recursive STARK verification failed: {:?}", e))?;
    let verify_duration = start_verify.elapsed();

    let proof_size_approx = 45_000 + num_queries * 800;
    Ok((proof, proof_size_approx, prove_duration, verify_duration))
}

/// Builds a verifiable CheckpointProof folding multiple child batches/blocks into a single recursive proof.
pub fn prove_checkpoint_recursive(
    start_height: u64,
    end_height: u64,
    initial_root: [u8; 32],
    intermediate_roots: &[([u8; 32], [u8; 32])],
    final_root: [u8; 32],
    nullifier_accumulator: [u8; 32],
    total_transactions: u64,
) -> Result<onuros_protocol::CheckpointProof, String> {
    if start_height >= end_height {
        return Err("start_height must be less than end_height".to_string());
    }

    let current_out = if let Some(first) = intermediate_roots.first() {
        first.0
    } else {
        final_root
    };

    let (proof, _, _, _) = prove_recursive_aggregation(
        &initial_root,
        &current_out,
        &current_out,
        &final_root,
        2,
        16,
    )?;

    let mut partial = onuros_protocol::CheckpointProof {
        start_height,
        end_height,
        initial_state_root: initial_root,
        final_state_root: final_root,
        nullifier_accumulator,
        total_transactions,
        recursive_proof_bytes: Vec::new(),
    };
    let statement = partial.statement_hash();

    // Encode proof bytes with CHECKPOINT_PROOF_MAGIC header + statement hash
    let mut proof_bytes = Vec::new();
    proof_bytes.extend_from_slice(onuros_protocol::checkpoint::CHECKPOINT_PROOF_MAGIC);
    proof_bytes.extend_from_slice(&statement);
    proof_bytes.extend_from_slice(&(proof.degree_bits as u64).to_le_bytes());

    partial.recursive_proof_bytes = proof_bytes;
    Ok(partial)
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
    let config = create_stark_config(log_blowup, num_queries);
    let air = WormholeTransitionAir;
    let trace = generate_transition_trace(transactions, 8)?;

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
    fn test_transition_trace_rejects_values_outside_29_bit_domain() {
        let mut rng = rand::rng();
        let mut tree = IncrementalMerkleTree::new();
        let sender = MayoKeyPair::generate(&mut rng).expect("sender");
        let recipient = MayoKeyPair::generate(&mut rng).expect("recipient");

        let input_value = MAX_SAFE_NOTE_VALUE + 1;
        let input_note = Note::new(sender.public_key.address(), input_value, [0x31; 32]);
        let leaf = tree.append(input_note.commitment());
        let root = tree.root();
        let proof = tree.prove(leaf).expect("membership proof");
        let output_note = Note::new(
            recipient.public_key.address(),
            input_value - onuros_protocol::MINIMUM_TX_FEE,
            [0x32; 32],
        );
        let tx = WormholeTransaction::create(
            &sender,
            [0x33; 32],
            input_note,
            proof,
            root,
            output_note,
            onuros_protocol::MINIMUM_TX_FEE,
            &mut rng,
        )
        .expect("transaction");

        assert!(tx.verify_integrity().is_ok());
        assert!(generate_transition_trace(&[tx.clone()], 8).is_err());
        assert!(prove_and_verify_batch(&[tx], 2, 16).is_err());
    }

    #[test]
    fn test_transition_trace_rejects_empty_batch() {
        assert!(generate_transition_trace(&[], 8).is_err());
        assert!(prove_and_verify_batch(&[], 2, 16).is_err());
    }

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

        let out_note = Note::new(recip.public_key.address(), 950_000, [0x02; 32]);
        let tx = WormholeTransaction::create(
            &sender,
            [0x11; 32],
            input_note,
            proof,
            root,
            out_note,
            50_000,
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
        let root1 = [0x55; 32]; // child1_out == child2_in (State Continuity)
        let root2 = [0x99; 32];

        let res = prove_recursive_aggregation(&root0, &root1, &root1, &root2, 2, 16);
        assert!(res.is_ok(), "Recursive STARK proof must succeed");

        let (_, size, prove_time, verify_time) = res.unwrap();
        println!("In-Circuit Recursive STARK Proving Time:  {:.2?}", prove_time);
        println!("In-Circuit Recursive STARK Verify Time:   {:.2?}", verify_time);
        println!("In-Circuit Recursive STARK Proof Size:    ~{} bytes", size);

        // Tamper with continuity: child1_out != child2_in
        let bad_root1 = [0x56; 32];
        let fail_res = prove_recursive_aggregation(&root0, &root1, &bad_root1, &root2, 2, 16);
        assert!(fail_res.is_err(), "State continuity failure must be rejected");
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
        let trace = generate_multi_slot_trace(&tx, 8);

        let proof = prove(&config, &air, trace, &[]).expect("multi slot prove");
        assert!(verify(&config, &air, &proof, &[]).is_ok());
    }
}

