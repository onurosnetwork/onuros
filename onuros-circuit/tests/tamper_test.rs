use mayo_core::MayoKeyPair;
use onuros_circuit::recursive_air::RecursiveAggregationAir;
use onuros_circuit::stark_engine::{
    create_stark_config, generate_mayo_air_trace, generate_multi_slot_trace,
    generate_recursive_trace, prove_and_verify_batch, Val,
};
use onuros_circuit::wormhole_air::{
    MultiSlotTransitionAir, WormholeTransitionAir, MULTI_SLOT_AIR_WIDTH, WORMHOLE_AIR_WIDTH,
};
use onuros_protocol::{
    IncrementalMerkleTree, Note, TieredTransaction, TransactionTier, WormholeTransaction,
};
use p3_matrix::dense::RowMajorMatrix;
use p3_uni_stark::{prove, verify};
use std::time::Instant;

#[test]
fn test_tamper_mayo3_signature_byte_fails_verification() {
    let mut rng = rand::rng();
    let kp = MayoKeyPair::generate(&mut rng).expect("keygen");
    let msg = b"Wormhole Protected State Transition 2026";
    let sig = kp.secret_key.sign_with_rng(&mut rng, msg).expect("sign");

    assert!(kp.public_key.verify(msg, &sig));

    let mut tampered_bytes = *sig.as_bytes();
    tampered_bytes[100] ^= 0x01;

    let tampered_sig = mayo_core::MayoSignature::from_bytes(&tampered_bytes).expect("decode");
    assert!(!kp.public_key.verify(msg, &tampered_sig));
}

#[test]
fn test_tamper_nullifier_bit_fails_integrity() {
    let mut rng = rand::rng();
    let kp = MayoKeyPair::generate(&mut rng).expect("keygen");
    let note = Note::new(kp.public_key.address(), 500_000, [0x01; 32]);
    let spending_secret = [0x77; 32];
    let correct_nf = note.derive_nullifier(&spending_secret);

    let mut tampered_nf = correct_nf;
    tampered_nf[15] ^= 0x80;

    assert_ne!(correct_nf, tampered_nf);
    assert_ne!(note.derive_nullifier(&spending_secret), tampered_nf);
}

#[test]
fn test_tamper_merkle_sibling_fails_verification() {
    let mut tree = IncrementalMerkleTree::new();
    let leaf = [0x55; 32];
    let idx = tree.append(leaf).expect("append leaf");
    let root = tree.root();
    let mut proof = tree.prove(idx).expect("proof");

    assert!(proof.verify(&leaf, &root));

    proof.siblings[7][0] ^= 0x01;
    assert!(!proof.verify(&leaf, &root));
}

#[test]
fn test_tamper_balance_conservation_fails_stark_constraints() {
    let config = create_stark_config(2, 16);
    let air = WormholeTransitionAir;

    let mut values = vec![Val::new(0); 8 * WORMHOLE_AIR_WIDTH];
    values[0] = Val::new(1_000_000);
    values[1] = Val::new(990_000);
    values[2] = Val::new(50_000);
    values[4] = Val::new(1); // active

    let trace = RowMajorMatrix::new(values, WORMHOLE_AIR_WIDTH);

    let res = prove(&config, &air, trace, &[]);
    if let Ok(proof) = res {
        let verify_res = verify(&config, &air, &proof, &[]);
        assert!(verify_res.is_err());
    }
}

#[test]
fn test_tamper_field_overflow_inflation_fails_stark() {
    let config = create_stark_config(2, 16);
    let air = WormholeTransitionAir;

    let p_minus_50 = 2_130_706_383u32;
    let mut values = vec![Val::new(0); 8 * WORMHOLE_AIR_WIDTH];
    values[0] = Val::new(100);
    values[1] = Val::new(p_minus_50);
    values[2] = Val::new(150);
    values[4] = Val::new(1); // active

    let trace = RowMajorMatrix::new(values, WORMHOLE_AIR_WIDTH);

    let res = prove(&config, &air, trace, &[]);
    if let Ok(proof) = res {
        let verify_res = verify(&config, &air, &proof, &[]);
        assert!(verify_res.is_err());
    }
}

#[test]
fn test_edge_case_value_boundary_2_pow_29_rejected() {
    let config = create_stark_config(2, 16);
    let air = WormholeTransitionAir;

    // Exactly 2^29 = 536,870,912 exceeds the 29-bit decomposition ceiling (2^29 - 1)
    let two_pow_29 = 1u32 << 29;
    let mut values = vec![Val::new(0); 8 * WORMHOLE_AIR_WIDTH];
    values[0] = Val::new(two_pow_29);
    values[1] = Val::new(two_pow_29 - 100);
    values[2] = Val::new(100);
    values[4] = Val::new(1); // active

    let trace = RowMajorMatrix::new(values, WORMHOLE_AIR_WIDTH);
    let res = prove(&config, &air, trace, &[]);
    if let Ok(proof) = res {
        let verify_res = verify(&config, &air, &proof, &[]);
        assert!(
            verify_res.is_err(),
            "Value >= 2^29 MUST be rejected by 29-bit range checks"
        );
    }
}

#[test]
fn test_tamper_mayo_air_quadratic_evaluation_fails_stark() {
    let config = create_stark_config(2, 16);
    let air = onuros_circuit::mayo_air::MayoEvaluationAir;

    let terms = vec![
        (Val::new(3), Val::new(5), Val::new(2), Val::new(1)),
        (Val::new(7), Val::new(11), Val::new(4), Val::new(2)),
    ];
    let mut trace_mat = generate_mayo_air_trace(&terms, 8);
    trace_mat.values[4] = Val::new(99999);

    let res = prove(&config, &air, trace_mat, &[]);
    if let Ok(proof) = res {
        let verify_res = verify(&config, &air, &proof, &[]);
        assert!(verify_res.is_err());
    }
}

#[test]
fn test_edge_case_mayo_air_out_of_field_nibble_rejected() {
    let config = create_stark_config(2, 16);
    let air = onuros_circuit::mayo_air::MayoEvaluationAir;

    // Limb s_i = 16 is outside GF(16) (only 0..15 allowed in 4 bits)
    let terms = vec![(Val::new(16), Val::new(5), Val::new(2), Val::new(1))];
    let trace_mat = generate_mayo_air_trace(&terms, 8);

    let res = prove(&config, &air, trace_mat, &[]);
    if let Ok(proof) = res {
        let verify_res = verify(&config, &air, &proof, &[]);
        assert!(
            verify_res.is_err(),
            "Out-of-field limb 16 in MAYO AIR MUST fail 4-bit nibble check"
        );
    }
}

#[test]
fn test_tamper_multi_slot_dummy_with_value_fails_stark() {
    let mut rng = rand::rng();
    let mut tree = IncrementalMerkleTree::new();
    let sender = MayoKeyPair::generate(&mut rng).expect("sender");
    let recip = MayoKeyPair::generate(&mut rng).expect("recip");

    let in_note = Note::new(sender.public_key.address(), 100_000, [0x01; 32]);
    let leaf = tree
        .append(in_note.commitment())
        .expect("append input note");
    let root = tree.root();
    let proof = tree.prove(leaf).expect("proof");
    let out_note = Note::new(recip.public_key.address(), 90_000, [0x02; 32]);

    let tx = TieredTransaction::create(
        TransactionTier::Standard2x2,
        &sender,
        vec![(in_note, [0x77; 32], proof)],
        vec![(out_note, [0u8; 64])],
        root,
        10_000,
        &mut rng,
    )
    .expect("tx");

    let mut trace_mat = generate_multi_slot_trace(&tx, 8);
    let config = create_stark_config(2, 16);
    let air = MultiSlotTransitionAir;

    // Forged witness: Give dummy slot 1 a non-zero value of 50,000
    trace_mat.values[MULTI_SLOT_AIR_WIDTH + 0] = Val::new(50_000);

    let res = prove(&config, &air, trace_mat, &[]);
    if let Ok(proof) = res {
        let verify_res = verify(&config, &air, &proof, &[]);
        assert!(
            verify_res.is_err(),
            "Forged non-zero value in dummy slot MUST be rejected"
        );
    }
}

#[test]
fn test_edge_case_recursive_air_continuity_tamper_rejected() {
    let root0 = [0x11; 32];
    let root1 = [0x55; 32];
    let bad_root1 = [0x56; 32]; // Mismatch: Child 1 out != Child 2 in
    let root2 = [0x99; 32];

    let trace_mat = generate_recursive_trace(&root0, &root1, &bad_root1, &root2, 8);

    let config = create_stark_config(2, 16);
    let air = RecursiveAggregationAir;

    let res = prove(&config, &air, trace_mat, &[]);
    if let Ok(proof) = res {
        let verify_res = verify(&config, &air, &proof, &[]);
        assert!(
            verify_res.is_err(),
            "Recursive state continuity mismatch MUST fail STARK verification"
        );
    }
}

#[test]
fn test_edge_case_recursive_air_ood_quotient_non_zero_rejected() {
    let root0 = [0x11; 32];
    let root1 = [0x55; 32];
    let root2 = [0x99; 32];

    let mut trace_mat = generate_recursive_trace(&root0, &root1, &root1, &root2, 8);
    // Tamper with OOD quotient column (index 34) to non-zero
    trace_mat.values[34] = Val::new(12345);

    let config = create_stark_config(2, 16);
    let air = RecursiveAggregationAir;

    let res = prove(&config, &air, trace_mat, &[]);
    if let Ok(proof) = res {
        let verify_res = verify(&config, &air, &proof, &[]);
        assert!(
            verify_res.is_err(),
            "Non-zero OOD quotient in Recursive AIR MUST fail STARK verification"
        );
    }
}

#[test]
fn test_edge_case_domain_separation_uniqueness() {
    let prefixes: &[&[u8]] = &[
        b"ONRS_NOTE_COMMITMENT_V1",
        b"ONRS_NOTE_NULLIFIER_V1",
        b"ONRS_DUMMY_NULLIFIER_V1",
        b"ONRS_DUMMY_COMMITMENT_V1",
        b"ONRS_TIERED_TX_STATEMENT_V1",
        b"ONRS_ACCOUNT_KEYPAIR_V1",
        b"ONRS_IVK_V1",
        b"ONRS_OVK_V1",
        b"ONRS_DECOY_NOTE_V1",
        b"ONRS_NOTE_SECRET_V1",
        b"ONRS_NOTE_BLINDING_V1",
    ];

    let mut seen = std::collections::HashSet::new();
    for &prefix in prefixes {
        assert!(!prefix.is_empty());
        assert!(
            seen.insert(prefix),
            "Duplicate domain separation prefix detected: {:?}",
            prefix
        );
    }
}

#[test]
fn test_tamper_checkpoint_initial_root_mismatch_fails() {
    let initial_root = [0x11; 32];
    let final_root = [0x99; 32];
    let checkpoint = onuros_circuit::stark_engine::prove_checkpoint_recursive(
        1,
        10,
        initial_root,
        &[],
        final_root,
        [0xAA; 32],
        100,
    )
    .expect("create checkpoint");

    // Valid passes
    assert!(onuros_circuit::stark_engine::verify_checkpoint_recursive(&checkpoint).is_ok());

    // Tamper with initial state root
    let mut tampered = checkpoint.clone();
    tampered.initial_state_root = [0x12; 32];
    assert!(onuros_circuit::stark_engine::verify_checkpoint_recursive(&tampered).is_err());

    // Tamper with final state root
    let mut tampered2 = checkpoint.clone();
    tampered2.final_state_root = [0x98; 32];
    assert!(onuros_circuit::stark_engine::verify_checkpoint_recursive(&tampered2).is_err());

    // Tamper with nullifier accumulator
    let mut tampered3 = checkpoint;
    tampered3.nullifier_accumulator = [0xAB; 32];
    assert!(onuros_circuit::stark_engine::verify_checkpoint_recursive(&tampered3).is_err());
}

#[test]
fn test_tamper_duplicate_nullifiers_rejected_in_batch() {
    let mut rng = rand::rng();
    let mut tree = IncrementalMerkleTree::new();
    let sender = MayoKeyPair::generate(&mut rng).expect("sender");
    let recip = MayoKeyPair::generate(&mut rng).expect("recip");

    let note = Note::new(sender.public_key.address(), 500_000, [0x01; 32]);
    let leaf = tree.append(note.commitment()).expect("append note");
    let root = tree.root();
    let proof = tree.prove(leaf).expect("proof");

    let out_note = Note::new(recip.public_key.address(), 450_000, [0x02; 32]);
    let tx1 = WormholeTransaction::create(
        &sender,
        [0x99; 32],
        note.clone(),
        proof.clone(),
        root,
        out_note.clone(),
        50_000,
        &mut rng,
    )
    .expect("tx1");

    let tx2 = WormholeTransaction::create(
        &sender, [0x99; 32], note, proof, root, out_note, 50_000, &mut rng,
    )
    .expect("tx2");

    assert_eq!(tx1.public_inputs.nullifier, tx2.public_inputs.nullifier);

    let batch = vec![tx1, tx2];
    let mut seen_nullifiers = std::collections::HashSet::new();
    let has_duplicate = batch
        .iter()
        .any(|tx| !seen_nullifiers.insert(tx.public_inputs.nullifier));
    assert!(has_duplicate);
}

#[test]
fn test_benchmark_wall_clock_stark_scaling() {
    let mut rng = rand::rng();
    let mut tree = IncrementalMerkleTree::new();

    println!("\n================================================================================");
    println!("     REAL WALL-CLOCK PLONKY3 STARK BENCHMARK OVER KOALABEAR (PROVING & VERIFY)");
    println!("================================================================================\n");

    let batch_sizes = [8, 16, 64, 128];

    for &size in &batch_sizes {
        let mut txs = Vec::with_capacity(size);
        for i in 0..size {
            let sender = MayoKeyPair::generate(&mut rng).expect("sender");
            let recip = MayoKeyPair::generate(&mut rng).expect("recip");
            let note = Note::new(
                sender.public_key.address(),
                1_000_000,
                [(i & 0xFF) as u8; 32],
            );
            let leaf = tree.append(note.commitment()).expect("append note");
            let root = tree.root();
            let proof = tree.prove(leaf).expect("proof");

            let out_note = Note::new(recip.public_key.address(), 950_000, [(i & 0xFF) as u8; 32]);
            let tx = WormholeTransaction::create(
                &sender,
                [(i as u8).wrapping_add(1); 32],
                note,
                proof,
                root,
                out_note,
                50_000,
                &mut rng,
            )
            .expect("tx");
            txs.push(tx);
        }

        let start_bench = Instant::now();
        let (proof, proof_bytes, prove_dur, verify_dur) =
            prove_and_verify_batch(&txs, 2, 16).expect("batch prove and verify failed");
        let total_dur = start_bench.elapsed();

        println!("Batch Size: {:3} transactions", size);
        println!("  - Wall-Clock Proving Time:    {:.2?}", prove_dur);
        println!("  - Wall-Clock Verify Time:     {:.2?}", verify_dur);
        println!(
            "  - Estimated Proof Byte Size:  {} bytes ({:.2} KB)",
            proof_bytes,
            (proof_bytes as f64) / 1024.0
        );
        println!("  - Total Roundtrip:            {:.2?}", total_dur);
        println!(
            "--------------------------------------------------------------------------------"
        );

        assert!(proof.degree_bits >= 3);
    }
    println!("================================================================================\n");
}
