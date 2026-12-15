//! End-to-End 2-Node Cluster Capacity & Sustained TPS Benchmark
//!
//! Validates how many transactions fit into a 5-second block interval, measuring:
//! - Mempool ingestion rate
//! - Block aggregation and Plonky3 KoalaBear aggregate STARK proof generation
//! - Atomic ACID disk commitment to redb
//! - P2P wire encoding and wire size
//! - Follower node (Node 2) block deserialization, STARK proof verification, and state commitment
//! - Remaining propagation time budget and sustained Quantum-safe TPS (QTPS)

use mayo_core::MayoKeyPair;
use std::sync::Arc;
use std::time::Instant;
use tempfile::tempdir;
use tokio::sync::broadcast;
use onuros_daemon::{BlockAssemblerService, CircuitProver, WsNotification};
use onuros_node::Mempool;
use onuros_protocol::{IncrementalMerkleTree, Note, WormholeTransaction};
use onuros_storage::{decode_block, encode_block, WormholeStore};

// This legacy benchmark assumes a real aggregate STARK prover/verifier. The current
// implementation was a placeholder, so do not report its timings as consensus TPS.
#[test]
#[ignore = "Re-enable only after a real STARK prover/verifier and canonical block validator are implemented"]
fn bench_two_node_5s_block_capacity_and_tps() {
    let mut rng = rand::rng();

    println!("\n================================================================================");
    println!("     ONUROS WORMHOLE 2-NODE 5-SECOND BLOCK CAPACITY & TPS BENCHMARK");
    println!("================================================================================");
    println!(" Target Block Interval: 5.0 seconds (Onuros Consensus Default)");
    println!(" Wire Representation:   112 bytes / tx + ~150 KB KoalaBear STARK Aggregate Proof");
    println!(" Architecture:          MAYO-3 Post-Quantum Signatures + Plonky3 AIR");
    println!("================================================================================\n");

    let test_scales = [500, 1_000, 2_500, 5_000];

    for &count in &test_scales {
        // 1. Setup isolated storage and mempools for Node 1 (Miner) and Node 2 (Follower)
        let dir1 = tempdir().expect("tempdir node1");
        let store1 = WormholeStore::open(&dir1.path().join("node1.redb")).expect("store1 open");
        let mempool1 = Arc::new(Mempool::new_with_capacity(count * 2));
        let (ws_sender, _) = broadcast::channel::<WsNotification>(100);
        let assembler = BlockAssemblerService::new(store1.clone(), mempool1.clone(), ws_sender);

        let dir2 = tempdir().expect("tempdir node2");
        let store2 = WormholeStore::open(&dir2.path().join("node2.redb")).expect("store2 open");

        // 2. Setup state tree and generate valid signed transactions
        let mut state_tree = IncrementalMerkleTree::new();
        let sender = MayoKeyPair::generate(&mut rng).expect("sender keygen");
        let recip = MayoKeyPair::generate(&mut rng).expect("recip keygen");
        let initial_note = Note::new(sender.public_key.address(), 1_000_000, [0x42; 32]);
        let leaf = state_tree.append(initial_note.commitment());
        let root = state_tree.root();
        let proof = state_tree.prove(leaf).expect("proof");

        let gen_start = Instant::now();
        let mut txs = Vec::with_capacity(count);
        for i in 0..count {
            let mut unique_secret = [0u8; 32];
            unique_secret[0..8].copy_from_slice(&(i as u64).to_le_bytes());

            let mut unique_blinding = [0u8; 32];
            unique_blinding[0..8].copy_from_slice(&((i + 1) as u64).to_le_bytes());
            let out_note = Note::new(recip.public_key.address(), 950_000, unique_blinding);

            let tx = WormholeTransaction::create(
                &sender,
                unique_secret,
                initial_note.clone(),
                proof.clone(),
                root,
                out_note,
                50_000,
                &mut rng,
            )
            .expect("tx creation");
            txs.push(tx);
        }
        let _gen_time = gen_start.elapsed();

        // 3. Stage 1: Mempool Ingestion Rate
        let ingest_start = Instant::now();
        for tx in txs {
            mempool1.submit(tx).expect("mempool submission");
        }
        let ingest_time = ingest_start.elapsed();
        let ingest_rate = (count as f64) / ingest_time.as_secs_f64();

        // 4. Stage 2: Node 1 Block Assembly & ACID Commit
        let assemble_start = Instant::now();
        let block = assembler
            .produce_block(count)
            .expect("produce block")
            .expect("non-empty block");
        let assemble_time = assemble_start.elapsed();

        // 5. Stage 3: Wire Encoding & Size Metrics
        let encode_start = Instant::now();
        let wire_bytes = encode_block(&block);
        let encode_time = encode_start.elapsed();

        let block_size_bytes = wire_bytes.len();
        let block_kb = (block_size_bytes as f64) / 1024.0;
        let block_mb = block_kb / 1024.0;
        let amortized_per_tx = (block_size_bytes as f64) / (count as f64);

        // 6. Stage 4: Follower Node 2 Wire Ingestion, STARK Verification & Commit
        let node2_start = Instant::now();
        let decoded_block = decode_block(&wire_bytes).expect("Node 2 wire decode");
        CircuitProver::verify_block_stark_proof(&decoded_block)
            .expect("Node 2 STARK proof verification");
        store2
            .commit_block(&decoded_block)
            .expect("Node 2 store commit");
        let node2_time = node2_start.elapsed();

        // 7. Verify both nodes reach identical chain state
        let tip1 = store1.get_chain_tip().unwrap().unwrap();
        let tip2 = store2.get_chain_tip().unwrap().unwrap();
        assert_eq!(tip1.0, tip2.0, "Block heights must match across nodes");
        assert_eq!(tip1.1, tip2.1, "Block hashes must match across nodes");

        // 8. 5-Second Interval Budget & TPS Calculations
        let total_compute_ms = assemble_time.as_millis() + node2_time.as_millis();
        let budget_5s_ms = 5000u128;
        let compute_percent = (total_compute_ms as f64 / budget_5s_ms as f64) * 100.0;
        let remaining_p2p_budget_ms = budget_5s_ms.saturating_sub(total_compute_ms);

        let qtps_5s = (count as f64) / 5.0;
        let p2p_bandwidth_kbps = block_kb / 5.0;

        println!("--------------------------------------------------------------------------------");
        println!(" BATCH SCALE: {} TRANSACTIONS IN A 5-SECOND BLOCK", count);
        println!("--------------------------------------------------------------------------------");
        println!("  Mempool Ingestion:          {:.2?} ({:.0} tx/sec ingested)", ingest_time, ingest_rate);
        println!("  Node 1 Block Assembly:      {:.2?} (Mempool drain + STARK proof + redb commit)", assemble_time);
        println!("  Wire Encode Time:           {:.2?}", encode_time);
        println!("  On-Chain Block Wire Size:   {} bytes ({:.2} KB / {:.3} MB)", block_size_bytes, block_kb, block_mb);
        println!("  Amortized Wire Cost Per Tx: {:.2} bytes / tx (112B state + aggregate proof share)", amortized_per_tx);
        println!("  Node 2 Ingestion & STARK:   {:.2?} (Wire decode + proof verify + redb commit)", node2_time);
        println!("  Total 2-Node Compute Time:  {} ms / 5000 ms ({:.1}% of 5s block budget)", total_compute_ms, compute_percent);
        println!("  Remaining P2P Network Slot: {} ms available for WAN gossip", remaining_p2p_budget_ms);
        println!("  Effective Sustained TPS:    {:.1} QTPS @ 5s block time", qtps_5s);
        println!("  Required P2P Bandwidth:     {:.2} KB/sec sustained", p2p_bandwidth_kbps);
        println!("  2-Node Consensus State:     ✓ Node 1 and Node 2 IDENTICAL TIP (Height: {}, Hash: {})", tip1.0, hex::encode(&tip1.1[..8]));
        println!("--------------------------------------------------------------------------------\n");
    }

    // Theoretical Maximum Capacity Summary
    println!("================================================================================");
    println!("          THEORETICAL MAXIMUM CAPACITY ENVELOPE (@ 5s BLOCK TIME)");
    println!("================================================================================");
    println!(" Formula: Max_Txs = (Block_Cap_Bytes - 128B Header - 150KB STARK Proof) / 112B");
    println!("--------------------------------------------------------------------------------");
    let max_1mb = (1_048_576 - 150_128) / 112;
    let max_2mb = (2_097_152 - 150_128) / 112;
    let max_4mb = (4_194_304 - 150_128) / 112;
    let max_8mb = (8_388_608 - 150_128) / 112;

    println!("  1 MB Block Cap:   {:>6} transactions / block  =>  {:>7.1} QTPS  (210 KB/s bandwidth)", max_1mb, (max_1mb as f64) / 5.0);
    println!("  2 MB Block Cap:   {:>6} transactions / block  =>  {:>7.1} QTPS  (419 KB/s bandwidth)", max_2mb, (max_2mb as f64) / 5.0);
    println!("  4 MB Block Cap:   {:>6} transactions / block  =>  {:>7.1} QTPS  (839 KB/s bandwidth)", max_4mb, (max_4mb as f64) / 5.0);
    println!("  8 MB Block Cap:   {:>6} transactions / block  =>  {:>7.1} QTPS (1678 KB/s bandwidth)", max_8mb, (max_8mb as f64) / 5.0);
    println!("================================================================================\n");
}


