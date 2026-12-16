use std::time::Instant;
use tempfile::tempdir;
use onuros_node::{Block, BlockHeader};
use onuros_protocol::WormholePublicInputs;
use onuros_storage::WormholeStore;

#[test]
fn bench_disk_storage_scale() {
    let dir = tempdir().expect("create temp dir");
    let db_path = dir.path().join("wormhole.redb");

    println!("\n================================================================================");
    println!("             WORMHOLE STORAGE SCALE BENCHMARK (ACID REDB)");
    println!("================================================================================\n");

    let store = WormholeStore::open(&db_path).expect("open persistent store");

    let blocks_count: u64 = 10;
    let txs_per_block: u64 = 1_000;
    let total_notes = blocks_count * txs_per_block;

    println!("Committing {} blocks with {} txs each (Total: {} state notes)...", 
        blocks_count, txs_per_block, total_notes);

    let start_all = Instant::now();
    let mut tip_hash = [0u8; 32];
    let mut current_root = store.get_state_root().expect("root");

    for h in 1..=blocks_count {
        let mut public_inputs = Vec::with_capacity(txs_per_block as usize);
        for i in 0..txs_per_block {
            let idx = (h - 1) * txs_per_block + i;
            let mut nf = [0u8; 32];
            nf[0..8].copy_from_slice(&idx.to_le_bytes());

            let mut cm = [0u8; 32];
            cm[0..8].copy_from_slice(&(idx + 1).to_le_bytes());

            public_inputs.push(WormholePublicInputs {
                anchor: current_root,
                nullifier: nf,
                output_commitment: cm,
                fee: 10_000,
                flags: 0,
            });
        }

        let header = BlockHeader {
            previous_hash: tip_hash,
            height: h,
            timestamp: 1700000000 + h * 10,
            state_root: [0u8; 32],
            transactions_count: txs_per_block as u32,
            aggregate_proof_hash: [0xEE; 32],
            target_bits: 0x1f07ffff,
            nonce: 0,
            coinbase_commitment: [0u8; 32],
        };

        let mut block = Block {
            header,
            public_inputs,
            aggregate_proof: vec![0xAB; 150_000],
        };
    block.header.state_root = store.preview_state_root(&block.public_inputs, &block.header.coinbase_commitment).expect("preview post-block state root");

        let start_commit = Instant::now();
        store.commit_block(&block).expect("commit block");
        let commit_dur = start_commit.elapsed();

        current_root = store.get_state_root().expect("root");
        let tip = store.get_chain_tip().expect("tip").expect("tip exists");
        tip_hash = tip.1;

        println!("  Block #{:2}: Committed {} txs in {:.2?} ({:.0} tx/sec)", 
            h, txs_per_block, commit_dur, (txs_per_block as f64) / commit_dur.as_secs_f64());
    }

    let total_duration = start_all.elapsed();
    let avg_tps = (total_notes as f64) / total_duration.as_secs_f64();
    println!("\nTotal Commit Time: {:.2?} (Average: {:.0} state transitions / sec)", total_duration, avg_tps);

    // 2. Point lookup benchmarks
    let test_nullifier = {
        let mut nf = [0u8; 32];
        nf[0..8].copy_from_slice(&5_555u64.to_le_bytes());
        nf
    };

    let start_nf_check = Instant::now();
    let is_spent = store.is_nullifier_spent(&test_nullifier).expect("nullifier lookup");
    let nf_lookup_time = start_nf_check.elapsed();
    assert!(is_spent);
    println!("O(1) Nullifier Spent Verification: {:.2?} ({:.3} µs)", 
        nf_lookup_time, nf_lookup_time.as_secs_f64() * 1_000_000.0);

    // 3. Merkle Proof Generation from Disk
    let start_proof = Instant::now();
    let proof = store.get_merkle_proof(5_555).expect("merkle proof from disk");
    let proof_time = start_proof.elapsed();
    println!("32-Level Merkle Proof Generation from Disk: {:.2?} ({:.3} µs)", 
        proof_time, proof_time.as_secs_f64() * 1_000_000.0);

    let mut target_cm = [0u8; 32];
    target_cm[0..8].copy_from_slice(&(5_555u64 + 1).to_le_bytes());
    assert!(proof.verify(&target_cm, &current_root));

    // 4. Inspect Disk Footprint
    let metadata = std::fs::metadata(&db_path).expect("file metadata");
    let file_size_mb = (metadata.len() as f64) / (1024.0 * 1024.0);
    println!("Database File Size on Disk ({} notes + 10 blocks + proofs): {:.2} MB", 
        total_notes, file_size_mb);
    println!("================================================================================\n");
}

