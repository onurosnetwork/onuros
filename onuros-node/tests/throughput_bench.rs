use mayo_core::MayoKeyPair;
use std::time::Instant;
use onuros_node::BlockAggregator;
use onuros_protocol::{IncrementalMerkleTree, Note, WormholeTransaction};

#[test]
fn bench_wormhole_full_scale_capacity() {
    let mut rng = rand::rng();

    println!("\n================================================================================");
    println!("       WORMHOLE CHAIN CAPACITY & SCALE BENCHMARK (MAYO-3 + KOALABEAR)");
    println!("================================================================================\n");

    // Test across scales: 371, 1,000, 3,000, 6,000, and 8,000 transfers
    let test_scales = [371, 1_000, 3_000, 6_000, 8_000];

    for &count in &test_scales {
        // Every transaction spends a distinct pre-existing note. Populate the
        // complete pre-state first so all proofs and anchors refer to the same
        // canonical root that the aggregator will validate.
        let sender = MayoKeyPair::generate(&mut rng).expect("sender keygen");
        let recip = MayoKeyPair::generate(&mut rng).expect("recipient keygen");
        let mut state_tree = IncrementalMerkleTree::new();
        let mut inputs = Vec::with_capacity(count);

        for i in 0..count {
            let mut blinding = [0u8; 32];
            blinding[..8].copy_from_slice(&(i as u64).to_le_bytes());
            let note = Note::new(sender.public_key.address(), 1_000_000, blinding);
            let leaf = state_tree.append(note.commitment());
            inputs.push((note, leaf));
        }

        let root = state_tree.root();
        let proofs = inputs
            .iter()
            .map(|(_, leaf)| state_tree.prove(*leaf).expect("input membership proof"))
            .collect::<Vec<_>>();
        let mut block_aggregator = BlockAggregator::new(state_tree);

        let mut txs = Vec::with_capacity(count);
        for (i, ((initial_note, _), proof)) in inputs.into_iter().zip(proofs).enumerate() {
            let mut unique_secret = [0u8; 32];
            unique_secret[..8].copy_from_slice(&(i as u64).to_le_bytes());

            let mut output_blinding = [0u8; 32];
            output_blinding[..8].copy_from_slice(&((i + 1) as u64).to_le_bytes());
            let out_note = Note::new(recip.public_key.address(), 900_000, output_blinding);

            let tx = WormholeTransaction::create(
                &sender,
                unique_secret,
                initial_note,
                proof,
                root,
                out_note,
                onuros_protocol::MINIMUM_TX_FEE,
                &mut rng,
            )
            .expect("tx creation");
            txs.push(tx);
        }

        let start_agg = Instant::now();
        let block = block_aggregator
            .build_block_from_transactions(&txs, 1_700_000_000)
            .expect("block build");
        let agg_time = start_agg.elapsed();

        let block_size = block.size_bytes();
        let block_kb = (block_size as f64) / 1024.0;
        let block_mb = block_kb / 1024.0;
        let amortized_per_tx = (block_size as f64) / (count as f64);

        // Throughput at 60s, 30s, and 10s intervals
        let qtps_60s = (count as f64) / 60.0;
        let qtps_30s = (count as f64) / 30.0;
        let qtps_10s = (count as f64) / 10.0;

        println!("--------------------------------------------------------------------------------");
        println!(" SCALE: {} TRANSFERS IN ONE BLOCK", count);
        println!("--------------------------------------------------------------------------------");
        println!("  Total On-Chain Block Size:  {} bytes ({:.2} KB / {:.3} MB)", block_size, block_kb, block_mb);
        println!("  Amortized Cost Per Tx:      {:.2} bytes / transfer (112B state + proof share)", amortized_per_tx);
        println!("  Block Aggregation Time:     {:.2?}", agg_time);
        println!("  Throughput (QTPS):");
        println!("    @ 60s Block Interval:     {:.1} QTPS", qtps_60s);
        println!("    @ 30s Block Interval:     {:.1} QTPS", qtps_30s);
        println!("    @ 10s Block Interval:     {:.1} QTPS", qtps_10s);
        println!("--------------------------------------------------------------------------------\n");
    }

    println!("================================================================================\n");
}
