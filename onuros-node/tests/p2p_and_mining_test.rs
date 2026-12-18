use mayo_core::MayoKeyPair;
use tokio::sync::mpsc;
use onuros_node::block::BlockHeader;
use onuros_node::daa::{calculate_median_time_past, calculate_next_target_bits, verify_timestamp_guards, TARGET_BLOCK_INTERVAL_SECS};
use onuros_node::fork_choice::ForkChoiceSelector;
use onuros_node::mining::{check_pow, BlockTemplate, INITIAL_TARGET_BITS};
use onuros_node::p2p::message::P2pMessage;
use onuros_node::p2p::peer::{PENALTY_INVALID_STARK_PROOF, REWARD_VALID_BLOCK};
use onuros_node::p2p::service::NetworkService;
use onuros_protocol::Note;

fn mine_test_header(mut header: BlockHeader) -> BlockHeader {
    for _ in 0..2_000_000 {
        if check_pow(&header) {
            return header;
        }
        header.nonce = header.nonce.wrapping_add(1);
    }
    panic!("test header did not meet its proof-of-work target");
}

#[tokio::test]
async fn test_p2p_gossip_and_peer_management() {
    let node1_net = NetworkService::new(10);
    let (tx1_to_2, mut rx2_from_1) = mpsc::unbounded_channel::<P2pMessage>();

    // Register bidirectional peer channel
    node1_net.register_peer("node2", tx1_to_2).expect("register peer");
    node1_net.peer_manager.update_peer("node2", 0, [0; 32]).expect("update peer");

    // 1. Broadcast Block payload from Node 1
    let dummy_block_bytes = vec![0xAA, 0xBB, 0xCC, 0xDD];
    node1_net.broadcast_block(dummy_block_bytes.clone());

    // Node 2 receives broadcast
    let received = rx2_from_1.recv().await.expect("receive message");
    match received {
        P2pMessage::BroadcastBlock { block_bytes } => {
            assert_eq!(block_bytes, dummy_block_bytes);
        }
        _ => panic!("Expected BroadcastBlock"),
    }

    // 2. Peer reward and misbehavior penalty
    node1_net.peer_manager.reward_peer("node2", REWARD_VALID_BLOCK);
    assert!(!node1_net.peer_manager.is_banned("node2"));

    // Malicious behavior penalty (e.g. invalid proof)
    node1_net.peer_manager.penalize_peer("node2", PENALTY_INVALID_STARK_PROOF);
    node1_net.peer_manager.penalize_peer("node2", PENALTY_INVALID_STARK_PROOF);

    assert!(node1_net.peer_manager.is_banned("node2"), "Peer must be banned after misbehavior");
    assert!(node1_net.send_to("node2", P2pMessage::new_hello("node1".into(), 1, [0; 32])).is_err());
}

#[test]
fn test_multi_miner_template_solving_and_coinbase() {
    let mut rng = rand::rng();
    let miner_kp = MayoKeyPair::generate(&mut rng).expect("miner key");
    let miner_addr = miner_kp.public_key.address();

    // Pure shielded coinbase reward note
    let coinbase_note = Note::new(miner_addr, 50_000_000_000, [0xAA; 32]);

    let template = BlockTemplate {
        height: 100,
        previous_hash: [0x55; 32],
        timestamp: 1700000000,
        target_bits: 0x207fffff, // Fast test target
        state_root: [0x12; 32],
        public_inputs: Vec::new(),
        aggregate_proof: vec![0xCC; 100],
        aggregate_proof_hash: *blake3::hash(&vec![0xCC; 100]).as_bytes(),
        coinbase_reward: 50_000_000_000,
        shielded_coinbase_note: coinbase_note,
    };

    // Miner solves PoW template
    let solved_block = template.mine_solution([0x12; 32], 1000, 50_000).expect("solution found");
    assert_eq!(solved_block.header.height, 100);
    assert!(check_pow(&solved_block.header));
    assert_eq!(solved_block.header.previous_hash, [0x55; 32]);
}

#[test]
fn test_difficulty_adjustment_and_mtp_time_guards() {
    let mut headers = Vec::new();

    // 1. Build initial window of 11 blocks with steady 10s intervals
    for i in 0..11 {
        headers.push(BlockHeader {
            previous_hash: headers.last().map(BlockHeader::hash).unwrap_or([0; 32]),
            height: i,
            timestamp: 1000 + i * TARGET_BLOCK_INTERVAL_SECS,
            state_root: [0; 32],
            transactions_count: 0,
            aggregate_proof_hash: [0; 32],
            coinbase_commitment: [0u8; 32],
            target_bits: INITIAL_TARGET_BITS,
            nonce: 0,
        }));
    }

    let mtp = calculate_median_time_past(&headers);
    assert_eq!(mtp, 1025);

    // Block with timestamp <= MTP must be rejected
    let stale_header = BlockHeader {
        previous_hash: [0; 32],
        height: 11,
        timestamp: 1025, // Equal to MTP is invalid
        state_root: [0; 32],
        transactions_count: 0,
        aggregate_proof_hash: [0; 32],
            coinbase_commitment: [0u8; 32],
        target_bits: INITIAL_TARGET_BITS,
        nonce: 0,
    };
    assert!(verify_timestamp_guards(&stale_header, &headers, 1110).is_err());

    // Block with future drift > 2 hours must be rejected
    let future_header = BlockHeader {
        previous_hash: [0; 32],
        height: 11,
        timestamp: 1110 + 7201, // > 2 hours in the future
        state_root: [0; 32],
        transactions_count: 0,
        aggregate_proof_hash: [0; 32],
            coinbase_commitment: [0u8; 32],
        target_bits: INITIAL_TARGET_BITS,
        nonce: 0,
    };
    assert!(verify_timestamp_guards(&future_header, &headers, 1110).is_err());

    // Valid header passes time guards
    let valid_header = BlockHeader {
        previous_hash: [0; 32],
        height: 11,
        timestamp: 1110,
        state_root: [0; 32],
        transactions_count: 0,
        aggregate_proof_hash: [0; 32],
            coinbase_commitment: [0u8; 32],
        target_bits: INITIAL_TARGET_BITS,
        nonce: 0,
    };
    assert!(verify_timestamp_guards(&valid_header, &headers, 1110).is_ok());

    // 2. Test DAA response when blocks come in 4x faster (hashrate surge)
    let mut fast_headers = Vec::new();
    for i in 0..11 {
        fast_headers.push(BlockHeader {
            previous_hash: fast_headers.last().map(BlockHeader::hash).unwrap_or([0; 32]),
            height: i,
            timestamp: 1000 + i * 2, // 2s intervals instead of 10s!
            state_root: [0; 32],
            transactions_count: 0,
            aggregate_proof_hash: [0; 32],
            coinbase_commitment: [0u8; 32],
            target_bits: INITIAL_TARGET_BITS,
            nonce: i,
        });
    }

    let next_bits = calculate_next_target_bits(&fast_headers);
    assert_ne!(next_bits, INITIAL_TARGET_BITS, "Difficulty must adjust when block time accelerates");
}

#[test]
fn test_fork_choice_longest_chain_reorg() {
    let mut branch_a = Vec::new();
    let mut branch_b = Vec::new();

    // Common ancestor (Block 0)
    let genesis = BlockHeader {
        previous_hash: [0; 32],
        height: 0,
        timestamp: 1000,
        state_root: [0; 32],
        transactions_count: 0,
        aggregate_proof_hash: [0; 32],
            coinbase_commitment: [0u8; 32],
        target_bits: INITIAL_TARGET_BITS,
        nonce: 0,
    };
    let genesis = mine_test_header(genesis);
    branch_a.push(genesis.clone());
    branch_b.push(genesis);

    // Branch A produces 2 blocks
    for i in 1..=2 {
        branch_a.push(mine_test_header(BlockHeader {
            previous_hash: branch_a.last().unwrap().hash(),
            height: i,
            timestamp: 1000 + i * 10,
            state_root: [(i as u8); 32],
            transactions_count: 0,
            aggregate_proof_hash: [0; 32],
            coinbase_commitment: [0u8; 32],
            target_bits: INITIAL_TARGET_BITS,
            nonce: 0,
        }));
    }

    // Branch B produces 4 blocks (competing miner network)
    for i in 1..=4 {
        branch_b.push(mine_test_header(BlockHeader {
            previous_hash: branch_b.last().unwrap().hash(),
            height: i,
            timestamp: 1000 + i * 10,
            state_root: [(i as u8).wrapping_add(10); 32],
            transactions_count: 0,
            aggregate_proof_hash: [0; 32],
            coinbase_commitment: [0u8; 32],
            target_bits: INITIAL_TARGET_BITS,
            nonce: 0,
        }));
    }

    // Branch B is heavier (4 blocks vs 2 blocks)
    assert!(ForkChoiceSelector::is_heavier(&branch_a, &branch_b));
    assert!(!ForkChoiceSelector::is_heavier(&branch_b, &branch_a));

    let fork_point = ForkChoiceSelector::find_fork_point(&branch_a, &branch_b);
    assert_eq!(fork_point, Some(0), "Fork diverged right after genesis");
}

