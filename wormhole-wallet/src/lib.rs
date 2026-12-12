//! Wormhole Post-Quantum Shielded CLI Wallet Core

pub mod account;
pub mod innocence;
pub mod multi_transfer;
pub mod receipt;
pub mod sync;
pub mod transfer;
pub mod vault;

pub use account::{IncomingViewingKey, OutgoingViewingKey, WalletAccount, WatchOnlyAccount};
pub use innocence::{
    export_artifact_to_json, generate_innocence_proof, import_artifact_from_json,
    verify_innocence_proof, INNOCENCE_PROOF_MAGIC,
};
pub use multi_transfer::{build_tiered_transfer, select_coins};
pub use receipt::PaymentReceipt;
pub use sync::{TrackedNote, WalletState};
pub use transfer::{create_gasless_transfer, create_transfer};
pub use vault::{EncryptedVault, MasterSeed, VaultError};

#[cfg(test)]
mod tests {
    use super::*;
    use mayo_core::MayoKeyPair;
    use wormhole_node::{Block, BlockHeader};
    use wormhole_protocol::{Note, WormholePublicInputs};
    use wormhole_storage::WormholeStore;

    #[test]
    fn test_end_to_end_wallet_flow() {
        let mut rng = rand::rng();
        let store = WormholeStore::open_ephemeral().expect("store");

        // 1. User initializes wallet with master seed & password
        let master_seed = MasterSeed::generate(&mut rng);
        let password = "CorrectHorseBatteryStaple2026!";
        let vault = EncryptedVault::encrypt(&master_seed, password, &mut rng).expect("encrypt");

        // 2. Unlock account
        let unlocked_seed = vault.decrypt(password).expect("decrypt");
        let account = WalletAccount::from_seed(unlocked_seed).expect("account");
        let my_address = account.address();

        // 3. Simulate an initial block depositing 1,000,000 ONRS to user's address
        let spending_secret = account.derive_spending_secret(0);
        let blinding = account.derive_blinding(0);
        let initial_note = Note::new(my_address, 1_000_000, blinding);
        let initial_cm = initial_note.commitment();

        let initial_pi = WormholePublicInputs {
            anchor: store.get_state_root().unwrap(),
            nullifier: [0xFA; 32],
            output_commitment: initial_cm,
            fee: 0,
            flags: 0,
        };

        let genesis_block = Block {
            header: BlockHeader {
                previous_hash: [0u8; 32],
                height: 1,
                timestamp: 1700000000,
                state_root: [0u8; 32],
                transactions_count: 1,
                aggregate_proof_hash: [0x01; 32],
                coinbase_commitment: [0u8; 32],
                target_bits: 0x1f07ffff,
                nonce: 0,
            },
            public_inputs: vec![initial_pi],
            aggregate_proof: vec![0xFF; 100],
        };
        store.commit_block(&genesis_block).expect("commit genesis");

        // 4. Track note in wallet and sync
        let mut wallet_state = WalletState::new();
        wallet_state.add_note(TrackedNote::new(1_000_000, blinding, spending_secret, 0));

        let balance = wallet_state.sync_with_store(&store, my_address).expect("sync");
        assert_eq!(balance, 1_000_000);

        // 5. Send 900,000 ONRS to Alice (with 100,000 minimum fee)
        let alice_kp = MayoKeyPair::generate(&mut rng).expect("alice keypair");
        let alice_address = alice_kp.public_key.address();

        let fee = wormhole_protocol::MINIMUM_TX_FEE;
        let tx = create_transfer(
            &account,
            &wallet_state,
            &store,
            alice_address,
            900_000,
            fee,
            &mut rng,
        )
        .expect("create transfer");

        // 6. Verify created transaction
        assert_eq!(tx.public_inputs.fee, fee);
        assert_eq!(tx.output_note.value, 900_000);
        assert_eq!(tx.output_note.owner, alice_address);
        assert!(tx.verify_integrity().is_ok());

        // 7. Commit transaction in Block 2 and re-sync wallet
        let block_2 = Block {
            header: BlockHeader {
                previous_hash: store.get_chain_tip().unwrap().unwrap().1,
                height: 2,
                timestamp: 1700000010,
                state_root: [0u8; 32],
                transactions_count: 1,
                aggregate_proof_hash: [0x02; 32],
                coinbase_commitment: [0u8; 32],
                target_bits: 0x1f07ffff,
                nonce: 0,
            },
            public_inputs: vec![tx.public_inputs],
            aggregate_proof: vec![0xEE; 100],
        };
        store.commit_block(&block_2).expect("commit block 2");

        let updated_balance = wallet_state.sync_with_store(&store, my_address).expect("resync");
        assert_eq!(updated_balance, 0, "Initial note must now be marked spent!");
    }

    #[test]
    fn test_gasless_hash_for_gas_wallet_flow() {
        let mut rng = rand::rng();
        let store = WormholeStore::open_ephemeral().expect("ephemeral store");

        let master_seed = MasterSeed::generate(&mut rng);
        let account = WalletAccount::from_seed(master_seed).expect("account");
        let my_address = account.address();

        let initial_note = Note::new(my_address, 500_000, [0x12; 32]);
        let genesis_block = Block {
            header: BlockHeader {
                previous_hash: [0u8; 32],
                height: 1,
                timestamp: 1700000000,
                state_root: [0u8; 32],
                transactions_count: 1,
                aggregate_proof_hash: [0x01; 32],
                coinbase_commitment: [0u8; 32],
                target_bits: 0x1f07ffff,
                nonce: 0,
            },
            public_inputs: vec![WormholePublicInputs {
                anchor: [0u8; 32],
                nullifier: [0x99; 32],
                output_commitment: initial_note.commitment(),
                fee: 0,
                flags: 0,
            }],
            aggregate_proof: vec![0xFF; 100],
        };
        store.commit_block(&genesis_block).expect("commit genesis");

        let mut wallet_state = WalletState::new();
        wallet_state.add_note(TrackedNote::new(500_000, [0x12; 32], [0x34; 32], 0));

        let bob_kp = MayoKeyPair::generate(&mut rng).expect("bob keypair");
        let bob_address = bob_kp.public_key.address();

        // Create transfer paying mandatory network anti-spam fee
        let tx = create_gasless_transfer(
            &account,
            &wallet_state,
            &store,
            bob_address,
            400_000,
            &mut rng,
        )
        .expect("create transfer");

        assert_eq!(tx.public_inputs.fee, wormhole_protocol::MINIMUM_TX_FEE);
        assert_eq!(tx.output_note.value, 400_000); // 100,000 fee deducted
        assert!(tx.verify_integrity().is_ok());
    }
}
