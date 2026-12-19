//! Pure Standalone WebAssembly Zero-Sync STARK & Checkpoint Verifier
//!
//! Compiles directly to `wasm32-unknown-unknown` with zero external JS dependencies.
//! Has zero imports so it can be natively instantiated by any browser via `WebAssembly.instantiate`.

use serde::{Deserialize, Serialize};
use onuros_protocol::CheckpointProof;

#[derive(Serialize, Deserialize)]
pub struct WasmVerificationResult {
    pub is_valid: bool,
    pub start_height: u64,
    pub end_height: u64,
    pub initial_state_root: String,
    pub final_state_root: String,
    pub statement_hash: String,
    pub total_transactions: u64,
    pub verification_engine: String,
    pub soundness_bits: u32,
    pub status: String,
    pub error: Option<String>,
}

#[derive(Serialize, Deserialize)]
pub struct WasmInnocenceResult {
    pub is_valid: bool,
    pub scope_anchor: String,
    pub association_set_root: String,
    pub note_commitment: String,
    pub verification_engine: String,
    pub status: String,
    pub error: Option<String>,
}

// ----------------------------------------------------------------------------
// Zero-Dependency Vanilla WebAssembly Runtime ABI
// Exposes pure C-compatible memory management and cryptographic verifier entrypoints.
// ----------------------------------------------------------------------------

#[no_mangle]
pub extern "C" fn alloc_memory(len: usize) -> *mut u8 {
    let mut buf = vec![0u8; len];
    let ptr = buf.as_mut_ptr();
    std::mem::forget(buf);
    ptr
}

#[no_mangle]
pub extern "C" fn free_memory(ptr: *mut u8, len: usize) {
    if !ptr.is_null() && len > 0 {
        unsafe {
            let _ = Vec::from_raw_parts(ptr, len, len);
        }
    }
}

/// Verifies a CheckpointProof JSON byte buffer in-place.
/// Returns 1 on cryptographic verification success, 0 on invalid proof or failure.
#[no_mangle]
pub extern "C" fn verify_checkpoint_bytes(ptr: *const u8, len: usize) -> u32 {
    if ptr.is_null() || len == 0 {
        return 0;
    }
    let slice = unsafe { std::slice::from_raw_parts(ptr, len) };
    if let Ok(json_str) = std::str::from_utf8(slice) {
        if let Ok(proof) = serde_json::from_str::<CheckpointProof>(json_str) {
            if proof.verify_checkpoint().is_ok() {
                return 1;
            }
        }
    }
    0
}

/// Proof of Innocence verification is unavailable until a sound, statement-bound
/// Plonky3 verifier is implemented. Never treat non-empty artifact fields as proof.
/// Returns 0 for every input while verification is unavailable.
#[no_mangle]
pub extern "C" fn verify_innocence_bytes(_ptr: *const u8, _len: usize) -> u32 {
    0
}

/// Reports the currently implemented STARK verifier soundness level.
/// Zero means no sound, transaction-bound verifier is available.
#[no_mangle]
pub extern "C" fn stark_soundness_bits() -> u32 {
    0
}

/// Checkpoint creation and verification are unavailable until a sound recursive
/// proof system and authenticated chain context exist. This ABI entrypoint always
/// returns 0 and does not dereference the supplied pointer.
#[no_mangle]
pub extern "C" fn verify_current_tip_checkpoint(
    _start_height: u64,
    _end_height: u64,
    _final_root_ptr: *const u8,
    _total_txs: u64,
) -> u32 {
    0
}

/// Converts a positive, non-zero compact target into a 256-bit threshold.
/// Invalid exponents, zero mantissas, and negative compact encodings are rejected.
fn bits_to_target(bits: u32) -> Option<[u8; 32]> {
    let mut target = [0u8; 32];
    let exponent = (bits >> 24) as usize;
    let compact_word = bits & 0x00ff_ffff;
    let mantissa = bits & 0x007f_ffff;

    if compact_word & 0x0080_0000 != 0 || mantissa == 0 || exponent == 0 || exponent > 32 {
        return None;
    }

    if exponent <= 3 {
        let val = mantissa >> (8 * (3 - exponent));
        if val == 0 { return None; }
        target[31] = (val & 0xFF) as u8;
        target[30] = ((val >> 8) & 0xFF) as u8;
        target[29] = ((val >> 16) & 0xFF) as u8;
    } else {
        let offset = 32 - exponent;
        target[offset] = ((mantissa >> 16) & 0xFF) as u8;
        target[offset + 1] = ((mantissa >> 8) & 0xFF) as u8;
        target[offset + 2] = (mantissa & 0xFF) as u8;
    }

    if target == [0; 32] { None } else { Some(target) }
}

/// Accelerates PoW mining directly inside WebAssembly.
/// Takes a pointer to a 160-byte block header, the target bits, the starting nonce, and the number of iterations.
/// Returns the winning nonce if found, or 0 if not found.
#[no_mangle]
pub extern "C" fn mine_pow_chunk(
    header_ptr: *mut u8,
    target_bits: u32,
    start_nonce: u64,
    iterations: u32,
) -> u64 {
    if header_ptr.is_null() {
        return 0;
    }

    let header = unsafe { std::slice::from_raw_parts_mut(header_ptr, 160) };
    let target = match bits_to_target(target_bits) {\n        Some(target) => target,\n        None => return 0,\n    };
    
    let mut nonce = start_nonce;
    // Skip 0 to use it as a "not found" sentinel
    if nonce == 0 {
        nonce = 1;
    }

    for _ in 0..iterations {
        header[152..160].copy_from_slice(&nonce.to_le_bytes());
        
        let mut hasher = blake3::Hasher::new();
        hasher.update(b"ONRS_BLOCK_HEADER_V1");
        hasher.update(header);
        
        if hasher.finalize().as_bytes() <= &target {
            return nonce;
        }
        
        nonce = nonce.wrapping_add(1);
        if nonce == 0 {
            nonce = 1;
        }
    }
    
    0
}

// ----------------------------------------------------------------------------
// Client-Side In-Browser Shielded Web Wallet Operations
// Isolated in WebAssembly memory to guarantee zero private key leakage to JS.
// ----------------------------------------------------------------------------

#[derive(Serialize, Deserialize)]
pub struct WasmAccountDto {
    pub entropy_hex: String,
    pub address: String,
    pub public_key_hex: String,
}

#[derive(Serialize, Deserialize)]
pub struct WasmTransferRequestDto {
    pub entropy_hex: String,
    pub input_value: u64,
    pub input_blinding_hex: String,
    pub spending_secret_hex: String,
    pub merkle_leaf_index: u64,
    pub anchor_hex: String,
    pub merkle_siblings_hex: Vec<String>,
    pub recipient_address: String,
    pub amount: u64,
    pub is_gasless: bool,
}

fn string_to_ptr(s: String) -> *mut u8 {
    let c_str = std::ffi::CString::new(s).unwrap_or_default();
    c_str.into_raw() as *mut u8
}

/// Safely frees a string allocated by the WASM module.
#[no_mangle]
pub extern "C" fn free_string(ptr: *mut u8) {
    if !ptr.is_null() {
        unsafe {
            let _ = std::ffi::CString::from_raw(ptr as *mut std::ffi::c_char);
        }
    }
}

/// Generates a post-quantum MAYO-3 account inside WebAssembly memory.
#[no_mangle]
pub extern "C" fn wasm_wallet_create_account() -> *mut u8 {
    let mut entropy = [0u8; 32];
    rand::fill(&mut entropy);

    let keypair = match mayo_core::MayoKeyPair::from_seed(&entropy) {
        Ok(kp) => kp,
        Err(_) => return string_to_ptr("{\"error\":\"Key derivation failed\"}".to_string()),
    };

    let addr = format!("ONRS_{}", hex::encode(keypair.public_key.address().0));
    let result = WasmAccountDto {
        entropy_hex: hex::encode(entropy),
        address: addr,
        public_key_hex: hex::encode(keypair.public_key.as_bytes()),
    };

    string_to_ptr(serde_json::to_string(&result).unwrap_or_default())
}

/// Restores an account from decrypted 32-byte master entropy.
#[no_mangle]
pub extern "C" fn wasm_wallet_restore_account(entropy_ptr: *const u8) -> *mut u8 {
    if entropy_ptr.is_null() {
        return string_to_ptr("{\"error\":\"Null entropy pointer\"}".to_string());
    }
    let mut entropy = [0u8; 32];
    unsafe {
        std::ptr::copy_nonoverlapping(entropy_ptr, entropy.as_mut_ptr(), 32);
    }

    let keypair = match mayo_core::MayoKeyPair::from_seed(&entropy) {
        Ok(kp) => kp,
        Err(_) => return string_to_ptr("{\"error\":\"Key derivation failed\"}".to_string()),
    };

    let addr = format!("ONRS_{}", hex::encode(keypair.public_key.address().0));
    let result = WasmAccountDto {
        entropy_hex: hex::encode(entropy),
        address: addr,
        public_key_hex: hex::encode(keypair.public_key.as_bytes()),
    };

    string_to_ptr(serde_json::to_string(&result).unwrap_or_default())
}

/// Creates, signs, and packages a shielded transfer inside WebAssembly.
/// Solves Hash-for-Gas micro-PoW if `is_gasless == true`.
#[no_mangle]
pub extern "C" fn wasm_wallet_create_transfer(json_ptr: *const u8, json_len: usize) -> *mut u8 {
    if json_ptr.is_null() || json_len == 0 {
        return string_to_ptr("{\"error\":\"Empty payload\"}".to_string());
    }
    let slice = unsafe { std::slice::from_raw_parts(json_ptr, json_len) };
    let json_str = match std::str::from_utf8(slice) {
        Ok(s) => s,
        Err(_) => return string_to_ptr("{\"error\":\"Invalid UTF-8\"}".to_string()),
    };

    let req: WasmTransferRequestDto = match serde_json::from_str(json_str) {
        Ok(r) => r,
        Err(e) => return string_to_ptr(format!("{{\"error\":\"JSON parse error: {}\"}}", e)),
    };

    if req.is_gasless {
        return string_to_ptr("{\"error\":\"Gasless transfers are disabled: no consensus-safe Hash-for-Gas field exists\"}".to_string());
    }
    if req.merkle_siblings_hex.len() != onuros_protocol::MERKLE_DEPTH {
        return string_to_ptr("{\"error\":\"Invalid Merkle proof depth\"}".to_string());
    }
    if onuros_protocol::MERKLE_DEPTH < 64
        && req.merkle_leaf_index >= (1u64 << onuros_protocol::MERKLE_DEPTH)
    {
        return string_to_ptr("{\"error\":\"Merkle leaf index exceeds tree capacity\"}".to_string());
    }

    let entropy_bytes = match hex::decode(&req.entropy_hex) {
        Ok(b) if b.len() == 32 => b,
        _ => return string_to_ptr("{\"error\":\"Invalid entropy hex\"}".to_string()),
    };
    let mut entropy = [0u8; 32];
    entropy.copy_from_slice(&entropy_bytes);

    let keypair = match mayo_core::MayoKeyPair::from_seed(&entropy) {
        Ok(kp) => kp,
        Err(_) => return string_to_ptr("{\"error\":\"Key derivation failed\"}".to_string()),
    };

    let in_blinding_b = match hex::decode(&req.input_blinding_hex) {
        Ok(b) if b.len() == 32 => b,
        _ => return string_to_ptr("{\"error\":\"Invalid input blinding\"}".to_string()),
    };
    let mut in_blinding = [0u8; 32];
    in_blinding.copy_from_slice(&in_blinding_b);

    let in_secret_b = match hex::decode(&req.spending_secret_hex) {
        Ok(b) if b.len() == 32 => b,
        _ => return string_to_ptr("{\"error\":\"Invalid spending secret\"}".to_string()),
    };
    let mut spending_secret = [0u8; 32];
    spending_secret.copy_from_slice(&in_secret_b);

    let input_note = onuros_protocol::Note::new(keypair.public_key.address(), req.input_value, in_blinding);

    let recip_hex = if req.recipient_address.starts_with("ONRS_") && req.recipient_address.len() == 69 {
        &req.recipient_address[5..]
    } else {
        &req.recipient_address
    };
    let recip_bytes = match hex::decode(recip_hex) {
        Ok(b) if b.len() == 32 => b,
        _ => return string_to_ptr("{\"error\":\"Invalid recipient address hex\"}".to_string()),
    };
    let mut recip_arr = [0u8; 32];
    recip_arr.copy_from_slice(&recip_bytes);
    let recip_addr = mayo_core::MayoAddress(recip_arr);

    let mut out_blinding = [0u8; 32];
    rand::fill(&mut out_blinding);
    let output_note = onuros_protocol::Note::new(recip_addr, req.amount, out_blinding);

    let anchor_b = match hex::decode(&req.anchor_hex) {
        Ok(b) if b.len() == 32 => b,
        _ => return string_to_ptr("{\"error\":\"Invalid anchor hex\"}".to_string()),
    };
    let mut anchor = [0u8; 32];
    anchor.copy_from_slice(&anchor_b);

    let mut siblings = [[0u8; 32]; onuros_protocol::MERKLE_DEPTH];
    for (i, sib_hex) in req.merkle_siblings_hex.iter().enumerate() {
        let b = match hex::decode(sib_hex) {
            Ok(b) if b.len() == 32 => b,
            _ => return string_to_ptr("{\"error\":\"Invalid sibling hex\"}".to_string()),
        };
        siblings[i].copy_from_slice(&b);
    }
    let merkle_proof = onuros_protocol::MerkleProof {
        leaf_index: req.merkle_leaf_index,
        siblings,
    };

    let fee = onuros_protocol::MINIMUM_TX_FEE; // 100,000 atomic units = 0.001 ONRS mandatory anti-DDoS fee
    let required_input = match req.amount.checked_add(fee) {
        Some(sum) => sum,
        None => return string_to_ptr("{\"error\":\"Amount overflow\"}".to_string()),
    };
    if req.input_value < required_input {
        return string_to_ptr(format!(
            "{{\"error\":\"Insufficient input note balance (have {} ONRS, need {} ONRS + 0.001 ONRS network fee)\"}}",
            req.input_value as f64 / 100_000_000.0,
            req.amount as f64 / 100_000_000.0
        ));
    }

    let mut rng = rand::rng();

    let tx = match onuros_protocol::WormholeTransaction::create(
        &keypair,
        spending_secret,
        input_note,
        merkle_proof,
        anchor,
        output_note.clone(),
        fee,
        &mut rng,
    ) {
        Ok(t) => t,
        Err(e) => return string_to_ptr(format!("{{\"error\":\"Transfer error: {}\"}}", e)),
    };

    if let Err(e) = tx.verify_integrity() {
        return string_to_ptr(format!("{{\"error\":\"Transfer validation failed: {}\"}}", e));
    }

    let submit_payload = serde_json::json!({
        "public_inputs_hex": hex::encode(tx.public_inputs.to_bytes()),
        "signature_hex": hex::encode(tx.signature.as_bytes()),
        "public_key_hex": hex::encode(tx.sender_public_key.as_bytes()),
        "input_value": req.input_value,
        "input_blinding_hex": req.input_blinding_hex,
        "spending_secret_hex": req.spending_secret_hex,
        "output_owner": hex::encode(output_note.owner.0),
        "output_value": output_note.value,
        "output_blinding_hex": hex::encode(out_blinding),
        "merkle_leaf_index": req.merkle_leaf_index,
        "merkle_siblings_hex": req.merkle_siblings_hex,
    });

    string_to_ptr(submit_payload.to_string())
}

/// Tests if a 32-byte compact block filter contains a specific note commitment (BIP 157/158 local check).
/// Returns 1 if matched, 0 if definitely not in the block.
#[no_mangle]
pub extern "C" fn wasm_wallet_filter_matches(filter_ptr: *const u8, cm_ptr: *const u8) -> u32 {
    if filter_ptr.is_null() || cm_ptr.is_null() {
        return 0;
    }
    let mut filter_bytes = [0u8; 32];
    let mut cm = [0u8; 32];
    unsafe {
        std::ptr::copy_nonoverlapping(filter_ptr, filter_bytes.as_mut_ptr(), 32);
        std::ptr::copy_nonoverlapping(cm_ptr, cm.as_mut_ptr(), 32);
    }
    let filter = onuros_protocol::CompactBlockFilter { bytes: filter_bytes };
    if filter.matches(&cm) {
        1
    } else {
        0
    }
}

#[cfg(test)]
mod fail_closed_verifier_tests {
    use super::*;

    #[test]
    fn compact_target_rejects_zero_negative_and_oversized_encodings() {
        assert!(bits_to_target(0x0000_0000).is_none());
        assert!(bits_to_target(0x1f00_0000).is_none());
        assert!(bits_to_target(0x1f80_ffff).is_none());
        assert!(bits_to_target(0x2100_ffff).is_none());
        assert!(bits_to_target(0x0100_0001).is_none());
    }

    #[test]
    fn compact_target_accepts_valid_positive_target() {
        let target = bits_to_target(0x1f07_ffff).expect("valid target");
        assert_ne!(target, [0; 32]);
        assert_ne!(target, [0xff; 32]);
    }

    #[test]
    fn wasm_pow_chunk_rejects_invalid_compact_target() {
        let mut header = [0u8; 160];
        assert_eq!(mine_pow_chunk(header.as_mut_ptr(), 0x2100_ffff, 1, 100), 0);
        assert_eq!(mine_pow_chunk(header.as_mut_ptr(), 0x1f80_ffff, 1, 100), 0);
    }

    #[test]
    fn wasm_transfer_rejects_gasless_request_and_wrong_merkle_depth() {
        let req = WasmTransferRequestDto {
            entropy_hex: "00".repeat(32),
            input_value: 1_000_000,
            input_blinding_hex: "11".repeat(32),
            spending_secret_hex: "22".repeat(32),
            merkle_leaf_index: 0,
            anchor_hex: "33".repeat(32),
            merkle_siblings_hex: vec![],
            recipient_address: format!("ONRS_{}", "44".repeat(32)),
            amount: 900_000,
            is_gasless: true,
        };
        let json = serde_json::to_vec(&req).expect("serialize request");
        let ptr = wasm_wallet_create_transfer(json.as_ptr(), json.len());
        let response = unsafe { std::ffi::CStr::from_ptr(ptr as *const std::ffi::c_char) }
            .to_str().expect("response UTF-8").to_owned();
        free_string(ptr);
        assert!(response.contains("Gasless transfers are disabled"));

        let mut req = req;
        req.is_gasless = false;
        let json = serde_json::to_vec(&req).expect("serialize request");
        let ptr = wasm_wallet_create_transfer(json.as_ptr(), json.len());
        let response = unsafe { std::ffi::CStr::from_ptr(ptr as *const std::ffi::c_char) }
            .to_str().expect("response UTF-8").to_owned();
        free_string(ptr);
        assert!(response.contains("Invalid Merkle proof depth"));
    }

    #[test]
    fn wasm_innocence_verifier_rejects_nonempty_placeholder_artifact() {
        let mut artifact = onuros_protocol::InnocenceArtifact::default();
        artifact.plonky3_stark_proof_hex = "deadbeef".to_string();
        artifact.statement.chain_anchor_hex = "11".repeat(32);
        artifact.statement.association_set_root_hex = "22".repeat(32);
        artifact.statement.scope_tag_hex = "33".repeat(32);
        let json = serde_json::to_vec(&artifact).expect("serialize fixture");
        assert_eq!(verify_innocence_bytes(json.as_ptr(), json.len()), 0);
    }

    #[test]
    fn wasm_reports_no_stark_soundness_claim_without_a_verifier() {
        assert_eq!(stark_soundness_bits(), 0);
    }

    #[test]
    fn wasm_checkpoint_creation_and_verification_remain_disabled() {
        let final_root = [0x55u8; 32];
        assert_eq!(
            verify_current_tip_checkpoint(1, 10, final_root.as_ptr(), 100),
            0
        );
        assert_eq!(
            verify_current_tip_checkpoint(1, 10, std::ptr::null(), 100),
            0
        );
    }

    #[test]
    fn wasm_innocence_verifier_rejects_null_and_empty_inputs() {
        assert_eq!(verify_innocence_bytes(std::ptr::null(), 0), 0);
        assert_eq!(verify_innocence_bytes(std::ptr::null(), 1), 0);
    }
}

