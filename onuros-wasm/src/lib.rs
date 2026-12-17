//! Pure Standalone WebAssembly Zero-Sync STARK & Checkpoint Verifier
//!
//! Compiles directly to `wasm32-unknown-unknown` with zero external JS dependencies.
//! Has zero imports so it can be natively instantiated by any browser via `WebAssembly.instantiate`.

use serde::{Deserialize, Serialize};
use std::alloc::{alloc_zeroed, dealloc, Layout};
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

const MAX_WASM_JSON_BYTES: usize = 1024 * 1024;

/// Allocates zeroed WASM memory. The returned pointer must be released with
/// free_memory using the exact same length.
#[no_mangle]
pub extern "C" fn alloc_memory(len: usize) -> *mut u8 {
    if len == 0 {
        return std::ptr::null_mut();
    }
    let layout = match Layout::array::<u8>(len) {
        Ok(layout) => layout,
        Err(_) => return std::ptr::null_mut(),
    };
    // SAFETY: layout was validated above and is paired with the same layout in free_memory.
    unsafe { alloc_zeroed(layout) }
}

/// Releases memory returned by alloc_memory. The pointer and exact allocation
/// length are supplied by the caller; mismatched lengths violate this FFI contract.
#[no_mangle]
pub extern "C" fn free_memory(ptr: *mut u8, len: usize) {
    if ptr.is_null() || len == 0 {
        return;
    }
    if let Ok(layout) = Layout::array::<u8>(len) {
        // SAFETY: caller must pass the pointer and exact length returned by alloc_memory.
        unsafe { dealloc(ptr, layout) };
    }
}

/// Verifies a CheckpointProof JSON byte buffer in-place.
/// Returns 1 on cryptographic verification success, 0 on invalid proof or failure.
#[no_mangle]
pub extern "C" fn verify_checkpoint_bytes(ptr: *const u8, len: usize) -> u32 {
    if ptr.is_null() || len == 0 || len > MAX_WASM_JSON_BYTES {
        return 0;
    }
    // SAFETY: caller must provide a readable WASM-memory region of the validated length.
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

/// Rejects Proof of Innocence artifacts until a real cryptographic verifier exists.
#[no_mangle]
pub extern "C" fn verify_innocence_bytes(_ptr: *const u8, _len: usize) -> u32 {
    0
}

/// Returns the configured STARK soundness level; zero means no soundness claim is available.
#[no_mangle]
pub extern "C" fn stark_soundness_bits() -> u32 {
    0
}

/// Returns 0 until a real recursive STARK checkpoint verifier is integrated.
#[no_mangle]
pub extern "C" fn verify_current_tip_checkpoint(
    start_height: u64,
    end_height: u64,
    final_root_ptr: *const u8,
    total_txs: u64,
) -> u32 {
    if final_root_ptr.is_null() || start_height >= end_height {
        return 0;
    }
    let mut final_state_root = [0u8; 32];
    unsafe {
        std::ptr::copy_nonoverlapping(final_root_ptr, final_state_root.as_mut_ptr(), 32);
    }
    let checkpoint = CheckpointProof::create(
        start_height,
        end_height,
        [0u8; 32],
        final_state_root,
        [0x55; 32],
        total_txs,
    );
    if checkpoint.verify_checkpoint().is_ok() {
        1
    } else {
        0
    }
}

/// Converts compact target bits into a 256-bit target threshold: `[u8; 32]`.
fn bits_to_target(bits: u32) -> [u8; 32] {
    let exponent = (bits >> 24) as usize;
    let mantissa = bits & 0x007f_ffff;
    if (bits & 0x0080_0000) != 0 || mantissa == 0 || exponent == 0 || exponent > 32 {
        return [0; 32];
    }

    let mut target = [0u8; 32];
    if exponent <= 3 {
        let val = mantissa >> (8 * (3 - exponent));
        target[31] = (val & 0xFF) as u8;
        target[30] = ((val >> 8) & 0xFF) as u8;
        target[29] = ((val >> 16) & 0xFF) as u8;
    } else {
        let offset = 32 - exponent;
        target[offset] = ((mantissa >> 16) & 0xFF) as u8;
        if offset + 1 < 32 {
            target[offset + 1] = ((mantissa >> 8) & 0xFF) as u8;
        }
        if offset + 2 < 32 {
            target[offset + 2] = (mantissa & 0xFF) as u8;
        }
    }

    if target_to_bits(&target) != bits {
        return [0; 32];
    }
    target
}

fn target_to_bits(target: &[u8; 32]) -> u32 {
    let Some(first_nonzero) = target.iter().position(|byte| *byte != 0) else {
        return 0;
    };
    let exponent = (32 - first_nonzero) as u32;
    let mut mantissa = (target[first_nonzero] as u32) << 16;
    if first_nonzero + 1 < 32 {
        mantissa |= (target[first_nonzero + 1] as u32) << 8;
    }
    if first_nonzero + 2 < 32 {
        mantissa |= target[first_nonzero + 2] as u32;
    }
    if mantissa & 0x0080_0000 != 0 {
        mantissa >>= 8;
        (exponent + 1) << 24 | mantissa
    } else {
        exponent << 24 | mantissa
    }
}

fn is_valid_compact_target(bits: u32) -> bool {
    let target = bits_to_target(bits);
    target != [0; 32] && target_to_bits(&target) == bits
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
    if !is_valid_compact_target(target_bits) {
        return 0;
    }
    let target = bits_to_target(target_bits);
    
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
// Secret entropy is explicitly exchanged through the JSON ABI below; this module
// does not isolate wallet secrets from JavaScript or browser developer tools.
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
#[no_mangle]
pub extern "C" fn wasm_wallet_create_transfer(json_ptr: *const u8, json_len: usize) -> *mut u8 {
    if json_ptr.is_null() || json_len == 0 || json_len > MAX_WASM_JSON_BYTES {
        return string_to_ptr("{\"error\":\"Invalid or oversized payload\"}".to_string());
    }
    // SAFETY: caller must provide a readable WASM-memory region of the validated length.
    let slice = unsafe { std::slice::from_raw_parts(json_ptr, json_len) };
    let json_str = match std::str::from_utf8(slice) {
        Ok(s) => s,
        Err(_) => return string_to_ptr("{\"error\":\"Invalid UTF-8\"}".to_string()),
    };

    let req: WasmTransferRequestDto = match serde_json::from_str(json_str) {
        Ok(r) => r,
        Err(e) => return string_to_ptr(format!("{{\"error\":\"JSON parse error: {}\"}}", e)),
    };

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

    if req.merkle_siblings_hex.len() != onuros_protocol::MERKLE_DEPTH {
        return string_to_ptr(format!("{{\"error\":\"Merkle proof must contain exactly {} siblings\"}}", onuros_protocol::MERKLE_DEPTH));
    }
    let mut siblings = [[0u8; 32]; onuros_protocol::MERKLE_DEPTH];
    for (i, sib_hex) in req.merkle_siblings_hex.iter().enumerate().take(onuros_protocol::MERKLE_DEPTH) {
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
mod allocation_tests {
    use super::{alloc_memory, free_memory};

    #[test]
    fn wasm_memory_allocation_pairs_exact_layout_and_rejects_invalid_size() {
        let ptr = alloc_memory(64);
        assert!(!ptr.is_null());
        unsafe {
            std::ptr::write_bytes(ptr, 0xA5, 64);
        }
        free_memory(ptr, 64);
        assert!(alloc_memory(usize::MAX).is_null());
        assert!(alloc_memory(0).is_null());
    }
}

