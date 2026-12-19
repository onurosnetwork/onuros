//! Pure Standalone WebAssembly Zero-Sync STARK & Checkpoint Verifier
//!
//! Compiles directly to `wasm32-unknown-unknown` with zero external JS dependencies.
//! Has zero imports so it can be natively instantiated by any browser via `WebAssembly.instantiate`.

use serde::{Deserialize, Serialize};
use std::alloc::{alloc_zeroed, dealloc, Layout};
use zeroize::Zeroize;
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

/// Releases memory returned by alloc_memory.
///
/// # Safety
/// `ptr` must be null or the live pointer returned by `alloc_memory`, and `len` must be the exact length used for that allocation. The pointer and exact allocation
/// length are supplied by the caller; mismatched lengths violate this FFI contract.
#[no_mangle]
pub unsafe extern "C" fn free_memory(ptr: *mut u8, len: usize) {
    if ptr.is_null() || len == 0 {
        return;
    }
    if let Ok(layout) = Layout::array::<u8>(len) {
        // SAFETY: caller must pass the pointer and exact length returned by alloc_memory.
        unsafe {
            std::ptr::write_bytes(ptr, 0, len);
            dealloc(ptr, layout);
        }
    }
}

/// Verifies a CheckpointProof JSON byte buffer in-place.
///
/// # Safety
/// If `ptr` is non-null, it must point to `len` readable bytes in the current WASM memory.
/// Returns 1 on cryptographic verification success, 0 on invalid proof or failure.
#[no_mangle]
pub unsafe extern "C" fn verify_checkpoint_bytes(ptr: *const u8, len: usize) -> u32 {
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
    _start_height: u64,
    _end_height: u64,
    _final_root_ptr: *const u8,
    _total_txs: u64,
) -> u32 {
    // Fail closed without touching caller memory. A real implementation must
    // parse and cryptographically verify a supplied recursive proof; this ABI
    // stub must not dereference an arbitrary pointer before returning failure.
    0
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
///
/// # Safety
/// If `header_ptr` is non-null, it must point to at least 160 writable bytes in the current WASM memory.
/// Takes a pointer to a 160-byte block header, the target bits, the starting nonce, and the number of iterations.
/// Returns the winning nonce if found, or 0 if not found.
#[no_mangle]
pub unsafe extern "C" fn mine_pow_chunk(
    header_ptr: *mut u8,
    target_bits: u32,
    start_nonce: u64,
    iterations: u32,
) -> u64 {
    if header_ptr.is_null() {
        return 0;
    }

    // SAFETY: caller must provide a writable WASM-memory region of at least 160 bytes.
    let header = unsafe { std::slice::from_raw_parts_mut(header_ptr, 160) };
    if !is_valid_compact_target(target_bits) {
        return 0;
    }
    let header_target_bits = u32::from_le_bytes([
        header[148], header[149], header[150], header[151],
    ]);
    if header_target_bits != target_bits {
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
        
        // Never wrap within one work chunk: doing so would repeat nonce 1
        // and waste work (or duplicate a nonce already tested by this call).
        let Some(next_nonce) = nonce.checked_add(1) else {
            break;
        };
        nonce = next_nonce;
    }
    
    0
}

// ----------------------------------------------------------------------------
// Client-Side In-Browser Shielded Web Wallet Operations
// Secret entropy is explicitly exchanged through the JSON ABI below; this module
// does not isolate wallet secrets from JavaScript or browser developer tools.
// ----------------------------------------------------------------------------

#[derive(Serialize, Deserialize, Zeroize, zeroize::ZeroizeOnDrop)]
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
///
/// # Safety
/// `ptr` must be null or a live pointer returned by this module's `string_to_ptr`, and must not have been freed before.
#[no_mangle]
pub unsafe extern "C" fn free_string(ptr: *mut u8) {
    if !ptr.is_null() {
        // SAFETY: caller must pass a pointer returned by string_to_ptr.
        unsafe {
            let mut bytes = std::ffi::CString::from_raw(ptr as *mut std::ffi::c_char)
                .into_bytes_with_nul();
            bytes.zeroize();
        }
    }
}

/// Generates a post-quantum MAYO-3 account inside WebAssembly memory.
#[no_mangle]
pub extern "C" fn wasm_wallet_create_account() -> *mut u8 {
    let mut entropy = [0u8; 32];
    rand::fill(&mut entropy);

    let keypair_result = mayo_core::MayoKeyPair::from_seed(&entropy);
    let entropy_hex = hex::encode(entropy);
    entropy.zeroize();
    let keypair = match keypair_result {
        Ok(kp) => kp,
        Err(_) => return string_to_ptr("{\"error\":\"Key derivation failed\"}".to_string()),
    };

    let addr = format!("ONRS_{}", hex::encode(keypair.public_key.address().0));
    let result = WasmAccountDto {
        entropy_hex,
        address: addr,
        public_key_hex: hex::encode(keypair.public_key.as_bytes()),
    };

    string_to_ptr(serde_json::to_string(&result).unwrap_or_default())
}

/// Restores an account from decrypted 32-byte master entropy.
///
/// # Safety
/// If `entropy_ptr` is non-null, it must point to at least 32 readable bytes in the current WASM memory.
#[no_mangle]
pub unsafe extern "C" fn wasm_wallet_restore_account(entropy_ptr: *const u8) -> *mut u8 {
    if entropy_ptr.is_null() {
        return string_to_ptr("{\"error\":\"Null entropy pointer\"}".to_string());
    }
    let mut entropy = [0u8; 32];
    // SAFETY: caller must provide a readable 32-byte WASM-memory region.
    unsafe {
        std::ptr::copy_nonoverlapping(entropy_ptr, entropy.as_mut_ptr(), 32);
    }

    let keypair_result = mayo_core::MayoKeyPair::from_seed(&entropy);
    let entropy_hex = hex::encode(entropy);
    entropy.zeroize();
    let keypair = match keypair_result {
        Ok(kp) => kp,
        Err(_) => return string_to_ptr("{\"error\":\"Key derivation failed\"}".to_string()),
    };

    let addr = format!("ONRS_{}", hex::encode(keypair.public_key.address().0));
    let result = WasmAccountDto {
        entropy_hex,
        address: addr,
        public_key_hex: hex::encode(keypair.public_key.as_bytes()),
    };

    string_to_ptr(serde_json::to_string(&result).unwrap_or_default())
}

/// Shielded transfer construction is disabled until client-side proving can
/// keep note openings and blinding secrets out of the daemon submission payload.
#[no_mangle]
pub extern "C" fn wasm_wallet_create_transfer(
    _json_ptr: *const u8,
    _json_len: usize,
) -> *mut u8 {
    string_to_ptr(
        "{\"error\":\"Shielded transfer creation is disabled until private witness data remains client-side and a real proof verifier is available\"}".to_string(),
    )
}

/// Tests whether the custom 32-byte Onuros compact filter matches a note commitment.
///
/// # Safety
/// Each non-null pointer must point to at least 32 readable bytes in the current WASM memory.
/// Returns 1 if matched, 0 if definitely not in the block.
#[no_mangle]
pub unsafe extern "C" fn wasm_wallet_filter_matches(filter_ptr: *const u8, cm_ptr: *const u8) -> u32 {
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
    use super::{alloc_memory, free_memory, mine_pow_chunk};

    #[test]
    fn wasm_miner_stops_before_nonce_wraparound() {
        let mut header = [0u8; 160];
        header[148..152].copy_from_slice(&0x0101_0000u32.to_le_bytes());

        let found = unsafe { mine_pow_chunk(header.as_mut_ptr(), 0x0101_0000, u64::MAX, 2) };

        assert_eq!(found, 0, "the deliberately difficult target should not be hit");
        assert_eq!(
            u64::from_le_bytes(header[152..160].try_into().expect("nonce bytes")),
            u64::MAX,
            "the chunk must stop at the nonce boundary instead of wrapping to 1",
        );
    }

    #[test]
    fn unavailable_checkpoint_stub_never_dereferences_caller_pointer() {
        assert_eq!(
            super::verify_current_tip_checkpoint(0, 1, std::ptr::dangling::<u8>(), 1),
            0,
        );
    }

    #[test]
    fn wasm_memory_allocation_pairs_exact_layout_and_rejects_invalid_size() {
        let ptr = alloc_memory(64);
        assert!(!ptr.is_null());
        unsafe {
            std::ptr::write_bytes(ptr, 0xA5, 64);
        }
        unsafe { free_memory(ptr, 64) };
        assert!(alloc_memory(usize::MAX).is_null());
        assert!(alloc_memory(0).is_null());
    }
}

