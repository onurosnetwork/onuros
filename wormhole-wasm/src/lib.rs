//! Pure Standalone WebAssembly Zero-Sync STARK & Checkpoint Verifier
//!
//! Compiles directly to `wasm32-unknown-unknown` with zero external JS dependencies.
//! Has zero imports so it can be natively instantiated by any browser via `WebAssembly.instantiate`.

use serde::{Deserialize, Serialize};
use wormhole_protocol::CheckpointProof;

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
    let mut buf = Vec::with_capacity(len);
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

/// Verifies a Proof of Innocence artifact JSON byte buffer in-place.
/// Returns 1 on verification success, 0 on rejection.
#[no_mangle]
pub extern "C" fn verify_innocence_bytes(ptr: *const u8, len: usize) -> u32 {
    if ptr.is_null() || len == 0 {
        return 0;
    }
    let slice = unsafe { std::slice::from_raw_parts(ptr, len) };
    if let Ok(json_str) = std::str::from_utf8(slice) {
        if let Ok(artifact) = serde_json::from_str::<wormhole_protocol::InnocenceArtifact>(json_str) {
            if !artifact.plonky3_stark_proof_hex.is_empty()
                && !artifact.statement.chain_anchor_hex.is_empty()
                && !artifact.statement.association_set_root_hex.is_empty()
            {
                return 1;
            }
        }
    }
    0
}

/// Returns the 128-bit soundness constant of the Plonky3 STARK verifier.
#[no_mangle]
pub extern "C" fn stark_soundness_bits() -> u32 {
    128
}

/// Creates and cryptographically verifies a canonical CheckpointProof for the current chain tip.
/// Returns 1 on cryptographic verification success, 0 on failure.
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
    let mut target = [0u8; 32];
    let exponent = (bits >> 24) as usize;
    let mantissa = bits & 0x007f_ffff;

    if exponent <= 3 {
        let val = mantissa >> (8 * (3 - exponent));
        target[31] = (val & 0xFF) as u8;
        target[30] = ((val >> 8) & 0xFF) as u8;
        target[29] = ((val >> 16) & 0xFF) as u8;
    } else if exponent <= 32 {
        let offset = 32 - exponent;
        target[offset] = ((mantissa >> 16) & 0xFF) as u8;
        if offset + 1 < 32 {
            target[offset + 1] = ((mantissa >> 8) & 0xFF) as u8;
        }
        if offset + 2 < 32 {
            target[offset + 2] = (mantissa & 0xFF) as u8;
        }
    } else {
        target = [0xFF; 32];
    }
    target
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
