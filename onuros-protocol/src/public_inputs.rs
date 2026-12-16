//! The 112-Byte Wormhole Wire Protocol Specification
//!
//! Public consensus statement representing one shielded state transition.

pub const WORMHOLE_PUBLIC_INPUT_BYTES: usize = 112;

/// Exactly 112-byte public inputs for a Wormhole shielded transfer.
///
/// A block action row may represent an input-only or output-only slot:
/// - `nullifier == [0; 32]` means no input is spent in this row.
/// - `output_commitment == [0; 32]` means no note is created in this row.
/// - Both fields may not be zero in the same row.
///
/// Zero is reserved and must never be emitted as a real note commitment or
/// real spent nullifier. Storage skips the absent side while retaining the
/// non-zero side. This is a consensus-format change and requires coordinated
/// activation before use on an existing network.
///
/// Wire layout:
/// - bytes  0..32 : State Anchor (Merkle root proving existence of spent note)
/// - bytes 32..64 : Input Nullifier (Prevents double spending)
/// - bytes 64..96 : Output Note Commitment (The new note added to state tree)
/// - bytes 96..104: Transaction Fee in ONRS atomic units (u64 little-endian)
/// - bytes 104..112: Sequence flags / auxiliary network domain (u64 little-endian)
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct WormholePublicInputs {
    pub anchor: [u8; 32],
    pub nullifier: [u8; 32],
    pub output_commitment: [u8; 32],
    pub fee: u64,
    pub flags: u64,
}

impl core::fmt::Debug for WormholePublicInputs {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("WormholePublicInputs")
            .field("anchor", &hex::encode(&self.anchor[..8]))
            .field("nullifier", &hex::encode(&self.nullifier[..8]))
            .field("output_commitment", &hex::encode(&self.output_commitment[..8]))
            .field("fee", &self.fee)
            .field("flags", &self.flags)
            .finish()
    }
}

impl WormholePublicInputs {
    /// Encodes the public inputs into an exact 112-byte buffer.
    pub fn to_bytes(&self) -> [u8; WORMHOLE_PUBLIC_INPUT_BYTES] {
        let mut bytes = [0u8; WORMHOLE_PUBLIC_INPUT_BYTES];
        bytes[0..32].copy_from_slice(&self.anchor);
        bytes[32..64].copy_from_slice(&self.nullifier);
        bytes[64..96].copy_from_slice(&self.output_commitment);
        bytes[96..104].copy_from_slice(&self.fee.to_le_bytes());
        bytes[104..112].copy_from_slice(&self.flags.to_le_bytes());
        bytes
    }

    /// Decodes an exact 112-byte buffer into public inputs.
    pub fn from_bytes(bytes: &[u8; WORMHOLE_PUBLIC_INPUT_BYTES]) -> Self {
        let mut anchor = [0u8; 32];
        let mut nullifier = [0u8; 32];
        let mut output_commitment = [0u8; 32];
        let mut fee_bytes = [0u8; 8];
        let mut flags_bytes = [0u8; 8];

        anchor.copy_from_slice(&bytes[0..32]);
        nullifier.copy_from_slice(&bytes[32..64]);
        output_commitment.copy_from_slice(&bytes[64..96]);
        fee_bytes.copy_from_slice(&bytes[96..104]);
        flags_bytes.copy_from_slice(&bytes[104..112]);

        Self {
            anchor,
            nullifier,
            output_commitment,
            fee: u64::from_le_bytes(fee_bytes),
            flags: u64::from_le_bytes(flags_bytes),
        }
    }

    /// Computes the unique digest of this transition for signing.
    pub fn signing_digest(&self) -> [u8; 32] {
        let mut hasher = blake3::Hasher::new();
        hasher.update(b"ONRS_WORMHOLE_TX_V1");
        hasher.update(&self.to_bytes());
        *hasher.finalize().as_bytes()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_public_inputs_roundtrip() {
        let pi = WormholePublicInputs {
            anchor: [0x11; 32],
            nullifier: [0x22; 32],
            output_commitment: [0x33; 32],
            fee: 50_000,
            flags: 1,
        };

        let bytes = pi.to_bytes();
        assert_eq!(bytes.len(), 112);

        let decoded = WormholePublicInputs::from_bytes(&bytes);
        assert_eq!(pi, decoded);
    }
}
