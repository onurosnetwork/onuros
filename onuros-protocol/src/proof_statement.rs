//! Canonical public statement encoding for the version 2 private transaction proof.
//!
//! This is protocol serialization only. It does not create or verify a zero-knowledge proof.

use alloc::vec::Vec;

use crate::tiered_tx::TransactionTier;

pub const PROOF_STATEMENT_V2_MAGIC: [u8; 4] = *b"ONP2";
pub const PROOF_STATEMENT_V2_VERSION: u16 = 2;
pub const PROOF_STATEMENT_V2_DOMAIN: &[u8] = b"ONRS_PRIVATE_TX_STATEMENT_V2";
const FIXED_PREFIX_BYTES: usize = 4 + 2 + 32 + 32 + 1 + 32;
const FIXED_SUFFIX_BYTES: usize = 8 + 8;

/// Public, fixed-shape statement for a shielded transaction proof.
///
/// Slot vector lengths are fixed by tier: Standard2x2 has two nullifiers and
/// two output commitments; Batch4x8 has four nullifiers and eight commitments.
/// This type only encodes the public statement. It is not evidence that a
/// corresponding proof exists or that any witness relation has been verified.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PrivateTxStatementV2 {
    pub network_id: [u8; 32],
    pub proof_system_id: [u8; 32],
    pub tier: TransactionTier,
    pub anchor_root: [u8; 32],
    pub nullifiers: Vec<[u8; 32]>,
    pub output_commitments: Vec<[u8; 32]>,
    pub fee: u64,
    pub flags: u64,
}

impl PrivateTxStatementV2 {
    pub fn expected_nullifier_count(tier: TransactionTier) -> usize {
        tier.input_slots()
    }

    pub fn expected_output_count(tier: TransactionTier) -> usize {
        tier.output_slots()
    }

    /// Checks the tier-dependent fixed slot counts.
    pub fn validate_shape(&self) -> Result<(), &'static str> {
        if self.nullifiers.len() != Self::expected_nullifier_count(self.tier) {
            return Err("Nullifier slot count does not match transaction tier");
        }
        if self.output_commitments.len() != Self::expected_output_count(self.tier) {
            return Err("Output commitment slot count does not match transaction tier");
        }
        Ok(())
    }

    /// Returns the exact canonical byte length for this tier.
    pub fn encoded_len(tier: TransactionTier) -> usize {
        FIXED_PREFIX_BYTES
            + Self::expected_nullifier_count(tier) * 32
            + Self::expected_output_count(tier) * 32
            + FIXED_SUFFIX_BYTES
    }

    /// Encodes the statement without variable-length vectors or omitted slots.
    pub fn encode(&self) -> Result<Vec<u8>, &'static str> {
        self.validate_shape()?;

        let mut bytes = Vec::with_capacity(Self::encoded_len(self.tier));
        bytes.extend_from_slice(&PROOF_STATEMENT_V2_MAGIC);
        bytes.extend_from_slice(&PROOF_STATEMENT_V2_VERSION.to_le_bytes());
        bytes.extend_from_slice(&self.network_id);
        bytes.extend_from_slice(&self.proof_system_id);
        bytes.push(self.tier as u8);
        bytes.extend_from_slice(&self.anchor_root);

        for nullifier in &self.nullifiers {
            bytes.extend_from_slice(nullifier);
        }
        for commitment in &self.output_commitments {
            bytes.extend_from_slice(commitment);
        }

        bytes.extend_from_slice(&self.fee.to_le_bytes());
        bytes.extend_from_slice(&self.flags.to_le_bytes());
        Ok(bytes)
    }

    /// Strictly decodes a canonical statement. Truncation and trailing bytes reject.
    pub fn decode(bytes: &[u8]) -> Result<Self, &'static str> {
        if bytes.len() < FIXED_PREFIX_BYTES + FIXED_SUFFIX_BYTES {
            return Err("Private transaction statement is truncated");
        }
        if bytes[0..4] != PROOF_STATEMENT_V2_MAGIC {
            return Err("Invalid private transaction statement magic");
        }

        let version = u16::from_le_bytes([bytes[4], bytes[5]]);
        if version != PROOF_STATEMENT_V2_VERSION {
            return Err("Unsupported private transaction statement version");
        }

        let tier = match bytes[70] {
            1 => TransactionTier::Standard2x2,
            2 => TransactionTier::Batch4x8,
            _ => return Err("Unknown private transaction tier"),
        };
        if bytes.len() != Self::encoded_len(tier) {
            return Err("Private transaction statement has a non-canonical length");
        }

        let mut network_id = [0u8; 32];
        network_id.copy_from_slice(&bytes[6..38]);
        let mut proof_system_id = [0u8; 32];
        proof_system_id.copy_from_slice(&bytes[38..70]);
        let mut anchor_root = [0u8; 32];
        anchor_root.copy_from_slice(&bytes[71..103]);

        let mut cursor = 103;
        let mut nullifiers = Vec::with_capacity(Self::expected_nullifier_count(tier));
        for _ in 0..Self::expected_nullifier_count(tier) {
            let mut value = [0u8; 32];
            value.copy_from_slice(&bytes[cursor..cursor + 32]);
            nullifiers.push(value);
            cursor += 32;
        }

        let mut output_commitments = Vec::with_capacity(Self::expected_output_count(tier));
        for _ in 0..Self::expected_output_count(tier) {
            let mut value = [0u8; 32];
            value.copy_from_slice(&bytes[cursor..cursor + 32]);
            output_commitments.push(value);
            cursor += 32;
        }

        let mut fee_bytes = [0u8; 8];
        fee_bytes.copy_from_slice(&bytes[cursor..cursor + 8]);
        cursor += 8;
        let mut flags_bytes = [0u8; 8];
        flags_bytes.copy_from_slice(&bytes[cursor..cursor + 8]);

        Ok(Self {
            network_id,
            proof_system_id,
            tier,
            anchor_root,
            nullifiers,
            output_commitments,
            fee: u64::from_le_bytes(fee_bytes),
            flags: u64::from_le_bytes(flags_bytes),
        })
    }

    /// Computes a domain-separated digest of the complete canonical statement.
    pub fn digest(&self) -> Result<[u8; 32], &'static str> {
        let encoded = self.encode()?;
        let mut hasher = blake3::Hasher::new();
        hasher.update(PROOF_STATEMENT_V2_DOMAIN);
        hasher.update(&encoded);
        Ok(*hasher.finalize().as_bytes())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn standard_statement() -> PrivateTxStatementV2 {
        PrivateTxStatementV2 {
            network_id: [0x11; 32],
            proof_system_id: [0x22; 32],
            tier: TransactionTier::Standard2x2,
            anchor_root: [0x33; 32],
            nullifiers: vec![[0x44; 32], [0x55; 32]],
            output_commitments: vec![[0x66; 32], [0x77; 32]],
            fee: 123_456,
            flags: 0,
        }
    }

    #[test]
    fn standard_statement_round_trips_canonically() {
        let statement = standard_statement();
        let encoded = statement.encode().expect("valid shape");
        assert_eq!(encoded.len(), PrivateTxStatementV2::encoded_len(TransactionTier::Standard2x2));
        let decoded = PrivateTxStatementV2::decode(&encoded).expect("canonical encoding");
        assert_eq!(decoded, statement);
        assert_eq!(decoded.encode().expect("re-encode"), encoded);
    }

    #[test]
    fn batch_statement_has_fixed_slot_counts() {
        let statement = PrivateTxStatementV2 {
            tier: TransactionTier::Batch4x8,
            nullifiers: vec![[1; 32]; 4],
            output_commitments: vec![[2; 32]; 8],
            ..standard_statement()
        };
        let encoded = statement.encode().expect("valid batch shape");
        assert_eq!(encoded.len(), PrivateTxStatementV2::encoded_len(TransactionTier::Batch4x8));
        assert_eq!(PrivateTxStatementV2::decode(&encoded).expect("decode"), statement);
    }

    #[test]
    fn rejects_wrong_slot_counts() {
        let mut statement = standard_statement();
        statement.nullifiers.pop();
        assert_eq!(
            statement.encode(),
            Err("Nullifier slot count does not match transaction tier")
        );
    }

    #[test]
    fn rejects_truncation_and_trailing_bytes() {
        let encoded = standard_statement().encode().expect("valid encoding");
        assert!(PrivateTxStatementV2::decode(&encoded[..encoded.len() - 1]).is_err());
        let mut extended = encoded;
        extended.push(0);
        assert!(PrivateTxStatementV2::decode(&extended).is_err());
    }

    #[test]
    fn rejects_bad_magic_version_and_tier() {
        let encoded = standard_statement().encode().expect("valid encoding");

        let mut bad_magic = encoded.clone();
        bad_magic[0] ^= 1;
        assert!(PrivateTxStatementV2::decode(&bad_magic).is_err());

        let mut bad_version = encoded.clone();
        bad_version[4] = 3;
        assert!(PrivateTxStatementV2::decode(&bad_version).is_err());

        let mut bad_tier = encoded;
        bad_tier[70] = 9;
        assert!(PrivateTxStatementV2::decode(&bad_tier).is_err());
    }

    #[test]
    fn digest_binds_every_encoded_field() {
        let statement = standard_statement();
        let digest = statement.digest().expect("valid statement");
        let mut changed = statement.clone();
        changed.fee += 1;
        assert_ne!(digest, changed.digest().expect("valid changed statement"));
    }
}
