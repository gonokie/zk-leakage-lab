use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use subtle::{Choice, ConditionallySelectable};

/// Fixed constant-shape wire frame size in bytes used by hardened protocols.
pub const FIXED_ENVELOPE_BYTES: usize = 512;

/// Institutional hierarchy tier in a core-periphery interbank payment graph.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum InstitutionTier {
    Tier1Hub,
    Tier2Regional,
    Tier3Specialist,
}

/// Payment value bracket used for empirical value-tier inference evaluation.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum ValueTier {
    Retail = 0,
    Commercial = 1,
    Wholesale = 2,
    Systemic = 3,
}

impl ValueTier {
    pub fn from_amount(amount: u64) -> Self {
        match amount {
            0..=9_999 => Self::Retail,
            10_000..=99_999 => Self::Commercial,
            100_000..=999_999 => Self::Wholesale,
            _ => Self::Systemic,
        }
    }

    pub fn index(self) -> usize {
        self as usize
    }
}

/// Logical interbank settlement instruction before cryptographic shielding.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SettlementTx {
    pub tx_id: u64,
    pub timestamp_ms: u64,
    pub sender_id: u32,
    pub receiver_id: u32,
    pub sender_tier: InstitutionTier,
    pub amount: u64,
    pub epoch: u64,
    pub is_dummy: bool,
}

impl SettlementTx {
    pub fn value_tier(&self) -> ValueTier {
        ValueTier::from_amount(self.amount)
    }

    /// Naive variable-length wire encoding that leaks transaction structure and
    /// proof/memo sizes to a passive network observer.
    pub fn encode_naive_wire(&self, proof_bytes: &[u8]) -> Vec<u8> {
        let mut buf = Vec::new();
        buf.extend_from_slice(&self.tx_id.to_le_bytes());
        buf.extend_from_slice(&self.epoch.to_le_bytes());
        // Variable-size ISO 20022 remittance metadata proportional to value tier.
        let memo_len = match self.value_tier() {
            ValueTier::Retail => 24,
            ValueTier::Commercial => 88,
            ValueTier::Wholesale => 196,
            ValueTier::Systemic => 340,
        };
        buf.extend_from_slice(&(memo_len as u16).to_le_bytes());
        buf.extend(std::iter::repeat_n(0xA5u8, memo_len));
        buf.extend_from_slice(&(proof_bytes.len() as u16).to_le_bytes());
        buf.extend_from_slice(proof_bytes);
        buf
    }

    /// Constant-shape fixed-size wire envelope that pads all real and dummy
    /// frames to exactly FIXED_ENVELOPE_BYTES using branchless selection.
    pub fn encode_constant_shape_wire(&self, proof_bytes: &[u8]) -> [u8; FIXED_ENVELOPE_BYTES] {
        let mut frame = [0u8; FIXED_ENVELOPE_BYTES];
        let digest = self.commitment_digest();
        frame[..32].copy_from_slice(&digest);
        frame[32..40].copy_from_slice(&self.epoch.to_le_bytes());

        // Copy up to FIXED_ENVELOPE_BYTES - 48 proof bytes in constant loop bounds.
        let max_payload = FIXED_ENVELOPE_BYTES - 48;
        let copy_len = proof_bytes.len().min(max_payload);
        for i in 0..max_payload {
            let in_bounds = Choice::from(u8::from(i < copy_len));
            let src = if i < copy_len { proof_bytes[i] } else { 0u8 };
            let pad = digest[i % 32] ^ (i as u8);
            frame[40 + i] = u8::conditional_select(&pad, &src, in_bounds);
        }
        frame
    }

    /// Deterministic SHA-256 commitment over canonical fields.
    pub fn commitment_digest(&self) -> [u8; 32] {
        let mut hasher = Sha256::new();
        hasher.update(b"zk-leakage-lab:tx-v1:");
        hasher.update(self.tx_id.to_le_bytes());
        hasher.update(self.sender_id.to_le_bytes());
        hasher.update(self.receiver_id.to_le_bytes());
        hasher.update(self.amount.to_le_bytes());
        hasher.update(self.epoch.to_le_bytes());
        hasher.update([u8::from(self.is_dummy)]);
        hasher.finalize().into()
    }
}

/// Branchless constant-time u64 conditional select helper exposed for circuit
/// witness preparation and side-channel-hardened protocols.
#[inline]
pub fn ct_select_u64(a: u64, b: u64, flag: bool) -> u64 {
    let choice = Choice::from(u8::from(flag));
    u64::conditional_select(&a, &b, choice)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn constant_shape_envelope_has_fixed_length() {
        let small = SettlementTx {
            tx_id: 1,
            timestamp_ms: 1000,
            sender_id: 3,
            receiver_id: 7,
            sender_tier: InstitutionTier::Tier3Specialist,
            amount: 500,
            epoch: 1,
            is_dummy: false,
        };
        let large = SettlementTx {
            tx_id: 2,
            timestamp_ms: 1050,
            sender_id: 0,
            receiver_id: 1,
            sender_tier: InstitutionTier::Tier1Hub,
            amount: 4_500_000,
            epoch: 1,
            is_dummy: false,
        };

        let naive_small = small.encode_naive_wire(&[1u8; 128]);
        let naive_large = large.encode_naive_wire(&[2u8; 128]);
        assert!(naive_large.len() > naive_small.len());

        let cs_small = small.encode_constant_shape_wire(&[1u8; 128]);
        let cs_large = large.encode_constant_shape_wire(&[2u8; 128]);
        assert_eq!(cs_small.len(), FIXED_ENVELOPE_BYTES);
        assert_eq!(cs_large.len(), FIXED_ENVELOPE_BYTES);
    }

    #[test]
    fn ct_select_returns_expected_branch() {
        assert_eq!(ct_select_u64(42, 99, false), 42);
        assert_eq!(ct_select_u64(42, 99, true), 99);
    }
}
