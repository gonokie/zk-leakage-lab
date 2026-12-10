use crate::model::{InstitutionTier, SettlementTx};
use rand::{Rng, SeedableRng};
use rand_chacha::ChaCha20Rng;

/// Configuration for synthetic ISO 20022 core-periphery institutional workloads.
#[derive(Debug, Clone)]
pub struct WorkloadConfig {
    pub num_institutions: u32,
    pub num_transactions: usize,
    pub epoch_window_ms: u64,
    pub seed: [u8; 32],
}

impl Default for WorkloadConfig {
    fn default() -> Self {
        Self {
            num_institutions: 40,
            num_transactions: 3_200,
            epoch_window_ms: 15_000,
            seed: [0x5A; 32],
        }
    }
}

/// Assigns an institution ID to a realistic core-periphery tier:
/// top 10% are Tier-1 clearing hubs, next 30% Tier-2 regional banks, rest Tier-3.
pub fn tier_for_institution(id: u32, total: u32) -> InstitutionTier {
    let hub_cutoff = (total / 10).max(2);
    let regional_cutoff = ((total * 4) / 10).max(hub_cutoff + 2);
    if id < hub_cutoff {
        InstitutionTier::Tier1Hub
    } else if id < regional_cutoff {
        InstitutionTier::Tier2Regional
    } else {
        InstitutionTier::Tier3Specialist
    }
}

/// Generates a deterministic ISO 20022-inspired interbank payment stream using
/// ChaCha20Rng (cryptographically strong deterministic PRNG for reproducibility).
pub fn generate_iso20022_workload(cfg: &WorkloadConfig) -> Vec<SettlementTx> {
    let mut rng = ChaCha20Rng::from_seed(cfg.seed);
    let hub_cutoff = (cfg.num_institutions / 10).max(2);
    let regional_cutoff = ((cfg.num_institutions * 4) / 10).max(hub_cutoff + 2);

    let mut txs = Vec::with_capacity(cfg.num_transactions);
    let mut clock_ms: u64 = 1_000;

    for idx in 0..cfg.num_transactions {
        let p: f64 = rng.gen();
        let (sender_id, sender_tier, amount, inter_arrival_ms) = if p < 0.62 {
            // Tier-1 clearing hubs emit bursty high-value wholesale/systemic flows.
            let sid = rng.gen_range(0..hub_cutoff);
            let amt = if rng.gen::<f64>() < 0.55 {
                rng.gen_range(1_000_000..=8_000_000)
            } else {
                rng.gen_range(150_000..=950_000)
            };
            let delta = rng.gen_range(15..=90);
            (sid, InstitutionTier::Tier1Hub, amt, delta)
        } else if p < 0.88 {
            // Tier-2 regional banks emit medium commercial/wholesale traffic.
            let sid = rng.gen_range(hub_cutoff..regional_cutoff);
            let amt = if rng.gen::<f64>() < 0.65 {
                rng.gen_range(15_000..=95_000)
            } else {
                rng.gen_range(100_000..=350_000)
            };
            let delta = rng.gen_range(120..=380);
            (sid, InstitutionTier::Tier2Regional, amt, delta)
        } else {
            // Tier-3 specialists emit sparse retail/commercial settlements.
            let sid = rng.gen_range(regional_cutoff..cfg.num_institutions);
            let amt = if rng.gen::<f64>() < 0.70 {
                rng.gen_range(500..=9_500)
            } else {
                rng.gen_range(10_000..=45_000)
            };
            let delta = rng.gen_range(350..=900);
            (sid, InstitutionTier::Tier3Specialist, amt, delta)
        };

        clock_ms += inter_arrival_ms;
        // Core-periphery receiver distribution matching realistic two-way interbank clearing.
        let pr: f64 = rng.gen();
        let mut receiver_id = if pr < 0.62 {
            rng.gen_range(0..hub_cutoff)
        } else if pr < 0.88 {
            rng.gen_range(hub_cutoff..regional_cutoff)
        } else {
            rng.gen_range(regional_cutoff..cfg.num_institutions)
        };
        if receiver_id == sender_id {
            receiver_id = (sender_id + 1) % hub_cutoff.max(2);
            if receiver_id == sender_id {
                receiver_id = (sender_id + 1) % cfg.num_institutions;
            }
        }
        let epoch = clock_ms / cfg.epoch_window_ms.max(1);

        txs.push(SettlementTx {
            tx_id: idx as u64,
            timestamp_ms: clock_ms,
            sender_id,
            receiver_id,
            sender_tier,
            amount,
            epoch,
            is_dummy: false,
        });
    }

    txs
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn workload_is_deterministic_and_core_periphery() {
        let cfg = WorkloadConfig::default();
        let a = generate_iso20022_workload(&cfg);
        let b = generate_iso20022_workload(&cfg);
        assert_eq!(a.len(), cfg.num_transactions);
        assert_eq!(a[0].amount, b[0].amount);
        assert_eq!(a[100].sender_id, b[100].sender_id);

        let hub_count = a
            .iter()
            .filter(|t| t.sender_tier == InstitutionTier::Tier1Hub)
            .count();
        assert!(hub_count > cfg.num_transactions / 2);
    }
}
