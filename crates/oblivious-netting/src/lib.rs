use rand::{Rng, SeedableRng};
use rand_chacha::ChaCha20Rng;
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use zk_common::{InstitutionTier, SettlementTx, ValueTier, FIXED_ENVELOPE_BYTES};

/// Mersenne prime modulus q = 2^61 - 1 for 3-party additive secret sharing.
pub const PRIME_Q: u128 = (1u128 << 61) - 1;

/// Three-party additive secret sharing of a field element x in Z_q.
#[derive(Debug, Clone, Copy)]
pub struct Share3 {
    pub s0: u128,
    pub s1: u128,
    pub s2: u128,
}

impl Share3 {
    pub fn split(value: u128, rng: &mut ChaCha20Rng) -> Self {
        let v = value % PRIME_Q;
        let s0 = (rng.gen::<u64>() as u128) % PRIME_Q;
        let s1 = (rng.gen::<u64>() as u128) % PRIME_Q;
        let sum01 = (s0 + s1) % PRIME_Q;
        let s2 = (v + PRIME_Q - sum01) % PRIME_Q;
        Self { s0, s1, s2 }
    }

    pub fn zero() -> Self {
        Self {
            s0: 0,
            s1: 0,
            s2: 0,
        }
    }

    pub fn reconstruct(self) -> u128 {
        (self.s0 + self.s1 + self.s2) % PRIME_Q
    }

    /// Reconstructs a signed net balance centered around PRIME_Q / 2.
    pub fn reconstruct_signed(self) -> i128 {
        let v = self.reconstruct();
        if v > PRIME_Q / 2 {
            -((PRIME_Q - v) as i128)
        } else {
            v as i128
        }
    }
}

impl std::ops::Add for Share3 {
    type Output = Self;

    fn add(self, rhs: Self) -> Self::Output {
        Self {
            s0: (self.s0 + rhs.s0) % PRIME_Q,
            s1: (self.s1 + rhs.s1) % PRIME_Q,
            s2: (self.s2 + rhs.s2) % PRIME_Q,
        }
    }
}

impl std::ops::Sub for Share3 {
    type Output = Self;

    fn sub(self, rhs: Self) -> Self::Output {
        Self {
            s0: (self.s0 + PRIME_Q - rhs.s0) % PRIME_Q,
            s1: (self.s1 + PRIME_Q - rhs.s1) % PRIME_Q,
            s2: (self.s2 + PRIME_Q - rhs.s2) % PRIME_Q,
        }
    }
}

/// Beaver multiplication triple ([a], [b], [c]) with c = a * b mod q.
#[derive(Debug, Clone, Copy)]
pub struct BeaverTriple {
    pub a: Share3,
    pub b: Share3,
    pub c: Share3,
}

impl BeaverTriple {
    pub fn generate(rng: &mut ChaCha20Rng) -> Self {
        let a_val = (rng.gen::<u64>() as u128) % PRIME_Q;
        let b_val = (rng.gen::<u64>() as u128) % PRIME_Q;
        let c_val = (a_val * b_val) % PRIME_Q;
        Self {
            a: Share3::split(a_val, rng),
            b: Share3::split(b_val, rng),
            c: Share3::split(c_val, rng),
        }
    }

    /// Securely multiplies two secret-shared values [x] and [y] using opened
    /// masked differences d = x - a and e = y - b without revealing x or y.
    pub fn multiply(x: Share3, y: Share3, triple: BeaverTriple) -> Share3 {
        let d = (x - triple.a).reconstruct();
        let e = (y - triple.b).reconstruct();

        // [z] = [c] + d*[b] + e*[a] + d*e (constant term added only to party 0 share)
        let de = (d * e) % PRIME_Q;
        Share3 {
            s0: (triple.c.s0 + (d * triple.b.s0) % PRIME_Q + (e * triple.a.s0) % PRIME_Q + de)
                % PRIME_Q,
            s1: (triple.c.s1 + (d * triple.b.s1) % PRIME_Q + (e * triple.a.s1) % PRIME_Q) % PRIME_Q,
            s2: (triple.c.s2 + (d * triple.b.s2) % PRIME_Q + (e * triple.a.s2) % PRIME_Q) % PRIME_Q,
        }
    }
}

/// Summary metrics from 3-party oblivious multilateral liquidity netting.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ObliviousNettingSummary {
    pub num_institutions: usize,
    pub num_transactions: usize,
    pub gross_settlement_volume: u128,
    pub netted_settlement_volume: u128,
    pub liquidity_savings_pct: f64,
    pub exact_match_with_plaintext: bool,
    pub beaver_fee_check_exact: bool,
}

/// Executes 3-party additive secret-shared multilateral netting across all
/// transactions and verifies exact agreement with plaintext clearing plus a
/// Beaver-triple oblivious clearing-fee calculation.
pub fn run_oblivious_netting(
    txs: &[SettlementTx],
    num_institutions: usize,
) -> ObliviousNettingSummary {
    let mut rng = ChaCha20Rng::from_seed([0x88; 32]);
    let mut shared_net = vec![Share3::zero(); num_institutions];
    let mut plain_net = vec![0i128; num_institutions];
    let mut gross_volume: u128 = 0;

    for tx in txs {
        if tx.is_dummy {
            continue;
        }
        let amt = u128::from(tx.amount);
        gross_volume += amt;

        let amt_share = Share3::split(amt, &mut rng);
        let s = tx.sender_id as usize;
        let r = tx.receiver_id as usize;

        shared_net[s] = shared_net[s] - amt_share;
        shared_net[r] = shared_net[r] + amt_share;

        plain_net[s] -= amt as i128;
        plain_net[r] += amt as i128;
    }

    let mut exact_match = true;
    let mut netted_volume: u128 = 0;
    for i in 0..num_institutions {
        let recon = shared_net[i].reconstruct_signed();
        if recon != plain_net[i] {
            exact_match = false;
        }
        if recon > 0 {
            netted_volume += recon as u128;
        }
    }

    // Demonstrate Beaver-triple multiplication for oblivious proportional clearing fee
    // (fee = gross_volume * fee_bps over secret shares).
    let fee_bps = 5u128;
    let gross_share = Share3::split(gross_volume, &mut rng);
    let bps_share = Share3::split(fee_bps, &mut rng);
    let triple = BeaverTriple::generate(&mut rng);
    let fee_share = BeaverTriple::multiply(gross_share, bps_share, triple);
    let beaver_fee_check_exact = fee_share.reconstruct() == (gross_volume * fee_bps) % PRIME_Q;

    let savings = if gross_volume > 0 {
        100.0 * (1.0 - (netted_volume as f64) / (gross_volume as f64))
    } else {
        0.0
    };

    ObliviousNettingSummary {
        num_institutions,
        num_transactions: txs.len(),
        gross_settlement_volume: gross_volume,
        netted_settlement_volume: netted_volume,
        liquidity_savings_pct: savings,
        exact_match_with_plaintext: exact_match,
        beaver_fee_check_exact,
    }
}

/// Empirical traffic-analysis privacy & performance metrics for a protocol variant.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LeakageEvalRow {
    pub protocol: String,
    pub total_frames: usize,
    pub dummy_overhead_pct: f64,
    pub wire_bytes_std: f64,
    pub value_tier_acc_pct: f64,
    pub mutual_info_bits: f64,
    pub tier1_hub_auroc: f64,
    pub mean_smoothing_delay_ms: f64,
}

#[derive(Clone)]
struct ObservedFrame {
    wire_bytes: f64,
    inter_arrival_ms: f64,
    value_tier: usize,
    is_hub: bool,
    is_real: bool,
}

/// Evaluates three protocol configurations on the ISO 20022 institutional workload:
/// 1. Naive Shielded (variable wire length, unshaped arrivals)
/// 2. Constant-Shape Padded (fixed 512B frame, unshaped arrivals)
/// 3. Constant-Rate Fixed-Batch Shaped (fixed 512B frame, uniform epoch batches + dummy cover)
pub fn run_leakage_quantification(txs: &[SettlementTx], batch_size: usize) -> Vec<LeakageEvalRow> {
    let dummy_proof = [0xABu8; 128];

    // 1. Naive Shielded
    let mut naive_frames = Vec::with_capacity(txs.len());
    let mut prev_t = txs.first().map_or(0, |t| t.timestamp_ms);
    for tx in txs {
        let wire = tx.encode_naive_wire(&dummy_proof);
        let delta = tx.timestamp_ms.saturating_sub(prev_t) as f64;
        prev_t = tx.timestamp_ms;
        naive_frames.push(ObservedFrame {
            wire_bytes: wire.len() as f64,
            inter_arrival_ms: delta,
            value_tier: tx.value_tier().index(),
            is_hub: tx.sender_tier == InstitutionTier::Tier1Hub,
            is_real: true,
        });
    }

    // 2. Constant-Shape Padded (fixed 512B wire size, unshaped arrival timestamps)
    let mut padded_frames = Vec::with_capacity(txs.len());
    prev_t = txs.first().map_or(0, |t| t.timestamp_ms);
    for tx in txs {
        let wire = tx.encode_constant_shape_wire(&dummy_proof);
        let delta = tx.timestamp_ms.saturating_sub(prev_t) as f64;
        prev_t = tx.timestamp_ms;
        padded_frames.push(ObservedFrame {
            wire_bytes: wire.len() as f64,
            inter_arrival_ms: delta,
            value_tier: tx.value_tier().index(),
            is_hub: tx.sender_tier == InstitutionTier::Tier1Hub,
            is_real: true,
        });
    }

    // 3. Constant-Rate Fixed-Batch Shaped (fixed 512B + fixed epoch slots + dummy cover)
    let mut shaped_frames = Vec::new();
    let mut total_delay_ms = 0.0f64;
    let mut real_count = 0usize;
    let mut dummy_count = 0usize;

    let mut by_epoch: HashMap<u64, Vec<&SettlementTx>> = HashMap::new();
    for tx in txs {
        by_epoch.entry(tx.epoch).or_default().push(tx);
    }
    let mut epochs: Vec<u64> = by_epoch.keys().copied().collect();
    epochs.sort_unstable();

    let fixed_slot_ms = 250.0f64;
    for ep in epochs {
        let ep_txs = &by_epoch[&ep];
        let release_end_ms = ep_txs.iter().map(|t| t.timestamp_ms).max().unwrap_or(0);
        // Round up to exact multiple of batch_size so every epoch batch has uniform cardinality.
        let target_slots = ep_txs.len().div_ceil(batch_size) * batch_size;
        let pad_dummies = target_slots.saturating_sub(ep_txs.len());

        for tx in ep_txs {
            total_delay_ms += release_end_ms.saturating_sub(tx.timestamp_ms) as f64;
            real_count += 1;
            shaped_frames.push(ObservedFrame {
                wire_bytes: FIXED_ENVELOPE_BYTES as f64,
                inter_arrival_ms: fixed_slot_ms,
                value_tier: tx.value_tier().index(),
                is_hub: tx.sender_tier == InstitutionTier::Tier1Hub,
                is_real: true,
            });
        }
        for _ in 0..pad_dummies {
            dummy_count += 1;
            shaped_frames.push(ObservedFrame {
                wire_bytes: FIXED_ENVELOPE_BYTES as f64,
                inter_arrival_ms: fixed_slot_ms,
                value_tier: ValueTier::Retail.index(),
                is_hub: false,
                is_real: false,
            });
        }
    }

    let mean_delay = if real_count > 0 {
        total_delay_ms / (real_count as f64)
    } else {
        0.0
    };
    let dummy_pct = if real_count + dummy_count > 0 {
        100.0 * (dummy_count as f64) / ((real_count + dummy_count) as f64)
    } else {
        0.0
    };

    vec![
        evaluate_frames(
            "Naive Shielded (Unpadded, Unshaped)",
            &naive_frames,
            0.0,
            0.0,
        ),
        evaluate_frames(
            "Constant-Shape Padded (512B, Unshaped)",
            &padded_frames,
            0.0,
            0.0,
        ),
        evaluate_frames(
            "Constant-Rate Fixed-Batch Shaped (512B + Cover)",
            &shaped_frames,
            dummy_pct,
            mean_delay,
        ),
    ]
}

fn evaluate_frames(
    name: &str,
    frames: &[ObservedFrame],
    dummy_overhead_pct: f64,
    mean_smoothing_delay_ms: f64,
) -> LeakageEvalRow {
    let real_frames: Vec<&ObservedFrame> = frames.iter().filter(|f| f.is_real).collect();
    let mean_w = frames.iter().map(|f| f.wire_bytes).sum::<f64>() / (frames.len().max(1) as f64);
    let wire_std = (frames
        .iter()
        .map(|f| (f.wire_bytes - mean_w).powi(2))
        .sum::<f64>()
        / (frames.len().max(1) as f64))
        .sqrt();

    let value_tier_acc_pct = gaussian_nb_value_tier_accuracy(&real_frames);
    let mutual_info_bits = empirical_mutual_information(&real_frames);
    let tier1_hub_auroc = hub_arrival_auroc(&real_frames);

    LeakageEvalRow {
        protocol: name.to_string(),
        total_frames: frames.len(),
        dummy_overhead_pct,
        wire_bytes_std: wire_std,
        value_tier_acc_pct,
        mutual_info_bits,
        tier1_hub_auroc,
        mean_smoothing_delay_ms,
    }
}

/// 4-class Gaussian Naive Bayes classifier trained on first 60% of real frames
/// and evaluated on held-out 40% using observable `[wire_bytes, inter_arrival_ms]`.
fn gaussian_nb_value_tier_accuracy(frames: &[&ObservedFrame]) -> f64 {
    if frames.len() < 20 {
        return 25.0;
    }
    let split = (frames.len() * 6) / 10;
    let train = &frames[..split];
    let test = &frames[split..];

    let mut priors = [0.0f64; 4];
    let mut means = [[0.0f64; 2]; 4];
    let mut vars = [[1e-3f64; 2]; 4];
    let mut counts = [0usize; 4];

    for f in train {
        let c = f.value_tier;
        counts[c] += 1;
        means[c][0] += f.wire_bytes;
        means[c][1] += f.inter_arrival_ms;
    }
    for c in 0..4 {
        priors[c] = (counts[c].max(1) as f64) / (train.len() as f64);
        if counts[c] > 0 {
            means[c][0] /= counts[c] as f64;
            means[c][1] /= counts[c] as f64;
        }
    }
    for f in train {
        let c = f.value_tier;
        vars[c][0] += (f.wire_bytes - means[c][0]).powi(2);
        vars[c][1] += (f.inter_arrival_ms - means[c][1]).powi(2);
    }
    for c in 0..4 {
        if counts[c] > 1 {
            vars[c][0] = vars[c][0] / (counts[c] as f64) + 1e-3;
            vars[c][1] = vars[c][1] / (counts[c] as f64) + 1e-3;
        }
    }

    let mut correct = 0usize;
    for f in test {
        let mut best_c = 0usize;
        let mut best_logp = f64::NEG_INFINITY;
        for c in 0..4 {
            let mut lp = priors[c].ln();
            let feats = [f.wire_bytes, f.inter_arrival_ms];
            for k in 0..2 {
                let diff = feats[k] - means[c][k];
                lp -= 0.5 * (2.0 * std::f64::consts::PI * vars[c][k]).ln()
                    + (diff * diff) / (2.0 * vars[c][k]);
            }
            if lp > best_logp {
                best_logp = lp;
                best_c = c;
            }
        }
        if best_c == f.value_tier {
            correct += 1;
        }
    }
    100.0 * (correct as f64) / (test.len().max(1) as f64)
}

/// Computes empirical Shannon mutual information I(ValueTier; QuantizedObservable) in bits.
fn empirical_mutual_information(frames: &[&ObservedFrame]) -> f64 {
    if frames.is_empty() {
        return 0.0;
    }
    let n = frames.len() as f64;
    let mut joint: HashMap<(usize, i64), usize> = HashMap::new();
    let mut px: HashMap<usize, usize> = HashMap::new();
    let mut py: HashMap<i64, usize> = HashMap::new();

    for f in frames {
        // Discretize (wire_bytes, 50ms inter-arrival bucket) into observable symbol.
        let obs = ((f.wire_bytes as i64) << 16) | ((f.inter_arrival_ms / 50.0).round() as i64);
        *joint.entry((f.value_tier, obs)).or_insert(0) += 1;
        *px.entry(f.value_tier).or_insert(0) += 1;
        *py.entry(obs).or_insert(0) += 1;
    }

    let mut mi = 0.0;
    for (&(x, y), &cxy) in &joint {
        let pxy = (cxy as f64) / n;
        let pxv = (px[&x] as f64) / n;
        let pyv = (py[&y] as f64) / n;
        if pxy > 0.0 {
            mi += pxy * (pxy / (pxv * pyv)).log2();
        }
    }
    mi.max(0.0)
}

/// Computes Tier-1 hub distinguishability AUROC from observable burst rate
/// (`-inter_arrival_ms`: shorter inter-arrival gaps indicate bursty clearing hubs).
fn hub_arrival_auroc(frames: &[&ObservedFrame]) -> f64 {
    let hubs: Vec<f64> = frames
        .iter()
        .filter(|f| f.is_hub)
        .map(|f| -f.inter_arrival_ms)
        .collect();
    let non_hubs: Vec<f64> = frames
        .iter()
        .filter(|f| !f.is_hub)
        .map(|f| -f.inter_arrival_ms)
        .collect();
    if hubs.is_empty() || non_hubs.is_empty() {
        return 0.5;
    }

    // O((H+N) log (H+N)) Mann-Whitney U rank calculation for exact AUROC.
    let mut tagged: Vec<(f64, bool)> = hubs
        .iter()
        .map(|&s| (s, true))
        .chain(non_hubs.iter().map(|&s| (s, false)))
        .collect();
    tagged.sort_by(|a, b| a.0.total_cmp(&b.0));

    let mut rank_sum_pos = 0.0;
    let mut i = 0usize;
    while i < tagged.len() {
        let mut j = i + 1;
        while j < tagged.len() && (tagged[j].0 - tagged[i].0).abs() < 1e-12 {
            j += 1;
        }
        let avg_rank = ((i + 1 + j) as f64) / 2.0;
        for item in &tagged[i..j] {
            if item.1 {
                rank_sum_pos += avg_rank;
            }
        }
        i = j;
    }

    let nh = hubs.len() as f64;
    let nn = non_hubs.len() as f64;
    let u = rank_sum_pos - nh * (nh + 1.0) / 2.0;
    let auc = u / (nh * nn);
    auc.max(1.0 - auc)
}

#[cfg(test)]
mod tests {
    use super::*;
    use zk_common::{generate_iso20022_workload, WorkloadConfig};

    #[test]
    fn oblivious_netting_matches_plaintext_and_saves_liquidity() {
        let cfg = WorkloadConfig {
            num_institutions: 30,
            num_transactions: 1_200,
            ..Default::default()
        };
        let txs = generate_iso20022_workload(&cfg);
        let summary = run_oblivious_netting(&txs, cfg.num_institutions as usize);
        assert!(summary.exact_match_with_plaintext);
        assert!(summary.beaver_fee_check_exact);
        assert!(summary.liquidity_savings_pct > 20.0);
    }

    #[test]
    fn constant_rate_shaping_collapses_hub_auroc_and_mutual_info() {
        let cfg = WorkloadConfig {
            num_institutions: 30,
            num_transactions: 1_500,
            ..Default::default()
        };
        let txs = generate_iso20022_workload(&cfg);
        let rows = run_leakage_quantification(&txs, 16);
        assert_eq!(rows.len(), 3);
        assert!(rows[0].value_tier_acc_pct > 85.0);
        assert!(rows[0].tier1_hub_auroc > 0.70);
        assert!((rows[2].tier1_hub_auroc - 0.50).abs() < 0.02);
        assert!(rows[2].mutual_info_bits < 1e-6);
        assert!(rows[2].wire_bytes_std < 1e-6);
    }
}
