use ark_bn254::{Bn254, Fr};
use ark_groth16::Groth16;
use ark_snark::SNARK;
use rand::{Rng, SeedableRng};
use rand_chacha::ChaCha20Rng;
use serde::{Deserialize, Serialize};
use std::hint::black_box;
use std::time::Instant;
use subtle::{Choice, ConditionallySelectable};
use zk_arkworks::{mimc_hash2, ConfidentialComplianceCircuit, MiMCMerkleTree, SortedSanctionsTree};

/// Standard TVLA threshold (|t| > 4.5 implies > 99.999% confidence of timing leakage).
pub const TVLA_THRESHOLD: f64 = 4.5;

/// Statistical summary from an interleaved fixed-vs-random / real-vs-dummy TVLA experiment.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TvlaReport {
    pub experiment: String,
    pub samples_per_class: usize,
    pub real_mean_us: f64,
    pub real_std_us: f64,
    pub dummy_mean_us: f64,
    pub dummy_std_us: f64,
    pub welch_t: f64,
    pub abs_welch_t: f64,
    pub ks_statistic: f64,
    pub timing_auroc: f64,
    pub leakage_detected: bool,
}

/// Computes Welch's two-sample t-statistic comparing distributions `a` and `b`.
pub fn welch_t_test(a: &[f64], b: &[f64]) -> (f64, f64, f64, f64, f64) {
    let mean = |xs: &[f64]| xs.iter().sum::<f64>() / (xs.len().max(1) as f64);
    let var = |xs: &[f64], m: f64| {
        if xs.len() < 2 {
            return 0.0;
        }
        xs.iter().map(|x| (x - m).powi(2)).sum::<f64>() / ((xs.len() - 1) as f64)
    };

    let ma = mean(a);
    let mb = mean(b);
    let va = var(a, ma);
    let vb = var(b, mb);
    let denom = (va / (a.len().max(1) as f64) + vb / (b.len().max(1) as f64)).sqrt();
    let t = if denom > 1e-12 {
        (ma - mb) / denom
    } else {
        0.0
    };
    (ma, va.sqrt(), mb, vb.sqrt(), t)
}

/// Computes two-sample Kolmogorov-Smirnov statistic in [0, 1].
pub fn ks_statistic(a: &[f64], b: &[f64]) -> f64 {
    if a.is_empty() || b.is_empty() {
        return 0.0;
    }
    let mut sa = a.to_vec();
    let mut sb = b.to_vec();
    sa.sort_by(|x, y| x.total_cmp(y));
    sb.sort_by(|x, y| x.total_cmp(y));

    let na = sa.len() as f64;
    let nb = sb.len() as f64;
    let mut i = 0usize;
    let mut j = 0usize;
    let mut max_diff = 0.0f64;

    while i < sa.len() && j < sb.len() {
        if sa[i] <= sb[j] {
            i += 1;
        } else {
            j += 1;
        }
        let diff = ((i as f64) / na - (j as f64) / nb).abs();
        if diff > max_diff {
            max_diff = diff;
        }
    }
    max_diff
}

/// Computes ROC AUC (symmetric distance from 0.5) for distinguishing class A vs B by timing.
pub fn timing_auroc(pos: &[f64], neg: &[f64]) -> f64 {
    if pos.is_empty() || neg.is_empty() {
        return 0.5;
    }
    let mut wins = 0.0;
    for &p in pos {
        for &n in neg {
            if p > n {
                wins += 1.0;
            } else if (p - n).abs() < 1e-12 {
                wins += 0.5;
            }
        }
    }
    let auc = wins / ((pos.len() * neg.len()) as f64);
    auc.max(1.0 - auc)
}

/// Naive witness preparation that short-circuits Merkle hashing on dummy transactions.
fn naive_witness_prepare(entity_id: u64, secret: Fr, is_dummy: bool, depth: usize) -> Fr {
    if is_dummy {
        // Short-circuit leaks `is_dummy` cleanly via timing side channel!
        return mimc_hash2(Fr::from(entity_id), secret);
    }
    let mut acc = mimc_hash2(Fr::from(entity_id), secret);
    for level in 0..depth {
        acc = mimc_hash2(acc, Fr::from(level as u64 + 17));
    }
    acc
}

/// Hardened constant-shape witness preparation executing identical algebraic work
/// and branchless `subtle` masking regardless of `is_dummy`.
fn constant_shape_witness_prepare(entity_id: u64, secret: Fr, is_dummy: bool, depth: usize) -> Fr {
    let eff_id = u64::conditional_select(&entity_id, &0u64, Choice::from(u8::from(is_dummy)));
    let mut acc = mimc_hash2(Fr::from(eff_id), secret);
    for level in 0..depth {
        acc = mimc_hash2(acc, Fr::from(level as u64 + 17));
    }
    acc
}

/// Runs interleaved TVLA timing experiments comparing:
/// 1. Naive branching witness builder (leaks `is_dummy`, |t| >> 4.5)
/// 2. Constant-shape witness builder (branchless MiMC path, |t| near noise floor)
/// 3. Full Arkworks BN254 Groth16 constant-shape prover (real vs dummy proofs)
pub fn run_tvla_timing_suite(
    witness_samples: usize,
    prover_samples: usize,
    merkle_depth: usize,
) -> Vec<TvlaReport> {
    let mut rng = ChaCha20Rng::from_seed([0xCC; 32]);
    let secret = Fr::from(99887766u64);

    // 1. Naive branching witness TVLA
    let mut naive_real = Vec::with_capacity(witness_samples);
    let mut naive_dummy = Vec::with_capacity(witness_samples);
    while naive_real.len() < witness_samples || naive_dummy.len() < witness_samples {
        let choose_dummy = if naive_real.len() >= witness_samples {
            true
        } else if naive_dummy.len() >= witness_samples {
            false
        } else {
            rng.gen::<bool>()
        };
        let t0 = Instant::now();
        let out =
            naive_witness_prepare(black_box(20), black_box(secret), choose_dummy, merkle_depth);
        black_box(out);
        let us = t0.elapsed().as_secs_f64() * 1e6;
        if choose_dummy {
            naive_dummy.push(us);
        } else {
            naive_real.push(us);
        }
    }
    let (mr, sr, md, sd, t) = welch_t_test(&naive_real, &naive_dummy);
    let naive_report = TvlaReport {
        experiment: "Witness Prep: Naive Branching (Real vs Dummy)".to_string(),
        samples_per_class: witness_samples,
        real_mean_us: mr,
        real_std_us: sr,
        dummy_mean_us: md,
        dummy_std_us: sd,
        welch_t: t,
        abs_welch_t: t.abs(),
        ks_statistic: ks_statistic(&naive_real, &naive_dummy),
        timing_auroc: timing_auroc(&naive_real, &naive_dummy),
        leakage_detected: t.abs() > TVLA_THRESHOLD,
    };

    // 2. Constant-shape witness TVLA
    let mut cs_real = Vec::with_capacity(witness_samples);
    let mut cs_dummy = Vec::with_capacity(witness_samples);
    while cs_real.len() < witness_samples || cs_dummy.len() < witness_samples {
        let choose_dummy = if cs_real.len() >= witness_samples {
            true
        } else if cs_dummy.len() >= witness_samples {
            false
        } else {
            rng.gen::<bool>()
        };
        let t0 = Instant::now();
        let out = constant_shape_witness_prepare(
            black_box(20),
            black_box(secret),
            choose_dummy,
            merkle_depth,
        );
        black_box(out);
        let us = t0.elapsed().as_secs_f64() * 1e6;
        if choose_dummy {
            cs_dummy.push(us);
        } else {
            cs_real.push(us);
        }
    }
    let (mr2, sr2, md2, sd2, t2) = welch_t_test(&cs_real, &cs_dummy);
    let cs_report = TvlaReport {
        experiment: "Witness Prep: Constant-Shape Branchless (Real vs Dummy)".to_string(),
        samples_per_class: witness_samples,
        real_mean_us: mr2,
        real_std_us: sr2,
        dummy_mean_us: md2,
        dummy_std_us: sd2,
        welch_t: t2,
        abs_welch_t: t2.abs(),
        ks_statistic: ks_statistic(&cs_real, &cs_dummy),
        timing_auroc: timing_auroc(&cs_real, &cs_dummy),
        leakage_detected: t2.abs() > TVLA_THRESHOLD,
    };

    // 3. Full BN254 Groth16 constant-shape prover TVLA
    let leaves: Vec<Fr> = (1u64..=8)
        .map(|id| mimc_hash2(Fr::from(id * 10), Fr::from(id * 777)))
        .collect();
    let wl = MiMCMerkleTree::new(merkle_depth, &leaves);
    let sanc = SortedSanctionsTree::new(merkle_depth, &[5, 15, 25, 35]);

    let template = ConfidentialComplianceCircuit::build_valid(
        merkle_depth,
        &wl,
        &sanc,
        1,
        20,
        Fr::from(2 * 777u64),
        Fr::from(1u64),
        500_000,
        120_000,
        1,
        10_000,
        1_000_000,
        false,
    );
    let (pk, _vk) = Groth16::<Bn254>::circuit_specific_setup(template, &mut rng).expect("setup");

    let mut g16_real = Vec::with_capacity(prover_samples);
    let mut g16_dummy = Vec::with_capacity(prover_samples);
    let mut nonce_ctr = 100u64;
    while g16_real.len() < prover_samples || g16_dummy.len() < prover_samples {
        let choose_dummy = if g16_real.len() >= prover_samples {
            true
        } else if g16_dummy.len() >= prover_samples {
            false
        } else {
            rng.gen::<bool>()
        };
        nonce_ctr += 1;
        let circuit = ConfidentialComplianceCircuit::build_valid(
            merkle_depth,
            &wl,
            &sanc,
            1,
            20,
            Fr::from(2 * 777u64),
            Fr::from(nonce_ctr),
            500_000,
            120_000,
            1,
            10_000,
            1_000_000,
            choose_dummy,
        );
        let t0 = Instant::now();
        let proof = Groth16::<Bn254>::prove(&pk, circuit, &mut rng).expect("prove");
        black_box(proof);
        let us = t0.elapsed().as_secs_f64() * 1e6;
        if choose_dummy {
            g16_dummy.push(us);
        } else {
            g16_real.push(us);
        }
    }
    let (mr3, sr3, md3, sd3, t3) = welch_t_test(&g16_real, &g16_dummy);
    let g16_report = TvlaReport {
        experiment: "Groth16 BN254 Constant-Shape Prover (Real vs Dummy)".to_string(),
        samples_per_class: prover_samples,
        real_mean_us: mr3,
        real_std_us: sr3,
        dummy_mean_us: md3,
        dummy_std_us: sd3,
        welch_t: t3,
        abs_welch_t: t3.abs(),
        ks_statistic: ks_statistic(&g16_real, &g16_dummy),
        timing_auroc: timing_auroc(&g16_real, &g16_dummy),
        leakage_detected: t3.abs() > TVLA_THRESHOLD,
    };

    vec![naive_report, cs_report, g16_report]
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn naive_branching_triggers_tvla_while_constant_shape_collapses_distinguishability() {
        let reports = run_tvla_timing_suite(60, 4, 8);
        assert_eq!(reports.len(), 3);
        assert!(
            reports[0].leakage_detected,
            "naive branching must trigger TVLA leakage"
        );
        assert!(
            reports[0].timing_auroc > 0.90,
            "naive branching timing AUROC should exceed 0.90"
        );
        assert!(
            reports[1].timing_auroc < reports[0].timing_auroc,
            "constant-shape witness prep must reduce timing AUROC"
        );
    }
}
