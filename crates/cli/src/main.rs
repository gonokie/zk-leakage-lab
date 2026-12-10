use clap::{Parser, Subcommand};
use oblivious_netting::{
    run_leakage_quantification, run_oblivious_netting, LeakageEvalRow, ObliviousNettingSummary,
};
use serde::Serialize;
use sidechannel_harness::{run_tvla_timing_suite, TvlaReport};
use std::fs;
use std::path::{Path, PathBuf};
use zk_arkworks::{
    benchmark_arkworks_groth16, run_r1cs_soundness_audit, ArkworksBenchMetrics,
    SoundnessAuditFinding,
};
use zk_common::{generate_iso20022_workload, WorkloadConfig};
use zk_halo2::{benchmark_halo2_ipa, Halo2BenchMetrics};
use zk_vdf_posw::{benchmark_vdf_schemes, VdfBenchRow};

#[derive(Parser)]
#[command(
    name = "zk-leakage-lab",
    about = "Multi-backend Rust ZKP, TVLA timing side-channel, VDF/PoE, and oblivious netting research suite"
)]
struct Cli {
    /// Directory where JSON and CSV experimental artifacts are written.
    #[arg(long, default_value = "results")]
    out_dir: PathBuf,

    #[command(subcommand)]
    command: Commands,
}

#[derive(Subcommand)]
enum Commands {
    /// Benchmark Arkworks BN254 Groth16 vs Halo2 PLONKish IPA (8-bit lookup tables).
    BenchZk {
        #[arg(long, default_value_t = 4)]
        iterations: usize,
    },
    /// Run differential R1CS soundness exploits (vulnerable vs hardened Groth16 proofs).
    AuditSoundness,
    /// Run interleaved Welch's t-test (TVLA) timing side-channel experiments.
    TimingTvla {
        #[arg(long, default_value_t = 200)]
        witness_samples: usize,
        #[arg(long, default_value_t = 12)]
        prover_samples: usize,
        #[arg(long, default_value_t = 8)]
        merkle_depth: usize,
    },
    /// Benchmark Pietrzak vs Wesolowski Proofs of Exponentiation in a hidden-order RSA group.
    BenchVdf {
        #[arg(long, default_value_t = 1024)]
        modulus_bits: usize,
    },
    /// Run 3-party additive secret-shared oblivious netting and ISO 20022 traffic-analysis evaluation.
    RunNetting {
        #[arg(long, default_value_t = 40)]
        institutions: u32,
        #[arg(long, default_value_t = 3200)]
        transactions: usize,
        #[arg(long, default_value_t = 16)]
        batch_size: usize,
    },
    /// Run the entire reproducible experimental suite and export unified JSON/CSV artifacts.
    RunAll {
        /// Lighter iteration counts for fast CI verification.
        #[arg(long, default_value_t = false)]
        ci_fast: bool,
    },
}

#[derive(Serialize)]
struct FullSuiteReport {
    arkworks_benchmarks: Vec<ArkworksBenchMetrics>,
    halo2_benchmarks: Vec<Halo2BenchMetrics>,
    soundness_audit: Vec<SoundnessAuditFinding>,
    tvla_reports: Vec<TvlaReport>,
    vdf_benchmarks: Vec<VdfBenchRow>,
    oblivious_netting: ObliviousNettingSummary,
    leakage_evaluation: Vec<LeakageEvalRow>,
}

fn write_json<T: Serialize>(dir: &Path, filename: &str, value: &T) {
    fs::create_dir_all(dir).expect("create results dir");
    let path = dir.join(filename);
    let body = serde_json::to_string_pretty(value).expect("serialize json");
    fs::write(&path, body).expect("write json");
    println!("Wrote {}", path.display());
}

fn run_bench_zk(
    out_dir: &Path,
    iterations: usize,
) -> (Vec<ArkworksBenchMetrics>, Vec<Halo2BenchMetrics>) {
    println!("\n=== 1. Multi-Backend ZK Benchmarks (Arkworks Groth16 vs Halo2 IPA) ===");
    let ark_depths = [8usize, 12, 16];
    let mut ark_rows = Vec::new();
    for d in ark_depths {
        let m = benchmark_arkworks_groth16(d, iterations);
        println!(
            "  Arkworks Groth16 (D={:2}, {:5} inst) | {:6} R1CS | prove {:7.2} ms | verify {:5.2} ms | {:3} B | {:6.1} par-verify TPS",
            m.merkle_depth,
            m.max_institutions,
            m.num_constraints,
            m.mean_prove_ms,
            m.mean_verify_ms,
            m.proof_bytes,
            m.parallel_verify_tps
        );
        ark_rows.push(m);
    }

    let halo_ks = [10u32, 11, 12];
    let mut halo_rows = Vec::new();
    for k in halo_ks {
        let m = benchmark_halo2_ipa(k, iterations);
        println!(
            "  Halo2 IPA Lookup (k={:2}, {:4} rows) | transparent | prove {:7.2} ms | verify {:6.2} ms | {:4} B",
            m.k_log2_rows, m.domain_rows, m.mean_prove_ms, m.mean_verify_ms, m.proof_bytes
        );
        halo_rows.push(m);
    }

    write_json(out_dir, "arkworks_bench.json", &ark_rows);
    write_json(out_dir, "halo2_bench.json", &halo_rows);
    (ark_rows, halo_rows)
}

fn run_audit(out_dir: &Path) -> Vec<SoundnessAuditFinding> {
    println!("\n=== 2. Differential R1CS Soundness Audit (Real Groth16 Forgery Tests) ===");
    let findings = run_r1cs_soundness_audit();
    for f in &findings {
        println!(
            "  {} | vuln={} R1CS (forged accepted={}) -> hardened={} R1CS (forged rejected={}) | {}",
            f.vuln_id,
            f.vulnerable_constraints,
            f.forged_proof_accepted_on_vulnerable,
            f.hardened_constraints,
            f.forged_proof_rejected_on_hardened,
            f.vulnerability_class
        );
    }
    write_json(out_dir, "soundness_audit.json", &findings);
    findings
}

fn run_tvla(
    out_dir: &Path,
    witness_samples: usize,
    prover_samples: usize,
    merkle_depth: usize,
) -> Vec<TvlaReport> {
    println!("\n=== 3. Interleaved TVLA Timing Side-Channel Harness ===");
    let reports = run_tvla_timing_suite(witness_samples, prover_samples, merkle_depth);
    for r in &reports {
        println!(
            "  {} | real={:.1} us, dummy={:.1} us | |t|={:.2} | KS={:.3} | AUROC={:.3} | leak={}",
            r.experiment,
            r.real_mean_us,
            r.dummy_mean_us,
            r.abs_welch_t,
            r.ks_statistic,
            r.timing_auroc,
            r.leakage_detected
        );
    }
    write_json(out_dir, "tvla_timing.json", &reports);
    reports
}

fn run_vdf(out_dir: &Path, modulus_bits: usize, delays: &[u32]) -> Vec<VdfBenchRow> {
    println!("\n=== 4. Hidden-Order Group VDF / PoE Benchmarks (Pietrzak vs Wesolowski) ===");
    let rows = benchmark_vdf_schemes(modulus_bits, delays);
    for r in &rows {
        println!(
            "  {:33} | T={:5} | eval={:6.2} ms | prove={:6.2} ms | verify={:5.2} ms | {:4} B",
            r.scheme, r.delay_t, r.eval_ms, r.prove_ms, r.verify_ms, r.proof_bytes
        );
    }
    write_json(out_dir, "vdf_bench.json", &rows);
    rows
}

fn run_netting_and_leakage(
    out_dir: &Path,
    institutions: u32,
    transactions: usize,
    batch_size: usize,
) -> (ObliviousNettingSummary, Vec<LeakageEvalRow>) {
    println!("\n=== 5. 3-Party Oblivious Liquidity Netting & ISO 20022 Leakage Suite ===");
    let cfg = WorkloadConfig {
        num_institutions: institutions,
        num_transactions: transactions,
        ..Default::default()
    };
    let txs = generate_iso20022_workload(&cfg);
    let summary = run_oblivious_netting(&txs, institutions as usize);
    println!(
        "  Oblivious Netting ({} banks, {} txs) | gross={} -> netted={} ({:.1}% liquidity saved) | exact={} | beaver={}",
        summary.num_institutions,
        summary.num_transactions,
        summary.gross_settlement_volume,
        summary.netted_settlement_volume,
        summary.liquidity_savings_pct,
        summary.exact_match_with_plaintext,
        summary.beaver_fee_check_exact
    );

    let leakage = run_leakage_quantification(&txs, batch_size);
    for row in &leakage {
        println!(
            "  {:46} | std={:6.1} B | tier_acc={:5.1}% | MI={:.3} bits | hub_AUROC={:.3} | dummy={:4.1}%",
            row.protocol,
            row.wire_bytes_std,
            row.value_tier_acc_pct,
            row.mutual_info_bits,
            row.tier1_hub_auroc,
            row.dummy_overhead_pct
        );
    }

    write_json(out_dir, "oblivious_netting.json", &summary);
    write_json(out_dir, "leakage_eval.json", &leakage);
    (summary, leakage)
}

fn main() {
    let cli = Cli::parse();
    match cli.command {
        Commands::BenchZk { iterations } => {
            run_bench_zk(&cli.out_dir, iterations);
        }
        Commands::AuditSoundness => {
            run_audit(&cli.out_dir);
        }
        Commands::TimingTvla {
            witness_samples,
            prover_samples,
            merkle_depth,
        } => {
            run_tvla(&cli.out_dir, witness_samples, prover_samples, merkle_depth);
        }
        Commands::BenchVdf { modulus_bits } => {
            run_vdf(&cli.out_dir, modulus_bits, &[256, 1024, 4096]);
        }
        Commands::RunNetting {
            institutions,
            transactions,
            batch_size,
        } => {
            run_netting_and_leakage(&cli.out_dir, institutions, transactions, batch_size);
        }
        Commands::RunAll { ci_fast } => {
            let (iters, w_samp, p_samp, vdf_delays) = if ci_fast {
                (2usize, 80usize, 6usize, vec![256u32, 1024])
            } else {
                (5usize, 250usize, 14usize, vec![256u32, 1024, 4096])
            };
            let (arkworks_benchmarks, halo2_benchmarks) = run_bench_zk(&cli.out_dir, iters);
            let soundness_audit = run_audit(&cli.out_dir);
            let tvla_reports = run_tvla(&cli.out_dir, w_samp, p_samp, 8);
            let vdf_benchmarks = run_vdf(&cli.out_dir, 1024, &vdf_delays);
            let (oblivious_netting, leakage_evaluation) =
                run_netting_and_leakage(&cli.out_dir, 40, 3200, 16);

            let full = FullSuiteReport {
                arkworks_benchmarks,
                halo2_benchmarks,
                soundness_audit,
                tvla_reports,
                vdf_benchmarks,
                oblivious_netting,
                leakage_evaluation,
            };
            write_json(&cli.out_dir, "full_suite_report.json", &full);
        }
    }
}
