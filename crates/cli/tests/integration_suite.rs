use oblivious_netting::{run_leakage_quantification, run_oblivious_netting};
use sidechannel_harness::run_tvla_timing_suite;
use zk_arkworks::{benchmark_arkworks_groth16, run_r1cs_soundness_audit};
use zk_common::{generate_iso20022_workload, WorkloadConfig};
use zk_halo2::benchmark_halo2_ipa;
use zk_vdf_posw::benchmark_vdf_schemes;

#[test]
fn end_to_end_cross_crate_pipeline_verifies() {
    // 1. Arkworks BN254 Groth16 circuit + parallel verify
    let ark = benchmark_arkworks_groth16(8, 2);
    assert!(ark.num_constraints > 3_000);
    assert!(ark.proof_bytes > 0);
    assert!(ark.parallel_verify_tps > 1.0);

    // 2. Halo2 transparent IPA lookup circuit
    let halo = benchmark_halo2_ipa(10, 2);
    assert!(!halo.trusted_setup_required);
    assert!(halo.proof_bytes > 0);

    // 3. Differential soundness audit catches all 3 R1CS bug classes
    let audit = run_r1cs_soundness_audit();
    assert_eq!(audit.len(), 3);
    assert!(audit.iter().all(|f| f.forged_proof_accepted_on_vulnerable));
    assert!(audit.iter().all(|f| f.forged_proof_rejected_on_hardened));

    // 4. TVLA timing side-channel harness distinguishes naive branching vs constant-shape
    let tvla = run_tvla_timing_suite(50, 2, 8);
    assert!(tvla[0].leakage_detected);
    assert!(tvla[1].timing_auroc < tvla[0].timing_auroc);

    // 5. Pietrzak vs Wesolowski PoE verification
    let vdf = benchmark_vdf_schemes(512, &[128]);
    assert_eq!(vdf.len(), 2);
    assert!(vdf.iter().all(|r| r.verified));
    assert!(vdf[1].proof_bytes < vdf[0].proof_bytes);

    // 6. 3-party oblivious netting & ISO 20022 leakage collapse
    let cfg = WorkloadConfig {
        num_institutions: 24,
        num_transactions: 1_000,
        ..Default::default()
    };
    let txs = generate_iso20022_workload(&cfg);
    let net = run_oblivious_netting(&txs, cfg.num_institutions as usize);
    assert!(net.exact_match_with_plaintext);
    assert!(net.beaver_fee_check_exact);

    let leak = run_leakage_quantification(&txs, 16);
    assert!(leak[0].value_tier_acc_pct > 80.0);
    assert!(leak[2].mutual_info_bits < 1e-6);
    assert!((leak[2].tier1_hub_auroc - 0.5).abs() < 0.02);
}
