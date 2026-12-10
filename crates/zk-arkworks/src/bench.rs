use crate::circuit::ConfidentialComplianceCircuit;
use crate::hash::mimc_hash2;
use crate::merkle::{MiMCMerkleTree, SortedSanctionsTree};
use ark_bn254::{Bn254, Fr};
use ark_groth16::Groth16;
use ark_relations::r1cs::{ConstraintSynthesizer, ConstraintSystem};
use ark_serialize::CanonicalSerialize;
use ark_snark::SNARK;
use rand::SeedableRng;
use rand_chacha::ChaCha20Rng;
use rayon::prelude::*;
use serde::{Deserialize, Serialize};
use std::time::Instant;

/// End-to-end Arkworks BN254 Groth16 benchmark metrics for a fixed Merkle depth.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ArkworksBenchMetrics {
    pub backend: String,
    pub merkle_depth: usize,
    pub max_institutions: usize,
    pub num_constraints: usize,
    pub setup_ms: f64,
    pub mean_prove_ms: f64,
    pub mean_verify_ms: f64,
    pub proof_bytes: usize,
    pub parallel_verify_tps: f64,
}

/// Runs a real BN254 Groth16 setup, multi-run proving, verification, proof-byte
/// measurement, and parallel verification throughput benchmark.
pub fn benchmark_arkworks_groth16(depth: usize, iterations: usize) -> ArkworksBenchMetrics {
    let leaves: Vec<Fr> = (1u64..=16)
        .map(|id| mimc_hash2(Fr::from(id * 10), Fr::from(id * 777)))
        .collect();
    let wl = MiMCMerkleTree::new(depth, &leaves);
    let sanc = SortedSanctionsTree::new(depth, &[5, 15, 25, 35, 95, 155]);

    let circuit = ConfidentialComplianceCircuit::build_valid(
        depth,
        &wl,
        &sanc,
        1,
        20,
        Fr::from(2 * 777u64),
        Fr::from(5001u64),
        500_000,
        120_000,
        7,
        50_000,
        1_000_000,
        false,
    );

    let cs = ConstraintSystem::<Fr>::new_ref();
    circuit
        .clone()
        .generate_constraints(cs.clone())
        .expect("constraint count");
    let num_constraints = cs.num_constraints();

    let mut rng = ChaCha20Rng::from_seed([0x42; 32]);
    let t_setup = Instant::now();
    let (pk, vk) =
        Groth16::<Bn254>::circuit_specific_setup(circuit.clone(), &mut rng).expect("groth16 setup");
    let setup_ms = t_setup.elapsed().as_secs_f64() * 1000.0;

    let mut prove_total_ms = 0.0;
    let mut verify_total_ms = 0.0;
    let mut proofs = Vec::with_capacity(iterations);

    for i in 0..iterations {
        let c_i = ConfidentialComplianceCircuit::build_valid(
            depth,
            &wl,
            &sanc,
            1,
            20,
            Fr::from(2 * 777u64),
            Fr::from(6000u64 + i as u64),
            500_000,
            120_000,
            7,
            50_000,
            1_000_000,
            i % 2 == 1,
        );
        let pi_i = c_i.public_inputs();

        let t_p = Instant::now();
        let proof = Groth16::<Bn254>::prove(&pk, c_i, &mut rng).expect("prove");
        prove_total_ms += t_p.elapsed().as_secs_f64() * 1000.0;

        let t_v = Instant::now();
        let ok = Groth16::<Bn254>::verify(&vk, &pi_i, &proof).expect("verify");
        assert!(ok, "Groth16 verification must succeed");
        verify_total_ms += t_v.elapsed().as_secs_f64() * 1000.0;

        proofs.push((proof, pi_i));
    }

    let proof_bytes = proofs[0].0.compressed_size();

    // Measure multi-core parallel verification throughput across 32 proofs.
    let batch_size = 32usize;
    let batch: Vec<_> = (0..batch_size)
        .map(|i| proofs[i % proofs.len()].clone())
        .collect();
    let t_par = Instant::now();
    let all_valid = batch
        .par_iter()
        .all(|(p, pi)| Groth16::<Bn254>::verify(&vk, pi, p).unwrap_or(false));
    assert!(all_valid);
    let par_secs = t_par.elapsed().as_secs_f64().max(1e-9);
    let parallel_verify_tps = (batch_size as f64) / par_secs;

    let n = iterations.max(1) as f64;
    ArkworksBenchMetrics {
        backend: "Arkworks Groth16 (BN254, R1CS)".to_string(),
        merkle_depth: depth,
        max_institutions: 1usize << depth,
        num_constraints,
        setup_ms,
        mean_prove_ms: prove_total_ms / n,
        mean_verify_ms: verify_total_ms / n,
        proof_bytes,
        parallel_verify_tps,
    }
}
