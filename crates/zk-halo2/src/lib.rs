use ff::Field;
use halo2_proofs::{
    circuit::{AssignedCell, Layouter, SimpleFloorPlanner, Value},
    plonk::{
        create_proof, keygen_pk, keygen_vk, verify_proof, Advice, Circuit, Column,
        ConstraintSystem, Error, Expression, Instance, Selector, SingleVerifier, TableColumn,
    },
    poly::commitment::Params,
    transcript::{Blake2bRead, Blake2bWrite, Challenge255},
};
use pasta_curves::{EqAffine, Fp};
use rand::SeedableRng;
use rand_chacha::ChaCha20Rng;
use serde::{Deserialize, Serialize};
use std::time::Instant;

/// Number of 8-bit limbs decomposing a 64-bit unsigned financial value.
const NUM_BYTES: usize = 8;

/// PLONKish column and gate configuration for sound lookup-table compliance.
#[derive(Debug, Clone)]
pub struct LookupComplianceConfig {
    /// Advice columns:
    /// [0] old_balance, [1] amount, [2] is_dummy, [3] effective_amount,
    /// [4] new_balance, [5] epoch_spent, [6] epoch_cap, [7] remaining_cap
    pub state: [Column<Advice>; 8],
    /// Eight advice columns holding the 8 byte limbs (each lookup-checked in 0..=255).
    pub limbs: [Column<Advice>; NUM_BYTES],
    /// Advice column holding the recombined 64-bit value copy-constrained to `state`.
    pub recombined: Column<Advice>,
    /// Fixed lookup table holding values 0..=255.
    pub byte_table: TableColumn,
    /// Public instance column binding `epoch_cap`.
    pub instance: Column<Instance>,
    /// Selector for the custom balance + dummy + cap polynomial gate.
    pub q_compliance: Selector,
    /// Selector enabling both byte-limb recombination and 8-bit table lookups.
    pub q_range: Selector,
}

/// Transparent PLONKish circuit (Halo2 IPA over Pasta curves, zero trusted setup)
/// enforcing constant-shape dummy masking, balance conservation, per-epoch cap,
/// and sound 8-bit lookup-table 64-bit range checks bound via permutation copy constraints.
#[derive(Debug, Clone, Default)]
pub struct Halo2ComplianceCircuit {
    pub old_balance: Value<Fp>,
    pub amount: Value<Fp>,
    pub is_dummy: Value<Fp>,
    pub epoch_spent: Value<Fp>,
    pub epoch_cap: Value<Fp>,
}

impl Halo2ComplianceCircuit {
    pub fn new(
        old_balance: u64,
        amount: u64,
        is_dummy: bool,
        epoch_spent: u64,
        epoch_cap: u64,
    ) -> Self {
        Self {
            old_balance: Value::known(Fp::from(old_balance)),
            amount: Value::known(Fp::from(amount)),
            is_dummy: Value::known(Fp::from(u64::from(is_dummy))),
            epoch_spent: Value::known(Fp::from(epoch_spent)),
            epoch_cap: Value::known(Fp::from(epoch_cap)),
        }
    }

    /// Extracts little-endian 8-byte limbs from an Fp element for witness assignment.
    /// If the field element exceeds 2^64 - 1 (for example after finite-field wrap-around),
    /// the recombination gate rejects the witness because the lower 8 bytes cannot equal the field value.
    fn fp_low_bytes(v: Fp) -> [u8; NUM_BYTES] {
        let repr = ff::PrimeField::to_repr(&v);
        let mut out = [0u8; NUM_BYTES];
        out.copy_from_slice(&repr[..NUM_BYTES]);
        out
    }

    fn enforce_u64_lookup_range(
        config: &LookupComplianceConfig,
        layouter: &mut impl Layouter<Fp>,
        label: &str,
        target_cell: &AssignedCell<Fp, Fp>,
    ) -> Result<(), Error> {
        layouter.assign_region(
            || label,
            |mut region| {
                config.q_range.enable(&mut region, 0)?;
                let val = target_cell.value().copied();
                let bytes = val.map(Self::fp_low_bytes);

                for i in 0..NUM_BYTES {
                    let b_fp = bytes.map(|bs| Fp::from(u64::from(bs[i])));
                    region.assign_advice(|| "byte limb", config.limbs[i], 0, || b_fp)?;
                }

                let copied = target_cell.copy_advice(
                    || "recombined u64 target",
                    &mut region,
                    config.recombined,
                    0,
                )?;
                let _ = copied;
                Ok(())
            },
        )
    }
}

impl Circuit<Fp> for Halo2ComplianceCircuit {
    type Config = LookupComplianceConfig;
    type FloorPlanner = SimpleFloorPlanner;

    fn without_witnesses(&self) -> Self {
        Self::default()
    }

    fn configure(meta: &mut ConstraintSystem<Fp>) -> Self::Config {
        let state = std::array::from_fn(|_| meta.advice_column());
        for col in &state {
            meta.enable_equality(*col);
        }
        let limbs = std::array::from_fn(|_| meta.advice_column());
        let recombined = meta.advice_column();
        meta.enable_equality(recombined);

        let byte_table = meta.lookup_table_column();
        let instance = meta.instance_column();
        meta.enable_equality(instance);

        let q_compliance = meta.selector();
        let q_range = meta.complex_selector();

        // Custom degree-3 PLONKish gate combining four compliance predicates in 1 row.
        meta.create_gate("constant-shape compliance gate", |meta| {
            let s = meta.query_selector(q_compliance);
            let old_b = meta.query_advice(state[0], halo2_proofs::poly::Rotation::cur());
            let amt = meta.query_advice(state[1], halo2_proofs::poly::Rotation::cur());
            let dummy = meta.query_advice(state[2], halo2_proofs::poly::Rotation::cur());
            let eff = meta.query_advice(state[3], halo2_proofs::poly::Rotation::cur());
            let new_b = meta.query_advice(state[4], halo2_proofs::poly::Rotation::cur());
            let spent = meta.query_advice(state[5], halo2_proofs::poly::Rotation::cur());
            let cap = meta.query_advice(state[6], halo2_proofs::poly::Rotation::cur());
            let rem = meta.query_advice(state[7], halo2_proofs::poly::Rotation::cur());

            let one = Expression::Constant(Fp::ONE);
            vec![
                // 1. Booleanity of dummy flag: dummy * (1 - dummy) = 0
                s.clone() * dummy.clone() * (one.clone() - dummy.clone()),
                // 2. Constant-shape effective transfer: eff = (1 - dummy) * amt
                s.clone() * (eff.clone() - (one - dummy) * amt),
                // 3. Balance conservation: old_b - eff - new_b = 0
                s.clone() * (old_b - eff.clone() - new_b),
                // 4. Epoch cap conservation: cap - spent - eff - rem = 0
                s * (cap - spent - eff - rem),
            ]
        });

        // Sound 64-bit byte-recombination gate: recombined == sum_{i=0}^7 limbs[i] * 256^i.
        meta.create_gate("u64 byte recombination gate", |meta| {
            let q = meta.query_selector(q_range);
            let target = meta.query_advice(recombined, halo2_proofs::poly::Rotation::cur());
            let mut sum = Expression::Constant(Fp::ZERO);
            let mut factor = Fp::ONE;
            for limb_col in limbs {
                let limb = meta.query_advice(limb_col, halo2_proofs::poly::Rotation::cur());
                sum = sum + limb * Expression::Constant(factor);
                factor *= Fp::from(256u64);
            }
            vec![q * (target - sum)]
        });

        // Eight parallel byte-range lookups proving every limb lies in [0..=255].
        for limb_col in limbs {
            meta.lookup(move |meta| {
                let q = meta.query_selector(q_range);
                let limb = meta.query_advice(limb_col, halo2_proofs::poly::Rotation::cur());
                vec![(q * limb, byte_table)]
            });
        }

        LookupComplianceConfig {
            state,
            limbs,
            recombined,
            byte_table,
            instance,
            q_compliance,
            q_range,
        }
    }

    fn synthesize(
        &self,
        config: Self::Config,
        mut layouter: impl Layouter<Fp>,
    ) -> Result<(), Error> {
        // Load 8-bit lookup table [0..=255] once.
        layouter.assign_table(
            || "u8 lookup table",
            |mut table| {
                for v in 0u64..256 {
                    table.assign_cell(
                        || "byte entry",
                        config.byte_table,
                        v as usize,
                        || Value::known(Fp::from(v)),
                    )?;
                }
                Ok(())
            },
        )?;

        let eff_val = self
            .amount
            .zip(self.is_dummy)
            .map(|(a, d)| (Fp::ONE - d) * a);
        let new_b_val = self.old_balance.zip(eff_val).map(|(ob, e)| ob - e);
        let rem_cap_val = self
            .epoch_cap
            .zip(self.epoch_spent)
            .zip(eff_val)
            .map(|((c, sp), e)| c - sp - e);

        // Assign main compliance row and collect cells for permutation constraints.
        let (old_b_cell, amt_cell, new_b_cell, spent_cell, cap_cell, rem_cell) = layouter
            .assign_region(
                || "compliance row",
                |mut region| {
                    config.q_compliance.enable(&mut region, 0)?;
                    let c0 = region.assign_advice(
                        || "old_balance",
                        config.state[0],
                        0,
                        || self.old_balance,
                    )?;
                    let c1 =
                        region.assign_advice(|| "amount", config.state[1], 0, || self.amount)?;
                    region.assign_advice(|| "is_dummy", config.state[2], 0, || self.is_dummy)?;
                    region.assign_advice(|| "effective_amount", config.state[3], 0, || eff_val)?;
                    let c4 =
                        region.assign_advice(|| "new_balance", config.state[4], 0, || new_b_val)?;
                    let c5 = region.assign_advice(
                        || "epoch_spent",
                        config.state[5],
                        0,
                        || self.epoch_spent,
                    )?;
                    let c6 = region.assign_advice(
                        || "epoch_cap",
                        config.state[6],
                        0,
                        || self.epoch_cap,
                    )?;
                    let c7 = region.assign_advice(
                        || "remaining_cap",
                        config.state[7],
                        0,
                        || rem_cap_val,
                    )?;
                    Ok((c0, c1, c4, c5, c6, c7))
                },
            )?;

        layouter.constrain_instance(cap_cell.cell(), config.instance, 0)?;

        // Bind all 5 unsigned 64-bit quantities to sound 8-bit lookup range proofs.
        Self::enforce_u64_lookup_range(&config, &mut layouter, "range old_balance", &old_b_cell)?;
        Self::enforce_u64_lookup_range(&config, &mut layouter, "range amount", &amt_cell)?;
        Self::enforce_u64_lookup_range(&config, &mut layouter, "range new_balance", &new_b_cell)?;
        Self::enforce_u64_lookup_range(&config, &mut layouter, "range epoch_spent", &spent_cell)?;
        Self::enforce_u64_lookup_range(&config, &mut layouter, "range remaining_cap", &rem_cell)?;

        Ok(())
    }
}

/// End-to-end Halo2 IPA PLONKish benchmark metrics.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Halo2BenchMetrics {
    pub backend: String,
    pub k_log2_rows: u32,
    pub domain_rows: usize,
    pub trusted_setup_required: bool,
    pub keygen_ms: f64,
    pub mean_prove_ms: f64,
    pub mean_verify_ms: f64,
    pub proof_bytes: usize,
}

/// Benchmarks real Halo2 IPA keygen, proof generation, proof size, and
/// cryptographic verification with zero trusted setup.
pub fn benchmark_halo2_ipa(k: u32, iterations: usize) -> Halo2BenchMetrics {
    let params: Params<EqAffine> = Params::new(k);
    let empty_circuit = Halo2ComplianceCircuit::default();

    let t_kg = Instant::now();
    let vk = keygen_vk(&params, &empty_circuit).expect("halo2 keygen_vk");
    let pk = keygen_pk(&params, vk.clone(), &empty_circuit).expect("halo2 keygen_pk");
    let keygen_ms = t_kg.elapsed().as_secs_f64() * 1000.0;

    let mut rng = ChaCha20Rng::from_seed([0x77; 32]);
    let mut prove_ms = 0.0;
    let mut verify_ms = 0.0;
    let mut proof_bytes = 0usize;

    let epoch_cap = 1_000_000u64;
    let public_inputs = [Fp::from(epoch_cap)];

    for i in 0..iterations {
        let circuit = Halo2ComplianceCircuit::new(
            500_000,
            120_000 + (i as u64) * 1_000,
            i % 2 == 1,
            50_000,
            epoch_cap,
        );

        let t_p = Instant::now();
        let mut transcript = Blake2bWrite::<_, EqAffine, Challenge255<_>>::init(vec![]);
        create_proof(
            &params,
            &pk,
            &[circuit],
            &[&[&public_inputs[..]]],
            &mut rng,
            &mut transcript,
        )
        .expect("halo2 create_proof");
        let proof = transcript.finalize();
        prove_ms += t_p.elapsed().as_secs_f64() * 1000.0;
        proof_bytes = proof.len();

        let t_v = Instant::now();
        let strategy = SingleVerifier::new(&params);
        let mut v_transcript = Blake2bRead::<_, EqAffine, Challenge255<_>>::init(&proof[..]);
        verify_proof(
            &params,
            &vk,
            strategy,
            &[&[&public_inputs[..]]],
            &mut v_transcript,
        )
        .expect("halo2 verify_proof");
        verify_ms += t_v.elapsed().as_secs_f64() * 1000.0;
    }

    let n = iterations.max(1) as f64;
    Halo2BenchMetrics {
        backend: "Halo2 PLONKish IPA (Pasta, 8-bit lookups)".to_string(),
        k_log2_rows: k,
        domain_rows: 1usize << k,
        trusted_setup_required: false,
        keygen_ms,
        mean_prove_ms: prove_ms / n,
        mean_verify_ms: verify_ms / n,
        proof_bytes,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use halo2_proofs::dev::MockProver;

    #[test]
    fn halo2_accepts_valid_and_rejects_underflow_and_non_boolean_flag() {
        let k = 10;
        let cap = 1_000_000u64;

        let real_tx = Halo2ComplianceCircuit::new(500_000, 120_000, false, 50_000, cap);
        let prover_real =
            MockProver::run(k, &real_tx, vec![vec![Fp::from(cap)]]).expect("mock real");
        assert_eq!(prover_real.verify(), Ok(()));

        let dummy_tx = Halo2ComplianceCircuit::new(500_000, 900_000, true, 50_000, cap);
        let prover_dummy =
            MockProver::run(k, &dummy_tx, vec![vec![Fp::from(cap)]]).expect("mock dummy");
        assert_eq!(prover_dummy.verify(), Ok(()));

        // Spend exceeding old_balance wraps modulo p -> caught by 8-bit lookup recombination!
        let underflow_tx = Halo2ComplianceCircuit::new(100, 500_000, false, 0, cap);
        let prover_underflow =
            MockProver::run(k, &underflow_tx, vec![vec![Fp::from(cap)]]).expect("mock underflow");
        assert!(prover_underflow.verify().is_err());

        // Non-boolean dummy flag (= 2) must fail custom polynomial gate.
        let forged_flag = Halo2ComplianceCircuit {
            old_balance: Value::known(Fp::from(100u64)),
            amount: Value::known(Fp::from(50_000u64)),
            is_dummy: Value::known(Fp::from(2u64)),
            epoch_spent: Value::known(Fp::from(0u64)),
            epoch_cap: Value::known(Fp::from(cap)),
        };
        let prover_bad =
            MockProver::run(k, &forged_flag, vec![vec![Fp::from(cap)]]).expect("mock bad");
        assert!(prover_bad.verify().is_err());
    }

    #[test]
    fn halo2_ipa_real_proof_and_verification_succeed() {
        let m = benchmark_halo2_ipa(10, 2);
        assert!(!m.trusted_setup_required);
        assert!(m.proof_bytes > 0);
    }
}
