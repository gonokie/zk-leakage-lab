use ark_bn254::Fr;
use ark_ff::PrimeField;
use ark_r1cs_std::fields::fp::FpVar;
use ark_r1cs_std::fields::FieldVar;
use ark_relations::r1cs::SynthesisError;
use sha2::{Digest, Sha256};

/// Number of MiMC-7 permutation rounds over BN254 scalar field Fr.
pub const MIMC_ROUNDS: usize = 64;

/// Deterministically derives domain-separated round constants via SHA-256.
pub fn mimc_round_constants() -> Vec<Fr> {
    let mut constants = Vec::with_capacity(MIMC_ROUNDS);
    for round in 0..MIMC_ROUNDS {
        let mut hasher = Sha256::new();
        hasher.update(b"zk-leakage-lab:mimc7:bn254:v1:");
        hasher.update((round as u32).to_le_bytes());
        let digest = hasher.finalize();
        constants.push(Fr::from_le_bytes_mod_order(&digest));
    }
    constants
}

/// Native MiMC-7 Miyaguchi-Preneel 2-to-1 compression function over BN254 Fr.
pub fn mimc_hash2(left: Fr, right: Fr) -> Fr {
    let constants = mimc_round_constants();
    let mut state = left;
    let key = right;

    for c in constants {
        let t = state + key + c;
        let t2 = t * t;
        let t4 = t2 * t2;
        let t6 = t4 * t2;
        state = t6 * t;
    }

    state + left + right
}

/// R1CS gadget implementing the exact MiMC-7 2-to-1 compression function.
/// Uses 4 R1CS multiplications per round (256 constraints per hash).
pub fn mimc_hash2_var(left: &FpVar<Fr>, right: &FpVar<Fr>) -> Result<FpVar<Fr>, SynthesisError> {
    let constants = mimc_round_constants();
    let mut state = left.clone();

    for c in constants {
        let t = &state + right + FpVar::constant(c);
        let t2 = &t * &t;
        let t4 = &t2 * &t2;
        let t6 = &t4 * &t2;
        state = &t6 * &t;
    }

    Ok(state + left + right)
}

#[cfg(test)]
mod tests {
    use super::*;
    use ark_r1cs_std::alloc::AllocVar;
    use ark_r1cs_std::R1CSVar;
    use ark_relations::r1cs::ConstraintSystem;

    #[test]
    fn mimc_gadget_matches_native_hash() {
        let a = Fr::from(123456789u64);
        let b = Fr::from(987654321u64);
        let expected = mimc_hash2(a, b);

        let cs = ConstraintSystem::<Fr>::new_ref();
        let a_var = FpVar::new_witness(cs.clone(), || Ok(a)).expect("alloc a");
        let b_var = FpVar::new_witness(cs.clone(), || Ok(b)).expect("alloc b");
        let out_var = mimc_hash2_var(&a_var, &b_var).expect("mimc gadget");

        assert!(cs.is_satisfied().expect("cs check"));
        assert_eq!(out_var.value().expect("value"), expected);
    }
}
