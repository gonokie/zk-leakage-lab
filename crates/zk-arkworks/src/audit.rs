use crate::circuit::enforce_u64_range;
use crate::hash::{mimc_hash2, mimc_hash2_var};
use ark_bn254::{Bn254, Fr};
use ark_groth16::Groth16;
use ark_r1cs_std::alloc::AllocVar;
use ark_r1cs_std::eq::EqGadget;
use ark_r1cs_std::fields::fp::FpVar;
use ark_r1cs_std::fields::FieldVar;
use ark_relations::r1cs::{ConstraintSynthesizer, ConstraintSystemRef, SynthesisError};
use ark_snark::SNARK;
use rand::SeedableRng;
use rand_chacha::ChaCha20Rng;
use serde::{Deserialize, Serialize};

/// Structured output from a differential vulnerable-vs-hardened soundness check.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SoundnessAuditFinding {
    pub vuln_id: String,
    pub vulnerability_class: String,
    pub vulnerable_constraints: usize,
    pub hardened_constraints: usize,
    pub forged_proof_accepted_on_vulnerable: bool,
    pub forged_proof_rejected_on_hardened: bool,
}

/// VULN-R1CS-01: Missing 64-bit range check allows BN254 finite-field underflow
/// so a spend of 1,000,000 from balance 100 wraps modulo p and verifies.
#[derive(Clone)]
struct BalanceWrapCircuit {
    old_balance: Fr,
    spend_amount: Fr,
    new_balance: Fr,
    hardened: bool,
}

impl ConstraintSynthesizer<Fr> for BalanceWrapCircuit {
    fn generate_constraints(self, cs: ConstraintSystemRef<Fr>) -> Result<(), SynthesisError> {
        let old_b = FpVar::new_witness(cs.clone(), || Ok(self.old_balance))?;
        let spend = FpVar::new_input(cs.clone(), || Ok(self.spend_amount))?;
        let new_b = FpVar::new_witness(cs.clone(), || Ok(self.new_balance))?;

        (&old_b - &spend).enforce_equal(&new_b)?;

        if self.hardened {
            enforce_u64_range(cs.clone(), &old_b)?;
            enforce_u64_range(cs.clone(), &spend)?;
            enforce_u64_range(cs, &new_b)?;
        }
        Ok(())
    }
}

/// VULN-R1CS-02: Missing booleanity constraint on `is_dummy` allows setting
/// `is_dummy = 2`, turning `(1 - is_dummy) * amount` into `-amount` and minting
/// unbounded balance inside a confidential transfer.
#[derive(Clone)]
struct DummyFlagCircuit {
    old_balance: Fr,
    amount: Fr,
    is_dummy: Fr,
    new_balance: Fr,
    hardened: bool,
}

impl ConstraintSynthesizer<Fr> for DummyFlagCircuit {
    fn generate_constraints(self, cs: ConstraintSystemRef<Fr>) -> Result<(), SynthesisError> {
        let old_b = FpVar::new_witness(cs.clone(), || Ok(self.old_balance))?;
        let amt = FpVar::new_witness(cs.clone(), || Ok(self.amount))?;
        let flag = FpVar::new_witness(cs.clone(), || Ok(self.is_dummy))?;
        let new_b = FpVar::new_input(cs.clone(), || Ok(self.new_balance))?;

        if self.hardened {
            let one = FpVar::one();
            (&flag * (&one - &flag)).enforce_equal(&FpVar::zero())?;
        }

        let effective = (FpVar::one() - &flag) * &amt;
        (&old_b - &effective).enforce_equal(&new_b)?;
        Ok(())
    }
}

/// VULN-R1CS-03: Unbound nullifier preimage permits generating distinct valid
/// nullifiers for the same secret note, enabling confidential double-spending.
#[derive(Clone)]
struct NullifierBindingCircuit {
    secret: Fr,
    nonce: Fr,
    rogue_nonce: Fr,
    note_commitment: Fr,
    nullifier: Fr,
    hardened: bool,
}

impl ConstraintSynthesizer<Fr> for NullifierBindingCircuit {
    fn generate_constraints(self, cs: ConstraintSystemRef<Fr>) -> Result<(), SynthesisError> {
        let secret = FpVar::new_witness(cs.clone(), || Ok(self.secret))?;
        let nonce = FpVar::new_witness(cs.clone(), || Ok(self.nonce))?;
        let rogue = FpVar::new_witness(cs.clone(), || Ok(self.rogue_nonce))?;
        let note_pub = FpVar::new_input(cs.clone(), || Ok(self.note_commitment))?;
        let null_pub = FpVar::new_input(cs.clone(), || Ok(self.nullifier))?;

        let computed_note = mimc_hash2_var(&secret, &nonce)?;
        computed_note.enforce_equal(&note_pub)?;

        let chosen_nonce = if self.hardened { &nonce } else { &rogue };
        let computed_null = mimc_hash2_var(&secret, chosen_nonce)?;
        computed_null.enforce_equal(&null_pub)?;
        Ok(())
    }
}

fn verify_groth16_pair<C>(
    setup_circuit: C,
    exploit_circuit: C,
    public_inputs: &[Fr],
    seed_byte: u8,
) -> (usize, bool)
where
    C: ConstraintSynthesizer<Fr> + Clone,
{
    let cs_count = ark_relations::r1cs::ConstraintSystem::<Fr>::new_ref();
    setup_circuit
        .clone()
        .generate_constraints(cs_count.clone())
        .expect("count constraints");
    let num_constraints = cs_count.num_constraints();

    let cs_check = ark_relations::r1cs::ConstraintSystem::<Fr>::new_ref();
    exploit_circuit
        .clone()
        .generate_constraints(cs_check.clone())
        .expect("exploit synthesis");
    if !cs_check.is_satisfied().unwrap_or(false) {
        return (num_constraints, false);
    }

    let mut rng = ChaCha20Rng::from_seed([seed_byte; 32]);
    let (pk, vk) =
        Groth16::<Bn254>::circuit_specific_setup(setup_circuit, &mut rng).expect("groth16 setup");
    let proof = Groth16::<Bn254>::prove(&pk, exploit_circuit, &mut rng).expect("groth16 prove");
    let verified = Groth16::<Bn254>::verify(&vk, public_inputs, &proof).unwrap_or(false);
    (num_constraints, verified)
}

/// Runs all three differential R1CS soundness audits with real Groth16 proofs.
pub fn run_r1cs_soundness_audit() -> Vec<SoundnessAuditFinding> {
    let mut findings = Vec::new();

    // 1. Field wrap-around exploit: spend 1,000,000 from balance 100
    let old_b = Fr::from(100u64);
    let spend = Fr::from(1_000_000u64);
    let wrapped_new_b = old_b - spend;

    let (v1_c, v1_ok) = verify_groth16_pair(
        BalanceWrapCircuit {
            old_balance: Fr::from(500u64),
            spend_amount: Fr::from(100u64),
            new_balance: Fr::from(400u64),
            hardened: false,
        },
        BalanceWrapCircuit {
            old_balance: old_b,
            spend_amount: spend,
            new_balance: wrapped_new_b,
            hardened: false,
        },
        &[spend],
        0x11,
    );
    let (h1_c, h1_ok) = verify_groth16_pair(
        BalanceWrapCircuit {
            old_balance: Fr::from(500u64),
            spend_amount: Fr::from(100u64),
            new_balance: Fr::from(400u64),
            hardened: true,
        },
        BalanceWrapCircuit {
            old_balance: old_b,
            spend_amount: spend,
            new_balance: wrapped_new_b,
            hardened: true,
        },
        &[spend],
        0x12,
    );
    findings.push(SoundnessAuditFinding {
        vuln_id: "VULN-R1CS-01".to_string(),
        vulnerability_class:
            "BN254 finite-field underflow wrap-around (missing 64-bit range check)".to_string(),
        vulnerable_constraints: v1_c,
        hardened_constraints: h1_c,
        forged_proof_accepted_on_vulnerable: v1_ok,
        forged_proof_rejected_on_hardened: !h1_ok,
    });

    // 2. Non-boolean dummy flag exploit: is_dummy = 2 mints +500,000 balance
    let minted_balance = Fr::from(100u64) + Fr::from(500_000u64);
    let (v2_c, v2_ok) = verify_groth16_pair(
        DummyFlagCircuit {
            old_balance: Fr::from(500u64),
            amount: Fr::from(100u64),
            is_dummy: Fr::from(0u64),
            new_balance: Fr::from(400u64),
            hardened: false,
        },
        DummyFlagCircuit {
            old_balance: Fr::from(100u64),
            amount: Fr::from(500_000u64),
            is_dummy: Fr::from(2u64),
            new_balance: minted_balance,
            hardened: false,
        },
        &[minted_balance],
        0x21,
    );
    let (h2_c, h2_ok) = verify_groth16_pair(
        DummyFlagCircuit {
            old_balance: Fr::from(500u64),
            amount: Fr::from(100u64),
            is_dummy: Fr::from(0u64),
            new_balance: Fr::from(400u64),
            hardened: true,
        },
        DummyFlagCircuit {
            old_balance: Fr::from(100u64),
            amount: Fr::from(500_000u64),
            is_dummy: Fr::from(2u64),
            new_balance: minted_balance,
            hardened: true,
        },
        &[minted_balance],
        0x22,
    );
    findings.push(SoundnessAuditFinding {
        vuln_id: "VULN-R1CS-02".to_string(),
        vulnerability_class: "Unconstrained dummy selector flag (is_dummy = 2 balance minting)"
            .to_string(),
        vulnerable_constraints: v2_c,
        hardened_constraints: h2_c,
        forged_proof_accepted_on_vulnerable: v2_ok,
        forged_proof_rejected_on_hardened: !h2_ok,
    });

    // 3. Unbound nullifier salt exploit: double-spend with fresh rogue nonce
    let sec = Fr::from(999111u64);
    let orig_nonce = Fr::from(42u64);
    let rogue_nonce = Fr::from(99u64);
    let note_comm = mimc_hash2(sec, orig_nonce);
    let forged_null = mimc_hash2(sec, rogue_nonce);
    let valid_null = mimc_hash2(sec, orig_nonce);

    let (v3_c, v3_ok) = verify_groth16_pair(
        NullifierBindingCircuit {
            secret: sec,
            nonce: orig_nonce,
            rogue_nonce: orig_nonce,
            note_commitment: note_comm,
            nullifier: valid_null,
            hardened: false,
        },
        NullifierBindingCircuit {
            secret: sec,
            nonce: orig_nonce,
            rogue_nonce,
            note_commitment: note_comm,
            nullifier: forged_null,
            hardened: false,
        },
        &[note_comm, forged_null],
        0x31,
    );
    let (h3_c, h3_ok) = verify_groth16_pair(
        NullifierBindingCircuit {
            secret: sec,
            nonce: orig_nonce,
            rogue_nonce: orig_nonce,
            note_commitment: note_comm,
            nullifier: valid_null,
            hardened: true,
        },
        NullifierBindingCircuit {
            secret: sec,
            nonce: orig_nonce,
            rogue_nonce,
            note_commitment: note_comm,
            nullifier: forged_null,
            hardened: true,
        },
        &[note_comm, forged_null],
        0x32,
    );
    findings.push(SoundnessAuditFinding {
        vuln_id: "VULN-R1CS-03".to_string(),
        vulnerability_class: "Unbound nullifier nonce (confidential double-spend forgery)"
            .to_string(),
        vulnerable_constraints: v3_c,
        hardened_constraints: h3_c,
        forged_proof_accepted_on_vulnerable: v3_ok,
        forged_proof_rejected_on_hardened: !h3_ok,
    });

    findings
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn all_three_r1cs_exploits_verify_on_vulnerable_and_fail_on_hardened() {
        let findings = run_r1cs_soundness_audit();
        assert_eq!(findings.len(), 3);
        for f in findings {
            assert!(
                f.forged_proof_accepted_on_vulnerable,
                "{} should accept forged proof on vulnerable circuit",
                f.vuln_id
            );
            assert!(
                f.forged_proof_rejected_on_hardened,
                "{} should reject forged proof on hardened circuit",
                f.vuln_id
            );
        }
    }
}
