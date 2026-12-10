use crate::hash::{mimc_hash2, mimc_hash2_var};
use crate::merkle::{
    MerkleProof, MiMCMerkleTree, SanctionsNonMembershipWitness, SortedSanctionsTree,
};
use ark_bn254::Fr;
use ark_ff::{BigInteger, Field, PrimeField};
use ark_r1cs_std::alloc::AllocVar;
use ark_r1cs_std::boolean::Boolean;
use ark_r1cs_std::eq::EqGadget;
use ark_r1cs_std::fields::fp::FpVar;
use ark_r1cs_std::fields::FieldVar;
use ark_r1cs_std::R1CSVar;
use ark_relations::r1cs::{ConstraintSynthesizer, ConstraintSystemRef, SynthesisError};

/// Enforces that `val` represents an unsigned integer in `[0, 2^64 - 1]` via
/// explicit 64-bit binary decomposition in R1CS.
pub fn enforce_u64_range(
    cs: ConstraintSystemRef<Fr>,
    val: &FpVar<Fr>,
) -> Result<(), SynthesisError> {
    let bits_val: Vec<bool> = match val.value() {
        Ok(v) => v.into_bigint().to_bits_le().into_iter().take(64).collect(),
        Err(_) => vec![false; 64],
    };

    let mut acc = FpVar::zero();
    let mut coeff = Fr::from(1u64);
    for bit_b in bits_val {
        let bit = Boolean::new_witness(cs.clone(), || Ok(bit_b))?;
        acc += FpVar::from(bit) * FpVar::constant(coeff);
        coeff.double_in_place();
    }
    acc.enforce_equal(val)?;
    Ok(())
}

/// Verifies a fixed-depth binary MiMC Merkle path in R1CS without branching.
fn enforce_merkle_inclusion(
    cs: ConstraintSystemRef<Fr>,
    leaf: &FpVar<Fr>,
    expected_root: &FpVar<Fr>,
    siblings: &[Fr],
    is_right: &[bool],
) -> Result<(), SynthesisError> {
    let mut current = leaf.clone();
    for (sib_val, &right_val) in siblings.iter().zip(is_right.iter()) {
        let sibling = FpVar::new_witness(cs.clone(), || Ok(*sib_val))?;
        let is_right_var = Boolean::new_witness(cs.clone(), || Ok(right_val))?;

        let left = is_right_var.select(&sibling, &current)?;
        let right = is_right_var.select(&current, &sibling)?;
        current = mimc_hash2_var(&left, &right)?;
    }
    current.enforce_equal(expected_root)?;
    Ok(())
}

/// Complete six-predicate constant-shape institutional compliance circuit over BN254.
#[derive(Debug, Clone)]
pub struct ConfidentialComplianceCircuit {
    pub depth: usize,

    // Public inputs (6 field elements)
    pub whitelist_root: Fr,
    pub sanctions_root: Fr,
    pub epoch_id: Fr,
    pub epoch_cap: u64,
    pub nullifier: Fr,
    pub tx_commitment: Fr,

    // Private witnesses
    pub entity_id: u64,
    pub sender_secret: Fr,
    pub nonce: Fr,
    pub old_balance: u64,
    pub amount: u64,
    pub epoch_spent: u64,
    pub is_dummy: bool,
    pub whitelist_proof: MerkleProof,
    pub sanctions_witness: SanctionsNonMembershipWitness,
}

impl ConfidentialComplianceCircuit {
    /// Builds a valid witness and matching public inputs for either a real
    /// settlement or an indistinguishable constant-shape dummy cover transaction.
    #[allow(clippy::too_many_arguments)]
    pub fn build_valid(
        depth: usize,
        whitelist: &MiMCMerkleTree,
        sanctions: &SortedSanctionsTree,
        entity_index: usize,
        entity_id: u64,
        sender_secret: Fr,
        nonce: Fr,
        old_balance: u64,
        amount: u64,
        epoch_id: u64,
        epoch_spent: u64,
        epoch_cap: u64,
        is_dummy: bool,
    ) -> Self {
        let effective_amount = if is_dummy { 0 } else { amount };
        assert!(
            old_balance >= effective_amount,
            "insufficient balance for valid witness"
        );
        assert!(
            epoch_spent + effective_amount <= epoch_cap,
            "epoch cap exceeded for valid witness"
        );

        let new_balance = old_balance - effective_amount;
        let epoch_fr = Fr::from(epoch_id);
        let nullifier = mimc_hash2(sender_secret, nonce);
        let inner_comm = mimc_hash2(Fr::from(effective_amount), epoch_fr);
        let tx_commitment = mimc_hash2(Fr::from(new_balance), inner_comm);

        let whitelist_proof = whitelist.prove(entity_index);
        let sanctions_witness = sanctions
            .prove_non_membership(entity_id)
            .expect("entity must not be sanctioned");

        Self {
            depth,
            whitelist_root: whitelist.root(),
            sanctions_root: sanctions.root(),
            epoch_id: epoch_fr,
            epoch_cap,
            nullifier,
            tx_commitment,
            entity_id,
            sender_secret,
            nonce,
            old_balance,
            amount,
            epoch_spent,
            is_dummy,
            whitelist_proof,
            sanctions_witness,
        }
    }

    pub fn public_inputs(&self) -> Vec<Fr> {
        vec![
            self.whitelist_root,
            self.sanctions_root,
            self.epoch_id,
            Fr::from(self.epoch_cap),
            self.nullifier,
            self.tx_commitment,
        ]
    }
}

impl ConstraintSynthesizer<Fr> for ConfidentialComplianceCircuit {
    fn generate_constraints(self, cs: ConstraintSystemRef<Fr>) -> Result<(), SynthesisError> {
        // 1. Public inputs
        let wl_root = FpVar::new_input(cs.clone(), || Ok(self.whitelist_root))?;
        let sanc_root = FpVar::new_input(cs.clone(), || Ok(self.sanctions_root))?;
        let epoch_id = FpVar::new_input(cs.clone(), || Ok(self.epoch_id))?;
        let epoch_cap = FpVar::new_input(cs.clone(), || Ok(Fr::from(self.epoch_cap)))?;
        let nullifier_pub = FpVar::new_input(cs.clone(), || Ok(self.nullifier))?;
        let tx_comm_pub = FpVar::new_input(cs.clone(), || Ok(self.tx_commitment))?;

        // 2. Private witnesses
        let entity_id = FpVar::new_witness(cs.clone(), || Ok(Fr::from(self.entity_id)))?;
        let sender_secret = FpVar::new_witness(cs.clone(), || Ok(self.sender_secret))?;
        let nonce = FpVar::new_witness(cs.clone(), || Ok(self.nonce))?;
        let old_balance = FpVar::new_witness(cs.clone(), || Ok(Fr::from(self.old_balance)))?;
        let amount = FpVar::new_witness(cs.clone(), || Ok(Fr::from(self.amount)))?;
        let epoch_spent = FpVar::new_witness(cs.clone(), || Ok(Fr::from(self.epoch_spent)))?;
        let is_dummy = Boolean::new_witness(cs.clone(), || Ok(self.is_dummy))?;

        // Range checks on base monetary inputs
        enforce_u64_range(cs.clone(), &old_balance)?;
        enforce_u64_range(cs.clone(), &amount)?;
        enforce_u64_range(cs.clone(), &epoch_spent)?;

        // Predicate 1: Constant-shape dummy masking & balance conservation
        // effective_amount = 0 if is_dummy else amount
        let zero = FpVar::zero();
        let effective_amount = is_dummy.select(&zero, &amount)?;
        let new_balance = &old_balance - &effective_amount;
        enforce_u64_range(cs.clone(), &new_balance)?;

        // Predicate 2: Per-epoch cumulative transfer cap
        let new_epoch_spent = &epoch_spent + &effective_amount;
        let remaining_cap = &epoch_cap - &new_epoch_spent;
        enforce_u64_range(cs.clone(), &remaining_cap)?;

        // Predicate 3: Deterministic nullifier binding
        let computed_nullifier = mimc_hash2_var(&sender_secret, &nonce)?;
        computed_nullifier.enforce_equal(&nullifier_pub)?;

        // Predicate 4: Constant-shape transaction commitment
        let inner_comm = mimc_hash2_var(&effective_amount, &epoch_id)?;
        let computed_comm = mimc_hash2_var(&new_balance, &inner_comm)?;
        computed_comm.enforce_equal(&tx_comm_pub)?;

        // Predicate 5: Whitelist Merkle membership
        let wl_leaf = mimc_hash2_var(&entity_id, &sender_secret)?;
        enforce_merkle_inclusion(
            cs.clone(),
            &wl_leaf,
            &wl_root,
            &self.whitelist_proof.siblings,
            &self.whitelist_proof.is_right,
        )?;

        // Predicate 6: Sorted Indexed Merkle Tree sanctions non-membership
        // Proves low_id < entity_id < next_id AND H(low_id, next_id) in sanctions_root.
        let low_id =
            FpVar::new_witness(cs.clone(), || Ok(Fr::from(self.sanctions_witness.low_id)))?;
        let next_id =
            FpVar::new_witness(cs.clone(), || Ok(Fr::from(self.sanctions_witness.next_id)))?;

        let one = FpVar::one();
        let low_gap = &entity_id - &low_id - &one;
        let high_gap = &next_id - &entity_id - &one;
        enforce_u64_range(cs.clone(), &low_gap)?;
        enforce_u64_range(cs.clone(), &high_gap)?;

        let sanc_leaf = mimc_hash2_var(&low_id, &next_id)?;
        enforce_merkle_inclusion(
            cs,
            &sanc_leaf,
            &sanc_root,
            &self.sanctions_witness.proof.siblings,
            &self.sanctions_witness.proof.is_right,
        )?;

        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ark_relations::r1cs::ConstraintSystem;

    #[test]
    fn real_and_dummy_circuits_have_identical_r1cs_shape() {
        let depth = 8;
        let leaves: Vec<Fr> = (1u64..=8)
            .map(|id| mimc_hash2(Fr::from(id * 10), Fr::from(id * 777)))
            .collect();
        let wl = MiMCMerkleTree::new(depth, &leaves);
        let sanc = SortedSanctionsTree::new(depth, &[5, 15, 25, 35]);

        let real_c = ConfidentialComplianceCircuit::build_valid(
            depth,
            &wl,
            &sanc,
            1,
            20,
            Fr::from(2 * 777u64),
            Fr::from(1001u64),
            500_000,
            120_000,
            7,
            50_000,
            1_000_000,
            false,
        );
        let dummy_c = ConfidentialComplianceCircuit::build_valid(
            depth,
            &wl,
            &sanc,
            1,
            20,
            Fr::from(2 * 777u64),
            Fr::from(1002u64),
            500_000,
            999_999,
            7,
            50_000,
            1_000_000,
            true,
        );

        let cs_real = ConstraintSystem::<Fr>::new_ref();
        real_c
            .generate_constraints(cs_real.clone())
            .expect("real synthesis");
        assert!(cs_real.is_satisfied().expect("real satisfied"));

        let cs_dummy = ConstraintSystem::<Fr>::new_ref();
        dummy_c
            .generate_constraints(cs_dummy.clone())
            .expect("dummy synthesis");
        assert!(cs_dummy.is_satisfied().expect("dummy satisfied"));

        assert_eq!(cs_real.num_constraints(), cs_dummy.num_constraints());
    }
}
