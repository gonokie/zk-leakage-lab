use crate::hash::mimc_hash2;
use ark_bn254::Fr;

/// Binary Merkle inclusion proof for fixed-depth R1CS verification.
#[derive(Debug, Clone)]
pub struct MerkleProof {
    pub siblings: Vec<Fr>,
    /// `false` means current node is left child, `true` means right child.
    pub is_right: Vec<bool>,
}

/// Fixed-depth binary MiMC Merkle tree supporting arbitrary institutional sets.
#[derive(Debug, Clone)]
pub struct MiMCMerkleTree {
    pub depth: usize,
    pub zero_hashes: Vec<Fr>,
    layers: Vec<Vec<Fr>>,
}

impl MiMCMerkleTree {
    pub fn new(depth: usize, leaves: &[Fr]) -> Self {
        let capacity = 1usize << depth;
        assert!(
            leaves.len() <= capacity,
            "leaf count {} exceeds capacity {}",
            leaves.len(),
            capacity
        );

        let mut zero_hashes = Vec::with_capacity(depth + 1);
        zero_hashes.push(Fr::from(0u64));
        for d in 0..depth {
            let z = zero_hashes[d];
            zero_hashes.push(mimc_hash2(z, z));
        }

        // Only populate active prefix plus padding pairs for efficiency at large depth.
        let mut current = if leaves.is_empty() {
            vec![zero_hashes[0]]
        } else {
            leaves.to_vec()
        };

        let mut layers = Vec::with_capacity(depth + 1);
        layers.push(current.clone());

        for &zero_d in zero_hashes.iter().take(depth) {
            let mut next_len = current.len().div_ceil(2);
            if next_len == 0 {
                next_len = 1;
            }
            let mut next_layer = Vec::with_capacity(next_len);
            for i in 0..next_len {
                let left = current[2 * i];
                let right = if 2 * i + 1 < current.len() {
                    current[2 * i + 1]
                } else {
                    zero_d
                };
                next_layer.push(mimc_hash2(left, right));
            }
            layers.push(next_layer.clone());
            current = next_layer;
        }

        Self {
            depth,
            zero_hashes,
            layers,
        }
    }

    pub fn root(&self) -> Fr {
        self.layers[self.depth][0]
    }

    pub fn prove(&self, index: usize) -> MerkleProof {
        let mut siblings = Vec::with_capacity(self.depth);
        let mut is_right = Vec::with_capacity(self.depth);
        let mut idx = index;

        for d in 0..self.depth {
            let right_flag = (idx & 1) == 1;
            let sibling_idx = if right_flag { idx - 1 } else { idx + 1 };
            let sibling = self.layers[d]
                .get(sibling_idx)
                .copied()
                .unwrap_or(self.zero_hashes[d]);
            siblings.push(sibling);
            is_right.push(right_flag);
            idx >>= 1;
        }

        MerkleProof { siblings, is_right }
    }

    pub fn verify_native(root: Fr, leaf: Fr, proof: &MerkleProof) -> bool {
        let mut curr = leaf;
        for (sib, &right) in proof.siblings.iter().zip(proof.is_right.iter()) {
            curr = if right {
                mimc_hash2(*sib, curr)
            } else {
                mimc_hash2(curr, *sib)
            };
        }
        curr == root
    }
}

/// Witness proving that `entity_id` is absent from a sorted sanctions registry
/// because adjacent sorted entries satisfy `low_id < entity_id < next_id`.
#[derive(Debug, Clone)]
pub struct SanctionsNonMembershipWitness {
    pub low_id: u64,
    pub next_id: u64,
    pub proof: MerkleProof,
}

/// Sorted Indexed Merkle Tree enabling O(depth) zero-knowledge non-membership proofs.
#[derive(Debug, Clone)]
pub struct SortedSanctionsTree {
    sorted_ids: Vec<u64>,
    tree: MiMCMerkleTree,
}

impl SortedSanctionsTree {
    pub fn new(depth: usize, sanctioned_ids: &[u64]) -> Self {
        let mut ids = vec![0u64, u64::MAX / 2];
        ids.extend_from_slice(sanctioned_ids);
        ids.sort_unstable();
        ids.dedup();

        let mut leaves = Vec::with_capacity(ids.len().saturating_sub(1));
        for pair in ids.windows(2) {
            leaves.push(mimc_hash2(Fr::from(pair[0]), Fr::from(pair[1])));
        }

        let tree = MiMCMerkleTree::new(depth, &leaves);
        Self {
            sorted_ids: ids,
            tree,
        }
    }

    pub fn root(&self) -> Fr {
        self.tree.root()
    }

    pub fn prove_non_membership(&self, entity_id: u64) -> Option<SanctionsNonMembershipWitness> {
        // Binary search for insertion interval [low_id, next_id] with low_id < entity_id < next_id.
        let pos = match self.sorted_ids.binary_search(&entity_id) {
            Ok(_) => return None, // Entity is sanctioned!
            Err(idx) => idx,
        };
        if pos == 0 || pos >= self.sorted_ids.len() {
            return None;
        }
        let low_id = self.sorted_ids[pos - 1];
        let next_id = self.sorted_ids[pos];
        let proof = self.tree.prove(pos - 1);
        Some(SanctionsNonMembershipWitness {
            low_id,
            next_id,
            proof,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn whitelist_and_sorted_sanctions_trees_verify() {
        let leaves: Vec<Fr> = (1u64..=16)
            .map(|id| mimc_hash2(Fr::from(id), Fr::from(id * 100)))
            .collect();
        let wl = MiMCMerkleTree::new(8, &leaves);
        let proof = wl.prove(5);
        assert!(MiMCMerkleTree::verify_native(wl.root(), leaves[5], &proof));

        let sanctions = SortedSanctionsTree::new(8, &[10, 25, 42, 99]);
        assert!(sanctions.prove_non_membership(25).is_none());
        let nm = sanctions
            .prove_non_membership(30)
            .expect("non-member should have witness");
        assert_eq!(nm.low_id, 25);
        assert_eq!(nm.next_id, 42);
        let leaf = mimc_hash2(Fr::from(nm.low_id), Fr::from(nm.next_id));
        assert!(MiMCMerkleTree::verify_native(
            sanctions.root(),
            leaf,
            &nm.proof
        ));
    }
}
