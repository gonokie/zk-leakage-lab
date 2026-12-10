use num_bigint::BigUint;
use num_traits::{One, Zero};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::time::Instant;

/// Hidden-order RSA group parameters for sequential squaring VDF / PoE benchmarks.
#[derive(Debug, Clone)]
pub struct RsaGroup {
    pub modulus: BigUint,
    pub bit_length: usize,
}

impl RsaGroup {
    /// Constructs a deterministic composite modulus of the requested bit length
    /// for reproducible benchmarking (the factorization is discarded immediately).
    pub fn deterministic_benchmark_group(bits: usize) -> Self {
        let half = bits / 2;
        let p = next_probable_prime(seed_odd_biguint(b"zk-leakage-lab:rsa:p:v1", half));
        let q = next_probable_prime(seed_odd_biguint(b"zk-leakage-lab:rsa:q:v1", half));
        let modulus = &p * &q;
        let bit_length = modulus.bits() as usize;
        Self {
            modulus,
            bit_length,
        }
    }

    /// Maps an arbitrary epoch seed into a non-trivial base element in Z_N^*.
    pub fn hash_to_group(&self, seed: &[u8]) -> BigUint {
        let mut hasher = Sha256::new();
        hasher.update(b"zk-leakage-lab:vdf:base:v1:");
        hasher.update(seed);
        let d = hasher.finalize();
        let x = BigUint::from_bytes_be(&d) % &self.modulus;
        if x <= BigUint::one() {
            BigUint::from(3u32)
        } else {
            x
        }
    }

    /// Evaluates `y = x^(2^t) mod N` sequentially and records checkpoints at
    /// power-of-two offsets so Pietrzak halving can assemble proofs efficiently.
    pub fn eval_sequential(&self, x: &BigUint, t: u32) -> (BigUint, Vec<BigUint>) {
        let mut curr = x % &self.modulus;
        let mut checkpoints = Vec::with_capacity((t as usize) + 1);
        checkpoints.push(curr.clone());
        for _ in 0..t {
            curr = (&curr * &curr) % &self.modulus;
            checkpoints.push(curr.clone());
        }
        (curr, checkpoints)
    }

    /// Computes `base^(2^steps) mod N` by repeated squaring.
    pub fn repeated_square(&self, base: &BigUint, steps: u32) -> BigUint {
        let mut curr = base % &self.modulus;
        for _ in 0..steps {
            curr = (&curr * &curr) % &self.modulus;
        }
        curr
    }
}

/// Pietrzak recursive halving Proof of Exponentiation (O(log T) group elements).
#[derive(Debug, Clone)]
pub struct PietrzakProof {
    pub midpoints: Vec<BigUint>,
}

impl PietrzakProof {
    pub fn prove(group: &RsaGroup, x: &BigUint, y: &BigUint, t: u32) -> Self {
        assert!(t > 0 && t.is_power_of_two(), "t must be a power of two");
        let mut midpoints = Vec::new();
        let mut curr_x = x % &group.modulus;
        let mut curr_y = y % &group.modulus;
        let mut curr_t = t;

        while curr_t > 1 {
            let half = curr_t / 2;
            let mu = group.repeated_square(&curr_x, half);
            let r = fiat_shamir_128(&curr_x, &curr_y, &mu, curr_t);
            midpoints.push(mu.clone());

            // x' = x^r * mu mod N, y' = mu^r * y mod N
            curr_x = (curr_x.modpow(&r, &group.modulus) * &mu) % &group.modulus;
            curr_y = (mu.modpow(&r, &group.modulus) * &curr_y) % &group.modulus;
            curr_t = half;
        }

        Self { midpoints }
    }

    pub fn verify(&self, group: &RsaGroup, x: &BigUint, y: &BigUint, t: u32) -> bool {
        if t == 0 || !t.is_power_of_two() {
            return false;
        }
        let expected_rounds = t.trailing_zeros() as usize;
        if self.midpoints.len() != expected_rounds {
            return false;
        }

        let mut curr_x = x % &group.modulus;
        let mut curr_y = y % &group.modulus;
        let mut curr_t = t;

        for mu in &self.midpoints {
            let r = fiat_shamir_128(&curr_x, &curr_y, mu, curr_t);
            curr_x = (curr_x.modpow(&r, &group.modulus) * mu) % &group.modulus;
            curr_y = (mu.modpow(&r, &group.modulus) * &curr_y) % &group.modulus;
            curr_t /= 2;
        }

        let final_check = (&curr_x * &curr_x) % &group.modulus;
        final_check == curr_y
    }

    pub fn proof_bytes(&self) -> usize {
        self.midpoints.iter().map(|m| m.to_bytes_be().len()).sum()
    }
}

/// Wesolowski single-element Proof of Exponentiation (O(1) group element).
#[derive(Debug, Clone)]
pub struct WesolowskiProof {
    pub pi: BigUint,
}

impl WesolowskiProof {
    /// Generates Wesolowski proof `pi = x^(floor(2^T / l)) mod N` using streaming
    /// binary long division without materializing the 2^T-bit quotient.
    pub fn prove(group: &RsaGroup, x: &BigUint, y: &BigUint, t: u32) -> Self {
        let l = hash_to_prime_128(x, y, t);
        let mut pi = BigUint::one();
        let mut r = BigUint::one();

        for _ in 0..t {
            let two_r = &r << 1usize;
            let (q_bit, next_r) = if two_r >= l {
                (true, two_r - &l)
            } else {
                (false, two_r)
            };
            pi = (&pi * &pi) % &group.modulus;
            if q_bit {
                pi = (&pi * x) % &group.modulus;
            }
            r = next_r;
        }

        Self { pi }
    }

    /// Verifies `pi^l * x^r == y (mod N)` where `r = 2^T mod l`.
    pub fn verify(&self, group: &RsaGroup, x: &BigUint, y: &BigUint, t: u32) -> bool {
        let l = hash_to_prime_128(x, y, t);
        let two = BigUint::from(2u32);
        let r = two.modpow(&BigUint::from(t), &l);
        let lhs =
            (self.pi.modpow(&l, &group.modulus) * x.modpow(&r, &group.modulus)) % &group.modulus;
        lhs == (y % &group.modulus)
    }

    pub fn proof_bytes(&self) -> usize {
        self.pi.to_bytes_be().len()
    }
}

/// Benchmark comparison row contrasting Pietrzak vs Wesolowski PoE constructions.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct VdfBenchRow {
    pub scheme: String,
    pub modulus_bits: usize,
    pub delay_t: u32,
    pub eval_ms: f64,
    pub prove_ms: f64,
    pub verify_ms: f64,
    pub proof_bytes: usize,
    pub verified: bool,
}

/// Benchmarks Pietrzak and Wesolowski PoE schemes across increasing delay parameters T.
pub fn benchmark_vdf_schemes(modulus_bits: usize, delays: &[u32]) -> Vec<VdfBenchRow> {
    let group = RsaGroup::deterministic_benchmark_group(modulus_bits);
    let x = group.hash_to_group(b"epoch-42-finalization-anchor");
    let mut rows = Vec::new();

    for &t in delays {
        let t_eval = Instant::now();
        let (y, _checkpoints) = group.eval_sequential(&x, t);
        let eval_ms = t_eval.elapsed().as_secs_f64() * 1000.0;

        // Pietrzak recursive halving PoE
        let t_pp = Instant::now();
        let p_proof = PietrzakProof::prove(&group, &x, &y, t);
        let p_prove_ms = t_pp.elapsed().as_secs_f64() * 1000.0;

        let t_pv = Instant::now();
        let p_ok = p_proof.verify(&group, &x, &y, t);
        let p_verify_ms = t_pv.elapsed().as_secs_f64() * 1000.0;
        assert!(p_ok, "Pietrzak PoE verification failed");

        rows.push(VdfBenchRow {
            scheme: "Pietrzak PoE (Recursive Halving)".to_string(),
            modulus_bits: group.bit_length,
            delay_t: t,
            eval_ms,
            prove_ms: p_prove_ms,
            verify_ms: p_verify_ms,
            proof_bytes: p_proof.proof_bytes(),
            verified: p_ok,
        });

        // Wesolowski single-element PoE
        let t_wp = Instant::now();
        let w_proof = WesolowskiProof::prove(&group, &x, &y, t);
        let w_prove_ms = t_wp.elapsed().as_secs_f64() * 1000.0;

        let t_wv = Instant::now();
        let w_ok = w_proof.verify(&group, &x, &y, t);
        let w_verify_ms = t_wv.elapsed().as_secs_f64() * 1000.0;
        assert!(w_ok, "Wesolowski PoE verification failed");

        rows.push(VdfBenchRow {
            scheme: "Wesolowski PoE (Single Element)".to_string(),
            modulus_bits: group.bit_length,
            delay_t: t,
            eval_ms,
            prove_ms: w_prove_ms,
            verify_ms: w_verify_ms,
            proof_bytes: w_proof.proof_bytes(),
            verified: w_ok,
        });
    }

    rows
}

fn fiat_shamir_128(x: &BigUint, y: &BigUint, mu: &BigUint, t: u32) -> BigUint {
    let mut hasher = Sha256::new();
    hasher.update(b"zk-leakage-lab:pietrzak:fs:v1:");
    hasher.update(t.to_le_bytes());
    hasher.update(x.to_bytes_be());
    hasher.update(y.to_bytes_be());
    hasher.update(mu.to_bytes_be());
    let d = hasher.finalize();
    let mut bytes = [0u8; 16];
    bytes.copy_from_slice(&d[..16]);
    bytes[0] |= 0x80; // Ensure 128-bit challenge
    BigUint::from_bytes_be(&bytes)
}

fn hash_to_prime_128(x: &BigUint, y: &BigUint, t: u32) -> BigUint {
    let mut counter: u64 = 0;
    loop {
        let mut hasher = Sha256::new();
        hasher.update(b"zk-leakage-lab:wesolowski:prime:v1:");
        hasher.update(t.to_le_bytes());
        hasher.update(x.to_bytes_be());
        hasher.update(y.to_bytes_be());
        hasher.update(counter.to_le_bytes());
        let d = hasher.finalize();
        let mut bytes = [0u8; 16];
        bytes.copy_from_slice(&d[..16]);
        bytes[0] |= 0x80;
        bytes[15] |= 0x01;
        let candidate = BigUint::from_bytes_be(&bytes);
        if is_probable_prime(&candidate) {
            return candidate;
        }
        counter += 1;
    }
}

fn seed_odd_biguint(domain: &[u8], bits: usize) -> BigUint {
    let byte_len = bits.div_ceil(8);
    let mut out = Vec::with_capacity(byte_len);
    let mut ctr: u32 = 0;
    while out.len() < byte_len {
        let mut hasher = Sha256::new();
        hasher.update(domain);
        hasher.update(ctr.to_le_bytes());
        out.extend_from_slice(&hasher.finalize());
        ctr += 1;
    }
    out.truncate(byte_len);
    out[0] |= 0xC0; // High bits set for target bit length
    if let Some(last) = out.last_mut() {
        *last |= 0x01; // Odd
    }
    BigUint::from_bytes_be(&out)
}

fn next_probable_prime(mut n: BigUint) -> BigUint {
    let two = BigUint::from(2u32);
    if &n % &two == BigUint::zero() {
        n += BigUint::one();
    }
    while !is_probable_prime(&n) {
        n += &two;
    }
    n
}

/// Deterministic Miller-Rabin primality test against the first 12 prime bases.
fn is_probable_prime(n: &BigUint) -> bool {
    let two = BigUint::from(2u32);
    if *n < two {
        return false;
    }
    let small_primes: [u32; 12] = [2, 3, 5, 7, 11, 13, 17, 19, 23, 29, 31, 37];
    for p in small_primes {
        let bp = BigUint::from(p);
        if *n == bp {
            return true;
        }
        if n % &bp == BigUint::zero() {
            return false;
        }
    }

    let one = BigUint::one();
    let n_minus_one = n - &one;
    let mut d = n_minus_one.clone();
    let mut s: u32 = 0;
    while (&d & &one) == BigUint::zero() {
        d >>= 1usize;
        s += 1;
    }

    for a_u32 in small_primes {
        let a = BigUint::from(a_u32);
        if a >= *n {
            continue;
        }
        let mut x = a.modpow(&d, n);
        if x == one || x == n_minus_one {
            continue;
        }
        let mut composite = true;
        for _ in 1..s {
            x = (&x * &x) % n;
            if x == n_minus_one {
                composite = false;
                break;
            }
        }
        if composite {
            return false;
        }
    }
    true
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pietrzak_and_wesolowski_verify_and_reject_tampered_output() {
        let group = RsaGroup::deterministic_benchmark_group(512);
        let x = group.hash_to_group(b"test-vdf-seed");
        let t = 64u32;
        let (y, _) = group.eval_sequential(&x, t);
        let bad_y = (&y + BigUint::one()) % &group.modulus;

        let p = PietrzakProof::prove(&group, &x, &y, t);
        assert!(p.verify(&group, &x, &y, t));
        assert!(!p.verify(&group, &x, &bad_y, t));

        let w = WesolowskiProof::prove(&group, &x, &y, t);
        assert!(w.verify(&group, &x, &y, t));
        assert!(!w.verify(&group, &x, &bad_y, t));
        assert!(w.proof_bytes() < p.proof_bytes());
    }
}
