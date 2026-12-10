# zk-leakage-lab

[![Rust ZKP & Leakage Suite CI](https://github.com/gonokie/zk-leakage-lab/actions/workflows/ci.yml/badge.svg)](https://github.com/gonokie/zk-leakage-lab/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)

A multi-crate Rust research workbench for evaluating zero-knowledge compliance circuits (**Arkworks BN254 Groth16** and **Halo2 transparent IPA with 8-bit lookup tables**), differential R1CS soundness bugs, interleaved **TVLA timing side channels**, hidden-order **Verifiable Delay / Proof of Exponentiation** constructions (**Pietrzak** vs **Wesolowski**), and **3-party additive secret-shared oblivious liquidity netting** under ISO 20022-inspired traffic analysis.

## Architecture

The workspace is organised into seven focused crates so cryptographic primitives, empirical leakage evaluators, and side-channel harnesses can be tested and benchmarked independently.

```mermaid
flowchart LR
    C[zk-common<br/>ISO 20022 Workload &<br/>512B Constant-Shape Wire] --> A[zk-arkworks<br/>BN254 Groth16 R1CS &<br/>Soundness Exploits]
    C --> H[zk-halo2<br/>Pasta IPA PLONKish &<br/>8-bit Lookup Tables]
    C --> N[oblivious-netting<br/>3-Party SMPC Netting &<br/>Leakage Quantifier]
    A --> S[sidechannel-harness<br/>Interleaved TVLA Welch t-test<br/>& Timing AUROC]
    V[zk-vdf-posw<br/>Pietrzak & Wesolowski<br/>Hidden-Order RSA PoE] --> CLI[zk-leakage-lab CLI]
    A --> CLI
    H --> CLI
    S --> CLI
    N --> CLI
    CLI --> R[results/*.json &<br/>figures/*.png]
```

| Crate | Purpose |
| :--- | :--- |
| `crates/zk-common` | Core-periphery ISO 20022 settlement generator (`ChaCha20Rng`), naive variable-length vs 512-byte constant-shape wire framing, and `subtle` branchless selection helpers. |
| `crates/zk-arkworks` | Six-predicate constant-shape BN254 Groth16 compliance circuit (MiMC-7 gadget, 64-bit bit-decomposition range proofs, whitelist Merkle inclusion, Sorted Indexed Merkle Tree sanctions non-membership, epoch caps, boolean dummy cover transactions), parallel `rayon` verifier benchmarks, and a three-class differential soundness exploit suite. |
| `crates/zk-halo2` | Transparent PLONKish compliance circuit over Pasta curves (`halo2_proofs`, zero trusted setup) combining a degree-3 custom compliance gate with sound 8-bit lookup-table range checks bound via permutation copy constraints. |
| `crates/zk-vdf-posw` | Hidden-order RSA sequential squaring evaluator with both Pietrzak recursive halving PoE (`O(log T)` proof) and Wesolowski streaming long-division PoE (`O(1)` proof) plus Miller-Rabin prime challenge hashing. |
| `crates/sidechannel-harness` | Interleaved A/B timing measurement harness computing Welch's t-statistic (`|t| > 4.5` TVLA threshold), Kolmogorov-Smirnov distance, and empirical timing classifier AUROC across naive branching witness builders, constant-shape branchless builders, and full Groth16 provers. |
| `crates/oblivious-netting` | Three-party additive secret-shared multilateral netting over Mersenne prime `q = 2^61 - 1` with Beaver-triple oblivious multiplication and an ISO 20022 traffic-analysis evaluator (Gaussian Naive Bayes value-tier accuracy, Shannon mutual information, and Mann-Whitney Tier-1 hub AUROC). |
| `crates/cli` | Unified `clap` binary (`zk-leakage-lab`) exporting JSON experimental artefacts consumed by `scripts/plot_results.py`. |

## Empirical Results

All measurements below were produced on Apple Silicon in `--release` mode via `cargo run --release -p zk-leakage-lab -- run-all`. Exact JSON outputs are archived under `results/`.

### 1. Multi-Backend Zero-Knowledge Benchmarks (Arkworks Groth16 vs Halo2 IPA)

| Backend | Parameter | Constraints / Domain | Trusted Setup | Prove (ms) | Verify (ms) | Proof Size (B) | Parallel Verify (TPS) |
| :--- | :--- | :--- | :--- | ---: | ---: | ---: | ---: |
| Arkworks Groth16 (BN254) | `D = 8` (256 inst.) | 5,885 R1CS | Yes | 49.02 | 1.65 | 128 | 6,289.9 |
| Arkworks Groth16 (BN254) | `D = 12` (4,096 inst.) | 7,957 R1CS | Yes | 50.53 | 1.64 | 128 | 6,283.0 |
| Arkworks Groth16 (BN254) | `D = 16` (65,536 inst.) | 10,029 R1CS | Yes | 61.70 | 1.62 | 128 | 6,267.3 |
| Halo2 IPA Lookup (Pasta) | `k = 10` | 1,024 rows | No | 120.30 | 2.29 | 5,152 | n/a |
| Halo2 IPA Lookup (Pasta) | `k = 11` | 2,048 rows | No | 176.03 | 3.19 | 5,216 | n/a |
| Halo2 IPA Lookup (Pasta) | `k = 12` | 4,096 rows | No | 283.96 | 4.93 | 5,280 | n/a |

![Arkworks vs Halo2 Benchmarks](figures/zk_backend_comparison.png)

### 2. Differential R1CS Soundness Audit (Real Groth16 Forgery Tests)

Each check generates a real BN254 Groth16 proof on an under-constrained vulnerable circuit and verifies that the corresponding hardened constraint system rejects the exact same adversarial witness.

| Finding ID | Vulnerability Class | Vulnerable R1CS | Forged Proof Accepted | Hardened R1CS | Forged Proof Rejected |
| :--- | :--- | ---: | :---: | ---: | :---: |
| `VULN-R1CS-01` | BN254 finite-field underflow wrap-around (missing 64-bit range check) | 1 | Yes | 196 | Yes |
| `VULN-R1CS-02` | Unconstrained dummy selector (`is_dummy = 2` balance minting) | 2 | Yes | 4 | Yes |
| `VULN-R1CS-03` | Unbound nullifier nonce (confidential double-spend forgery) | 514 | Yes | 514 | Yes |

### 3. Interleaved TVLA Timing Side-Channel Results & VDF / PoE Scaling

| TVLA Experiment (Real vs Dummy) | Real Mean (us) | Dummy Mean (us) | Welch `|t|` | KS Stat | Timing AUROC | TVLA Leak (`|t| > 4.5`) |
| :--- | ---: | ---: | ---: | ---: | ---: | :---: |
| Witness Prep (Naive Branching) | 148.7 | 16.4 | 448.55 | 1.000 | 1.000 | Yes |
| Witness Prep (Constant-Shape Branchless) | 147.4 | 147.2 | 0.65 | 0.088 | 0.509 | No |
| Groth16 BN254 Constant-Shape Prover | 42,230.4 | 41,685.9 | 1.69 | 0.429 | 0.719 | No |

*Empirical note.* Although the constant-shape Groth16 prover stays well below the `|t| = 4.5` TVLA threshold, the slight residual mean difference (`~0.54 ms`) reflects standard multi-scalar multiplication (MSM) zero-scalar skipping when `effective_amount = 0` on dummy transfers. Quantifying and masking witness-dependent MSM timing variance is an active direction for follow-up research.

| VDF / PoE Scheme (1024-bit RSA) | Delay `T` | Eval (ms) | Prove (ms) | Verify (ms) | Proof Size (B) |
| :--- | ---: | ---: | ---: | ---: | ---: |
| Pietrzak PoE (Recursive Halving) | 256 | 0.23 | 1.04 | 0.79 | 1,024 |
| Wesolowski PoE (Single Element) | 256 | 0.23 | 0.46 | 0.41 | 128 |
| Pietrzak PoE (Recursive Halving) | 1,024 | 0.91 | 1.90 | 0.99 | 1,280 |
| Wesolowski PoE (Single Element) | 1,024 | 0.91 | 1.28 | 0.41 | 128 |
| Pietrzak PoE (Recursive Halving) | 4,096 | 3.69 | 4.85 | 1.19 | 1,536 |
| Wesolowski PoE (Single Element) | 4,096 | 3.69 | 4.52 | 0.35 | 128 |

![TVLA Timing and VDF Scaling](figures/tvla_and_vdf.png)

### 4. Three-Party Oblivious Liquidity Netting & ISO 20022 Traffic-Analysis Mitigation

Across 40 core-periphery institutions and 3,200 transactions, three-party additive secret-shared multilateral netting reduces gross settlement volume from `5,490,519,913` to `2,105,378,354` (**61.7% liquidity saved**) while matching plaintext clearing exactly and verifying a Beaver-triple oblivious clearing-fee product.

| Protocol Hardening Stage | Wire Std (B) | Value-Tier Acc (%) | Mutual Info (bits) | Tier-1 Hub AUROC | Dummy Share (%) |
| :--- | ---: | ---: | ---: | ---: | ---: |
| Naive Shielded (Unpadded, Unshaped) | 109.8 | 100.0% | 1.845 | 1.000 | 0.0% |
| Constant-Shape Padded (512B, Unshaped) | 0.0 | 55.5% | 0.850 | 1.000 | 0.0% |
| Constant-Rate Fixed-Batch Shaped (512B + Cover) | 0.0 | 37.0% | 0.000 | 0.500 | 7.0% |

Note that `37.0%` value-tier accuracy under constant-rate batch shaping corresponds to predicting the majority class prior on the skewed core-periphery distribution once observable mutual information collapses to `0.000 bits` and Tier-1 hub AUROC collapses to `0.500`.

![ISO 20022 Leakage Mitigation](figures/leakage_mitigation.png)

## Quick Start

```bash
# Format check, strict Clippy linting, and full release test suite
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace --release

# Run individual experimental modules
cargo run --release -p zk-leakage-lab -- bench-zk
cargo run --release -p zk-leakage-lab -- audit-soundness
cargo run --release -p zk-leakage-lab -- timing-tvla
cargo run --release -p zk-leakage-lab -- bench-vdf
cargo run --release -p zk-leakage-lab -- run-netting

# Or run the full suite and regenerate figures
cargo run --release -p zk-leakage-lab -- run-all
python3 scripts/plot_results.py
```

## Research Context

This repository accompanies doctoral research prototypes on privacy-preserving institutional ledgers alongside [zk-selective-compliance](https://github.com/gonokie/zk-selective-compliance) (Go/`gnark` compliance circuits and threshold custody) and [dlps-zkp-bench](https://github.com/gonokie/dlps-zkp-bench) (multi-node BFT profiling and live packet-sniffer evaluation). It is intended for reproducible empirical research rather than production deployment.
