#!/usr/bin/env python3
"""Generate publication-style figures from zk-leakage-lab JSON experiment outputs."""

import json
from pathlib import Path
import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
import numpy as np

ROOT = Path(__file__).resolve().parent.parent
RESULTS = ROOT / "results" / "full_suite_report.json"
FIG_DIR = ROOT / "figures"

plt.rcParams.update({
    "font.family": "DejaVu Serif",
    "axes.edgecolor": "#333333",
    "axes.linewidth": 0.8,
    "axes.spines.top": False,
    "axes.spines.right": False,
    "grid.color": "#dddddd",
    "grid.linestyle": "--",
    "grid.linewidth": 0.6,
})


def plot_zk_backends(data: dict) -> None:
    ark = data["arkworks_benchmarks"]
    halo = data["halo2_benchmarks"]

    labels = [f"G16\nD={r['merkle_depth']}" for r in ark] + [
        f"Halo2\nk={r['k_log2_rows']}" for r in halo
    ]
    prove_ms = [r["mean_prove_ms"] for r in ark] + [r["mean_prove_ms"] for r in halo]
    verify_ms = [r["mean_verify_ms"] for r in ark] + [r["mean_verify_ms"] for r in halo]
    proof_b = [r["proof_bytes"] for r in ark] + [r["proof_bytes"] for r in halo]
    colors = ["#1b4965"] * len(ark) + ["#ca6702"] * len(halo)

    fig, axes = plt.subplots(1, 3, figsize=(13.5, 4.4))
    x = np.arange(len(labels))

    for ax, vals, title, ylabel in [
        (axes[0], prove_ms, "Proving Latency (ms)", "Milliseconds (ms)"),
        (axes[1], verify_ms, "Verification Latency (ms)", "Milliseconds (ms)"),
        (axes[2], proof_b, "Serialized Proof Size (Bytes)", "Bytes"),
    ]:
        bars = ax.bar(x, vals, color=colors, width=0.58, edgecolor="#222222", linewidth=0.5)
        ax.set_ylim(0, max(vals) * 1.16)
        ax.set_title(title, fontsize=11, fontweight="bold", pad=10)
        ax.set_ylabel(ylabel, fontsize=9.5)
        ax.set_xticks(x)
        ax.set_xticklabels(labels, fontsize=8.5)
        ax.grid(axis="y", alpha=0.7)
        ax.set_axisbelow(True)
        for bar, v in zip(bars, vals):
            fmt = f"{v:.1f}" if isinstance(v, float) else f"{v}"
            ax.text(
                bar.get_x() + bar.get_width() / 2.0,
                bar.get_height() + max(vals) * 0.025,
                fmt,
                ha="center",
                va="bottom",
                fontsize=8.0,
            )

    from matplotlib.patches import Patch
    legend_handles = [
        Patch(facecolor="#1b4965", edgecolor="#222222", label="Arkworks BN254 Groth16 (R1CS)"),
        Patch(facecolor="#ca6702", edgecolor="#222222", label="Halo2 Transparent IPA (8-bit Lookups)"),
    ]
    fig.legend(
        handles=legend_handles,
        loc="upper center",
        bbox_to_anchor=(0.5, 0.99),
        ncol=2,
        frameon=False,
        fontsize=9.2,
    )
    fig.suptitle(
        "Arkworks BN254 Groth16 (R1CS) vs Halo2 Transparent IPA (8-bit Lookup Tables)",
        fontsize=12.5,
        fontweight="bold",
        y=1.06,
    )
    fig.tight_layout(rect=[0, 0, 1, 0.93])
    fig.savefig(FIG_DIR / "zk_backend_comparison.png", dpi=220, bbox_inches="tight")
    plt.close(fig)


def plot_tvla_and_vdf(data: dict) -> None:
    tvla = data["tvla_reports"]
    vdf = data["vdf_benchmarks"]

    fig, (ax1, ax2) = plt.subplots(1, 2, figsize=(12.2, 4.4))

    # Left: TVLA Timing AUROC & |t|
    t_labels = ["Naive Branching\nWitness", "Constant-Shape\nWitness", "Groth16 BN254\nCS Prover"]
    aurocs = [r["timing_auroc"] for r in tvla]
    abs_ts = [r["abs_welch_t"] for r in tvla]
    bar_colors = ["#ae2012" if r["leakage_detected"] else "#2a9d8f" for r in tvla]

    x = np.arange(len(t_labels))
    bars = ax1.bar(x, aurocs, color=bar_colors, width=0.52, edgecolor="#222222", linewidth=0.5)
    ax1.axhline(0.5, color="#555555", linestyle=":", linewidth=1.0, label="Random guessing (0.50)")
    ax1.set_ylim(0.4, 1.12)
    ax1.set_xticks(x)
    ax1.set_xticklabels(t_labels, fontsize=8.8)
    ax1.set_ylabel("Timing Classifier AUROC", fontsize=9.5)
    ax1.set_title("Interleaved TVLA Timing Side-Channel Results", fontsize=11, fontweight="bold")
    ax1.grid(axis="y", alpha=0.7)
    ax1.set_axisbelow(True)
    ax1.legend(loc="upper right", fontsize=8.2, frameon=False)
    for bar, auc, tval in zip(bars, aurocs, abs_ts):
        ax1.text(
            bar.get_x() + bar.get_width() / 2.0,
            bar.get_height() + 0.015,
            f"AUROC={auc:.3f}\n|t|={tval:.1f}",
            ha="center",
            va="bottom",
            fontsize=8.0,
        )

    # Right: Pietrzak vs Wesolowski PoE proof sizes
    pietrzak = [r for r in vdf if "Pietrzak" in r["scheme"]]
    wesolowski = [r for r in vdf if "Wesolowski" in r["scheme"]]
    delays = [str(r["delay_t"]) for r in pietrzak]
    xp = np.arange(len(delays))
    w = 0.34
    b1 = ax2.bar(
        xp - w / 2,
        [r["proof_bytes"] for r in pietrzak],
        width=w,
        label="Pietrzak PoE (O(log T))",
        color="#1b4965",
        edgecolor="#222222",
        linewidth=0.5,
    )
    b2 = ax2.bar(
        xp + w / 2,
        [r["proof_bytes"] for r in wesolowski],
        width=w,
        label="Wesolowski PoE (O(1))",
        color="#e9c46a",
        edgecolor="#222222",
        linewidth=0.5,
    )
    ax2.set_xticks(xp)
    ax2.set_xticklabels([f"T = {d}" for d in delays], fontsize=9)
    ax2.set_ylabel("Proof Size (Bytes)", fontsize=9.5)
    ax2.set_title("Hidden-Order RSA VDF / PoE Proof Size Scaling", fontsize=11, fontweight="bold")
    ax2.grid(axis="y", alpha=0.7)
    ax2.set_axisbelow(True)
    ax2.legend(loc="upper left", fontsize=8.5, frameon=False)
    for bars_group in (b1, b2):
        for bar in bars_group:
            h = bar.get_height()
            ax2.text(
                bar.get_x() + bar.get_width() / 2.0,
                h * 1.02,
                f"{int(h)} B",
                ha="center",
                va="bottom",
                fontsize=7.8,
            )

    fig.tight_layout()
    fig.savefig(FIG_DIR / "tvla_and_vdf.png", dpi=220, bbox_inches="tight")
    plt.close(fig)


def plot_leakage_mitigation(data: dict) -> None:
    rows = data["leakage_evaluation"]
    labels = ["Naive Shielded\n(Unpadded)", "Constant-Shape\nPadded (512B)", "Constant-Rate\nBatch Shaped"]
    tier_acc = [r["value_tier_acc_pct"] for r in rows]
    hub_auroc = [r["tier1_hub_auroc"] for r in rows]
    mi_bits = [r["mutual_info_bits"] for r in rows]
    colors = ["#ae2012", "#ca6702", "#2a9d8f"]

    fig, axes = plt.subplots(1, 3, figsize=(13.0, 4.1))
    x = np.arange(len(labels))

    specs = [
        (axes[0], tier_acc, "Value-Tier Inference Accuracy (%)", "Accuracy (%)", 25.0, "Random (25%)"),
        (axes[1], hub_auroc, "Tier-1 Hub Deanonymisation AUROC", "AUROC", 0.50, "Random (0.50)"),
        (axes[2], mi_bits, "Observable Mutual Information (Bits)", "Bits", 0.0, None),
    ]

    for ax, vals, title, ylabel, ref_line, ref_lbl in specs:
        bars = ax.bar(x, vals, color=colors, width=0.54, edgecolor="#222222", linewidth=0.5)
        ax.set_ylim(0, max(vals) * 1.20)
        if ref_lbl is not None:
            ax.axhline(ref_line, color="#555555", linestyle=":", linewidth=1.0, label=ref_lbl)
            ax.legend(loc="upper right", fontsize=8.2, frameon=False)
        ax.set_title(title, fontsize=10.8, fontweight="bold", pad=10)
        ax.set_ylabel(ylabel, fontsize=9.5)
        ax.set_xticks(x)
        ax.set_xticklabels(labels, fontsize=8.4)
        ax.grid(axis="y", alpha=0.7)
        ax.set_axisbelow(True)
        for bar, v in zip(bars, vals):
            ax.text(
                bar.get_x() + bar.get_width() / 2.0,
                bar.get_height() + (max(vals) * 0.03),
                f"{v:.3f}" if max(vals) <= 3.0 else f"{v:.1f}%",
                ha="center",
                va="bottom",
                fontsize=8.2,
            )

    fig.suptitle(
        "Empirical ISO 20022 Traffic-Analysis Leakage Across Protocol Hardening Stages",
        fontsize=12.2,
        fontweight="bold",
        y=1.02,
    )
    fig.tight_layout()
    fig.savefig(FIG_DIR / "leakage_mitigation.png", dpi=220, bbox_inches="tight")
    plt.close(fig)


def main() -> None:
    FIG_DIR.mkdir(parents=True, exist_ok=True)
    with RESULTS.open("r", encoding="utf-8") as fh:
        data = json.load(fh)
    plot_zk_backends(data)
    plot_tvla_and_vdf(data)
    plot_leakage_mitigation(data)
    print(f"Generated figures in {FIG_DIR}")


if __name__ == "__main__":
    main()
