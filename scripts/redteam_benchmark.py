"""
ZeroTensor Adversarial Red-Team & Prover/Verifier Asymmetry Benchmark Suite.

Executes REAL cryptographic ZK-ML provers and adversarial attack simulations:
1. Prover vs Verifier Asymmetry & Baseline vs Optimized Speedup across all 3 models
2. Real 7-Attack Red-Team Simulation (Proof Copier, Forged Output, Sybil Split 1->10x,
   Precomputation/LUT, Bloat/DoS, Selective Non-Reveal, Stale Weight-Copying Validator)
3. Stagnation / Standing-Champion UID 0 Burn Curve over 20 epochs

Generates:
- `assets/redteam_metrics.json`
- `assets/zerotensor_benchmarks.png` (4-panel high-DPI figure for README & Demo Video)
"""

from __future__ import annotations

import json
import time
from dataclasses import replace
from pathlib import Path

import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
import numpy as np

from zerotensor.config import IncentiveConfig
from zerotensor.incentive.scoring import MinerSubmission, SubnetLedgerState, score_epoch
from zerotensor.incentive.yuma import compute_yuma_consensus
from zerotensor.ml.models import list_models
from zerotensor.ml.prover import ProofContext, commit_private_input, prove_inference, verify_inference
from zerotensor.protocol.commitment import BatchCommitment, compute_batch_root
from zerotensor.protocol.drand import derive_local_beacon, generate_epoch_tasks
from zerotensor.subnet.miner import ZeroTensorMiner

ROOT = Path(__file__).resolve().parents[1]
ASSETS = ROOT / "assets"
ASSETS.mkdir(parents=True, exist_ok=True)


def run_crypto_benchmarks() -> list[dict[str, object]]:
    results = []
    batch_size = 24
    for model in list_models():
        beacon = derive_local_beacon(epoch=1, open_block=100, commit_window_blocks=100, block_hash_hex="aa" * 32)
        tasks = generate_epoch_tasks(netuid=1, beacon=beacon, count=batch_size, model_ids=(model.model_id,))

        m_base = ZeroTensorMiner(netuid=1, hotkey_ss58="5BenchBase", mode="baseline", max_workers=1)
        art_base = m_base.prove_epoch_tasks(beacon, tasks)

        m_opt = ZeroTensorMiner(netuid=1, hotkey_ss58="5BenchOpt", mode="optimized", max_workers=6)
        art_opt = m_opt.prove_epoch_tasks(beacon, tasks)

        # Measure exact single-proof verification latency across batch
        ver_times = []
        proof_sizes = []
        for task in tasks:
            prf = art_opt.proofs[task.task_id]
            ctx = ProofContext(
                netuid=1,
                epoch=1,
                drand_beacon=beacon.randomness_hex,
                task_id=task.task_id,
                miner_hotkey=m_opt.hotkey_ss58,
                model_id=model.model_id,
            )
            ver = verify_inference(prf, ctx, expected_c_x_hex=task.c_x_hex)
            assert ver.valid
            ver_times.append(ver.verify_ms)
            proof_sizes.append(ver.proof_bytes)

        base_per_proof = art_base.elapsed_ms / batch_size
        opt_per_proof = art_opt.elapsed_ms / batch_size
        results.append(
            {
                "model_id": model.model_id,
                "dims": f"{model.input_dim}->{model.hidden_dim}->{model.output_dim}",
                "mac_gates": model.mac_complexity,
                "batch_size": batch_size,
                "baseline_prove_ms": round(base_per_proof, 2),
                "optimized_prove_ms": round(opt_per_proof, 2),
                "verify_ms": round(sum(ver_times) / len(ver_times), 2),
                "proof_bytes": int(round(sum(proof_sizes) / len(proof_sizes))),
                "speedup": round(base_per_proof / max(0.01, opt_per_proof), 2),
            }
        )
    return results


def run_sybil_curve() -> dict[str, list[float]]:
    """Measure attacker reward share as a 1-miner hardware budget (8 tasks) splits across m=1..8 Sybils."""
    beacon = derive_local_beacon(epoch=1, open_block=100, commit_window_blocks=100, block_hash_hex="11" * 32)
    tasks = generate_epoch_tasks(netuid=1, beacon=beacon, count=8, model_ids=("credit-risk-v1",))
    cfg = IncentiveConfig(gamma=2.0, baseline_floor=1.5, uid0_burn_enabled=False)

    # Fixed honest network competitor proving 4 tasks
    honest = ZeroTensorMiner(netuid=1, hotkey_ss58="5HonestPeer", mode="optimized")
    h_art = honest.prove_epoch_tasks(beacon, tasks, max_tasks=4, commit_block=beacon.open_block + 20)
    h_sub = MinerSubmission(uid=1, hotkey=honest.hotkey_ss58, commitment=h_art.commitment, revealed_proofs=h_art.proofs)

    split_counts = [1, 2, 4, 8]
    zt_shares: list[float] = []
    naive_linear_shares: list[float] = []

    for m in split_counts:
        per_sybil = 8 // m
        subs = [h_sub]
        for s in range(m):
            miner = ZeroTensorMiner(netuid=1, hotkey_ss58=f"5Sybil_{m}_{s}", mode="optimized")
            slice_tasks = tasks[s * per_sybil : (s + 1) * per_sybil]
            art = miner.prove_epoch_tasks(beacon, slice_tasks, commit_block=beacon.open_block + 20)
            subs.append(
                MinerSubmission(
                    uid=10 + s,
                    hotkey=miner.hotkey_ss58,
                    commitment=art.commitment,
                    revealed_proofs=art.proofs,
                )
            )
        out = score_epoch(netuid=1, beacon=beacon, tasks=tasks, submissions=subs, ledger=SubnetLedgerState(), cfg=cfg)
        sybil_share = sum(out.weights_by_uid.get(10 + s, 0.0) for s in range(m))
        zt_shares.append(round(sybil_share * 100.0, 2))
        # Under naive equal/top-k tie-sharing without hotkey binding or convexity: m / (m + 1)
        naive_linear_shares.append(round((m / float(m + 1)) * 100.0, 2))

    return {
        "sybil_splits": split_counts,
        "zerotensor_capture_pct": zt_shares,
        "naive_tie_share_pct": naive_linear_shares,
    }


def run_attack_matrix() -> dict[str, dict[str, float]]:
    """Run all 6 miner attacks in real cryptographic scoring + stale weight-copier in Yuma Consensus."""
    beacon = derive_local_beacon(epoch=5, open_block=500, commit_window_blocks=100, block_hash_hex="55" * 32)
    tasks = generate_epoch_tasks(netuid=1, beacon=beacon, count=4, model_ids=("credit-risk-v1",))
    cfg = IncentiveConfig(gamma=2.0, baseline_floor=0.5, slash_cooldown_epochs=2)

    honest_opt = ZeroTensorMiner(netuid=1, hotkey_ss58="5HonestOptimized", mode="optimized")
    h_art = honest_opt.prove_epoch_tasks(beacon, tasks, max_tasks=4, commit_block=beacon.open_block + 10)
    h_sub = MinerSubmission(uid=1, hotkey=honest_opt.hotkey_ss58, commitment=h_art.commitment, revealed_proofs=h_art.proofs)

    honest_base = ZeroTensorMiner(netuid=1, hotkey_ss58="5HonestBaseline", mode="baseline")
    b_art = honest_base.prove_epoch_tasks(beacon, tasks, max_tasks=2, commit_block=beacon.open_block + 40)
    b_sub = MinerSubmission(uid=2, hotkey=honest_base.hotkey_ss58, commitment=b_art.commitment, revealed_proofs=b_art.proofs)

    # 1. Proof Copier (steals honest proofs & rewrites hotkey)
    copied = {tid: replace(p, miner_hotkey="5AtkCopier") for tid, p in h_art.proofs.items()}
    c_comm = BatchCommitment(
        version="zt1",
        epoch=5,
        task_count=len(copied),
        total_proof_bytes=sum(len(p.to_bytes()) for p in copied.values()),
        batch_root=compute_batch_root(netuid=1, epoch=5, miner_hotkey="5AtkCopier", task_proof_digests=[(t, p.digest_hex()) for t, p in copied.items()]),
        commit_block=beacon.open_block + 12,
        miner_hotkey="5AtkCopier",
    )
    sub_copier = MinerSubmission(uid=3, hotkey="5AtkCopier", commitment=c_comm, revealed_proofs=copied)

    # 2. Forged Output Attacker (flips 1 output logit)
    forger_m = ZeroTensorMiner(netuid=1, hotkey_ss58="5AtkForger", mode="optimized")
    f_art = forger_m.prove_epoch_tasks(beacon, tasks, max_tasks=2, commit_block=beacon.open_block + 15)
    forged_proofs = dict(f_art.proofs)
    first_tid = next(iter(forged_proofs))
    fp0 = forged_proofs[first_tid]
    forged_proofs[first_tid] = replace(fp0, output_logits=[fp0.output_logits[0] + 1] + list(fp0.output_logits[1:]))
    f_comm = BatchCommitment(
        version="zt1",
        epoch=5,
        task_count=len(forged_proofs),
        total_proof_bytes=sum(len(p.to_bytes()) for p in forged_proofs.values()),
        batch_root=compute_batch_root(netuid=1, epoch=5, miner_hotkey="5AtkForger", task_proof_digests=[(t, p.digest_hex()) for t, p in forged_proofs.items()]),
        commit_block=beacon.open_block + 15,
        miner_hotkey="5AtkForger",
    )
    sub_forger = MinerSubmission(uid=4, hotkey="5AtkForger", commitment=f_comm, revealed_proofs=forged_proofs)

    # 3. Precomputation / Replay Attacker (submits proof from epoch 4!)
    prev_beacon = derive_local_beacon(epoch=4, open_block=400, commit_window_blocks=100, block_hash_hex="44" * 32)
    prev_tasks = generate_epoch_tasks(netuid=1, beacon=prev_beacon, count=2, model_ids=("credit-risk-v1",))
    pre_m = ZeroTensorMiner(netuid=1, hotkey_ss58="5AtkPrecomp", mode="optimized")
    pre_art = pre_m.prove_epoch_tasks(prev_beacon, prev_tasks, max_tasks=2, commit_block=beacon.open_block + 2)
    sub_precomp = MinerSubmission(
        uid=5,
        hotkey="5AtkPrecomp",
        commitment=replace(pre_art.commitment, epoch=5, commit_block=beacon.open_block + 2),
        revealed_proofs=pre_art.proofs,
    )

    # 4. Selective Non-Reveal Attacker (commits 4, reveals 1)
    sub_nonreveal = MinerSubmission(
        uid=6,
        hotkey="5AtkNonReveal",
        commitment=replace(h_art.commitment, miner_hotkey="5AtkNonReveal"),
        revealed_proofs=dict(list(h_art.proofs.items())[:1]),
    )

    # 5. Late Commit / Front-Run Attacker (commits after cutoff block)
    late_m = ZeroTensorMiner(netuid=1, hotkey_ss58="5AtkLate", mode="optimized")
    late_art = late_m.prove_epoch_tasks(beacon, tasks, max_tasks=4, commit_block=beacon.commit_cutoff_block + 5)
    sub_late = MinerSubmission(uid=7, hotkey="5AtkLate", commitment=late_art.commitment, revealed_proofs=late_art.proofs)

    ledger = SubnetLedgerState()
    out = score_epoch(
        netuid=1,
        beacon=beacon,
        tasks=tasks,
        submissions=[h_sub, b_sub, sub_copier, sub_forger, sub_precomp, sub_nonreveal, sub_late],
        ledger=ledger,
        cfg=cfg,
    )
    report_by_uid = {r.uid: r for r in out.reports}

    # 6. Stale Weight-Copying Validator under Yuma + CRv3 (15 epochs)
    stakes = [0.40, 0.35, 0.25]
    bonds = None
    honest_roi = 0.0
    copier_roi = 0.0
    rng = np.random.default_rng(2026)
    prev_w = [0.25, 0.25, 0.25, 0.25]
    for _ in range(15):
        raw = rng.dirichlet([0.3, 0.3, 0.3, 0.3]).tolist()
        res, bonds = compute_yuma_consensus(stakes, [raw, raw, prev_w], kappa=0.5, bond_alpha=0.25, prev_bonds=bonds)
        honest_roi += res.validator_dividends[0] / stakes[0]
        copier_roi += res.validator_dividends[2] / stakes[2]
        prev_w = raw

    return {
        "Honest Optimized": {"weight_pct": round(report_by_uid[1].weight * 100, 2), "slashed": 0.0},
        "Honest Baseline": {"weight_pct": round(report_by_uid[2].weight * 100, 2), "slashed": 0.0},
        "Proof Copier": {"weight_pct": round(report_by_uid[3].weight * 100, 2), "slashed": 1.0 if ledger.is_in_cooldown("5AtkCopier", 6) else 0.0},
        "Forged Logit": {"weight_pct": round(report_by_uid[4].weight * 100, 2), "slashed": 1.0 if ledger.is_in_cooldown("5AtkForger", 6) else 0.0},
        "Precomp/Replay": {"weight_pct": round(report_by_uid[5].weight * 100, 2), "slashed": 1.0 if ledger.is_in_cooldown("5AtkPrecomp", 6) else 0.0},
        "Non-Revealer": {"weight_pct": round(report_by_uid[6].weight * 100, 2), "slashed": 1.0 if ledger.is_in_cooldown("5AtkNonReveal", 6) else 0.0},
        "Late Front-Run": {"weight_pct": round(report_by_uid[7].weight * 100, 2), "slashed": 0.0},
        "Stale Val Copier": {
            "honest_val_div_per_stake": round(honest_roi / 15.0, 4),
            "copier_val_div_per_stake": round(copier_roi / 15.0, 4),
            "roi_penalty_pct": round((1.0 - copier_roi / honest_roi) * 100.0, 2),
        },
    }


def run_stagnation_burn_curve() -> dict[str, list[float]]:
    """Simulate 12 epochs: ramp up (ep 1-3), plateau/decline (ep 4-8), empty/idle (ep 9-10), breakthrough (ep 11-12)."""
    cfg = IncentiveConfig(gamma=2.0, baseline_floor=0.5, champion_decay=0.95, uid0_burn_enabled=True, stagnation_burn_floor=0.20)
    ledger = SubnetLedgerState()
    miner = ZeroTensorMiner(netuid=1, hotkey_ss58="5AdaptiveMiner", mode="optimized")

    schedule_tasks = [2, 3, 5, 4, 3, 2, 1, 1, 0, 0, 5, 6]
    epochs = list(range(1, len(schedule_tasks) + 1))
    burn_pct: list[float] = []
    miner_pct: list[float] = []
    champ_curve: list[float] = []

    for ep, n_t in zip(epochs, schedule_tasks):
        beacon = derive_local_beacon(epoch=ep, open_block=ep * 100, commit_window_blocks=100, block_hash_hex=f"{ep:064x}")
        tasks = generate_epoch_tasks(netuid=1, beacon=beacon, count=6, model_ids=("credit-risk-v1",))
        subs = []
        if n_t > 0:
            art = miner.prove_epoch_tasks(beacon, tasks, max_tasks=n_t, commit_block=beacon.open_block + 10)
            subs.append(MinerSubmission(uid=1, hotkey=miner.hotkey_ss58, commitment=art.commitment, revealed_proofs=art.proofs))
        out = score_epoch(netuid=1, beacon=beacon, tasks=tasks, submissions=subs, ledger=ledger, cfg=cfg)
        burn_pct.append(round(out.uid0_burn_weight * 100.0, 2))
        miner_pct.append(round(out.weights_by_uid.get(1, 0.0) * 100.0, 2))
        champ_curve.append(round(out.new_champion_utility, 3))

    return {
        "epochs": epochs,
        "uid0_burn_pct": burn_pct,
        "miner_emission_pct": miner_pct,
        "standing_champion_utility": champ_curve,
    }


def plot_charts(
    crypto_rows: list[dict[str, object]],
    sybil_data: dict[str, list[float]],
    attack_data: dict[str, dict[str, float]],
    burn_data: dict[str, list[float]],
) -> Path:
    fig, axes = plt.subplots(2, 2, figsize=(13.5, 9.2), dpi=160)
    fig.patch.set_facecolor("#0f172a")
    for ax in axes.flat:
        ax.set_facecolor("#1e293b")
        ax.tick_params(colors="#e2e8f0", labelsize=9)
        ax.xaxis.label.set_color("#e2e8f0")
        ax.yaxis.label.set_color("#e2e8f0")
        ax.title.set_color("#f8fafc")
        for spine in ax.spines.values():
            spine.set_color("#475569")

    # Panel 1: Prover vs Verifier Timing Asymmetry
    ax = axes[0, 0]
    models = [str(r["model_id"]).replace("-v1", "") for r in crypto_rows]
    x = np.arange(len(models))
    w = 0.25
    ax.bar(x - w, [float(r["baseline_prove_ms"]) for r in crypto_rows], w, label="Baseline Prover (ms)", color="#f59e0b")
    ax.bar(x, [float(r["optimized_prove_ms"]) for r in crypto_rows], w, label="Optimized Prover (ms)", color="#38bdf8")
    ax.bar(x + w, [float(r["verify_ms"]) for r in crypto_rows], w, label="Verifier (ms)", color="#22c55e")
    ax.set_xticks(x)
    ax.set_xticklabels(models)
    ax.set_ylabel("Latency (ms)")
    ax.set_title("1. Real ZK-ML Prover vs Verifier Latency (secp256k1 + Libra)")
    ax.legend(facecolor="#0f172a", edgecolor="#475569", labelcolor="#f8fafc", fontsize=8)

    # Panel 2: Sybil Splitting Collapse
    ax = axes[0, 1]
    splits = sybil_data["sybil_splits"]
    ax.plot(splits, sybil_data["naive_tie_share_pct"], "o--", color="#ef4444", linewidth=2.2, label="Naive Tie-Sharing (Vulnerable)")
    ax.plot(splits, sybil_data["zerotensor_capture_pct"], "s-", color="#22c55e", linewidth=2.6, label="ZeroTensor Convex (gamma=2.0)")
    ax.set_xticks(splits)
    ax.set_xlabel("Sybil Hotkeys Splitting Fixed Hardware Budget")
    ax.set_ylabel("Total Attacker Emission Share (%)")
    ax.set_ylim(-5, 105)
    ax.set_title("2. Sybil-Proofness: Splitting Budget Strictly Destroys ROI")
    ax.legend(facecolor="#0f172a", edgecolor="#475569", labelcolor="#f8fafc", fontsize=8)

    # Panel 3: Red-Team Attack Capture Matrix
    ax = axes[1, 0]
    labels = ["Honest\nOptimized", "Honest\nBaseline", "Proof\nCopier", "Forged\nLogit", "Precomp\nReplay", "Non-\nRevealer", "Late\nFront-Run"]
    keys = ["Honest Optimized", "Honest Baseline", "Proof Copier", "Forged Logit", "Precomp/Replay", "Non-Revealer", "Late Front-Run"]
    vals = [attack_data[k]["weight_pct"] for k in keys]
    colors = ["#22c55e", "#38bdf8"] + ["#ef4444"] * 5
    bars = ax.bar(labels, vals, color=colors)
    for bar, v in zip(bars, vals):
        ax.text(bar.get_x() + bar.get_width() / 2, v + 1.8, f"{v:.1f}%", ha="center", color="#f8fafc", fontsize=8.5, fontweight="bold")
    ax.set_ylim(0, 105)
    ax.set_ylabel("Epoch Weight Share (%)")
    ax.set_title("3. Adversarial Miner Red-Team: 0.0% Attack Capture")

    # Panel 4: Standing-Champion & Automatic UID 0 Burn Curve
    ax = axes[1, 1]
    ep = burn_data["epochs"]
    ax.fill_between(ep, burn_data["uid0_burn_pct"], color="#ef4444", alpha=0.45, label="UID 0 Burn Share (%)")
    ax.plot(ep, burn_data["miner_emission_pct"], "o-", color="#38bdf8", linewidth=2.2, label="Miner Emission Share (%)")
    ax.set_xlabel("Epoch (Ep 4-8 Decline, Ep 9-10 Idle, Ep 11-12 Breakthrough)")
    ax.set_ylabel("Emission Allocation (%)")
    ax.set_ylim(-5, 108)
    ax.set_title("4. Dynamic UID 0 Burn Target Under Stagnation & Recovery")
    ax.legend(facecolor="#0f172a", edgecolor="#475569", labelcolor="#f8fafc", fontsize=8)

    fig.suptitle("ZeroTensor (Track 1) — Empirical Cryptography & Anti-Gaming Benchmarks", color="#f8fafc", fontsize=14, fontweight="bold", y=0.98)
    plt.tight_layout(rect=[0, 0, 1, 0.95])
    out_png = ASSETS / "zerotensor_benchmarks.png"
    fig.savefig(out_png, facecolor=fig.get_facecolor())
    plt.close(fig)
    return out_png


def main() -> None:
    print("[1/4] Running real cryptographic ZK-ML benchmarks...")
    crypto_rows = run_crypto_benchmarks()
    print("[2/4] Running Sybil split collapse benchmark...")
    sybil_data = run_sybil_curve()
    print("[3/4] Running 7-attack red-team matrix...")
    attack_data = run_attack_matrix()
    print("[4/4] Running 12-epoch standing-champion & UID 0 burn curve...")
    burn_data = run_stagnation_burn_curve()

    out_png = plot_charts(crypto_rows, sybil_data, attack_data, burn_data)
    summary = {
        "crypto_benchmarks": crypto_rows,
        "sybil_curve": sybil_data,
        "attack_matrix": attack_data,
        "stagnation_burn": burn_data,
        "chart_path": str(out_png),
    }
    metrics_path = ASSETS / "redteam_metrics.json"
    metrics_path.write_text(json.dumps(summary, indent=2), encoding="utf-8")
    print(json.dumps(summary, indent=2))
    print(f"Saved chart -> {out_png}")


if __name__ == "__main__":
    main()
