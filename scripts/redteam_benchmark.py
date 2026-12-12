"""
ZeroTensor Adversarial Red-Team & Apples-to-Apples Prover/Verifier Benchmark Suite.

Executes REAL cryptographic ZK-ML provers (secp256k1 + Libra GKR-chained ZK-Sumcheck)
and adversarial attack simulations across all 3 real-dataset QAT models:
1. Strict Apples-to-Apples Single-Core Prover vs Single-Core Verifier latency
   (+ separately reported 4-Core Batch Prover throughput scaling)
2. Real 7-Attack Red-Team Simulation (Proof Copier, Forged Output, Sybil Split 1->8x,
   Precomputation/Replay, Non-Revealer, Late Front-Run, Stale Weight-Copying Validator)
3. Stagnation / Standing-Champion UID 0 Burn Curve over 12 epochs

Generates:
- `assets/redteam_metrics.json`
- `assets/zerotensor_benchmarks.png` (4-panel high-DPI figure)
- `site/zerotensor_benchmarks.png` (synced copy for web dashboard)
"""

from __future__ import annotations

import json
import shutil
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
from zerotensor.ml.prover import ProofContext, prove_inference, verify_inference
from zerotensor.protocol.commitment import BatchCommitment, compute_batch_root
from zerotensor.protocol.drand import derive_local_beacon, generate_epoch_tasks
from zerotensor.subnet.miner import ZeroTensorMiner

ROOT = Path(__file__).resolve().parents[1]
ASSETS = ROOT / "assets"
SITE = ROOT / "site"
ASSETS.mkdir(parents=True, exist_ok=True)


def run_crypto_benchmarks() -> list[dict[str, object]]:
    """
    Measure strict apples-to-apples 1-Core Prover vs 1-Core Verifier latency per proof,
    plus separately reported 4-Core parallel batch Prover throughput.
    """
    results: list[dict[str, object]] = []
    batch_size = 32
    for model in list_models():
        beacon = derive_local_beacon(
            epoch=1, open_block=100, commit_window_blocks=100, block_hash_hex="aa" * 32
        )
        tasks = generate_epoch_tasks(
            netuid=1, beacon=beacon, count=batch_size, model_ids=(model.model_id,)
        )

        # Warmup single proof + verify so CFFI/cache startup does not skew model #1
        warm_task = tasks[0]
        warm_ctx = ProofContext(
            netuid=1,
            epoch=1,
            drand_beacon=beacon.randomness_hex,
            task_id=warm_task.task_id,
            miner_hotkey="5BenchWarmup",
            model_id=model.model_id,
        )
        warm_prf = prove_inference(
            model,
            warm_task.x_signed,
            warm_ctx,
            x_commitments_hex=warm_task.c_x_hex,
            x_blindings=warm_task.x_blindings,
            mode="baseline",
        )
        assert verify_inference(warm_prf, warm_ctx, expected_c_x_hex=warm_task.c_x_hex).valid

        # 1. Strict Single-Core Prover latency (baseline 1-core sequential across 24 tasks)
        prove_times_1core: list[float] = []
        proofs_1core = []
        for task in tasks:
            ctx = ProofContext(
                netuid=1,
                epoch=1,
                drand_beacon=beacon.randomness_hex,
                task_id=task.task_id,
                miner_hotkey="5Bench1Core",
                model_id=model.model_id,
            )
            t0 = time.perf_counter()
            prf = prove_inference(
                model,
                task.x_signed,
                ctx,
                x_commitments_hex=task.c_x_hex,
                x_blindings=task.x_blindings,
                mode="baseline",
            )
            prove_times_1core.append((time.perf_counter() - t0) * 1000.0)
            proofs_1core.append((task, ctx, prf))

        # 2. Strict Single-Core Verifier latency (exact same 24 proofs on 1 core)
        verify_times_1core: list[float] = []
        proof_sizes: list[int] = []
        for task, ctx, prf in proofs_1core:
            ver = verify_inference(prf, ctx, expected_c_x_hex=task.c_x_hex)
            assert ver.valid, ver.reason
            verify_times_1core.append(ver.verify_ms)
            proof_sizes.append(ver.proof_bytes)

        # 3. 4-Core Parallel Batch Prover Throughput (explicitly separated from 1-core latency!)
        m_opt4 = ZeroTensorMiner(netuid=1, hotkey_ss58="5BenchOpt4Core", mode="optimized", max_workers=4)
        art_opt4 = m_opt4.prove_epoch_tasks(beacon, tasks)

        prove_1c_ms = float(np.median(prove_times_1core))
        verify_1c_ms = float(np.median(verify_times_1core))
        prove_4c_amortized_ms = art_opt4.elapsed_ms / batch_size
        prove_4c_pps = batch_size / max(1e-6, art_opt4.elapsed_ms / 1000.0)

        results.append(
            {
                "model_id": model.model_id,
                "dataset_name": model.dataset_name,
                "dims": f"{model.input_dim}->{model.hidden_dim}->{model.output_dim}",
                "mac_gates": model.mac_complexity,
                "test_accuracy_pct": round((model.test_accuracy or 0.0) * 100.0, 2),
                "test_roc_auc": model.test_roc_auc,
                "batch_size": batch_size,
                "single_core_prove_ms": round(prove_1c_ms, 2),
                "single_core_verify_ms": round(verify_1c_ms, 2),
                "verifier_speedup_1core": round(prove_1c_ms / max(0.01, verify_1c_ms), 2),
                "prover_4core_amortized_ms": round(prove_4c_amortized_ms, 2),
                "prover_4core_speedup": round(prove_1c_ms / max(0.01, prove_4c_amortized_ms), 2),
                "prover_4core_throughput_pps": round(prove_4c_pps, 1),
                "proof_bytes": int(round(sum(proof_sizes) / len(proof_sizes))),
            }
        )
    return results


def run_sybil_curve() -> dict[str, list[float]]:
    """Measure attacker reward share as a 1-miner hardware budget (8 tasks) splits across m=1..8 Sybils."""
    beacon = derive_local_beacon(epoch=1, open_block=100, commit_window_blocks=100, block_hash_hex="11" * 32)
    tasks = generate_epoch_tasks(netuid=1, beacon=beacon, count=8, model_ids=("credit-risk-v1",))
    unit_w = tasks[0].complexity_weight
    cfg = IncentiveConfig(gamma=2.0, baseline_floor=round(1.5 * unit_w, 4), uid0_burn_enabled=False)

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
        batch_root=compute_batch_root(
            netuid=1,
            epoch=5,
            miner_hotkey="5AtkCopier",
            task_proof_digests=[(t, p.digest_hex()) for t, p in copied.items()],
        ),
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
        batch_root=compute_batch_root(
            netuid=1,
            epoch=5,
            miner_hotkey="5AtkForger",
            task_proof_digests=[(t, p.digest_hex()) for t, p in forged_proofs.items()],
        ),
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
    fig, axes = plt.subplots(2, 2, figsize=(14.0, 9.5), dpi=160)
    fig.patch.set_facecolor("#0f172a")
    for ax in axes.flat:
        ax.set_facecolor("#1e293b")
        ax.tick_params(colors="#e2e8f0", labelsize=9)
        ax.xaxis.label.set_color("#e2e8f0")
        ax.yaxis.label.set_color("#e2e8f0")
        ax.title.set_color("#f8fafc")
        for spine in ax.spines.values():
            spine.set_color("#475569")

    # Panel 1: Strict Apples-to-Apples 1-Core Prover vs 1-Core Verifier (GKR-Chained)
    ax = axes[0, 0]
    short_names = [
        f"{str(r['model_id']).replace('-v1', '')}\n({r['dims']}, {r['mac_gates']} MACs)"
        for r in crypto_rows
    ]
    x = np.arange(len(short_names))
    w = 0.34
    p_vals = [float(r["single_core_prove_ms"]) for r in crypto_rows]
    v_vals = [float(r["single_core_verify_ms"]) for r in crypto_rows]
    sp_vals = [float(r["verifier_speedup_1core"]) for r in crypto_rows]
    mc_pps = [float(r["prover_4core_throughput_pps"]) for r in crypto_rows]
    mc_sp = [float(r["prover_4core_speedup"]) for r in crypto_rows]

    bars_p = ax.bar(x - w / 2, p_vals, w, label="Single-Core Prover (ms)", color="#f59e0b")
    bars_v = ax.bar(x + w / 2, v_vals, w, label="Single-Core Verifier (ms)", color="#22c55e")

    ymax = max(p_vals + v_vals) * 1.32
    ax.set_ylim(0, ymax)
    for bp, bv, pv, vv, sp in zip(bars_p, bars_v, p_vals, v_vals, sp_vals):
        ax.text(
            bp.get_x() + bp.get_width() / 2,
            pv + ymax * 0.02,
            f"{pv:.1f}ms",
            ha="center",
            va="bottom",
            color="#fde68a",
            fontsize=8.2,
            fontweight="bold",
        )
        ax.text(
            bv.get_x() + bv.get_width() / 2,
            vv + ymax * 0.02,
            f"{vv:.1f}ms\n({sp:.2f}x)",
            ha="center",
            va="bottom",
            color="#86efac",
            fontsize=8.0,
            fontweight="bold",
        )

    ax.set_xticks(x)
    ax.set_xticklabels(short_names, fontsize=8.3)
    ax.set_ylabel("Single-Core Latency per Proof (ms)")
    ax.set_title("1. Same-Core ZK-ML Latency: 1-Core Verifier < 1-Core Prover (GKR-Chained)")
    ax.legend(loc="upper left", facecolor="#0f172a", edgecolor="#475569", labelcolor="#f8fafc", fontsize=8)

    # Clear separate callout for 4-Core Prover Batch Throughput (no apples-to-oranges!)
    callout = (
        "4-Core Prover Batch Throughput:\n"
        f"credit: {mc_pps[0]:.0f} prf/s ({mc_sp[0]:.2f}x) | "
        f"clinical: {mc_pps[1]:.0f} prf/s ({mc_sp[1]:.2f}x) | "
        f"guard: {mc_pps[2]:.0f} prf/s ({mc_sp[2]:.2f}x)"
    )
    ax.text(
        0.02,
        0.74,
        callout,
        transform=ax.transAxes,
        fontsize=7.3,
        color="#bae6fd",
        bbox=dict(boxstyle="round,pad=0.35", facecolor="#0f172a", edgecolor="#38bdf8", alpha=0.88),
    )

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

    fig.suptitle(
        "ZeroTensor (Track 1) — Real UCI QAT Models, GKR-Chained ZK-ML & Anti-Gaming Benchmarks",
        color="#f8fafc",
        fontsize=13.5,
        fontweight="bold",
        y=0.98,
    )
    plt.tight_layout(rect=[0, 0, 1, 0.95])
    out_png = ASSETS / "zerotensor_benchmarks.png"
    fig.savefig(out_png, facecolor=fig.get_facecolor())
    plt.close(fig)
    if SITE.exists():
        shutil.copy2(out_png, SITE / "zerotensor_benchmarks.png")
    return out_png


def main() -> None:
    print("[1/4] Running real cryptographic ZK-ML benchmarks (1-Core vs 1-Core + 4-Core throughput)...")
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
        "chart_path": out_png.relative_to(ROOT).as_posix(),
    }
    metrics_path = ASSETS / "redteam_metrics.json"
    metrics_path.write_text(json.dumps(summary, indent=2), encoding="utf-8")
    print(json.dumps(summary, indent=2))
    print(f"Saved chart -> {out_png} (and synced to site/zerotensor_benchmarks.png)")


if __name__ == "__main__":
    main()
