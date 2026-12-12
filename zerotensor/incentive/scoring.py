"""
ZeroTensor Deterministic Anti-Gaming Incentive & Weight Engine.

Implements the exact mathematical mechanism specified in docs/INCENTIVE_MECHANISM.md:
1. Hard Integrity & Anti-Cheat Gate:
   - Any miner with a single forged/invalid ZK proof, hotkey mismatch, oversized proof,
     commitment root mismatch, or selective non-reveal earns 0.0000 and enters a
     persisted `slash_cooldown_epochs` (default 2 epochs) cooldown.
2. Verified Work & Deterministic Efficiency Multipliers (Zero HTTP latency skew):
   - W_i = sum_{k in verified_i} complexity_weight(T_k)
   - eta_succinct(i) in [0.85, 1.0]: rewards compact proofs, prevents proof bloat
   - eta_early(i) in [0.90, 1.0]: rewards earlier on-chain commit_block within [B_open, B_commit]
   - U_i = W_i * eta_succinct(i) * eta_early(i)
3. Strictly Convex Super-Linear Utility (Provably Sybil-Proof!):
   - S_i = max(0, U_i - U_floor)^gamma, with gamma = 2.0
   - Splitting hardware budget B across m >= 2 Sybil hotkeys strictly reduces total score:
     sum_j S(b_j) < S(B).
4. Standing-Champion Telescoping & Automatic UID 0 Burn Target:
   - Tracks decaying standing champion C_e = max(U_best_e, delta * C_{e-1}), delta = 0.95.
   - If no miner exceeds U_floor, 100% of emissions burn to UID 0.
   - During stagnation (no miner exceeds standing champion), a dynamic burn share
     b_e = clamp(1 - U_max / C_e, stagnation_burn_floor, 0.95) routes to UID 0.
"""

from __future__ import annotations

import math
from dataclasses import dataclass, field
from typing import Mapping, Sequence

from zerotensor.config import IncentiveConfig
from zerotensor.ml.prover import ProofContext, ZKMLProof, verify_inference
from zerotensor.protocol.commitment import BatchCommitment, compute_batch_root
from zerotensor.protocol.drand import EpochBeacon, InferenceTask


@dataclass
class SubnetLedgerState:
    """Persisted cross-epoch state for standing-champion ratchet and slash cooldowns."""

    standing_champion_utility: float = 0.0
    cooldown_until_epoch: dict[str, int] = field(default_factory=dict)  # hotkey -> epoch inclusive

    def is_in_cooldown(self, hotkey: str, epoch: int) -> bool:
        return self.cooldown_until_epoch.get(hotkey, -1) >= epoch

    def apply_slash(self, hotkey: str, epoch: int, cooldown_epochs: int) -> None:
        self.cooldown_until_epoch[hotkey] = max(
            self.cooldown_until_epoch.get(hotkey, -1),
            epoch + cooldown_epochs,
        )

    def copy(self) -> SubnetLedgerState:
        return SubnetLedgerState(
            standing_champion_utility=self.standing_champion_utility,
            cooldown_until_epoch=dict(self.cooldown_until_epoch),
        )


@dataclass(frozen=True)
class MinerSubmission:
    """Miner's on-chain commitment + revealed ZK proofs for one epoch."""

    uid: int
    hotkey: str
    commitment: BatchCommitment | None
    revealed_proofs: Mapping[str, ZKMLProof]  # task_id -> ZKMLProof


@dataclass(frozen=True)
class MinerEpochReport:
    uid: int
    hotkey: str
    status: str  # "verified" | "slashed_invalid_proof" | "slashed_non_reveal" | "slashed_commit_mismatch" | "cooldown" | "late_commit" | "no_submission"
    verified_tasks: int
    verified_work: float
    avg_proof_bytes: float
    eta_succinct: float
    eta_early: float
    utility: float
    convex_score: float
    weight: float
    failure_reasons: tuple[str, ...] = ()


@dataclass(frozen=True)
class EpochScoringOutput:
    epoch: int
    netuid: int
    beacon_hex: str
    reports: tuple[MinerEpochReport, ...]
    weights_by_uid: dict[int, float]
    uid0_burn_weight: float
    new_champion_utility: float
    stagnant_epoch: bool


def _compute_eta_succinct(avg_proof_bytes: float, cfg: IncentiveConfig) -> float:
    if avg_proof_bytes <= 0:
        return 0.0
    if avg_proof_bytes <= cfg.canonical_proof_ref_bytes:
        return 1.0
    min_s = cfg.min_succinctness_factor
    if avg_proof_bytes >= cfg.max_proof_bytes:
        return min_s
    ratio = (avg_proof_bytes - cfg.canonical_proof_ref_bytes) / max(
        1.0, float(cfg.max_proof_bytes - cfg.canonical_proof_ref_bytes)
    )
    return max(min_s, 1.0 - (1.0 - min_s) * ratio)


def _compute_eta_early(
    commit_block: int, open_block: int, commit_cutoff_block: int, cfg: IncentiveConfig
) -> float:
    window = max(1, commit_cutoff_block - open_block)
    elapsed = max(0, min(window, commit_block - open_block))
    slope = 1.0 - cfg.min_early_factor
    return 1.0 - slope * (elapsed / float(window))


def quantize_weights_u16(weights_by_uid: Mapping[int, float]) -> dict[int, int]:
    """
    Deterministic largest-remainder u16 quantization summing strictly to 65535
    with deterministic UID tie-breaking (identical across all CPU architectures).
    """
    pos = [(u, max(0.0, float(w))) for u, w in sorted(weights_by_uid.items()) if w > 0.0]
    total = sum(w for _, w in pos)
    if total <= 0.0:
        return {}
    exact = [(u, (w / total) * 65535.0) for u, w in pos]
    floors = {u: int(math.floor(val)) for u, val in exact}
    remainder = 65535 - sum(floors.values())
    # Sort descending by fractional remainder, deterministic ascending tie-break on UID
    ranked = sorted(exact, key=lambda item: (-(item[1] - math.floor(item[1])), item[0]))
    for idx in range(remainder):
        floors[ranked[idx % len(ranked)][0]] += 1
    return {u: v for u, v in sorted(floors.items()) if v > 0}


def score_epoch(
    *,
    netuid: int,
    beacon: EpochBeacon,
    tasks: Sequence[InferenceTask],
    submissions: Sequence[MinerSubmission],
    ledger: SubnetLedgerState,
    cfg: IncentiveConfig | None = None,
    uid0_burn_uid: int = 0,
) -> EpochScoringOutput:
    """
    Deterministically verify all miner submissions for `beacon.epoch` and compute exact weights.
    Mutates `ledger` in-place (updates standing champion and persisted slash cooldowns).
    """
    cfg = cfg or IncentiveConfig()
    task_map: dict[str, InferenceTask] = {t.task_id: t for t in tasks}
    reports: list[MinerEpochReport] = []
    raw_convex: dict[int, float] = {}
    utilities: dict[int, float] = {}

    seen_uids: set[int] = set()
    seen_hotkeys: set[str] = set()

    for sub in sorted(submissions, key=lambda s: s.uid):
        # P1-2 Defense: deduplicate UID/hotkey entries & exclude burn UID from mining pool
        if sub.uid in seen_uids or sub.hotkey in seen_hotkeys:
            continue
        seen_uids.add(sub.uid)
        seen_hotkeys.add(sub.hotkey)
        if cfg.uid0_burn_enabled and sub.uid == uid0_burn_uid:
            continue

        # 1. Check persisted cooldown
        if ledger.is_in_cooldown(sub.hotkey, beacon.epoch):
            reports.append(
                MinerEpochReport(
                    uid=sub.uid,
                    hotkey=sub.hotkey,
                    status="cooldown",
                    verified_tasks=0,
                    verified_work=0.0,
                    avg_proof_bytes=0.0,
                    eta_succinct=0.0,
                    eta_early=0.0,
                    utility=0.0,
                    convex_score=0.0,
                    weight=0.0,
                    failure_reasons=("persisted_slash_cooldown",),
                )
            )
            continue

        # 2. Check on-chain commitment existence & epoch/window validity
        if sub.commitment is None:
            reports.append(
                MinerEpochReport(
                    uid=sub.uid,
                    hotkey=sub.hotkey,
                    status="no_submission",
                    verified_tasks=0,
                    verified_work=0.0,
                    avg_proof_bytes=0.0,
                    eta_succinct=0.0,
                    eta_early=0.0,
                    utility=0.0,
                    convex_score=0.0,
                    weight=0.0,
                )
            )
            continue

        comm = sub.commitment
        if comm.epoch != beacon.epoch or comm.task_count <= 0:
            reports.append(
                MinerEpochReport(
                    uid=sub.uid,
                    hotkey=sub.hotkey,
                    status="no_submission",
                    verified_tasks=0,
                    verified_work=0.0,
                    avg_proof_bytes=0.0,
                    eta_succinct=0.0,
                    eta_early=0.0,
                    utility=0.0,
                    convex_score=0.0,
                    weight=0.0,
                    failure_reasons=("invalid_epoch_commitment",),
                )
            )
            continue

        if comm.commit_block < beacon.open_block or comm.commit_block > beacon.commit_cutoff_block:
            reports.append(
                MinerEpochReport(
                    uid=sub.uid,
                    hotkey=sub.hotkey,
                    status="late_commit" if comm.commit_block > beacon.commit_cutoff_block else "pre_open_commit",
                    verified_tasks=0,
                    verified_work=0.0,
                    avg_proof_bytes=0.0,
                    eta_succinct=0.0,
                    eta_early=0.0,
                    utility=0.0,
                    convex_score=0.0,
                    weight=0.0,
                    failure_reasons=(
                        "commit_after_cutoff"
                        if comm.commit_block > beacon.commit_cutoff_block
                        else "commit_before_open_block",
                    ),
                )
            )
            continue

        # P1-2 Pre-verification DoS gate: reject impossible task counts / byte budgets BEFORE parsing
        if comm.task_count > len(tasks) or comm.total_proof_bytes > comm.task_count * cfg.max_proof_bytes:
            ledger.apply_slash(sub.hotkey, beacon.epoch, cfg.slash_cooldown_epochs)
            reports.append(
                MinerEpochReport(
                    uid=sub.uid,
                    hotkey=sub.hotkey,
                    status="slashed_invalid_proof",
                    verified_tasks=0,
                    verified_work=0.0,
                    avg_proof_bytes=0.0,
                    eta_succinct=0.0,
                    eta_early=0.0,
                    utility=0.0,
                    convex_score=0.0,
                    weight=0.0,
                    failure_reasons=("commitment_exceeds_epoch_bounds",),
                )
            )
            continue

        # 3. Selective non-reveal gate (committed on-chain, failed to reveal all committed tasks)
        if len(sub.revealed_proofs) != comm.task_count:
            ledger.apply_slash(sub.hotkey, beacon.epoch, cfg.slash_cooldown_epochs)
            reports.append(
                MinerEpochReport(
                    uid=sub.uid,
                    hotkey=sub.hotkey,
                    status="slashed_non_reveal",
                    verified_tasks=0,
                    verified_work=0.0,
                    avg_proof_bytes=0.0,
                    eta_succinct=0.0,
                    eta_early=0.0,
                    utility=0.0,
                    convex_score=0.0,
                    weight=0.0,
                    failure_reasons=(
                        f"non_reveal:{len(sub.revealed_proofs)}!={comm.task_count}",
                    ),
                )
            )
            continue

        # 4. Commitment root integrity check (prevents post-commit proof substitution!)
        digests: list[tuple[str, str]] = []
        total_bytes = 0
        for tid, proof in sub.revealed_proofs.items():
            raw_b = proof.to_bytes()
            total_bytes += len(raw_b)
            digests.append((tid, proof.digest_hex()))

        computed_root = compute_batch_root(
            netuid=netuid,
            epoch=beacon.epoch,
            miner_hotkey=sub.hotkey,
            task_proof_digests=digests,
        )
        if computed_root != comm.batch_root or total_bytes != comm.total_proof_bytes:
            ledger.apply_slash(sub.hotkey, beacon.epoch, cfg.slash_cooldown_epochs)
            reports.append(
                MinerEpochReport(
                    uid=sub.uid,
                    hotkey=sub.hotkey,
                    status="slashed_commit_mismatch",
                    verified_tasks=0,
                    verified_work=0.0,
                    avg_proof_bytes=0.0,
                    eta_succinct=0.0,
                    eta_early=0.0,
                    utility=0.0,
                    convex_score=0.0,
                    weight=0.0,
                    failure_reasons=("batch_root_or_size_mismatch",),
                )
            )
            continue

        # 5. Deterministic cryptographic verification of EVERY proof in the batch (Hard Gate!)
        failures: list[str] = []
        verified_work = 0.0
        for tid, proof in sorted(sub.revealed_proofs.items()):
            task = task_map.get(tid)
            if task is None:
                failures.append(f"unknown_task:{tid}")
                break
            if proof.model_root != task.model_root:
                failures.append(f"{tid}:model_root_mismatch")
                break
            expected_ctx = ProofContext(
                netuid=netuid,
                epoch=beacon.epoch,
                drand_beacon=beacon.randomness_hex,
                task_id=task.task_id,
                miner_hotkey=sub.hotkey,
                model_id=task.model_id,
            )
            res = verify_inference(
                proof,
                expected_ctx,
                expected_c_x_hex=task.c_x_hex,
                max_proof_bytes=cfg.max_proof_bytes,
            )
            if not res.valid:
                failures.append(f"{tid}:{res.reason}")
                break
            verified_work += task.complexity_weight

        if failures:
            ledger.apply_slash(sub.hotkey, beacon.epoch, cfg.slash_cooldown_epochs)
            reports.append(
                MinerEpochReport(
                    uid=sub.uid,
                    hotkey=sub.hotkey,
                    status="slashed_invalid_proof",
                    verified_tasks=0,
                    verified_work=0.0,
                    avg_proof_bytes=total_bytes / max(1, comm.task_count),
                    eta_succinct=0.0,
                    eta_early=0.0,
                    utility=0.0,
                    convex_score=0.0,
                    weight=0.0,
                    failure_reasons=tuple(failures),
                )
            )
            continue

        # 6. Compute deterministic utility & strictly convex Sybil-proof score
        avg_bytes = total_bytes / max(1, comm.task_count)
        eta_s = _compute_eta_succinct(avg_bytes, cfg)
        eta_e = _compute_eta_early(
            comm.commit_block, beacon.open_block, beacon.commit_cutoff_block, cfg
        )
        utility = verified_work * eta_s * eta_e
        excess = max(0.0, utility - cfg.baseline_floor)
        if excess <= 0.0:
            convex = 0.0
        elif cfg.gamma == 2.0:
            convex = excess * excess  # exact IEEE-754 multiplication, avoids libm pow() 1-ULP drift
        else:
            convex = math.pow(excess, cfg.gamma)

        utilities[sub.uid] = utility
        raw_convex[sub.uid] = convex
        reports.append(
            MinerEpochReport(
                uid=sub.uid,
                hotkey=sub.hotkey,
                status="verified",
                verified_tasks=comm.task_count,
                verified_work=round(verified_work, 6),
                avg_proof_bytes=round(avg_bytes, 2),
                eta_succinct=round(eta_s, 6),
                eta_early=round(eta_e, 6),
                utility=round(utility, 6),
                convex_score=round(convex, 6),
                weight=0.0,  # filled after normalization & burn calculation
            )
        )

    # 7. Standing-champion ratchet & automatic UID 0 burn target (P0-4 Fix: compare against decayed_champ!)
    prev_champ = ledger.standing_champion_utility
    decayed_champ = prev_champ * cfg.champion_decay
    max_util = max(utilities.values(), default=0.0)
    total_convex = sum(raw_convex.values())

    stagnant = False
    if total_convex <= 0.0 or max_util <= cfg.baseline_floor:
        # Nobody beat the baseline floor -> 100% burn to UID 0
        burn_weight = 1.0 if cfg.uid0_burn_enabled else 0.0
        stagnant = True
        new_champ = decayed_champ
    else:
        if decayed_champ > 0.0 and max_util < decayed_champ:
            # Stagnation regime: network throughput dropped below decayed standing champion
            stagnant = True
            deficit_ratio = max(0.0, 1.0 - (max_util / max(cfg.baseline_floor, decayed_champ)))
            burn_weight = (
                min(0.95, max(cfg.stagnation_burn_floor, deficit_ratio))
                if cfg.uid0_burn_enabled
                else 0.0
            )
            new_champ = decayed_champ
        else:
            # Sustained or new performance frontier (>= decayed_champ) -> 0% stagnation burn!
            burn_weight = 0.0
            new_champ = max(max_util, decayed_champ)

    ledger.standing_champion_utility = new_champ

    # 8. Normalize final weights summing to 1.0 (derived via deterministic u16 quantization!)
    miner_pool = max(0.0, 1.0 - burn_weight)
    raw_weights: dict[int, float] = {}
    if cfg.uid0_burn_enabled and burn_weight > 0.0:
        raw_weights[uid0_burn_uid] = burn_weight

    if total_convex > 0.0 and miner_pool > 0.0:
        for uid, score in sorted(raw_convex.items()):
            if score > 0.0:
                raw_weights[uid] = miner_pool * (score / total_convex)

    u16_weights = quantize_weights_u16(raw_weights)
    weights_by_uid = {u: round(v / 65535.0, 8) for u, v in u16_weights.items()}
    final_burn_weight = weights_by_uid.get(uid0_burn_uid, 0.0) if cfg.uid0_burn_enabled else 0.0

    final_reports = tuple(
        MinerEpochReport(
            uid=r.uid,
            hotkey=r.hotkey,
            status=r.status,
            verified_tasks=r.verified_tasks,
            verified_work=r.verified_work,
            avg_proof_bytes=r.avg_proof_bytes,
            eta_succinct=r.eta_succinct,
            eta_early=r.eta_early,
            utility=r.utility,
            convex_score=r.convex_score,
            weight=weights_by_uid.get(r.uid, 0.0),
            failure_reasons=r.failure_reasons,
        )
        for r in reports
    )

    return EpochScoringOutput(
        epoch=beacon.epoch,
        netuid=netuid,
        beacon_hex=beacon.randomness_hex,
        reports=final_reports,
        weights_by_uid=weights_by_uid,
        uid0_burn_weight=final_burn_weight,
        new_champion_utility=round(new_champ, 6),
        stagnant_epoch=stagnant,
    )
