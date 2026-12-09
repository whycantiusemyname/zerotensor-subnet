"""
Faithful Offline Yuma Consensus (Yuma2 / Liquid-Alpha style) Weight & Dividend Simulator.

Used in our Red-Team Benchmark Suite to quantify resistance against:
- Lazy / Stale Weight-Copying Validators under Commit-Reveal Weights (CRv3)
- Validator-Miner Collusion Cartels
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Sequence


@dataclass(frozen=True)
class YumaResult:
    consensus_weights: list[float]  # per-miner consensus weight C_j
    incentives: list[float]  # per-miner normalized incentive I_j
    validator_dividends: list[float]  # per-validator normalized dividend D_i
    validator_alignment: list[float]  # cosine alignment with consensus per validator


def _weighted_median(values: Sequence[float], stakes: Sequence[float], kappa: float) -> float:
    """Compute stake-weighted kappa-quantile (Yuma Consensus clipping threshold)."""
    pairs = sorted(zip(values, stakes), key=lambda p: p[0], reverse=True)
    cum = 0.0
    for val, st in pairs:
        cum += st
        if cum >= kappa:
            return val
    return pairs[-1][0] if pairs else 0.0


def compute_yuma_consensus(
    validator_stakes: Sequence[float],
    weight_matrix: Sequence[Sequence[float]],
    *,
    kappa: float = 0.5,
    bond_alpha: float = 0.1,
    prev_bonds: Sequence[Sequence[float]] | None = None,
) -> tuple[YumaResult, list[list[float]]]:
    """
    Run one epoch of Yuma Consensus over V validators and M miners.
    - `validator_stakes`: stake S_i for each validator i (normalized internally)
    - `weight_matrix`: W[i][j] set by validator i for miner j
    Returns `(YumaResult, updated_bonds)`.
    """
    n_val = len(validator_stakes)
    n_min = len(weight_matrix[0]) if n_val > 0 else 0
    total_stake = sum(validator_stakes)
    if n_val == 0 or n_min == 0 or total_stake <= 0:
        return YumaResult([], [], [], []), []

    s_norm = [s / total_stake for s in validator_stakes]
    w_norm: list[list[float]] = []
    for row in weight_matrix:
        rs = sum(max(0.0, v) for v in row)
        if rs > 0:
            w_norm.append([max(0.0, v) / rs for v in row])
        else:
            w_norm.append([0.0] * n_min)

    # 1. Consensus threshold C_j = kappa stake-weighted quantile of W[:, j]
    consensus = [
        _weighted_median([w_norm[i][j] for i in range(n_val)], s_norm, kappa)
        for j in range(n_min)
    ]

    # 2. Clipped weights W_bar[i][j] = min(W[i][j], C_j)
    w_clipped = [
        [min(w_norm[i][j], consensus[j]) for j in range(n_min)] for i in range(n_val)
    ]

    # 3. Miner incentives I_j = sum_i S_i * W_bar[i][j]
    raw_inc = [
        sum(s_norm[i] * w_clipped[i][j] for i in range(n_val)) for j in range(n_min)
    ]
    inc_sum = sum(raw_inc)
    incentives = [x / inc_sum if inc_sum > 0 else 0.0 for x in raw_inc]

    # 4. Validator bonds EMA (instant bond delta normalized per miner)
    bonds = (
        [list(row) for row in prev_bonds]
        if prev_bonds is not None
        else [[0.0] * n_min for _ in range(n_val)]
    )
    new_bonds = [[0.0] * n_min for _ in range(n_val)]
    for j in range(n_min):
        denom = sum(s_norm[i] * w_clipped[i][j] for i in range(n_val))
        for i in range(n_val):
            delta_b = (s_norm[i] * w_clipped[i][j] / denom) if denom > 0 else 0.0
            new_bonds[i][j] = bond_alpha * delta_b + (1.0 - bond_alpha) * bonds[i][j]

    # 5. Validator dividends D_i = sum_j B[i][j] * I_j
    raw_div = [
        sum(new_bonds[i][j] * incentives[j] for j in range(n_min)) for i in range(n_val)
    ]
    div_sum = sum(raw_div)
    dividends = [d / div_sum if div_sum > 0 else 0.0 for d in raw_div]

    # 6. Cosine alignment with consensus vector
    c_norm = sum(c * c for c in consensus) ** 0.5
    alignments: list[float] = []
    for i in range(n_val):
        wi_norm = sum(x * x for x in w_norm[i]) ** 0.5
        if c_norm > 0 and wi_norm > 0:
            dot = sum(w_norm[i][j] * consensus[j] for j in range(n_min))
            alignments.append(dot / (wi_norm * c_norm))
        else:
            alignments.append(0.0)

    return (
        YumaResult(
            consensus_weights=consensus,
            incentives=incentives,
            validator_dividends=dividends,
            validator_alignment=alignments,
        ),
        new_bonds,
    )
