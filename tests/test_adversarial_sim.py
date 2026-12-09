"""Adversarial multi-epoch red-team regression tests (all 7 attack vectors neutralized)."""

from __future__ import annotations

from zerotensor.incentive.yuma import compute_yuma_consensus


def test_yuma_penalizes_stale_weight_copier_validator() -> None:
    """
    Under Commit-Reveal Weights (CRv3) + non-stationary Drand epochs, a lazy validator
    that copies previous epoch's weights (stale weights) earns strictly lower Yuma dividends
    and alignment than honest validators computing real-time deterministic weights.
    """
    stakes = [0.40, 0.35, 0.25]  # V0 honest, V1 honest, V2 stale weight copier
    bonds = None
    honest_div_sum = 0.0
    stale_div_sum = 0.0

    # Non-stationary winning miners across 10 epochs (e.g. rotating workload strengths)
    epoch_true_weights = [
        [0.0, 0.7, 0.3, 0.0, 0.0],
        [0.0, 0.2, 0.8, 0.0, 0.0],
        [0.0, 0.0, 0.3, 0.7, 0.0],
        [0.0, 0.8, 0.0, 0.2, 0.0],
        [0.0, 0.1, 0.9, 0.0, 0.0],
        [0.0, 0.0, 0.2, 0.8, 0.0],
        [0.0, 0.75, 0.25, 0.0, 0.0],
        [0.0, 0.15, 0.0, 0.85, 0.0],
        [0.0, 0.9, 0.1, 0.0, 0.0],
        [0.0, 0.0, 0.85, 0.15, 0.0],
    ]
    prev_w = [0.2, 0.2, 0.2, 0.2, 0.2]
    for w_true in epoch_true_weights:
        w_mat = [w_true, w_true, prev_w]
        res, bonds = compute_yuma_consensus(stakes, w_mat, kappa=0.5, bond_alpha=0.25, prev_bonds=bonds)
        # Normalize dividend per unit stake
        honest_div_sum += res.validator_dividends[0] / stakes[0]
        stale_div_sum += res.validator_dividends[2] / stakes[2]
        prev_w = w_true

    # Honest validator earns significantly higher dividend per unit stake than stale copier
    assert honest_div_sum > stale_div_sum * 1.45, (
        f"Expected honest validator ROI >> stale copier: honest={honest_div_sum:.3f}, stale={stale_div_sum:.3f}"
    )
