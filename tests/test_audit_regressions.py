"""Regression tests covering every P0/P1/P2 finding from the independent adversarial security audit."""

from __future__ import annotations

from dataclasses import replace

import pytest
from fastapi.testclient import TestClient

from zerotensor.config import IncentiveConfig
from zerotensor.crypto.field import N
from zerotensor.crypto.pedersen import Point
from zerotensor.gateway.api import create_app
from zerotensor.incentive.receipts import EpochAuditReceipt, replay_verify_receipt
from zerotensor.incentive.scoring import (
    MinerSubmission,
    SubnetLedgerState,
    quantize_weights_u16,
    score_epoch,
)
from zerotensor.ml.models import get_model
from zerotensor.ml.prover import ProofContext, commit_private_input, prove_inference, verify_inference
from zerotensor.protocol.commitment import BatchCommitment, compute_batch_root
from zerotensor.protocol.drand import compute_drand_round_for_timestamp, derive_local_beacon, generate_epoch_tasks
from zerotensor.subnet.miner import ZeroTensorMiner


def test_p0_1_modular_logit_forgery_rejected() -> None:
    """Adding +N to any output_logit preserves mod-N ZK checks but MUST be rejected by range gate."""
    model = get_model("credit-risk-v1")
    x_priv = [i - 8 for i in range(model.input_dim)]
    c_x, r_x = commit_private_input(x_priv)
    ctx = ProofContext(
        netuid=1, epoch=1, drand_beacon="11" * 32, task_id="p0-1",
        miner_hotkey="5Honest", model_id="credit-risk-v1",
    )
    proof = prove_inference(model, x_priv, ctx, x_commitments_hex=c_x, x_blindings=r_x)
    assert verify_inference(proof, ctx, expected_c_x_hex=c_x).valid

    # Forgery attempt: add N to losing logit to hijack argmax
    forged_logits = list(proof.output_logits)
    forged_logits[0] += N
    forged = replace(proof, output_logits=forged_logits)
    res = verify_inference(forged, ctx, expected_c_x_hex=c_x)
    assert not res.valid
    assert res.reason == "output_logit_out_of_range"


def test_p0_2_pre_open_commit_and_p1_2_dos_bounds() -> None:
    beacon = derive_local_beacon(epoch=2, open_block=200, commit_window_blocks=100, block_hash_hex="22" * 32)
    tasks = generate_epoch_tasks(netuid=1, beacon=beacon, count=3, model_ids=("credit-risk-v1",))
    miner = ZeroTensorMiner(netuid=1, hotkey_ss58="5PreOpenMiner", mode="baseline")
    art = miner.prove_epoch_tasks(beacon, tasks, max_tasks=2, commit_block=150)  # < open_block=200!
    sub_pre = MinerSubmission(uid=1, hotkey=miner.hotkey_ss58, commitment=art.commitment, revealed_proofs=art.proofs)

    # DoS commitment claiming 9999 tasks (> len(tasks)=3)
    dos_comm = BatchCommitment(
        version="zt1", epoch=2, task_count=9999, total_proof_bytes=9999 * 1000,
        batch_root="a" * 64, commit_block=205, miner_hotkey="5DoSMiner",
    )
    sub_dos = MinerSubmission(uid=2, hotkey="5DoSMiner", commitment=dos_comm, revealed_proofs={})

    ledger = SubnetLedgerState()
    out = score_epoch(netuid=1, beacon=beacon, tasks=tasks, submissions=[sub_pre, sub_dos], ledger=ledger)
    rep = {r.uid: r for r in out.reports}
    assert rep[1].status == "pre_open_commit" and rep[1].weight == 0.0
    assert rep[2].status == "slashed_invalid_proof" and ledger.is_in_cooldown("5DoSMiner", 3)


def test_p0_3_deterministic_drand_round_mapping() -> None:
    # Same finalized block timestamp always maps to the exact same Quicknet round
    r1 = compute_drand_round_for_timestamp(1765290000)
    r2 = compute_drand_round_for_timestamp(1765290000)
    r3 = compute_drand_round_for_timestamp(1765290003)
    assert r1 == r2
    assert r3 == r1 + 1


def test_p0_4_steady_state_optimal_honest_miner_zero_burn() -> None:
    """An honest miner sustaining 100% optimal throughput across consecutive epochs MUST incur 0% burn."""
    cfg = IncentiveConfig(gamma=2.0, baseline_floor=0.5, champion_decay=0.95, uid0_burn_enabled=True)
    ledger = SubnetLedgerState()
    miner = ZeroTensorMiner(netuid=1, hotkey_ss58="5OptimalSteady", mode="optimized")

    for ep in (1, 2, 3):
        b = derive_local_beacon(epoch=ep, open_block=ep * 100, commit_window_blocks=100, block_hash_hex=f"{ep:064x}")
        t = generate_epoch_tasks(netuid=1, beacon=b, count=3, model_ids=("credit-risk-v1",))
        art = miner.prove_epoch_tasks(b, t, max_tasks=3, commit_block=b.open_block + 5)
        sub = MinerSubmission(uid=1, hotkey=miner.hotkey_ss58, commitment=art.commitment, revealed_proofs=art.proofs)
        out = score_epoch(netuid=1, beacon=b, tasks=t, submissions=[sub], ledger=ledger, cfg=cfg)
        assert out.uid0_burn_weight == 0.0, f"Epoch {ep} wrongly burned {out.uid0_burn_weight}"
        assert out.weights_by_uid[1] == 1.0


def test_p1_1_gateway_credit_gating_and_context_pinning() -> None:
    client = TestClient(create_app())
    dim = get_model("credit-risk-v1").input_dim
    feats = [1] * dim

    # Unknown client_id MUST fail with 402 (no free-credit Sybil bypass)
    r_unfunded = client.post("/v1/prove", json={"client_id": "sybil-new", "model_id": "credit-risk-v1", "private_input": feats})
    assert r_unfunded.status_code == 402

    # Out-of-range quantized feature rejected with 400
    r_oob = client.post("/v1/prove", json={"client_id": "demo-enterprise", "model_id": "credit-risk-v1", "private_input": [10**20] + [0] * (dim - 1)})
    assert r_oob.status_code == 400

    # Valid proof fails caller-pinned model_id mismatch at /v1/verify
    r_ok = client.post("/v1/prove", json={"client_id": "demo-enterprise", "model_id": "credit-risk-v1", "private_input": feats})
    assert r_ok.status_code == 200
    proof_dict = r_ok.json()["proof"]
    r_pin_fail = client.post("/v1/verify", json={"proof": proof_dict, "expected_model_id": "clinical-triage-v1"})
    assert r_pin_fail.status_code == 200
    assert r_pin_fail.json()["valid"] is False


def test_p2_1_non_canonical_hex_rejected_and_u16_quantization_sums_65535() -> None:
    valid_hex = "02" + "ab" * 32
    with pytest.raises(ValueError):
        Point.from_hex(valid_hex.upper())
    with pytest.raises(ValueError):
        Point.from_hex(" " + valid_hex)

    q = quantize_weights_u16({1: 0.33333333, 2: 0.33333333, 3: 0.33333334})
    assert sum(q.values()) == 65535
