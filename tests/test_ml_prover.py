"""End-to-end tests for ZeroTensor ZK-ML proving, bit-exact verification, privacy, and tamper attacks."""

from __future__ import annotations

from dataclasses import replace

import pytest

from zerotensor.ml.models import get_model, list_models
from zerotensor.ml.prover import (
    ProofContext,
    ZKMLProof,
    commit_private_input,
    prove_inference,
    verify_inference,
)


@pytest.mark.parametrize("model_id", ["credit-risk-v1", "clinical-triage-v1", "agent-guard-v1"])
def test_all_models_honest_prove_and_verify(model_id: str) -> None:
    model = get_model(model_id)
    x_priv = [((i * 11 - 7) % 31) - 15 for i in range(model.input_dim)]
    c_x, r_x = commit_private_input(x_priv)
    ctx = ProofContext(
        netuid=1,
        epoch=5,
        drand_beacon="cd" * 32,
        task_id=f"test-{model_id}",
        miner_hotkey="5HonestMinerZeroTensor",
        model_id=model_id,
    )

    proof = prove_inference(
        model, x_priv, ctx, x_commitments_hex=c_x, x_blindings=r_x, mode="optimized"
    )
    # Round-trip byte serialization
    raw = proof.to_bytes()
    reloaded = ZKMLProof.from_bytes(raw)
    res = verify_inference(reloaded, ctx, expected_c_x_hex=c_x)

    assert res.valid, res.reason
    expected_logits, expected_cls, expected_label = model.predict(x_priv)
    assert reloaded.output_logits == expected_logits
    assert res.predicted_class == expected_cls
    assert res.predicted_label == expected_label
    assert model.test_accuracy is not None and model.test_accuracy >= 0.88
    # Ensure raw private input never appears in proof JSON
    assert "x_signed" not in raw.decode("utf-8")


def test_tamper_attacks_rejected() -> None:
    model = get_model("credit-risk-v1")
    x_priv = [i - 8 for i in range(model.input_dim)]
    c_x, r_x = commit_private_input(x_priv)
    ctx = ProofContext(
        netuid=1,
        epoch=7,
        drand_beacon="ef" * 32,
        task_id="tamper-01",
        miner_hotkey="5HonestMinerA",
        model_id="credit-risk-v1",
    )
    proof = prove_inference(model, x_priv, ctx, x_commitments_hex=c_x, x_blindings=r_x)

    # Attack 1: Proof copier submits Miner A's proof under Miner B's hotkey (even rewriting header!)
    stolen_ctx = replace(ctx, miner_hotkey="5ProofCopierB")
    assert not verify_inference(proof, stolen_ctx, expected_c_x_hex=c_x).valid
    rewritten_header = replace(proof, miner_hotkey="5ProofCopierB")
    res_copier = verify_inference(rewritten_header, stolen_ctx, expected_c_x_hex=c_x)
    assert not res_copier.valid
    assert res_copier.reason == "layer2_sumcheck_failed"

    # Attack 2: Forged output logit (+1 on class 0)
    bad_logits = list(proof.output_logits)
    bad_logits[0] += 1
    forged = replace(proof, output_logits=bad_logits)
    assert not verify_inference(forged, ctx, expected_c_x_hex=c_x).valid

    # Attack 3: Wrong epoch replay
    replay_ctx = replace(ctx, epoch=8)
    rewritten_ep = replace(proof, epoch=8)
    assert not verify_inference(rewritten_ep, replay_ctx, expected_c_x_hex=c_x).valid

    # Attack 4: Input commitment swap (trying to prove a different private input)
    x_other = [1] * model.input_dim
    c_x_other, _ = commit_private_input(x_other)
    assert not verify_inference(proof, ctx, expected_c_x_hex=c_x_other).valid

    # Attack 5: Oversized proof DoS gate
    res_dos = verify_inference(proof, ctx, expected_c_x_hex=c_x, max_proof_bytes=128)
    assert not res_dos.valid
    assert "proof_too_large" in res_dos.reason
