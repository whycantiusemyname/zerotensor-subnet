"""
End-to-End ZeroTensor ZK-ML Inference Prover & Bit-Exact Deterministic Verifier.

Proves full 2-layer quantized MLP inference:
  z1 = W1 @ x + b1  ->  a1 = c2*z1^2 + c1*z1 + c0  ->  y = W2 @ a1 + b2
in zero-knowledge over secp256k1 Pedersen commitments + Libra ZK-Sumcheck + Okamoto Square Sigma.

Supports both:
- `mode="baseline"`: single-threaded pure-Python reference prover
- `mode="optimized"`: parallel multi-threaded libsecp256k1 commitment + NumPy/fast-folding prover
"""

from __future__ import annotations

import hashlib
import json
import time
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass
from typing import Sequence

from zerotensor.config import MAX_PROOF_BYTES
from zerotensor.crypto.field import (
    N,
    eq_evals,
    eval_mle,
    field_to_signed_int,
    int_to_field,
    num_vars,
)
from zerotensor.crypto.pedersen import Pedersen, Point
from zerotensor.crypto.transcript import Transcript
from zerotensor.crypto.zk_sumcheck import (
    SumcheckProof,
    prove_linear_sumcheck,
    prove_quadratic_sumcheck,
    verify_linear_sumcheck_with_eval,
    verify_quadratic_sumcheck_with_eval,
)
from zerotensor.ml.models import QuantizedMLP, get_model


@dataclass(frozen=True)
class ProofContext:
    """Public context cryptographically bound into the Fiat-Shamir transcript."""

    netuid: int
    epoch: int
    drand_beacon: str
    task_id: str
    miner_hotkey: str
    model_id: str


@dataclass(frozen=True)
class ZKMLProof:
    """Complete self-contained, serializable Zero-Knowledge ML inference proof."""

    model_id: str
    model_root: str
    task_id: str
    miner_hotkey: str
    epoch: int
    drand_beacon: str
    netuid: int
    c_x_hex: list[str]
    c_z1_hex: list[str]
    c_a1_hex: list[str]
    output_logits: list[int]  # exact signed integer logits
    layer2_proof: SumcheckProof
    activation_proof: SumcheckProof
    layer1_proof: SumcheckProof
    protocol_version: str = "zt2-gkr"

    def to_dict(self) -> dict[str, object]:
        d: dict[str, object] = {
            "mid": self.model_id,
            "mroot": self.model_root,
            "tid": self.task_id,
            "hk": self.miner_hotkey,
            "ep": self.epoch,
            "drand": self.drand_beacon,
            "nid": self.netuid,
            "cx": self.c_x_hex,
            "cz1": self.c_z1_hex,
            "ca1": self.c_a1_hex,
            "y": self.output_logits,
            "l2": self.layer2_proof.to_dict(),
            "act": self.activation_proof.to_dict(),
            "l1": self.layer1_proof.to_dict(),
        }
        if self.protocol_version != "zt1":
            d["pv"] = self.protocol_version
        return d

    def to_bytes(self) -> bytes:
        return json.dumps(self.to_dict(), separators=(",", ":"), sort_keys=True).encode("utf-8")

    def digest_hex(self) -> str:
        return hashlib.blake2b(self.to_bytes(), digest_size=32).hexdigest()

    @classmethod
    def from_dict(cls, d: dict[str, object]) -> ZKMLProof:
        raw_y = d["y"]
        if not isinstance(raw_y, list):
            raise ValueError("output_logits must be a list of integers")
        logits: list[int] = []
        for v in raw_y:
            if isinstance(v, bool) or not isinstance(v, int):
                raise ValueError(f"output_logit must be int, got {type(v).__name__}")
            logits.append(v)
        return cls(
            model_id=str(d["mid"]),
            model_root=str(d["mroot"]),
            task_id=str(d["tid"]),
            miner_hotkey=str(d["hk"]),
            epoch=int(d["ep"]),  # type: ignore[arg-type]
            drand_beacon=str(d["drand"]),
            netuid=int(d["nid"]),  # type: ignore[arg-type]
            c_x_hex=[str(x) for x in d["cx"]],  # type: ignore[union-attr]
            c_z1_hex=[str(x) for x in d["cz1"]],  # type: ignore[union-attr]
            c_a1_hex=[str(x) for x in d["ca1"]],  # type: ignore[union-attr]
            output_logits=logits,
            layer2_proof=SumcheckProof.from_dict(d["l2"]),  # type: ignore[arg-type]
            activation_proof=SumcheckProof.from_dict(d["act"]),  # type: ignore[arg-type]
            layer1_proof=SumcheckProof.from_dict(d["l1"]),  # type: ignore[arg-type]
            protocol_version=str(d.get("pv", "zt1")),
        )

    @classmethod
    def from_bytes(cls, data: bytes) -> ZKMLProof:
        if len(data) > MAX_PROOF_BYTES:
            raise ValueError(f"Proof exceeds MAX_PROOF_BYTES ({len(data)} > {MAX_PROOF_BYTES})")
        return cls.from_dict(json.loads(data.decode("utf-8")))


@dataclass(frozen=True)
class VerificationResult:
    valid: bool
    reason: str
    proof_bytes: int
    verify_ms: float
    predicted_class: int | None = None
    predicted_label: str | None = None


def _fold_matrix_rows(
    matrix: Sequence[Sequence[int]], row_weights: Sequence[int]
) -> list[int]:
    """Compute w_folded[c] = sum_r row_weights[r] * matrix[r][c] mod N (small-weight fast path)."""
    cols = len(matrix[0])
    out = [0] * cols
    for w_r, row in zip(row_weights, matrix):
        for c_idx in range(cols):
            out[c_idx] += w_r * row[c_idx]
    return [v % N for v in out]


_SHARED_POOL: ThreadPoolExecutor | None = None


def _get_shared_pool(workers: int = 4) -> ThreadPoolExecutor:
    global _SHARED_POOL
    if _SHARED_POOL is None:
        _SHARED_POOL = ThreadPoolExecutor(max_workers=workers)
    return _SHARED_POOL


def _commit_vector_parallel(values: Sequence[int], workers: int = 1) -> tuple[list[Point], list[int]]:
    """Parallel Pedersen commitment leveraging persistent pool + C libsecp256k1 GIL release."""
    from zerotensor.crypto.field import random_scalar

    blindings = [random_scalar() for _ in values]
    if workers <= 1 or len(values) < 48:
        pts = [Pedersen.commit(v, r) for v, r in zip(values, blindings)]
        return pts, blindings
    pool = _get_shared_pool(workers)
    pts = list(pool.map(Pedersen.commit, values, blindings))
    return pts, blindings


def commit_private_input(
    x_signed: Sequence[int], parallel_workers: int = 1
) -> tuple[list[str], list[int]]:
    """
    Client-side helper: commit to private input vector x with hiding Pedersen commitments.
    Only `c_x_hex` needs to be shared publicly with validators; `x_signed` & `x_blindings` stay private!
    """
    x_field = [int_to_field(v) for v in x_signed]
    pts, blindings = _commit_vector_parallel(x_field, workers=parallel_workers)
    return [p.to_hex() for p in pts], blindings


def prove_inference(
    model: QuantizedMLP,
    x_signed: Sequence[int],
    ctx: ProofContext,
    *,
    x_commitments_hex: Sequence[str] | None = None,
    x_blindings: Sequence[int] | None = None,
    mode: str = "baseline",
) -> ZKMLProof:
    """
    Generate a full Zero-Knowledge ML inference proof for `y = model(x)` bound to `ctx`.

    If `x_commitments_hex` and `x_blindings` are provided (e.g. from an external client),
    the proof binds to those exact input commitments. Otherwise fresh hiding commitments are created.
    """
    workers = 4 if mode == "optimized" else 1
    x_field = [int_to_field(v) for v in x_signed]
    if x_commitments_hex is None or x_blindings is None:
        c_x_pts, r_x = _commit_vector_parallel(x_field, workers=workers)
        c_x_hex = [p.to_hex() for p in c_x_pts]
    else:
        c_x_hex = list(x_commitments_hex)
        r_x = list(x_blindings)

    # Exact forward pass in F_n
    z1_f, a1_f, y_f = model.forward_exact(x_signed)
    output_logits = [field_to_signed_int(v) for v in y_f]

    # Hide intermediate hidden layers under fresh Pedersen commitments
    c_z1_pts, r_z1 = _commit_vector_parallel(z1_f, workers=workers)
    c_a1_pts, r_a1 = _commit_vector_parallel(a1_f, workers=workers)
    c_z1_hex = [p.to_hex() for p in c_z1_pts]
    c_a1_hex = [p.to_hex() for p in c_a1_pts]

    # Initialize hotkey- & beacon-bound Fiat-Shamir transcript
    tr = Transcript()
    tr.bind_context(
        netuid=ctx.netuid,
        epoch=ctx.epoch,
        drand_beacon=ctx.drand_beacon,
        task_id=ctx.task_id,
        miner_hotkey=ctx.miner_hotkey,
        model_root=model.model_root,
    )
    for hx in c_x_hex:
        tr.append_point(b"cx", bytes.fromhex(hx))
    tr.append_scalars(b"y", y_f)
    for hz in c_z1_hex:
        tr.append_point(b"cz1", bytes.fromhex(hz))
    for ha in c_a1_hex:
        tr.append_point(b"ca1", bytes.fromhex(ha))

    # --- Stage 1: Layer 2 Linear ZK-Sumcheck (y = W2 @ a1 + b2) ---
    r_out = tr.challenge_vector(b"r_out", num_vars(model.output_dim))
    eq_out = eq_evals(r_out)
    w2_folded = _fold_matrix_rows(model.w2, eq_out)
    b2_field = [int_to_field(v) for v in model.b2]
    claim2 = (eval_mle(y_f, r_out) - eval_mle(b2_field, r_out)) % N
    c_claim2 = Pedersen.mul_g(claim2)
    l2_proof, r_l2 = prove_linear_sumcheck(
        w_pub=w2_folded,
        x_priv=a1_f,
        x_blindings=r_a1,
        c_claim=c_claim2,
        claim_val=claim2,
        claim_blinding=0,
        transcript=tr,
        label=b"L2",
    )

    # --- Stage 2: GKR-Chained Quadratic Activation ZK-Sumcheck (a1 = c2*z1^2 + c1*z1 + c0) ---
    # Chains directly from Layer 2's random Fiat-Shamir evaluation point r_l2 so the Verifier
    # reuses C_{a1~(r_l2)} with ZERO redundant MSM!
    r_act = r_l2
    eq_act = eq_evals(r_act)
    claim_act = (eval_mle(a1_f, r_act) - int_to_field(model.act_c0)) % N
    r_claim_act = sum(eq_i * ra_i for eq_i, ra_i in zip(eq_act, r_a1)) % N
    c_claim_act = Pedersen.commit(claim_act, r_claim_act)
    act_proof, r_act_out = prove_quadratic_sumcheck(
        r_a=r_act,
        c2=int_to_field(model.act_c2),
        c1=int_to_field(model.act_c1),
        z_priv=z1_f,
        z_blindings=r_z1,
        c_claim=c_claim_act,
        claim_val=claim_act,
        claim_blinding=r_claim_act,
        transcript=tr,
        label=b"ACT",
    )

    # --- Stage 3: GKR-Chained Layer 1 Linear ZK-Sumcheck (z1 = W1 @ x + b1) ---
    # Chains directly from Activation's random Fiat-Shamir point r_act_out so the Verifier
    # reuses C_{z1~(r_act_out)} with ZERO redundant MSM!
    r_l1 = r_act_out
    eq_l1 = eq_evals(r_l1)
    w1_folded = _fold_matrix_rows(model.w1, eq_l1)
    b1_field = [int_to_field(v) for v in model.b1]
    claim1 = (eval_mle(z1_f, r_l1) - eval_mle(b1_field, r_l1)) % N
    r_claim1 = sum(eq_i * rz_i for eq_i, rz_i in zip(eq_l1, r_z1)) % N
    c_claim1 = Pedersen.commit(claim1, r_claim1)
    l1_proof, _ = prove_linear_sumcheck(
        w_pub=w1_folded,
        x_priv=x_field,
        x_blindings=r_x,
        c_claim=c_claim1,
        claim_val=claim1,
        claim_blinding=r_claim1,
        transcript=tr,
        label=b"L1",
    )

    return ZKMLProof(
        model_id=model.model_id,
        model_root=model.model_root,
        task_id=ctx.task_id,
        miner_hotkey=ctx.miner_hotkey,
        epoch=ctx.epoch,
        drand_beacon=ctx.drand_beacon,
        netuid=ctx.netuid,
        c_x_hex=c_x_hex,
        c_z1_hex=c_z1_hex,
        c_a1_hex=c_a1_hex,
        output_logits=output_logits,
        layer2_proof=l2_proof,
        activation_proof=act_proof,
        layer1_proof=l1_proof,
        protocol_version="zt2-gkr",
    )


def verify_inference(
    proof: ZKMLProof,
    expected_ctx: ProofContext,
    *,
    expected_c_x_hex: Sequence[str] | None = None,
    max_proof_bytes: int = MAX_PROOF_BYTES,
) -> VerificationResult:
    """
    100% Bit-Exact Deterministic Verifier (zero floating-point arithmetic, zero private witness).
    """
    t0 = time.perf_counter()
    # Exact UTF-8 JSON length without unnecessary key sorting (identical byte count to to_bytes())
    pbytes = len(json.dumps(proof.to_dict(), separators=(",", ":")).encode("utf-8"))

    def _fail(reason: str) -> VerificationResult:
        return VerificationResult(
            valid=False,
            reason=reason,
            proof_bytes=pbytes,
            verify_ms=(time.perf_counter() - t0) * 1000.0,
        )

    if pbytes > max_proof_bytes:
        return _fail(f"proof_too_large:{pbytes}>{max_proof_bytes}")

    # Strict context binding check (defeats proof copying, replay, cross-epoch/task reuse)
    if (
        proof.netuid != expected_ctx.netuid
        or proof.epoch != expected_ctx.epoch
        or proof.drand_beacon != expected_ctx.drand_beacon
        or proof.task_id != expected_ctx.task_id
        or proof.miner_hotkey != expected_ctx.miner_hotkey
        or proof.model_id != expected_ctx.model_id
    ):
        return _fail("context_binding_mismatch")

    try:
        model = get_model(expected_ctx.model_id, model_root=proof.model_root)
    except KeyError:
        return _fail("unknown_model")

    if proof.model_root != model.model_root:
        return _fail("model_root_mismatch")

    if len(proof.c_x_hex) != model.input_dim:
        return _fail("cx_dim_mismatch")
    if len(proof.c_z1_hex) != model.hidden_dim or len(proof.c_a1_hex) != model.hidden_dim:
        return _fail("hidden_dim_mismatch")
    if len(proof.output_logits) != model.output_dim:
        return _fail("output_dim_mismatch")

    # P0-1 Defense: enforce canonical centered field representation (defeats v + N argmax forgery!)
    half_n = N // 2
    if any(
        isinstance(v, bool) or not isinstance(v, int) or not (-half_n <= v <= half_n)
        for v in proof.output_logits
    ):
        return _fail("output_logit_out_of_range")

    if expected_c_x_hex is not None and list(expected_c_x_hex) != list(proof.c_x_hex):
        return _fail("input_commitment_mismatch")

    try:
        c_x = [Point.from_hex(h) for h in proof.c_x_hex]
        c_z1 = [Point.from_hex(h) for h in proof.c_z1_hex]
        c_a1 = [Point.from_hex(h) for h in proof.c_a1_hex]
    except Exception:
        return _fail("invalid_curve_point")

    y_f = [int_to_field(v) for v in proof.output_logits]

    # Rebuild Fiat-Shamir transcript bound to EXPECTED context (including expected_ctx.miner_hotkey!)
    tr = Transcript()
    tr.bind_context(
        netuid=expected_ctx.netuid,
        epoch=expected_ctx.epoch,
        drand_beacon=expected_ctx.drand_beacon,
        task_id=expected_ctx.task_id,
        miner_hotkey=expected_ctx.miner_hotkey,
        model_root=model.model_root,
    )
    for p in c_x:
        tr.append_point(b"cx", p.to_bytes())
    tr.append_scalars(b"y", y_f)
    for p in c_z1:
        tr.append_point(b"cz1", p.to_bytes())
    for p in c_a1:
        tr.append_point(b"ca1", p.to_bytes())

    if proof.protocol_version not in ("zt1", "zt2-gkr"):
        return _fail("unsupported_protocol_version")

    # Verify Stage 1: Layer 2
    r_out = tr.challenge_vector(b"r_out", num_vars(model.output_dim))
    eq_out = eq_evals(r_out)
    w2_folded = _fold_matrix_rows(model.w2, eq_out)
    b2_field = [int_to_field(v) for v in model.b2]
    claim2 = (eval_mle(y_f, r_out) - eval_mle(b2_field, r_out)) % N
    c_claim2 = Pedersen.mul_g(claim2)
    ok_l2, r_l2, c_a1_eval_l2 = verify_linear_sumcheck_with_eval(
        w_pub=w2_folded,
        c_x_vec=c_a1,
        c_claim=c_claim2,
        proof=proof.layer2_proof,
        transcript=tr,
        label=b"L2",
    )
    if not ok_l2 or c_a1_eval_l2 is None:
        return _fail("layer2_sumcheck_failed")

    # Verify Stage 2: Quadratic Activation
    if proof.protocol_version == "zt2-gkr":
        r_act = r_l2
        c_a1_eval = c_a1_eval_l2
    else:
        r_act = tr.challenge_vector(b"r_act", num_vars(model.hidden_dim))
        c_a1_eval = Pedersen.linear_combine(c_a1, eq_evals(r_act))
    c_claim_act = c_a1_eval.sub(Pedersen.mul_g(int_to_field(model.act_c0)))
    ok_act, r_act_out, c_z1_eval_act = verify_quadratic_sumcheck_with_eval(
        r_a=r_act,
        c2=int_to_field(model.act_c2),
        c1=int_to_field(model.act_c1),
        c_z_vec=c_z1,
        c_claim=c_claim_act,
        proof=proof.activation_proof,
        transcript=tr,
        label=b"ACT",
    )
    if not ok_act or c_z1_eval_act is None:
        return _fail("activation_sumcheck_failed")

    # Verify Stage 3: Layer 1
    if proof.protocol_version == "zt2-gkr":
        r_l1 = r_act_out
        c_z1_eval = c_z1_eval_act
    else:
        r_l1 = tr.challenge_vector(b"r_l1", num_vars(model.hidden_dim))
        c_z1_eval = Pedersen.linear_combine(c_z1, eq_evals(r_l1))
    eq_l1 = eq_evals(r_l1)
    w1_folded = _fold_matrix_rows(model.w1, eq_l1)
    b1_field = [int_to_field(v) for v in model.b1]
    c_claim1 = c_z1_eval.sub(Pedersen.mul_g(eval_mle(b1_field, r_l1)))
    ok_l1, _, _ = verify_linear_sumcheck_with_eval(
        w_pub=w1_folded,
        c_x_vec=c_x,
        c_claim=c_claim1,
        proof=proof.layer1_proof,
        transcript=tr,
        label=b"L1",
    )
    if not ok_l1:
        return _fail("layer1_sumcheck_failed")

    best_idx = max(range(len(proof.output_logits)), key=lambda i: proof.output_logits[i])
    return VerificationResult(
        valid=True,
        reason="ok",
        proof_bytes=pbytes,
        verify_ms=(time.perf_counter() - t0) * 1000.0,
        predicted_class=best_idx,
        predicted_label=model.class_labels[best_idx],
    )
