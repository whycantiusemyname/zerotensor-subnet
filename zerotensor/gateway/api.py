"""
ZeroTensor Enterprise Private-Inference Proving Gateway (FastAPI).

Demonstrates the commercial non-emission demand loop (Gamma / Alpha-Burn Credits):
- Thread-safe `AlphaBurnLedger` with strict credit enforcement (unknown clients default to 0.0!).
- Bounded quantized inputs `[-32768, 32767]` to prevent mod-N wraparound / bigint DoS.
- Pre-parse byte-cap (`MAX_PROOF_BYTES`) + optional caller-pinned context verification on `/v1/verify`.
"""

from __future__ import annotations

import json
import threading
import time
import uuid
from dataclasses import dataclass, field
from typing import Any

from fastapi import FastAPI, HTTPException
from pydantic import BaseModel, Field

from zerotensor.config import MAX_PROOF_BYTES
from zerotensor.ml.models import get_model, list_models
from zerotensor.ml.prover import (
    ProofContext,
    ZKMLProof,
    commit_private_input,
    prove_inference,
    verify_inference,
)

MAX_PRIVATE_FEATURE_ABS: int = 32_767


@dataclass
class AlphaBurnLedger:
    """Thread-safe tracker converting external enterprise proving fees into ZeroTensor Alpha burns."""

    credit_price_alpha_per_mac_unit: float = 0.05
    total_jobs_proved: int = 0
    total_jobs_verified: int = 0
    total_alpha_burned: float = 0.0
    client_credits: dict[str, float] = field(default_factory=lambda: {"demo-enterprise": 100.0})
    _lock: threading.Lock = field(default_factory=threading.Lock, repr=False)

    def charge(self, client_id: str, complexity_weight: float) -> float:
        with self._lock:
            cost = round(self.credit_price_alpha_per_mac_unit * complexity_weight, 6)
            # P1-1 Fix: unknown client_ids default strictly to 0.0 (no free-credit Sybil bypass!)
            bal = self.client_credits.get(client_id, 0.0)
            if bal < cost:
                raise HTTPException(
                    status_code=402,
                    detail=f"Insufficient Alpha-burn credits for '{client_id}': balance={bal}, cost={cost}",
                )
            self.client_credits[client_id] = round(bal - cost, 6)
            self.total_alpha_burned = round(self.total_alpha_burned + cost, 6)
            self.total_jobs_proved += 1
            return cost

    def record_verify(self) -> None:
        with self._lock:
            self.total_jobs_verified += 1

    def snapshot(self) -> dict[str, Any]:
        with self._lock:
            return {
                "total_jobs_proved": self.total_jobs_proved,
                "total_jobs_verified": self.total_jobs_verified,
                "total_alpha_burned": self.total_alpha_burned,
            }


class ProveRequest(BaseModel):
    client_id: str = Field(default="demo-enterprise")
    model_id: str = Field(default="credit-risk-v1")
    private_input: list[int] = Field(..., description="Client private quantized feature vector")
    miner_hotkey: str = Field(default="5ZeroTensorGatewayMinerOptimized")
    epoch: int = Field(default=1)
    netuid: int = Field(default=1)
    drand_beacon: str = Field(default="0" * 64)
    mode: str = Field(default="optimized")


class VerifyRequest(BaseModel):
    proof: dict[str, Any]
    expected_c_x_hex: list[str] | None = None
    expected_model_id: str | None = None
    expected_miner_hotkey: str | None = None
    expected_epoch: int | None = None
    expected_task_id: str | None = None
    expected_drand_beacon: str | None = None


def create_app() -> FastAPI:
    ledger = AlphaBurnLedger()
    api = FastAPI(
        title="ZeroTensor ZK-ML Private Inference Gateway",
        version="0.1.0",
        description="Verifiable zero-knowledge ML inference API backed by Bittensor ZeroTensor miners.",
    )
    api.state.ledger = ledger

    @api.get("/v1/status")
    def status() -> dict[str, Any]:
        return {
            "service": "zerotensor-gateway",
            "status": "ok",
            "models": [
                {
                    "model_id": m.model_id,
                    "domain": m.domain,
                    "dims": [m.input_dim, m.hidden_dim, m.output_dim],
                    "mac_complexity": m.mac_complexity,
                    "complexity_weight": m.complexity_weight,
                    "model_root": m.model_root,
                    "test_accuracy": m.test_accuracy,
                    "test_macro_f1": m.test_macro_f1,
                }
                for m in list_models()
            ],
            "economics": ledger.snapshot(),
        }

    @api.post("/v1/prove")
    def prove(req: ProveRequest) -> dict[str, Any]:
        try:
            model = get_model(req.model_id)
        except KeyError as exc:
            raise HTTPException(status_code=404, detail=str(exc)) from exc
        if len(req.private_input) != model.input_dim:
            raise HTTPException(
                status_code=400,
                detail=f"Model '{model.model_id}' expects {model.input_dim} features, got {len(req.private_input)}",
            )
        if any(abs(int(v)) > MAX_PRIVATE_FEATURE_ABS for v in req.private_input):
            raise HTTPException(
                status_code=400,
                detail=f"Each quantized feature must satisfy |x_i| <= {MAX_PRIVATE_FEATURE_ABS}",
            )

        alpha_burned = ledger.charge(req.client_id, model.complexity_weight)
        task_id = f"gw-{uuid.uuid4().hex[:12]}"
        t0 = time.perf_counter()
        c_x_hex, x_blindings = commit_private_input(req.private_input)
        ctx = ProofContext(
            netuid=req.netuid,
            epoch=req.epoch,
            drand_beacon=req.drand_beacon,
            task_id=task_id,
            miner_hotkey=req.miner_hotkey,
            model_id=req.model_id,
        )
        proof = prove_inference(
            model=model,
            x_signed=req.private_input,
            ctx=ctx,
            x_commitments_hex=c_x_hex,
            x_blindings=x_blindings,
            mode=req.mode,
        )
        prove_ms = (time.perf_counter() - t0) * 1000.0
        ver = verify_inference(proof, ctx, expected_c_x_hex=c_x_hex)
        ledger.record_verify()
        return {
            "task_id": task_id,
            "model_id": model.model_id,
            "verified": ver.valid,
            "predicted_class": ver.predicted_class,
            "predicted_label": ver.predicted_label,
            "output_logits": proof.output_logits,
            "prove_ms": round(prove_ms, 2),
            "verify_ms": round(ver.verify_ms, 2),
            "proof_bytes": ver.proof_bytes,
            "alpha_burned": alpha_burned,
            "privacy_guarantee": "private_input_omitted_only_pedersen_commitments_published",
            "proof": proof.to_dict(),
        }

    @api.post("/v1/verify")
    def verify(req: VerifyRequest) -> dict[str, Any]:
        """Zero-knowledge verification endpoint: NEVER accepts or sees raw private inputs."""
        # P1-1 Pre-parse DoS guard
        raw_bytes = json.dumps(req.proof, separators=(",", ":")).encode("utf-8")
        if len(raw_bytes) > MAX_PROOF_BYTES:
            raise HTTPException(
                status_code=413,
                detail=f"Proof payload exceeds MAX_PROOF_BYTES ({len(raw_bytes)} > {MAX_PROOF_BYTES})",
            )
        try:
            proof = ZKMLProof.from_dict(req.proof)
        except Exception as exc:
            raise HTTPException(status_code=400, detail=f"Malformed proof: {exc}") from exc

        # Caller-pinned context overrides self-asserted proof header fields
        ctx = ProofContext(
            netuid=proof.netuid,
            epoch=req.expected_epoch if req.expected_epoch is not None else proof.epoch,
            drand_beacon=(
                req.expected_drand_beacon
                if req.expected_drand_beacon is not None
                else proof.drand_beacon
            ),
            task_id=req.expected_task_id if req.expected_task_id is not None else proof.task_id,
            miner_hotkey=(
                req.expected_miner_hotkey
                if req.expected_miner_hotkey is not None
                else proof.miner_hotkey
            ),
            model_id=(
                req.expected_model_id if req.expected_model_id is not None else proof.model_id
            ),
        )
        ver = verify_inference(proof, ctx, expected_c_x_hex=req.expected_c_x_hex)
        ledger.record_verify()
        return {
            "valid": ver.valid,
            "reason": ver.reason,
            "verify_ms": round(ver.verify_ms, 2),
            "proof_bytes": ver.proof_bytes,
            "predicted_class": ver.predicted_class,
            "predicted_label": ver.predicted_label,
            "miner_hotkey": proof.miner_hotkey,
            "model_id": proof.model_id,
        }

    return api


app = create_app()
